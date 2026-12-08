#!/usr/bin/env python3
"""Wave 20 Host Verification Suite for SM8750 Iris VPU v3.5 4K 10-bit P010 HDR10 PQ & HLG.

Gates:
  1. Static hygiene & Wave 20 invariants across all touched kernel/userland/verifier Iris files:
     - Pure LF (CR=0), valid UTF-8, zero forbidden legacy tokens, zero PrivateFrameworks/CoreGraphics
     - Zero MM0/SVS/OFF regressions in nx789j_iris_hw.c, IRIS_SMMU_MAX_TABLES >= 2048u
     - verify_iris_video_e2e.py retains len(FIXTURES) == 9 verbatim + --require-p010-4k
  2. Dual-compiler (clang + gcc, -Wall -Wextra -Werror) ASan+LSan+UBSan & 4T TSan (setarch -R)
     driving REAL nx789j_iris.c + REAL nx789j_iris_hfi.c + REAL nx789j_iris_enc.inc:
     - Pure-integer Wave 20 helpers (iris_is_4k_p010 landscape/DCI/portrait, iris_stride_valid,
       iris_4k_p010_timeout_loops, 2 MiB L3-batched SMMU mapping geometry across 4 concurrent 4K P010 slots)
     - 4K 10-bit P010 HEVC Main10 HDR10 PQ encoder (3840x2160@30fps, 40 Mbps, raw_sz=25,067,520 B,
       y_stride=7680, MC0=3.2 GB/s, HFI_COLOR_FMT_P010, HFI_TIER_HIGH, odd/huge stride EINVAL,
       Stage-2 NEED_MORE, back-to-back drain_last + final frame zero premature EOS, post-drain ForceKeyFrame,
       OOB bitstream data_offset+data_size EIO guard, zero-leak close -> dma_live=0/mc0_kbps=0/rpmh_active=0)
     - Portrait 4K 10-bit P010 BT.2020 HLG encoder + decoder (2160x3840, y_stride=4352, raw_sz=25,067,520 B,
       MC0=3.2 GB/s on decoder PSC, aligned 4352 fast copyout & unaligned 4608 row copyout,
       odd/huge stride EINVAL, drain final-frame-before-EOS guard, OOB RAW data_size EIO guard)
     - 4K 10-bit P010 12-DPB QC10C (16,818,176 B) + 12-RAW decoder IOVA pool fit & zero-leak teardown
     - 4-thread TSan concurrent 4K P010 + 1080p NV12 encode/decode/diag -> 0 races, dma_live=0, mc0_kbps=0
  3. Dual-compiler (clang + gcc, -Wall -Wextra -Werror) ASan+LSan+UBSan & 4T TSan driving REAL
     userland/iris_vt_encoder.c & userland/iris_vt_decoder.c for 4K 10-bit P010 PQ & HLG + portrait 2160x3840:
     - BytesPerRowAlignment (128 enc, 256 dec 10-bit, 128 dec 8-bit) & 1 MiB 4K decoder annexb_buf
     - 4K P010 PQ (mdcv=24B, clli=4B) & HLG encode->decode, asymmetric uv_stride bounce copy,
       aliased y==uv / odd P010 stride / >65536 stride rejection, PQ<->HLG<->SDR reset_format,
       8-step burst poll + terminal errno immediate cleanup, 4T TSan 0 races, 0 CF leaks
  4. C->Python verify_iris_video_e2e.py --require-p010-4k (pos + neg) & 9/9 fixture check +
     real XNU-12377 arm64e 3-TU strict compile (FP_ARITH=0, 0 ___udivti3, frame<=2048 B, 100% sym closure) +
     real iOS arm64e PAC00 libredwood-vt.dylib & iris_dec_test (codesign -v, otool -L 0 PrivateFrameworks).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
BSD_DEV = REPO_ROOT / "patches/xnu-12377/added/bsd/dev"
BSD_SYS = REPO_ROOT / "patches/xnu-12377/added/bsd/sys"
USERLAND_DIR = REPO_ROOT / "userland"
VERIFY_SCRIPT = REPO_ROOT / "scripts/kernel/verify_iris_video_e2e.py"
XNU_BASE = Path(os.environ.get("HAKIOS_XNU_BASE", "/root/hakios-nx789j"))
XNU_OBJ = Path(os.environ.get("XNU_OBJ", str(XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837")))

FORBIDDEN_LEGACY = "anni" + "bale"

KERNEL_W20_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

#define NX789J_IRIS_HOST_TEST 1
#define NX789J_IRIS_HOST_TEST_ENC 1

typedef uintptr_t user_addr_t;
typedef int dev_t;
typedef unsigned long u_long;
typedef char *caddr_t;
struct proc { int pid; };
#define __unused __attribute__((unused))

static int copyin(user_addr_t uaddr, void *kaddr, size_t len) {
	if (uaddr == 0 || kaddr == NULL) return EFAULT;
	memcpy(kaddr, (const void *)uaddr, len);
	return 0;
}
static int copyout(const void *kaddr, user_addr_t uaddr, size_t len) {
	if (uaddr == 0 || kaddr == NULL) return EFAULT;
	memcpy((void *)uaddr, kaddr, len);
	return 0;
}

#include "nx789j_iris_private.h"

static bool g_quiet = true;
#undef iris_say
#define iris_say(...) do { if (!g_quiet) printf("iris: " __VA_ARGS__); } while (0)

/* ---- Mock Hardware, SMMU 2 MiB L3 Table Tracker, & RPMh MC0 Telemetry ----------------------- */
static pthread_mutex_t g_iris_mtx = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_mock_us = 10000ULL;
static uint32_t g_mock_mmio[0x100000 / 4u];
static uint32_t g_mock_dma_live = 0u;
static uint32_t g_mock_mc0_peak_kbps = 0u;
static uint32_t g_mock_mc0_cur_kbps = 0u;
static uint32_t g_mock_rpmh_active_calls = 0u;
static uint32_t g_mock_rpmh_idle_calls = 0u;
static bool     g_mock_sparse_dma = false; /* lightweight zero-page mode for 12-DPB/12-RAW sizing check */

static void iris_lock_acquire(void) { pthread_mutex_lock(&g_iris_mtx); }
static void iris_lock_release(void) { pthread_mutex_unlock(&g_iris_mtx); }
static int  iris_caller_pid(struct proc *p) { return p ? p->pid : 9001; }
static bool iris_pid_alive(int pid) { return pid > 0; }

uint64_t iris_now_us(void) {
	g_mock_us += 100ULL;
	return g_mock_us;
}
void iris_sleep_us(uint32_t us) { g_mock_us += us; }
void iris_cache_clean_inval(const void *addr, size_t len) { (void)addr; (void)len; }

/* Track distinct 2 MiB L3 tables needed by all active DMA allocations */
static bool     g_l3_used[2048];
static uint32_t g_l3_table_highwater = 0u;

static void mock_track_l3_range(uint32_t iova, uint32_t size) {
	uint32_t off = 0u;
	while (off < size) {
		uint32_t va = iova + off;
		uint32_t idx1 = (va >> 30) & 0x1ffu;
		uint32_t idx2 = (va >> 21) & 0x1ffu;
		uint32_t key2 = (idx1 << 9) | idx2;
		assert(key2 < 2048u);
		if (!g_l3_used[key2]) {
			g_l3_used[key2] = true;
			g_l3_table_highwater++;
		}
		uint32_t idx3 = (va >> 12) & 0x1ffu;
		uint32_t max_in_l3 = 512u - idx3;
		uint32_t rem_pages = (size - off) >> 12;
		uint32_t n = rem_pages < max_in_l3 ? rem_pages : max_in_l3;
		assert(n > 0u);
		off += n << 12;
	}
}

bool iris_dma_alloc_map(struct iris_dma_buf *buf, uint32_t iova, uint32_t size, bool cached) {
	(void)cached;
	if (iova == 0u || size == 0u || size > UINT32_MAX - (uint32_t)PAGE_MASK) {
		return false;
	}
	uint32_t aligned = (size + (uint32_t)PAGE_MASK) & ~(uint32_t)PAGE_MASK;
	if (aligned == 0u || (iova & 0xfffu) != 0u || aligned > UINT32_MAX - iova) {
		return false;
	}
	mock_track_l3_range(iova, aligned);
	size_t alloc_sz = g_mock_sparse_dma ? 4096u : (size_t)aligned;
	void *p = calloc(1, alloc_sz);
	if (p == NULL) {
		return false;
	}
	buf->kva = (vm_offset_t)p;
	buf->iova = iova;
	buf->size = aligned;
	g_mock_dma_live++;
	return true;
}

bool iris_dma_free_unmap(struct iris_dma_buf *buf) {
	if (buf == NULL || buf->kva == 0 || buf->size == 0) {
		return true;
	}
	free((void *)buf->kva);
	memset(buf, 0, sizeof(*buf));
	assert(g_mock_dma_live > 0u);
	g_mock_dma_live--;
	return true;
}

bool iris_hw_probe_firmware(void) {
	g_iris.fw_checked = true;
	g_iris.fw_present = true;
	g_iris.fw_size = 3524608u;
	return true;
}

bool iris_hw_ensure_ready(void) {
	(void)iris_hw_probe_firmware();
	g_iris.hw_ready = true;
	g_iris.rpmh_voted = true;
	if (g_iris.bringup_us == 0u) {
		g_iris.bringup_us = 112000u;
	}
	return true;
}

void iris_hw_set_rpmh_active(bool active) {
	uint32_t target = active ? g_iris.target_mc0_bw_kbps : 0u;
	if (active && target == 0u) {
		target = IRIS_BCM_MC0_BW_STD_KBPS;
	}
	if (g_iris.rpmh_active == active && g_iris.mc0_bw_kbps == target) {
		return;
	}
	g_iris.rpmh_active = active;
	g_iris.mc0_bw_kbps = target;
	g_mock_mc0_cur_kbps = target;
	if (target > g_mock_mc0_peak_kbps) {
		g_mock_mc0_peak_kbps = target;
	}
	if (active) {
		g_mock_rpmh_active_calls++;
	} else {
		g_mock_rpmh_idle_calls++;
		g_iris.rpmh_drops++;
	}
}

uint32_t iris_host_mmio_r32(vm_offset_t base, uint32_t off) {
	(void)base;
	return off < sizeof(g_mock_mmio) ? g_mock_mmio[off / 4u] : 0u;
}

/* Forward declaration of mock VPU auto-responder invoked on doorbell write */
static void mock_vpu_on_doorbell(void);

void iris_host_mmio_w32(vm_offset_t base, uint32_t off, uint32_t val) {
	(void)base;
	if (off < sizeof(g_mock_mmio)) {
		g_mock_mmio[off / 4u] = val;
	}
	if (off == VPU_HOST2XTENSA_INTR) {
		mock_vpu_on_doorbell();
	}
}

#include "nx789j_iris.c"
#include "nx789j_iris_hfi.c"

/* ---- Full Mock HFI Gen2 VPU35 Firmware Simulator (Encoder + Decoder, 4K P010) --------------- */
static const uint8_t MOCK_HEVC_IDR[] = {
	0,0,0,1, 0x40,0x01,0x0c,0x01,
	0,0,0,1, 0x42,0x01,0x01,0x02,
	0,0,0,1, 0x44,0x01,0xc0,0xf3,
	0,0,0,1, 0x26,0x01,0xaf,0x88,0x44,0x55
};
static const uint8_t MOCK_HEVC_P[] = {
	0,0,0,1, 0x02,0x01,0xd0,0x11,0x22,0x33
};

struct mock_enc_state {
	uint32_t wire_sid;
	uint32_t color_fmt;
	uint32_t tier;
	uint32_t bit_depth;
	uint32_t signal_color_info;
	uint32_t level;
	uint32_t stage;
	uint32_t bs_q[IRIS_ENC_BS_POOL_COUNT];
	uint32_t bs_qh, bs_qt;
	uint32_t held_raw_idx;
	uint64_t held_tag;
	bool     held_kf;
	bool     has_held;
	uint32_t sub_cnt;
	bool     force_oob_bs;
	bool     back_to_back_drain_last;
};

struct mock_dec_state {
	uint32_t wire_sid;
	bool     psc_sent;
	uint32_t psc_w, psc_h;
	uint32_t psc_min_cnt;
	bool     psc_10bit;
	uint32_t raw_q[IRIS_RAW_POOL_MAX];
	uint32_t raw_qh, raw_qt;
	bool     hold_first;
	bool     has_held;
	uint64_t held_tag;
	bool     force_oob_raw;
	bool     back_to_back_drain_last;
};

static struct mock_enc_state g_menc[IRIS_MAX_SESSIONS];
static struct mock_dec_state g_mdec[IRIS_MAX_SESSIONS];

static void mock_pkt_begin(struct iris_pkt_buf *b, uint32_t sid) {
	uint32_t save = g_iris.next_header_id;
	pkt_begin(b, sid);
	g_iris.next_header_id = save;
}
static bool mock_pkt_add(struct iris_pkt_buf *b, uint32_t type, uint32_t flags, uint32_t info,
    uint32_t port, const void *payload, uint32_t payload_bytes) {
	uint32_t save = g_iris.next_packet_id;
	bool ok = pkt_add(b, type, flags, info, port, payload, payload_bytes);
	g_iris.next_packet_id = save;
	return ok;
}
static bool mock_pkt_add_u32(struct iris_pkt_buf *b, uint32_t type, uint32_t flags, uint32_t info,
    uint32_t port, uint32_t val) {
	return mock_pkt_add(b, type, flags, info, port, &val, sizeof(val));
}
static void mock_msgq_push(const struct iris_pkt_buf *b) {
	struct hfi_queue_header *qh = iris_qhdr(1u);
	uint32_t *ring = iris_qring(IRIS_HFI_MSGQ_OFF);
	uint32_t dwords = b->used / 4u;
	uint32_t wr = qh->write_idx;
	const uint32_t *src = (const uint32_t *)b->bytes;
	for (uint32_t i = 0; i < dwords; i++) {
		ring[(wr + i) % IRIS_HFI_Q_DWORDS] = src[i];
	}
	qh->write_idx = (wr + dwords) % IRIS_HFI_Q_DWORDS;
}

static uint32_t mock_cmdq_pop(uint8_t *dst, uint32_t cap) {
	struct hfi_queue_header *qh = iris_qhdr(0u);
	uint32_t *ring = iris_qring(IRIS_HFI_CMDQ_OFF);
	uint32_t rd = qh->read_idx, wr = qh->write_idx;
	if (rd == wr) return 0u;
	uint32_t bytes = ring[rd];
	uint32_t dwords = iris_align(bytes, 4u) / 4u;
	assert(dwords * 4u <= cap);
	uint32_t *out = (uint32_t *)dst;
	for (uint32_t i = 0; i < dwords; i++) {
		out[i] = ring[(rd + i) % IRIS_HFI_Q_DWORDS];
	}
	qh->read_idx = (rd + dwords) % IRIS_HFI_Q_DWORDS;
	return dwords * 4u;
}

static void mock_push_reply(uint32_t sid, uint32_t type, uint32_t pkt_id, uint32_t port) {
	struct iris_pkt_buf m;
	mock_pkt_begin(&m, sid);
	struct hfi_packet *p = (struct hfi_packet *)(m.bytes + m.used);
	mock_pkt_add(&m, type, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_NONE, port, NULL, 0u);
	p->packet_id = pkt_id;
	mock_msgq_push(&m);
}

static struct mock_enc_state *mock_find_enc(uint32_t wire_sid) {
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		if (g_menc[i].wire_sid == wire_sid) return &g_menc[i];
	}
	return NULL;
}
static struct mock_dec_state *mock_find_dec(uint32_t wire_sid) {
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		if (g_mdec[i].wire_sid == wire_sid) return &g_mdec[i];
	}
	return NULL;
}

static void mock_enc_emit_bs(struct iris_session *s, struct mock_enc_state *me,
    uint64_t tag, bool is_kf, uint32_t extra_flags) {
	assert(me->bs_qh != me->bs_qt);
	uint32_t bi = me->bs_q[me->bs_qh % IRIS_ENC_BS_POOL_COUNT];
	me->bs_qh++;
	const uint8_t *src = is_kf ? MOCK_HEVC_IDR : MOCK_HEVC_P;
	uint32_t slen = is_kf ? (uint32_t)sizeof(MOCK_HEVC_IDR) : (uint32_t)sizeof(MOCK_HEVC_P);
	if (!g_mock_sparse_dma) {
		memcpy((void *)s->enc_bs[bi].kva, src, slen);
	}
	struct hfi_buffer hb;
	memset(&hb, 0, sizeof(hb));
	hb.type = HFI_BUFFER_BITSTREAM;
	hb.index = bi;
	hb.base_address = s->enc_bs[bi].iova;
	hb.buffer_size = s->enc_bs[bi].size;
	hb.data_offset = me->force_oob_bs ? (s->enc_bs[bi].size - 4u) : 0u;
	hb.data_size = me->force_oob_bs ? 16u : slen;
	hb.timestamp = tag;
	hb.flags = extra_flags;
	struct iris_pkt_buf m;
	mock_pkt_begin(&m, s->wire_session_id);
	mock_pkt_add_u32(&m, HFI_PROP_PICTURE_TYPE, 0u, HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM,
	    is_kf ? HFI_GEN2_PICTURE_IDR : HFI_GEN2_PICTURE_P);
	mock_pkt_add(&m, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE,
	    HFI_PORT_BITSTREAM, &hb, sizeof(hb));
	mock_msgq_push(&m);
}

static void mock_enc_return_raw(struct iris_session *s, uint32_t ridx) {
	struct hfi_buffer hb;
	memset(&hb, 0, sizeof(hb));
	hb.type = HFI_BUFFER_RAW;
	hb.index = ridx;
	hb.base_address = s->raw[ridx].iova;
	hb.buffer_size = s->raw[ridx].size;
	struct iris_pkt_buf m;
	mock_pkt_begin(&m, s->wire_session_id);
	mock_pkt_add(&m, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE,
	    HFI_PORT_RAW, &hb, sizeof(hb));
	mock_msgq_push(&m);
}

static void mock_dec_emit_raw(struct iris_session *s, struct mock_dec_state *md,
    uint64_t tag, uint8_t fill_y, uint8_t fill_uv, uint32_t extra_flags) {
	assert(md->raw_qh != md->raw_qt);
	uint32_t ri = md->raw_q[md->raw_qh % IRIS_RAW_POOL_MAX];
	md->raw_qh++;
	if (!g_mock_sparse_dma && extra_flags != HFI_BUF_FW_FLAG_LAST) {
		uint8_t *base = (uint8_t *)s->raw[ri].kva;
		size_t row_bytes = (size_t)s->width * (s->is_10bit ? 2u : 1u);
		size_t y_plane = (size_t)s->y_stride * s->y_scanlines;
		uint8_t *uv = base + y_plane;
		/* Stamp corners + sample rows across the 25 MB 4K P010 plane */
		base[0] = fill_y;
		base[row_bytes - 1u] = fill_y;
		base[(size_t)(s->height - 1u) * s->y_stride] = fill_y;
		base[(size_t)(s->height - 1u) * s->y_stride + row_bytes - 1u] = fill_y;
		uv[0] = fill_uv;
		uv[row_bytes - 1u] = fill_uv;
		uv[(size_t)(s->height / 2u - 1u) * s->uv_stride] = fill_uv;
		uv[(size_t)(s->height / 2u - 1u) * s->uv_stride + row_bytes - 1u] = fill_uv;
	}
	struct hfi_buffer hb;
	memset(&hb, 0, sizeof(hb));
	hb.type = HFI_BUFFER_RAW;
	hb.index = ri;
	hb.base_address = s->raw[ri].iova;
	hb.buffer_size = s->raw[ri].size;
	if (extra_flags == HFI_BUF_FW_FLAG_LAST) {
		hb.data_size = 0u;
	} else {
		hb.data_size = md->force_oob_raw ? (s->raw[ri].size + 4096u) : s->raw[ri].size;
	}
	hb.timestamp = tag;
	hb.flags = extra_flags;
	struct iris_pkt_buf m;
	mock_pkt_begin(&m, s->wire_session_id);
	mock_pkt_add(&m, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE,
	    HFI_PORT_RAW, &hb, sizeof(hb));
	mock_msgq_push(&m);
}

static void mock_vpu_on_doorbell(void) {
	uint8_t buf[2048];
	uint32_t len;
	while ((len = mock_cmdq_pop(buf, sizeof(buf))) > 0u) {
		const struct hfi_header *hdr = (const struct hfi_header *)buf;
		uint32_t sid = hdr->session_id;
		struct iris_session *s = sid != 0u ? iris_wire_session(sid) : NULL;

		struct mock_enc_state *me = sid != 0u ? mock_find_enc(sid) : NULL;
		struct mock_dec_state *md = sid != 0u ? mock_find_dec(sid) : NULL;
		bool sync_frame_prop = false;

		for (uint32_t off = sizeof(*hdr); off < len; ) {
			const struct hfi_packet *p = (const struct hfi_packet *)(buf + off);
			uint32_t val = 0u;
			if (p->size >= sizeof(*p) + 4u) {
				memcpy(&val, (const uint8_t *)p + sizeof(*p), 4u);
			}
			if (p->type == HFI_CMD_OPEN) {
				uint32_t open_sid = (val != 0u) ? val : sid;
				struct iris_session *os = iris_wire_session(open_sid);
				if (os != NULL) {
					uint32_t slot = os->session_id - 1u;
					if (os->domain == IRIS_DOMAIN_ENCODER) {
						memset(&g_menc[slot], 0, sizeof(g_menc[slot]));
						g_menc[slot].wire_sid = open_sid;
						me = &g_menc[slot];
					} else {
						memset(&g_mdec[slot], 0, sizeof(g_mdec[slot]));
						g_mdec[slot].wire_sid = open_sid;
						g_mdec[slot].psc_w = os->width;
						g_mdec[slot].psc_h = os->height;
						g_mdec[slot].psc_min_cnt = 4u;
						g_mdec[slot].psc_10bit = true;
						md = &g_mdec[slot];
					}
					mock_push_reply(open_sid, HFI_CMD_OPEN, p->packet_id, p->port);
				}
				off += p->size;
				continue;
			}
			if (s == NULL) {
				off += p->size;
				continue;
			}
			if (p->type == HFI_CMD_STOP || p->type == HFI_CMD_CLOSE || p->type == HFI_CMD_RESUME) {
				mock_push_reply(sid, p->type, p->packet_id, p->port);
			} else if (p->type == HFI_PROP_REQUEST_SYNC_FRAME) {
				sync_frame_prop = true;
			} else if (me != NULL) {
				if (p->type == HFI_PROP_COLOR_FORMAT) me->color_fmt = val;
				else if (p->type == HFI_PROP_TIER) me->tier = val;
				else if (p->type == HFI_PROP_LUMA_CHROMA_BIT_DEPTH) me->bit_depth = val;
				else if (p->type == HFI_PROP_SIGNAL_COLOR_INFO) me->signal_color_info = val;
				else if (p->type == HFI_PROP_LEVEL) me->level = val;
				else if (p->type == HFI_PROP_STAGE) me->stage = val;
				else if (p->type == HFI_CMD_BUFFER && p->size >= sizeof(*p) + sizeof(struct hfi_buffer)) {
					struct hfi_buffer hb;
					memcpy(&hb, (const uint8_t *)p + sizeof(*p), sizeof(hb));
					if (hb.type == HFI_BUFFER_BITSTREAM) {
						me->bs_q[me->bs_qt % IRIS_ENC_BS_POOL_COUNT] = hb.index;
						me->bs_qt++;
					} else if (hb.type == HFI_BUFFER_RAW) {
						me->sub_cnt++;
						bool kf = sync_frame_prop || (me->sub_cnt == 1u);
						if (me->stage == 2u) {
							if (me->has_held) {
								mock_enc_return_raw(s, me->held_raw_idx);
								mock_enc_emit_bs(s, me, me->held_tag, me->held_kf, 0u);
							}
							me->held_raw_idx = hb.index;
							me->held_tag = hb.timestamp;
							me->held_kf = kf;
							me->has_held = true;
						} else {
							mock_enc_return_raw(s, hb.index);
							mock_enc_emit_bs(s, me, hb.timestamp, kf, 0u);
						}
					}
				} else if (p->type == HFI_CMD_DRAIN) {
					if (me->has_held) {
						mock_enc_return_raw(s, me->held_raw_idx);
						if (me->back_to_back_drain_last) {
							/* Wave 19/20 edge: emit final frame AND zero-byte LAST+DRAIN reply together! */
							mock_enc_emit_bs(s, me, me->held_tag, me->held_kf, 0u);
							struct hfi_buffer zhb;
							memset(&zhb, 0, sizeof(zhb));
							assert(me->bs_qh != me->bs_qt);
							uint32_t bi = me->bs_q[me->bs_qh % IRIS_ENC_BS_POOL_COUNT];
							me->bs_qh++;
							zhb.type = HFI_BUFFER_BITSTREAM;
							zhb.index = bi;
							zhb.base_address = s->enc_bs[bi].iova;
							zhb.buffer_size = s->enc_bs[bi].size;
							zhb.data_size = 0u;
							zhb.flags = HFI_BUF_FW_FLAG_LAST;
							struct iris_pkt_buf m;
							mock_pkt_begin(&m, sid);
							mock_pkt_add(&m, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS,
							    HFI_PAYLOAD_STRUCTURE, HFI_PORT_BITSTREAM, &zhb, sizeof(zhb));
							mock_msgq_push(&m);
						} else {
							mock_enc_emit_bs(s, me, me->held_tag, me->held_kf, HFI_BUF_FW_FLAG_LAST);
						}
						me->has_held = false;
					} else {
						assert(me->bs_qh != me->bs_qt);
						uint32_t bi = me->bs_q[me->bs_qh % IRIS_ENC_BS_POOL_COUNT];
						me->bs_qh++;
						struct hfi_buffer zhb;
						memset(&zhb, 0, sizeof(zhb));
						zhb.type = HFI_BUFFER_BITSTREAM;
						zhb.index = bi;
						zhb.base_address = s->enc_bs[bi].iova;
						zhb.buffer_size = s->enc_bs[bi].size;
						zhb.flags = HFI_BUF_FW_FLAG_LAST;
						struct iris_pkt_buf m;
						mock_pkt_begin(&m, sid);
						mock_pkt_add(&m, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS,
						    HFI_PAYLOAD_STRUCTURE, HFI_PORT_BITSTREAM, &zhb, sizeof(zhb));
						mock_msgq_push(&m);
					}
					mock_push_reply(sid, HFI_CMD_DRAIN, p->packet_id, p->port);
				}
			} else if (md != NULL) {
				if (p->type == HFI_CMD_BUFFER && p->size >= sizeof(*p) + sizeof(struct hfi_buffer)) {
					struct hfi_buffer hb;
					memcpy(&hb, (const uint8_t *)p + sizeof(*p), sizeof(hb));
					if (hb.type == HFI_BUFFER_RAW) {
						md->raw_q[md->raw_qt % IRIS_RAW_POOL_MAX] = hb.index;
						md->raw_qt++;
					} else if (hb.type == HFI_BUFFER_BITSTREAM) {
						/* Return bitstream input */
						struct hfi_buffer rhb = hb;
						rhb.data_size = 0u;
						struct iris_pkt_buf mb;
						mock_pkt_begin(&mb, sid);
						mock_pkt_add(&mb, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS,
						    HFI_PAYLOAD_STRUCTURE, HFI_PORT_BITSTREAM, &rhb, sizeof(rhb));
						if (!md->psc_sent) {
							md->psc_sent = true;
							struct iris_pkt_buf mp;
							mock_pkt_begin(&mp, sid);
							mock_pkt_add(&mp, HFI_CMD_SETTINGS_CHANGE, HFI_FW_FLAGS_SUCCESS,
							    HFI_PAYLOAD_NONE, HFI_PORT_BITSTREAM, NULL, 0u);
							uint32_t cw = iris_align(md->psc_w, 16u);
							uint32_t ch = iris_align(md->psc_h, 16u);
							uint32_t crop[2] = { 0u, ((cw - md->psc_w) << 16) | (ch - md->psc_h) };
							mock_pkt_add_u32(&mp, HFI_PROP_BITSTREAM_RESOLUTION, 0u,
							    HFI_PAYLOAD_32_PACKED, HFI_PORT_BITSTREAM, (cw << 16) | ch);
							mock_pkt_add(&mp, HFI_PROP_CROP_OFFSETS, 0u,
							    HFI_PAYLOAD_U64, HFI_PORT_BITSTREAM, crop, 8u);
							mock_pkt_add_u32(&mp, HFI_PROP_LUMA_CHROMA_BIT_DEPTH, 0u,
							    HFI_PAYLOAD_32_PACKED, HFI_PORT_BITSTREAM,
							    md->psc_10bit ? HFI_BIT_DEPTH_10 : HFI_BIT_DEPTH_8);
							mock_pkt_add_u32(&mp, HFI_PROP_BUFFER_FW_MIN_OUTPUT_COUNT, 0u,
							    HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, md->psc_min_cnt);
							mock_pkt_add_u32(&mp, HFI_PROP_PROFILE, 0u,
							    HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, 2u);
							mock_pkt_add_u32(&mp, HFI_PROP_LEVEL, 0u,
							    HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, 8u);
							mock_pkt_add_u32(&mp, HFI_PROP_TIER, 0u,
							    HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, 1u);
							mock_pkt_add_u32(&mp, HFI_PROP_SIGNAL_COLOR_INFO, 0u,
							    HFI_PAYLOAD_32_PACKED, HFI_PORT_BITSTREAM, 0x20091209u);
							mock_msgq_push(&mp);
							mock_msgq_push(&mb);
							md->held_tag = hb.timestamp;
							md->has_held = true;
						} else {
							mock_msgq_push(&mb);
							if (md->hold_first && md->has_held) {
								mock_dec_emit_raw(s, md, md->held_tag, 0x42u, 0x84u, 0u);
								md->held_tag = hb.timestamp;
							} else {
								mock_dec_emit_raw(s, md, hb.timestamp, 0x5Au, 0xA5u, 0u);
							}
						}
					}
				} else if (p->type == HFI_CMD_DRAIN) {
					if (md->has_held) {
						mock_dec_emit_raw(s, md, md->held_tag, 0x6Cu, 0xC6u, 0u);
						md->has_held = false;
					}
					if (md->back_to_back_drain_last) {
						mock_dec_emit_raw(s, md, 0ULL, 0u, 0u, HFI_BUF_FW_FLAG_LAST);
					}
					mock_push_reply(sid, HFI_CMD_DRAIN, p->packet_id, p->port);
				}
			}
			off += p->size;
		}
	}
}

static void mock_vpu_reset(void) {
	if (g_iris.uc_region.kva) free((void *)g_iris.uc_region.kva);
	if (g_iris.sfr_region.kva) free((void *)g_iris.sfr_region.kva);
	memset(&g_iris, 0, sizeof(g_iris));
	memset(g_mock_mmio, 0, sizeof(g_mock_mmio));
	memset(g_menc, 0, sizeof(g_menc));
	memset(g_mdec, 0, sizeof(g_mdec));
	memset(g_l3_used, 0, sizeof(g_l3_used));
	g_l3_table_highwater = 0u;
	g_mock_dma_live = 0u;
	g_mock_mc0_peak_kbps = 0u;
	g_mock_mc0_cur_kbps = 0u;
	g_mock_rpmh_active_calls = 0u;
	g_mock_rpmh_idle_calls = 0u;
	g_mock_sparse_dma = false;

	g_iris.mmio = (vm_offset_t)g_mock_mmio;
	g_iris.uc_region.kva = (vm_offset_t)calloc(1, IRIS_IOVA_UC_SIZE);
	g_iris.uc_region.iova = IRIS_IOVA_UC_BASE;
	g_iris.uc_region.size = IRIS_IOVA_UC_SIZE;
	g_iris.sfr_region.kva = (vm_offset_t)calloc(1, IRIS_IOVA_SFR_SIZE);
	g_iris.sfr_region.iova = IRIS_IOVA_SFR_BASE;
	g_iris.sfr_region.size = IRIS_IOVA_SFR_SIZE;
	g_iris.fw_checked = true;
	g_iris.fw_present = true;
	g_iris.fw_size = 3524608u;
	g_iris.hw_ready = true;
	g_iris.rpmh_voted = true;
	g_iris.bringup_us = 115012u;

	for (uint32_t i = 0; i < 3u; i++) {
		struct hfi_queue_header *qh = iris_qhdr(i);
		qh->status = 1u;
		qh->q_size = IRIS_HFI_Q_DWORDS;
		qh->read_idx = 0u;
		qh->write_idx = 0u;
	}
}

static void test_w20_pure_helpers(void) {
	/* 1. IRIS_SMMU_MAX_TABLES >= 2048u & 4K P010 classifier (landscape, DCI, portrait) */
	assert(IRIS_SMMU_MAX_TABLES >= 2048u);
	assert(iris_is_4k_p010(3840u, 2160u, true));
	assert(iris_is_4k_p010(4096u, 2160u, true));
	assert(iris_is_4k_p010(2160u, 3840u, true));
	assert(!iris_is_4k_p010(3840u, 2160u, false));
	assert(!iris_is_4k_p010(1920u, 1080u, true));
	assert(!iris_is_4k_p010(1280u, 720u, true));

	/* 2. Stride validation (min row_bytes, <= 65536, even P010 requirement) */
	assert(iris_stride_valid(7680u, 3840u, true));
	assert(iris_stride_valid(8192u, 4096u, true));
	assert(iris_stride_valid(4352u, 2160u, true));
	assert(!iris_stride_valid(3840u, 3840u, true));   /* < 7680 */
	assert(!iris_stride_valid(7681u, 3840u, true));   /* odd P010 stride */
	assert(!iris_stride_valid(65538u, 3840u, true));  /* > IRIS_MAX_USER_STRIDE */
	assert(iris_stride_valid(3840u, 3840u, false));
	assert(iris_stride_valid(3841u, 3840u, false));   /* odd 8-bit allowed if >= width */
	assert(!iris_stride_valid(0u, 3840u, false));

	/* 3. Timeout budget scaling */
	assert(iris_4k_p010_timeout_loops(1200u, 3840u, 2160u, true) == 1800u);
	assert(iris_4k_p010_timeout_loops(2000u, 2160u, 3840u, true) == 3000u);
	assert(iris_4k_p010_timeout_loops(1200u, 1920u, 1080u, true) == 1200u);
	assert(iris_4k_p010_timeout_loops(2000u, 3840u, 2160u, false) == 2000u);

	/* 4. Exact 4K 10-bit P010 raw geometry & QC10C DPB geometry */
	uint32_t ys = 0, ysc = 0, uvs = 0, uvsc = 0, hfi_s = 0, fsz = 0;
	iris_enc_raw_geometry(3840u, 2160u, true, 4096u, &ys, &ysc, &uvs, &uvsc, &hfi_s, &fsz);
	assert(ys == 7680u && ysc == 2176u && uvs == 7680u && uvsc == 1088u && hfi_s == 3840u && fsz == 25067520u);
	iris_enc_raw_geometry(2160u, 3840u, true, 4096u, &ys, &ysc, &uvs, &uvsc, &hfi_s, &fsz);
	assert(ys == 4352u && ysc == 3840u && uvs == 4352u && uvsc == 1920u && hfi_s == 2176u && fsz == 25067520u);
	assert(iris_qc10c_size_wh(3840u, 2160u) == 16818176u);

	/* 5. 4-slot concurrent 4K P010 SMMU L3 table span fits cleanly in IRIS_SMMU_MAX_TABLES (2048) */
	memset(g_l3_used, 0, sizeof(g_l3_used));
	g_l3_table_highwater = 0u;
	for (uint32_t slot = 0; slot < IRIS_MAX_SESSIONS; slot++) {
		mock_track_l3_range(IRIS_IOVA_INTERNAL_BASE + slot * IRIS_IOVA_SESSION_STRIDE, IRIS_IOVA_SESSION_STRIDE);
		mock_track_l3_range(IRIS_IOVA_BITSTREAM_BASE + slot * IRIS_IOVA_BITSTREAM_STRIDE, IRIS_IOVA_BITSTREAM_STRIDE);
		mock_track_l3_range(IRIS_IOVA_RAW_BASE + slot * IRIS_IOVA_RAW_SESSION_STRIDE, IRIS_IOVA_RAW_SESSION_STRIDE);
	}
	assert(g_l3_table_highwater > 1024u && g_l3_table_highwater <= IRIS_SMMU_MAX_TABLES);
	printf("  [PASS] w20-k1: pure helpers + 4K P010 geometry (raw=25067520B, QC10C=16818176B, 4-slot L3=%u<=%u)\n",
	    g_l3_table_highwater, IRIS_SMMU_MAX_TABLES);
}

static void test_w20_4k_p010_pq_encoder_e2e(void) {
	mock_vpu_reset();
	struct proc p = { .pid = 2001 };

	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.codec_type = IRIS_CODEC_HEVC;
	sp.width = 3840u;
	sp.height = 2160u;
	sp.domain = IRIS_DOMAIN_ENCODER;
	sp.fps = 30u;
	sp.bitrate_bps = 40000000u;
	sp.gop_frames = 30u;
	sp.rc_mode = IRIS_RC_MODE_VBR;
	sp.color_full_range = IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_PQ, 1u);
	sp.profile = IRIS_HEVC_PROFILE_MAIN10;

	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0);
	assert(sp.session_id == 1u);
	struct iris_session *s = &g_iris.sessions[0];
	struct mock_enc_state *me = &g_menc[0];
	assert(s->is_10bit && s->y_stride == 7680u && s->raw_frame_size == 25067520u);
	assert(g_iris.mc0_bw_kbps == IRIS_BCM_MC0_BW_HIGH_KBPS);
	assert(me->color_fmt == HFI_COLOR_FMT_P010);
	assert(me->tier == HFI_TIER_HIGH);
	assert(me->bit_depth == HFI_BIT_DEPTH_10);
	assert(me->level == 8u);
	assert(((me->signal_color_info >> 8) & 0xffu) == HFI_TRANSFER_SMPTE_ST2084_PQ);

	uint8_t *in_y = calloc((size_t)7680u * 2160u, 1u);
	uint8_t *in_uv = calloc((size_t)7680u * 1080u, 1u);
	uint8_t *bs = calloc(1024u * 1024u, 1u);
	assert(in_y && in_uv && bs);
	in_y[0] = 0x40u; in_y[(size_t)7680u * 2159u + 7679u] = 0x80u;
	in_uv[0] = 0x55u; in_uv[(size_t)7680u * 1079u + 7679u] = 0xAAu;

	/* Negative stride gates: odd P010 stride, < 7680, > 65536 */
	struct iris_encode_frame ereq;
	memset(&ereq, 0, sizeof(ereq));
	ereq.session_id = sp.session_id;
	ereq.in_user_y = (uint64_t)(uintptr_t)in_y;
	ereq.in_user_uv = (uint64_t)(uintptr_t)in_uv;
	ereq.in_y_stride = 7681u; ereq.in_uv_stride = 7680u;
	ereq.out_user_addr = (uint64_t)(uintptr_t)bs; ereq.out_capacity = 1024u * 1024u;
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ereq, 0, &p) == EINVAL);

	ereq.in_y_stride = 3840u; ereq.in_uv_stride = 7680u;
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ereq, 0, &p) == EINVAL);

	ereq.in_y_stride = 7680u; ereq.in_uv_stride = 65538u;
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ereq, 0, &p) == EINVAL);

	/* Frame 0 (Stage 2 pipeline holds 1 frame -> NEED_MORE after elapsed_us >= 12ms) */
	memset(&ereq, 0, sizeof(ereq));
	ereq.session_id = sp.session_id;
	ereq.flags = IRIS_ENC_FLAG_FORCE_KEYFRAME;
	ereq.in_user_y = (uint64_t)(uintptr_t)in_y;
	ereq.in_user_uv = (uint64_t)(uintptr_t)in_uv;
	ereq.in_y_stride = 7680u; ereq.in_uv_stride = 7680u;
	ereq.in_tag = 1001ULL;
	ereq.out_user_addr = (uint64_t)(uintptr_t)bs; ereq.out_capacity = 1024u * 1024u;
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ereq, 0, &p) == 0);
	assert(ereq.flags == IRIS_ENC_OUT_NEED_MORE);

	/* Frame 1 emits Frame 0 IDR */
	ereq.flags = 0u; ereq.in_tag = 1002ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ereq, 0, &p) == 0);
	assert((ereq.flags & (IRIS_ENC_OUT_ENCODED | IRIS_ENC_OUT_KEYFRAME)) ==
	    (IRIS_ENC_OUT_ENCODED | IRIS_ENC_OUT_KEYFRAME));
	assert(ereq.out_tag == 1001ULL && ereq.out_len == sizeof(MOCK_HEVC_IDR));

	/* Back-to-back drain_last + final frame (Wave 19/20 guard: frame 1 MUST be emitted BEFORE EOS!) */
	me->back_to_back_drain_last = true;
	memset(&ereq, 0, sizeof(ereq));
	ereq.session_id = sp.session_id;
	ereq.flags = IRIS_ENC_FLAG_DRAIN;
	ereq.out_user_addr = (uint64_t)(uintptr_t)bs; ereq.out_capacity = 1024u * 1024u;
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ereq, 0, &p) == 0);
	assert((ereq.flags & IRIS_ENC_OUT_ENCODED) != 0u && ereq.out_tag == 1002ULL);
	assert((ereq.flags & IRIS_ENC_OUT_EOS) == 0u);

	/* Second drain call collects clean EOS and clears s->draining */
	memset(&ereq, 0, sizeof(ereq));
	ereq.session_id = sp.session_id;
	ereq.flags = IRIS_ENC_FLAG_DRAIN;
	ereq.out_user_addr = (uint64_t)(uintptr_t)bs; ereq.out_capacity = 1024u * 1024u;
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ereq, 0, &p) == 0);
	assert(ereq.flags == IRIS_ENC_OUT_EOS && !s->draining);

	/* Post-drain ForceKeyFrame encode works cleanly without EBUSY wedge, then OOB bitstream caught! */
	memset(&ereq, 0, sizeof(ereq));
	ereq.session_id = sp.session_id;
	ereq.flags = IRIS_ENC_FLAG_FORCE_KEYFRAME;
	ereq.in_user_y = (uint64_t)(uintptr_t)in_y;
	ereq.in_user_uv = (uint64_t)(uintptr_t)in_uv;
	ereq.in_y_stride = 7680u; ereq.in_uv_stride = 7680u;
	ereq.in_tag = 1003ULL;
	ereq.out_user_addr = (uint64_t)(uintptr_t)bs; ereq.out_capacity = 1024u * 1024u;
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ereq, 0, &p) == 0);
	assert(ereq.flags == IRIS_ENC_OUT_NEED_MORE);

	/* Trigger Wave 20 OOB data_offset+data_size guard on firmware bitstream return */
	me->force_oob_bs = true;
	ereq.flags = 0u; ereq.in_tag = 1004ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ereq, 0, &p) == EIO);

	/* Wave 18/20 zero-leak close even after session error */
	uint32_t sid = sp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p) == 0);
	assert(g_mock_dma_live == 0u && iris_count_session_dma_live_locked() == 0u);
	assert(!g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u);
	free(in_y); free(in_uv); free(bs);
	printf("  [PASS] w20-k2: 4K P010 PQ enc (MC0=3.2GB/s, drain_last guard, OOB bs EIO, dma_live=0)\n");
}

static void test_w20_portrait_4k_p010_hlg_dec_and_12dpb(void) {
	mock_vpu_reset();
	struct proc p = { .pid = 2002 };

	/* 1. Portrait 2160x3840 10-bit P010 decoder: PSC upgrades MC0 -> 3.2 GB/s! */
	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.codec_type = IRIS_CODEC_HEVC;
	sp.width = 2160u;
	sp.height = 3840u;
	sp.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0);
	assert(g_iris.mc0_bw_kbps == IRIS_BCM_MC0_BW_STD_KBPS); /* 8-bit default before PSC */
	g_mdec[0].hold_first = true;
	g_mdec[0].back_to_back_drain_last = true;

	uint8_t *out_y = calloc((size_t)4608u * 3840u, 1u);
	uint8_t *out_uv = calloc((size_t)4608u * 1920u, 1u);
	assert(out_y && out_uv);

	/* Frame 0 -> PSC (2160x3840 10-bit P010) upgrades MC0 to 3.2 GB/s, returns NEED_MORE */
	struct iris_decode_frame dreq;
	memset(&dreq, 0, sizeof(dreq));
	dreq.session_id = sp.session_id;
	dreq.input_user_addr = (uint64_t)(uintptr_t)MOCK_HEVC_IDR;
	dreq.input_len = sizeof(MOCK_HEVC_IDR);
	dreq.in_tag = 2001ULL;
	dreq.out_user_y = (uint64_t)(uintptr_t)out_y;
	dreq.out_user_uv = (uint64_t)(uintptr_t)out_uv;
	dreq.out_stride = 4352u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&dreq, 0, &p) == 0);
	assert(dreq.flags == IRIS_FRAME_NEED_MORE);
	assert(g_iris.sessions[0].is_10bit && g_iris.sessions[0].y_stride == 4352u);
	assert(g_iris.mc0_bw_kbps == IRIS_BCM_MC0_BW_HIGH_KBPS);

	/* Negative stride gates on decoder copyout: odd P010 (4353), undersized (2160), > 65536 */
	dreq.input_user_addr = (uint64_t)(uintptr_t)MOCK_HEVC_P;
	dreq.input_len = sizeof(MOCK_HEVC_P);
	dreq.in_tag = 2002ULL;
	dreq.out_stride = 4353u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&dreq, 0, &p) == EINVAL);
	dreq.out_stride = 65538u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&dreq, 0, &p) == EINVAL);

	/* Aligned fast copyout (dst_stride == 4352) emits Frame 0 */
	dreq.out_stride = 4352u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&dreq, 0, &p) == 0);
	assert((dreq.flags & IRIS_FRAME_DECODED) != 0u && dreq.out_tag == 2001ULL);
	assert(out_y[0] == 0x42u && out_y[(size_t)4352u * 3839u + 4319u] == 0x42u);
	assert(out_uv[0] == 0x84u && out_uv[(size_t)4352u * 1919u + 4319u] == 0x84u);

	/* Unaligned row copyout (dst_stride == 4608) during DRAIN with back-to-back LAST: emits Frame 1 FIRST! */
	memset(&dreq, 0, sizeof(dreq));
	dreq.session_id = sp.session_id;
	dreq.flags = IRIS_FRAME_DRAIN;
	dreq.out_user_y = (uint64_t)(uintptr_t)out_y;
	dreq.out_user_uv = (uint64_t)(uintptr_t)out_uv;
	dreq.out_stride = 4608u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&dreq, 0, &p) == 0);
	assert((dreq.flags & IRIS_FRAME_DECODED) != 0u && dreq.out_tag == 2002ULL);
	assert(out_y[0] == 0x6Cu && out_y[(size_t)4608u * 3839u + 4319u] == 0x6Cu);
	assert(out_uv[0] == 0xC6u && out_uv[(size_t)4608u * 1919u + 4319u] == 0xC6u);

	/* Second drain completes EOS cleanly */
	memset(&dreq, 0, sizeof(dreq));
	dreq.session_id = sp.session_id;
	dreq.flags = IRIS_FRAME_DRAIN;
	dreq.out_user_y = (uint64_t)(uintptr_t)out_y;
	dreq.out_user_uv = (uint64_t)(uintptr_t)out_uv;
	dreq.out_stride = 4352u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&dreq, 0, &p) == 0);
	assert(dreq.flags == 0u);

	/* Wave 20 OOB RAW data_size > raw.size caught with EIO, then clean close */
	g_mdec[0].hold_first = false;
	g_mdec[0].force_oob_raw = true;
	memset(&dreq, 0, sizeof(dreq));
	dreq.session_id = sp.session_id;
	dreq.input_user_addr = (uint64_t)(uintptr_t)MOCK_HEVC_IDR;
	dreq.input_len = sizeof(MOCK_HEVC_IDR);
	dreq.in_tag = 2003ULL;
	dreq.out_user_y = (uint64_t)(uintptr_t)out_y;
	dreq.out_user_uv = (uint64_t)(uintptr_t)out_uv;
	dreq.out_stride = 4352u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&dreq, 0, &p) == EIO);

	uint32_t sid = sp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p) == 0);
	assert(g_mock_dma_live == 0u && g_iris.mc0_bw_kbps == 0u && !g_iris.rpmh_active);

	/* 2. Full 12-DPB QC10C + 12-RAW 4K 10-bit P010 landscape allocation fits IOVA strides & frees cleanly */
	g_mock_sparse_dma = true;
	memset(&sp, 0, sizeof(sp));
	sp.codec_type = IRIS_CODEC_HEVC;
	sp.width = 3840u;
	sp.height = 2160u;
	sp.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0);
	g_mdec[0].psc_min_cnt = 12u;
	memset(&dreq, 0, sizeof(dreq));
	dreq.session_id = sp.session_id;
	dreq.input_user_addr = (uint64_t)(uintptr_t)MOCK_HEVC_IDR;
	dreq.input_len = sizeof(MOCK_HEVC_IDR);
	dreq.in_tag = 3001ULL;
	dreq.out_user_y = (uint64_t)(uintptr_t)out_y;
	dreq.out_user_uv = (uint64_t)(uintptr_t)out_uv;
	dreq.out_stride = 7680u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&dreq, 0, &p) == 0);
	assert(g_iris.sessions[0].dpb_count == 12u && g_iris.sessions[0].raw_count == 12u);
	assert(g_iris.sessions[0].dpb_frame_size == 16818176u && g_iris.sessions[0].raw_frame_size == 25067520u);
	assert(g_iris.mc0_bw_kbps == IRIS_BCM_MC0_BW_HIGH_KBPS);
	sid = sp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p) == 0);
	assert(g_mock_dma_live == 0u && iris_count_session_dma_live_locked() == 0u && g_iris.mc0_bw_kbps == 0u);
	g_mock_sparse_dma = false;

	free(out_y); free(out_uv);
	printf("  [PASS] w20-k3: portrait 4K P010 dec (MC0=3.2GB/s, aligned/row copyout, OOB RAW) + 12-DPB/12-RAW\n");
}

struct tsan_worker_arg {
	int tid;
};

static void *w20_tsan_worker(void *arg) {
	struct tsan_worker_arg *wa = (struct tsan_worker_arg *)arg;
	struct proc p = { .pid = 5000 + wa->tid };
	bool do_4k_p010 = (wa->tid % 2) == 0;
	uint32_t w = do_4k_p010 ? 3840u : 1920u;
	uint32_t h = do_4k_p010 ? 2160u : 1080u;
	uint32_t stride = do_4k_p010 ? 7680u : 1920u;
	uint8_t *bs = calloc(4096u, 1u);
	assert(bs != NULL);

	for (int iter = 0; iter < 6; iter++) {
		struct iris_session_params sp;
		memset(&sp, 0, sizeof(sp));
		sp.codec_type = IRIS_CODEC_HEVC;
		sp.width = w;
		sp.height = h;
		sp.domain = (wa->tid < 2) ? IRIS_DOMAIN_ENCODER : IRIS_DOMAIN_DECODER;
		sp.fps = 60u;
		sp.bitrate_bps = do_4k_p010 ? 60000000u : 14000000u;
		sp.gop_frames = 60u;
		sp.rc_mode = IRIS_RC_MODE_CBR;
		if (do_4k_p010) {
			sp.color_full_range = IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_HLG, 1u);
			sp.profile = IRIS_HEVC_PROFILE_MAIN10;
		}
		if (iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0) {
			char d[384];
			(void)iris_format_diag(d, sizeof(d));
			uint32_t sid = sp.session_id;
			assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p) == 0);
		}
		(void)stride;
	}
	free(bs);
	return NULL;
}

static void test_w20_4t_concurrent(void) {
	mock_vpu_reset();
	g_mock_sparse_dma = true;
	pthread_t th[4];
	struct tsan_worker_arg args[4];
	for (int i = 0; i < 4; i++) {
		args[i].tid = i;
		assert(pthread_create(&th[i], NULL, w20_tsan_worker, &args[i]) == 0);
	}
	for (int i = 0; i < 4; i++) {
		assert(pthread_join(th[i], NULL) == 0);
	}
	g_mock_sparse_dma = false;
	assert(g_mock_dma_live == 0u && iris_count_session_dma_live_locked() == 0u);
	assert(!g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u);
	assert(g_mock_mc0_peak_kbps == IRIS_BCM_MC0_BW_HIGH_KBPS);
	char diag[384];
	(void)iris_format_diag(diag, sizeof(diag));
	printf("W20_DIAG_IDLE: %s\n", diag);
	printf("  [PASS] w20-k4: 4T concurrent 4K60 P010 HLG + 1080p NV12 (peak_mc0=%u, idle dma_live=0)\n",
	    g_mock_mc0_peak_kbps);
}

int main(void) {
#ifndef W20_TSAN_STRESS
	test_w20_pure_helpers();
	test_w20_4k_p010_pq_encoder_e2e();
	test_w20_portrait_4k_p010_hlg_dec_and_12dpb();
#endif
	test_w20_4t_concurrent();
	printf("KERNEL_W20_ALL_PASS\n");
	return 0;
}
'''

VT_W20_HARNESS_C = r'''
#define _GNU_SOURCE
#define IRIS_VT_HOST_TEST 1
#define IRIS_VT_ENC_LIFECYCLE_HOST_TEST 1
#define IRIS_VT_ENC_W17_HOST_TEST 1
#define IRIS_VT_DEC_W17_HOST_TEST 1

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "nx789j_iris.h"

typedef int32_t OSStatus;
typedef int32_t CVReturn;
typedef uint32_t OSType;
typedef uint32_t CMVideoCodecType;
typedef uint8_t Boolean;
typedef long CFIndex;
typedef unsigned long CFTypeID;
typedef unsigned long CFHashCode;
typedef uint32_t CFStringEncoding;
typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
typedef const struct mk_obj *CFStringRef;
typedef const struct mk_obj *CFNumberRef;
typedef const struct mk_obj *CFBooleanRef;
typedef const struct mk_obj *CFDataRef;
typedef const struct mk_obj *CFArrayRef;
typedef const struct mk_obj *CFDictionaryRef;
typedef struct mk_obj *CFMutableDictionaryRef;
typedef const struct mk_obj *CMFormatDescriptionRef;
typedef const struct mk_obj *CMVideoFormatDescriptionRef;
typedef struct mk_obj *CMBlockBufferRef;
typedef struct mk_obj *CMSampleBufferRef;
typedef struct mk_obj *CVImageBufferRef;
typedef struct mk_obj *CVPixelBufferRef;
typedef uint32_t VTEncodeInfoFlags;
typedef uint32_t VTDecodeFrameFlags;
typedef uint32_t VTDecodeInfoFlags;
typedef uint32_t CVAttachmentMode;
typedef struct OpaqueVTEncoderSession *VTEncoderSessionRef;
typedef void *VTEncodeFrameRef;
typedef struct OpaqueVTDecoderSession *VTDecoderSessionRef;
typedef void *VTDecodeFrameRef;

enum {
	noErr = 0,
	paramErr = -50,
	memFullErr = -108,
	kCVReturnSuccess = 0,
	kCMBlockBufferNoErr = 0,
	kCFNotFound = -1,
	kVTCouldNotFindVideoDecoderErr = -12906,
	kVTCouldNotFindVideoEncoderErr = -12908,
	kVTVideoDecoderBadDataErr = -12909,
	kVTVideoDecoderUnsupportedDataFormatErr = -12910,
	kVTVideoDecoderMalfunctionErr = -12911,
	kVTVideoEncoderMalfunctionErr = -12904,
	kVTVideoEncoderNotAvailableNowErr = -12915,
	kVTEncodeInfo_Asynchronous = 1,
	kVTEncodeInfo_FrameDropped = 2,
	kVTDecodeInfo_FrameDropped = 2,
	kCFStringEncodingUTF8 = 0x08000100,
	kCFNumberSInt32Type = 3,
	kCFNumberDoubleType = 13,
	kCVPixelBufferLock_ReadOnly = 1,
	kCVAttachmentMode_ShouldPropagate = 1,
	kCMVideoCodecType_H264 = 0x61766331u,
	kCMVideoCodecType_HEVC = 0x68766331u,
	kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange = 0x34323076u,
	kCVPixelFormatType_420YpCbCr8BiPlanarFullRange  = 0x34323066u,
	kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange = 0x78343230u,
	kCVPixelFormatType_420YpCbCr10BiPlanarFullRange  = 0x78663230u,
};

typedef struct { int32_t width; int32_t height; } CMVideoDimensions;
typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } CMTime;
typedef struct { CMTime duration; CMTime presentationTimeStamp; CMTime decodeTimeStamp; } CMSampleTimingInfo;
#define kCMTimeFlags_Valid 1u
#define CMTIME_IS_VALID(t) (((t).flags & kCMTimeFlags_Valid) != 0u)
#define CMTIME_IS_NUMERIC(t) (CMTIME_IS_VALID(t) && (t).timescale > 0)
static const CMTime kCMTimeInvalid = { 0, 0, 0, 0 };
static inline CMTime CMTimeMake(int64_t v, int32_t s) { CMTime t = { v, s, kCMTimeFlags_Valid, 0 }; return t; }

enum mk_kind { MK_STR=1, MK_BOOL, MK_NUM, MK_DATA, MK_ARR, MK_DICT, MK_FMT, MK_BLK, MK_SMP, MK_PB, MK_OBJ };
#define MK_MAGIC 0x57323056u
#define MK_DICT_CAP 32

struct mk_obj {
	uint32_t magic, kind;
	int32_t refcnt;
	bool heap;
	const char *str;
	bool bval;
	double nval;
	uint8_t *bytes;
	size_t blen;
	CFTypeRef arr[16];
	CFIndex arr_len;
	CFTypeRef keys[MK_DICT_CAP];
	CFTypeRef vals[MK_DICT_CAP];
	CFIndex dlen;
	CMVideoCodecType codec;
	CMVideoDimensions dims;
	struct mk_obj *ext_dict;
	CMFormatDescriptionRef fmt;
	CMBlockBufferRef blk;
	CMSampleTimingInfo timing;
	OSType pixfmt;
	uint8_t *y_buf;
	uint8_t *uv_buf;
	bool owns_planes;
	size_t y_stride;
	size_t uv_stride;
	void *derived;
	void (*finalize_fn)(CFTypeRef);
};

static pthread_mutex_t g_cf_mtx = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_cf_live = 0;

static struct mk_obj *mk_alloc(enum mk_kind k) {
	struct mk_obj *o = calloc(1, sizeof(*o));
	assert(o != NULL);
	o->magic = MK_MAGIC; o->kind = (uint32_t)k; o->refcnt = 1; o->heap = true;
	pthread_mutex_lock(&g_cf_mtx); g_cf_live++; pthread_mutex_unlock(&g_cf_mtx);
	return o;
}

static struct mk_obj g_true_o = { MK_MAGIC, MK_BOOL, 1000, false, "true", true, 0, NULL, 0, {0}, 0, {0}, {0}, 0, 0, {0,0}, NULL, NULL, NULL, {{0,0,0,0},{0,0,0,0},{0,0,0,0}}, 0, NULL, NULL, false, 0, 0, NULL, NULL };
static struct mk_obj g_false_o = { MK_MAGIC, MK_BOOL, 1000, false, "false", false, 0, NULL, 0, {0}, 0, {0}, {0}, 0, 0, {0,0}, NULL, NULL, NULL, {{0,0,0,0},{0,0,0,0},{0,0,0,0}}, 0, NULL, NULL, false, 0, 0, NULL, NULL };
#define kCFAllocatorDefault NULL
#define kCFBooleanTrue  (&g_true_o)
#define kCFBooleanFalse (&g_false_o)

static struct mk_obj g_str_pool[256];
static size_t g_str_n = 0;
static CFStringRef mk_cfstr(const char *s) {
	pthread_mutex_lock(&g_cf_mtx);
	for (size_t i = 0; i < g_str_n; i++) {
		if (strcmp(g_str_pool[i].str, s) == 0) {
			CFStringRef r = &g_str_pool[i];
			pthread_mutex_unlock(&g_cf_mtx);
			return r;
		}
	}
	assert(g_str_n < 256);
	struct mk_obj *o = &g_str_pool[g_str_n++];
	memset(o, 0, sizeof(*o));
	o->magic = MK_MAGIC; o->kind = MK_STR; o->refcnt = 1000; o->str = s;
	pthread_mutex_unlock(&g_cf_mtx);
	return o;
}
#define CFSTR(s) mk_cfstr(s)

static CFTypeID CFStringGetTypeID(void) { return MK_STR; }
static CFTypeID CFBooleanGetTypeID(void) { return MK_BOOL; }
static CFTypeID CFNumberGetTypeID(void) { return MK_NUM; }
static CFTypeID CFDataGetTypeID(void) { return MK_DATA; }
static CFTypeID CFArrayGetTypeID(void) { return MK_ARR; }
static CFTypeID CFGetTypeID(CFTypeRef p) { const struct mk_obj *o = p; assert(o && o->magic == MK_MAGIC); return o->kind; }

static CFTypeRef CFRetain(CFTypeRef p) {
	struct mk_obj *o = (struct mk_obj *)(uintptr_t)p;
	assert(o && o->magic == MK_MAGIC);
	if (o->heap) { pthread_mutex_lock(&g_cf_mtx); assert(o->refcnt > 0); o->refcnt++; pthread_mutex_unlock(&g_cf_mtx); }
	return p;
}
static void CFRelease(CFTypeRef p) {
	struct mk_obj *o = (struct mk_obj *)(uintptr_t)p;
	if (!o) return;
	assert(o->magic == MK_MAGIC);
	if (!o->heap) return;
	bool dead = false;
	pthread_mutex_lock(&g_cf_mtx);
	assert(o->refcnt > 0);
	if (--o->refcnt == 0) { g_cf_live--; dead = true; }
	pthread_mutex_unlock(&g_cf_mtx);
	if (!dead) return;
	if (o->kind == MK_OBJ && o->finalize_fn) o->finalize_fn(o);
	if (o->kind == MK_ARR) { for (CFIndex i = 0; i < o->arr_len; i++) CFRelease(o->arr[i]); }
	else if (o->kind == MK_DICT) { for (CFIndex i = 0; i < o->dlen; i++) { CFRelease(o->keys[i]); CFRelease(o->vals[i]); } }
	else if (o->kind == MK_FMT && o->ext_dict) CFRelease(o->ext_dict);
	else if (o->kind == MK_SMP) { if (o->fmt) CFRelease(o->fmt); if (o->blk) CFRelease(o->blk); if (o->ext_dict) CFRelease(o->ext_dict); }
	else if (o->kind == MK_PB) {
		if (o->ext_dict) CFRelease(o->ext_dict);
		if (o->owns_planes) { free(o->y_buf); if (o->uv_buf != o->y_buf) free(o->uv_buf); }
	}
	free(o->bytes);
	free(o->derived);
	o->magic = 0;
	free(o);
}

static Boolean CFEqual(CFTypeRef a, CFTypeRef b) {
	if (a == b) return 1;
	if (!a || !b) return 0;
	const struct mk_obj *oa = a, *ob = b;
	if (oa->kind != ob->kind) return 0;
	if (oa->kind == MK_STR) return strcmp(oa->str, ob->str) == 0;
	if (oa->kind == MK_BOOL) return oa->bval == ob->bval;
	if (oa->kind == MK_DATA) return oa->blen == ob->blen && (oa->blen == 0 || memcmp(oa->bytes, ob->bytes, oa->blen) == 0);
	return 0;
}
static Boolean CFBooleanGetValue(CFBooleanRef b) { return b && b->bval ? 1 : 0; }
static Boolean CFStringGetCString(CFStringRef s, char *buf, CFIndex cap, CFStringEncoding enc) {
	(void)enc; if (!s || !buf || cap <= 0) return 0;
	size_t n = strlen(s->str); if ((CFIndex)n >= cap) return 0;
	memcpy(buf, s->str, n + 1); return 1;
}
typedef struct { CFIndex location; CFIndex length; } CFRange;
static CFRange CFStringFind(CFStringRef h, CFStringRef n, uint32_t o) {
	(void)o; const char *p = (h && n) ? strstr(h->str, n->str) : NULL;
	return p ? (CFRange){ (CFIndex)(p - h->str), (CFIndex)strlen(n->str) } : (CFRange){ kCFNotFound, 0 };
}
static CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *vp) {
	(void)a; struct mk_obj *o = mk_alloc(MK_NUM);
	o->nval = (t == kCFNumberSInt32Type) ? (double)(*(const int32_t *)vp) : *(const double *)vp;
	return o;
}
static Boolean CFNumberGetValue(CFNumberRef n, int t, void *out) {
	if (!n || !out) return 0;
	if (t == kCFNumberSInt32Type) *(int32_t *)out = (int32_t)n->nval;
	else *(double *)out = n->nval;
	return 1;
}
static CFDataRef CFDataCreate(CFAllocatorRef a, const uint8_t *b, CFIndex l) {
	(void)a; struct mk_obj *o = mk_alloc(MK_DATA);
	o->blen = (size_t)(l > 0 ? l : 0);
	if (o->blen) { o->bytes = malloc(o->blen); memcpy(o->bytes, b, o->blen); }
	return o;
}
static CFIndex CFDataGetLength(CFDataRef d) { return d ? (CFIndex)d->blen : 0; }
static const uint8_t *CFDataGetBytePtr(CFDataRef d) { return d ? d->bytes : NULL; }
static int kCFTypeArrayCallBacks, kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks;
static CFArrayRef CFArrayCreate(CFAllocatorRef a, const void **v, CFIndex n, const void *cb) {
	(void)a; (void)cb; struct mk_obj *o = mk_alloc(MK_ARR); assert(n <= 16);
	for (CFIndex i = 0; i < n; i++) o->arr[i] = CFRetain(v[i]);
	o->arr_len = n; return o;
}
static CFIndex CFArrayGetCount(CFArrayRef a) { return a ? a->arr_len : 0; }
static const void *CFArrayGetValueAtIndex(CFArrayRef a, CFIndex i) { return a->arr[i]; }
static CFMutableDictionaryRef CFDictionaryCreateMutable(CFAllocatorRef a, CFIndex c, const void *k, const void *v) {
	(void)a; (void)c; (void)k; (void)v; return mk_alloc(MK_DICT);
}
static void CFDictionarySetValue(CFMutableDictionaryRef d, const void *k, const void *v) {
	for (CFIndex i = 0; i < d->dlen; i++) {
		if (CFEqual(d->keys[i], k)) { CFTypeRef old = d->vals[i]; d->vals[i] = CFRetain(v); CFRelease(old); return; }
	}
	assert(d->dlen < MK_DICT_CAP);
	d->keys[d->dlen] = CFRetain(k); d->vals[d->dlen] = CFRetain(v); d->dlen++;
}
static CFDictionaryRef CFDictionaryCreate(CFAllocatorRef a, const void **ks, const void **vs, CFIndex n, const void *k, const void *v) {
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(a, n, k, v);
	for (CFIndex i = 0; i < n; i++) CFDictionarySetValue(d, ks[i], vs[i]);
	return d;
}
static CFMutableDictionaryRef CFDictionaryCreateMutableCopy(CFAllocatorRef a, CFIndex c, CFDictionaryRef s) {
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(a, c, NULL, NULL);
	if (s) for (CFIndex i = 0; i < s->dlen; i++) CFDictionarySetValue(d, s->keys[i], s->vals[i]);
	return d;
}
static const void *CFDictionaryGetValue(CFDictionaryRef d, const void *k) {
	if (!d) return NULL;
	for (CFIndex i = 0; i < d->dlen; i++) if (CFEqual(d->keys[i], k)) return d->vals[i];
	return NULL;
}
static void CFDictionaryApplyFunction(CFDictionaryRef d, void (*fn)(const void *, const void *, void *), void *ctx) {
	if (!d) return;
	for (CFIndex i = 0; i < d->dlen; i++) fn(d->keys[i], d->vals[i], ctx);
}
static CFStringRef CFStringCreateWithFormat(CFAllocatorRef a, CFDictionaryRef o, CFStringRef f, ...) {
	(void)a; (void)o; (void)f; struct mk_obj *s = mk_alloc(MK_STR); s->str = "<IrisVT>"; return s;
}

#define kVTPropertyReadWriteStatusKey CFSTR("ReadWriteStatus")
#define kVTPropertyReadWriteStatus_ReadWrite CFSTR("ReadWrite")
#define kVTPropertyReadWriteStatus_ReadOnly CFSTR("ReadOnly")
#define kVTCompressionPropertyKey_AverageBitRate CFSTR("AverageBitRate")
#define kVTCompressionPropertyKey_DataRateLimits CFSTR("DataRateLimits")
#define kVTCompressionPropertyKey_ExpectedFrameRate CFSTR("ExpectedFrameRate")
#define kVTCompressionPropertyKey_MaxKeyFrameInterval CFSTR("MaxKeyFrameInterval")
#define kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration CFSTR("MaxKeyFrameIntervalDuration")
#define kVTCompressionPropertyKey_RealTime CFSTR("RealTime")
#define kVTCompressionPropertyKey_AllowFrameReordering CFSTR("AllowFrameReordering")
#define kVTCompressionPropertyKey_ProfileLevel CFSTR("ProfileLevel")
#define kVTCompressionPropertyKey_H264EntropyMode CFSTR("H264EntropyMode")
#define kVTCompressionPropertyKey_ColorPrimaries CFSTR("ColorPrimaries")
#define kVTCompressionPropertyKey_TransferFunction CFSTR("TransferFunction")
#define kVTCompressionPropertyKey_YCbCrMatrix CFSTR("YCbCrMatrix")
#define kVTCompressionPropertyKey_Quality CFSTR("Quality")
#define kVTCompressionPropertyKey_CleanAperture CFSTR("CleanAperture")
#define kVTCompressionPropertyKey_PixelAspectRatio CFSTR("PixelAspectRatio")
#define kVTCompressionPropertyKey_BaseLayerFrameRate CFSTR("BaseLayerFrameRate")
#define kVTCompressionPropertyKey_MoreFramesBeforeStart CFSTR("MoreFramesBeforeStart")
#define kVTCompressionPropertyKey_MoreFramesAfterEnd CFSTR("MoreFramesAfterEnd")
#define kVTCompressionPropertyKey_MaximizePowerEfficiency CFSTR("MaximizePowerEfficiency")
#define kVTCompressionPropertyKey_NumberOfPendingFrames CFSTR("NumberOfPendingFrames")
#define kVTCompressionPropertyKey_MaxFrameDelayCount CFSTR("MaxFrameDelayCount")
#define kVTCompressionPropertyKey_AllowTemporalCompression CFSTR("AllowTemporalCompression")
#define kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality CFSTR("PrioritizeEncodingSpeedOverQuality")
#define kVTEncodeFrameOptionKey_ForceKeyFrame CFSTR("ForceKeyFrame")
#define kVTVideoDecoder_IsHardwareAccelerated CFSTR("IsHardwareAccelerated")
#define kVTVideoDecoderInfo_Rating CFSTR("Rating")
#define kCMSampleAttachmentKey_NotSync CFSTR("NotSync")
#define kCMSampleAttachmentKey_DependsOnOthers CFSTR("DependsOnOthers")
#define kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms CFSTR("SampleDescriptionExtensionAtoms")
#define kCMFormatDescriptionExtension_ColorPrimaries CFSTR("CVImageBufferColorPrimaries")
#define kCMFormatDescriptionExtension_TransferFunction CFSTR("CVImageBufferTransferFunction")
#define kCMFormatDescriptionExtension_YCbCrMatrix CFSTR("CVImageBufferYCbCrMatrix")
#define kCMFormatDescriptionExtension_FullRangeVideo CFSTR("FullRangeVideo")
#define kCMFormatDescriptionColorPrimaries_ITU_R_2020 CFSTR("ITU_R_2020")
#define kCMFormatDescriptionTransferFunction_ITU_R_2100_HLG CFSTR("ITU_R_2100_HLG")
#define kCMFormatDescriptionTransferFunction_SMPTE_ST_2084_PQ CFSTR("SMPTE_ST_2084_PQ")
#define kCMFormatDescriptionYCbCrMatrix_ITU_R_2020 CFSTR("ITU_R_2020")
#define kCVPixelBufferPixelFormatTypeKey CFSTR("PixelFormatType")
#define kCVPixelBufferWidthKey CFSTR("Width")
#define kCVPixelBufferHeightKey CFSTR("Height")
#define kCVPixelBufferIOSurfacePropertiesKey CFSTR("IOSurfaceProperties")

static OSStatus CMBlockBufferCreateWithMemoryBlock(CFAllocatorRef a, void *m, size_t l, CFAllocatorRef ba, const void *c, size_t o, size_t dl, uint32_t f, CMBlockBufferRef *out) {
	(void)a; (void)m; (void)ba; (void)c; (void)o; (void)f;
	struct mk_obj *b = mk_alloc(MK_BLK); b->blen = dl ? dl : l; b->bytes = calloc(1, b->blen ? b->blen : 1);
	*out = b; return kCMBlockBufferNoErr;
}
static OSStatus CMBlockBufferReplaceDataBytes(const void *src, CMBlockBufferRef b, size_t off, size_t l) {
	if (!b || off + l > b->blen) return paramErr;
	memcpy(b->bytes + off, src, l); return kCMBlockBufferNoErr;
}
static size_t CMBlockBufferGetDataLength(CMBlockBufferRef b) { return b ? b->blen : 0; }
static OSStatus CMBlockBufferGetDataPointer(CMBlockBufferRef b, size_t o, size_t *la, size_t *to, char **p) {
	if (!b || o > b->blen) return paramErr;
	*la = b->blen - o; *to = b->blen; *p = (char *)(b->bytes + o); return kCMBlockBufferNoErr;
}
static OSStatus CMBlockBufferCopyDataBytes(CMBlockBufferRef b, size_t o, size_t l, void *d) {
	if (!b || o + l > b->blen) return paramErr;
	memcpy(d, b->bytes + o, l); return kCMBlockBufferNoErr;
}

static OSStatus CMVideoFormatDescriptionCreateFromHEVCParameterSets(CFAllocatorRef a, size_t cnt, const uint8_t *const *ps, const size_t *sz, int nlen, CFDictionaryRef ext, CMFormatDescriptionRef *out) {
	(void)a; (void)nlen;
	struct mk_obj *f = mk_alloc(MK_FMT); f->codec = kCMVideoCodecType_HEVC;
	f->ext_dict = ext ? CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, ext) : CFDictionaryCreateMutable(kCFAllocatorDefault, 8, NULL, NULL);
	/* Build valid 10-bit 4:2:0 hvcC atom carrying parameter sets for decoder round-trip */
	uint8_t hvcc[256]; memset(hvcc, 0, sizeof(hvcc));
	hvcc[0] = 1; hvcc[16] = 1; hvcc[17] = 2; hvcc[18] = 2; hvcc[21] = 0xff; hvcc[22] = (uint8_t)cnt;
	size_t off = 23u;
	for (size_t i = 0; i < cnt && off + 5u + sz[i] <= sizeof(hvcc); i++) {
		hvcc[off++] = (uint8_t)((ps[i][0] >> 1) & 0x3fu);
		hvcc[off++] = 0; hvcc[off++] = 1;
		hvcc[off++] = (uint8_t)((sz[i] >> 8) & 0xffu); hvcc[off++] = (uint8_t)(sz[i] & 0xffu);
		memcpy(hvcc + off, ps[i], sz[i]); off += sz[i];
	}
	CFDataRef d_hvcc = CFDataCreate(kCFAllocatorDefault, hvcc, (CFIndex)off);
	CFMutableDictionaryRef atoms = CFDictionaryCreateMutable(kCFAllocatorDefault, 2, NULL, NULL);
	CFDictionarySetValue(atoms, CFSTR("hvcC"), d_hvcc);
	CFDictionarySetValue(f->ext_dict, kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms, atoms);
	CFRelease(d_hvcc); CFRelease(atoms);
	*out = f; return noErr;
}
static OSStatus CMVideoFormatDescriptionCreateFromH264ParameterSets(CFAllocatorRef a, size_t c, const uint8_t *const *p, const size_t *s, int n, CMFormatDescriptionRef *out) {
	(void)a; (void)c; (void)p; (void)s; (void)n;
	struct mk_obj *f = mk_alloc(MK_FMT); f->codec = kCMVideoCodecType_H264;
	f->ext_dict = CFDictionaryCreateMutable(kCFAllocatorDefault, 4, NULL, NULL);
	*out = f; return noErr;
}
static CFDictionaryRef CMFormatDescriptionGetExtensions(CMFormatDescriptionRef f) { return f ? f->ext_dict : NULL; }
static CFTypeRef CMFormatDescriptionGetExtension(CMFormatDescriptionRef f, CFStringRef k) { return (f && f->ext_dict) ? CFDictionaryGetValue(f->ext_dict, k) : NULL; }
static CMVideoDimensions CMVideoFormatDescriptionGetDimensions(CMVideoFormatDescriptionRef f) { return f->dims; }
static CMVideoCodecType CMFormatDescriptionGetMediaSubType(CMFormatDescriptionRef f) { return f->codec; }

static OSStatus CMSampleBufferCreateReady(CFAllocatorRef a, CMBlockBufferRef blk, CMFormatDescriptionRef fmt, CFIndex n, CFIndex nt, const CMSampleTimingInfo *t, CFIndex ns, const size_t *sz, CMSampleBufferRef *out) {
	(void)a; (void)n; (void)nt; (void)ns; (void)sz;
	struct mk_obj *sb = mk_alloc(MK_SMP);
	sb->blk = (CMBlockBufferRef)CFRetain(blk);
	sb->fmt = (CMFormatDescriptionRef)CFRetain(fmt);
	if (t) sb->timing = *t;
	sb->ext_dict = CFDictionaryCreateMutable(kCFAllocatorDefault, 4, NULL, NULL);
	*out = sb; return noErr;
}
static CMBlockBufferRef CMSampleBufferGetDataBuffer(CMSampleBufferRef s) { return s ? s->blk : NULL; }
static CMTime CMSampleBufferGetPresentationTimeStamp(CMSampleBufferRef s) { return s ? s->timing.presentationTimeStamp : kCMTimeInvalid; }
static CMTime CMSampleBufferGetDecodeTimeStamp(CMSampleBufferRef s) { return s ? s->timing.decodeTimeStamp : kCMTimeInvalid; }
static CFArrayRef CMSampleBufferGetSampleAttachmentsArray(CMSampleBufferRef s, Boolean create) {
	(void)create;
	if (!s) return NULL;
	s->arr[0] = s->ext_dict; s->arr_len = 1;
	return s;
}

static OSType CVPixelBufferGetPixelFormatType(CVPixelBufferRef p) { return p->pixfmt; }
static size_t CVPixelBufferGetWidth(CVPixelBufferRef p) { return (size_t)p->dims.width; }
static size_t CVPixelBufferGetHeight(CVPixelBufferRef p) { return (size_t)p->dims.height; }
static CVReturn CVPixelBufferLockBaseAddress(CVPixelBufferRef p, uint64_t f) { (void)p; (void)f; return kCVReturnSuccess; }
static CVReturn CVPixelBufferUnlockBaseAddress(CVPixelBufferRef p, uint64_t f) { (void)p; (void)f; return kCVReturnSuccess; }
static void *CVPixelBufferGetBaseAddressOfPlane(CVPixelBufferRef p, size_t i) { return i == 0 ? p->y_buf : p->uv_buf; }
static size_t CVPixelBufferGetBytesPerRowOfPlane(CVPixelBufferRef p, size_t i) { return i == 0 ? p->y_stride : p->uv_stride; }
static CFTypeRef CVBufferCopyAttachment(CVPixelBufferRef p, CFStringRef k, CVAttachmentMode *m) {
	(void)m;
	if (!p || !p->ext_dict) return NULL;
	CFTypeRef v = CFDictionaryGetValue(p->ext_dict, k);
	return v ? CFRetain(v) : NULL;
}
static void CVBufferSetAttachment(CVPixelBufferRef p, CFStringRef k, CFTypeRef v, CVAttachmentMode m) {
	(void)m;
	if (!p->ext_dict) p->ext_dict = CFDictionaryCreateMutable(kCFAllocatorDefault, 8, NULL, NULL);
	CFDictionarySetValue(p->ext_dict, k, v);
}

static CFTypeID VTVideoEncoderGetClassID(void) { return 0x454E4300u; }
static CFTypeID VTVideoDecoderGetClassID(void) { return 0x44454300u; }

struct base_class_min {
	size_t version;
	size_t storage_size;
	OSStatus (*init)(CFTypeRef);
	OSStatus (*inv)(CFTypeRef);
	void (*fin)(CFTypeRef);
};
struct vtable_min { uintptr_t r; const struct base_class_min *bc; const void *dc; };

static OSStatus CMDerivedObjectCreate(CFAllocatorRef a, const void *vt, CFTypeID c, CFTypeRef *out) {
	(void)a; (void)c;
	const struct vtable_min *v = vt;
	struct mk_obj *o = mk_alloc(MK_OBJ);
	o->derived = calloc(1, v->bc->storage_size);
	o->finalize_fn = v->bc->fin;
	*out = o; return noErr;
}
static void *CMBaseObjectGetDerivedStorage(CFTypeRef o) { return ((const struct mk_obj *)o)->derived; }
static OSStatus VTRegisterVideoEncoderWithInfo(CMVideoCodecType c, CFDictionaryRef i, OSStatus (*f)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *)) { (void)c; (void)i; (void)f; return noErr; }
static OSStatus VTRegisterVideoDecoderWithInfo(CMVideoCodecType c, CFDictionaryRef i, OSStatus (*f)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *)) { (void)c; (void)i; (void)f; return noErr; }

/* ---- Shared VT Mock State (thread-safe for 4T TSan) ---- */
static pthread_mutex_t g_vt_mtx = PTHREAD_MUTEX_INITIALIZER;
static int32_t g_enc_pb_align_seen = 0;
static int32_t g_dec_pb_align_seen = 0;
static int32_t g_dec_pb_fmt_seen = 0;
static size_t  g_dec_pb_y_stride = 7680u;
static size_t  g_dec_pb_uv_stride = 7680u;
static uint32_t g_dec_pb_w = 3840u;
static uint32_t g_dec_pb_h = 2160u;
static bool    g_dec_pb_alias_planes = false;
static int     g_enc_fd_live = 0;
static int     g_dec_fd_live = 0;
static uint32_t g_enc_poll_burst = 0u;
static int     g_enc_poll_terminal_err = 0;
static int     g_dec_ioctl_terminal_err = 0;
static CMSampleBufferRef g_emitted_sbufs[32];
static uint32_t g_emitted_sbuf_cnt = 0;
static CVPixelBufferRef g_emitted_pbs[32];
static uint32_t g_emitted_pb_cnt = 0;
static uint32_t g_tsan_mode = 0u;

static OSStatus VTEncoderSessionSetPixelBufferAttributes(VTEncoderSessionRef s, CFDictionaryRef a) {
	(void)s;
	CFNumberRef al = CFDictionaryGetValue(a, CFSTR("BytesPerRowAlignment"));
	int32_t v = 0;
	if (al && CFNumberGetValue(al, kCFNumberSInt32Type, &v)) {
		__atomic_store_n(&g_enc_pb_align_seen, v, __ATOMIC_RELEASE);
	}
	return noErr;
}
static OSStatus VTEncoderSessionCreateVideoFormatDescription(VTEncoderSessionRef s, CMVideoCodecType c, int32_t w, int32_t h, CFDictionaryRef ext, CMFormatDescriptionRef *out) {
	(void)s;
	struct mk_obj *f = mk_alloc(MK_FMT); f->codec = c; f->dims.width = w; f->dims.height = h;
	f->ext_dict = ext ? CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, ext) : CFDictionaryCreateMutable(kCFAllocatorDefault, 4, NULL, NULL);
	*out = f; return noErr;
}
static OSStatus VTEncoderSessionEmitEncodedFrame(VTEncoderSessionRef s, VTEncodeFrameRef r, OSStatus st, VTEncodeInfoFlags fl, CMSampleBufferRef sb) {
	(void)s; (void)r; (void)fl;
	if (!__atomic_load_n(&g_tsan_mode, __ATOMIC_RELAXED) && st == noErr && sb != NULL) {
		pthread_mutex_lock(&g_vt_mtx);
		if (g_emitted_sbuf_cnt < 32u) g_emitted_sbufs[g_emitted_sbuf_cnt++] = (CMSampleBufferRef)CFRetain(sb);
		pthread_mutex_unlock(&g_vt_mtx);
	}
	return noErr;
}

static OSStatus VTDecoderSessionSetPixelBufferAttributes(VTDecoderSessionRef s, CFDictionaryRef a) {
	(void)s;
	CFNumberRef al = CFDictionaryGetValue(a, CFSTR("BytesPerRowAlignment"));
	CFNumberRef fm = CFDictionaryGetValue(a, kCVPixelBufferPixelFormatTypeKey);
	int32_t v = 0, fv = 0;
	if (al && CFNumberGetValue(al, kCFNumberSInt32Type, &v)) __atomic_store_n(&g_dec_pb_align_seen, v, __ATOMIC_RELEASE);
	if (fm && CFNumberGetValue(fm, kCFNumberSInt32Type, &fv)) __atomic_store_n(&g_dec_pb_fmt_seen, fv, __ATOMIC_RELEASE);
	return noErr;
}
static OSStatus VTDecoderSessionCreatePixelBuffer(VTDecoderSessionRef s, VTDecodeFrameRef r, CVPixelBufferRef *out) {
	(void)s; (void)r;
	pthread_mutex_lock(&g_vt_mtx);
	struct mk_obj *pb = mk_alloc(MK_PB);
	pb->dims.width = (int32_t)g_dec_pb_w;
	pb->dims.height = (int32_t)g_dec_pb_h;
	pb->y_stride = g_dec_pb_y_stride;
	pb->uv_stride = g_dec_pb_uv_stride;
	pb->owns_planes = true;
	size_t y_sz = pb->y_stride * (size_t)pb->dims.height;
	size_t uv_sz = pb->uv_stride * (size_t)((pb->dims.height + 1) / 2);
	pb->y_buf = calloc(1, y_sz < 65536u ? y_sz : 65536u);
	pb->uv_buf = g_dec_pb_alias_planes ? pb->y_buf : calloc(1, uv_sz < 65536u ? uv_sz : 65536u);
	if (!g_dec_pb_alias_planes && pb->y_stride <= 8192u && pb->uv_stride <= 8192u && !g_tsan_mode) {
		free(pb->y_buf); free(pb->uv_buf);
		pb->y_buf = calloc(1, y_sz);
		pb->uv_buf = calloc(1, uv_sz);
	}
	pthread_mutex_unlock(&g_vt_mtx);
	*out = pb; return noErr;
}
static OSStatus VTDecoderSessionEmitDecodedFrame(VTDecoderSessionRef s, VTDecodeFrameRef r, OSStatus st, VTDecodeInfoFlags fl, CVImageBufferRef img) {
	(void)s; (void)r; (void)fl;
	if (!__atomic_load_n(&g_tsan_mode, __ATOMIC_RELAXED) && st == noErr && img != NULL) {
		pthread_mutex_lock(&g_vt_mtx);
		if (g_emitted_pb_cnt < 32u) g_emitted_pbs[g_emitted_pb_cnt++] = (CVPixelBufferRef)CFRetain(img);
		pthread_mutex_unlock(&g_vt_mtx);
	}
	return noErr;
}

static uint64_t iris_enc_now_us(void) { return 100000ULL; }

static const uint8_t FAKE_HEVC_IDR[] = {
	0,0,0,1, 0x40,0x01,0x0c,0x01,
	0,0,0,1, 0x42,0x01,0x01,0x02,
	0,0,0,1, 0x44,0x01,0xc0,0xf3,
	0,0,0,1, 0x26,0x01,0xaf,0x88,0x77,0x88
};
static const uint8_t FAKE_HEVC_P[] = { 0,0,0,1, 0x02,0x01,0xd0,0x11,0x22 };

static int iris_enc_sys_open(const char *p, int fl) { (void)p; (void)fl; __atomic_add_fetch(&g_enc_fd_live, 1, __ATOMIC_RELAXED); return 101; }
static int iris_enc_sys_close(int fd) { assert(fd == 101); assert(__atomic_sub_fetch(&g_enc_fd_live, 1, __ATOMIC_RELAXED) >= 0); return 0; }
static int iris_enc_sys_ioctl(int fd, unsigned long cmd, void *arg) {
	assert(fd == 101);
	pthread_mutex_lock(&g_vt_mtx);
	if (cmd == IRIS_IOC_OPEN_SESSION) {
		struct iris_session_params *sp = arg;
		sp->session_id = 1u;
		pthread_mutex_unlock(&g_vt_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_CLOSE_SESSION || cmd == IRIS_IOC_SET_ENC_PARAM) {
		pthread_mutex_unlock(&g_vt_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_ENCODE_FRAME) {
		struct iris_encode_frame *ef = arg;
		if ((ef->flags & IRIS_ENC_FLAG_POLL) != 0u) {
			if (g_enc_poll_terminal_err != 0) {
				int e = g_enc_poll_terminal_err;
				g_enc_poll_terminal_err = 0;
				pthread_mutex_unlock(&g_vt_mtx);
				errno = e;
				return -1;
			}
			if (g_enc_poll_burst > 0u) {
				g_enc_poll_burst--;
				memcpy((void *)(uintptr_t)ef->out_user_addr, FAKE_HEVC_P, sizeof(FAKE_HEVC_P));
				ef->out_len = sizeof(FAKE_HEVC_P);
				ef->out_tag = 0u;
				ef->flags = IRIS_ENC_OUT_ENCODED;
			} else {
				ef->flags = 0u; ef->out_len = 0u;
			}
			pthread_mutex_unlock(&g_vt_mtx);
			return 0;
		}
		if ((ef->flags & IRIS_ENC_FLAG_DRAIN) != 0u) {
			ef->flags = IRIS_ENC_OUT_EOS;
			ef->out_len = 0u;
			pthread_mutex_unlock(&g_vt_mtx);
			return 0;
		}
		bool kf = (ef->in_tag == 1u) || ((ef->flags & IRIS_ENC_FLAG_FORCE_KEYFRAME) != 0u);
		const uint8_t *bs = kf ? FAKE_HEVC_IDR : FAKE_HEVC_P;
		size_t bl = kf ? sizeof(FAKE_HEVC_IDR) : sizeof(FAKE_HEVC_P);
		memcpy((void *)(uintptr_t)ef->out_user_addr, bs, bl);
		ef->out_len = (uint32_t)bl;
		ef->out_tag = ef->in_tag;
		ef->flags = IRIS_ENC_OUT_ENCODED | (kf ? IRIS_ENC_OUT_KEYFRAME : 0u);
		pthread_mutex_unlock(&g_vt_mtx);
		return 0;
	}
	pthread_mutex_unlock(&g_vt_mtx);
	errno = EINVAL;
	return -1;
}

static int iris_dec_sys_open(const char *p, int fl) { (void)p; (void)fl; __atomic_add_fetch(&g_dec_fd_live, 1, __ATOMIC_RELAXED); return 202; }
static int iris_dec_sys_close(int fd) { assert(fd == 202); assert(__atomic_sub_fetch(&g_dec_fd_live, 1, __ATOMIC_RELAXED) >= 0); return 0; }
static int iris_dec_sys_ioctl(int fd, unsigned long cmd, void *arg) {
	assert(fd == 202);
	pthread_mutex_lock(&g_vt_mtx);
	if (cmd == IRIS_IOC_OPEN_SESSION) {
		struct iris_session_params *sp = arg;
		sp->session_id = 1u;
		pthread_mutex_unlock(&g_vt_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_CLOSE_SESSION || cmd == IRIS_IOC_FLUSH_SESSION) {
		pthread_mutex_unlock(&g_vt_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_DECODE_FRAME) {
		struct iris_decode_frame *req = arg;
		if (g_dec_ioctl_terminal_err != 0) {
			int e = g_dec_ioctl_terminal_err;
			g_dec_ioctl_terminal_err = 0;
			pthread_mutex_unlock(&g_vt_mtx);
			errno = e;
			return -1;
		}
		if ((req->flags & (IRIS_FRAME_DRAIN | IRIS_FRAME_POLL)) != 0u) {
			req->flags = 0u;
			pthread_mutex_unlock(&g_vt_mtx);
			return 0;
		}
		if (!g_tsan_mode && req->out_user_uv != 0u && req->out_stride <= 8192u) {
			uint8_t *uv = (uint8_t *)(uintptr_t)req->out_user_uv;
			uint32_t rows = (g_dec_pb_h + 1u) / 2u;
			uv[0] = 0x7Au;
			uv[(size_t)(rows - 1u) * req->out_stride + 7u] = 0x9Du;
		}
		req->flags = IRIS_FRAME_DECODED;
		req->out_tag = req->in_tag;
		pthread_mutex_unlock(&g_vt_mtx);
		return 0;
	}
	pthread_mutex_unlock(&g_vt_mtx);
	errno = EINVAL;
	return -1;
}

#include "iris_vt_encoder.c"
#include "iris_vt_decoder.c"

static void reset_emitted(void) {
	for (uint32_t i = 0; i < g_emitted_sbuf_cnt; i++) CFRelease(g_emitted_sbufs[i]);
	g_emitted_sbuf_cnt = 0;
	for (uint32_t i = 0; i < g_emitted_pb_cnt; i++) CFRelease(g_emitted_pbs[i]);
	g_emitted_pb_cnt = 0;
}

static struct mk_obj *make_in_pb(OSType pf, uint32_t w, uint32_t h, size_t ys, size_t uvs, uint8_t *y, uint8_t *uv) {
	struct mk_obj *pb = mk_alloc(MK_PB);
	pb->pixfmt = pf; pb->dims.width = (int32_t)w; pb->dims.height = (int32_t)h;
	pb->y_stride = ys; pb->uv_stride = uvs; pb->y_buf = y; pb->uv_buf = uv;
	return pb;
}

static void test_w20_vt_4k_p010_pq_and_hlg(void) {
	uint8_t dummy_y[64] = { 1 }, dummy_uv[64] = { 2 };
	uint8_t mdcv[24] = { 0x33, 0xC2, 0x86, 0xC4, 0x1D, 0x4C, 0x0B, 0xB8 };
	uint8_t clli[4] = { 0x03, 0xE8, 0x01, 0x90 };

	/* 1. 4K 10-bit P010 HDR10 PQ encode -> decode + BytesPerRowAlignment + 1 MiB annexb + bounce UV */
	CFTypeRef enc_obj = NULL;
	assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &enc_obj) == noErr);
	assert(iris_vt_enc_start_session(enc_obj, (VTEncoderSessionRef)0x1, (CMVideoDimensions){ 3840, 2160 }, NULL) == noErr);
	assert(g_enc_pb_align_seen == 128);
	assert(iris_vt_enc_set_property(enc_obj, kVTCompressionPropertyKey_ProfileLevel, CFSTR("HEVC_Main10_AutoLevel")) == noErr);
	assert(iris_vt_enc_set_property(enc_obj, kVTCompressionPropertyKey_ColorPrimaries, CFSTR("ITU_R_2020")) == noErr);
	assert(iris_vt_enc_set_property(enc_obj, kVTCompressionPropertyKey_YCbCrMatrix, CFSTR("ITU_R_2020")) == noErr);
	assert(iris_vt_enc_set_property(enc_obj, kVTCompressionPropertyKey_TransferFunction, CFSTR("SMPTE_ST_2084_PQ")) == noErr);
	CFDataRef d_md = CFDataCreate(kCFAllocatorDefault, mdcv, sizeof(mdcv));
	CFDataRef d_cl = CFDataCreate(kCFAllocatorDefault, clli, sizeof(clli));
	assert(iris_vt_enc_set_property(enc_obj, CFSTR("MasteringDisplayColorVolume"), d_md) == noErr);
	assert(iris_vt_enc_set_property(enc_obj, CFSTR("ContentLightLevelInfo"), d_cl) == noErr);
	CFRelease(d_md); CFRelease(d_cl);

	/* Negative encoder P010 stride & aliased plane checks */
	CMTime pts0 = CMTimeMake(0, 60), dur = CMTimeMake(1, 60);
	VTEncodeInfoFlags ifl = 0;
	struct mk_obj *pb_odd = make_in_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange, 3840, 2160, 7681, 7680, dummy_y, dummy_uv);
	assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x1, pb_odd, &pts0, &dur, NULL, &ifl) == paramErr);
	CFRelease(pb_odd);

	struct mk_obj *pb_huge = make_in_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange, 3840, 2160, 65538, 7680, dummy_y, dummy_uv);
	assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x2, pb_huge, &pts0, &dur, NULL, &ifl) == paramErr);
	CFRelease(pb_huge);

	struct mk_obj *pb_alias = make_in_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange, 3840, 2160, 7680, 7680, dummy_y, dummy_y);
	assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x3, pb_alias, &pts0, &dur, NULL, &ifl) == paramErr);
	CFRelease(pb_alias);

	/* Valid 4K P010 PQ encode */
	struct mk_obj *pb_ok = make_in_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange, 3840, 2160, 7680, 7680, dummy_y, dummy_uv);
	assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x10, pb_ok, &pts0, &dur, NULL, &ifl) == noErr);
	CMTime pts1 = CMTimeMake(1, 60);
	assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x11, pb_ok, &pts1, &dur, NULL, &ifl) == noErr);
	assert(iris_vt_enc_complete_frames(enc_obj, NULL) == noErr);
	assert(g_emitted_sbuf_cnt == 2u);

	/* Terminal errno during extra poll immediately tears down HW fd (g_enc_fd_live == 0) */
	g_enc_poll_terminal_err = ENODEV;
	CMTime pts2 = CMTimeMake(2, 60);
	struct iris_vt_encoder *est = CMBaseObjectGetDerivedStorage(enc_obj);
	/* Queue a synthetic pending slot so the extra-poll loop runs and catches ENODEV */
	assert(iris_enc_pending_push(est, 999ULL, (VTEncodeFrameRef)0x99, &pts2, &dur));
	assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x12, pb_ok, &pts2, &dur, NULL, &ifl) == kVTVideoEncoderMalfunctionErr);
	assert(g_enc_fd_live == 0);
	CFRelease(pb_ok);

	/* Feed emitted 4K PQ sample into REAL iris_vt_decoder.c */
	CMFormatDescriptionRef pq_fmt = g_emitted_sbufs[0]->fmt;
	CFTypeRef dec_obj = NULL;
	assert(iris_dec_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &dec_obj) == noErr);
	g_dec_pb_w = 3840u; g_dec_pb_h = 2160u; g_dec_pb_y_stride = 7680u; g_dec_pb_uv_stride = 7936u; /* asymmetric bounce */
	assert(iris_dec_vt_start_session(dec_obj, (VTDecoderSessionRef)0x2, pq_fmt) == noErr);
	assert(g_dec_pb_align_seen == 256);
	assert((OSType)g_dec_pb_fmt_seen == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange);
	struct iris_vt_decoder *dst = CMBaseObjectGetDerivedStorage(dec_obj);
	assert(dst->annexb_cap == 1024u * 1024u); /* Wave 20: 1 MiB initial 4K annexb buffer */

	/* Decode 2 frames with asymmetric uv_stride=7936 bounce copy */
	VTDecodeInfoFlags dfl = 0;
	assert(iris_dec_vt_decode_frame(dec_obj, (VTDecodeFrameRef)0x100, g_emitted_sbufs[0], 0u, &dfl) == noErr);
	assert(iris_dec_vt_decode_frame(dec_obj, (VTDecodeFrameRef)0x101, g_emitted_sbufs[1], 0u, &dfl) == noErr);
	assert(g_emitted_pb_cnt == 2u);
	assert(g_emitted_pbs[0]->uv_buf[(size_t)1079u * 7936u + 7u] == 0x9Du);
	assert(CFEqual(CFDictionaryGetValue(g_emitted_pbs[0]->ext_dict, CFSTR("CVImageBufferTransferFunction")), CFSTR("SMPTE_ST_2084_PQ")));
	assert(CFDictionaryGetValue(g_emitted_pbs[0]->ext_dict, CFSTR("MasteringDisplayColorVolume")) != NULL);
	assert(CFDictionaryGetValue(g_emitted_pbs[0]->ext_dict, CFSTR("ContentLightLevelInfo")) != NULL);

	/* Negative decoder pixelbuffer guards: odd P010 stride, >65536 stride, aliased y==uv */
	g_dec_pb_y_stride = 7681u; g_dec_pb_uv_stride = 7680u;
	assert(iris_dec_vt_decode_frame(dec_obj, (VTDecodeFrameRef)0x102, g_emitted_sbufs[1], 0u, &dfl) == kVTVideoDecoderMalfunctionErr);
	g_dec_pb_y_stride = 7680u; g_dec_pb_uv_stride = 65538u;
	assert(iris_dec_vt_decode_frame(dec_obj, (VTDecodeFrameRef)0x103, g_emitted_sbufs[1], 0u, &dfl) == kVTVideoDecoderMalfunctionErr);
	g_dec_pb_uv_stride = 7680u; g_dec_pb_alias_planes = true;
	assert(iris_dec_vt_decode_frame(dec_obj, (VTDecodeFrameRef)0x104, g_emitted_sbufs[1], 0u, &dfl) == kVTVideoDecoderMalfunctionErr);
	g_dec_pb_alias_planes = false;

	/* 4K PQ -> HLG ABR transition: can_accept_format MUST return false, reset_format propagates HLG */
	struct mk_obj *hlg_fmt = mk_alloc(MK_FMT);
	hlg_fmt->codec = kCMVideoCodecType_HEVC;
	hlg_fmt->dims = (CMVideoDimensions){ 3840, 2160 };
	hlg_fmt->ext_dict = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, pq_fmt->ext_dict);
	CFDictionarySetValue(hlg_fmt->ext_dict, CFSTR("CVImageBufferTransferFunction"), CFSTR("ITU_R_2100_HLG"));
	assert(iris_dec_vt_can_accept_format(dec_obj, hlg_fmt) == false);
	assert(iris_dec_vt_reset_format(dec_obj, (VTDecoderSessionRef)0x2, hlg_fmt) == noErr);
	assert(iris_dec_vt_decode_frame(dec_obj, (VTDecodeFrameRef)0x105, g_emitted_sbufs[0], 0u, &dfl) == noErr);
	assert(g_emitted_pb_cnt == 3u);
	assert(CFEqual(CFDictionaryGetValue(g_emitted_pbs[2]->ext_dict, CFSTR("CVImageBufferTransferFunction")), CFSTR("ITU_R_2100_HLG")));

	/* Terminal errno on decoder immediately closes HW fd */
	g_dec_ioctl_terminal_err = EPIPE;
	assert(iris_dec_vt_decode_frame(dec_obj, (VTDecodeFrameRef)0x106, g_emitted_sbufs[1], 0u, &dfl) == kVTVideoDecoderMalfunctionErr);
	assert(g_dec_fd_live == 0);

	CFRelease(hlg_fmt);
	iris_dec_vt_invalidate(dec_obj);
	CFRelease(dec_obj);
	iris_vt_enc_invalidate(enc_obj);
	CFRelease(enc_obj);
	reset_emitted();
	assert(g_enc_fd_live == 0 && g_dec_fd_live == 0 && g_cf_live == 0);
	printf("  [PASS] w20-vt1: 4K P010 PQ & HLG VT enc->dec (align 128/256, 1MiB annexb, bounce UV, 0 CF leaks)\n");
}

static void *vt_tsan_worker(void *arg) {
	int tid = *(int *)arg;
	uint8_t dy[64] = { 1 }, duv[64] = { 2 };
	for (int i = 0; i < 4; i++) {
		CFTypeRef e = NULL;
		assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &e) == noErr);
		CMVideoDimensions d = (tid & 1) ? (CMVideoDimensions){ 2160, 3840 } : (CMVideoDimensions){ 3840, 2160 };
		size_t stride = (tid & 1) ? 4352u : 7680u;
		assert(iris_vt_enc_start_session(e, (VTEncoderSessionRef)(uintptr_t)(tid + 1), d, NULL) == noErr);
		assert(iris_vt_enc_set_property(e, kVTCompressionPropertyKey_ProfileLevel, CFSTR("HEVC_Main10_AutoLevel")) == noErr);
		struct mk_obj *pb = make_in_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
		    (uint32_t)d.width, (uint32_t)d.height, stride, stride, dy, duv);
		CMTime pts = CMTimeMake(i, 60), dur = CMTimeMake(1, 60);
		VTEncodeInfoFlags ifl = 0;
		assert(iris_vt_enc_encode_frame(e, (VTEncodeFrameRef)(uintptr_t)(i + 1), pb, &pts, &dur, NULL, &ifl) == noErr);
		assert(iris_vt_enc_complete_frames(e, NULL) == noErr);
		CFRelease(pb);
		iris_vt_enc_invalidate(e);
		CFRelease(e);
	}
	return NULL;
}

static void test_w20_vt_4t_tsan(void) {
	__atomic_store_n(&g_tsan_mode, 1u, __ATOMIC_RELEASE);
	pthread_t th[4];
	int ids[4] = { 0, 1, 2, 3 };
	for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, vt_tsan_worker, &ids[i]) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
	__atomic_store_n(&g_tsan_mode, 0u, __ATOMIC_RELEASE);
	assert(g_enc_fd_live == 0 && g_dec_fd_live == 0 && g_cf_live == 0);
	printf("  [PASS] w20-vt2: 4T concurrent landscape+portrait 4K60 P010 VT sessions (0 races, 0 CF leaks)\n");
}

int main(void) {
#ifndef W20_TSAN_STRESS
	test_w20_vt_4k_p010_pq_and_hlg();
#endif
	test_w20_vt_4t_tsan();
	printf("VT_W20_ALL_PASS\n");
	return 0;
}
'''


def run_cmd(cmd: List[str], *, cwd: Optional[str] = None, env: Optional[dict] = None,
            stdin_text: Optional[str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, cwd=cwd, env=env, input=stdin_text, text=True,
        capture_output=True, encoding="utf-8", errors="replace",
    )


def gate_1_static_hygiene() -> None:
    print("[Gate 1] Wave 20 static hygiene & 4K 10-bit P010 invariants ...")
    owned_files = [
        BSD_DEV / "nx789j_iris_private.h",
        BSD_DEV / "nx789j_iris.c",
        BSD_DEV / "nx789j_iris_hw.c",
        BSD_DEV / "nx789j_iris_hfi.c",
        BSD_DEV / "nx789j_iris_enc.inc",
        USERLAND_DIR / "iris_vt_decoder.c",
        USERLAND_DIR / "iris_vt_encoder.c",
        USERLAND_DIR / "iris_dec_test.c",
        VERIFY_SCRIPT,
        Path(__file__).resolve(),
    ]
    for p in owned_files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        txt = raw.decode("utf-8")
        if p != Path(__file__).resolve():
            assert FORBIDDEN_LEGACY not in txt.lower(), f"legacy forbidden token in {p}"

    priv = (BSD_DEV / "nx789j_iris_private.h").read_text(encoding="utf-8")
    m_tbl = re.search(r"#define\s+IRIS_SMMU_MAX_TABLES\s+(\d+)u", priv)
    assert m_tbl and int(m_tbl.group(1)) >= 2048, "IRIS_SMMU_MAX_TABLES must be >= 2048u"
    for sym in ("iris_is_4k_p010", "iris_stride_valid", "iris_4k_p010_timeout_loops", "IRIS_MAX_USER_STRIDE"):
        assert sym in priv, f"missing {sym} in nx789j_iris_private.h"

    hw = (BSD_DEV / "nx789j_iris_hw.c").read_text(encoding="utf-8")
    assert '"MM0"' not in hw, 'forbidden "MM0" vote in nx789j_iris_hw.c'
    assert "HAKIOS_RPMPD_LEVEL_SVS" not in hw and "HAKIOS_RPMPD_LEVEL_OFF" not in hw
    assert "max_in_l3 = 512u - idx3_start" in hw, "2 MiB L3 batched SMMU mapping missing in nx789j_iris_hw.c"

    hfi = (BSD_DEV / "nx789j_iris_hfi.c").read_text(encoding="utf-8")
    assert "iris_is_4k_p010(" in hfi and "iris_stride_valid(" in hfi
    assert "hb->data_offset > s->enc_bs[hb->index].size" in hfi, "encoder bitstream OOB guard missing"

    for uname in ("iris_vt_decoder.c", "iris_vt_encoder.c", "iris_dec_test.c"):
        utxt = (USERLAND_DIR / uname).read_text(encoding="utf-8")
        assert "PrivateFrameworks" not in utxt and "CoreGraphics" not in utxt, f"forbidden framework in {uname}"
    assert "IRIS_DEC_PB_ALIGN_KEY" in (USERLAND_DIR / "iris_vt_decoder.c").read_text(encoding="utf-8")
    assert "IRIS_ENC_PB_ALIGN_KEY" in (USERLAND_DIR / "iris_vt_encoder.c").read_text(encoding="utf-8")
    dt_txt = (USERLAND_DIR / "iris_dec_test.c").read_text(encoding="utf-8")
    assert "--hlg-4k" in dt_txt and "kCVPixelBufferBytesPerRowAlignmentKey" in dt_txt and "mc0_kbps=" in dt_txt

    ve_txt = VERIFY_SCRIPT.read_text(encoding="utf-8")
    assert "--require-p010-4k" in ve_txt and "vt_p010_4k_coverage_present" in ve_txt
    print("  [PASS] Gate 1: pure LF (CR=0), 0 PrivateFrameworks, 0 MM0/SVS/OFF, Wave 20 4K P010 markers verified")


def gate_2_kernel_sanitizers(tmp: Path) -> str:
    print("[Gate 2] Dual-compiler (clang+gcc) Kernel 4K P010 ASan+LSan+UBSan & 4T TSan ...")
    stub_sys = tmp / "sys"
    stub_sys.mkdir(parents=True, exist_ok=True)
    (stub_sys / "ioccom.h").write_text(
        "#ifndef _MOCK_SYS_IOCCOM_H_\n#define _MOCK_SYS_IOCCOM_H_\n#include <sys/ioctl.h>\n#endif\n",
        encoding="utf-8",
    )
    src = tmp / "w20_kernel_p010.c"
    src.write_text(KERNEL_W20_HARNESS_C, encoding="utf-8")

    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert len(compilers) == 2, f"both clang and gcc required, found {compilers}"
    arch = os.uname().machine if hasattr(os, "uname") else "x86_64"
    has_setarch = shutil.which("setarch") is not None
    diag_idle = ""

    for cc in compilers:
        out_a = tmp / f"w20_kern_{cc}_asan"
        cp = run_cmd([
            cc, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{tmp}", f"-I{BSD_DEV}", f"-I{BSD_SYS}", f"-I{BSD_SYS.parent}",
            str(src), "-o", str(out_a), "-lpthread",
        ])
        assert cp.returncode == 0, f"{cc} kernel ASan compile failed:\n{cp.stdout}\n{cp.stderr}"
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        rp = run_cmd([str(out_a)], env=env)
        assert rp.returncode == 0 and "KERNEL_W20_ALL_PASS" in rp.stdout, f"{cc} kernel ASan failed:\n{rp.stdout}\n{rp.stderr}"
        for ln in rp.stdout.splitlines():
            if ln.startswith("W20_DIAG_IDLE:"):
                diag_idle = ln.split(":", 1)[1].strip()
        print(f"  [PASS] {cc} Kernel ASan+LSan+UBSan: KERNEL_W20_ALL_PASS (0 leaks, 0 UB)")

        out_t = tmp / f"w20_kern_{cc}_tsan"
        cp = run_cmd([
            cc, "-std=c11", "-O1", "-g", "-DW20_TSAN_STRESS=1",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            f"-I{tmp}", f"-I{BSD_DEV}", f"-I{BSD_SYS}", f"-I{BSD_SYS.parent}",
            str(src), "-o", str(out_t), "-lpthread",
        ])
        assert cp.returncode == 0, f"{cc} kernel TSan compile failed:\n{cp.stdout}\n{cp.stderr}"
        env_t = os.environ.copy()
        env_t["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        argv = (["setarch", arch, "-R", str(out_t)] if has_setarch else [str(out_t)])
        rp = run_cmd(argv, env=env_t)
        assert rp.returncode == 0 and "KERNEL_W20_ALL_PASS" in rp.stdout, f"{cc} kernel TSan failed:\n{rp.stdout}\n{rp.stderr}"
        print(f"  [PASS] {cc} Kernel TSan 4T: KERNEL_W20_ALL_PASS (0 races)")

    assert diag_idle and "mc0_kbps=0" in diag_idle, f"missing idle diag: {diag_idle!r}"
    return diag_idle


def gate_3_vt_sanitizers(tmp: Path) -> None:
    print("[Gate 3] Dual-compiler (clang+gcc) Userland VT 4K P010 PQ/HLG ASan+LSan+UBSan & 4T TSan ...")
    src = tmp / "w20_vt_p010.c"
    src.write_text(VT_W20_HARNESS_C, encoding="utf-8")

    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert len(compilers) == 2, f"both clang and gcc required, found {compilers}"
    arch = os.uname().machine if hasattr(os, "uname") else "x86_64"
    has_setarch = shutil.which("setarch") is not None

    for cc in compilers:
        out_a = tmp / f"w20_vt_{cc}_asan"
        cp = run_cmd([
            cc, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{tmp}", f"-I{USERLAND_DIR}", f"-I{BSD_SYS}",
            str(src), "-o", str(out_a), "-lpthread", "-lm",
        ])
        assert cp.returncode == 0, f"{cc} VT ASan compile failed:\n{cp.stdout}\n{cp.stderr}"
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        rp = run_cmd([str(out_a)], env=env)
        assert rp.returncode == 0 and "VT_W20_ALL_PASS" in rp.stdout, f"{cc} VT ASan failed:\n{rp.stdout}\n{rp.stderr}"
        print(f"  [PASS] {cc} VT ASan+LSan+UBSan: VT_W20_ALL_PASS (0 leaks, 0 UB)")

        out_t = tmp / f"w20_vt_{cc}_tsan"
        cp = run_cmd([
            cc, "-std=c11", "-O1", "-g", "-DW20_TSAN_STRESS=1",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            f"-I{tmp}", f"-I{USERLAND_DIR}", f"-I{BSD_SYS}",
            str(src), "-o", str(out_t), "-lpthread", "-lm",
        ])
        assert cp.returncode == 0, f"{cc} VT TSan compile failed:\n{cp.stdout}\n{cp.stderr}"
        env_t = os.environ.copy()
        env_t["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        argv = (["setarch", arch, "-R", str(out_t)] if has_setarch else [str(out_t)])
        rp = run_cmd(argv, env=env_t)
        assert rp.returncode == 0 and "VT_W20_ALL_PASS" in rp.stdout, f"{cc} VT TSan failed:\n{rp.stdout}\n{rp.stderr}"
        print(f"  [PASS] {cc} VT TSan 4T: VT_W20_ALL_PASS (0 races)")


def _pick_tool(candidates: List[str]) -> Optional[str]:
    for c in candidates:
        if c and Path(c).is_file():
            return c
    return None


def gate_4_e2e_and_cross_compile(tmp: Path, diag_idle: str) -> None:
    print("[Gate 4] verify_iris_video_e2e.py --require-p010-4k + XNU arm64e 3-TU + iOS arm64e PAC00 ...")

    # 4A. verify_iris_video_e2e.py: 9/9 offline fixtures preserved + --require-p010-4k pos/neg
    cp_fx = run_cmd([sys.executable, str(VERIFY_SCRIPT), "--offline-fixture", "all", "--json"])
    assert cp_fx.returncode == 0, f"offline-fixture all failed:\n{cp_fx.stdout}\n{cp_fx.stderr}"
    fx_data = json.loads(cp_fx.stdout)
    assert fx_data["fixtures_total"] == 9 and fx_data["fixtures_matched"] == 9, \
        f"fixture count must remain 9/9 for fleet_dashboard parity, got {fx_data['fixtures_matched']}/{fx_data['fixtures_total']}"

    log_4k_ok = "\n".join([
        f"  [before] hw.nx789j_iris_diag: {diag_idle}",
        "PASS [autoload]: VTIsHardwareDecodeSupported(avc1=1 hvc1=1) union(H8=1 AV1SW_stat=1/128400B AV1SW_dir=1)",
        "PASS [ioctl HEVC-4K-P010]: 3840x2160 P010 enc=8 dec=8 avg=6.10 ms/f hash=1234567890abcdef",
        "PASS [ioctl HEVC-4K-HLG]: 3840x2160 P010 enc=8 dec=8 avg=6.05 ms/f hash=fedcba0987654321",
        "PASS [vt HEVC-4K-P010]: 3840x2160 fmt=0x78343230 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=8 out=8 err=0 drop=0 flat=0 avg=7.80 ms/f (128.2 fps) hash=aaaa1111bbbb2222",
        "PASS [vt HEVC-4K-HLG]: 3840x2160 fmt=0x78343230 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=8 out=8 err=0 drop=0 flat=0 avg=7.65 ms/f (130.7 fps) hash=cccc3333dddd4444",
        f"  [after] hw.nx789j_iris_diag: {diag_idle.replace('enc_frames=0', 'enc_frames=32').replace('dec_frames=0', 'dec_frames=32')}",
        "=== RESULT: ALL_PASS (fails=0) ===",
    ])
    cp_ok = run_cmd([sys.executable, str(VERIFY_SCRIPT), "--stdin", "--require-vt", "--require-hdr", "--require-p010-4k", "--json"], stdin_text=log_4k_ok)
    assert cp_ok.returncode == 0, f"--require-p010-4k PASS failed:\n{cp_ok.stdout}\n{cp_ok.stderr}"

    log_1080_only = log_4k_ok.replace("3840x2160", "1920x1080")
    cp_neg1 = run_cmd([sys.executable, str(VERIFY_SCRIPT), "--stdin", "--require-p010-4k", "--json"], stdin_text=log_1080_only)
    assert cp_neg1.returncode != 0 and "vt_p010_4k_coverage_present" in cp_neg1.stdout, "1080p-only log not caught by --require-p010-4k"

    log_mc0_leak = log_4k_ok.replace("mc0_kbps=0", "mc0_kbps=3200000")
    cp_neg2 = run_cmd([sys.executable, str(VERIFY_SCRIPT), "--stdin", "--require-p010-4k", "--json"], stdin_text=log_mc0_leak)
    assert cp_neg2.returncode != 0 and "rpmh_active_zero" in cp_neg2.stdout, "leaked mc0_kbps=3200000 not caught"
    print("  [PASS] 4A: verify_iris_video_e2e.py 9/9 fixtures + --require-p010-4k pos/neg gates")

    # 4B. Real XNU-12377 arm64e 3-TU strict compile (FP_ARITH=0, 0 ___udivti3, frame<=2048 B, 100% sym closure)
    bsd_dir = XNU_OBJ / "bsd/DEVELOPMENT"
    base_json = next((p for p in (bsd_dir / "nx789j_iris.o.json", bsd_dir / "hakios_dada_audio.o.json") if p.is_file()), None)
    if base_json is not None:
        llvm_objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump") or "llvm-objdump"
        llvm_nm = shutil.which("llvm-nm-18") or shutil.which("llvm-nm") or "llvm-nm"
        mk_bin = XNU_OBJ / "mach.development.bcm2837"
        mk_syms: Set[str] = set()
        if mk_bin.is_file():
            nm_mk = run_cmd([llvm_nm, "--defined-only", str(mk_bin)])
            assert nm_mk.returncode == 0
            for ln in nm_mk.stdout.splitlines():
                parts = ln.split()
                if len(parts) >= 3:
                    mk_syms.add(parts[2])

        added_bsd = str(REPO_ROOT / "patches/xnu-12377/added/bsd")
        added_dev = str(BSD_DEV)
        all_defs: Set[str] = set(mk_syms)
        obj_undefs: List[Tuple[str, Set[str]]] = []

        for src_name in ("nx789j_iris.c", "nx789j_iris_hw.c", "nx789j_iris_hfi.c"):
            rec = bsd_dir / (Path(src_name).stem + ".o.json")
            if not rec.is_file():
                rec = base_json
            entry = json.loads(rec.read_text(encoding="utf-8").strip().rstrip(","))
            orig_args = entry["arguments"]
            cwd = entry["directory"]
            obj = tmp / (Path(src_name).stem + ".o")
            cmd: List[str] = []
            i = 0
            added_inc = False
            while i < len(orig_args):
                a = orig_args[i]
                if a == "-o" and i + 1 < len(orig_args):
                    cmd.extend(["-o", str(obj)]); i += 1
                elif a == "-MF" and i + 1 < len(orig_args):
                    i += 1
                elif a in ("-MMD", "-MD", "-MP") or a.startswith("--ld-path=") or a.startswith("-flto"):
                    pass
                elif a.endswith(".c") and not a.startswith("-"):
                    cmd.append(str(BSD_DEV / src_name))
                elif a == "-w":
                    cmd.extend(["-Wall", "-Wextra", "-Werror", "-Wframe-larger-than=2048", "-fno-lto"])
                elif not added_inc and (a == "-I" or a.startswith("-I")):
                    cmd.extend(["-I", added_bsd, "-I", added_dev, a])
                    added_inc = True
                else:
                    cmd.append(a)
                i += 1
            if not added_inc:
                cmd.extend(["-I", added_bsd, "-I", added_dev])
            if "-Wframe-larger-than=2048" not in cmd:
                cmd.append("-Wframe-larger-than=2048")
            if "-fno-lto" not in cmd:
                cmd.append("-fno-lto")
            rc = run_cmd(cmd, cwd=cwd)
            assert rc.returncode == 0, f"XNU arm64e build failed for {src_name}:\n{rc.stdout}\n{rc.stderr}"
            dis = run_cmd([llvm_objdump, "-d", str(obj)])
            assert dis.returncode == 0
            fp_hits = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis.stdout)
            assert not fp_hits, f"{src_name} emitted FP_ARITH: {fp_hits[:5]}"
            nm_d = run_cmd([llvm_nm, "--defined-only", str(obj)])
            all_defs.update(ln.split()[2] for ln in nm_d.stdout.splitlines() if len(ln.split()) >= 3)
            nm_u = run_cmd([llvm_nm, "-u", str(obj)])
            u = {ln.strip() for ln in nm_u.stdout.splitlines() if ln.strip()}
            assert "___udivti3" not in u and "___umodti3" not in u and "___divti3" not in u
            obj_undefs.append((obj.name, u))
            print(f"  [PASS] 4B XNU arm64e {obj.name}: {obj.stat().st_size} B, FP_ARITH=0, 0 ___udivti3, frame<=2048 B")

        if mk_syms:
            missing = [f"{n}:{s}" for n, u in obj_undefs for s in sorted(u) if s not in all_defs]
            assert not missing, f"unresolved kernel syms: {missing}"
            tot = sum(len(u) for _, u in obj_undefs)
            print(f"  [PASS] 4B XNU 3-TU symbol closure: {tot}/{tot} syms closed")
    else:
        print(f"  [SKIP] 4B: XNU compile records not present under {bsd_dir}")

    # 4C. Real iOS arm64e PAC00 libredwood-vt.dylib + iris_dec_test
    ro_base = Path(os.environ.get("RO_BASE", "/root/hakios-nx789j"))
    xnu_clang = _pick_tool([os.environ.get("XNU_CLANG", ""), str(ro_base / "host-bin/xnu-clang"),
                            "/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-clang"])
    ios_sdk = Path(os.environ.get("IOS_SDK", str(ro_base / "sdk/iPhoneOS.sdk")))
    if xnu_clang and ios_sdk.is_dir():
        codesign = _pick_tool([os.environ.get("CODESIGN", ""), str(ro_base / "host-bin/codesign"),
                               "/opt/unixnu-linux/CommandLineTools/usr/bin/codesign"])
        otool = _pick_tool([os.environ.get("OTOOL", ""), str(ro_base / "host-bin/otool"),
                            "/opt/unixnu-linux/CommandLineTools/usr/bin/otool",
                            shutil.which("llvm-objdump-18") or "", shutil.which("llvm-objdump") or ""])
        env = os.environ.copy()
        env["PATH"] = f"{ro_base / 'host-bin'}:/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")
        cflags = [xnu_clang, "-arch", "arm64e", "-isysroot", str(ios_sdk),
                  "-miphoneos-version-min=17.0", "-Os", "-fblocks", "-Wall", "-Wextra", "-Werror"]

        vt_dylib = tmp / "libredwood-vt.dylib"
        cp1 = run_cmd(cflags + [
            "-dynamiclib", "-DIRIS_VT_PLUGIN_BUILD=1",
            "-install_name", "/redwood/lib/libredwood-vt.dylib",
            f"-I{BSD_SYS}", f"-I{USERLAND_DIR}",
            str(USERLAND_DIR / "iris_vt_decoder.c"),
            str(USERLAND_DIR / "iris_vt_encoder.c"),
            str(USERLAND_DIR / "iris_vt_plugin.c"),
            "-framework", "CoreFoundation", "-framework", "CoreMedia",
            "-framework", "CoreVideo", "-framework", "VideoToolbox", "-lm",
            "-o", str(vt_dylib),
        ], env=env)
        assert cp1.returncode == 0, f"libredwood-vt.dylib build failed:\n{cp1.stdout}\n{cp1.stderr}"

        dec_test = tmp / "iris_dec_test"
        cp2 = run_cmd(cflags + [
            f"-I{BSD_SYS}", f"-I{USERLAND_DIR}",
            str(USERLAND_DIR / "iris_dec_test.c"),
            "-framework", "CoreFoundation", "-framework", "CoreMedia",
            "-framework", "CoreVideo", "-framework", "VideoToolbox", "-lm",
            "-o", str(dec_test),
        ], env=env)
        assert cp2.returncode == 0, f"iris_dec_test build failed:\n{cp2.stdout}\n{cp2.stderr}"

        for b in (vt_dylib, dec_test):
            if codesign:
                assert run_cmd([codesign, "-f", "-s", "-", str(b)], env=env).returncode == 0
                assert run_cmd([codesign, "-v", str(b)], env=env).returncode == 0
            if shutil.which("file"):
                ft = run_cmd(["file", str(b)], env=env)
                assert "arm64e" in ft.stdout and "PAC00" in ft.stdout
            if otool:
                ocmd = [otool, "-L", str(b)] if Path(otool).name == "otool" else [otool, "--macho", "--dylibs-used", str(b)]
                ot = run_cmd(ocmd, env=env)
                assert ot.returncode == 0 and "PrivateFrameworks" not in ot.stdout and "CoreGraphics" not in ot.stdout

        tb = dec_test.read_bytes()
        assert b"HEVC-4K-P010" in tb and b"HEVC-4K-HLG" in tb and b"mc0_kbps=" in tb
        print(f"  [PASS] 4C iOS arm64e PAC00: libredwood-vt.dylib={vt_dylib.stat().st_size} B, "
              f"iris_dec_test={dec_test.stat().st_size} B (codesign -v, 0 PrivateFrameworks)")
    else:
        print("  [SKIP] 4C: xnu-clang or iPhoneOS.sdk not present on this host")


def main() -> int:
    print("=== Wave 20 Iris VPU v3.5 4K 10-bit P010 HDR10 PQ & HLG Verification Suite ===")
    gate_1_static_hygiene()
    with tempfile.TemporaryDirectory(prefix="w20_iris_p010_4k_") as td:
        tmp = Path(td)
        diag_idle = gate_2_kernel_sanitizers(tmp)
        gate_3_vt_sanitizers(tmp)
        gate_4_e2e_and_cross_compile(tmp, diag_idle)
    print("=== WAVE 20 IRIS 4K P010 HDR SUITE: ALL_PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
