#!/usr/bin/env python3
"""Wave 18 Kernel Verification Suite for SM8750 Iris VPU v3.5 (4K60 BW Scaling, Fast RPMh Drop,
Session-Error/Close DMA Reclaim, HFI CMDQ Backpressure, COM6 Log Diet & XNU arm64e Single-TU Build).

Gates:
  1. Static hygiene (pure LF, UTF-8, 0 forbidden token, 0 new boot-args, Wave 18 kernel core
     markers, cmd rx noise-gating, zero MM0/SVS/OFF touch).
  2. Dual-compiler (clang + gcc, -Wall -Wextra -Werror) ASan + LSan + UBSan driving REAL
     nx789j_iris.c + REAL nx789j_iris_hfi.c:
       - Workload-tiered MC0 DDR bandwidth scaling (0 / 1.2 / 1.6 / 3.2 GB/s) & step-down
       - 4K 10-bit PSC automatic MC0 upgrade -> idle immediate drop (rpmh_active=0, mc0_kbps=0)
       - Failed bring-up RPMh rollback safety
       - Abnormal client close(fd) & session-error / buffer-overflow / PSC-OOM DMA reclaim (dma_live=0)
       - HFI_SYSTEM_ERROR protocol fault immediate RPMh drop + bounded close_retries reap
       - 4K60 HFI CMDQ backpressure retry + 50,000-step ring wraparound fuzz + MSGQ drop telemetry
       - COM6 log noise regression gate (0 routine cmd rx spam; dec psc ok & close ok intact)
       - C->Python verify_iris_video_e2e.py idle mc0_kbps=0 PASS vs mc0_kbps>0 leak CAUGHT
  3. Dual-compiler (clang + gcc) 4-thread TSan (setarch -R) concurrent ioctl/close/diag stress.
  4. Real XNU-12377 arm64e single-TU strict compile (-Wall -Wextra -Werror -Wframe-larger-than=2048)
     for nx789j_iris.c, nx789j_iris_hw.c, and nx789j_iris_hfi.c (FP_ARITH=0, 0 ___udivti3,
     100% 3-TU + mach.development.bcm2837 symbol closure).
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
VERIFY_SCRIPT = REPO_ROOT / "scripts/kernel/verify_iris_video_e2e.py"
XNU_BASE = Path(os.environ.get("HAKIOS_XNU_BASE", "/root/hakios-nx789j"))
XNU_OBJ = XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"

FORBIDDEN_LEGACY = "anni" + "bale"

KERNEL_W18_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#define NX789J_IRIS_HOST_TEST 1

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

typedef uintptr_t user_addr_t;
typedef int dev_t;
typedef unsigned long u_long;
typedef char *caddr_t;
#ifndef __unused
#define __unused __attribute__((unused))
#endif

struct proc { int pid; };

/* ---- Capturable iris_say() for COM6 noise regression gate ---- */
static pthread_mutex_t g_log_mtx = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_log_total = 0;
static uint32_t g_log_cmd_rx = 0;
static uint32_t g_log_psc_ok = 0;
static uint32_t g_log_close_ok = 0;
static bool g_log_capture = false;

static void mock_iris_log_hook(const char *msg) {
	if (!g_log_capture) return;
	pthread_mutex_lock(&g_log_mtx);
	g_log_total++;
	if (strstr(msg, "cmd rx ") != NULL) g_log_cmd_rx++;
	if (strstr(msg, "dec psc ok ") != NULL) g_log_psc_ok++;
	if (strstr(msg, "close ok ") != NULL) g_log_close_ok++;
	pthread_mutex_unlock(&g_log_mtx);
}

#define MOCK_IRIS_SAY(...) do { \
	char _lb[256]; \
	snprintf(_lb, sizeof(_lb), __VA_ARGS__); \
	mock_iris_log_hook(_lb); \
} while (0)

#include "nx789j_iris_private.h"
#undef iris_say
#define iris_say(...) MOCK_IRIS_SAY(__VA_ARGS__)

/* ---- Mock kernel primitives (real pthread_mutex_t for TSan!) ---- */
static pthread_mutex_t g_iris_mtx = PTHREAD_MUTEX_INITIALIZER;
static void iris_lock_acquire(void) { pthread_mutex_lock(&g_iris_mtx); }
static void iris_lock_release(void) { pthread_mutex_unlock(&g_iris_mtx); }

static int iris_caller_pid(struct proc *p) { return p ? p->pid : 0; }
static int g_dead_pid = 0;
static bool iris_pid_alive(int pid) {
	if (pid <= 0) return true;
	return pid != g_dead_pid;
}

static int copyin(user_addr_t uaddr, void *kaddr, size_t len) {
	if (uaddr == 0 || kaddr == NULL) return EFAULT;
	memcpy(kaddr, (const void *)(uintptr_t)uaddr, len);
	return 0;
}
static int copyout(const void *kaddr, user_addr_t uaddr, size_t len) {
	if (uaddr == 0 || kaddr == NULL) return EFAULT;
	memcpy((void *)(uintptr_t)uaddr, kaddr, len);
	return 0;
}

static uint64_t g_mock_us = 1000000ULL;
uint64_t iris_now_us(void) {
	return __atomic_add_fetch(&g_mock_us, 100ULL, __ATOMIC_RELAXED);
}

static uint32_t g_sleep_calls = 0;
static uint32_t g_bp_drain_after = 0;
static uint32_t g_bp_doorbells = 0;

void iris_sleep_us(uint32_t us) {
	(void)us;
	__atomic_add_fetch(&g_sleep_calls, 1u, __ATOMIC_RELAXED);
}
void iris_cache_clean_inval(const void *addr, size_t len) { (void)addr; (void)len; }

/* Mock DMA allocator with fail-at-Nth injection for PSC OOM testing */
static pthread_mutex_t g_dma_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_dma_live = 0;
static int g_dma_fail_after = -1;
static int g_dma_alloc_seq = 0;

bool iris_dma_alloc_map(struct iris_dma_buf *buf, uint32_t iova, uint32_t size, bool cached) {
	(void)cached;
	pthread_mutex_lock(&g_dma_mtx);
	if (g_dma_fail_after >= 0 && g_dma_alloc_seq >= g_dma_fail_after) {
		pthread_mutex_unlock(&g_dma_mtx);
		return false;
	}
	g_dma_alloc_seq++;
	pthread_mutex_unlock(&g_dma_mtx);
	uint32_t aligned = (size + PAGE_MASK) & ~PAGE_MASK;
	void *p = calloc(1, aligned);
	if (!p) return false;
	buf->kva = (vm_offset_t)p;
	buf->iova = iova;
	buf->size = aligned;
	pthread_mutex_lock(&g_dma_mtx);
	g_dma_live++;
	pthread_mutex_unlock(&g_dma_mtx);
	return true;
}

bool iris_dma_free_unmap(struct iris_dma_buf *buf) {
	if (!buf || buf->kva == 0 || buf->size == 0) return true;
	free((void *)buf->kva);
	memset(buf, 0, sizeof(*buf));
	pthread_mutex_lock(&g_dma_mtx);
	assert(g_dma_live > 0);
	g_dma_live--;
	pthread_mutex_unlock(&g_dma_mtx);
	return true;
}

/* Mock HW bring-up & Wave 18 dynamic MC0 RPMh tracker */
static bool g_fail_hw_ready = false;
static uint32_t g_rpmh_on_cnt = 0;
static uint32_t g_rpmh_off_cnt = 0;
static uint32_t g_rpmh_scale_cnt = 0;
static uint32_t g_mock_mmio[0x100000 / 4];

bool iris_hw_probe_firmware(void) {
	g_iris.fw_checked = true;
	g_iris.fw_present = true;
	g_iris.fw_size = 3524608u;
	return true;
}

void iris_hw_set_rpmh_active(bool active) {
	if (!g_iris.rpmh_voted && !active) {
		g_iris.rpmh_active = false;
		g_iris.mc0_bw_kbps = 0u;
		return;
	}
	if (active) {
		uint32_t want_bw = g_iris.target_mc0_bw_kbps ?
		    g_iris.target_mc0_bw_kbps : (uint32_t)IRIS_BCM_MC0_BW_STD_KBPS;
		if (g_iris.rpmh_voted && g_iris.rpmh_active) {
			if (g_iris.mc0_bw_kbps != want_bw) {
				g_iris.mc0_bw_kbps = want_bw;
				g_rpmh_scale_cnt++;
			}
			return;
		}
		g_iris.rpmh_voted = true;
		g_iris.rpmh_active = true;
		g_iris.mc0_bw_kbps = want_bw;
		g_rpmh_on_cnt++;
	} else {
		if (g_iris.rpmh_voted && !g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u) {
			return;
		}
		if (g_iris.rpmh_active) {
			g_iris.rpmh_drops++;
		}
		g_iris.rpmh_active = false;
		g_iris.mc0_bw_kbps = 0u;
		g_rpmh_off_cnt++;
	}
}

bool iris_hw_ensure_ready(void) {
	if (g_iris.hw_ready) return true;
	iris_hw_probe_firmware();
	if (g_fail_hw_ready) {
		/* Simulate power_and_clocks ok -> later step failed -> Wave 18 rollback! */
		g_iris.rpmh_voted = true;
		g_iris.rpmh_active = true;
		g_iris.mc0_bw_kbps = (uint32_t)IRIS_BCM_MC0_BW_STD_KBPS;
		iris_hw_set_rpmh_active(false);
		return false;
	}
	g_iris.hw_ready = true;
	g_iris.bringup_us = 18420u;
	return true;
}

uint32_t iris_host_mmio_r32(vm_offset_t base, uint32_t off) {
	(void)base;
	return off < sizeof(g_mock_mmio) ? g_mock_mmio[off / 4u] : 0u;
}
void iris_host_mmio_w32(vm_offset_t base, uint32_t off, uint32_t val) {
	(void)base;
	if (off < sizeof(g_mock_mmio)) g_mock_mmio[off / 4u] = val;
	if (off == VPU_HOST2XTENSA_INTR && g_bp_drain_after > 0u) {
		g_bp_doorbells++;
		if (g_bp_doorbells >= g_bp_drain_after) {
			/* Simulate VPU firmware consuming CMDQ so backpressure clears */
			struct hfi_queue_header *qh = (struct hfi_queue_header *)(g_iris.uc_region.kva + 0x120u);
			qh->read_idx = qh->write_idx;
			g_bp_drain_after = 0u;
		}
	}
}

/* Minimal encoder hooks for host compilation of nx789j_iris.c + nx789j_iris_hfi.c */
static int iris_hfi_enc_session_open(struct iris_session *s) {
	s->wire_session_id = ++g_iris.next_wire_session_id;
	s->opened = true;
	s->started_ports = (1u << HFI_PORT_RAW) | (1u << HFI_PORT_BITSTREAM);
	return 0;
}
static int iris_enc_take_output(struct iris_session *s, struct iris_encode_frame *r) { (void)s; (void)r; return 0; }
static uint32_t iris_enc_queued_raw_count(const struct iris_session *s) { (void)s; return 0; }
static int iris_enc_finish_drain(struct iris_session *s) { (void)s; return 0; }
int iris_hfi_encode_frame(struct iris_session *s, struct iris_encode_frame *r) { (void)s; (void)r; return 0; }
int iris_hfi_enc_set_runtime_params(struct iris_session *s, const struct iris_enc_runtime_params *r) { (void)s; (void)r; return 0; }

#include "nx789j_iris.c"
#include "nx789j_iris_hfi.c"

/* ---- Mock HFI Gen2 VPU helpers ---- */
static void vpu_reset(void) {
	if (g_iris.uc_region.kva) free((void *)g_iris.uc_region.kva);
	if (g_iris.sfr_region.kva) free((void *)g_iris.sfr_region.kva);
	memset(&g_iris, 0, sizeof(g_iris));
	memset(g_mock_mmio, 0, sizeof(g_mock_mmio));
	g_dma_live = 0;
	g_dma_fail_after = -1;
	g_dma_alloc_seq = 0;
	g_fail_hw_ready = false;
	g_rpmh_on_cnt = 0;
	g_rpmh_off_cnt = 0;
	g_rpmh_scale_cnt = 0;
	g_dead_pid = 0;
	g_bp_drain_after = 0;
	g_bp_doorbells = 0;
	g_iris.mmio = (vm_offset_t)g_mock_mmio;
	g_iris.uc_region.kva = (vm_offset_t)calloc(1, IRIS_IOVA_UC_SIZE);
	g_iris.uc_region.size = IRIS_IOVA_UC_SIZE;
	g_iris.sfr_region.kva = (vm_offset_t)calloc(1, IRIS_IOVA_SFR_SIZE);
	g_iris.sfr_region.size = IRIS_IOVA_SFR_SIZE;
	struct hfi_queue_header *qhdr = (struct hfi_queue_header *)(g_iris.uc_region.kva + 0x120u);
	for (uint32_t i = 0; i < 3u; i++) {
		qhdr[i].status = 1u;
		qhdr[i].q_size = IRIS_HFI_Q_DWORDS;
		qhdr[i].read_idx = 0u;
		qhdr[i].write_idx = 0u;
	}
}

static void msgq_push(const void *msg, uint32_t len) {
	struct hfi_queue_header *qh = iris_qhdr(1u);
	uint32_t *ring = iris_qring(IRIS_HFI_MSGQ_OFF);
	uint32_t dw = (len + 3u) / 4u;
	const uint32_t *src = (const uint32_t *)msg;
	uint32_t wr = qh->write_idx;
	for (uint32_t i = 0; i < dw; i++) {
		ring[(wr + i) % IRIS_HFI_Q_DWORDS] = src[i];
	}
	qh->write_idx = (wr + dw) % IRIS_HFI_Q_DWORDS;
}

static void cmdq_drain(void) {
	struct hfi_queue_header *qh = iris_qhdr(0u);
	qh->read_idx = qh->write_idx;
}

static void push_cmd_reply(uint32_t sid, uint32_t type, uint32_t port, uint32_t flags) {
	uint8_t buf[128];
	memset(buf, 0, sizeof(buf));
	struct hfi_header *h = (struct hfi_header *)buf;
	struct hfi_packet *p = (struct hfi_packet *)(buf + sizeof(*h));
	h->size = sizeof(*h) + sizeof(*p);
	h->session_id = sid;
	h->header_id = 1u;
	h->num_packets = 1u;
	p->size = sizeof(*p);
	p->type = type;
	p->flags = flags;
	p->payload_info = HFI_PAYLOAD_NONE;
	p->port = port;
	msgq_push(buf, h->size);
}

static void push_close_replies(const struct iris_session *s, bool fail_stop_with_sess_err) {
	uint32_t ports[2] = {
		s->domain == IRIS_DOMAIN_ENCODER ? HFI_PORT_RAW : HFI_PORT_BITSTREAM,
		s->domain == IRIS_DOMAIN_ENCODER ? HFI_PORT_BITSTREAM : HFI_PORT_RAW,
	};
	for (uint32_t k = 0; k < 2u; k++) {
		if ((s->started_ports & (1u << ports[k])) != 0u) {
			if (fail_stop_with_sess_err && k == 0u) {
				push_cmd_reply(s->wire_session_id, HFI_CMD_STOP, ports[k], HFI_FW_FLAGS_SESSION_ERROR);
			} else {
				push_cmd_reply(s->wire_session_id, HFI_CMD_STOP, ports[k], HFI_FW_FLAGS_SUCCESS);
			}
		}
	}
	push_cmd_reply(s->wire_session_id, HFI_CMD_CLOSE, HFI_PORT_NONE, HFI_FW_FLAGS_SUCCESS);
}

static void push_psc_4k10(uint32_t sid, uint32_t min_cnt) {
	uint8_t buf[512];
	memset(buf, 0, sizeof(buf));
	struct hfi_header *h = (struct hfi_header *)buf;
	uint32_t off = sizeof(*h);
	h->session_id = sid;
	h->header_id = 9u;
	struct { uint32_t type, info, sz; uint32_t v0, v1; } items[] = {
		{ HFI_CMD_SETTINGS_CHANGE, HFI_PAYLOAD_NONE, 0, 0, 0 },
		{ HFI_PROP_BITSTREAM_RESOLUTION, HFI_PAYLOAD_32_PACKED, 4, (3840u << 16) | 2176u, 0 },
		{ HFI_PROP_CROP_OFFSETS, HFI_PAYLOAD_64_PACKED, 8, 0u, 16u },
		{ HFI_PROP_LUMA_CHROMA_BIT_DEPTH, HFI_PAYLOAD_U32, 4, 0x000a000au, 0 },
		{ HFI_PROP_BUFFER_FW_MIN_OUTPUT_COUNT, HFI_PAYLOAD_U32, 4, min_cnt, 0 },
	};
	for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
		struct hfi_packet *p = (struct hfi_packet *)(buf + off);
		p->size = sizeof(*p) + items[i].sz;
		p->type = items[i].type;
		p->flags = (items[i].type == HFI_CMD_SETTINGS_CHANGE) ? HFI_FW_FLAGS_SUCCESS : 0u;
		p->payload_info = items[i].info;
		p->port = HFI_PORT_BITSTREAM;
		if (items[i].sz >= 4) memcpy(buf + off + sizeof(*p), &items[i].v0, 4);
		if (items[i].sz >= 8) memcpy(buf + off + sizeof(*p) + 4, &items[i].v1, 4);
		off += p->size;
		h->num_packets++;
	}
	h->size = off;
	msgq_push(buf, off);
}

static void push_bs_ret(const struct iris_session *s, uint32_t idx) {
	uint8_t buf[160];
	memset(buf, 0, sizeof(buf));
	struct hfi_header *h = (struct hfi_header *)buf;
	struct hfi_packet *p = (struct hfi_packet *)(buf + sizeof(*h));
	struct hfi_buffer *hb = (struct hfi_buffer *)(buf + sizeof(*h) + sizeof(*p));
	h->size = sizeof(*h) + sizeof(*p) + sizeof(*hb);
	h->session_id = s->wire_session_id;
	h->num_packets = 1u;
	p->size = sizeof(*p) + sizeof(*hb);
	p->type = HFI_CMD_BUFFER;
	p->flags = HFI_FW_FLAGS_SUCCESS;
	p->payload_info = HFI_PAYLOAD_STRUCTURE;
	p->port = HFI_PORT_BITSTREAM;
	hb->type = HFI_BUFFER_BITSTREAM;
	hb->index = idx;
	hb->base_address = s->bitstream.iova;
	hb->buffer_size = s->bitstream.size;
	msgq_push(buf, h->size);
}

static void push_raw_ret(const struct iris_session *s, uint32_t idx, uint64_t tag, uint32_t data_sz) {
	uint8_t buf[160];
	memset(buf, 0, sizeof(buf));
	struct hfi_header *h = (struct hfi_header *)buf;
	struct hfi_packet *p = (struct hfi_packet *)(buf + sizeof(*h));
	struct hfi_buffer *hb = (struct hfi_buffer *)(buf + sizeof(*h) + sizeof(*p));
	h->size = sizeof(*h) + sizeof(*p) + sizeof(*hb);
	h->session_id = s->wire_session_id;
	h->num_packets = 1u;
	p->size = sizeof(*p) + sizeof(*hb);
	p->type = HFI_CMD_BUFFER;
	p->flags = HFI_FW_FLAGS_SUCCESS;
	p->payload_info = HFI_PAYLOAD_STRUCTURE;
	p->port = HFI_PORT_RAW;
	hb->type = HFI_BUFFER_RAW;
	hb->index = idx;
	hb->base_address = s->raw[idx].iova;
	hb->buffer_size = s->raw[idx].size;
	hb->data_size = data_sz ? data_sz : s->raw[idx].size;
	hb->timestamp = tag;
	msgq_push(buf, h->size);
}

static void test_w18_bw_scaling_and_rollback(void) {
	/* 1. Pure integer core math verification */
	assert(iris_aggregate_mc0_bw_kbps(0ULL, 0u) == 0u);
	assert(iris_aggregate_mc0_bw_kbps(iris_session_eff_px_per_sec(1280, 720, 30, false), 1u) == 1200000u);
	assert(iris_aggregate_mc0_bw_kbps(iris_session_eff_px_per_sec(1920, 1080, 30, false), 1u) == 1200000u);
	assert(iris_aggregate_mc0_bw_kbps(iris_session_eff_px_per_sec(1920, 1080, 60, false), 1u) == 1600000u);
	assert(iris_aggregate_mc0_bw_kbps(iris_session_eff_px_per_sec(3840, 2160, 30, false), 1u) == 1600000u);
	assert(iris_aggregate_mc0_bw_kbps(iris_session_eff_px_per_sec(3840, 2160, 30, true), 1u) == 3200000u);
	assert(iris_aggregate_mc0_bw_kbps(iris_session_eff_px_per_sec(3840, 2160, 60, false), 1u) == 3200000u);
	assert(iris_aggregate_mc0_bw_kbps(iris_session_eff_px_per_sec(1280, 720, 30, false) * 2ULL, 2u) == 3200000u);
	assert(iris_poll_sleep_us(0u, 250u) == 50u && iris_poll_sleep_us(15u, 250u) == 50u && iris_poll_sleep_us(16u, 250u) == 250u);

	/* 2. Failed bring-up rolls back RPMh to 0 (no stuck rpmh_active=1!) */
	vpu_reset();
	g_fail_hw_ready = true;
	struct proc p1 = { 101 };
	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.domain = IRIS_DOMAIN_ENCODER; sp.codec_type = IRIS_CODEC_HEVC; sp.width = 1280; sp.height = 720; sp.fps = 30;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p1) == EOPNOTSUPP);
	assert(!g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u && g_iris.rpmh_drops == 1u);

	/* 3. Dynamic step-up (720p30 -> +4K60 -> step-down 720p30 -> idle 0) */
	vpu_reset();
	memset(&sp, 0, sizeof(sp));
	sp.domain = IRIS_DOMAIN_ENCODER; sp.codec_type = IRIS_CODEC_HEVC; sp.width = 1280; sp.height = 720; sp.fps = 30;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p1) == 0);
	uint32_t sid_720 = sp.session_id;
	assert(g_iris.rpmh_active && g_iris.mc0_bw_kbps == 1200000u);

	struct iris_session_params sp4k;
	memset(&sp4k, 0, sizeof(sp4k));
	sp4k.domain = IRIS_DOMAIN_ENCODER; sp4k.codec_type = IRIS_CODEC_HEVC;
	sp4k.width = 3840; sp4k.height = 2160; sp4k.fps = 60;
	sp4k.color_full_range = IRIS_COLOR_FLAG_10BIT_P010;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp4k, 0, &p1) == 0);
	uint32_t sid_4k = sp4k.session_id;
	assert(g_iris.rpmh_active && g_iris.mc0_bw_kbps == 3200000u && g_rpmh_scale_cnt == 1u);

	/* Close 4K60 while 720p30 remains -> MC0 steps DOWN 3200000 -> 1200000 immediately! */
	push_close_replies(&g_iris.sessions[sid_4k - 1u], false);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid_4k, 0, &p1) == 0);
	assert(g_iris.rpmh_active && g_iris.mc0_bw_kbps == 1200000u && g_rpmh_scale_cnt == 2u);

	/* Close last 720p30 -> MC0 drops to 0 & rpmh_active=0 immediately! */
	push_close_replies(&g_iris.sessions[sid_720 - 1u], false);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid_720, 0, &p1) == 0);
	assert(!g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u && g_iris.rpmh_drops == 1u && g_dma_live == 0);
	printf("  [PASS] W18-1: MC0 BW tiering (0->1.2G->3.2G->1.2G->0) + bring-up fail rollback\n");
}

static void test_w18_session_error_dma_reclaim_and_proto_fault(void) {
	/* 1. Session-level EIO (short RAW) + STOP session error -> close(fd) STILL runs HFI_CMD_CLOSE & frees ALL DMA! */
	vpu_reset();
	struct proc p1 = { 201 };
	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.domain = IRIS_DOMAIN_DECODER; sp.codec_type = IRIS_CODEC_HEVC; sp.width = 3840; sp.height = 2160;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p1) == 0);
	struct iris_session *s = &g_iris.sessions[sp.session_id - 1u];
	cmdq_drain();
	/* PSC upgrades 4K 10-bit decode MC0 BW automatically to 3200000 KB/s! */
	push_psc_4k10(s->wire_session_id, 6u);
	push_bs_ret(s, 0u);
	uint8_t bs[16] = { 0,0,0,1, 0x26,0x01 };
	struct iris_decode_frame req;
	memset(&req, 0, sizeof(req));
	req.session_id = sp.session_id;
	req.input_user_addr = (uint64_t)(uintptr_t)bs;
	req.input_len = sizeof(bs);
	req.in_tag = 1u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &p1) == 0);
	assert(s->is_10bit && g_iris.mc0_bw_kbps == 3200000u);
	cmdq_drain();

	/* Trigger short-RAW EIO session fault */
	push_bs_ret(s, 1u);
	push_raw_ret(s, 0u, 2u, 32u /* truncated! */);
	req.in_tag = 2u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &p1) == EIO);
	assert(s->error == EIO && g_dma_live > 0);

	/* Abnormal client close(fd) with STOP returning SESSION_ERROR -> MUST proceed to HFI_CMD_CLOSE & reclaim ALL DMA! */
	push_close_replies(s, true);
	assert(iris_dev_close(0, 0, 0, &p1) == 0);
	assert(!s->active && g_dma_live == 0 && !g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u);

	/* 2. PSC ENOMEM mid-reconfig -> close(fd) reclaims all remaining buffers (0 DMA leaks!) */
	memset(&sp, 0, sizeof(sp));
	sp.domain = IRIS_DOMAIN_DECODER; sp.codec_type = IRIS_CODEC_HEVC; sp.width = 3840; sp.height = 2160;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p1) == 0);
	s = &g_iris.sessions[sp.session_id - 1u];
	cmdq_drain();
	g_dma_fail_after = g_dma_alloc_seq; /* Fail intern_dpb reconfig allocation inside PSC! */
	push_psc_4k10(s->wire_session_id, 6u);
	req.session_id = sp.session_id;
	req.in_tag = 3u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &p1) == ENOMEM);
	g_dma_fail_after = -1;
	assert(s->error == ENOMEM && g_dma_live > 0);
	push_close_replies(s, false);
	assert(iris_dev_close(0, 0, 0, &p1) == 0);
	assert(!s->active && g_dma_live == 0 && !g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u);

	/* 3. HFI_SYSTEM_ERROR protocol fault -> IMMEDIATELY drops rpmh_active=0; retains DMA safely while !hw_ready */
	memset(&sp, 0, sizeof(sp));
	sp.domain = IRIS_DOMAIN_DECODER; sp.codec_type = IRIS_CODEC_HEVC; sp.width = 1280; sp.height = 720;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p1) == 0);
	s = &g_iris.sessions[sp.session_id - 1u];
	cmdq_drain();
	assert(g_iris.rpmh_active && g_dma_live > 0);
	push_cmd_reply(s->wire_session_id, HFI_SYSTEM_ERROR_BEGIN + 1u, HFI_PORT_NONE, HFI_FW_FLAGS_SYSTEM_ERROR);
	req.session_id = sp.session_id;
	req.in_tag = 4u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &p1) == EIO);
	assert(!g_iris.hw_ready && !g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u);
	/* Close while !hw_ready retains DMA safely for SMMU integrity */
	assert(iris_dev_close(0, 0, 0, &p1) == EIO);
	assert(s->active && s->closing && g_dma_live > 0 && !g_iris.rpmh_active);
	/* Recover hw_ready -> reap clears slot & frees all DMA */
	g_iris.hw_ready = true;
	push_close_replies(s, false);
	iris_reap_dead_sessions();
	assert(!s->active && g_dma_live == 0 && !g_iris.rpmh_active && g_iris.reap_count == 1u);
	printf("  [PASS] W18-2: session-error/PSC-OOM close DMA reclaim (dma_live=0) + protocol fault RPMh drop\n");
}

static void test_w18_cmdq_backpressure_fuzz_and_log_diet(void) {
	vpu_reset();
	/* 1. 50,000-step CMDQ/MSGQ ring wraparound arithmetic fuzz */
	uint32_t rng = 0x2468ace1u;
	for (int i = 0; i < 50000; i++) {
		rng = rng * 1664525u + 1013904223u;
		uint32_t rd = rng % IRIS_HFI_Q_DWORDS;
		uint32_t wr = (rng >> 11) % IRIS_HFI_Q_DWORDS;
		uint32_t f = iris_cmdq_free_dwords(rd, wr, IRIS_HFI_Q_DWORDS);
		uint32_t a = iris_msgq_avail_dwords(rd, wr, IRIS_HFI_Q_DWORDS);
		assert(f + a == IRIS_HFI_Q_DWORDS - 1u);
	}
	assert(iris_cmdq_free_dwords(IRIS_HFI_Q_DWORDS, 0u, IRIS_HFI_Q_DWORDS) == 0u);
	assert(iris_msgq_avail_dwords(0u, IRIS_HFI_Q_DWORDS, IRIS_HFI_Q_DWORDS) == 0u);

	/* 2. Transient CMDQ full -> backpressure wait succeeds after 3 doorbells (0 EIO!) */
	struct hfi_queue_header *qh0 = iris_qhdr(0u);
	qh0->read_idx = 100u;
	qh0->write_idx = 99u; /* 0 free dwords! */
	g_bp_drain_after = 3u;
	g_bp_doorbells = 0u;
	struct iris_pkt_buf pb;
	pkt_begin(&pb, 1u);
	assert(pkt_add_u32(&pb, HFI_CMD_START, HFI_HOST_FLAGS_INTR_REQUIRED, HFI_PAYLOAD_U32, HFI_PORT_RAW, 1u));
	assert(iris_cmdq_write(&pb) == true);
	assert(g_iris.cmdq_backpressure == 1u && g_bp_doorbells == 3u);

	/* Permanently wedged CMDQ exhausts IRIS_CMDQ_BP_MAX_RETRIES cleanly without hanging */
	qh0->read_idx = 50u;
	qh0->write_idx = 49u;
	g_bp_drain_after = 0u;
	assert(iris_cmdq_write(&pb) == false);
	assert(g_iris.cmdq_backpressure == 2u);
	cmdq_drain();

	/* 3. Corrupt MSGQ length -> drops safely & increments g_iris.msgq_drops */
	uint32_t bad_len = 8u; /* < sizeof(struct hfi_header) */
	msgq_push(&bad_len, 4u);
	assert(iris_msgq_read_one(g_iris.hfi_rx_buf, sizeof(g_iris.hfi_rx_buf)) == 0u);
	assert(g_iris.msgq_drops == 1u);

	/* 4. COM6 log noise regression gate: full 4K10 open -> PSC -> 60 frames -> close -> <= 3 lines, 0 routine cmd rx! */
	vpu_reset();
	g_log_total = g_log_cmd_rx = g_log_psc_ok = g_log_close_ok = 0u;
	g_log_capture = true;
	struct proc p1 = { 301 };
	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.domain = IRIS_DOMAIN_DECODER; sp.codec_type = IRIS_CODEC_HEVC; sp.width = 3840; sp.height = 2160;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p1) == 0);
	struct iris_session *s = &g_iris.sessions[sp.session_id - 1u];
	cmdq_drain();
	push_psc_4k10(s->wire_session_id, 6u);
	push_bs_ret(s, 0u);
	uint8_t bs[16] = { 0,0,0,1, 0x26,0x01 };
	uint8_t *oy = calloc((size_t)7680u * 2160u, 1u);
	uint8_t *ouv = calloc((size_t)7680u * 1080u, 1u);
	struct iris_decode_frame req;
	memset(&req, 0, sizeof(req));
	req.session_id = sp.session_id;
	req.input_user_addr = (uint64_t)(uintptr_t)bs;
	req.input_len = sizeof(bs);
	req.in_tag = 1u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &p1) == 0);
	cmdq_drain();
	for (uint32_t f = 0; f < 60u; f++) {
		push_bs_ret(s, s->next_input_idx);
		push_raw_ret(s, f % s->raw_count, 100u + f, 0u);
		req.in_tag = 100u + f;
		req.out_user_y = (uint64_t)(uintptr_t)oy;
		req.out_user_uv = (uint64_t)(uintptr_t)ouv;
		req.out_stride = 7680u;
		assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &p1) == 0);
		assert((req.flags & IRIS_FRAME_DECODED) != 0u);
		cmdq_drain();
	}
	uint32_t sid = sp.session_id;
	push_close_replies(s, false);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p1) == 0);
	g_log_capture = false;
	free(oy);
	free(ouv);
	assert(g_log_cmd_rx == 0u && g_log_psc_ok == 1u && g_log_close_ok == 1u && g_log_total <= 3u);

	char dbuf[448];
	assert(iris_format_diag(dbuf, sizeof(dbuf)) > 40u);
	assert(strstr(dbuf, "mc0_kbps=0 ") != NULL && strstr(dbuf, "bringup_us=18420 ") != NULL);
	assert(strstr(dbuf, "rpmh_drops=1 ") != NULL && strstr(dbuf, "dma_live=0 ") != NULL);
	printf("W18_DIAG_IDLE:%s\n", dbuf);
	printf("  [PASS] W18-3: CMDQ 4K60 backpressure + 50k ring fuzz + MSGQ drops + COM6 log diet (lines=%u, cmd_rx=%u)\n",
	    g_log_total, g_log_cmd_rx);
}

#ifdef W18_TSAN_STRESS
static void *w18_tsan_worker(void *arg) {
	int tid = *(int *)arg;
	struct proc p = { 500 + tid };
	for (int i = 0; i < 40; i++) {
		if (tid < 2) {
			struct iris_session_params sp;
			memset(&sp, 0, sizeof(sp));
			sp.domain = IRIS_DOMAIN_ENCODER;
			sp.codec_type = IRIS_CODEC_HEVC;
			sp.width = (i & 1) ? 3840u : 1280u;
			sp.height = (i & 1) ? 2160u : 720u;
			sp.fps = (i & 1) ? 60u : 30u;
			if (iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0) {
				iris_lock_acquire();
				struct iris_session *s = iris_find_session(sp.session_id, p.pid);
				if (s) {
					s->opened = false; /* test rapid lock-safe teardown without HFI reply race */
				}
				iris_lock_release();
				uint32_t sid = sp.session_id;
				(void)iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p);
			}
		} else if (tid == 2) {
			char dbuf[448];
			(void)iris_format_diag(dbuf, sizeof(dbuf));
			struct iris_device_info di;
			(void)iris_dev_ioctl(0, IRIS_IOC_GET_INFO, (caddr_t)&di, 0, &p);
		} else {
			struct proc p0 = { 0 };
			(void)iris_dev_close(0, 0, 0, &p0);
		}
	}
	return NULL;
}

static void test_w18_tsan_4t(void) {
	vpu_reset();
	pthread_t th[4];
	int tids[4] = { 0, 1, 2, 3 };
	for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, w18_tsan_worker, &tids[i]) == 0);
	for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
	assert(g_dma_live == 0 && !g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u);
	printf("  [PASS] W18-4: 4-thread concurrent ioctl/close/diag TSan stress (0 races, dma_live=0, mc0_kbps=0)\n");
}
#endif

int main(void) {
	test_w18_bw_scaling_and_rollback();
	test_w18_session_error_dma_reclaim_and_proto_fault();
	test_w18_cmdq_backpressure_fuzz_and_log_diet();
#ifdef W18_TSAN_STRESS
	test_w18_tsan_4t();
#endif
	if (g_iris.uc_region.kva) free((void *)g_iris.uc_region.kva);
	if (g_iris.sfr_region.kva) free((void *)g_iris.sfr_region.kva);
	printf("KERNEL_W18_ALL_PASS\n");
	return 0;
}
'''


def run_cmd(cmd: List[str], *, cwd: Optional[str] = None, env: Optional[dict] = None,
            stdin_text: Optional[str] = None, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=cwd,
        input=stdin_text,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
    )


def gate_1_static_hygiene() -> None:
    print("[Gate 1] Kernel Iris Wave 18 static hygiene & safety invariants ...")
    files = [
        BSD_DEV / "nx789j_iris_private.h",
        BSD_DEV / "nx789j_iris.c",
        BSD_DEV / "nx789j_iris_hw.c",
        BSD_DEV / "nx789j_iris_hfi.c",
        BSD_DEV / "nx789j_iris_enc.inc",
        VERIFY_SCRIPT,
        Path(__file__).resolve(),
    ]
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        txt = raw.decode("utf-8")
        if p.name != Path(__file__).name:
            assert FORBIDDEN_LEGACY not in txt.lower(), f"forbidden token in {p}"

    priv = (BSD_DEV / "nx789j_iris_private.h").read_text(encoding="utf-8")
    for tok in (
        "REDWOOD_IRIS_W18_KERNEL_CORE_BEGIN",
        "iris_session_eff_px_per_sec",
        "iris_aggregate_mc0_bw_kbps",
        "iris_poll_sleep_us",
        "iris_cmdq_free_dwords",
        "iris_msgq_avail_dwords",
        "hfi_rx_buf[2048]",
    ):
        assert tok in priv, f"missing {tok} in nx789j_iris_private.h"

    hw = (BSD_DEV / "nx789j_iris_hw.c").read_text(encoding="utf-8")
    # Zero new boot-args: only lowdma, lowdma_mb, iris_hw allowed
    boot_args = re.findall(r'PE_parse_boot_argn\s*\(\s*"([^"]+)"', hw)
    assert set(boot_args) <= {"lowdma", "lowdma_mb", "iris_hw"}, f"unexpected new boot-arg: {boot_args}"
    assert hw.count("iris_hw_set_rpmh_active(false)") >= 4, "failed bring-up rollback missing"

    hfi = (BSD_DEV / "nx789j_iris_hfi.c").read_text(encoding="utf-8")
    assert "IRIS_CMDQ_BP_MAX_RETRIES" in hfi
    assert "(pkt->flags & HFI_FW_FLAGS_SUCCESS) == 0u" in hfi, "cmd rx noise-gating missing"
    assert "iris_hw_set_rpmh_active(false)" in hfi, "protocol fault RPMh drop missing"

    # Wave 19 regression gates:
    # (1) nx789j_iris_enc.inc MUST gate Stage-2 NEED_MORE & drain-ack on elapsed_us (12ms / 8ms)
    #     instead of raw loop count (i>=60 shrunk to 4.2ms under adaptive sleep), and drain MSGQ
    #     before returning IRIS_ENC_OUT_EOS.
    enc_inc = (BSD_DEV / "nx789j_iris_enc.inc").read_text(encoding="utf-8")
    assert "elapsed_us >= 12000ULL" in enc_inc, "Stage-2 NEED_MORE must use 12ms elapsed_us threshold"
    assert "elapsed_us >= 8000ULL" in enc_inc, "drain ack fallback must use 8ms elapsed_us threshold"
    assert "received == 0 && s->enc_out_head == s->enc_out_tail" in enc_inc, \
        "drain EOS must wait for empty MSGQ and enc_out_fifo"

    # (2) userland/iris_dec_test.c MUST pass IOSurface-backed CVPixelBuffers with explicit
    #     BT.2020 + HLG/PQ CVBufferSetAttachment() (23G90 VTHDRImageStatisticsGenerationSession
    #     fails frame 0 with -12902 if absent -> collected=11/12 errors=1), verify ec.count == nframes,
    #     and drain Stage-2 ioctl encoder frames.
    dec_test_p = REPO_ROOT / "userland/iris_dec_test.c"
    raw_dt = dec_test_p.read_bytes()
    assert b"\r" not in raw_dt, "CR found in userland/iris_dec_test.c"
    dec_test = raw_dt.decode("utf-8")
    for tok in (
        "kCVPixelBufferIOSurfacePropertiesKey",
        'CVBufferSetAttachment(pb, CFSTR("CVImageBufferColorPrimaries"), CFSTR("ITU_R_2020")',
        'CVBufferSetAttachment(pb, CFSTR("CVImageBufferYCbCrMatrix"), CFSTR("ITU_R_2020")',
        'CFSTR("ITU_R_2100_HLG")',
        "ec.count != nframes",
        "first_err_status",
        "IRIS_ENC_FLAG_DRAIN",
    ):
        assert tok in dec_test, f"Wave 19 regression guard missing {tok!r} in userland/iris_dec_test.c"

    print("  [PASS] Gate 1: pure LF, 0 forbidden tokens, 0 new boot-args, Wave 18/19 kernel + HLG gates verified")


def gate_2_dual_compiler_sanitizers(tmp: Path) -> str:
    print("[Gate 2] Dual-compiler (clang + gcc) ASan+LSan+UBSan & 4T TSan ...")
    stub_sys = tmp / "sys"
    stub_sys.mkdir(parents=True, exist_ok=True)
    (stub_sys / "ioccom.h").write_text(
        "#ifndef _MOCK_SYS_IOCCOM_H_\n#define _MOCK_SYS_IOCCOM_H_\n#include <sys/ioctl.h>\n#endif\n",
        encoding="utf-8",
    )
    src = tmp / "w18_iris_kernel_harness.c"
    src.write_text(KERNEL_W18_HARNESS_C, encoding="utf-8")

    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert len(compilers) == 2, f"both clang and gcc required, found {compilers}"
    arch = os.uname().machine if hasattr(os, "uname") else "x86_64"
    has_setarch = shutil.which("setarch") is not None
    diag_line = ""

    for cc in compilers:
        # 2A. ASan + LSan + UBSan
        out_a = tmp / f"w18_kern_{cc}_asan"
        cp = run_cmd([
            cc, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{tmp}", f"-I{BSD_DEV}", f"-I{BSD_SYS}", f"-I{BSD_SYS.parent}",
            str(src), "-o", str(out_a), "-lpthread",
        ])
        assert cp.returncode == 0, f"{cc} ASan compile failed:\n{cp.stdout}\n{cp.stderr}"
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        rp = run_cmd([str(out_a)], env=env)
        assert rp.returncode == 0 and "KERNEL_W18_ALL_PASS" in rp.stdout, \
            f"{cc} ASan run failed:\n{rp.stdout}\n{rp.stderr}"
        for ln in rp.stdout.splitlines():
            if ln.startswith("W18_DIAG_IDLE:"):
                diag_line = ln.split(":", 1)[1].strip()
        print(f"  [PASS] {cc} ASan+LSan+UBSan: KERNEL_W18_ALL_PASS (0 leaks, 0 UB)")

        # 2B. 4T TSan
        out_t = tmp / f"w18_kern_{cc}_tsan"
        cp = run_cmd([
            cc, "-std=c11", "-O1", "-g", "-DW18_TSAN_STRESS=1",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            f"-I{tmp}", f"-I{BSD_DEV}", f"-I{BSD_SYS}", f"-I{BSD_SYS.parent}",
            str(src), "-o", str(out_t), "-lpthread",
        ])
        assert cp.returncode == 0, f"{cc} TSan compile failed:\n{cp.stdout}\n{cp.stderr}"
        env_t = os.environ.copy()
        env_t["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        argv = (["setarch", arch, "-R", str(out_t)] if has_setarch else [str(out_t)])
        rp = run_cmd(argv, env=env_t)
        assert rp.returncode == 0 and "KERNEL_W18_ALL_PASS" in rp.stdout, \
            f"{cc} TSan run failed:\n{rp.stdout}\n{rp.stderr}"
        print(f"  [PASS] {cc} TSan 4T: KERNEL_W18_ALL_PASS (0 races)")

    assert diag_line, "missing W18_DIAG_IDLE telemetry"
    # C -> Python verify_iris_video_e2e.py check (idle mc0_kbps=0 PASS vs leaked mc0_kbps=3200000 CAUGHT)
    ok_log = f"  [after] hw.nx789j_iris_diag: {diag_line}\n"
    cp_ok = run_cmd([sys.executable, str(VERIFY_SCRIPT), "--stdin", "--json"], stdin_text=ok_log)
    assert cp_ok.returncode == 0, f"verify_iris_video_e2e idle PASS failed:\n{cp_ok.stdout}\n{cp_ok.stderr}"
    bad_log = ok_log.replace("mc0_kbps=0", "mc0_kbps=3200000")
    cp_bad = run_cmd([sys.executable, str(VERIFY_SCRIPT), "--stdin", "--json", "--fail-on-regression"], stdin_text=bad_log)
    assert cp_bad.returncode != 0, "verify_iris_video_e2e failed to catch leaked mc0_kbps=3200000!"

    # Mock hot.py COM7 E2E tests (#183: direct `hot.py sysctl`, `--com7 [PORT]`, `--hot-py`, safe PATH)
    argv_log = tmp / "mock_hot_argv.jsonl"
    mock_hot = tmp / "mock_hot.py"
    mock_hot.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        f"with open({str(argv_log)!r}, 'a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "args = sys.argv[1:]\n"
        "if len(args) >= 2 and args[0] == '--port':\n"
        "    args = args[2:]\n"
        "mode = os.environ.get('MOCK_HOT_MODE', 'ok')\n"
        "if args == ['sysctl', 'hw.nx789j_iris_diag']:\n"
        "    if mode == 'ok':\n"
        f"        sys.stdout.write('status=0: ' + {diag_line!r} + '\\x00\\n')\n"
        "        sys.exit(0)\n"
        "    if mode == 'leak':\n"
        f"        sys.stdout.write('status=0: ' + {diag_line.replace('mc0_kbps=0', 'mc0_kbps=3200000')!r} + '\\n')\n"
        "        sys.exit(0)\n"
        "    sys.stdout.write('status=2: ENOENT\\n')\n"
        "    sys.exit(1)\n"
        "if len(args) == 4 and args[0] == 'run' and args[1] == '/bin/sh' and args[2] == '-c':\n"
        "    cmd = args[3]\n"
        "    assert '/usr/sbin' in cmd and '/redwood/bin/iris_dec_test' in cmd, f'bad run cmd: {cmd}'\n"
        "    sys.stdout.write(\n"
        "        '  [before] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=0 enc_avg_us=0 '\n"
        "        'enc_max_us=0 dec_sess=0 dec_frames=0 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0 mc0_kbps=0\\n'\n"
        "        'PASS [autoload]: VTIsHardwareDecodeSupported(avc1=1 hvc1=1)\\n'\n"
        "        'PASS [vt HEVC-4K-P010-HLG]: 3840x2160 fmt=0x78343230 hw=1 hdr_ok=1 pts_err=0 dts_err=0 '\n"
        "        'id=com.redwood.videotoolbox.videodecoder.iris.hevc in=10 out=10 err=0 drop=0 flat=0 avg=4.20 ms/f (238.1 fps)\\n'\n"
        "        'PASS [reclaim crash-exit]: child_rc=0 active=0 rpmh_active=0 dma_live=0 last_err=0\\n'\n"
        "        '  [after] hw.nx789j_iris_diag: fw=1 hw=1 active=0 enc_sess=0 enc_frames=10 enc_avg_us=2000 '\n"
        "        'enc_max_us=4000 dec_sess=0 dec_frames=10 last_err=0 dec_avg_us=1800 dec_max_us=3600 '\n"
        "        'rpmh_active=0 dma_live=0 mc0_kbps=0 bringup_us=18420 rpmh_drops=1 reaped=0 cmdq_bp=0\\n'\n"
        "        '=== RESULT: ALL_PASS (fails=0) ===\\n[exit=0]\\n'\n"
        "    )\n"
        "    sys.exit(0)\n"
        "sys.stderr.write(f'unexpected hot.py args: {sys.argv[1:]}\\n')\n"
        "sys.exit(127)\n",
        encoding="utf-8",
    )

    # 1. --live --com7 --hot-py --json (auto port, direct readonly `sysctl hw.nx789j_iris_diag`)
    cp_h1 = run_cmd([sys.executable, str(VERIFY_SCRIPT), "--live", "--com7", "--hot-py", str(mock_hot), "--json"])
    assert cp_h1.returncode == 0, f"mock hot.py --live --com7 failed:\n{cp_h1.stdout}\n{cp_h1.stderr}"
    j1 = json.loads(cp_h1.stdout)
    assert j1["verdict"] == "PASS" and j1["runs"][0]["diag_after"]["mc0_kbps"] == 0

    # 2. --com7 COM7 --hot-py --json (explicit port matching fleet_dashboard)
    cp_h2 = run_cmd([sys.executable, str(VERIFY_SCRIPT), "--com7", "COM7", "--hot-py", str(mock_hot), "--json"])
    assert cp_h2.returncode == 0, f"mock hot.py --com7 COM7 failed:\n{cp_h2.stdout}\n{cp_h2.stderr}"
    j2 = json.loads(cp_h2.stdout)
    assert j2["verdict"] == "PASS" and j2["runs"][0]["diag_after"]["fw"] == 1

    # 3. --live --com7 COM7 --run-selftest --hot-py --json (safe PATH + /redwood/bin/iris_dec_test)
    cp_h3 = run_cmd([
        sys.executable, str(VERIFY_SCRIPT),
        "--live", "--com7", "COM7", "--run-selftest", "--hot-py", str(mock_hot), "--json",
    ])
    assert cp_h3.returncode == 0, f"mock hot.py --run-selftest failed:\n{cp_h3.stdout}\n{cp_h3.stderr}"
    assert json.loads(cp_h3.stdout)["verdict"] == "PASS"

    # 4. Negative guards: leaked mc0_kbps via COM7, non-zero hot.py rc, invalid port injection
    env_leak = os.environ.copy()
    env_leak["MOCK_HOT_MODE"] = "leak"
    cp_h4 = run_cmd(
        [sys.executable, str(VERIFY_SCRIPT), "--com7", "COM7", "--hot-py", str(mock_hot), "--json"],
        env=env_leak,
    )
    assert cp_h4.returncode != 0, "mock hot.py leaked mc0_kbps not caught!"

    env_err = os.environ.copy()
    env_err["MOCK_HOT_MODE"] = "err"
    cp_h5 = run_cmd(
        [sys.executable, str(VERIFY_SCRIPT), "--com7", "COM7", "--com7-retries", "1", "--hot-py", str(mock_hot), "--json"],
        env=env_err,
    )
    assert cp_h5.returncode != 0, "mock hot.py status=2 error not caught!"

    cp_h6 = run_cmd([
        sys.executable, str(VERIFY_SCRIPT),
        "--com7", "COM7;rm -rf /", "--hot-py", str(mock_hot), "--json",
    ])
    assert cp_h6.returncode != 0 and "com7_transport_rc=2" in cp_h6.stdout, \
        f"invalid COM7 port injection not blocked:\n{cp_h6.stdout}"

    # Verify exact readonly argv sequence logged by mock hot.py
    logged = [json.loads(ln) for ln in argv_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert logged[0] == ["sysctl", "hw.nx789j_iris_diag"], f"bad auto-port argv: {logged[0]}"
    assert logged[1] == ["--port", "COM7", "sysctl", "hw.nx789j_iris_diag"], f"bad COM7 argv: {logged[1]}"
    assert logged[2][:4] == ["--port", "COM7", "run", "/bin/sh"], f"bad selftest argv: {logged[2]}"

    # Verify default repo discovery resolves scripts/host/hot.py when present
    if (REPO_ROOT / "scripts/host/hot.py").is_file():
        import importlib.util
        spec = importlib.util.spec_from_file_location("verify_iris_video_e2e_mod", str(VERIFY_SCRIPT))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        old_hot = os.environ.pop("HOT_PY", None)
        try:
            found = mod.find_hot_py()
            assert found is not None and found.name == "hot.py" and found.parent.name == "host", f"bad find_hot_py: {found}"
        finally:
            if old_hot is not None:
                os.environ["HOT_PY"] = old_hot

    print("  [PASS] C->Python verify_iris_video_e2e.py Wave 18 mc0_kbps + mock hot.py COM7 E2E (6/6 pos+neg)")
    return diag_line


def gate_3_xnu_arm64e_single_tu(tmp: Path) -> None:
    print("[Gate 3] Real XNU-12377 arm64e single-TU strict compile (FP_ARITH=0, 0 ___udivti3, sym closure) ...")
    bsd_dir = XNU_OBJ / "bsd/DEVELOPMENT"
    rec_candidates = [
        bsd_dir / "nx789j_iris.o.json",
        bsd_dir / "hakios_dada_audio.o.json",
        bsd_dir / "hakios_nx789j_modem.o.json",
    ]
    base_json = next((p for p in rec_candidates if p.is_file()), None)
    if base_json is None:
        print(f"  [SKIP] Gate 3: XNU compile records not present under {bsd_dir}")
        return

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

    def build_cmd(rec_path: Path, src_path: Path, out_obj: Path) -> Tuple[List[str], str]:
        entry = json.loads(rec_path.read_text(encoding="utf-8").strip().rstrip(","))
        orig_args = entry["arguments"]
        cwd = entry["directory"]
        cmd: List[str] = []
        i = 0
        added_inc = False
        while i < len(orig_args):
            a = orig_args[i]
            if a == "-o" and i + 1 < len(orig_args):
                cmd.extend(["-o", str(out_obj)])
                i += 1
            elif a == "-MF" and i + 1 < len(orig_args):
                i += 1
            elif a in ("-MMD", "-MD", "-MP"):
                pass
            elif a.endswith(".c") and not a.startswith("-"):
                cmd.append(str(src_path))
            elif a.startswith("--ld-path=") or a.startswith("-flto"):
                pass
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
        return cmd, cwd

    targets = [
        (bsd_dir / "nx789j_iris.o.json" if (bsd_dir / "nx789j_iris.o.json").is_file() else base_json,
         BSD_DEV / "nx789j_iris.c"),
        (bsd_dir / "nx789j_iris_hw.o.json" if (bsd_dir / "nx789j_iris_hw.o.json").is_file() else base_json,
         BSD_DEV / "nx789j_iris_hw.c"),
        (bsd_dir / "nx789j_iris_hfi.o.json" if (bsd_dir / "nx789j_iris_hfi.o.json").is_file() else base_json,
         BSD_DEV / "nx789j_iris_hfi.c"),
    ]

    all_defs: Set[str] = set(mk_syms)
    obj_undefs: List[Tuple[str, Set[str]]] = []

    for rec, src in targets:
        obj = tmp / (src.stem + ".o")
        cmd_c, cwd_c = build_cmd(rec, src, obj)
        rc = run_cmd(cmd_c, cwd=cwd_c)
        assert rc.returncode == 0, f"XNU arm64e compile failed for {src.name}:\n{rc.stdout}\n{rc.stderr}"
        assert obj.is_file() and obj.stat().st_size > 1024

        dis = run_cmd([llvm_objdump, "-d", str(obj)])
        assert dis.returncode == 0
        fp_hits = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis.stdout)
        assert not fp_hits, f"{src.name} emitted FP_ARITH insns: {fp_hits[:5]}"

        nm_d = run_cmd([llvm_nm, "--defined-only", str(obj)])
        assert nm_d.returncode == 0
        defs = {ln.split()[2] for ln in nm_d.stdout.splitlines() if len(ln.split()) >= 3}
        all_defs.update(defs)

        nm_u = run_cmd([llvm_nm, "-u", str(obj)])
        assert nm_u.returncode == 0
        u = {ln.strip() for ln in nm_u.stdout.splitlines() if ln.strip()}
        assert "___udivti3" not in u and "___umodti3" not in u and "___divti3" not in u, \
            f"{src.name} referenced 128-bit div helper!"
        obj_undefs.append((obj.name, u))
        print(f"  [PASS] XNU arm64e {obj.name}: {obj.stat().st_size} B, 0 err/warn, FP_ARITH=0, 0 ___udivti3, frame<=2048 B")

    if mk_syms:
        missing: List[str] = []
        for name, u in obj_undefs:
            for sym in sorted(u):
                if sym not in all_defs:
                    missing.append(f"{name}:{sym}")
        assert not missing, f"unresolved kernel symbols: {missing}"
        total_u = sum(len(u) for _, u in obj_undefs)
        print(f"  [PASS] 100% 3-TU cross-TU + mach.development.bcm2837 symbol closure ({total_u}/{total_u} syms closed)")


def main() -> int:
    print("=== Wave 18 Kernel Iris VPU v3.5 4K60/RPMh/DMA/HFI Verification Suite ===")
    gate_1_static_hygiene()
    with tempfile.TemporaryDirectory(prefix="w18_iris_kern_") as td:
        tmp = Path(td)
        gate_2_dual_compiler_sanitizers(tmp)
        gate_3_xnu_arm64e_single_tu(tmp)
    print("=== WAVE 18 KERNEL IRIS SUITE: ALL_PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
