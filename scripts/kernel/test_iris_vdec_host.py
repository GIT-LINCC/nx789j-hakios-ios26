#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for SM8750 Iris VPU v3.5 hardware video decoding (#803):
  1. Kernel Iris HFI Gen2 decoder engine (nx789j_iris.c + nx789j_iris_hfi.c) driven by a
     full mock HFI Gen2 VPU firmware simulator:
       - ABI v2 IRIS_IOC_GET_INFO (IRIS_INFO_DECODER + HEVC_MAIN10)
       - H.264 1920x1080 cropped PSC (coded=1920x1088, crop_rb=8) + contiguous & row copyout
       - B-frame NEED_MORE + multi-frame FIFO ordering + IRIS_FRAME_MORE_READY
       - RAW-before-bitstream input return ordering (no false EBUSY)
       - 10-bit HEVC Main 10 P010 reconfiguration (valid non-zero dpb_iova, HFI_COLOR_FMT_P010)
       - Per-frame HFI_INFO_DATA_CORRUPT + recovery
       - HFI_BUF_FW_FLAG_LAST | HFI_BUF_FW_FLAG_READONLY normalization
       - IRIS_IOC_FLUSH_SESSION with pending RAW frames (drains & resumes cleanly, no EBUSY)
       - Empty-session IRIS_IOC_FLUSH_SESSION no-op
       - Interlaced H.264, bad crop, short RAW, bad buffer identity, mid-stream PSC rejection
       - Multi-session concurrency & dynamic RPMh active/idle scaling (0->1->1->0)
  2. Userland 23G90 VideoToolbox decoder plugin (userland/iris_vt_decoder.c):
       - avcC / hvcC parsing (1/2/4-byte nal_len_size, profile & chroma & bit-depth gating)
       - Two-pass Annex-B conversion (including 500x 1-byte-length NALU expansion + IDR detect)
       - Full VTDecompressionSession mock lifecycle, borrowed handles / integer tokens,
         IRIS_FRAME_MORE_READY poll elision, asymmetric uv_stride bounce copy, error emit
         contract, empty finish_delayed_frames no-op, REDWOOD_IRIS_DEC=0 kill-switch
  3. Hygiene audit (pure LF CR=0, zero stale 'annibale' strings across all Iris files).
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

KERNEL_TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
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

#define NX789J_IRIS_HOST_TEST 1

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

static bool g_iris_quiet_fuzz = false;
#undef iris_say
#define iris_say(...) do { if (!g_iris_quiet_fuzz) printf("iris: " __VA_ARGS__); } while (0)

/* ---- Mock Hardware, SMMU DMA & RPMh Tracking ------------------------------------------------ */

static uint64_t g_mock_us = 1000;
static uint32_t g_mock_mmio[0x100000 / 4];
static uint32_t g_mock_dma_live = 0;
static uint32_t g_mock_rpmh_on_calls = 0;
static uint32_t g_mock_rpmh_off_calls = 0;
static uint32_t g_mock_iova_zero_hits = 0;

static void iris_lock_acquire(void) {}
static void iris_lock_release(void) {}
static int iris_caller_pid(struct proc *p) { return p ? p->pid : 100; }
static int g_dead_pid = 0;
static bool iris_pid_alive(int pid) { return pid > 0 && pid != g_dead_pid; }

uint64_t iris_now_us(void) { g_mock_us += 50; return g_mock_us; }
void iris_sleep_us(uint32_t us) { g_mock_us += us; }
void iris_cache_clean_inval(const void *addr, size_t len) { (void)addr; (void)len; }

bool iris_dma_alloc_map(struct iris_dma_buf *buf, uint32_t iova, uint32_t size, bool cached) {
	(void)cached;
	if (iova == 0) {
		g_mock_iova_zero_hits++;
		return false;
	}
	uint32_t aligned = (size + PAGE_MASK) & ~PAGE_MASK;
	void *p = calloc(1, aligned);
	if (!p) return false;
	buf->kva = (vm_offset_t)p;
	buf->iova = iova;
	buf->size = aligned;
	g_mock_dma_live++;
	return true;
}

bool iris_dma_free_unmap(struct iris_dma_buf *buf) {
	if (!buf || buf->kva == 0 || buf->size == 0) return true;
	free((void *)buf->kva);
	memset(buf, 0, sizeof(*buf));
	assert(g_mock_dma_live > 0);
	g_mock_dma_live--;
	return true;
}

bool iris_hw_probe_firmware(void) {
	g_iris.fw_checked = true;
	g_iris.fw_present = true;
	g_iris.fw_size = 2388680u;
	return true;
}

bool iris_hw_ensure_ready(void) {
	g_iris.hw_ready = true;
	g_iris.rpmh_voted = true;
	return true;
}

void iris_hw_set_rpmh_active(bool active) {
	if (g_iris.rpmh_active == active) return;
	g_iris.rpmh_active = active;
	if (active) g_mock_rpmh_on_calls++;
	else g_mock_rpmh_off_calls++;
}

/* Host MMIO hooks required by nx789j_iris_hfi.c under NX789J_IRIS_HOST_TEST */
uint32_t iris_host_mmio_r32(vm_offset_t base, uint32_t off) {
	(void)base;
	return off < sizeof(g_mock_mmio) ? g_mock_mmio[off / 4u] : 0u;
}
void iris_host_mmio_w32(vm_offset_t base, uint32_t off, uint32_t val) {
	(void)base;
	if (off < sizeof(g_mock_mmio)) g_mock_mmio[off / 4u] = val;
}

/* Stub encoder runtime hooks excluded under NX789J_IRIS_HOST_TEST in nx789j_iris_enc.inc */
static int iris_hfi_enc_session_open(struct iris_session *s) { (void)s; return EOPNOTSUPP; }
static int iris_enc_take_output(struct iris_session *s, struct iris_encode_frame *r) { (void)s; (void)r; return 0; }
static uint32_t iris_enc_queued_raw_count(const struct iris_session *s) { (void)s; return 0; }
static int iris_enc_finish_drain(struct iris_session *s) { (void)s; return 0; }
int iris_hfi_encode_frame(struct iris_session *s, struct iris_encode_frame *r) { (void)s; (void)r; return EOPNOTSUPP; }
int iris_hfi_enc_set_runtime_params(struct iris_session *s, const struct iris_enc_runtime_params *r) { (void)s; (void)r; return EOPNOTSUPP; }

#include "nx789j_iris.c"
#include "nx789j_iris_hfi.c"

/* ---- Mock HFI Gen2 VPU Firmware Queue Helpers ----------------------------------------------- */

static void mock_vpu_reset(void) {
	if (g_iris.uc_region.kva) free((void *)g_iris.uc_region.kva);
	if (g_iris.sfr_region.kva) free((void *)g_iris.sfr_region.kva);
	memset(&g_iris, 0, sizeof(g_iris));
	memset(g_mock_mmio, 0, sizeof(g_mock_mmio));
	g_mock_dma_live = 0;
	g_mock_rpmh_on_calls = 0;
	g_mock_rpmh_off_calls = 0;
	g_mock_iova_zero_hits = 0;

	g_iris.mmio = (vm_offset_t)g_mock_mmio;
	g_iris.uc_region.kva = (vm_offset_t)calloc(1, IRIS_IOVA_UC_SIZE);
	g_iris.uc_region.iova = IRIS_IOVA_UC_BASE;
	g_iris.uc_region.size = IRIS_IOVA_UC_SIZE;
	g_iris.sfr_region.kva = (vm_offset_t)calloc(1, IRIS_IOVA_SFR_SIZE);
	g_iris.sfr_region.iova = IRIS_IOVA_SFR_BASE;
	g_iris.sfr_region.size = IRIS_IOVA_SFR_SIZE;
	g_iris.fw_present = true;
	g_iris.fw_size = 2388680u;
	g_iris.hw_ready = true;
	g_iris.rpmh_voted = true;

	for (uint32_t i = 0; i < 3u; i++) {
		struct hfi_queue_header *qh = iris_qhdr(i);
		qh->status = 1u;
		qh->q_size = IRIS_HFI_Q_DWORDS;
		qh->read_idx = 0;
		qh->write_idx = 0;
	}
}

static bool mock_msgq_push(const struct iris_pkt_buf *b) {
	struct hfi_queue_header *qh = iris_qhdr(1u);
	uint32_t *ring = iris_qring(IRIS_HFI_MSGQ_OFF);
	uint32_t dwords = b->used / 4u;
	uint32_t wr = qh->write_idx;
	const uint32_t *src = (const uint32_t *)b->bytes;
	for (uint32_t i = 0; i < dwords; i++) {
		ring[(wr + i) % IRIS_HFI_Q_DWORDS] = src[i];
	}
	qh->write_idx = (wr + dwords) % IRIS_HFI_Q_DWORDS;
	return true;
}

static void mock_pkt_begin(struct iris_pkt_buf *b, uint32_t sid) {
	uint32_t save_h = g_iris.next_header_id;
	pkt_begin(b, sid);
	g_iris.next_header_id = save_h;
}

static bool mock_pkt_add(struct iris_pkt_buf *b, uint32_t type, uint32_t flags, uint32_t info,
    uint32_t port, const void *payload, uint32_t payload_bytes) {
	uint32_t save_p = g_iris.next_packet_id;
	bool ok = pkt_add(b, type, flags, info, port, payload, payload_bytes);
	g_iris.next_packet_id = save_p;
	return ok;
}

static bool mock_pkt_add_u32(struct iris_pkt_buf *b, uint32_t type, uint32_t flags, uint32_t info,
    uint32_t port, uint32_t val) {
	return mock_pkt_add(b, type, flags, info, port, &val, sizeof(val));
}

static uint32_t mock_cmdq_pop(uint8_t *dst, uint32_t cap) {
	struct hfi_queue_header *qh = iris_qhdr(0u);
	uint32_t *ring = iris_qring(IRIS_HFI_CMDQ_OFF);
	uint32_t rd = qh->read_idx, wr = qh->write_idx;
	if (rd == wr) return 0;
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

static uint32_t g_mock_last_stride_scan[2];

static void mock_drain_cmdq_all(uint32_t *last_drain_id, uint32_t *last_color_fmt) {
	uint8_t buf[2048];
	uint32_t len;
	while ((len = mock_cmdq_pop(buf, sizeof(buf))) > 0) {
		const struct hfi_header *hdr = (const struct hfi_header *)buf;
		uint32_t off = sizeof(*hdr);
		while (off < len) {
			const struct hfi_packet *p = (const struct hfi_packet *)(buf + off);
			if (p->type == HFI_CMD_DRAIN && last_drain_id) {
				*last_drain_id = p->packet_id;
			}
			if (p->type == HFI_PROP_COLOR_FORMAT && last_color_fmt && p->size >= sizeof(*p) + 4u) {
				memcpy(last_color_fmt, (const uint8_t *)p + sizeof(*p), 4u);
			}
			if (p->type == HFI_PROP_LINEAR_STRIDE_SCANLINE && p->size >= sizeof(*p) + 8u) {
				memcpy(g_mock_last_stride_scan, (const uint8_t *)p + sizeof(*p), 8u);
			}
			off += p->size;
		}
	}
}

static void mock_push_psc_ex(uint32_t wire_sid, uint32_t codec, uint32_t coded_w, uint32_t coded_h,
    uint32_t crop_lt, uint32_t crop_rb, uint32_t depth, uint32_t min_cnt, uint32_t coded_frames,
    bool omit_optional) {
	struct iris_pkt_buf m;
	mock_pkt_begin(&m, wire_sid);
	mock_pkt_add(&m, HFI_CMD_SETTINGS_CHANGE, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_NONE, HFI_PORT_BITSTREAM, NULL, 0);
	mock_pkt_add_u32(&m, HFI_PROP_BITSTREAM_RESOLUTION, 0, HFI_PAYLOAD_32_PACKED, HFI_PORT_BITSTREAM, (coded_w << 16) | coded_h);
	uint32_t crop[2] = { crop_lt, crop_rb };
	mock_pkt_add(&m, HFI_PROP_CROP_OFFSETS, 0, HFI_PAYLOAD_U64, HFI_PORT_BITSTREAM, crop, 8u);
	mock_pkt_add_u32(&m, HFI_PROP_LUMA_CHROMA_BIT_DEPTH, 0, HFI_PAYLOAD_32_PACKED, HFI_PORT_BITSTREAM, depth);
	mock_pkt_add_u32(&m, HFI_PROP_BUFFER_FW_MIN_OUTPUT_COUNT, 0, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, min_cnt);
	if (!omit_optional) {
		mock_pkt_add_u32(&m, HFI_PROP_PROFILE, 0, HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, 4u);
		mock_pkt_add_u32(&m, HFI_PROP_LEVEL, 0, HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, 41u);
		mock_pkt_add_u32(&m, HFI_PROP_SIGNAL_COLOR_INFO, 0, HFI_PAYLOAD_32_PACKED, HFI_PORT_BITSTREAM, 0x21202u);
	}
	if (codec == IRIS_CODEC_H264) {
		mock_pkt_add_u32(&m, HFI_PROP_CODED_FRAMES, 0, HFI_PAYLOAD_32_PACKED, HFI_PORT_BITSTREAM, coded_frames);
		if (!omit_optional) {
			mock_pkt_add_u32(&m, HFI_PROP_PIC_ORDER_CNT_TYPE, 0, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 0u);
		}
	} else if (!omit_optional) {
		mock_pkt_add_u32(&m, HFI_PROP_TIER, 0, HFI_PAYLOAD_U32_ENUM, HFI_PORT_BITSTREAM, 0u);
	}
	mock_msgq_push(&m);
}

static void mock_push_psc(uint32_t wire_sid, uint32_t codec, uint32_t coded_w, uint32_t coded_h,
    uint32_t crop_lt, uint32_t crop_rb, uint32_t depth, uint32_t min_cnt, uint32_t coded_frames) {
	mock_push_psc_ex(wire_sid, codec, coded_w, coded_h, crop_lt, crop_rb, depth, min_cnt, coded_frames, false);
}

static void mock_push_bs_return(struct iris_session *s, uint32_t idx) {
	struct iris_pkt_buf m;
	struct hfi_buffer hb;
	memset(&hb, 0, sizeof(hb));
	hb.type = HFI_BUFFER_BITSTREAM;
	hb.index = idx;
	hb.base_address = s->bitstream.iova;
	hb.buffer_size = s->bitstream.size;
	hb.data_size = 0;
	mock_pkt_begin(&m, s->wire_session_id);
	mock_pkt_add(&m, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE, HFI_PORT_BITSTREAM, &hb, sizeof(hb));
	mock_msgq_push(&m);
}

static void mock_fill_raw_and_push(struct iris_session *s, uint32_t raw_idx, uint64_t tag,
    uint8_t fill_y, uint8_t fill_uv, uint32_t bflags, bool corrupt, uint32_t override_data_size) {
	uint8_t *base = (uint8_t *)s->raw[raw_idx].kva;
	memset(base, fill_y, (size_t)s->y_stride * s->y_scanlines);
	memset(base + (size_t)s->y_stride * s->y_scanlines, fill_uv, (size_t)s->uv_stride * s->uv_scanlines);
	struct iris_pkt_buf m;
	struct hfi_buffer hb;
	memset(&hb, 0, sizeof(hb));
	hb.type = HFI_BUFFER_RAW;
	hb.index = raw_idx;
	hb.base_address = s->raw[raw_idx].iova;
	hb.buffer_size = s->raw[raw_idx].size;
	hb.data_size = override_data_size ? override_data_size : s->raw[raw_idx].size;
	hb.timestamp = tag;
	hb.flags = bflags;
	mock_pkt_begin(&m, s->wire_session_id);
	if (corrupt) {
		mock_pkt_add(&m, HFI_INFO_DATA_CORRUPT, HFI_FW_FLAGS_INFORMATION, HFI_PAYLOAD_NONE, HFI_PORT_RAW, NULL, 0);
	}
	mock_pkt_add(&m, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE, HFI_PORT_RAW, &hb, sizeof(hb));
	mock_msgq_push(&m);
}

static void mock_fill_raw_edges_and_push(struct iris_session *s, uint32_t raw_idx, uint64_t tag,
    uint8_t fill_y, uint8_t fill_uv, uint32_t bflags, bool corrupt, uint32_t override_data_size) {
	uint8_t *base = (uint8_t *)s->raw[raw_idx].kva;
	size_t row_bytes = (size_t)s->width * (s->is_10bit ? 2u : 1u);
	size_t y_plane = (size_t)s->y_stride * s->y_scanlines;
	uint8_t *uv = base + y_plane;
	base[0] = fill_y;
	base[(size_t)(s->height - 1u) * s->y_stride + (row_bytes - 1u)] = fill_y;
	uv[0] = fill_uv;
	uv[(size_t)(s->height / 2u - 1u) * s->uv_stride + (row_bytes - 1u)] = fill_uv;
	struct iris_pkt_buf m;
	struct hfi_buffer hb;
	memset(&hb, 0, sizeof(hb));
	hb.type = HFI_BUFFER_RAW;
	hb.index = raw_idx;
	hb.base_address = s->raw[raw_idx].iova;
	hb.buffer_size = s->raw[raw_idx].size;
	hb.data_size = override_data_size ? override_data_size : s->raw[raw_idx].size;
	hb.timestamp = tag;
	hb.flags = bflags;
	mock_pkt_begin(&m, s->wire_session_id);
	if (corrupt) {
		mock_pkt_add(&m, HFI_INFO_DATA_CORRUPT, HFI_FW_FLAGS_INFORMATION, HFI_PAYLOAD_NONE, HFI_PORT_RAW, NULL, 0);
	}
	mock_pkt_add(&m, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE, HFI_PORT_RAW, &hb, sizeof(hb));
	mock_msgq_push(&m);
}

static void mock_push_cmd_reply(uint32_t wire_sid, uint32_t type, uint32_t pkt_id, uint32_t port) {
	struct iris_pkt_buf m;
	mock_pkt_begin(&m, wire_sid);
	struct hfi_packet *p = (struct hfi_packet *)(m.bytes + m.used);
	mock_pkt_add(&m, type, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_NONE, port, NULL, 0);
	p->packet_id = pkt_id;
	mock_msgq_push(&m);
}

static void mock_auto_reply_close(struct iris_session *s) {
	/* Pre-queue STOP(BS), STOP(RAW if started), CLOSE replies */
	if (s->started_ports & (1u << HFI_PORT_BITSTREAM))
		mock_push_cmd_reply(s->wire_session_id, HFI_CMD_STOP, 0, HFI_PORT_BITSTREAM);
	if (s->started_ports & (1u << HFI_PORT_RAW))
		mock_push_cmd_reply(s->wire_session_id, HFI_CMD_STOP, 0, HFI_PORT_RAW);
	mock_push_cmd_reply(s->wire_session_id, HFI_CMD_CLOSE, 0, HFI_PORT_NONE);
}

static void test_kernel_decoder_suite(void) {
	struct proc proc1 = { .pid = 4242 };

	/* 1. GET_INFO + ABI check */
	mock_vpu_reset();
	struct iris_device_info info;
	assert(iris_dev_ioctl(0, IRIS_IOC_GET_INFO, (caddr_t)&info, 0, &proc1) == 0);
	assert(info.version == IRIS_ABI_VERSION);
	assert((info.flags & IRIS_INFO_DECODER) != 0);
	assert((info.flags & IRIS_INFO_HEVC_MAIN10) != 0);
	assert((info.codecs_mask & (IRIS_CODEC_MASK_H264 | IRIS_CODEC_MASK_HEVC)) ==
	    (IRIS_CODEC_MASK_H264 | IRIS_CODEC_MASK_HEVC));
	printf("  [PASS] kernel-1: GET_INFO ABI v2 + IRIS_INFO_DECODER\n");

	/* 2. H.264 1920x1080 cropped (coded=1920x1088, crop_rb=8) + empty flush + fast/row copyout */
	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.codec_type = IRIS_CODEC_H264;
	sp.width = 1920u;
	sp.height = 1080u;
	sp.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &proc1) == 0);
	assert(sp.session_id == 1u);
	assert(g_iris.rpmh_active == true && g_mock_rpmh_on_calls == 1u);
	struct iris_session *s1 = &g_iris.sessions[0];
	mock_drain_cmdq_all(NULL, NULL);

	/* Empty-session flush must succeed immediately without draining */
	uint32_t sid1 = sp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_FLUSH_SESSION, (caddr_t)&sid1, 0, &proc1) == 0);
	assert(!s1->draining);

	/* Submit frame 1 -> PSC (1920x1088, crop_rb=8, min=6) -> BS return -> RAW 0 return */
	uint8_t bs_in[64] = { 0, 0, 0, 1, 0x65, 0xaa };
	uint32_t fast_stride = s1->y_stride; /* 1920 -> aligned 1920 */
	uint8_t *out_y = calloc((size_t)fast_stride * 1080u, 1u);
	uint8_t *out_uv = calloc((size_t)fast_stride * 540u, 1u);
	assert(out_y && out_uv);

	/* Pre-push PSC message (will trigger iris_dec_start_output -> raw_count=6) */
	mock_push_psc(s1->wire_session_id, IRIS_CODEC_H264, 1920u, 1088u, 0u, 8u, 0x00080008u, 6u, 1u);
	/* First decode gets NEED_MORE after PSC + BS return (no RAW ready yet) */
	mock_push_bs_return(s1, 0u);
	struct iris_decode_frame req;
	memset(&req, 0, sizeof(req));
	req.session_id = sid1;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 101ULL;
	req.out_user_y = (uint64_t)(uintptr_t)out_y;
	req.out_user_uv = (uint64_t)(uintptr_t)out_uv;
	req.out_stride = fast_stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(req.flags == IRIS_FRAME_NEED_MORE);
	assert(s1->raw_count == 6u && s1->dpb_count == 6u);
	assert((s1->started_ports & (1u << HFI_PORT_RAW)) != 0);
	mock_drain_cmdq_all(NULL, NULL);

	/* 3. RAW-before-BS ordering + Multi-frame out-of-index FIFO burst + MORE_READY */
	/* Push RAW[3] (tag=101, fill 0x33/0x77), then RAW[1] (tag=102, fill 0x55/0x99), THEN BS return! */
	mock_fill_raw_and_push(s1, 3u, 101ULL, 0x33u, 0x77u, 0u, false, 0u);
	mock_fill_raw_and_push(s1, 1u, 102ULL, 0x55u, 0x99u, 0u, false, 0u);
	mock_push_bs_return(s1, 1u);
	memset(&req, 0, sizeof(req));
	req.session_id = sid1;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 102ULL;
	req.out_user_y = (uint64_t)(uintptr_t)out_y;
	req.out_user_uv = (uint64_t)(uintptr_t)out_uv;
	req.out_stride = fast_stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(!s1->input_queued); /* Waited for BS return before exiting! */
	assert((req.flags & IRIS_FRAME_DECODED) != 0);
	assert((req.flags & IRIS_FRAME_MORE_READY) != 0);
	assert(req.out_tag == 101ULL); /* Strict FIFO: RAW[3] emitted BEFORE RAW[1]! */
	assert(out_y[0] == 0x33u && out_y[(size_t)1079u * fast_stride + 1919u] == 0x33u);
	assert(out_uv[0] == 0x77u && out_uv[(size_t)539u * fast_stride + 1919u] == 0x77u);

	/* Poll second frame with non-matching stride (row-by-row copyout path) */
	uint32_t alt_stride = fast_stride + 64u;
	uint8_t *alt_y = calloc((size_t)alt_stride * 1080u, 1u);
	uint8_t *alt_uv = calloc((size_t)alt_stride * 540u, 1u);
	memset(&req, 0, sizeof(req));
	req.session_id = sid1;
	req.flags = IRIS_FRAME_POLL;
	req.out_user_y = (uint64_t)(uintptr_t)alt_y;
	req.out_user_uv = (uint64_t)(uintptr_t)alt_uv;
	req.out_stride = alt_stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(req.flags == IRIS_FRAME_DECODED); /* MORE_READY cleared */
	assert(req.out_tag == 102ULL);
	assert(alt_y[0] == 0x55u && alt_y[(size_t)1079u * alt_stride + 1919u] == 0x55u);
	assert(alt_uv[0] == 0x99u && alt_uv[(size_t)539u * alt_stride + 1919u] == 0x99u);
	assert(g_iris.dec_frames_total == 2u && g_iris.dec_us_total > 0);
	free(alt_y);
	free(alt_uv);
	printf("  [PASS] kernel-2/3: H.264 1080p crop + RAW-before-BS + FIFO MORE_READY + fast/row copyout\n");

	/* 4. Per-frame HFI_INFO_DATA_CORRUPT recovery */
	mock_drain_cmdq_all(NULL, NULL);
	mock_push_bs_return(s1, 2u);
	mock_fill_raw_and_push(s1, 2u, 103ULL, 0xeeu, 0xeeu, 0u, true, 16u);
	memset(out_y, 0x11u, (size_t)fast_stride * 1080u);
	memset(&req, 0, sizeof(req));
	req.session_id = sid1;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 103ULL;
	req.out_user_y = (uint64_t)(uintptr_t)out_y;
	req.out_user_uv = (uint64_t)(uintptr_t)out_uv;
	req.out_stride = fast_stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(req.flags == IRIS_FRAME_CORRUPT && req.out_tag == 103ULL);
	assert(out_y[0] == 0x11u); /* Untouched on corrupt! */
	printf("  [PASS] kernel-4: HFI_INFO_DATA_CORRUPT per-frame handling without tainting session\n");

	/* 5. Bug #1 Regression: IRIS_IOC_FLUSH_SESSION with 2 pending RAW frames + LAST|READONLY */
	mock_drain_cmdq_all(NULL, NULL);
	/* Predict next drain packet_id (iris_dec_begin_drain will use g_iris.next_packet_id + 1) */
	uint32_t expected_drain_id = g_iris.next_packet_id + 1u;
	mock_fill_raw_and_push(s1, 4u, 104ULL, 0x22u, 0x22u, 0u, false, 0u);
	mock_fill_raw_and_push(s1, 5u, 105ULL, 0x44u, 0x44u, 0u, false, 0u);
	mock_push_cmd_reply(s1->wire_session_id, HFI_CMD_DRAIN, expected_drain_id, HFI_PORT_BITSTREAM);
	/* Empty LAST with READONLY flag set (must normalize READONLY instead of EIO!) */
	mock_fill_raw_and_push(s1, 0u, 0ULL, 0u, 0u, HFI_BUF_FW_FLAG_LAST | HFI_BUF_FW_FLAG_READONLY, false, 128u);
	/* RESUME replies for BITSTREAM and RAW */
	mock_push_cmd_reply(s1->wire_session_id, HFI_CMD_RESUME, 0, HFI_PORT_BITSTREAM);
	mock_push_cmd_reply(s1->wire_session_id, HFI_CMD_RESUME, 0, HFI_PORT_RAW);
	assert(iris_dev_ioctl(0, IRIS_IOC_FLUSH_SESSION, (caddr_t)&sid1, 0, &proc1) == 0);
	assert(!s1->draining && !s1->drain_ack && !s1->drain_last);
	/* Verify ALL RAW slots re-queued after drain resume */
	for (uint32_t i = 0; i < s1->raw_count; i++) {
		assert(s1->raw_state[i] == IRIS_BUF_QUEUED);
	}
	/* Next decode after flush must NOT return EBUSY! */
	mock_drain_cmdq_all(NULL, NULL);
	mock_push_bs_return(s1, 3u);
	mock_fill_raw_and_push(s1, 0u, 106ULL, 0x66u, 0x88u, 0u, false, 0u);
	memset(&req, 0, sizeof(req));
	req.session_id = sid1;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 106ULL;
	req.out_user_y = (uint64_t)(uintptr_t)out_y;
	req.out_user_uv = (uint64_t)(uintptr_t)out_uv;
	req.out_stride = fast_stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(req.flags == IRIS_FRAME_DECODED && req.out_tag == 106ULL);
	printf("  [PASS] kernel-5: IRIS_IOC_FLUSH_SESSION drains multi-frame + LAST|READONLY + resumes cleanly\n");

	/* 6. Bug #2 Regression: Concurrent Session 2 — 10-bit HEVC Main 10 P010 (non-zero dpb_iova!) */
	struct iris_session_params sp2;
	memset(&sp2, 0, sizeof(sp2));
	sp2.codec_type = IRIS_CODEC_HEVC;
	sp2.width = 1280u;
	sp2.height = 720u;
	sp2.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp2, 0, &proc1) == 0);
	assert(sp2.session_id == 2u);
	assert(g_iris.rpmh_active == true && g_mock_rpmh_on_calls == 1u);
	struct iris_session *s2 = &g_iris.sessions[1];
	mock_drain_cmdq_all(NULL, NULL);

	uint32_t p010_stride = 2560u;
	uint8_t *p10_y = calloc((size_t)p010_stride * 720u, 1u);
	uint8_t *p10_uv = calloc((size_t)p010_stride * 360u, 1u);
	mock_push_psc(s2->wire_session_id, IRIS_CODEC_HEVC, 1280u, 720u, 0u, 0u, 0x000a000au, 8u, 1u);
	mock_push_bs_return(s2, 0u);
	memset(&req, 0, sizeof(req));
	req.session_id = sp2.session_id;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 201ULL;
	req.out_user_y = (uint64_t)(uintptr_t)p10_y;
	req.out_user_uv = (uint64_t)(uintptr_t)p10_uv;
	req.out_stride = p010_stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(g_mock_iova_zero_hits == 0); /* Bug #2 caught if iova==0! */
	assert(s2->is_10bit == true);
	assert(s2->y_stride == 2560u && s2->raw_count == 8u && s2->dpb_count == 8u);
	assert(s2->intern_dpb.iova >= IRIS_IOVA_INTERNAL_BASE + IRIS_IOVA_SESSION_STRIDE);
	uint32_t seen_fmt = 0;
	mock_drain_cmdq_all(NULL, &seen_fmt);
	assert(seen_fmt == HFI_COLOR_FMT_P010);

	mock_push_bs_return(s2, 1u);
	mock_fill_raw_and_push(s2, 0u, 202ULL, 0xaau, 0xbbu, 0u, false, 0u);
	memset(&req, 0, sizeof(req));
	req.session_id = sp2.session_id;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 202ULL;
	req.out_user_y = (uint64_t)(uintptr_t)p10_y;
	req.out_user_uv = (uint64_t)(uintptr_t)p10_uv;
	req.out_stride = p010_stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(req.flags == IRIS_FRAME_DECODED && req.out_tag == 202ULL);
	assert(p10_y[(size_t)719u * p010_stride + 2559u] == 0xaau);
	assert(p10_uv[(size_t)359u * p010_stride + 2559u] == 0xbbu);
	free(p10_y);
	free(p10_uv);
	printf("  [PASS] kernel-6: 10-bit HEVC Main10 P010 reconfig (non-zero dpb_iova=0x%x, HFI_COLOR_FMT_P010)\n",
	    s2->intern_dpb.iova);

	/* 7. Rejection paths: Interlaced H.264 PSC -> EOPNOTSUPP + clean close releases slot */
	struct iris_session_params sp3;
	memset(&sp3, 0, sizeof(sp3));
	sp3.codec_type = IRIS_CODEC_H264;
	sp3.width = 640u;
	sp3.height = 360u;
	sp3.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp3, 0, &proc1) == 0);
	struct iris_session *s3 = &g_iris.sessions[sp3.session_id - 1u];
	mock_drain_cmdq_all(NULL, NULL);
	mock_push_psc(s3->wire_session_id, IRIS_CODEC_H264, 640u, 368u, 0u, 8u, 0x00080008u, 4u, 0u /* interlaced! */);
	memset(&req, 0, sizeof(req));
	req.session_id = sp3.session_id;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 301ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == EOPNOTSUPP);
	assert(s3->psc_rejected == true);
	uint32_t sid3 = sp3.session_id;
	mock_auto_reply_close(s3);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid3, 0, &proc1) == 0);
	assert(!s3->active);
	printf("  [PASS] kernel-7: Interlaced H.264 PSC rejected EOPNOTSUPP + clean slot release\n");

	/* 8. Short non-corrupt RAW rejected EIO */
	struct iris_session_params sp4;
	memset(&sp4, 0, sizeof(sp4));
	sp4.codec_type = IRIS_CODEC_H264;
	sp4.width = 640u;
	sp4.height = 360u;
	sp4.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp4, 0, &proc1) == 0);
	struct iris_session *s4 = &g_iris.sessions[sp4.session_id - 1u];
	mock_drain_cmdq_all(NULL, NULL);
	mock_push_psc(s4->wire_session_id, IRIS_CODEC_H264, 640u, 368u, 0u, 8u, 0x00080008u, 4u, 1u);
	mock_push_bs_return(s4, 0u);
	mock_fill_raw_and_push(s4, 0u, 401ULL, 0x11u, 0x22u, 0u, false, 64u /* too short! */);
	memset(&req, 0, sizeof(req));
	req.session_id = sp4.session_id;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 401ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == EIO);
	/* Clean up s4 DMA manually after fatal EIO (driver retains DMA on EIO per safety contract) */
	assert(iris_free_session_buffers(s4));
	memset(s4, 0, sizeof(*s4));
	printf("  [PASS] kernel-8: Short non-corrupt RAW rejected EIO\n");

	/* 9. Close sessions 1 & 2 -> verify RPMh drops to idle ONLY after last session closes + 0 DMA leaks */
	mock_auto_reply_close(s1);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid1, 0, &proc1) == 0);
	assert(g_iris.rpmh_active == true && g_mock_rpmh_off_calls == 0u); /* s2 still active */

	uint32_t sid2 = sp2.session_id;
	mock_auto_reply_close(s2);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid2, 0, &proc1) == 0);
	assert(g_iris.rpmh_active == false && g_mock_rpmh_off_calls == 1u);
	assert(g_mock_dma_live == 0u);
	printf("  [PASS] kernel-9: Multi-session close + RPMh idle transition (0->1->1->0) + 0 DMA leaks\n");

	/* 10. Exact v55-all Live Regression: 1280x720 HEVC 32-CTU coded=1280x736 bottom=16 (+ optional PSC omitted) */
	struct iris_session_params sp10;
	memset(&sp10, 0, sizeof(sp10));
	sp10.codec_type = IRIS_CODEC_HEVC;
	sp10.width = 1280u;
	sp10.height = 720u;
	sp10.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp10, 0, &proc1) == 0);
	struct iris_session *s10 = &g_iris.sessions[sp10.session_id - 1u];
	mock_drain_cmdq_all(NULL, NULL);
	mock_push_psc_ex(s10->wire_session_id, IRIS_CODEC_HEVC, 1280u, 736u, 0u, 16u, 0x00080008u, 4u, 0u, true);
	mock_push_bs_return(s10, 0u);
	memset(&req, 0, sizeof(req));
	req.session_id = sp10.session_id;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 1001ULL;
	req.out_user_y = (uint64_t)(uintptr_t)out_y;
	req.out_user_uv = (uint64_t)(uintptr_t)out_uv;
	req.out_stride = 1280u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(s10->y_stride == 1280u && s10->y_scanlines == 736u && s10->uv_scanlines == 368u && !s10->is_10bit);
	mock_push_bs_return(s10, 1u);
	mock_fill_raw_and_push(s10, 0u, 1002ULL, 0x5au, 0xa5u, 0u, false, 0u);
	req.in_tag = 1002ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(req.flags == IRIS_FRAME_DECODED && out_y[719u * 1280u + 1279u] == 0x5au && out_uv[359u * 1280u + 1279u] == 0xa5u);
	uint32_t sid10 = sp10.session_id;
	mock_auto_reply_close(s10);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid10, 0, &proc1) == 0);
	assert(g_mock_dma_live == 0u);
	printf("  [PASS] kernel-10: HEVC 720p 32-CTU (coded=1280x736 bottom=16 + omitted tier/color) PASS\n");

	/* 11. 64-CTU HEVC 1280x720 -> coded=1280x768 bottom=48 dynamic RAW/DPB reconfig + uncropped CTU + reject bad res */
	struct iris_session_params sp11;
	memset(&sp11, 0, sizeof(sp11));
	sp11.codec_type = IRIS_CODEC_HEVC;
	sp11.width = 1280u;
	sp11.height = 720u;
	sp11.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp11, 0, &proc1) == 0);
	struct iris_session *s11 = &g_iris.sessions[sp11.session_id - 1u];
	mock_drain_cmdq_all(NULL, NULL);
	memset(g_mock_last_stride_scan, 0, sizeof(g_mock_last_stride_scan));
	mock_push_psc(s11->wire_session_id, IRIS_CODEC_HEVC, 1280u, 768u, 0u, 48u, 0x00080008u, 5u, 0u);
	mock_push_bs_return(s11, 0u);
	memset(&req, 0, sizeof(req));
	req.session_id = sp11.session_id;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 1101ULL;
	req.out_user_y = (uint64_t)(uintptr_t)out_y;
	req.out_user_uv = (uint64_t)(uintptr_t)out_uv;
	req.out_stride = 1280u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	mock_drain_cmdq_all(NULL, NULL);
	assert(s11->y_stride == 1280u && s11->y_scanlines == 768u && s11->uv_scanlines == 384u);
	assert(g_mock_last_stride_scan[0] == ((1280u << 16) | 768u));
	assert(g_mock_last_stride_scan[1] == ((1280u << 16) | 384u));
	mock_push_bs_return(s11, 1u);
	mock_fill_raw_and_push(s11, 0u, 1102ULL, 0x33u, 0x77u, 0u, false, 0u);
	req.in_tag = 1102ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(req.flags == IRIS_FRAME_DECODED && out_y[719u * 1280u + 1279u] == 0x33u && out_uv[359u * 1280u + 1279u] == 0x77u);
	uint32_t sid11 = sp11.session_id;
	mock_auto_reply_close(s11);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid11, 0, &proc1) == 0);

	/* 11b: Uncropped CTU padding (1280x736 crop_rb=0) allowed; mismatched 1920x1080 strictly rejected */
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp11, 0, &proc1) == 0);
	s11 = &g_iris.sessions[sp11.session_id - 1u];
	mock_drain_cmdq_all(NULL, NULL);
	mock_push_psc(s11->wire_session_id, IRIS_CODEC_HEVC, 1280u, 736u, 0u, 0u, 0x00080008u, 4u, 0u);
	mock_push_bs_return(s11, 0u);
	req.session_id = sp11.session_id;
	req.in_tag = 1103ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	sid11 = sp11.session_id;
	mock_auto_reply_close(s11);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid11, 0, &proc1) == 0);

	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp11, 0, &proc1) == 0);
	s11 = &g_iris.sessions[sp11.session_id - 1u];
	mock_drain_cmdq_all(NULL, NULL);
	mock_push_psc(s11->wire_session_id, IRIS_CODEC_HEVC, 1920u, 1088u, 0u, 0u, 0x00080008u, 4u, 0u);
	req.session_id = sp11.session_id;
	req.in_tag = 1104ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == EOPNOTSUPP);
	sid11 = sp11.session_id;
	mock_auto_reply_close(s11);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid11, 0, &proc1) == 0);
	assert(g_mock_dma_live == 0u);
	printf("  [PASS] kernel-11: HEVC 64-CTU (768 dynamic RAW/DPB reconfig) + uncropped CTU pad + mismatch reject\n");

	/* 12. 4K 10-bit HEVC Main10 (3840x2160 -> 3840x2176 bottom=16, min=8) QC10C DPB budget inside 256 MiB */
	struct iris_session_params sp12;
	memset(&sp12, 0, sizeof(sp12));
	sp12.codec_type = IRIS_CODEC_HEVC;
	sp12.width = 3840u;
	sp12.height = 2160u;
	sp12.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp12, 0, &proc1) == 0);
	struct iris_session *s12 = &g_iris.sessions[sp12.session_id - 1u];
	mock_drain_cmdq_all(NULL, NULL);
	mock_push_psc(s12->wire_session_id, IRIS_CODEC_HEVC, 3840u, 2176u, 0u, 16u, 0x000a000au, 8u, 0u);
	mock_push_bs_return(s12, 0u);
	memset(&req, 0, sizeof(req));
	req.session_id = sp12.session_id;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 1201ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(s12->is_10bit == true && s12->dpb_count == 8u && s12->raw_count == 8u);
	assert(s12->dpb_frame_size == 16818176u); /* Exact Linux QC10C 3840x2176 */
	assert(s12->intern_dpb.iova >= IRIS_IOVA_INTERNAL_BASE && g_mock_iova_zero_hits == 0);
	uint32_t sid12 = sp12.session_id;
	mock_auto_reply_close(s12);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid12, 0, &proc1) == 0);
	assert(g_iris.rpmh_active == false && g_mock_dma_live == 0u);
	printf("  [PASS] kernel-12: 4K 10-bit HEVC Main10 (3840x2176, 8 DPB QC10C=%u B) fits 256MiB IOVA + 0 leaks\n",
	    16818176u);

	/* 13. 4K 10-bit HEVC Main10 with 12 DPB + 12 RAW frames (320 MiB internal / 384 MiB RAW IOVA strides) */
	assert(IRIS_IOVA_SESSION_STRIDE == 0x14000000u);
	assert(IRIS_IOVA_RAW_SESSION_STRIDE == 0x18000000u);
	assert(IRIS_SMMU_MAX_TABLES >= 1024u);
	assert(IRIS_IOVA_RAW_BASE + IRIS_MAX_SESSIONS * IRIS_IOVA_RAW_SESSION_STRIDE <= 0xe0000000u);
	g_iris.last_error = 0;
	char c2py_iris[384];
	assert(iris_format_diag(c2py_iris, sizeof(c2py_iris)) > 20u);
	printf("C2PY_IRIS_S0:%s\n", c2py_iris);
	struct iris_session_params sp13;
	memset(&sp13, 0, sizeof(sp13));
	sp13.codec_type = IRIS_CODEC_HEVC;
	sp13.width = 3840u;
	sp13.height = 2160u;
	sp13.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp13, 0, &proc1) == 0);
	struct iris_session *s13 = &g_iris.sessions[sp13.session_id - 1u];
	mock_drain_cmdq_all(NULL, NULL);
	mock_push_psc(s13->wire_session_id, IRIS_CODEC_HEVC, 3840u, 2176u, 0u, 16u, 0x000a000au, 12u, 0u);
	mock_push_bs_return(s13, 0u);
	memset(&req, 0, sizeof(req));
	req.session_id = sp13.session_id;
	req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	req.input_len = sizeof(bs_in);
	req.in_tag = 1301ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(s13->is_10bit == true && s13->dpb_count == 12u && s13->raw_count == 12u);
	assert(s13->y_stride == 7680u && s13->y_scanlines == 2176u && s13->uv_scanlines == 1088u);
	assert(s13->intern_dpb.iova >= IRIS_IOVA_INTERNAL_BASE);
	assert(s13->intern_dpb.iova + s13->intern_dpb.size <= IRIS_IOVA_INTERNAL_BASE + IRIS_IOVA_SESSION_STRIDE);
	assert(s13->raw[11].iova + s13->raw[11].size <= IRIS_IOVA_RAW_BASE + IRIS_IOVA_RAW_SESSION_STRIDE);
	uint8_t *uhd_y = calloc((size_t)7680u * 2160u, 1u);
	uint8_t *uhd_uv = calloc((size_t)7680u * 1080u, 1u);
	assert(uhd_y != NULL && uhd_uv != NULL);
	mock_push_bs_return(s13, 1u);
	mock_fill_raw_and_push(s13, 11u, 1302ULL, 0x6cu, 0x93u, 0u, false, 0u);
	req.in_tag = 1302ULL;
	req.out_user_y = (uint64_t)(uintptr_t)uhd_y;
	req.out_user_uv = (uint64_t)(uintptr_t)uhd_uv;
	req.out_stride = 7680u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
	assert(req.flags == IRIS_FRAME_DECODED && req.out_tag == 1302ULL);
	assert(uhd_y[(size_t)2159u * 7680u + 7679u] == 0x6cu);
	assert(uhd_uv[(size_t)1079u * 7680u + 7679u] == 0x93u);
	assert(iris_format_diag(c2py_iris, sizeof(c2py_iris)) > 20u);
	printf("C2PY_IRIS_S1:%s\n", c2py_iris);
	free(uhd_y);
	free(uhd_uv);
	uint32_t sid13 = sp13.session_id;
	mock_auto_reply_close(s13);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid13, 0, &proc1) == 0);
	assert(g_iris.rpmh_active == false && g_mock_dma_live == 0u && g_mock_iova_zero_hits == 0u);
	assert(iris_format_diag(c2py_iris, sizeof(c2py_iris)) > 20u);
	printf("C2PY_IRIS_S2:%s\n", c2py_iris);
	/* Wave-7 negative C->Py contract: simulated idle DMA leak must report dma_live=1 */
	g_iris.sessions[0].bitstream.kva = (vm_offset_t)0x1000u;
	assert(iris_format_diag(c2py_iris, sizeof(c2py_iris)) > 20u);
	printf("C2PY_IRIS_LEAK:%s\n", c2py_iris);
	g_iris.sessions[0].bitstream.kva = 0;
	printf("  [PASS] kernel-13: 4K 10-bit HEVC Main10 (12 DPB + 12 RAW, 320MiB/384MiB IOVA) + full P010 copyout + 0 leaks\n");

	/* 14. Wave-9: 25,000-step deterministic ASan+LSan+UBSan Iris HFI Gen2 + IOVA/DMA/RPMh state-machine fuzz */
	{
		mock_vpu_reset();
		g_iris_quiet_fuzz = true;
		uint32_t rng = 0x49524953u;
		uint8_t *fz_y = calloc((size_t)2624u * 720u, 1u);
		uint8_t *fz_uv = calloc((size_t)2624u * 360u, 1u);
		assert(fz_y != NULL && fz_uv != NULL);

		uint32_t active_sid = 0u;
		struct iris_session *fs = NULL;
		bool psc_done = false;
		uint32_t cur_codec = IRIS_CODEC_H264;
		uint32_t cur_w = 640u, cur_h = 360u, cur_ch = 368u, cur_crop = 8u;
		bool cur_10bit = false;
		uint32_t sess_steps = 0u, frame_seq = 0u;
		uint32_t stat_sess = 0u, stat_dec = 0u, stat_corrupt = 0u;
		uint32_t stat_flushes = 0u, stat_psc_rej = 0u, stat_inv_open = 0u;
		uint64_t next_tag = 50000ULL;

		for (uint32_t step = 0u; step < 25000u; step++) {
			rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;

			if (active_sid == 0u) {
				uint32_t prof = (rng >> 3) % 10u;
				if (prof == 9u) {
					/* Invalid open fuzz: must reject without touching RPMh or leaking DMA */
					struct iris_session_params bad_sp;
					memset(&bad_sp, 0, sizeof(bad_sp));
					bad_sp.domain = IRIS_DOMAIN_DECODER;
					uint32_t bad_kind = (rng >> 8) % 4u;
					if (bad_kind == 0u) { bad_sp.codec_type = IRIS_CODEC_H264; bad_sp.width = 0u; bad_sp.height = 360u; }
					else if (bad_kind == 1u) { bad_sp.codec_type = IRIS_CODEC_HEVC; bad_sp.width = 1281u; bad_sp.height = 720u; }
					else if (bad_kind == 2u) { bad_sp.codec_type = 99u; bad_sp.width = 640u; bad_sp.height = 360u; }
					else { bad_sp.codec_type = IRIS_CODEC_H264; bad_sp.width = 8192u; bad_sp.height = 4320u; }
					assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&bad_sp, 0, &proc1) != 0);
					assert(g_iris.rpmh_active == false && g_mock_dma_live == 0u && g_mock_iova_zero_hits == 0u);
					stat_inv_open++;
					continue;
				}
				/* Weighted profile selection: fast 640x360 (8b/10b) + periodic 1280x720 (8b/10b) */
				if (prof <= 2u) {
					cur_codec = IRIS_CODEC_H264; cur_w = 640u; cur_h = 360u; cur_ch = 368u; cur_crop = 8u; cur_10bit = false;
				} else if (prof <= 4u) {
					cur_codec = IRIS_CODEC_HEVC; cur_w = 640u; cur_h = 360u; cur_ch = 368u; cur_crop = 8u; cur_10bit = false;
				} else if (prof <= 6u) {
					cur_codec = IRIS_CODEC_HEVC; cur_w = 640u; cur_h = 360u; cur_ch = 368u; cur_crop = 8u; cur_10bit = true;
				} else if (prof == 7u) {
					cur_codec = IRIS_CODEC_H264; cur_w = 1280u; cur_h = 720u; cur_ch = 736u; cur_crop = 16u; cur_10bit = false;
				} else {
					cur_codec = IRIS_CODEC_HEVC; cur_w = 1280u; cur_h = 720u; cur_ch = 736u; cur_crop = 16u; cur_10bit = true;
				}
				struct iris_session_params fsp;
				memset(&fsp, 0, sizeof(fsp));
				fsp.codec_type = cur_codec;
				fsp.width = cur_w;
				fsp.height = cur_h;
				fsp.domain = IRIS_DOMAIN_DECODER;
				assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&fsp, 0, &proc1) == 0);
				active_sid = fsp.session_id;
				fs = &g_iris.sessions[active_sid - 1u];
				assert(g_iris.rpmh_active == true && g_mock_dma_live > 0u);
				mock_drain_cmdq_all(NULL, NULL);
				psc_done = false;
				sess_steps = 0u;
				frame_seq = 0u;
				stat_sess++;
				continue;
			}

			sess_steps++;
			if (!psc_done) {
				bool bad_psc = ((rng >> 6) % 10u) == 0u;
				if (bad_psc) {
					if (cur_codec == IRIS_CODEC_H264) {
						/* Interlaced H.264 -> EOPNOTSUPP */
						mock_push_psc(fs->wire_session_id, cur_codec, cur_w, cur_ch, 0u, cur_crop, 0x00080008u, 4u, 0u);
					} else {
						/* Mismatched coded resolution -> EOPNOTSUPP */
						mock_push_psc(fs->wire_session_id, cur_codec, 1920u, 1088u, 0u, 0u, 0x00080008u, 4u, 0u);
					}
					memset(&req, 0, sizeof(req));
					req.session_id = active_sid;
					req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
					req.input_len = sizeof(bs_in);
					req.in_tag = ++next_tag;
					assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == EOPNOTSUPP);
					mock_drain_cmdq_all(NULL, NULL);
					mock_auto_reply_close(fs);
					assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&active_sid, 0, &proc1) == 0);
					mock_drain_cmdq_all(NULL, NULL);
					assert(g_iris.rpmh_active == false && g_mock_dma_live == 0u && g_mock_iova_zero_hits == 0u);
					active_sid = 0u;
					fs = NULL;
					stat_psc_rej++;
					continue;
				}
				uint32_t min_cnt = 4u + ((rng >> 9) & 3u);
				uint32_t depth = cur_10bit ? 0x000a000au : 0x00080008u;
				mock_push_psc_ex(fs->wire_session_id, cur_codec, cur_w, cur_ch, 0u, cur_crop, depth, min_cnt, 1u, (rng & 1u) != 0u);
				mock_push_bs_return(fs, fs->next_input_idx);
				memset(&req, 0, sizeof(req));
				req.session_id = active_sid;
				req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
				req.input_len = sizeof(bs_in);
				req.in_tag = ++next_tag;
				req.out_user_y = (uint64_t)(uintptr_t)fz_y;
				req.out_user_uv = (uint64_t)(uintptr_t)fz_uv;
				req.out_stride = cur_w * (cur_10bit ? 2u : 1u);
				assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
				assert(req.flags == IRIS_FRAME_NEED_MORE);
				assert(fs->is_10bit == cur_10bit && fs->raw_count == min_cnt && fs->dpb_count == min_cnt);
				assert(fs->intern_dpb.iova >= IRIS_IOVA_INTERNAL_BASE && g_mock_iova_zero_hits == 0u);
				mock_drain_cmdq_all(NULL, NULL);
				psc_done = true;
				continue;
			}

			uint32_t act = (rng >> 5) % 100u;
			if (act >= 95u || sess_steps >= 100u) {
				mock_auto_reply_close(fs);
				assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&active_sid, 0, &proc1) == 0);
				mock_drain_cmdq_all(NULL, NULL);
				assert(g_iris.rpmh_active == false && g_mock_dma_live == 0u && g_mock_iova_zero_hits == 0u);
				char dbuf[384];
				assert(iris_format_diag(dbuf, sizeof(dbuf)) > 20u);
				assert(strstr(dbuf, "active=0 ") != NULL && strstr(dbuf, "dma_live=0") != NULL);
				active_sid = 0u;
				fs = NULL;
				continue;
			}

			if (act < 75u) {
				uint32_t ridx = frame_seq % fs->raw_count;
				bool is_corrupt = ((rng >> 12) % 10u) == 0u;
				bool raw_first = ((rng >> 16) & 1u) != 0u;
				uint32_t bfl = 0u;
				uint8_t fy = (uint8_t)(0x10u + (step & 0x7fu));
				uint8_t fuv = (uint8_t)(0x80u + ((step >> 2) & 0x7fu));
				uint64_t tag = ++next_tag;
				uint32_t row_b = cur_w * (cur_10bit ? 2u : 1u);
				uint32_t stride = (((rng >> 19) & 3u) == 0u) ? (fs->y_stride + 64u) : fs->y_stride;
				if (raw_first) {
					mock_fill_raw_edges_and_push(fs, ridx, tag, fy, fuv, bfl, is_corrupt, 0u);
					mock_push_bs_return(fs, fs->next_input_idx);
				} else {
					mock_push_bs_return(fs, fs->next_input_idx);
					mock_fill_raw_edges_and_push(fs, ridx, tag, fy, fuv, bfl, is_corrupt, 0u);
				}
				memset(&req, 0, sizeof(req));
				req.session_id = active_sid;
				req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
				req.input_len = sizeof(bs_in);
				req.in_tag = tag;
				req.out_user_y = (uint64_t)(uintptr_t)fz_y;
				req.out_user_uv = (uint64_t)(uintptr_t)fz_uv;
				req.out_stride = stride;
				assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
				assert(req.out_tag == tag);
				if (is_corrupt) {
					assert(req.flags == IRIS_FRAME_CORRUPT);
					stat_corrupt++;
				} else {
					assert((req.flags & IRIS_FRAME_DECODED) != 0u);
					assert(fz_y[0] == fy && fz_y[(size_t)(cur_h - 1u) * stride + (row_b - 1u)] == fy);
					assert(fz_uv[0] == fuv && fz_uv[(size_t)(cur_h / 2u - 1u) * stride + (row_b - 1u)] == fuv);
					stat_dec++;
				}
				frame_seq++;
				mock_drain_cmdq_all(NULL, NULL);
			} else if (act < 85u) {
				/* NEED_MORE frame (B-frame reorder delay) */
				mock_push_bs_return(fs, fs->next_input_idx);
				memset(&req, 0, sizeof(req));
				req.session_id = active_sid;
				req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
				req.input_len = sizeof(bs_in);
				req.in_tag = ++next_tag;
				req.out_user_y = (uint64_t)(uintptr_t)fz_y;
				req.out_user_uv = (uint64_t)(uintptr_t)fz_uv;
				req.out_stride = fs->y_stride;
				assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
				assert(req.flags == IRIS_FRAME_NEED_MORE);
				mock_drain_cmdq_all(NULL, NULL);
			} else if (act < 90u) {
				/* Mid-stream IRIS_IOC_FLUSH_SESSION with pending RAW + LAST|READONLY */
				mock_drain_cmdq_all(NULL, NULL);
				uint32_t exp_drain_id = g_iris.next_packet_id + 1u;
				mock_fill_raw_edges_and_push(fs, fs->raw_count - 1u, ++next_tag, 0x22u, 0x44u, 0u, false, 0u);
				mock_push_cmd_reply(fs->wire_session_id, HFI_CMD_DRAIN, exp_drain_id, HFI_PORT_BITSTREAM);
				mock_fill_raw_edges_and_push(fs, 0u, 0ULL, 0u, 0u, HFI_BUF_FW_FLAG_LAST | HFI_BUF_FW_FLAG_READONLY, false, 128u);
				mock_push_cmd_reply(fs->wire_session_id, HFI_CMD_RESUME, 0, HFI_PORT_BITSTREAM);
				mock_push_cmd_reply(fs->wire_session_id, HFI_CMD_RESUME, 0, HFI_PORT_RAW);
				assert(iris_dev_ioctl(0, IRIS_IOC_FLUSH_SESSION, (caddr_t)&active_sid, 0, &proc1) == 0);
				assert(!fs->draining && !fs->drain_ack && !fs->drain_last);
				for (uint32_t i = 0u; i < fs->raw_count; i++) {
					assert(fs->raw_state[i] == IRIS_BUF_QUEUED);
				}
				mock_drain_cmdq_all(NULL, NULL);
				stat_flushes++;
			} else {
				/* Live diag + GET_INFO check during active decode */
				char dbuf[384];
				assert(iris_format_diag(dbuf, sizeof(dbuf)) > 20u);
				assert(strstr(dbuf, "active=1 ") != NULL && strstr(dbuf, "rpmh_active=1 ") != NULL);
				struct iris_device_info di;
				assert(iris_dev_ioctl(0, IRIS_IOC_GET_INFO, (caddr_t)&di, 0, &proc1) == 0);
				assert(di.version == IRIS_ABI_VERSION);
			}
		}

		if (active_sid != 0u) {
			mock_auto_reply_close(fs);
			assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&active_sid, 0, &proc1) == 0);
			mock_drain_cmdq_all(NULL, NULL);
		}
		assert(g_iris.rpmh_active == false && g_mock_dma_live == 0u && g_mock_iova_zero_hits == 0u);
		free(fz_y);
		free(fz_uv);
		g_iris_quiet_fuzz = false;
		assert(stat_sess >= 200u && stat_dec >= 10000u && stat_flushes >= 500u && stat_corrupt >= 500u);
		printf("  [PASS] Wave-9 kernel-14: 25,000-step Iris HFI Gen2 fuzz "
		    "(sess=%u, dec=%u, corrupt=%u, flush=%u, psc_rej=%u, inv_open=%u, dma_live=0, iova_zero=0)\n",
		    stat_sess, stat_dec, stat_corrupt, stat_flushes, stat_psc_rej, stat_inv_open);
	}

	/* 15. Wave-16: Open-param 4K60/10-bit validation, pid==0 close isolation, & stuck-closing RPMh safety */
	{
		mock_vpu_reset();
		struct iris_session_params vp;
		int verr = 0;

		/* 15a. Encoder pixel cap (4096x4096 rejected, 4096x2160 HEVC Main10 accepted, H.264 10-bit rejected) */
		memset(&vp, 0, sizeof(vp));
		vp.domain = IRIS_DOMAIN_ENCODER; vp.codec_type = IRIS_CODEC_HEVC; vp.width = 4096u; vp.height = 4096u;
		assert(!iris_validate_open_params(&vp, &verr) && verr == EINVAL);
		vp.width = 4096u; vp.height = 2160u; vp.color_full_range = IRIS_COLOR_FLAG_10BIT_P010;
		assert(iris_validate_open_params(&vp, &verr) && verr == 0);
		vp.codec_type = IRIS_CODEC_H264; vp.width = 1920u; vp.height = 1080u;
		vp.color_full_range = IRIS_COLOR_FLAG_10BIT_P010;
		assert(!iris_validate_open_params(&vp, &verr) && verr == EOPNOTSUPP);

		/* 15b. iris_dev_close(pid==0) MUST NOT clobber alive process session (pid=101),
		 *      but MUST reap once that owner pid exits */
		struct proc proc0 = { 0 };
		struct iris_session_params sp15;
		memset(&sp15, 0, sizeof(sp15));
		sp15.domain = IRIS_DOMAIN_DECODER; sp15.codec_type = IRIS_CODEC_HEVC; sp15.width = 1280u; sp15.height = 720u;
		assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp15, 0, &proc1) == 0);
		struct iris_session *s15 = &g_iris.sessions[sp15.session_id - 1u];
		assert(s15->active && s15->owner_pid == proc1.pid && g_iris.rpmh_active);
		assert(iris_dev_close(0, 0, 0, &proc0) == 0);
		assert(s15->active && g_iris.rpmh_active); /* Alive proc1 preserved! */

		g_dead_pid = proc1.pid;
		mock_auto_reply_close(s15);
		assert(iris_dev_close(0, 0, 0, &proc0) == 0);
		assert(!s15->active && !g_iris.rpmh_active && g_mock_dma_live == 0u);
		g_dead_pid = 0;

		/* 15c. Stuck closing slot when !hw_ready MUST NOT keep rpmh_active pinned,
		 *      and MUST reap cleanly once hw_ready recovers (CVE-2026-98437 parity) */
		memset(&sp15, 0, sizeof(sp15));
		sp15.domain = IRIS_DOMAIN_DECODER; sp15.codec_type = IRIS_CODEC_HEVC; sp15.width = 1280u; sp15.height = 720u;
		assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp15, 0, &proc1) == 0);
		s15 = &g_iris.sessions[sp15.session_id - 1u];
		s15->closing = true;
		g_iris.hw_ready = false;
		iris_sync_rpmh_activity();
		assert(iris_active_session_count() == 0u && g_iris.rpmh_active == false);
		g_iris.hw_ready = true;
		s15->error = 0;
		mock_auto_reply_close(s15);
		iris_reap_dead_sessions();
		assert(!s15->active && g_mock_dma_live == 0u && g_iris.rpmh_active == false);
		printf("  [PASS] Wave-16 kernel-15: 4K60/10-bit validation + pid==0 close isolation + closing-slot RPMh reap verified\n");
	}

	/* 16. v72 IRIS_FRAME_SYNC extended wait window (120 ms vs 20 ms default) before NEED_MORE */
	{
		struct iris_session_params sp16;
		memset(&sp16, 0, sizeof(sp16));
		sp16.codec_type = IRIS_CODEC_H264;
		sp16.width = 1280u;
		sp16.height = 720u;
		sp16.domain = IRIS_DOMAIN_DECODER;
		assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp16, 0, &proc1) == 0);
		struct iris_session *s16 = &g_iris.sessions[sp16.session_id - 1u];
		mock_drain_cmdq_all(NULL, NULL);
		mock_push_psc(s16->wire_session_id, IRIS_CODEC_H264, 1280u, 736u, 0u, 16u, 0x00080008u, 4u, 1u);
		mock_push_bs_return(s16, 0u);
		memset(&req, 0, sizeof(req));
		req.session_id = sp16.session_id;
		req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
		req.input_len = sizeof(bs_in);
		req.in_tag = 1600ULL;
		req.out_user_y = (uint64_t)(uintptr_t)out_y;
		req.out_user_uv = (uint64_t)(uintptr_t)out_uv;
		req.out_stride = 1280u;
		req.flags = 0u;
		assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
		assert(req.flags == IRIS_FRAME_NEED_MORE);

		mock_push_bs_return(s16, 1u);
		uint64_t t0 = g_mock_us;
		memset(&req, 0, sizeof(req));
		req.session_id = sp16.session_id;
		req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
		req.input_len = sizeof(bs_in);
		req.in_tag = 1601ULL;
		req.out_user_y = (uint64_t)(uintptr_t)out_y;
		req.out_user_uv = (uint64_t)(uintptr_t)out_uv;
		req.out_stride = 1280u;
		req.flags = 0u;
		assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
		uint64_t dt_async = g_mock_us - t0;
		assert(req.flags == IRIS_FRAME_NEED_MORE);
		assert(dt_async >= 20000ULL && dt_async < 60000ULL);

		mock_push_bs_return(s16, 2u);
		uint64_t t1 = g_mock_us;
		memset(&req, 0, sizeof(req));
		req.session_id = sp16.session_id;
		req.input_user_addr = (uint64_t)(uintptr_t)bs_in;
		req.input_len = sizeof(bs_in);
		req.in_tag = 1602ULL;
		req.out_user_y = (uint64_t)(uintptr_t)out_y;
		req.out_user_uv = (uint64_t)(uintptr_t)out_uv;
		req.out_stride = 1280u;
		req.flags = IRIS_FRAME_SYNC;
		assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&req, 0, &proc1) == 0);
		uint64_t dt_sync = g_mock_us - t1;
		assert(req.flags == IRIS_FRAME_NEED_MORE);
		assert(dt_sync >= 120000ULL && dt_sync >= dt_async + 80000ULL);

		uint32_t sid16 = sp16.session_id;
		mock_auto_reply_close(s16);
		assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid16, 0, &proc1) == 0);
		assert(g_mock_dma_live == 0u && g_iris.rpmh_active == false);
		printf("  [PASS] v72 kernel-16: IRIS_FRAME_SYNC wait window (%llu us >= 120ms vs %llu us async)\n",
		    (unsigned long long)dt_sync, (unsigned long long)dt_async);
	}

	/* 17. v73: sub-96x96 decoder rejection (Bilibili 160x90), SFR fault telemetry & SSR force-reclaim */
	{
		struct iris_session_params sp_tiny;
		memset(&sp_tiny, 0, sizeof(sp_tiny));
		sp_tiny.domain = IRIS_DOMAIN_DECODER;
		sp_tiny.codec_type = IRIS_CODEC_H264;
		sp_tiny.width = 160u;
		sp_tiny.height = 90u;
		assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp_tiny, 0, &proc1) == EOPNOTSUPP);
		assert(g_mock_dma_live == 0u);

		/* Open 2 concurrent sessions, inject SFR text + HFI_SYSTEM_ERROR, then verify SSR reclaim */
		struct iris_session_params sp_a, sp_b;
		memset(&sp_a, 0, sizeof(sp_a));
		memset(&sp_b, 0, sizeof(sp_b));
		sp_a.domain = IRIS_DOMAIN_DECODER; sp_a.codec_type = IRIS_CODEC_H264; sp_a.width = 1280u; sp_a.height = 720u;
		sp_b.domain = IRIS_DOMAIN_DECODER; sp_b.codec_type = IRIS_CODEC_HEVC; sp_b.width = 1280u; sp_b.height = 720u;
		assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp_a, 0, &proc1) == 0);
		assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp_b, 0, &proc1) == 0);
		assert(g_mock_dma_live > 0u);

		const char *sfr_msg = "VPU_CRASH_TEST_0x42";
		uint32_t sfr_total = 4u + (uint32_t)strlen(sfr_msg) + 1u;
		iris_sfr_write32(0u, sfr_total);
		memcpy((uint8_t *)g_iris.sfr_region.kva + 4u, sfr_msg, strlen(sfr_msg) + 1u);

		uint32_t f_before = g_iris.fault_count;
		uint32_t h_before = g_iris.hang_count;
		iris_protocol_fault(0x05000007u);
		assert(g_iris.hw_ready == false);
		assert(g_iris.fault_count == f_before + 1u);
		assert(g_iris.hang_count == h_before + 1u);
		assert(g_iris.last_fault_code == 0x05000007u);
		assert(strstr(g_iris.last_sfr, "VPU_CRASH_TEST_0x42") != NULL);

		char diag_buf[640], stats_buf[640];
		assert(iris_format_diag(diag_buf, sizeof(diag_buf)) > 0u);
		assert(iris_format_stats(stats_buf, sizeof(stats_buf)) > 0u);
		assert(strstr(diag_buf, "fault_code=0x5000007") != NULL);
		assert(strstr(diag_buf, "sfr=VPU_CRASH_TEST_0x42") != NULL);
		assert(strstr(stats_buf, "uc_nc=") != NULL && strstr(stats_buf, "rec=") != NULL);

		/* After PAS 9 shutdown, SSR reclaim MUST release all stuck slots & DMA to 0 */
		iris_hfi_force_reclaim_all_sessions();
		assert(iris_active_session_count() == 0u);
		assert(g_mock_dma_live == 0u);
		for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
			assert(!g_iris.sessions[i].active);
		}
		g_iris.hw_ready = true;
		printf("  [PASS] v73 kernel-17: sub-96x96 rejected + SFR/fault_code captured + SSR force-reclaim dma_live=0\n");
	}

	free(out_y);
	free(out_uv);
	free((void *)g_iris.uc_region.kva);
	free((void *)g_iris.sfr_region.kva);
}

int main(void) {
	printf("=== Suite A: Kernel Iris VPU35 HFI Gen2 Decoder Simulator ===\n");
	test_kernel_decoder_suite();
	printf("SUITE_A_KERNEL_PASS\n");
	return 0;
}
'''

USERLAND_TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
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

#define IRIS_VT_HOST_TEST 1
#include "nx789j_iris.h"

/* ---- Minimal CoreFoundation / CoreMedia / CoreVideo / VideoToolbox Host Shims --------------- */

typedef int32_t OSStatus;
typedef int32_t CVReturn;
typedef uint8_t Boolean;
typedef unsigned long CFTypeID;
typedef unsigned long CFHashCode;
typedef int64_t CFIndex;
typedef uint32_t OSType;
typedef uint32_t CMVideoCodecType;
typedef uint32_t VTDecodeFrameFlags;
typedef uint32_t VTDecodeInfoFlags;

#define noErr ((OSStatus)0)
#define kCVReturnSuccess ((CVReturn)0)
#define kCMBlockBufferNoErr ((OSStatus)0)
#define kVTCouldNotFindVideoDecoderErr ((OSStatus)-12906)
#define kVTVideoDecoderBadDataErr ((OSStatus)-12909)
#define kVTVideoDecoderUnsupportedDataFormatErr ((OSStatus)-12910)
#define kVTVideoDecoderMalfunctionErr ((OSStatus)-12911)
#define kVTDecodeInfo_FrameDropped ((VTDecodeInfoFlags)2u)
#define kCMVideoCodecType_H264 ((CMVideoCodecType)0x61766331u)
#define kCMVideoCodecType_HEVC ((CMVideoCodecType)0x68766331u)
#define kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ((OSType)0x34323076u)
#define kCVPixelFormatType_420YpCbCr8BiPlanarFullRange ((OSType)0x34323066u)
#define kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange ((OSType)0x78343230u)
#define kCVPixelFormatType_420YpCbCr10BiPlanarFullRange ((OSType)0x78663230u)

typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
typedef const char *CFStringRef;
#define kCFAllocatorDefault ((CFAllocatorRef)NULL)
#define CFSTR(s) ((CFStringRef)(s))

enum mock_cf_kind {
	MK_STR = 1, MK_BOOL, MK_NUM, MK_DATA, MK_DICT, MK_ARRAY, MK_FMT, MK_BLOCK, MK_SAMPLE, MK_PIXBUF, MK_DECODER
};
struct mock_cf_hdr {
	uint32_t magic;
	enum mock_cf_kind kind;
	int refcnt;
};
#define MK_MAGIC 0x4D4B4346u

struct mock_bool { struct mock_cf_hdr h; bool val; };
static struct mock_bool g_cf_true = { { MK_MAGIC, MK_BOOL, 100000 }, true };
static struct mock_bool g_cf_false = { { MK_MAGIC, MK_BOOL, 100000 }, false };
#define kCFBooleanTrue ((CFTypeRef)&g_cf_true)
#define kCFBooleanFalse ((CFTypeRef)&g_cf_false)
typedef const struct mock_bool *CFBooleanRef;

struct mock_num { struct mock_cf_hdr h; int32_t val; };
typedef const struct mock_num *CFNumberRef;
#define kCFNumberSInt32Type 3

struct mock_data { struct mock_cf_hdr h; const uint8_t *ptr; size_t len; };
typedef const struct mock_data *CFDataRef;

struct mock_dict {
	struct mock_cf_hdr h;
	const void *keys[8];
	const void *vals[8];
	size_t count;
};
typedef const struct mock_dict *CFDictionaryRef;

struct mock_array {
	struct mock_cf_hdr h;
	const void *items[4];
	size_t count;
};
typedef const struct mock_array *CFArrayRef;

typedef struct { int32_t width; int32_t height; } CMVideoDimensions;

struct mock_fmt {
	struct mock_cf_hdr h;
	CMVideoCodecType subtype;
	CMVideoDimensions dims;
	CFDictionaryRef atoms;
	bool full_range;
	CFStringRef primaries;
	CFStringRef transfer;
};
typedef const struct mock_fmt *CMFormatDescriptionRef;
typedef const struct mock_fmt *CMVideoFormatDescriptionRef;

struct mock_block { struct mock_cf_hdr h; const uint8_t *ptr; size_t len; bool non_contig; };
typedef const struct mock_block *CMBlockBufferRef;

struct mock_sample { struct mock_cf_hdr h; CMBlockBufferRef block; CFArrayRef attachments; };
typedef const struct mock_sample *CMSampleBufferRef;

struct mock_pixbuf {
	struct mock_cf_hdr h;
	uint8_t *y;
	uint8_t *uv;
	size_t y_stride;
	size_t uv_stride;
	size_t height;
};
typedef struct mock_pixbuf *CVPixelBufferRef;
typedef CVPixelBufferRef CVImageBufferRef;

struct mock_decoder_obj {
	struct mock_cf_hdr h;
	const void *vtable;
	void *storage;
};

typedef struct OpaqueVTDecoderSession *VTDecoderSessionRef;
typedef void *VTDecodeFrameRef;

static int g_cf_allocs = 0;
static int g_cf_bad_ref_aborts = 0;
static pthread_mutex_t g_mock_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_open_fd_live = 0;
static bool g_tsan_stress = false;
static CFTypeRef g_reenter_dec_obj = NULL;
static CMFormatDescriptionRef g_reenter_dec_fmt = NULL;
static uint32_t g_reenter_calls = 0;

static bool mock_is_const_cfstr(CFTypeRef obj) {
	if (!obj || (uintptr_t)obj <= 0x10000u) return false;
	const char *s = (const char *)obj;
	if (s[0] != 'c' || s[1] != 'o' || s[2] != 'm' || s[3] != '.') return false;
	return strcmp(s, "com.redwood.videotoolbox.videodecoder.iris.avc") == 0 ||
	    strcmp(s, "com.redwood.videotoolbox.videodecoder.iris.hevc") == 0;
}

static CFTypeRef CFRetain(CFTypeRef obj) {
	if (!obj) return NULL;
	const struct mock_cf_hdr *h = (const struct mock_cf_hdr *)obj;
	if ((uintptr_t)obj <= 0x10000u || h->magic != MK_MAGIC) {
		if (mock_is_const_cfstr(obj)) return obj;
		__atomic_add_fetch(&g_cf_bad_ref_aborts, 1, __ATOMIC_RELAXED);
		abort();
	}
	__atomic_add_fetch(&((struct mock_cf_hdr *)obj)->refcnt, 1, __ATOMIC_RELAXED);
	return obj;
}

static void CFRelease(CFTypeRef obj) {
	if (!obj) return;
	struct mock_cf_hdr *h = (struct mock_cf_hdr *)obj;
	if ((uintptr_t)obj <= 0x10000u || h->magic != MK_MAGIC) {
		if (mock_is_const_cfstr(obj)) return;
		__atomic_add_fetch(&g_cf_bad_ref_aborts, 1, __ATOMIC_RELAXED);
		abort();
	}
	if (__atomic_sub_fetch(&h->refcnt, 1, __ATOMIC_ACQ_REL) == 0) {
		if (h->kind == MK_PIXBUF) {
			struct mock_pixbuf *pb = (struct mock_pixbuf *)obj;
			free(pb->y);
			free(pb->uv);
		} else if (h->kind == MK_DECODER) {
			struct mock_decoder_obj *d = (struct mock_decoder_obj *)obj;
			free(d->storage);
		}
		free((void *)(uintptr_t)obj);
		__atomic_sub_fetch(&g_cf_allocs, 1, __ATOMIC_RELAXED);
	}
}

static CFTypeID CFGetTypeID(CFTypeRef obj) {
	if (!obj) return 0;
	const struct mock_cf_hdr *h = (const struct mock_cf_hdr *)obj;
	return h->magic == MK_MAGIC ? (CFTypeID)h->kind : (CFTypeID)MK_STR;
}
static CFTypeID CFBooleanGetTypeID(void) { return (CFTypeID)MK_BOOL; }
static Boolean CFBooleanGetValue(CFBooleanRef b) { return b && b->val ? 1 : 0; }
static Boolean CFEqual(CFTypeRef a, CFTypeRef b) {
	if (a == b) return 1;
	if (!a || !b) return 0;
	return strcmp((const char *)a, (const char *)b) == 0 ? 1 : 0;
}

static CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *vp) {
	(void)a; (void)t;
	struct mock_num *n = calloc(1, sizeof(*n));
	n->h.magic = MK_MAGIC; n->h.kind = MK_NUM; n->h.refcnt = 1;
	n->val = *(const int32_t *)vp;
	__atomic_add_fetch(&g_cf_allocs, 1, __ATOMIC_RELAXED);
	return n;
}
static const void *kCFTypeDictionaryKeyCallBacks = NULL;
static const void *kCFTypeDictionaryValueCallBacks = NULL;

static CFDictionaryRef CFDictionaryCreate(CFAllocatorRef a, const void **keys, const void **vals,
    CFIndex cnt, const void *kcb, const void *vcb) {
	(void)a; (void)kcb; (void)vcb;
	struct mock_dict *d = calloc(1, sizeof(*d));
	d->h.magic = MK_MAGIC; d->h.kind = MK_DICT; d->h.refcnt = 1;
	assert(cnt >= 0 && cnt <= 8);
	d->count = (size_t)cnt;
	for (CFIndex i = 0; i < cnt; i++) { d->keys[i] = keys[i]; d->vals[i] = vals[i]; }
	__atomic_add_fetch(&g_cf_allocs, 1, __ATOMIC_RELAXED);
	return d;
}
static const void *CFDictionaryGetValue(CFDictionaryRef d, const void *key) {
	if (!d) return NULL;
	for (size_t i = 0; i < d->count; i++) {
		if (CFEqual(d->keys[i], key)) return d->vals[i];
	}
	return NULL;
}
static CFIndex CFArrayGetCount(CFArrayRef a) { return a ? (CFIndex)a->count : 0; }
static const void *CFArrayGetValueAtIndex(CFArrayRef a, CFIndex i) { return a->items[i]; }
static const uint8_t *CFDataGetBytePtr(CFDataRef d) { return d->ptr; }
static CFIndex CFDataGetLength(CFDataRef d) { return (CFIndex)d->len; }
static CFStringRef CFStringCreateWithFormat(CFAllocatorRef a, CFDictionaryRef o, CFStringRef fmt, ...) {
	(void)a; (void)o; (void)fmt;
	return CFSTR("<mock>");
}

static const CFStringRef kVTVideoDecoder_IsHardwareAccelerated = CFSTR("IsHardwareAccelerated");
static const CFStringRef kVTVideoDecoderInfo_Rating = CFSTR("Rating");
static const CFStringRef kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms = CFSTR("SampleDescAtoms");
static const CFStringRef kCMFormatDescriptionExtension_FullRangeVideo = CFSTR("FullRangeVideo");
static const CFStringRef kCMSampleAttachmentKey_NotSync = CFSTR("NotSync");
static const CFStringRef kCVPixelBufferPixelFormatTypeKey = CFSTR("PixelFormatType");
static const CFStringRef kCVPixelBufferWidthKey = CFSTR("Width");
static const CFStringRef kCVPixelBufferHeightKey = CFSTR("Height");
static const CFStringRef kCVPixelBufferIOSurfacePropertiesKey = CFSTR("IOSurfaceProps");

static CMVideoDimensions CMVideoFormatDescriptionGetDimensions(CMVideoFormatDescriptionRef f) { return f->dims; }
static CMVideoCodecType CMFormatDescriptionGetMediaSubType(CMFormatDescriptionRef f) { return f->subtype; }
static CFTypeRef CMFormatDescriptionGetExtension(CMFormatDescriptionRef f, CFStringRef key) {
	if (CFEqual(key, kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms)) return f->atoms;
	if (CFEqual(key, kCMFormatDescriptionExtension_FullRangeVideo)) return f->full_range ? kCFBooleanTrue : kCFBooleanFalse;
	if (CFEqual(key, CFSTR("CVImageBufferColorPrimaries"))) return f->primaries;
	if (CFEqual(key, CFSTR("CVImageBufferTransferFunction"))) return f->transfer;
	return NULL;
}
static CMBlockBufferRef CMSampleBufferGetDataBuffer(CMSampleBufferRef s) { return s->block; }
static CFArrayRef CMSampleBufferGetSampleAttachmentsArray(CMSampleBufferRef s, Boolean create) {
	(void)create; return s->attachments;
}
static size_t CMBlockBufferGetDataLength(CMBlockBufferRef b) { return b->len; }
static OSStatus CMBlockBufferGetDataPointer(CMBlockBufferRef b, size_t off, size_t *lat, size_t *tot, char **ptr) {
	if (b->non_contig) return -1;
	*lat = b->len - off; *tot = b->len; *ptr = (char *)(b->ptr + off);
	return kCMBlockBufferNoErr;
}
static OSStatus CMBlockBufferCopyDataBytes(CMBlockBufferRef b, size_t off, size_t len, void *dst) {
	memcpy(dst, b->ptr + off, len);
	return kCMBlockBufferNoErr;
}

static CVReturn CVPixelBufferLockBaseAddress(CVPixelBufferRef pb, uint64_t f) { (void)pb; (void)f; return kCVReturnSuccess; }
static CVReturn CVPixelBufferUnlockBaseAddress(CVPixelBufferRef pb, uint64_t f) { (void)pb; (void)f; return kCVReturnSuccess; }
static void *CVPixelBufferGetBaseAddressOfPlane(CVPixelBufferRef pb, size_t p) { return p == 0 ? pb->y : pb->uv; }
static size_t CVPixelBufferGetBytesPerRowOfPlane(CVPixelBufferRef pb, size_t p) { return p == 0 ? pb->y_stride : pb->uv_stride; }

/* ---- Mock VT Runtime & /dev/redwood-iris Syscalls ------------------------------------------- */

static OSStatus (*g_reg_factory)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *) = NULL;
static uint32_t g_reg_codecs[4];
static uint32_t g_reg_count = 0;

static CFTypeID VTVideoDecoderGetClassID(void) { return 0x1234u; }

static OSStatus CMDerivedObjectCreate(CFAllocatorRef alloc, const void *vtable, CFTypeID cid, CFTypeRef *outObj) {
	(void)alloc; (void)cid;
	const struct { uintptr_t r; const struct { size_t v; size_t sz; } *bc; } *vt = vtable;
	struct mock_decoder_obj *d = calloc(1, sizeof(*d));
	d->h.magic = MK_MAGIC; d->h.kind = MK_DECODER; d->h.refcnt = 1;
	d->vtable = vtable;
	d->storage = calloc(1, vt->bc->sz);
	__atomic_add_fetch(&g_cf_allocs, 1, __ATOMIC_RELAXED);
	*outObj = d;
	return noErr;
}
static void *CMBaseObjectGetDerivedStorage(CFTypeRef obj) {
	return ((const struct mock_decoder_obj *)obj)->storage;
}
static OSStatus VTRegisterVideoDecoderWithInfo(CMVideoCodecType c, CFDictionaryRef info,
    OSStatus (*fn)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *)) {
	assert(info != NULL);
	assert(CFDictionaryGetValue(info, kVTVideoDecoder_IsHardwareAccelerated) == kCFBooleanTrue);
	const char *impl_id = (const char *)CFDictionaryGetValue(info, CFSTR("CMClassImplementationID"));
	assert(impl_id != NULL);
	if (c == kCMVideoCodecType_H264) {
		assert(strcmp(impl_id, "com.redwood.videotoolbox.videodecoder.iris.avc") == 0);
	} else {
		assert(strcmp(impl_id, "com.redwood.videotoolbox.videodecoder.iris.hevc") == 0);
	}
	g_reg_factory = fn;
	if (g_reg_count < 4) g_reg_codecs[g_reg_count++] = c;
	return noErr;
}

static int32_t g_last_pb_fmt = 0;
static size_t g_pb_y_stride = 1280u;
static size_t g_pb_uv_stride = 1280u;
static size_t g_pb_height = 720u;
static uint32_t g_pb_alloc_count = 0;

static OSStatus VTDecoderSessionSetPixelBufferAttributes(VTDecoderSessionRef s, CFDictionaryRef attrs) {
	(void)s;
	const struct mock_num *n = (const struct mock_num *)CFDictionaryGetValue(attrs, kCVPixelBufferPixelFormatTypeKey);
	assert(n != NULL);
	__atomic_store_n(&g_last_pb_fmt, n->val, __ATOMIC_RELEASE);
	return noErr;
}

static OSStatus VTDecoderSessionCreatePixelBuffer(VTDecoderSessionRef s, VTDecodeFrameRef ref, CVPixelBufferRef *outPb) {
	(void)s; (void)ref;
	struct mock_pixbuf *pb = calloc(1, sizeof(*pb));
	pb->h.magic = MK_MAGIC; pb->h.kind = MK_PIXBUF; pb->h.refcnt = 1;
	pthread_mutex_lock(&g_mock_mtx);
	pb->y_stride = g_pb_y_stride;
	pb->uv_stride = g_pb_uv_stride;
	pb->height = g_pb_height;
	g_pb_alloc_count++;
	pthread_mutex_unlock(&g_mock_mtx);
	pb->y = calloc(pb->y_stride * pb->height, 1u);
	pb->uv = calloc(pb->uv_stride * (pb->height / 2u), 1u);
	__atomic_add_fetch(&g_cf_allocs, 1, __ATOMIC_RELAXED);
	*outPb = pb;
	return noErr;
}

struct emit_rec {
	VTDecodeFrameRef ref;
	OSStatus status;
	VTDecodeInfoFlags flags;
	bool has_image;
	uint8_t uv_last_row_byte;
};
static struct emit_rec g_emits[64];
static uint32_t g_emit_count = 0;

/* Apple 23G90 dsrxpc/dssxpc protocol simulator hooks */
static pthread_mutex_t g_emit_gate_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_emit_gate_cond = PTHREAD_COND_INITIALIZER;
static bool g_emit_gate_hold = false;
static uint32_t g_emit_gate_waiters = 0;
static uint32_t g_last_ioctl_submit_flags = 0;
static uint64_t g_delayed_sync_tag = 0;
static uint64_t g_delayed_next_tag = 0;

static Boolean iris_dec_vt_can_accept_format(CFTypeRef decoder, CMFormatDescriptionRef new_format);

static OSStatus VTDecoderSessionEmitDecodedFrame(VTDecoderSessionRef s, VTDecodeFrameRef ref,
    OSStatus status, VTDecodeInfoFlags flags, CVImageBufferRef img) {
	(void)s;
	CFTypeRef re_obj = __atomic_load_n(&g_reenter_dec_obj, __ATOMIC_ACQUIRE);
	CMFormatDescriptionRef re_fmt = __atomic_load_n(&g_reenter_dec_fmt, __ATOMIC_ACQUIRE);
	if (re_obj != NULL && re_fmt != NULL) {
		(void)iris_dec_vt_can_accept_format(re_obj, re_fmt);
		__atomic_add_fetch(&g_reenter_calls, 1u, __ATOMIC_RELAXED);
	}
	pthread_mutex_lock(&g_emit_gate_mtx);
	if (g_emit_gate_hold) {
		g_emit_gate_waiters++;
		pthread_cond_broadcast(&g_emit_gate_cond);
		while (g_emit_gate_hold) {
			pthread_cond_wait(&g_emit_gate_cond, &g_emit_gate_mtx);
		}
	}
	pthread_mutex_unlock(&g_emit_gate_mtx);
	pthread_mutex_lock(&g_mock_mtx);
	if (!g_tsan_stress) {
		assert(g_emit_count < 64);
		g_emits[g_emit_count].ref = ref;
		g_emits[g_emit_count].status = status;
		g_emits[g_emit_count].flags = flags;
		g_emits[g_emit_count].has_image = (img != NULL);
		if (img != NULL) {
			struct mock_pixbuf *pb = (struct mock_pixbuf *)img;
			size_t last_uv_row = (pb->height / 2u) - 1u;
			g_emits[g_emit_count].uv_last_row_byte = pb->uv[last_uv_row * pb->uv_stride + 7u];
		}
	}
	g_emit_count++;
	pthread_mutex_unlock(&g_mock_mtx);
	return noErr;
}

/* Mock /dev/redwood-iris ioctl responder */
static uint32_t g_ioctl_open_cnt = 0;
static uint32_t g_ioctl_poll_cnt = 0;
static uint32_t g_ioctl_drain_cnt = 0;
static uint32_t g_ioctl_flush_cnt = 0;
static uint32_t g_ioctl_close_cnt = 0;
static int g_mock_decode_mode = 0; /* 0=1:1, 1=burst(NEED_MORE then 2 frames w/ MORE_READY), 2=fail EIO, 3=fail ETIMEDOUT */
static uint64_t g_held_tag = 0;

static int iris_dec_sys_open(const char *path, int flags) {
	(void)flags;
	assert(strcmp(path, "/dev/redwood-iris") == 0);
	__atomic_add_fetch(&g_open_fd_live, 1, __ATOMIC_RELAXED);
	return 77;
}
static int iris_dec_sys_close(int fd) {
	assert(fd == 77);
	int rem = __atomic_sub_fetch(&g_open_fd_live, 1, __ATOMIC_RELAXED);
	assert(rem >= 0);
	return 0;
}

static int iris_dec_sys_ioctl(int fd, unsigned long cmd, void *arg) {
	assert(fd == 77);
	pthread_mutex_lock(&g_mock_mtx);
	if (cmd == IRIS_IOC_GET_INFO) {
		struct iris_device_info *info = (struct iris_device_info *)arg;
		info->version = IRIS_ABI_VERSION;
		info->flags = IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT | IRIS_INFO_DECODER | IRIS_INFO_HEVC_MAIN10;
		info->codecs_mask = IRIS_CODEC_MASK_H264 | IRIS_CODEC_MASK_HEVC;
		info->max_width = 4096u;
		info->max_height = 4096u;
		pthread_mutex_unlock(&g_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_OPEN_SESSION) {
		struct iris_session_params *sp = (struct iris_session_params *)arg;
		assert(sp->domain == IRIS_DOMAIN_DECODER);
		sp->session_id = ++g_ioctl_open_cnt;
		pthread_mutex_unlock(&g_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_CLOSE_SESSION) { g_ioctl_close_cnt++; pthread_mutex_unlock(&g_mock_mtx); return 0; }
	if (cmd == IRIS_IOC_FLUSH_SESSION) { g_ioctl_flush_cnt++; pthread_mutex_unlock(&g_mock_mtx); return 0; }
	if (cmd == IRIS_IOC_DECODE_FRAME) {
		struct iris_decode_frame *req = (struct iris_decode_frame *)arg;
		if (g_mock_decode_mode == 2) { pthread_mutex_unlock(&g_mock_mtx); errno = EIO; return -1; }
		if (g_mock_decode_mode == 3) { pthread_mutex_unlock(&g_mock_mtx); errno = ETIMEDOUT; return -1; }
		if (req->flags & IRIS_FRAME_POLL) {
			g_ioctl_poll_cnt++;
			if (g_mock_decode_mode == 4) {
				if (g_delayed_next_tag != 0) {
					req->flags = IRIS_FRAME_DECODED;
					req->out_tag = g_delayed_next_tag;
					g_delayed_next_tag = 0;
					memset((void *)(uintptr_t)req->out_user_uv, 0x7Eu, (size_t)req->out_stride * (g_pb_height / 2u));
				} else {
					req->flags = 0;
				}
			} else if (g_held_tag != 0) {
				req->flags = IRIS_FRAME_DECODED;
				req->out_tag = g_held_tag;
				g_held_tag = 0;
				memset((void *)(uintptr_t)req->out_user_uv, 0xABu, (size_t)req->out_stride * (g_pb_height / 2u));
			} else {
				req->flags = 0;
			}
			pthread_mutex_unlock(&g_mock_mtx);
			return 0;
		}
		if (req->flags & IRIS_FRAME_DRAIN) {
			g_ioctl_drain_cnt++;
			if (g_held_tag != 0) {
				req->flags = IRIS_FRAME_DECODED;
				req->out_tag = g_held_tag;
				g_held_tag = 0;
			} else {
				req->flags = 0;
			}
			pthread_mutex_unlock(&g_mock_mtx);
			return 0;
		}
		/* Normal submit: verify Annex-B start code! */
		g_last_ioctl_submit_flags = req->flags;
		const uint8_t *bs = (const uint8_t *)(uintptr_t)req->input_user_addr;
		assert(req->input_len >= 5u && bs[0] == 0 && bs[1] == 0 && bs[2] == 0 && bs[3] == 1);
		if (g_mock_decode_mode == 4) {
			if (g_delayed_sync_tag == 0) {
				/* Unrecoverable NEED_MORE during first sync frame (POLL returns 0 too!) */
				g_delayed_sync_tag = req->in_tag;
				req->flags = IRIS_FRAME_NEED_MORE;
				pthread_mutex_unlock(&g_mock_mtx);
				return 0;
			}
			/* Second frame: HW emits the LATE dropped sync tag first + MORE_READY for new tag! */
			req->flags = IRIS_FRAME_DECODED | IRIS_FRAME_MORE_READY;
			req->out_tag = g_delayed_sync_tag;
			g_delayed_sync_tag = 0;
			g_delayed_next_tag = req->in_tag;
			memset((void *)(uintptr_t)req->out_user_uv, 0xEEu, (size_t)req->out_stride * (g_pb_height / 2u));
			pthread_mutex_unlock(&g_mock_mtx);
			return 0;
		}
		if (g_mock_decode_mode == 1 && g_held_tag == 0) {
			g_held_tag = req->in_tag;
			req->flags = IRIS_FRAME_NEED_MORE;
			pthread_mutex_unlock(&g_mock_mtx);
			return 0;
		}
		if (g_mock_decode_mode == 1 && g_held_tag != 0) {
			req->flags = IRIS_FRAME_DECODED | IRIS_FRAME_MORE_READY;
			req->out_tag = req->in_tag;
			memset((void *)(uintptr_t)req->out_user_uv, 0xCDu, (size_t)req->out_stride * (g_pb_height / 2u));
			pthread_mutex_unlock(&g_mock_mtx);
			return 0;
		}
		req->flags = IRIS_FRAME_DECODED;
		req->out_tag = req->in_tag;
		memset((void *)(uintptr_t)req->out_user_uv, 0x5Au, (size_t)req->out_stride * (g_pb_height / 2u));
		pthread_mutex_unlock(&g_mock_mtx);
		return 0;
	}
	pthread_mutex_unlock(&g_mock_mtx);
	errno = ENOTTY;
	return -1;
}

#include "iris_vt_decoder.c"

static uint32_t g_enc_reg_calls = 0;
void nx789j_vt_register_encoders(void) { g_enc_reg_calls++; }
#include "iris_vt_plugin.c"

static void test_avcc_hvcc_and_annexb(void) {
	/* 1. avcC High (100) vs High10 (110) / 4:2:2 (122) / 4:4:4 (244) */
	uint8_t avcc_high[] = {
		1, 100, 0, 41, 0xff, /* nal_len_size=4 */
		0xe1, 0, 4, 0x67, 0x64, 0x00, 0x29,
		1, 0, 3, 0x68, 0xee, 0x3c
	};
	assert(iris_dec_avcc_profile_supported(avcc_high, sizeof(avcc_high)));
	uint8_t nal_sz = 0, out[128];
	size_t out_len = 0;
	assert(iris_dec_parse_avcc(avcc_high, sizeof(avcc_high), &nal_sz, out, sizeof(out), &out_len));
	assert(nal_sz == 4u && out_len == (4 + 4) + (4 + 3));

	avcc_high[1] = 110u; /* High 10 */
	assert(!iris_dec_avcc_profile_supported(avcc_high, sizeof(avcc_high)));
	avcc_high[1] = 122u; /* High 4:2:2 */
	assert(!iris_dec_avcc_profile_supported(avcc_high, sizeof(avcc_high)));
	avcc_high[1] = 244u; /* High 4:4:4 */
	assert(!iris_dec_avcc_profile_supported(avcc_high, sizeof(avcc_high)));

	/* 2. hvcC 8-bit Main, 10-bit Main10, 4:2:2 rejection */
	uint8_t hvcc[32];
	memset(hvcc, 0, sizeof(hvcc));
	hvcc[0] = 1;
	hvcc[16] = 1; /* 4:2:0 */
	hvcc[17] = 0; hvcc[18] = 0; /* 8-bit */
	hvcc[21] = 0xfe; /* nal_len_size=3 -> invalid */
	uint8_t bd = 0;
	assert(iris_dec_hvcc_format_supported(hvcc, sizeof(hvcc), true, &bd) && bd == 8u);
	assert(!iris_dec_parse_hvcc(hvcc, sizeof(hvcc), &nal_sz, out, sizeof(out), &out_len)); /* len_size=3 rejected */

	hvcc[17] = 2; hvcc[18] = 2; /* 10-bit Main 10 */
	hvcc[21] = 0xff; /* nal_len_size=4 */
	hvcc[22] = 1; /* 1 array */
	hvcc[23] = 0x20; hvcc[24] = 0; hvcc[25] = 1; /* 1 NALU */
	hvcc[26] = 0; hvcc[27] = 4; /* len=4 */
	hvcc[28] = 0x40; hvcc[29] = 0x01; hvcc[30] = 0x0c; hvcc[31] = 0x01;
	assert(iris_dec_hvcc_format_supported(hvcc, sizeof(hvcc), true, &bd) && bd == 10u);
	assert(!iris_dec_hvcc_format_supported(hvcc, sizeof(hvcc), false, &bd)); /* P010 disabled */
	assert(iris_dec_parse_hvcc(hvcc, sizeof(hvcc), &nal_sz, out, sizeof(out), &out_len));
	assert(nal_sz == 4u && out_len == 8u);

	hvcc[16] = 2; /* 4:2:2 rejected */
	assert(!iris_dec_hvcc_format_supported(hvcc, sizeof(hvcc), true, &bd));

	/* 3. Stress 500 small NALUs with 1-byte length prefix (3x expansion -> exact two-pass sizing) */
	uint8_t many[500 * 3];
	for (int i = 0; i < 500; i++) {
		many[i * 3 + 0] = 2u; /* nlen=2 */
		many[i * 3 + 1] = (i == 0) ? 0x65u : 0x41u; /* first is H.264 IDR */
		many[i * 3 + 2] = (uint8_t)(i & 0xff);
	}
	size_t exact = 0;
	bool has_idr = false;
	assert(iris_dec_scan_sample(many, sizeof(many), 1u, IRIS_CODEC_H264, &exact, &has_idr));
	assert(exact == 500u * 6u && has_idr == true);
	uint8_t *ab = malloc(exact);
	size_t wlen = 0;
	assert(iris_dec_convert_sample_to_annexb(many, sizeof(many), 1u, NULL, 0, ab, exact, &wlen));
	assert(wlen == exact && ab[0] == 0 && ab[3] == 1 && ab[4] == 0x65u);
	free(ab);

	/* Truncated NALU rejected */
	uint8_t trunc[] = { 0, 0, 0, 10, 0x65, 1, 2 };
	assert(!iris_dec_scan_sample(trunc, sizeof(trunc), 4u, IRIS_CODEC_H264, &exact, &has_idr));
	printf("  [PASS] user-1: avcC/hvcC gating + 500x 1-byte NALU expansion + IDR detect\n");
}

static void test_vt_decoder_lifecycle(void) {
	/* 1. Kill-switch REDWOOD_IRIS_DEC=0 skips registration */
	setenv("REDWOOD_IRIS_DEC", "0", 1);
	g_reg_count = 0;
	nx789j_register_iris_video_decoders();
	assert(g_reg_count == 0);
	unsetenv("REDWOOD_IRIS_DEC");

	/* 2. Normal registration registers avc1, hvc1, hev1 */
	nx789j_register_iris_video_decoders();
	assert(g_reg_count == 3u && g_reg_factory != NULL);
	assert(g_reg_codecs[0] == kCMVideoCodecType_H264);
	assert(g_reg_codecs[1] == kCMVideoCodecType_HEVC);
	assert(g_reg_codecs[2] == IRIS_DEC_CODEC_HEV1);

	/* 3. Create H.264 instance & start with 1280x720 + asymmetric uv_stride bounce */
	CFTypeRef obj = NULL;
	assert(g_reg_factory(kCMVideoCodecType_H264, kCFAllocatorDefault, &obj) == noErr && obj != NULL);
	uint8_t avcc[] = { 1, 100, 0, 31, 0xff, 0xe1, 0, 4, 0x67, 0x64, 0, 0x1f, 1, 0, 3, 0x68, 0xee, 0x3c };
	struct mock_data d_avcc = { { MK_MAGIC, MK_DATA, 100 }, avcc, sizeof(avcc) };
	struct mock_dict atoms = { { MK_MAGIC, MK_DICT, 100 }, { CFSTR("avcC") }, { &d_avcc }, 1 };
	struct mock_fmt fmt_ok = { { MK_MAGIC, MK_FMT, 100 }, kCMVideoCodecType_H264, { 1280, 720 }, &atoms, false, NULL, NULL };

	/* Non-CF borrowed session handle (magic != MK_MAGIC -> CFRetain would abort!) */
	uintptr_t fake_session_buf[4] = { 0xdeadbeefULL, 0x11223344ULL, 0, 0 };
	VTDecoderSessionRef borrowed_sess = (VTDecoderSessionRef)fake_session_buf;

	/* v73: Sub-128 thumbnail/keepalive loops (e.g. Bilibili 160x90) MUST fall back to SW */
	struct mock_fmt fmt_tiny = fmt_ok;
	fmt_tiny.dims.width = 160;
	fmt_tiny.dims.height = 90;
	assert(iris_dec_vt_start_session(obj, borrowed_sess, &fmt_tiny) == kVTVideoDecoderUnsupportedDataFormatErr);

	assert(iris_dec_vt_start_session(obj, borrowed_sess, &fmt_ok) == noErr);
	assert(g_last_pb_fmt == (int32_t)kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange);

	/* Odd dimension format rejected cleanly */
	struct mock_fmt fmt_odd = fmt_ok;
	fmt_odd.dims.width = 1281;
	assert(!iris_dec_vt_can_accept_format(obj, &fmt_odd));

	/* Wave-6 IRIS-1: Same-resolution identical avcC accepted, changed SPS/PPS rejected cleanly */
	assert(iris_dec_vt_can_accept_format(obj, &fmt_ok));
	uint8_t avcc_diff[] = { 1, 100, 0, 31, 0xff, 0xe1, 0, 4, 0x67, 0x64, 0, 0x20, 1, 0, 3, 0x68, 0xee, 0x3d };
	struct mock_data d_avcc_diff = { { MK_MAGIC, MK_DATA, 100 }, avcc_diff, sizeof(avcc_diff) };
	struct mock_dict atoms_diff = { { MK_MAGIC, MK_DICT, 100 }, { CFSTR("avcC") }, { &d_avcc_diff }, 1 };
	struct mock_fmt fmt_diff_sps = { { MK_MAGIC, MK_FMT, 100 }, kCMVideoCodecType_H264, { 1280, 720 }, &atoms_diff, false, NULL, NULL };
	assert(!iris_dec_vt_can_accept_format(obj, &fmt_diff_sps));

	/* Wave-6 IRIS-1b: Failed first frame MUST NOT mark sent_params=true so retry still prepends SPS/PPS */
	{
		struct iris_vt_decoder *dst = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj);
		uint8_t p_bytes[] = { 0, 0, 0, 4, 0x41, 9, 8, 7 }; /* non-IDR P slice */
		struct mock_block blkp = { { MK_MAGIC, MK_BLOCK, 100 }, p_bytes, sizeof(p_bytes), false };
		struct mock_sample smpp = { { MK_MAGIC, MK_SAMPLE, 100 }, &blkp, NULL };
		VTDecodeInfoFlags fail_fl = 0;
		g_mock_decode_mode = 2; /* force EIO */
		g_emit_count = 0;
		assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)99u, &smpp, 0, &fail_fl) == kVTVideoDecoderBadDataErr);
		assert(!dst->sent_params); /* Still false after EIO! */
	}

	/* Empty finish_delayed_frames is a zero-ioctl no-op */
	assert(iris_dec_vt_finish_delayed_frames(obj) == noErr);
	assert(g_ioctl_drain_cnt == 0 && g_ioctl_flush_cnt == 0);

	/* 1:1 decode with MORE_READY=0 triggers ZERO extra POLL ioctls + tests uv_stride != y_stride bounce */
	g_mock_decode_mode = 0;
	g_pb_y_stride = 1280u;
	g_pb_uv_stride = 1344u; /* asymmetric! */
	g_pb_height = 720u;
	g_pb_alloc_count = 0;
	g_ioctl_poll_cnt = 0;
	g_emit_count = 0;

	uint8_t s1_bytes[] = { 0, 0, 0, 4, 0x65, 1, 2, 3 };
	struct mock_block blk1 = { { MK_MAGIC, MK_BLOCK, 100 }, s1_bytes, sizeof(s1_bytes), false };
	struct mock_sample smp1 = { { MK_MAGIC, MK_SAMPLE, 100 }, &blk1, NULL };
	VTDecodeInfoFlags iflags = 0;
	/* Integer token (1) — NOT a valid pointer! CFRetain would crash immediately! */
	assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)1u, &smp1, 0, &iflags) == noErr);
	assert(g_ioctl_poll_cnt == 0u); /* 50% ioctl savings! */
	assert(g_pb_alloc_count == 1u);
	assert(g_emit_count == 1u && g_emits[0].ref == (VTDecodeFrameRef)(uintptr_t)1u);
	assert(g_emits[0].status == noErr && g_emits[0].has_image && g_emits[0].uv_last_row_byte == 0x5Au);

	/* Burst mode (async B-frame): frame 2 NEED_MORE, frame 3 returns 3 + MORE_READY -> polls frame 2 */
	{
		struct iris_vt_decoder *dst = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj);
		g_mock_decode_mode = 1;
		g_held_tag = 0;
		g_emit_count = 0;
		g_ioctl_poll_cnt = 0;
		assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)2u, &smp1, IRIS_DEC_FLAG_ASYNC, &iflags) == noErr);
		assert((iflags & IRIS_DEC_INFO_ASYNC) != 0u);
		iris_dec_async_drain_unlocked(dst);
		assert(g_emit_count == 0u);
		assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)3u, &smp1, IRIS_DEC_FLAG_ASYNC, &iflags) == noErr);
		assert((iflags & IRIS_DEC_INFO_ASYNC) != 0u);
		iris_dec_async_drain_unlocked(dst);
		assert(g_ioctl_poll_cnt == 1u);
		assert(g_emit_count == 2u);
		assert(g_emits[0].ref == (VTDecodeFrameRef)(uintptr_t)3u && g_emits[0].uv_last_row_byte == 0xCDu);
		assert(g_emits[1].ref == (VTDecodeFrameRef)(uintptr_t)2u && g_emits[1].uv_last_row_byte == 0xABu);
	}

	/* Error path MUST still call EmitDecodedFrame with FrameDropped (iOS 26 contract) */
	g_mock_decode_mode = 2;
	g_emit_count = 0;
	OSStatus err_st = iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)4u, &smp1, 0, &iflags);
	assert(err_st == kVTVideoDecoderBadDataErr);
	assert((iflags & kVTDecodeInfo_FrameDropped) != 0);
	assert(g_emit_count == 1u && g_emits[0].ref == (VTDecodeFrameRef)(uintptr_t)4u && !g_emits[0].has_image);

	/* Wave 34 Live Photo green-screen regression: FinishDelayedFrames MUST recover in-flight frame via
	 * non-destructive POLL (0 HFI_CMD_DRAIN, 0 FLUSH_SESSION, sent_params preserved) so VPU DPB stays intact! */
	{
		struct iris_vt_decoder *dst = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj);
		g_mock_decode_mode = 1;
		g_held_tag = 0;
		g_emit_count = 0;
		g_ioctl_poll_cnt = 0;
		g_ioctl_drain_cnt = 0;
		g_ioctl_flush_cnt = 0;
		assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)5u, &smp1, IRIS_DEC_FLAG_ASYNC, &iflags) == noErr);
		iris_dec_async_drain_unlocked(dst);
		assert(g_emit_count == 0u && dst->sent_params == true);
		assert(iris_dec_vt_finish_delayed_frames(obj) == noErr);
		assert(g_ioctl_poll_cnt == 1u && g_ioctl_drain_cnt == 0u && g_ioctl_flush_cnt == 0u);
		assert(g_emit_count == 1u && g_emits[0].ref == (VTDecodeFrameRef)(uintptr_t)5u && g_emits[0].has_image);
		assert(dst->sent_params == true && !iris_dec_pending_any(dst));
	}

	/* Wave 34 sync-hang regression: fatal terminal decode error (ETIMEDOUT -> MalfunctionErr) MUST
	 * abort ALL remaining pending frames so FigSemaphoreWaitRelative never deadlocks. */
	{
		CFTypeRef obj_err = NULL;
		assert(g_reg_factory(kCMVideoCodecType_H264, kCFAllocatorDefault, &obj_err) == noErr && obj_err != NULL);
		assert(iris_dec_vt_start_session(obj_err, borrowed_sess, &fmt_ok) == noErr);
		struct iris_vt_decoder *dst_err = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj_err);
		g_mock_decode_mode = 1;
		g_held_tag = 0;
		g_emit_count = 0;
		assert(iris_dec_vt_decode_frame(obj_err, (VTDecodeFrameRef)(uintptr_t)61u, &smp1, IRIS_DEC_FLAG_ASYNC, &iflags) == noErr);
		iris_dec_async_drain_unlocked(dst_err);
		assert(g_emit_count == 0u && iris_dec_pending_any(dst_err));
		g_mock_decode_mode = 3; /* ETIMEDOUT -> fatal kVTVideoDecoderMalfunctionErr */
		assert(iris_dec_vt_decode_frame(obj_err, (VTDecodeFrameRef)(uintptr_t)62u, &smp1, 0, &iflags) == kVTVideoDecoderMalfunctionErr);
		assert(!iris_dec_pending_any(dst_err));
		assert(g_emit_count == 2u);
		assert(iris_dec_vt_invalidate(obj_err) == noErr);
		iris_dec_vt_finalize(obj_err);
		CFRelease(obj_err);
		g_mock_decode_mode = 0;
		g_held_tag = 0;
	}

	/* Full-range HEVC Main 10 selects xf20 */
	CFTypeRef obj10 = NULL;
	assert(g_reg_factory(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &obj10) == noErr);
	uint8_t hvcc10[32];
	memset(hvcc10, 0, sizeof(hvcc10));
	hvcc10[0] = 1; hvcc10[16] = 1; hvcc10[17] = 2; hvcc10[18] = 2; hvcc10[21] = 0xff; hvcc10[22] = 0;
	struct mock_data d_hvcc10 = { { MK_MAGIC, MK_DATA, 100 }, hvcc10, sizeof(hvcc10) };
	struct mock_dict atoms10 = { { MK_MAGIC, MK_DICT, 100 }, { CFSTR("hvcC") }, { &d_hvcc10 }, 1 };
	struct mock_fmt fmt10 = { { MK_MAGIC, MK_FMT, 100 }, kCMVideoCodecType_HEVC, { 1280, 720 }, &atoms10, true, NULL, NULL };
	assert(iris_dec_vt_start_session(obj10, borrowed_sess, &fmt10) == noErr);
	assert(g_last_pb_fmt == (int32_t)kCVPixelFormatType_420YpCbCr10BiPlanarFullRange);

	/* Clean invalidate + finalize -> invalidated session MUST return false for can_accept_format + 0 CF leaks */
	assert(iris_dec_vt_invalidate(obj) == noErr);
	assert(!iris_dec_vt_can_accept_format(obj, &fmt_ok));
	iris_dec_vt_finalize(obj);
	CFRelease(obj);
	assert(iris_dec_vt_invalidate(obj10) == noErr);
	iris_dec_vt_finalize(obj10);
	CFRelease(obj10);
	assert(g_cf_bad_ref_aborts == 0);
	assert(g_cf_allocs == 0);
	printf("  [PASS] user-2: VT lifecycle + integer tokens + MORE_READY elision + uv bounce + P010 xf20 + 0 leaks\n");
}

static void test_plugin_entry_and_4k_p010(void) {
	/* 1. Native VideoToolbox plugin entry points (H8Register + HEVCH9EncoderRegister) */
	g_reg_count = 0;
	g_enc_reg_calls = 0;
	H8Register();
	HEVCH9EncoderRegister();
	assert(g_reg_count == 3u && g_enc_reg_calls == 1u);
	assert(g_reg_codecs[0] == kCMVideoCodecType_H264);
	assert(g_reg_codecs[1] == kCMVideoCodecType_HEVC);
	assert(g_reg_codecs[2] == IRIS_DEC_CODEC_HEV1);

	/* 2. DecoderID + UsingHardwareAcceleratedVideoDecoder + SupportedProperties + 4K P010 (x420) decode */
	CFTypeRef obj4k = NULL;
	assert(g_reg_factory(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &obj4k) == noErr && obj4k != NULL);
	CFTypeRef prop_val = NULL;
	assert(iris_dec_vt_copy_property(obj4k, CFSTR("DecoderID"), kCFAllocatorDefault, &prop_val) == noErr);
	assert(prop_val != NULL && strcmp((const char *)prop_val, "com.redwood.videotoolbox.videodecoder.iris.hevc") == 0);
	CFRelease(prop_val);
	prop_val = NULL;
	assert(iris_dec_vt_copy_property(obj4k, CFSTR("UsingHardwareAcceleratedVideoDecoder"), kCFAllocatorDefault, &prop_val) == noErr);
	assert(prop_val == kCFBooleanTrue);
	CFRelease(prop_val);
	CFDictionaryRef sup_props = NULL;
	assert(iris_dec_vt_copy_supported_properties(obj4k, &sup_props) == noErr && sup_props != NULL);
	assert(CFDictionaryGetValue(sup_props, CFSTR("DecoderID")) != NULL);
	assert(CFDictionaryGetValue(sup_props, CFSTR("UsingHardwareAcceleratedVideoDecoder")) != NULL);
	CFRelease(sup_props);

	uint8_t hvcc4k[32];
	memset(hvcc4k, 0, sizeof(hvcc4k));
	hvcc4k[0] = 1; hvcc4k[16] = 1; hvcc4k[17] = 2; hvcc4k[18] = 2; hvcc4k[21] = 0xff; hvcc4k[22] = 0;
	struct mock_data d_hvcc4k = { { MK_MAGIC, MK_DATA, 100 }, hvcc4k, sizeof(hvcc4k) };
	struct mock_dict atoms4k = { { MK_MAGIC, MK_DICT, 100 }, { CFSTR("hvcC") }, { &d_hvcc4k }, 1 };
	struct mock_fmt fmt4k = { { MK_MAGIC, MK_FMT, 100 }, kCMVideoCodecType_HEVC, { 3840, 2160 }, &atoms4k, false, NULL, NULL };
	uintptr_t fake_sess[4] = { 0xcafebabeULL, 0x55667788ULL, 0, 0 };
	VTDecoderSessionRef borrowed_sess = (VTDecoderSessionRef)fake_sess;

	assert(iris_dec_vt_start_session(obj4k, borrowed_sess, &fmt4k) == noErr);
	assert(g_last_pb_fmt == (int32_t)kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange);

	g_mock_decode_mode = 0;
	g_pb_y_stride = 7680u;
	g_pb_uv_stride = 7680u;
	g_pb_height = 2160u;
	g_emit_count = 0;
	uint8_t hevc_idr[] = { 0, 0, 0, 4, 0x26, 0x01, 0xaf, 0x00 };
	struct mock_block blk4k = { { MK_MAGIC, MK_BLOCK, 100 }, hevc_idr, sizeof(hevc_idr), false };
	struct mock_sample smp4k = { { MK_MAGIC, MK_SAMPLE, 100 }, &blk4k, NULL };
	VTDecodeInfoFlags iflags = 0;
	assert(iris_dec_vt_decode_frame(obj4k, (VTDecodeFrameRef)(uintptr_t)4096u, &smp4k, 0, &iflags) == noErr);
	assert(g_emit_count == 1u && g_emits[0].ref == (VTDecodeFrameRef)(uintptr_t)4096u);
	assert(g_emits[0].status == noErr && g_emits[0].has_image && g_emits[0].uv_last_row_byte == 0x5Au);

	assert(iris_dec_vt_invalidate(obj4k) == noErr);
	iris_dec_vt_finalize(obj4k);
	CFRelease(obj4k);
	assert(g_cf_bad_ref_aborts == 0 && g_cf_allocs == 0);
	printf("  [PASS] user-3: H8Register/HEVCH9EncoderRegister + DecoderID + 4K P010 (x420) decode + 0 leaks\n");
}

static void test_iris_vt_fuzz_25k(void) {
	uint32_t rng = 0x5654465Au;
	uint32_t avcc_ok = 0u, hvcc_ok = 0u, annexb_ok = 0u, vt_sess = 0u;
	uint8_t avcc_buf[48], hvcc_buf[64], pkt[96], out_cfg[256], ab_out[512];
	static const uint8_t avc_profs[6] = { 66u, 77u, 100u, 110u, 122u, 244u };
	uintptr_t fake_sess[4] = { 0x11223344ULL, 0x55667788ULL, 0, 0 };
	VTDecoderSessionRef borrowed_sess = (VTDecoderSessionRef)fake_sess;

	for (uint32_t step = 0u; step < 25000u; step++) {
		rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;

		/* 1. Mutated & valid avcC fuzz */
		if ((step & 3u) == 0u) {
			uint8_t prof = avc_profs[(rng >> 2) % 6u];
			uint8_t lsz = (uint8_t)(rng & 3u); /* 0..3 -> nal_len_size 1..4 */
			uint8_t avc_v[] = { 1, prof, 0, 41, (uint8_t)(0xfcu | lsz), 0xe1, 0, 4, 0x67, prof, 0, 41, 1, 0, 3, 0x68, 0xee, 0x3c };
			bool sup = iris_dec_avcc_profile_supported(avc_v, sizeof(avc_v));
			assert(sup == (prof == 66u || prof == 77u || prof == 100u));
			uint8_t nsz = 0u;
			size_t olen = 0u;
			bool pok = iris_dec_parse_avcc(avc_v, sizeof(avc_v), &nsz, out_cfg, sizeof(out_cfg), &olen);
			if (lsz == 2u) {
				assert(!pok); /* nal_len_size=3 must be rejected */
			} else {
				assert(pok && nsz == (uint8_t)(lsz + 1u) && olen == 15u);
				avcc_ok++;
			}
		} else {
			size_t alen = (size_t)((rng >> 4) % sizeof(avcc_buf));
			for (size_t i = 0; i < alen; i++) {
				rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
				avcc_buf[i] = (uint8_t)(rng & 0xffu);
			}
			(void)iris_dec_avcc_profile_supported(avcc_buf, alen);
			uint8_t nsz = 0u;
			size_t olen = 0u;
			if (iris_dec_parse_avcc(avcc_buf, alen, &nsz, out_cfg, sizeof(out_cfg), &olen)) {
				assert((nsz == 1u || nsz == 2u || nsz == 4u) && olen <= sizeof(out_cfg));
				avcc_ok++;
			}
		}

		/* 2. Mutated & valid hvcC fuzz */
		if ((step & 3u) == 1u) {
			memset(hvcc_buf, 0, 32u);
			uint8_t chroma = (uint8_t)((rng >> 3) & 3u);
			uint8_t bd_m8 = (uint8_t)(((rng >> 5) & 1u) ? 2u : 0u);
			uint8_t lsz = (uint8_t)((rng >> 6) & 3u);
			hvcc_buf[0] = 1u;
			hvcc_buf[16] = chroma;
			hvcc_buf[17] = bd_m8;
			hvcc_buf[18] = bd_m8;
			hvcc_buf[21] = (uint8_t)(0xfcu | lsz);
			hvcc_buf[22] = 1u;
			hvcc_buf[23] = 0x20u; hvcc_buf[24] = 0u; hvcc_buf[25] = 1u;
			hvcc_buf[26] = 0u; hvcc_buf[27] = 4u;
			hvcc_buf[28] = 0x40u; hvcc_buf[29] = 0x01u; hvcc_buf[30] = 0x0cu; hvcc_buf[31] = 0x01u;
			uint8_t bd = 0u;
			bool p010_en = ((rng >> 8) & 1u) != 0u;
			bool sup = iris_dec_hvcc_format_supported(hvcc_buf, 32u, p010_en, &bd);
			bool exp_sup = (chroma == 1u) && (bd_m8 == 0u || (bd_m8 == 2u && p010_en));
			assert(sup == exp_sup);
			if (sup) {
				assert(bd == (bd_m8 == 2u ? 10u : 8u));
			}
			uint8_t nsz = 0u;
			size_t olen = 0u;
			bool pok = iris_dec_parse_hvcc(hvcc_buf, 32u, &nsz, out_cfg, sizeof(out_cfg), &olen);
			if (lsz == 2u) {
				assert(!pok);
			} else {
				assert(pok && nsz == (uint8_t)(lsz + 1u) && olen == 8u);
				hvcc_ok++;
			}
		} else {
			size_t hlen = (size_t)((rng >> 7) % sizeof(hvcc_buf));
			for (size_t i = 0; i < hlen; i++) {
				rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
				hvcc_buf[i] = (uint8_t)(rng & 0xffu);
			}
			uint8_t bd = 0u;
			if (iris_dec_hvcc_format_supported(hvcc_buf, hlen, true, &bd)) {
				assert(bd == 8u || bd == 10u);
			}
			uint8_t nsz = 0u;
			size_t olen = 0u;
			if (iris_dec_parse_hvcc(hvcc_buf, hlen, &nsz, out_cfg, sizeof(out_cfg), &olen)) {
				assert((nsz == 1u || nsz == 2u || nsz == 4u) && olen <= sizeof(out_cfg));
				hvcc_ok++;
			}
		}

		/* 3. Length-prefixed NALU -> Annex-B two-pass scanner & converter fuzz */
		static const uint8_t valid_lsz[3] = { 1u, 2u, 4u };
		uint8_t nl = valid_lsz[(rng >> 9) % 3u];
		uint32_t codec = ((rng >> 11) & 1u) ? IRIS_CODEC_HEVC : IRIS_CODEC_H264;
		size_t plen = 0u;
		if ((step & 1u) == 0u) {
			/* Build 1..4 valid length-prefixed NALUs */
			uint32_t nn = 1u + ((rng >> 12) & 3u);
			for (uint32_t k = 0u; k < nn && plen + nl + 6u <= sizeof(pkt); k++) {
				uint32_t pay = 2u + ((rng >> (14u + k)) & 3u);
				if (nl == 1u) {
					pkt[plen++] = (uint8_t)pay;
				} else if (nl == 2u) {
					pkt[plen++] = 0u; pkt[plen++] = (uint8_t)pay;
				} else {
					pkt[plen++] = 0u; pkt[plen++] = 0u; pkt[plen++] = 0u; pkt[plen++] = (uint8_t)pay;
				}
				pkt[plen++] = (codec == IRIS_CODEC_H264) ? ((k == 0u) ? 0x65u : 0x41u) : ((k == 0u) ? 0x26u : 0x02u);
				for (uint32_t j = 1u; j < pay; j++) {
					pkt[plen++] = (uint8_t)((step + j) & 0xffu);
				}
			}
		} else {
			/* Arbitrary random/truncated bytes */
			plen = (size_t)((rng >> 13) % sizeof(pkt));
			for (size_t i = 0; i < plen; i++) {
				rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
				pkt[i] = (uint8_t)(rng & 0xffu);
			}
		}
		size_t exact = 0u;
		bool has_idr = false;
		if (iris_dec_scan_sample(pkt, plen, nl, codec, &exact, &has_idr) && exact <= sizeof(ab_out)) {
			size_t wlen = 0u;
			assert(iris_dec_convert_sample_to_annexb(pkt, plen, nl, NULL, 0u, ab_out, sizeof(ab_out), &wlen));
			assert(wlen == exact && wlen >= 5u && ab_out[0] == 0u && ab_out[1] == 0u && ab_out[2] == 0u && ab_out[3] == 1u);
			annexb_ok++;
		}

		/* 4. Periodic full VT session lifecycle (200 cycles: H.264 8b + HEVC 10b, 1:1 / burst / EIO, 0 CF leaks) */
		if ((step % 125u) == 0u) {
			bool is_hevc = ((vt_sess & 1u) != 0u);
			CFTypeRef vobj = NULL;
			assert(g_reg_factory(is_hevc ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264,
			    kCFAllocatorDefault, &vobj) == noErr && vobj != NULL);
			uint8_t cfg_avc[] = { 1, 100, 0, 31, 0xff, 0xe1, 0, 4, 0x67, 0x64, 0, 0x1f, 1, 0, 3, 0x68, 0xee, 0x3c };
			uint8_t cfg_hvc[32];
			memset(cfg_hvc, 0, sizeof(cfg_hvc));
			cfg_hvc[0] = 1u; cfg_hvc[16] = 1u; cfg_hvc[17] = 2u; cfg_hvc[18] = 2u; cfg_hvc[21] = 0xffu; cfg_hvc[22] = 0u;
			struct mock_data d_cfg = { { MK_MAGIC, MK_DATA, 100 }, is_hevc ? cfg_hvc : cfg_avc, is_hevc ? sizeof(cfg_hvc) : sizeof(cfg_avc) };
			struct mock_dict a_cfg = { { MK_MAGIC, MK_DICT, 100 }, { is_hevc ? CFSTR("hvcC") : CFSTR("avcC") }, { &d_cfg }, 1 };
			int32_t w = ((vt_sess % 4u) == 0u) ? 640 : 1280;
			int32_t h = ((vt_sess % 4u) == 0u) ? 360 : 720;
			bool full_r = ((vt_sess >> 1) & 1u) != 0u;
			struct mock_fmt vfmt = { { MK_MAGIC, MK_FMT, 100 }, is_hevc ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264, { w, h }, &a_cfg, full_r, NULL, NULL };
			assert(iris_dec_vt_start_session(vobj, borrowed_sess, &vfmt) == noErr);
			assert(iris_dec_vt_can_accept_format(vobj, &vfmt));
			struct mock_fmt vodd = vfmt; vodd.dims.width = w + 1;
			assert(!iris_dec_vt_can_accept_format(vobj, &vodd));

			g_pb_y_stride = (size_t)w * (is_hevc ? 2u : 1u);
			g_pb_uv_stride = g_pb_y_stride + ((vt_sess & 2u) ? 64u : 0u);
			g_pb_height = (size_t)h;
			uint8_t idr_b[] = { 0, 0, 0, 4, (uint8_t)(is_hevc ? 0x26u : 0x65u), 1, 2, 3 };
			struct mock_block vblk = { { MK_MAGIC, MK_BLOCK, 100 }, idr_b, sizeof(idr_b), false };
			struct mock_sample vsmp = { { MK_MAGIC, MK_SAMPLE, 100 }, &vblk, NULL };
			VTDecodeInfoFlags vfl = 0u;

			g_mock_decode_mode = (int)(vt_sess % 3u);
			g_held_tag = 0u;
			g_emit_count = 0u;
			if (g_mock_decode_mode == 0) {
				assert(iris_dec_vt_decode_frame(vobj, (VTDecodeFrameRef)(uintptr_t)(step + 1u), &vsmp, 0, &vfl) == noErr);
				assert(g_emit_count == 1u && g_emits[0].has_image);
			} else if (g_mock_decode_mode == 1) {
				assert(iris_dec_vt_decode_frame(vobj, (VTDecodeFrameRef)(uintptr_t)(step + 1u), &vsmp, IRIS_DEC_FLAG_ASYNC, &vfl) == noErr);
				assert(iris_dec_vt_decode_frame(vobj, (VTDecodeFrameRef)(uintptr_t)(step + 2u), &vsmp, IRIS_DEC_FLAG_ASYNC, &vfl) == noErr);
				assert(iris_dec_vt_finish_delayed_frames(vobj) == noErr);
				assert(g_emit_count == 2u);
			} else {
				assert(iris_dec_vt_decode_frame(vobj, (VTDecodeFrameRef)(uintptr_t)(step + 1u), &vsmp, 0, &vfl) == kVTVideoDecoderBadDataErr);
				assert((vfl & kVTDecodeInfo_FrameDropped) != 0u && g_emit_count == 1u && !g_emits[0].has_image);
			}
			assert(iris_dec_vt_finish_delayed_frames(vobj) == noErr);
			assert(iris_dec_vt_invalidate(vobj) == noErr);
			iris_dec_vt_finalize(vobj);
			CFRelease(vobj);
			assert(g_cf_bad_ref_aborts == 0 && g_cf_allocs == 0);
			vt_sess++;
		}
	}
	assert(avcc_ok >= 4000u && hvcc_ok >= 4000u && annexb_ok >= 12000u && vt_sess == 200u);
	assert(g_cf_bad_ref_aborts == 0 && g_cf_allocs == 0);
	printf("  [PASS] Wave-9 user-4: 25,000-step Iris VT avcC/hvcC/Annex-B/session fuzz "
	    "(avcc_ok=%u, hvcc_ok=%u, annexb_ok=%u, vt_sess=%u, cf_leaks=0)\n",
	    avcc_ok, hvcc_ok, annexb_ok, vt_sess);
}

struct w16_dec_tsan_ctx {
	CFTypeRef obj;
	struct mock_fmt *fmt;
	struct mock_sample *smp;
	volatile int stop;
};

static void *w16_dec_t_decode(void *arg) {
	struct w16_dec_tsan_ctx *c = (struct w16_dec_tsan_ctx *)arg;
	for (uint32_t i = 0; i < 64u && !__atomic_load_n(&c->stop, __ATOMIC_ACQUIRE); i++) {
		VTDecodeInfoFlags fl = 0u;
		(void)iris_dec_vt_decode_frame(c->obj, (VTDecodeFrameRef)(uintptr_t)(i + 1u), c->smp, 0, &fl);
		if ((i & 7u) == 0u) sched_yield();
	}
	return NULL;
}

static void *w16_dec_t_query(void *arg) {
	struct w16_dec_tsan_ctx *c = (struct w16_dec_tsan_ctx *)arg;
	for (uint32_t i = 0; i < 64u && !__atomic_load_n(&c->stop, __ATOMIC_ACQUIRE); i++) {
		(void)iris_dec_vt_can_accept_format(c->obj, c->fmt);
		CFTypeRef v = NULL;
		if (iris_dec_vt_copy_property(c->obj, CFSTR("UsingHardwareAcceleratedVideoDecoder"),
		    kCFAllocatorDefault, &v) == noErr && v != NULL) {
			CFRelease(v);
		}
		if ((i & 15u) == 0u) (void)iris_dec_vt_finish_delayed_frames(c->obj);
	}
	return NULL;
}

static void *w16_dec_t_invalidate(void *arg) {
	struct w16_dec_tsan_ctx *c = (struct w16_dec_tsan_ctx *)arg;
	sched_yield();
	assert(iris_dec_vt_invalidate(c->obj) == noErr);
	__atomic_store_n(&c->stop, 1, __ATOMIC_RELEASE);
	return NULL;
}

static void test_wave16_pac_hlg_and_concurrent_tsan(void) {
	/* 1. 23G90 CMBaseClass/VTVideoDecoderClass PAC-safe struct sizes */
	assert(sizeof(struct iris_dec_cm_base_class) == 0x60u);
	assert(sizeof(struct iris_dec_vt_class) == 0x50u);

	/* 2. 4K60 10-bit HEVC HLG <-> PQ <-> SDR same-resolution format switch gating */
	CFTypeRef obj = NULL;
	assert(g_reg_factory(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &obj) == noErr && obj != NULL);
	uint8_t hvcc10[32];
	memset(hvcc10, 0, sizeof(hvcc10));
	hvcc10[0] = 1; hvcc10[16] = 1; hvcc10[17] = 2; hvcc10[18] = 2; hvcc10[21] = 0xff; hvcc10[22] = 0;
	struct mock_data d_h = { { MK_MAGIC, MK_DATA, 100 }, hvcc10, sizeof(hvcc10) };
	struct mock_dict a_h = { { MK_MAGIC, MK_DICT, 100 }, { CFSTR("hvcC") }, { &d_h }, 1 };
	struct mock_fmt fmt_hlg = {
		{ MK_MAGIC, MK_FMT, 100 }, kCMVideoCodecType_HEVC, { 3840, 2160 }, &a_h, false,
		CFSTR("ITU_R_2020"), CFSTR("ITU_R_2100_HLG")
	};
	struct mock_fmt fmt_pq = fmt_hlg;
	fmt_pq.transfer = CFSTR("SMPTE_ST_2084_PQ");
	struct mock_fmt fmt_sdr = fmt_hlg;
	fmt_sdr.primaries = CFSTR("ITU_R_709_2");
	fmt_sdr.transfer = CFSTR("ITU_R_709_2");

	uintptr_t fake_sess[4] = { 0x10203040ULL, 0x50607080ULL, 0, 0 };
	VTDecoderSessionRef bsess = (VTDecoderSessionRef)fake_sess;
	assert(iris_dec_vt_start_session(obj, bsess, &fmt_hlg) == noErr);
	assert(iris_dec_vt_can_accept_format(obj, &fmt_hlg) == 1);
	assert(iris_dec_vt_can_accept_format(obj, &fmt_pq) == 0);
	assert(iris_dec_vt_can_accept_format(obj, &fmt_sdr) == 0);
	assert(iris_dec_vt_reset_format(obj, bsess, &fmt_pq) == noErr);
	assert(iris_dec_vt_can_accept_format(obj, &fmt_pq) == 1);
	assert(iris_dec_vt_can_accept_format(obj, &fmt_hlg) == 0);
	assert(iris_dec_vt_invalidate(obj) == noErr);
	iris_dec_vt_finalize(obj);
	CFRelease(obj);
	assert(g_open_fd_live == 0 && g_cf_allocs == 0);

	/* 3. 4-thread concurrent decode + reentrant EmitDecodedFrame + query + invalidate/finalize stress
	 *    Proves ZERO deadlock, ZERO UAF, ZERO FD leak, ZERO race under ASan+UBSan & TSan! */
	uint8_t idr_hevc[] = { 0, 0, 0, 4, 0x26, 0x01, 0xaf, 0x00 };
	struct mock_block blk = { { MK_MAGIC, MK_BLOCK, 100000 }, idr_hevc, sizeof(idr_hevc), false };
	struct mock_sample smp = { { MK_MAGIC, MK_SAMPLE, 100000 }, &blk, NULL };
	struct mock_fmt fmt_tsan = {
		{ MK_MAGIC, MK_FMT, 100000 }, kCMVideoCodecType_HEVC, { 640, 360 }, &a_h, false,
		CFSTR("ITU_R_2020"), CFSTR("ITU_R_2100_HLG")
	};
	pthread_mutex_lock(&g_mock_mtx);
	g_tsan_stress = true;
	g_mock_decode_mode = 0;
	g_pb_y_stride = 1280u;
	g_pb_uv_stride = 1280u;
	g_pb_height = 360u;
	pthread_mutex_unlock(&g_mock_mtx);
	__atomic_store_n(&g_reenter_calls, 0u, __ATOMIC_RELEASE);

	for (uint32_t round = 0; round < 20u; round++) {
		CFTypeRef tobj = NULL;
		assert(g_reg_factory(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &tobj) == noErr && tobj != NULL);
		assert(iris_dec_vt_start_session(tobj, bsess, &fmt_tsan) == noErr);
		__atomic_store_n(&g_reenter_dec_fmt, &fmt_tsan, __ATOMIC_RELEASE);
		__atomic_store_n(&g_reenter_dec_obj, tobj, __ATOMIC_RELEASE);
		struct w16_dec_tsan_ctx ctx = { tobj, &fmt_tsan, &smp, 0 };
		pthread_t th[4];
		assert(pthread_create(&th[0], NULL, w16_dec_t_decode, &ctx) == 0);
		assert(pthread_create(&th[1], NULL, w16_dec_t_decode, &ctx) == 0);
		assert(pthread_create(&th[2], NULL, w16_dec_t_query, &ctx) == 0);
		assert(pthread_create(&th[3], NULL, w16_dec_t_invalidate, &ctx) == 0);
		for (int k = 0; k < 4; k++) assert(pthread_join(th[k], NULL) == 0);
		__atomic_store_n(&g_reenter_dec_obj, NULL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_reenter_dec_fmt, NULL, __ATOMIC_RELEASE);

		/* Post-invalidate guards MUST refuse all operations and NEVER reopen /dev/redwood-iris */
		VTDecodeInfoFlags dfl = 0u;
		assert(iris_dec_vt_decode_frame(tobj, (VTDecodeFrameRef)(uintptr_t)999u, &smp, 0, &dfl) == kVTVideoDecoderMalfunctionErr);
		assert(iris_dec_vt_reset_format(tobj, bsess, &fmt_tsan) == kVTVideoDecoderMalfunctionErr);
		uint32_t dr_before = g_ioctl_drain_cnt;
		assert(iris_dec_vt_finish_delayed_frames(tobj) == noErr && g_ioctl_drain_cnt == dr_before);
		assert(iris_dec_vt_start_session(tobj, bsess, &fmt_tsan) == kVTVideoDecoderMalfunctionErr);
		assert(__atomic_load_n(&g_open_fd_live, __ATOMIC_ACQUIRE) == 0);

		iris_dec_vt_finalize(tobj);
		CFRelease(tobj);
	}
	pthread_mutex_lock(&g_mock_mtx);
	g_tsan_stress = false;
	pthread_mutex_unlock(&g_mock_mtx);
	assert(__atomic_load_n(&g_reenter_calls, __ATOMIC_ACQUIRE) > 0u);
	assert(__atomic_load_n(&g_open_fd_live, __ATOMIC_ACQUIRE) == 0);
	assert(__atomic_load_n(&g_cf_allocs, __ATOMIC_ACQUIRE) == 0);
	assert(__atomic_load_n(&g_cf_bad_ref_aborts, __ATOMIC_ACQUIRE) == 0);
	printf("  [PASS] Wave-16 user-5/6: CMBaseClass 0x60 PAC layout + 4K60 HLG<->PQ<->SDR switch + 4-thread reentrant/invalidate TSan stress (reenter=%u, fd_live=0, cf_leaks=0)\n",
	    __atomic_load_n(&g_reenter_calls, __ATOMIC_ACQUIRE));
}

static void test_apple_dsrxpc_sync_async_contract(void) {
	/*
	 * Apple 23G90 VideoToolbox dsrxpc/dssxpc protocol simulator & deadlock regression gate:
	 *   A. Sync decode (decode_flags == 0): passes IRIS_FRAME_SYNC to kernel, MUST emit frame_ref
	 *      BEFORE returning even on unrecoverable NEED_MORE (zero client -18004 stale-ref deadlock),
	 *      and MUST silently discard the late HW output on the next frame while draining MORE_READY.
	 *   B. Async decode (decode_flags == 1): returns noErr + IRIS_DEC_INFO_ASYNC immediately without
	 *      blocking DecompressionSessionMessageQueue even when worker is stalled inside
	 *      VTDecoderSessionEmitDecodedFrame (FigSemaphoreWaitRelative); Apple _dssxpc_invalidateSession
	 *      unblock + invalidate joins worker cleanly with every frame_ref emitted exactly once.
	 *   C. Async queue-full backpressure (>32 frames while worker stalled): returns
	 *      kVTVideoDecoderNotAvailableNowErr (-12913) with FrameDropped WITHOUT calling
	 *      VTDecoderSessionEmitDecodedFrame synchronously on the message queue.
	 */
	uint8_t avcc[] = { 1, 100, 0, 31, 0xff, 0xe1, 0, 4, 0x67, 0x64, 0, 0x1f, 1, 0, 3, 0x68, 0xee, 0x3c };
	struct mock_data d_avcc = { { MK_MAGIC, MK_DATA, 1000 }, avcc, sizeof(avcc) };
	struct mock_dict atoms = { { MK_MAGIC, MK_DICT, 1000 }, { CFSTR("avcC") }, { &d_avcc }, 1 };
	struct mock_fmt fmt = { { MK_MAGIC, MK_FMT, 1000 }, kCMVideoCodecType_H264, { 1280, 720 }, &atoms, false, NULL, NULL };
	uint8_t idr[] = { 0, 0, 0, 4, 0x65, 1, 2, 3 };
	struct mock_block blk = { { MK_MAGIC, MK_BLOCK, 1000 }, idr, sizeof(idr), false };
	struct mock_sample smp = { { MK_MAGIC, MK_SAMPLE, 1000 }, &blk, NULL };
	uintptr_t fake_sess[4] = { 0xd5700001ULL, 0xd5700002ULL, 0, 0 };
	VTDecoderSessionRef bsess = (VTDecoderSessionRef)fake_sess;

	/* Part A: Sync unrecoverable NEED_MORE + late HW output silent discard + MORE_READY poll */
	CFTypeRef obj_sync = NULL;
	assert(g_reg_factory(kCMVideoCodecType_H264, kCFAllocatorDefault, &obj_sync) == noErr && obj_sync != NULL);
	assert(iris_dec_vt_start_session(obj_sync, bsess, &fmt) == noErr);
	struct iris_vt_decoder *dsync = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj_sync);
	pthread_mutex_lock(&g_mock_mtx);
	g_pb_y_stride = 1280u;
	g_pb_uv_stride = 1280u;
	g_pb_height = 720u;
	g_mock_decode_mode = 4;
	g_delayed_sync_tag = 0;
	g_delayed_next_tag = 0;
	g_last_ioctl_submit_flags = 0;
	g_emit_count = 0;
	pthread_mutex_unlock(&g_mock_mtx);

	VTDecodeInfoFlags ifl = 0;
	assert(iris_dec_vt_decode_frame(obj_sync, (VTDecodeFrameRef)(uintptr_t)0xA01u, &smp, 0u, &ifl) == noErr);
	assert((g_last_ioctl_submit_flags & IRIS_FRAME_SYNC) != 0u);
	assert((ifl & kVTDecodeInfo_FrameDropped) != 0u);
	assert(g_emit_count == 1u);
	assert(g_emits[0].ref == (VTDecodeFrameRef)(uintptr_t)0xA01u && g_emits[0].status == noErr &&
	    (g_emits[0].flags & kVTDecodeInfo_FrameDropped) != 0u && !g_emits[0].has_image);
	assert(!iris_dec_pending_any(dsync));

	/* Second sync frame: HW returns late tag for 0xA01 + MORE_READY for 0xA02.
	 * MUST discard 0xA01 silently (NEVER re-emit 0xA01 -> zero -18004!), poll & emit 0xA02! */
	ifl = 0;
	assert(iris_dec_vt_decode_frame(obj_sync, (VTDecodeFrameRef)(uintptr_t)0xA02u, &smp, 0u, &ifl) == noErr);
	assert(g_emit_count == 2u);
	assert(g_emits[1].ref == (VTDecodeFrameRef)(uintptr_t)0xA02u && g_emits[1].status == noErr &&
	    g_emits[1].has_image && g_emits[1].uv_last_row_byte == 0x7Eu);
	assert(dsync->session_id != 0u && dsync->bframe_guard.unmatched_tags == 0u && !iris_dec_pending_any(dsync));

	assert(iris_dec_vt_invalidate(obj_sync) == noErr);
	iris_dec_vt_finalize(obj_sync);
	CFRelease(obj_sync);

	/* Part B: Async non-blocking under stalled EmitDecodedFrame + Apple dssxpc invalidate unblock */
	CFTypeRef obj_async = NULL;
	assert(g_reg_factory(kCMVideoCodecType_H264, kCFAllocatorDefault, &obj_async) == noErr && obj_async != NULL);
	assert(iris_dec_vt_start_session(obj_async, bsess, &fmt) == noErr);
	pthread_mutex_lock(&g_mock_mtx);
	g_mock_decode_mode = 0;
	g_emit_count = 0;
	pthread_mutex_unlock(&g_mock_mtx);
	pthread_mutex_lock(&g_emit_gate_mtx);
	g_emit_gate_hold = true;
	g_emit_gate_waiters = 0;
	pthread_mutex_unlock(&g_emit_gate_mtx);

	for (uintptr_t k = 1u; k <= 4u; k++) {
		VTDecodeInfoFlags afl = 0;
		assert(iris_dec_vt_decode_frame(obj_async, (VTDecodeFrameRef)(0xB00u + k), &smp, IRIS_DEC_FLAG_ASYNC, &afl) == noErr);
		assert((afl & IRIS_DEC_INFO_ASYNC) != 0u);
	}
	/* Wait until worker is genuinely blocked inside VTDecoderSessionEmitDecodedFrame on frame 1 */
	pthread_mutex_lock(&g_emit_gate_mtx);
	while (g_emit_gate_waiters == 0u) {
		pthread_cond_wait(&g_emit_gate_cond, &g_emit_gate_mtx);
	}
	/* Simulate Apple _dssxpc_invalidateSession: signal semaphore [x19+0x68], then call invalidate() */
	g_emit_gate_hold = false;
	pthread_cond_broadcast(&g_emit_gate_cond);
	pthread_mutex_unlock(&g_emit_gate_mtx);

	assert(iris_dec_vt_invalidate(obj_async) == noErr);
	/* Every submitted async frame_ref MUST be emitted EXACTLY ONCE (0 missed, 0 double-emit)! */
	pthread_mutex_lock(&g_mock_mtx);
	uint32_t seen_cnt[4] = { 0, 0, 0, 0 };
	assert(g_emit_count == 4u);
	for (uint32_t i = 0; i < g_emit_count; i++) {
		uintptr_t rv = (uintptr_t)g_emits[i].ref;
		assert(rv >= 0xB01u && rv <= 0xB04u);
		seen_cnt[rv - 0xB01u]++;
	}
	pthread_mutex_unlock(&g_mock_mtx);
	for (int i = 0; i < 4; i++) {
		assert(seen_cnt[i] == 1u);
	}
	iris_dec_vt_finalize(obj_async);
	CFRelease(obj_async);

	/* Part C: Async queue-full backpressure -> -12913 WITHOUT synchronous EmitDecodedFrame deadlock */
	CFTypeRef obj_bp = NULL;
	assert(g_reg_factory(kCMVideoCodecType_H264, kCFAllocatorDefault, &obj_bp) == noErr && obj_bp != NULL);
	assert(iris_dec_vt_start_session(obj_bp, bsess, &fmt) == noErr);
	pthread_mutex_lock(&g_mock_mtx);
	g_mock_decode_mode = 0;
	g_emit_count = 0;
	pthread_mutex_unlock(&g_mock_mtx);
	pthread_mutex_lock(&g_emit_gate_mtx);
	g_emit_gate_hold = true;
	g_emit_gate_waiters = 0;
	pthread_mutex_unlock(&g_emit_gate_mtx);

	/* Frame 1 gets popped by worker and blocks in EmitDecodedFrame */
	VTDecodeInfoFlags bfl = 0;
	assert(iris_dec_vt_decode_frame(obj_bp, (VTDecodeFrameRef)0xC001u, &smp, IRIS_DEC_FLAG_ASYNC, &bfl) == noErr);
	pthread_mutex_lock(&g_emit_gate_mtx);
	while (g_emit_gate_waiters == 0u) {
		pthread_cond_wait(&g_emit_gate_cond, &g_emit_gate_mtx);
	}
	pthread_mutex_unlock(&g_emit_gate_mtx);
	/* Fill all 32 slots in async_q */
	for (uintptr_t k = 0; k < IRIS_DEC_ASYNC_Q_MAX; k++) {
		bfl = 0;
		assert(iris_dec_vt_decode_frame(obj_bp, (VTDecodeFrameRef)(0xC100u + k), &smp, IRIS_DEC_FLAG_ASYNC, &bfl) == noErr);
		assert((bfl & IRIS_DEC_INFO_ASYNC) != 0u);
	}
	/* 34th frame MUST time out after 50ms with kVTVideoDecoderNotAvailableNowErr (-12913)
	 * WITHOUT calling VTDecoderSessionEmitDecodedFrame (which is still blocked on g_emit_gate_hold!) */
	bfl = 0;
	assert(iris_dec_vt_decode_frame(obj_bp, (VTDecodeFrameRef)0xC999u, &smp, IRIS_DEC_FLAG_ASYNC, &bfl) ==
	    kVTVideoDecoderNotAvailableNowErr);
	assert((bfl & kVTDecodeInfo_FrameDropped) != 0u);
	assert((bfl & IRIS_DEC_INFO_ASYNC) == 0u);

	pthread_mutex_lock(&g_emit_gate_mtx);
	g_emit_gate_hold = false;
	pthread_cond_broadcast(&g_emit_gate_cond);
	pthread_mutex_unlock(&g_emit_gate_mtx);

	assert(iris_dec_vt_invalidate(obj_bp) == noErr);
	iris_dec_vt_finalize(obj_bp);
	CFRelease(obj_bp);

	assert(__atomic_load_n(&g_open_fd_live, __ATOMIC_ACQUIRE) == 0);
	assert(__atomic_load_n(&g_cf_allocs, __ATOMIC_ACQUIRE) == 0);
	assert(__atomic_load_n(&g_cf_bad_ref_aborts, __ATOMIC_ACQUIRE) == 0);
	printf("  [PASS] v72 user-7: Apple 23G90 dsrxpc/dssxpc protocol simulator "
	    "(sync NEED_MORE guard + late discard + async stall/invalidate + 32-deep backpressure -12913, 0 leaks)\n");
}

int main(void) {
	printf("=== Suite B: Userland 23G90 iris_vt_decoder.c ASan+UBSan+TSan Suite ===\n");
	test_avcc_hvcc_and_annexb();
	test_vt_decoder_lifecycle();
	test_plugin_entry_and_4k_p010();
	test_iris_vt_fuzz_25k();
	test_wave16_pac_hlg_and_concurrent_tsan();
	test_apple_dsrxpc_sync_async_contract();
	printf("SUITE_B_USERLAND_PASS\n");
	return 0;
}
'''


def main() -> int:
    repo = pathlib.Path(__file__).resolve().parents[2]
    bsd_inc = repo / "patches/xnu-12377/added/bsd"
    sys_inc = bsd_inc / "sys"
    dev_inc = bsd_inc / "dev"
    usr_dir = repo / "userland"

    # 1. Hygiene & pure LF check across all Iris files
    iris_files = [
        sys_inc / "nx789j_iris.h",
        dev_inc / "nx789j_iris_private.h",
        dev_inc / "nx789j_iris.c",
        dev_inc / "nx789j_iris_hw.c",
        dev_inc / "nx789j_iris_hfi.c",
        usr_dir / "iris_vt_decoder.c",
        usr_dir / "iris_vt_encoder.c",
        usr_dir / "iris_vt_plugin.c",
        usr_dir / "iris_dec_test.c",
        usr_dir / "inject_torch26.c",
    ]
    for p in iris_files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"
        if p.name != "inject_torch26.c":
            assert b"annibale" not in raw.lower(), f"Stale identifier detected in {p}"
    print(f"  [PASS] hygiene: {len(iris_files)}/{len(iris_files)} files pure LF (CR=0) & clean identifiers")

    compilers: list[str] = []
    seen_real: set[str] = set()
    env_cc = os.environ.get("CC")
    cands = ([env_cc] if env_cc else []) + ["/usr/bin/clang-18", "/usr/bin/clang", "/usr/bin/gcc", "clang-18", "clang", "gcc", "cc"]
    for cand in cands:
        path = cand if cand.startswith("/") and os.path.isfile(cand) else shutil.which(cand)
        if not path or "unixnu-linux" in path or "clang-bin" in path:
            continue
        rp = os.path.realpath(path)
        if rp not in seen_real:
            seen_real.add(rp)
            compilers.append(path)
    assert compilers, "No host C compiler found"

    with tempfile.TemporaryDirectory(prefix="iris_vdec_host_") as td:
        tdp = pathlib.Path(td)
        shim_sys = tdp / "shim/sys"
        shim_sys.mkdir(parents=True, exist_ok=True)
        (shim_sys / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")

        ka_src = tdp / "test_kernel_vdec.c"
        ka_src.write_text(KERNEL_TEST_C, encoding="utf-8")
        c2py_iris: dict[str, str] = {}
        for idx, cc in enumerate(compilers):
            ka_bin = tdp / f"test_kernel_vdec_{idx}"
            extra_w = ["-Wno-sign-compare"] if "gcc" in pathlib.Path(cc).name else []
            cmd_a = [
                cc, "-std=c11", "-O1", "-g",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", *extra_w,
                f"-I{tdp / 'shim'}", f"-I{bsd_inc}", f"-I{dev_inc}",
                str(ka_src), "-o", str(ka_bin),
            ]
            subprocess.run(cmd_a, check=True)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            r_a = subprocess.run([str(ka_bin)], env=env, capture_output=True, text=True)
            if r_a.stdout:
                for ln in r_a.stdout.strip().splitlines():
                    matched_tag = False
                    for tag in ("C2PY_IRIS_S0", "C2PY_IRIS_S1", "C2PY_IRIS_S2", "C2PY_IRIS_LEAK"):
                        if ln.startswith(tag + ":"):
                            c2py_iris[tag] = ln[len(tag) + 1:]
                            matched_tag = True
                            break
                    if not matched_tag and idx == 0:
                        print(ln)
            if r_a.stderr:
                print(r_a.stderr.strip(), file=sys.stderr)
            assert r_a.returncode == 0, f"Suite A ({pathlib.Path(cc).name}) failed rc={r_a.returncode}"
            assert "SUITE_A_KERNEL_PASS" in r_a.stdout
            print(f"  [PASS] Suite A ({pathlib.Path(cc).name}) ASan+LSan+UBSan clean")
        assert len(c2py_iris) == 4, f"Missing C2PY_IRIS snapshots: {sorted(c2py_iris.keys())}"

        # Wave-7 real C->Python Iris lifecycle (0 -> active -> 0, dma_live=0) & idle DMA leak guard
        verifier = repo / "scripts/kernel/verify_bt_audio_iris_live.py"
        assert verifier.is_file()
        bt_idle = (
            "state=ready mode=3 err=0 phase=ready "
            "bt_en(f=1,a=629,o=0,r41=0x02,on=1,up=1,dn=0,rt=0,brk=0) sw_ctrl=0 "
            "se14(map=1,fw=0x206,p=2,txd=48,rxd=48,baud=3200000,os=16,div=2,peri=1,fb=0) "
            "chip(ok=1,prod=0x21,soc=0x40210200,rom=0x200,patch=0x0,sv=0x2000200,rv=20,pq=1,bid=0x2a/1) "
            "fw(part=bluetooth_b,patch=gngbtfw20.mbn/165000B/675s/m3,nvm=gngbtnv20.b2a/3100B/13s,rf=86:0000/222:0/267:0:0000) "
            "hci(rst=1,ver=13,rev=0x2000,lmp=13,mfg=0x001d,sub=0x2) "
            "bdaddr=02:00:00:00:00:01(ok=1,def=0,drv=1) "
            "rx(tot=4096,lost=0,ibs=0) le(rep=0,dev=0) rssi(adv=-127/-127,inq=-127/-127) "
            "s3(en=1,srv=1,kctl=1/1,tx=64/2048B,rx=4096B,vsc=2,lp=1,sc=0/0,iq=0/0,se=3,"
            "adv=0,inq=0,h4=64/0,acl=0/0,sco=0/0,iso=0/0,hwe=0,p18=1,ref=0/0x0:0x0) "
            "aud(acl=0,sco=0,iso=0,am=0,cmd=0,rst=1,hid=0,nrdy=0,kw=0) shared_rails_touched=0"
        )
        base_env = {
            "hw.nx789j_bt_stats": bt_idle,
            "hw.nx789j_bt_audio_link": "srv=1 acl=0 sco=0 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=0 hint=0 acl_tx=0 sco_tx=0 a2dp_tx=0",
            "hw.nx789j_audio_route": "0",
            "hw.nx789j_audio_adv_stats": "route=0 rchg=1 spk_route=0 mic_mode=0 mic_ch=1 mic_hw_ch=1 amic=3/1 aec=1/0 aec_f=0 aec_dtd=0 aec_erle_x10=0 ref_act=0 bt_srv=1 bt_acl=0 bt_sco=0 bt_iso=0 bt_air=0",
        }
        ser_payload = [
            {**base_env, "hw.nx789j_iris_diag": c2py_iris["C2PY_IRIS_S0"]},
            {**base_env, "hw.nx789j_iris_diag": c2py_iris["C2PY_IRIS_S1"]},
            {**base_env, "hw.nx789j_iris_diag": c2py_iris["C2PY_IRIS_S2"]},
        ]
        p_is = subprocess.run(
            [sys.executable, str(verifier), "--series-stdin", "--series-profile", "iris-session-lifecycle", "--json"],
            input=json.dumps(ser_payload), capture_output=True, text=True, check=False,
        )
        assert p_is.returncode == 0, f"Iris C->Py lifecycle series failed:\n{p_is.stdout}\n{p_is.stderr}"
        assert json.loads(p_is.stdout)["verdict"] == "PASS"

        p_lk = subprocess.run(
            [sys.executable, str(verifier), "--stdin", "--json"],
            input=json.dumps({**base_env, "hw.nx789j_iris_diag": c2py_iris["C2PY_IRIS_LEAK"]}),
            capture_output=True, text=True, check=False,
        )
        assert p_lk.returncode == 1, f"Iris C->Py DMA leak guard missed:\n{p_lk.stdout}"
        lk_obj = json.loads(p_lk.stdout)
        assert any("iris_idle_zero_dma_leak" in f for f in lk_obj["failures"]), lk_obj["failures"]

        # Wave-9: diff-all offline CI + real C->Py Iris `--compare` (rc=0 steady, rc=2 on real dma_live=1 leak)
        s2_ok = subprocess.run(
            [sys.executable, str(verifier), "--stdin", "--json"],
            input=json.dumps({**base_env, "hw.nx789j_iris_diag": c2py_iris["C2PY_IRIS_S2"]}),
            capture_output=True, text=True, check=True,
        )
        b_path = tdp / "iris_c2py_base.json"
        l_path = tdp / "iris_c2py_leak.json"
        d_html = tdp / "iris_diff_all.html"
        d_md = tdp / "iris_diff_all.md"
        b_path.write_text(s2_ok.stdout, encoding="utf-8")
        l_path.write_text(p_lk.stdout, encoding="utf-8")
        p_dc_ok = subprocess.run(
            [sys.executable, str(verifier), "--compare", str(b_path), str(b_path), "--json"],
            capture_output=True, text=True, check=False,
        )
        assert p_dc_ok.returncode == 0 and json.loads(p_dc_ok.stdout)["overall_pass"] is True
        p_dc_bad = subprocess.run(
            [sys.executable, str(verifier), "--compare", str(b_path), str(l_path), "--json"],
            capture_output=True, text=True, check=False,
        )
        assert p_dc_bad.returncode == 2, f"Expected rc=2 on real Iris DMA leak compare, got {p_dc_bad.returncode}"
        bad_cmp = json.loads(p_dc_bad.stdout)
        assert bad_cmp["overall_pass"] is False and any("iris_dma_leak" in r for r in bad_cmp["regressions"])
        p_da = subprocess.run(
            [sys.executable, str(verifier), "--offline-fixture", "diff-all", "--json", "--report-html", str(d_html), "--report-md", str(d_md)],
            capture_output=True, text=True, check=False,
        )
        assert p_da.returncode == 0, f"verifier --offline-fixture diff-all failed:\n{p_da.stdout}\n{p_da.stderr}"
        o_da = json.loads(p_da.stdout)
        assert o_da["schema"] == "nx789j.btaudio_iris.diff.v1" and o_da["overall_pass"] is True
        assert len(o_da["negative_guards"]) == 6 and all(v == "CAUGHT" for v in o_da["negative_guards"].values())
        assert b"\r" not in d_html.read_bytes() and b"\r" not in d_md.read_bytes()
        d_txt = d_html.read_text(encoding="utf-8")
        assert "Cross-Wave Diff:" in d_txt and "http://" not in d_txt and "https://" not in d_txt and "<script" not in d_txt.lower()
        print(
            f"  [PASS] Wave-7/9 real C->Python Iris E2E (0->active->0 PASS, dma_live=1 CAUGHT, "
            f"--compare rc=0/2, diff-all={o_da['checks_passed']}/0, 6/6 neg CAUGHT)"
        )

        ub_src = tdp / "test_user_vdec.c"
        ub_src.write_text(USERLAND_TEST_C, encoding="utf-8")
        for idx, cc in enumerate(compilers):
            ub_bin = tdp / f"test_user_vdec_{idx}"
            extra_w = ["-Wno-sign-compare"] if "gcc" in pathlib.Path(cc).name else []
            cmd_b = [
                cc, "-std=c11", "-O1", "-g",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", *extra_w,
                f"-I{tdp / 'shim'}", f"-I{sys_inc}", f"-I{usr_dir}",
                str(ub_src), "-pthread", "-o", str(ub_bin),
            ]
            subprocess.run(cmd_b, check=True)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            r_b = subprocess.run([str(ub_bin)], env=env, capture_output=True, text=True)
            if r_b.stdout and idx == 0:
                print(r_b.stdout.strip())
            if r_b.returncode != 0 and r_b.stderr:
                print(r_b.stderr.strip(), file=sys.stderr)
            assert r_b.returncode == 0, f"Suite B ({pathlib.Path(cc).name}) failed rc={r_b.returncode}"
            assert "SUITE_B_USERLAND_PASS" in r_b.stdout
            print(f"  [PASS] Suite B ({pathlib.Path(cc).name}) ASan+LSan+UBSan clean")

        # Wave-16 ThreadSanitizer (-fsanitize=thread) 4-thread decode + reentrant emit + invalidate proof
        tsan_cc = next((c for c in compilers if "clang" in pathlib.Path(c).name), compilers[0])
        ub_tsan = tdp / "test_user_vdec_tsan"
        cmd_tsan = [
            tsan_cc, "-std=c11", "-O1", "-g",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            f"-I{tdp / 'shim'}", f"-I{sys_inc}", f"-I{usr_dir}",
            str(ub_src), "-pthread", "-o", str(ub_tsan),
        ]
        subprocess.run(cmd_tsan, check=True)
        tsan_env = dict(os.environ)
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        setarch_bin = shutil.which("setarch")
        prefix = [setarch_bin, os.uname().machine, "-R"] if (setarch_bin and hasattr(os, "uname")) else []
        r_t = subprocess.run(prefix + [str(ub_tsan)], env=tsan_env, capture_output=True, text=True)
        if r_t.returncode != 0 or "SUITE_B_USERLAND_PASS" not in r_t.stdout or "WARNING: ThreadSanitizer" in r_t.stderr:
            if r_t.stdout:
                print(r_t.stdout, file=sys.stderr)
            if r_t.stderr:
                print(r_t.stderr, file=sys.stderr)
            raise AssertionError(f"Suite B TSan failed rc={r_t.returncode}")
        print(f"  [PASS] Suite B ThreadSanitizer ({pathlib.Path(tsan_cc).name} -fsanitize=thread) 4-thread zero-race PASS")

    print("ALL_IRIS_VDEC_HOST_TESTS_PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
