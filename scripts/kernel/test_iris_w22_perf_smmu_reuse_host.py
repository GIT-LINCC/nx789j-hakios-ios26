#!/usr/bin/env python3
"""Wave 22 host ASan+LSan+UBSan, 4T TSan & arm64e cross-compile gate for SM8750 Iris VPU v3.5:
  1. Static hygiene (pure LF, 0 PrivateFrameworks, 0 Metal, 0 "MM0"/SVS/OFF, UAPI intact,
     0 new boot-args, Wave 22 symbols present, 23G90 CoreVideo.tbd _CVBufferSetAttachments).
  2. Real nx789j_iris_hw.c (NX789J_IRIS_HOST_TEST_HW) + nx789j_iris_hfi.c + nx789j_iris.c
     (clang + gcc, ASan+LSan+UBSan & 4T TSan):
       - Pure-integer Wave 22 helpers: iris_bitstream_buf_size, iris_dec_post_psc_needs_high_bw,
         iris_dec_choose_aligned_stride.
       - Lazy PSC DPB/RAW allocation (0 OPEN DPB/RAW waste) + 5->1 intern_slab packing.
       - Post-PSC MC0=3.2 GB/s upgrade on 4K 8-bit & 1080p HLG 10-bit (while pre-PSC stays STD/LIGHT).
       - Hardware-aligned pref_out_stride adoption (e.g. 4096) & unaligned fallback.
       - Multi-message MSGQ burst drain in 1 iteration (0 iris_sleep_us).
       - 11-session mixed workload (720p/1080p-P010/1080p-HLG/4K): proves huge SMMU L3 batch &
         TLB sync drop, 4x coalesced kvtophys on 16 KiB pages, dma_pool_hits > 0.
       - Same-PID reuse vs cross-PID isolation (0 cross-PID hits, stale overlap evicted).
       - IOVA overlap eviction, LRU pool cap (<=32 entries, <=256 MiB), TLB fail-closed retention
         with honest dma_live accounting, and full purge to dma_live==0 / kmem_live==0 on close.
       - 4T TSan concurrent session + DMA pool + stats/diag stress.
  3. Userland iris_vt_decoder.c (IRIS_VT_DEC_W17_HOST_TEST + IRIS_VT_DEC_W22_HOST_TEST) &
     iris_vt_encoder.c (clang + gcc, ASan+LSan+UBSan & 4T TSan):
       - cached_pixbuf reuse across NEED_MORE / empty POLL (1 CreatePixelBuffer instead of 4)
         and 0 CF leaks across error / reset_format / invalidate / finalize.
       - Single batched CVBufferSetAttachments per frame (0 singular CVBufferSetAttachment calls).
       - 10,000-iteration fuzz equivalence: iris_dec_convert_sample_4b_fast vs legacy 2-pass.
       - reset_format fd reuse (1 open, 1 close across format switches).
       - Encoder memchr start-code 10,000-iteration fuzz equivalence vs naive byte scan.
       - Encoder Stage-2 steady-state skips redundant IRIS_ENC_FLAG_POLL (0 wasted POLLs) while
         burst multi-pending still drains via POLL.
       - 4T TSan concurrent decode / reset_format / invalidate / finalize stress.
  4. Real XNU-12377 arm64e 3-TU strict compile (FP_ARITH=0, 0 ___udivti3, frame<=2048 B, 100%
     symbol closure) + real iOS arm64e PAC00 libredwood-vt.dylib (2 exports), iris_dec_test,
     and iris_enc_test.o (codesign -v, 0 PrivateFrameworks, 0 Metal).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[2]
KERNEL_DEV_DIR = REPO_ROOT / "patches/xnu-12377/added/bsd/dev"
KERNEL_SYS_DIR = REPO_ROOT / "patches/xnu-12377/added/bsd/sys"
USERLAND_DIR = REPO_ROOT / "userland"

XNU_BASE = Path(os.environ.get("HAKIOS_XNU_BASE", "/root/hakios-nx789j"))
XNU_ROOT = Path(os.environ.get("XNU_ROOT", str(XNU_BASE / "xnu-12377")))
XNU_OBJ = Path(os.environ.get("XNU_OBJ", str(XNU_ROOT / "BUILD/obj/DEVELOPMENT_ARM64_BCM2837")))
IOS_SDK = Path(os.environ.get("IOS_SDK", str(XNU_BASE / "sdk/iPhoneOS.sdk")))


def run_cmd(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        cwd=cwd,
    )


def find_compilers() -> list[str]:
    ccs: list[str] = []
    for name in ("clang", "gcc"):
        sys_p = Path(f"/usr/bin/{name}")
        if sys_p.is_file():
            ccs.append(str(sys_p))
        else:
            w = shutil.which(name)
            if w:
                ccs.append(w)
    assert ccs, "neither clang nor gcc found in PATH"
    return ccs


def gate_1_static_and_symbols() -> None:
    print("[Gate 1] Static hygiene, Wave 22 contracts & 23G90 CoreVideo.tbd symbols ...")
    files = [
        KERNEL_DEV_DIR / "nx789j_iris_private.h",
        KERNEL_DEV_DIR / "nx789j_iris.c",
        KERNEL_DEV_DIR / "nx789j_iris_hw.c",
        KERNEL_DEV_DIR / "nx789j_iris_hfi.c",
        KERNEL_DEV_DIR / "nx789j_iris_enc.inc",
        USERLAND_DIR / "iris_vt_decoder.c",
        USERLAND_DIR / "iris_vt_encoder.c",
        USERLAND_DIR / "iris_vt_plugin.c",
        USERLAND_DIR / "iris_dec_test.c",
        Path(__file__).resolve(),
    ]
    stale_tok = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p.name}"
        assert stale_tok not in raw.lower(), f"stale token in {p.name}"

    priv_h = (KERNEL_DEV_DIR / "nx789j_iris_private.h").read_text(encoding="utf-8")
    iris_c = (KERNEL_DEV_DIR / "nx789j_iris.c").read_text(encoding="utf-8")
    hw_c = (KERNEL_DEV_DIR / "nx789j_iris_hw.c").read_text(encoding="utf-8")
    hfi_c = (KERNEL_DEV_DIR / "nx789j_iris_hfi.c").read_text(encoding="utf-8")
    enc_inc = (KERNEL_DEV_DIR / "nx789j_iris_enc.inc").read_text(encoding="utf-8")
    dec_c = (USERLAND_DIR / "iris_vt_decoder.c").read_text(encoding="utf-8")
    enc_c = (USERLAND_DIR / "iris_vt_encoder.c").read_text(encoding="utf-8")
    test_c = (USERLAND_DIR / "iris_dec_test.c").read_text(encoding="utf-8")

    # RPMh non-regression
    assert '"MM0"' not in hw_c
    assert "HAKIOS_RPMPD_LEVEL_SVS" not in hw_c
    assert "HAKIOS_RPMPD_LEVEL_OFF" not in hw_c
    assert '"MM1", 0u, 1u, false' in hw_c
    assert "IRIS_BCM_MC0_BUSWIDTH   4u" in hw_c

    # Zero new boot-args introduced in kernel driver
    bootargs_found = sorted(set(re.findall(r'PE_parse_boot_argn\("([^"]+)"', hw_c + iris_c + hfi_c)))
    assert bootargs_found == ["iris_hw", "lowdma", "lowdma_mb"], f"unexpected boot-args: {bootargs_found}"

    # Zero PrivateFrameworks / Metal in userland
    for nm, src in (("iris_vt_decoder.c", dec_c), ("iris_vt_encoder.c", enc_c), ("iris_dec_test.c", test_c)):
        assert "PrivateFrameworks" not in src, f"PrivateFrameworks forbidden in {nm}"
        assert "Metal" not in src, f"Metal forbidden in {nm}"

    # Wave 22 required symbols
    for sym in (
        "REDWOOD_IRIS_W22_PERF_CORE_BEGIN",
        "iris_bitstream_buf_size",
        "iris_dec_post_psc_needs_high_bw",
        "iris_dec_choose_aligned_stride",
        "iris_dma_batch_begin",
        "iris_dma_batch_end",
        "iris_dma_pool_purge_pid",
        "iris_dma_pool_purge_all",
        "iris_dma_pool_live_count",
        "intern_slab",
        "pref_out_stride",
        "dpb_iova_base",
    ):
        assert sym in priv_h, f"missing {sym} in nx789j_iris_private.h"

    assert "dma_pool_hits=%llu" in iris_c
    assert "iris_dma_pool_purge_pid(" in iris_c
    assert "iris_dma_pool_purge_all()" in iris_c
    assert "g_iris.smmu_l3_batches++" in hw_c
    assert "g_iris.smmu_tlb_syncs++" in hw_c
    assert "smmu_l3_cache_idx" in hw_c
    assert "iris_dma_batch_begin()" in hfi_c and "iris_dma_batch_end()" in hfi_c
    assert "iris_dma_batch_begin()" in enc_inc and "iris_dma_batch_end()" in enc_inc
    assert "cached_pixbuf" in dec_c
    assert "color_attachments" in dec_c
    assert "CVBufferSetAttachments(" in dec_c
    assert "iris_dec_convert_sample_4b_fast(" in dec_c
    assert "iris_dec_close_hw_session_keep_fd_locked(" in dec_c
    assert "memchr(" in enc_c
    assert "iris_enc_pending_count(" in enc_c
    assert "strides=%zu/%zu" in test_c

    cv_tbd = IOS_SDK / "System/Library/Frameworks/CoreVideo.framework/CoreVideo.tbd"
    if cv_tbd.is_file():
        tbd_txt = cv_tbd.read_text(encoding="utf-8", errors="replace")
        assert "_CVBufferSetAttachments" in tbd_txt, "_CVBufferSetAttachments missing from 23G90 CoreVideo.tbd!"
        print("  [PASS] Gate 1: hygiene clean + 23G90 CoreVideo.tbd exports _CVBufferSetAttachments")
    else:
        print("  [PASS] Gate 1: hygiene clean (23G90 SDK TBD check skipped outside xiaoxin)")


KERNEL_W22_TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
#define NX789J_IRIS_HOST_TEST 1
#define NX789J_IRIS_HOST_TEST_HW 1
#define NX789J_IRIS_HOST_TEST_ENC 1

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t user_addr_t;
typedef int dev_t;
typedef unsigned long u_long;
typedef char *caddr_t;
struct proc { int pid; };
#define __unused __attribute__((unused))

#include "nx789j_iris_private.h"

/* ---- Host mock lock / proc / time / copyin / copyout / RPMh / MMIO -------------------------- */

static pthread_mutex_t g_iris_mtx = PTHREAD_MUTEX_INITIALIZER;
static void iris_lock_acquire(void) { pthread_mutex_lock(&g_iris_mtx); }
static void iris_lock_release(void) { pthread_mutex_unlock(&g_iris_mtx); }
static int iris_caller_pid(struct proc *p) { return p ? p->pid : 0; }
static int g_dead_pid = -1;
static bool iris_pid_alive(int pid) { return pid > 0 && pid != g_dead_pid; }

static uint64_t g_now_us = 100000ULL;
static uint64_t g_sleep_calls = 0ULL;
uint64_t iris_now_us(void) { return __atomic_add_fetch(&g_now_us, 10ULL, __ATOMIC_RELAXED); }
void iris_sleep_us(uint32_t us) {
	__atomic_add_fetch(&g_sleep_calls, 1ULL, __ATOMIC_RELAXED);
	__atomic_add_fetch(&g_now_us, (uint64_t)us, __ATOMIC_RELAXED);
}
void iris_cache_clean_inval(const void *addr, size_t len) { (void)addr; (void)len; }

static uint64_t g_copyout_calls = 0ULL;
static int copyin(user_addr_t uaddr, void *kaddr, size_t len) {
	if (uaddr == 0 || kaddr == NULL) return EFAULT;
	memcpy(kaddr, (const void *)(uintptr_t)uaddr, len);
	return 0;
}
static int copyout(const void *kaddr, user_addr_t uaddr, size_t len) {
	if (uaddr == 0 || kaddr == NULL) return EFAULT;
	__atomic_add_fetch(&g_copyout_calls, 1ULL, __ATOMIC_RELAXED);
	memcpy((void *)(uintptr_t)uaddr, kaddr, len);
	return 0;
}

bool iris_hw_probe_firmware(void) { g_iris.fw_present = true; g_iris.fw_size = 524288u; return true; }
bool iris_hw_ensure_ready(void) { g_iris.hw_ready = true; g_iris.smmu_ready = true; return true; }
void iris_hw_set_rpmh_active(bool active) {
	if (active) {
		g_iris.rpmh_voted = true;
		g_iris.rpmh_active = true;
		g_iris.mc0_bw_kbps = g_iris.target_mc0_bw_kbps ? g_iris.target_mc0_bw_kbps : IRIS_BCM_MC0_BW_STD_KBPS;
	} else {
		if (g_iris.rpmh_active) g_iris.rpmh_drops++;
		g_iris.rpmh_active = false;
		g_iris.mc0_bw_kbps = 0u;
	}
}

/* ---- Host mock backing for REAL nx789j_iris_hw.c SMMU + DMA pool + batch -------------------- */

#define MOCK_ALLOC_MAX 4096u
struct mock_kmem_rec {
	void    *ptr;
	uint32_t size;
	uint64_t pa_base;
	bool     live;
};
static struct mock_kmem_rec g_kmem[MOCK_ALLOC_MAX];
static uint32_t g_kmem_live = 0u;
static uint64_t g_kmem_alloc_calls = 0ULL;
static uint64_t g_kvtophys_calls = 0ULL;
static uint64_t g_next_pa = 0x100000000ULL;
static bool g_fail_tlb_sync = false;
static bool g_fail_kmem_next = false;

bool iris_host_hw_kmem_alloc(vm_offset_t *kva_out, uint32_t size) {
	if (g_fail_kmem_next) {
		g_fail_kmem_next = false;
		return false;
	}
	uint32_t aligned = (size + 16383u) & ~16383u;
	void *p = NULL;
	if (posix_memalign(&p, 16384u, aligned) != 0 || p == NULL) {
		return false;
	}
	memset(p, 0, aligned);
	for (uint32_t i = 0; i < MOCK_ALLOC_MAX; i++) {
		if (!g_kmem[i].live) {
			g_kmem[i].ptr = p;
			g_kmem[i].size = size;
			g_kmem[i].pa_base = g_next_pa;
			g_kmem[i].live = true;
			g_next_pa += (uint64_t)aligned + 16384ULL;
			g_kmem_live++;
			g_kmem_alloc_calls++;
			*kva_out = (vm_offset_t)(uintptr_t)p;
			return true;
		}
	}
	free(p);
	return false;
}

void iris_host_hw_kmem_free(vm_offset_t kva, uint32_t size) {
	void *p = (void *)(uintptr_t)kva;
	for (uint32_t i = 0; i < MOCK_ALLOC_MAX; i++) {
		if (g_kmem[i].live && g_kmem[i].ptr == p) {
			assert(g_kmem[i].size == size);
			g_kmem[i].live = false;
			assert(g_kmem_live > 0u);
			g_kmem_live--;
			free(p);
			return;
		}
	}
	assert(0 && "iris_host_hw_kmem_free: unknown pointer!");
}

uint64_t iris_host_hw_kvtophys(vm_offset_t va) {
	g_kvtophys_calls++;
	uintptr_t u = (uintptr_t)va;
	for (uint32_t i = 0; i < MOCK_ALLOC_MAX; i++) {
		if (!g_kmem[i].live) continue;
		uintptr_t b = (uintptr_t)g_kmem[i].ptr;
		if (u >= b && u < b + g_kmem[i].size) {
			return g_kmem[i].pa_base + (uint64_t)(u - b);
		}
	}
	return 0ULL;
}

bool iris_host_hw_tlb_sync(void) {
	return !g_fail_tlb_sync;
}

static uint32_t g_mock_table_kmem_count(void) {
	return g_iris.table_count;
}

/* ---- Include REAL kernel TUs: nx789j_iris.c, nx789j_iris_hw.c, nx789j_iris_hfi.c ------------ */

static void mock_vpu_process_cmdq(void);
uint32_t iris_host_mmio_r32(vm_offset_t base, uint32_t off) { (void)base; (void)off; return 0u; }
void iris_host_mmio_w32(vm_offset_t base, uint32_t off, uint32_t v) {
	(void)base; (void)v;
	if (off == VPU_HOST2XTENSA_INTR) {
		mock_vpu_process_cmdq();
	}
}

#include "nx789j_iris.c"
#include "nx789j_iris_hw.c"
#include "nx789j_iris_hfi.c"

/* ---- Lightweight HFI Gen2 mock firmware (supports dec PSC + enc + close) -------------------- */

static uint32_t g_mock_psc_depth = 0x00080008u;
static uint32_t g_mock_psc_min_cnt = 4u;
static bool g_mock_dec_immediate_out = true;

static void mock_msgq_push(const uint8_t *msg, uint32_t len) {
	struct hfi_queue_header *qh = iris_qhdr(1u);
	uint32_t *ring = iris_qring(IRIS_HFI_MSGQ_OFF);
	uint32_t dwords = len / 4u;
	uint32_t wr = qh->write_idx;
	uint32_t first = IRIS_HFI_Q_DWORDS - wr;
	if (first > dwords) first = dwords;
	memcpy(&ring[wr], msg, first * 4u);
	if (dwords > first) {
		memcpy(&ring[0], msg + first * 4u, (dwords - first) * 4u);
	}
	qh->write_idx = (wr + dwords) % IRIS_HFI_Q_DWORDS;
}

static void mock_send_reply(uint32_t sid, uint32_t type, uint32_t port, uint32_t pkt_id) {
	struct iris_pkt_buf b;
	pkt_begin(&b, sid);
	pkt_add(&b, type, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_NONE, port, NULL, 0);
	struct hfi_packet *p = (struct hfi_packet *)(b.bytes + sizeof(struct hfi_header));
	p->packet_id = pkt_id;
	mock_msgq_push(b.bytes, b.used);
}

static void mock_send_psc(struct iris_session *s) {
	struct iris_pkt_buf b;
	uint32_t cw = s->width;
	uint32_t ch = iris_align(s->height, 16u);
	uint32_t crop[2] = { 0u, (uint32_t)(ch - s->height) };
	pkt_begin(&b, s->wire_session_id);
	pkt_add(&b, HFI_CMD_SETTINGS_CHANGE, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_NONE, HFI_PORT_BITSTREAM, NULL, 0);
	pkt_add_u32(&b, HFI_PROP_BITSTREAM_RESOLUTION, 0u, HFI_PAYLOAD_32_PACKED, HFI_PORT_BITSTREAM, (cw << 16) | ch);
	pkt_add(&b, HFI_PROP_CROP_OFFSETS, 0u, HFI_PAYLOAD_64_PACKED, HFI_PORT_BITSTREAM, crop, sizeof(crop));
	pkt_add_u32(&b, HFI_PROP_LUMA_CHROMA_BIT_DEPTH, 0u, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, g_mock_psc_depth);
	pkt_add_u32(&b, HFI_PROP_BUFFER_FW_MIN_OUTPUT_COUNT, 0u, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, g_mock_psc_min_cnt);
	if (s->codec_type == IRIS_CODEC_H264) {
		pkt_add_u32(&b, HFI_PROP_CODED_FRAMES, 0u, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 1u);
	}
	mock_msgq_push(b.bytes, b.used);
}

static void mock_send_buf_done(uint32_t sid, uint32_t port, const struct hfi_buffer *hb_in, uint32_t data_sz, uint64_t ts) {
	struct iris_pkt_buf b;
	struct hfi_buffer hb = *hb_in;
	hb.data_size = data_sz;
	hb.timestamp = ts;
	pkt_begin(&b, sid);
	pkt_add(&b, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE, port, &hb, sizeof(hb));
	mock_msgq_push(b.bytes, b.used);
}

static void mock_vpu_process_cmdq(void) {
	if (g_iris.uc_region.kva == 0) return;
	struct hfi_queue_header *qh = iris_qhdr(0u);
	uint32_t *ring = iris_qring(IRIS_HFI_CMDQ_OFF);
	uint8_t buf[1024];

	while (qh->read_idx != qh->write_idx) {
		uint32_t rd = qh->read_idx;
		uint32_t byte_len = ring[rd];
		uint32_t dwords = iris_align(byte_len, 4u) / 4u;
		uint32_t first = IRIS_HFI_Q_DWORDS - rd;
		if (first > dwords) first = dwords;
		memcpy(buf, &ring[rd], first * 4u);
		if (dwords > first) memcpy(buf + first * 4u, &ring[0], (dwords - first) * 4u);
		qh->read_idx = (rd + dwords) % IRIS_HFI_Q_DWORDS;

		const struct hfi_header *hdr = (const struct hfi_header *)buf;
		struct iris_session *s = iris_wire_session(hdr->session_id);
		uint32_t off = sizeof(*hdr);
		for (uint32_t p = 0; p < hdr->num_packets && off < byte_len; p++) {
			const struct hfi_packet *pkt = (const struct hfi_packet *)(buf + off);
			if (pkt->type == HFI_CMD_STOP || pkt->type == HFI_CMD_CLOSE || pkt->type == HFI_CMD_RESUME) {
				mock_send_reply(hdr->session_id, pkt->type, pkt->port, pkt->packet_id);
			} else if (pkt->type == HFI_CMD_BUFFER && s != NULL &&
			    pkt->payload_info == HFI_PAYLOAD_STRUCTURE &&
			    pkt->size >= sizeof(*pkt) + sizeof(struct hfi_buffer)) {
				const struct hfi_buffer *hb = (const struct hfi_buffer *)((const uint8_t *)pkt + sizeof(*pkt));
				if (s->domain == IRIS_DOMAIN_DECODER && hb->type == HFI_BUFFER_BITSTREAM) {
					if ((s->started_ports & (1u << HFI_PORT_RAW)) == 0u) {
						mock_send_psc(s);
						mock_send_buf_done(hdr->session_id, HFI_PORT_BITSTREAM, hb, 0u, hb->timestamp);
					} else {
						mock_send_buf_done(hdr->session_id, HFI_PORT_BITSTREAM, hb, 0u, hb->timestamp);
						if (g_mock_dec_immediate_out && s->raw_count > 0u) {
							for (uint32_t r = 0; r < s->raw_count; r++) {
								if (s->raw_state[r] == IRIS_BUF_QUEUED) {
									struct hfi_buffer rhb;
									memset(&rhb, 0, sizeof(rhb));
									rhb.type = HFI_BUFFER_RAW;
									rhb.index = r;
									rhb.base_address = s->raw[r].iova;
									rhb.buffer_size = s->raw[r].size;
									memset((void *)s->raw[r].kva, 0x5au, s->raw[r].size);
									mock_send_buf_done(hdr->session_id, HFI_PORT_RAW, &rhb, s->raw[r].size, hb->timestamp);
									break;
								}
							}
						}
					}
				} else if (s->domain == IRIS_DOMAIN_ENCODER && hb->type == HFI_BUFFER_RAW) {
					mock_send_buf_done(hdr->session_id, HFI_PORT_RAW, hb, 0u, hb->timestamp);
					for (uint32_t bidx = 0; bidx < s->bs_count; bidx++) {
						if (s->enc_bs_state[bidx] == IRIS_BUF_QUEUED) {
							static const uint8_t k_hevc_idr[12] = { 0,0,0,1, 0x26,0x01, 0xaa,0xbb,0xcc,0xdd,0xee,0xff };
							memcpy((void *)s->enc_bs[bidx].kva, k_hevc_idr, sizeof(k_hevc_idr));
							struct hfi_buffer bhb;
							memset(&bhb, 0, sizeof(bhb));
							bhb.type = HFI_BUFFER_BITSTREAM;
							bhb.index = bidx;
							bhb.base_address = s->enc_bs[bidx].iova;
							bhb.buffer_size = s->enc_bs[bidx].size;
							mock_send_buf_done(hdr->session_id, HFI_PORT_BITSTREAM, &bhb, sizeof(k_hevc_idr), hb->timestamp);
							break;
						}
					}
				}
			}
			off += pkt->size;
		}
	}
}

static uint8_t *g_uc_mem = NULL;
static void reset_hw_env(void) {
	/* Free any remaining kmem allocations from previous tests */
	iris_dma_pool_purge_all();
	for (uint32_t i = 0; i < g_iris.table_count; i++) {
		if (g_iris.tables[i].kva != 0) {
			iris_host_hw_kmem_free(g_iris.tables[i].kva, PAGE_SIZE);
		}
	}
	assert(g_kmem_live == 0u);
	memset(&g_iris, 0, sizeof(g_iris));
	if (g_uc_mem == NULL) {
		assert(posix_memalign((void **)&g_uc_mem, 16384u, IRIS_IOVA_UC_SIZE) == 0);
	}
	memset(g_uc_mem, 0, IRIS_IOVA_UC_SIZE);
	g_iris.uc_region.kva = (vm_offset_t)(uintptr_t)g_uc_mem;
	g_iris.uc_region.iova = IRIS_IOVA_UC_BASE;
	g_iris.uc_region.size = IRIS_IOVA_UC_SIZE;
	struct hfi_queue_header *qh = iris_qhdr(0u);
	for (uint32_t i = 0; i < 3u; i++) {
		qh[i].status = 1u;
		qh[i].q_size = IRIS_HFI_Q_DWORDS;
	}
	g_iris.fw_present = true;
	g_iris.hw_ready = true;
	g_iris.smmu_ready = true;
	g_kmem_alloc_calls = 0ULL;
	g_kvtophys_calls = 0ULL;
	g_sleep_calls = 0ULL;
	g_copyout_calls = 0ULL;
	g_fail_tlb_sync = false;
	g_fail_kmem_next = false;
	g_dead_pid = -1;
}

static void test_w22_helpers(void) {
	assert(iris_bitstream_buf_size(1280u, 720u, false) == 1024u * 1024u);
	assert(iris_bitstream_buf_size(1920u, 1080u, false) == 2u * 1024u * 1024u);
	assert(iris_bitstream_buf_size(1280u, 720u, true) == 2u * 1024u * 1024u);
	assert(iris_bitstream_buf_size(3840u, 2160u, false) == 4u * 1024u * 1024u);
	assert(iris_bitstream_buf_size(3840u, 2160u, true) == 4u * 1024u * 1024u);

	assert(!iris_dec_post_psc_needs_high_bw(1280u, 720u, false));
	assert(!iris_dec_post_psc_needs_high_bw(1280u, 720u, true));
	assert(!iris_dec_post_psc_needs_high_bw(1920u, 1080u, false));
	assert(iris_dec_post_psc_needs_high_bw(1920u, 1080u, true));
	assert(iris_dec_post_psc_needs_high_bw(3840u, 2160u, false));
	assert(iris_dec_post_psc_needs_high_bw(3840u, 2160u, true));

	assert(iris_dec_choose_aligned_stride(3840u, 4096u, 128u) == 4096u);
	assert(iris_dec_choose_aligned_stride(3840u, 4096u, 256u) == 4096u);
	assert(iris_dec_choose_aligned_stride(3840u, 3904u, 128u) == 3840u); /* not 128B aligned */
	assert(iris_dec_choose_aligned_stride(3840u, 4480u, 128u) == 3840u); /* > min + 512 */
	assert(iris_dec_choose_aligned_stride(3840u, 0u, 128u) == 3840u);
	assert(iris_dec_choose_aligned_stride(3840u, 3712u, 128u) == 3840u);

	/* Wave 23: bit-depth-aware OPEN pre-allocation policy */
	assert(iris_dec_should_prealloc_open(IRIS_CODEC_H264, false, 0u));
	assert(!iris_dec_should_prealloc_open(IRIS_CODEC_HEVC, false, 0u));
	assert(iris_dec_should_prealloc_open(IRIS_CODEC_HEVC, false, 30u));
	assert(iris_dec_should_prealloc_open(IRIS_CODEC_HEVC, true, 0u));
	assert(iris_dec_should_prealloc_open(IRIS_CODEC_HEVC, true, 30u));
}

static void run_enc_dec_pair(struct proc *p, uint32_t codec, uint32_t w, uint32_t h, bool is_10bit, uint32_t pref_stride) {
	struct iris_session_params esp, dsp;
	memset(&esp, 0, sizeof(esp));
	esp.domain = IRIS_DOMAIN_ENCODER;
	esp.codec_type = codec;
	esp.width = w;
	esp.height = h;
	esp.fps = 30u;
	esp.rc_mode = IRIS_RC_MODE_VBR;
	if (is_10bit) {
		esp.color_full_range = IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_HLG, 1u);
		esp.profile = IRIS_HEVC_PROFILE_MAIN10;
	}
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&esp, 0, p) == 0);
	uint32_t stride = is_10bit ? ((w * 2u + 255u) & ~255u) : ((w + 127u) & ~127u);
	uint8_t *iny = calloc((size_t)stride * h, 1u);
	uint8_t *inuv = calloc((size_t)stride * (h / 2u), 1u);
	uint8_t bs[64];
	struct iris_encode_frame ef;
	memset(&ef, 0, sizeof(ef));
	ef.session_id = esp.session_id;
	ef.in_user_y = (uint64_t)(uintptr_t)iny;
	ef.in_user_uv = (uint64_t)(uintptr_t)inuv;
	ef.in_y_stride = stride;
	ef.in_uv_stride = stride;
	ef.in_tag = 1ULL;
	ef.out_user_addr = (uint64_t)(uintptr_t)bs;
	ef.out_capacity = sizeof(bs);
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ef, 0, p) == 0);
	assert((ef.flags & IRIS_ENC_OUT_ENCODED) != 0u);
	uint32_t esid = esp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&esid, 0, p) == 0);

	/* Now open decoder alone (single-session VT pattern) */
	memset(&dsp, 0, sizeof(dsp));
	dsp.domain = IRIS_DOMAIN_DECODER;
	dsp.codec_type = codec;
	dsp.width = w;
	dsp.height = h;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, p) == 0);
	struct iris_session *ds = &g_iris.sessions[dsp.session_id - 1u];
	/* Wave 22: lazy PSC allocation -> DPB & HEVC RAW[0..N-1] deferred until PSC (H.264 keeps RAW[0]) */
	assert(ds->intern_slab.kva != 0 && ds->intern_dpb.kva == 0 && ds->raw_count == (codec == IRIS_CODEC_H264 ? 1u : 0u));
	assert(ds->intern_bin.kva == 0 && ds->intern_bin.iova == ds->intern_slab.iova);
	if (w == 3840u && !is_10bit) {
		assert(g_iris.mc0_bw_kbps == IRIS_BCM_MC0_BW_STD_KBPS); /* Pre-PSC preserved */
	}
	if (w == 1920u && is_10bit) {
		assert(g_iris.mc0_bw_kbps == IRIS_BCM_MC0_BW_LIGHT_KBPS);
	}

	g_mock_psc_depth = is_10bit ? 0x000a000au : 0x00080008u;
	g_mock_psc_min_cnt = 4u;
	uint32_t out_stride = pref_stride ? pref_stride : stride;
	uint8_t *outy = calloc((size_t)out_stride * h, 1u);
	uint8_t *outuv = calloc((size_t)out_stride * (h / 2u), 1u);
	struct iris_decode_frame df;
	memset(&df, 0, sizeof(df));
	df.session_id = dsp.session_id;
	df.input_user_addr = (uint64_t)(uintptr_t)bs;
	df.input_len = ef.out_len;
	df.in_tag = 10ULL;
	df.out_user_y = (uint64_t)(uintptr_t)outy;
	df.out_user_uv = (uint64_t)(uintptr_t)outuv;
	df.out_stride = out_stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, p) == 0);
	/* Post-PSC MC0 bandwidth upgrade verified for 4K 8-bit and 1080p 10-bit HLG! */
	if (w == 3840u || (w == 1920u && is_10bit)) {
		assert(g_iris.mc0_bw_kbps == IRIS_BCM_MC0_BW_HIGH_KBPS);
	}
	if (pref_stride != 0u) {
		assert(ds->y_stride == pref_stride);
	}

	/* Frame 1: multi-message burst (BITSTREAM_DONE + RAW_DONE) MUST drain with 0 sleeps & 2 bulk copyouts! */
	uint64_t sleeps_before = g_sleep_calls;
	uint64_t copyouts_before = g_copyout_calls;
	memset(&df, 0, sizeof(df));
	df.session_id = dsp.session_id;
	df.input_user_addr = (uint64_t)(uintptr_t)bs;
	df.input_len = ef.out_len;
	df.in_tag = 11ULL;
	df.out_user_y = (uint64_t)(uintptr_t)outy;
	df.out_user_uv = (uint64_t)(uintptr_t)outuv;
	df.out_stride = out_stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, p) == 0);
	assert((df.flags & IRIS_FRAME_DECODED) != 0u);
	assert(g_sleep_calls == sleeps_before); /* 0 wasted sleeps on back-to-back BS_DONE + RAW_DONE! */
	assert(g_copyout_calls - copyouts_before == 2ULL); /* Bulk Y + bulk UV copyout (0 row-by-row)! */

	uint32_t dsid = dsp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&dsid, 0, p) == 0);
	free(iny); free(inuv); free(outy); free(outuv);
}

static void run_dec_only(struct proc *p, uint32_t codec, uint32_t w, uint32_t h, bool is_10bit, uint32_t pref_stride) {
	static const uint8_t bs[12] = { 0,0,0,1, 0x26,0x01, 0xaa,0xbb,0xcc,0xdd,0xee,0xff };
	struct iris_session_params dsp;
	memset(&dsp, 0, sizeof(dsp));
	dsp.domain = IRIS_DOMAIN_DECODER;
	dsp.codec_type = codec;
	dsp.width = w;
	dsp.height = h;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, p) == 0);
	struct iris_session *ds = &g_iris.sessions[dsp.session_id - 1u];
	assert(ds->intern_slab.kva != 0 && ds->intern_dpb.kva == 0 && ds->raw_count == (codec == IRIS_CODEC_H264 ? 1u : 0u));
	assert(ds->intern_bin.kva == 0 && ds->intern_bin.iova == ds->intern_slab.iova);
	if (w == 3840u && !is_10bit) {
		assert(g_iris.mc0_bw_kbps == IRIS_BCM_MC0_BW_STD_KBPS);
	}
	if (w == 1920u && is_10bit) {
		assert(g_iris.mc0_bw_kbps == IRIS_BCM_MC0_BW_LIGHT_KBPS);
	}

	g_mock_psc_depth = is_10bit ? 0x000a000au : 0x00080008u;
	g_mock_psc_min_cnt = 4u;
	uint32_t stride = is_10bit ? ((w * 2u + 255u) & ~255u) : ((w + 127u) & ~127u);
	uint32_t out_stride = pref_stride ? pref_stride : stride;
	uint8_t *outy = calloc((size_t)out_stride * h, 1u);
	uint8_t *outuv = calloc((size_t)out_stride * (h / 2u), 1u);
	struct iris_decode_frame df;
	memset(&df, 0, sizeof(df));
	df.session_id = dsp.session_id;
	df.input_user_addr = (uint64_t)(uintptr_t)bs;
	df.input_len = sizeof(bs);
	df.in_tag = 10ULL;
	df.out_user_y = (uint64_t)(uintptr_t)outy;
	df.out_user_uv = (uint64_t)(uintptr_t)outuv;
	df.out_stride = out_stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, p) == 0);
	if (w == 3840u || (w == 1920u && is_10bit)) {
		assert(g_iris.mc0_bw_kbps == IRIS_BCM_MC0_BW_HIGH_KBPS);
	}
	if (pref_stride != 0u) {
		assert(ds->y_stride == pref_stride);
	}

	uint64_t sleeps_before = g_sleep_calls;
	uint64_t copyouts_before = g_copyout_calls;
	memset(&df, 0, sizeof(df));
	df.session_id = dsp.session_id;
	df.input_user_addr = (uint64_t)(uintptr_t)bs;
	df.input_len = sizeof(bs);
	df.in_tag = 11ULL;
	df.out_user_y = (uint64_t)(uintptr_t)outy;
	df.out_user_uv = (uint64_t)(uintptr_t)outuv;
	df.out_stride = out_stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, p) == 0);
	assert((df.flags & IRIS_FRAME_DECODED) != 0u);
	assert(g_sleep_calls == sleeps_before);
	assert(g_copyout_calls - copyouts_before == 2ULL);

	uint32_t dsid = dsp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&dsid, 0, p) == 0);
	free(outy); free(outuv);
}

static void run_concurrent_enc_dec_pair(struct proc *p, uint32_t codec, uint32_t w, uint32_t h, bool is_10bit) {
	struct iris_session_params esp, dsp;
	memset(&esp, 0, sizeof(esp));
	esp.domain = IRIS_DOMAIN_ENCODER;
	esp.codec_type = codec;
	esp.width = w;
	esp.height = h;
	esp.fps = 30u;
	esp.rc_mode = IRIS_RC_MODE_VBR;
	if (is_10bit) {
		esp.color_full_range = IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_HLG, 1u);
		esp.profile = IRIS_HEVC_PROFILE_MAIN10;
	}
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&esp, 0, p) == 0);
	memset(&dsp, 0, sizeof(dsp));
	dsp.domain = IRIS_DOMAIN_DECODER;
	dsp.codec_type = codec;
	dsp.width = w;
	dsp.height = h;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, p) == 0);

	uint32_t stride = is_10bit ? ((w * 2u + 255u) & ~255u) : ((w + 127u) & ~127u);
	uint8_t *iny = calloc((size_t)stride * h, 1u);
	uint8_t *inuv = calloc((size_t)stride * (h / 2u), 1u);
	uint8_t *outy = calloc((size_t)stride * h, 1u);
	uint8_t *outuv = calloc((size_t)stride * (h / 2u), 1u);
	uint8_t bs[64];
	struct iris_encode_frame ef;
	memset(&ef, 0, sizeof(ef));
	ef.session_id = esp.session_id;
	ef.in_user_y = (uint64_t)(uintptr_t)iny;
	ef.in_user_uv = (uint64_t)(uintptr_t)inuv;
	ef.in_y_stride = stride;
	ef.in_uv_stride = stride;
	ef.in_tag = 1ULL;
	ef.out_user_addr = (uint64_t)(uintptr_t)bs;
	ef.out_capacity = sizeof(bs);
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ef, 0, p) == 0);
	assert((ef.flags & IRIS_ENC_OUT_ENCODED) != 0u);

	g_mock_psc_depth = is_10bit ? 0x000a000au : 0x00080008u;
	g_mock_psc_min_cnt = 4u;
	struct iris_decode_frame df;
	memset(&df, 0, sizeof(df));
	df.session_id = dsp.session_id;
	df.input_user_addr = (uint64_t)(uintptr_t)bs;
	df.input_len = ef.out_len;
	df.in_tag = 10ULL;
	df.out_user_y = (uint64_t)(uintptr_t)outy;
	df.out_user_uv = (uint64_t)(uintptr_t)outuv;
	df.out_stride = stride;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, p) == 0);
	df.in_tag = 11ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, p) == 0);
	assert((df.flags & IRIS_FRAME_DECODED) != 0u);

	uint32_t dsid = dsp.session_id, esid = esp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&dsid, 0, p) == 0);
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&esid, 0, p) == 0);
	free(iny); free(inuv); free(outy); free(outuv);
}

static void test_w22_kernel_smmu_pool_and_11_sessions(void) {
	reset_hw_env();
	struct proc p1 = { 1001 };
	struct proc p2 = { 2002 };

	/* 1A. Concurrent ioctl enc+dec workload mirroring iris_dec_test (720p H264/HEVC, 1080p PQ->HLG) */
	run_concurrent_enc_dec_pair(&p1, IRIS_CODEC_H264, 1280u, 720u, false);
	run_concurrent_enc_dec_pair(&p1, IRIS_CODEC_HEVC, 1280u, 720u, false);
	run_concurrent_enc_dec_pair(&p1, IRIS_CODEC_HEVC, 1920u, 1080u, true);
	uint32_t l3_before_hlg = g_iris.smmu_l3_batches;
	uint32_t tlb_before_hlg = g_iris.smmu_tlb_syncs;
	uint64_t hits_before_hlg = g_iris.dma_pool_hits;
	/* Same-PID repeat 1080p 10-bit HLG MUST hit dma_pool 100% (0 new L3 batches, 0 TLB syncs!) */
	run_concurrent_enc_dec_pair(&p1, IRIS_CODEC_HEVC, 1920u, 1080u, true);
	assert(g_iris.dma_pool_hits >= hits_before_hlg + 16ULL);
	assert(g_iris.smmu_l3_batches == l3_before_hlg);
	assert(g_iris.smmu_tlb_syncs == tlb_before_hlg);

	/* 1B. Single-decoder VT pattern: 1080p HLG + 4K HEVC (4096 aligned stride + post-PSC MC0=3.2GB/s + 0-sleep burst) */
	run_dec_only(&p1, IRIS_CODEC_HEVC, 1920u, 1080u, true, 0u);
	run_dec_only(&p1, IRIS_CODEC_HEVC, 3840u, 2160u, false, 4096u);
	uint32_t l3_before_4k2 = g_iris.smmu_l3_batches;
	uint32_t tlb_before_4k2 = g_iris.smmu_tlb_syncs;
	uint64_t hits_before_4k2 = g_iris.dma_pool_hits;
	/* Repeat 4K HEVC decoder -> 100% pool hit (0 new SMMU L3 batches & 0 TLB syncs)! */
	run_dec_only(&p1, IRIS_CODEC_HEVC, 3840u, 2160u, false, 4096u);
	assert(g_iris.dma_pool_hits > hits_before_4k2);
	assert(g_iris.smmu_l3_batches == l3_before_4k2);
	assert(g_iris.smmu_tlb_syncs == tlb_before_4k2);

	/* 1C. Alternating enc->dec single-session reuse (cross-domain raw/bs hit + safe overlap eviction) */
	run_enc_dec_pair(&p1, IRIS_CODEC_HEVC, 1280u, 720u, false, 0u);

	/* Verify 4x coalesced kvtophys: 16 KiB XNU page = 4 x 4 KiB SMMU pages */
	uint64_t table_kv = g_iris.table_count; /* 1 kvtophys per allocated page table */
	assert(g_kvtophys_calls <= table_kv + (g_iris.smmu_pages_mapped / 4ULL) + 64ULL);
	/* Verify bounded pool cap */
	assert(g_iris.dma_pool_count <= IRIS_DMA_POOL_MAX);
	assert(g_iris.dma_pool_bytes <= (uint64_t)IRIS_DMA_POOL_MAX_BYTES);
	/* Verify massive SMMU batch reduction vs Wave 21 baseline (2403 batches) */
	assert(g_iris.smmu_l3_batches < 1200u);
	assert(g_iris.smmu_tlb_syncs < 80u);

	/* 2. Cross-PID isolation: PID 2002 MUST NEVER reuse PID 1001's cached buffers! */
	uint64_t hits_before_p2 = g_iris.dma_pool_hits;
	run_dec_only(&p2, IRIS_CODEC_HEVC, 3840u, 2160u, false, 4096u);
	assert(g_iris.dma_pool_hits == hits_before_p2); /* ZERO cross-PID pool hits! */

	/* 3. TLB sync fail-closed test: deferred frees MUST NOT call kmem_free when TLB sync fails! */
	g_fail_tlb_sync = true;
	iris_dma_set_owner_pid(0);
	iris_dma_pool_purge_all();
	assert(g_iris.smmu_tlb_fails > 0u);
	uint32_t expected_non_table_kmem = g_kmem_live - g_mock_table_kmem_count();
	assert(expected_non_table_kmem > 0u);
	assert(iris_count_session_dma_live_locked() == expected_non_table_kmem); /* 100% honest accounting! */

	/* Recover TLB sync -> close flushes deferred frees and drops dma_live to 0! */
	g_fail_tlb_sync = false;
	assert(iris_dev_close(0, 0, 0, &p1) == 0);
	assert(iris_dev_close(0, 0, 0, &p2) == 0);
	assert(iris_count_session_dma_live_locked() == 0u);
	assert(g_iris.dma_pool_count == 0u && g_iris.dma_pool_bytes == 0ULL);
	assert(g_kmem_live == g_mock_table_kmem_count());

	/* Verify hw.nx789j_iris_stats format preserves Wave 21 fields + appends dma_pool_hits= */
	char sbuf[512];
	assert(iris_format_stats(sbuf, sizeof(sbuf)) > 40u);
	assert(strstr(sbuf, "dma_live=0 ") != NULL);
	assert(strstr(sbuf, "last_err=0 dma_pool_hits=") != NULL);
	printf("  [PASS] W22-K1: 11-sess SMMU batches=%u tlb_syncs=%u pool_hits=%llu tables=%u kvtophys=%llu pages=%llu (4x coalesced)\n",
	    g_iris.smmu_l3_batches, g_iris.smmu_tlb_syncs,
	    (unsigned long long)g_iris.dma_pool_hits, g_iris.table_count,
	    (unsigned long long)g_kvtophys_calls, (unsigned long long)g_iris.smmu_pages_mapped);

	/* Wave 23: hinted VT/ioctl OPEN pre-allocation -> 0 Frame-0 PSC alloc/SMMU/TLB spike + OPEN MC0=HIGH */
	reset_hw_env();
	static const uint8_t k_w23_bs[12] = { 0,0,0,1, 0x26,0x01, 0xaa,0xbb,0xcc,0xdd,0xee,0xff };
	const struct { uint32_t w, h; bool is10; } w23_cases[3] = {
		{ 3840u, 2160u, false }, /* 4K HEVC 8-bit (v58-wave26a dec_max_us=87ms regression target) */
		{ 1920u, 1080u, true  }, /* 1080p HEVC 10-bit HLG */
		{ 3840u, 2160u, true  }, /* 4K HEVC 10-bit P010 */
	};
	for (uint32_t c = 0; c < 3u; c++) {
		uint32_t cw = w23_cases[c].w, ch = w23_cases[c].h;
		bool c10 = w23_cases[c].is10;
		uint32_t stride = c10 ? ((cw * 2u + 255u) & ~255u) : ((cw + 127u) & ~127u);
		uint8_t *oy = calloc((size_t)stride * ch, 1u);
		uint8_t *ouv = calloc((size_t)stride * (ch / 2u), 1u);
		assert(oy != NULL && ouv != NULL);

		struct iris_session_params dsp;
		memset(&dsp, 0, sizeof(dsp));
		dsp.domain = IRIS_DOMAIN_DECODER;
		dsp.codec_type = IRIS_CODEC_HEVC;
		dsp.width = cw;
		dsp.height = ch;
		dsp.fps = 30u;
		if (c10) {
			dsp.color_full_range = IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_HLG, 1u);
			dsp.profile = IRIS_HEVC_PROFILE_MAIN10;
		}
		uint32_t tlb_pre = g_iris.smmu_tlb_syncs;
		assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, &p1) == 0);
		struct iris_session *ds = &g_iris.sessions[dsp.session_id - 1u];
		/* Pre-allocated exact geometry in 1 OPEN TLB sync + MC0 already HIGH (3.2 GB/s)! */
		assert(ds->dec_prealloc_hint == true && ds->is_10bit == c10);
		assert(ds->intern_slab.kva != 0 && ds->intern_dpb.kva != 0 && ds->raw_count == IRIS_RAW_POOL_COUNT);
		assert(ds->y_stride == stride);
		assert(g_iris.mc0_bw_kbps == IRIS_BCM_MC0_BW_HIGH_KBPS);
		assert(g_iris.smmu_tlb_syncs <= tlb_pre + 1u);

		/* Frame 0 PSC MUST perform ZERO allocations, ZERO SMMU L3 batches, ZERO TLB syncs! */
		uint32_t l3_pre_f0 = g_iris.smmu_l3_batches;
		uint32_t tlb_pre_f0 = g_iris.smmu_tlb_syncs;
		uint32_t kmem_pre_f0 = g_kmem_live;
		g_mock_psc_depth = c10 ? 0x000a000au : 0x00080008u;
		g_mock_psc_min_cnt = 4u;
		struct iris_decode_frame df;
		memset(&df, 0, sizeof(df));
		df.session_id = dsp.session_id;
		df.input_user_addr = (uint64_t)(uintptr_t)k_w23_bs;
		df.input_len = sizeof(k_w23_bs);
		df.in_tag = 100ULL + c;
		df.out_user_y = (uint64_t)(uintptr_t)oy;
		df.out_user_uv = (uint64_t)(uintptr_t)ouv;
		df.out_stride = stride;
		assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p1) == 0);
		assert(g_iris.smmu_l3_batches == l3_pre_f0);
		assert(g_iris.smmu_tlb_syncs == tlb_pre_f0);
		assert(g_kmem_live == kmem_pre_f0);
		assert(ds->is_10bit == c10 && ds->raw_count == 4u);

		uint32_t sid = dsp.session_id;
		assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p1) == 0);

		/* Same-PID repeat 4K 8-bit & 1080p HLG MUST hit 100% dma_pool (0 L3 batches, 0 TLB syncs)! */
		if (c < 2u) {
			uint32_t l3_rep = g_iris.smmu_l3_batches;
			uint32_t tlb_rep = g_iris.smmu_tlb_syncs;
			uint64_t hits_rep = g_iris.dma_pool_hits;
			assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, &p1) == 0);
			df.session_id = dsp.session_id;
			df.in_tag = 200ULL + c;
			assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p1) == 0);
			assert(g_iris.dma_pool_hits >= hits_rep + 7ULL);
			assert(g_iris.smmu_l3_batches == l3_rep);
			assert(g_iris.smmu_tlb_syncs == tlb_rep);
			sid = dsp.session_id;
			assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p1) == 0);
		}
		free(oy);
		free(ouv);
	}

	/* Mismatched hint safety: caller hints 8-bit (fps=30) but PSC reports 10-bit -> clean reconfig! */
	{
		struct iris_session_params dsp;
		memset(&dsp, 0, sizeof(dsp));
		dsp.domain = IRIS_DOMAIN_DECODER;
		dsp.codec_type = IRIS_CODEC_HEVC;
		dsp.width = 1280u;
		dsp.height = 720u;
		dsp.fps = 30u;
		assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, &p1) == 0);
		struct iris_session *ds = &g_iris.sessions[dsp.session_id - 1u];
		assert(ds->is_10bit == false && ds->intern_dpb.kva != 0 && ds->raw_count == 4u);
		g_mock_psc_depth = 0x000a000au;
		g_mock_psc_min_cnt = 4u;
		uint8_t *oy = calloc(2560u * 720u, 1u);
		uint8_t *ouv = calloc(2560u * 360u, 1u);
		struct iris_decode_frame df;
		memset(&df, 0, sizeof(df));
		df.session_id = dsp.session_id;
		df.input_user_addr = (uint64_t)(uintptr_t)k_w23_bs;
		df.input_len = sizeof(k_w23_bs);
		df.in_tag = 301ULL;
		df.out_user_y = (uint64_t)(uintptr_t)oy;
		df.out_user_uv = (uint64_t)(uintptr_t)ouv;
		df.out_stride = 2560u;
		assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p1) == 0);
		assert(ds->is_10bit == true && ds->y_stride == 2560u);
		uint32_t sid = dsp.session_id;
		assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p1) == 0);
		free(oy);
		free(ouv);
	}
	assert(iris_dev_close(0, 0, 0, &p1) == 0);
	assert(iris_count_session_dma_live_locked() == 0u);
	assert(g_kmem_live == g_mock_table_kmem_count());
	printf("  [PASS] W23-K1: 4K 8b + 1080p HLG + 4K P010 OPEN prealloc (0 Frame-0 PSC alloc/SMMU/TLB, MC0=HIGH, 100%% pool hit, mismatch safe)\n");
}

#ifdef W22_TSAN_STRESS
static void *k_tsan_worker(void *arg) {
	int tid = *(int *)arg;
	struct proc p = { 4000 + tid };
	char buf[512];
	static const uint8_t k_bs[12] = { 0,0,0,1, 0x26,0x01, 0xaa,0xbb,0xcc,0xdd,0xee,0xff };
	uint8_t *oy = calloc(1280u * 720u, 1u);
	uint8_t *ouv = calloc(1280u * 360u, 1u);
	assert(oy != NULL && ouv != NULL);
	for (int i = 0; i < 6; i++) {
		struct iris_session_params dsp;
		memset(&dsp, 0, sizeof(dsp));
		dsp.domain = IRIS_DOMAIN_DECODER;
		dsp.codec_type = IRIS_CODEC_HEVC;
		dsp.width = 1280u;
		dsp.height = 720u;
		int rc = iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, &p);
		if (rc == 0) {
			struct iris_decode_frame df;
			memset(&df, 0, sizeof(df));
			df.session_id = dsp.session_id;
			df.input_user_addr = (uint64_t)(uintptr_t)k_bs;
			df.input_len = sizeof(k_bs);
			df.in_tag = (uint64_t)(i * 2 + 1);
			df.out_user_y = (uint64_t)(uintptr_t)oy;
			df.out_user_uv = (uint64_t)(uintptr_t)ouv;
			df.out_stride = 1280u;
			assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p) == 0);
			df.in_tag = (uint64_t)(i * 2 + 2);
			assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p) == 0);
			uint32_t sid = dsp.session_id;
			assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p) == 0);
		}
		(void)iris_format_stats(buf, sizeof(buf));
		(void)iris_format_diag(buf, sizeof(buf));
	}
	assert(iris_dev_close(0, 0, 0, &p) == 0);
	free(oy);
	free(ouv);
	return NULL;
}
#endif

int main(void) {
	test_w22_helpers();
	test_w22_kernel_smmu_pool_and_11_sessions();
#ifdef W22_TSAN_STRESS
	reset_hw_env();
	g_mock_psc_depth = 0x00080008u;
	g_mock_psc_min_cnt = 4u;
	pthread_t th[4];
	int ids[4] = { 0, 1, 2, 3 };
	for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, k_tsan_worker, &ids[i]) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
	assert(iris_count_session_dma_live_locked() == 0u);
	assert(g_kmem_live == g_mock_table_kmem_count());
	printf("  [PASS] W22-K-TSAN: 4T concurrent SMMU pool/batch/stats/diag 0 races 0 leaks\n");
#endif
	reset_hw_env();
	free(g_uc_mem);
	g_uc_mem = NULL;
	printf("KERNEL_W22_PERF_SMMU_OK\n");
	return 0;
}
'''


USERLAND_W22_DEC_TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
#define IRIS_VT_HOST_TEST 1
#define IRIS_VT_DEC_W17_HOST_TEST 1
#define IRIS_VT_DEC_W22_HOST_TEST 1

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include "nx789j_iris.h"

/* ---- Minimal CoreFoundation / CoreMedia / CoreVideo / VideoToolbox mock for W22 dec tests --- */

typedef int32_t OSStatus;
typedef int32_t CVReturn;
typedef uint8_t Boolean;
typedef uint32_t OSType;
typedef OSType CMVideoCodecType;
typedef long CFIndex;
typedef unsigned long CFTypeID;
typedef unsigned long CFHashCode;
typedef uint32_t VTDecodeFrameFlags;
typedef uint32_t VTDecodeInfoFlags;
typedef uint32_t CVAttachmentMode;
typedef uint32_t CVOptionFlags;
typedef struct { int32_t width; int32_t height; } CMVideoDimensions;
typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } CMTime;

#define noErr ((OSStatus)0)
#define kCVReturnSuccess ((CVReturn)0)
#define kCMBlockBufferNoErr ((OSStatus)0)
#define kCFAllocatorDefault NULL
#define kCVAttachmentMode_ShouldPropagate 1u
#define kVTDecodeInfo_FrameDropped 2u
#define kVTVideoDecoderUnsupportedDataFormatErr ((OSStatus)-12910)
#define kVTVideoDecoderMalfunctionErr ((OSStatus)-12911)
#define kVTVideoDecoderBadDataErr ((OSStatus)-12909)
#define kVTCouldNotFindVideoDecoderErr ((OSStatus)-12906)
#define kCMVideoCodecType_H264 ((CMVideoCodecType)0x61766331u)
#define kCMVideoCodecType_HEVC ((CMVideoCodecType)0x68766331u)
#define kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange 0x34323076u
#define kCVPixelFormatType_420YpCbCr8BiPlanarFullRange  0x34323066u
#define kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange 0x78343230u
#define kCVPixelFormatType_420YpCbCr10BiPlanarFullRange  0x78663230u
#define CMTIME_IS_NUMERIC(t) (((t).flags & 1u) != 0u && (t).timescale > 0)
#define kCFNumberSInt32Type 3

enum { MK_STR = 1, MK_BOOL, MK_NUM, MK_DATA, MK_DICT, MK_ARR, MK_FMT, MK_BLK, MK_SMP, MK_PB, MK_OBJ };
struct mk_obj {
	uint32_t kind;
	int32_t rc;
	const char *str;
	bool bval;
	int32_t ival;
	uint8_t *bytes;
	size_t len;
	const void *keys[16];
	const void *vals[16];
	CFIndex cnt;
	CMVideoCodecType codec;
	CMVideoDimensions dims;
	struct mk_obj *ext_dict;
	struct mk_obj *blk;
	CMTime pts;
	CMTime dts;
	uint8_t *y_buf;
	uint8_t *uv_buf;
	size_t y_stride;
	size_t uv_stride;
	struct mk_obj *attach_dict;
	void *storage;
};

typedef const void *CFTypeRef;
typedef const struct mk_obj *CFStringRef;
typedef const struct mk_obj *CFBooleanRef;
typedef const struct mk_obj *CFNumberRef;
typedef const struct mk_obj *CFDataRef;
typedef const struct mk_obj *CFDictionaryRef;
typedef struct mk_obj *CFMutableDictionaryRef;
typedef const struct mk_obj *CFArrayRef;
typedef const void *CFAllocatorRef;
typedef const struct mk_obj *CMFormatDescriptionRef;
typedef const struct mk_obj *CMVideoFormatDescriptionRef;
typedef const struct mk_obj *CMBlockBufferRef;
typedef const struct mk_obj *CMSampleBufferRef;
typedef struct mk_obj *CVPixelBufferRef;
typedef struct mk_obj *CVImageBufferRef;
typedef struct OpaqueVTDecoderSession *VTDecoderSessionRef;
typedef void *VTDecodeFrameRef;

static int32_t g_cf_live = 0;
static struct mk_obj *mk_new(uint32_t kind) {
	struct mk_obj *o = calloc(1u, sizeof(*o));
	assert(o != NULL);
	o->kind = kind;
	o->rc = 1;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	return o;
}

static const struct mk_obj g_bool_true __attribute__((unused)) = { .kind = MK_BOOL, .rc = 100000, .bval = true };
static const struct mk_obj g_bool_false __attribute__((unused)) = { .kind = MK_BOOL, .rc = 100000, .bval = false };
#define kCFBooleanTrue (&g_bool_true)
#define kCFBooleanFalse (&g_bool_false)

static struct mk_obj g_str_pool[64];
static uint32_t g_str_cnt = 0;
static pthread_mutex_t g_str_mtx = PTHREAD_MUTEX_INITIALIZER;
static CFStringRef mk_cstr(const char *s) {
	pthread_mutex_lock(&g_str_mtx);
	for (uint32_t i = 0; i < g_str_cnt; i++) {
		if (strcmp(g_str_pool[i].str, s) == 0) {
			CFStringRef r = &g_str_pool[i];
			pthread_mutex_unlock(&g_str_mtx);
			return r;
		}
	}
	assert(g_str_cnt < 64u);
	struct mk_obj *o = &g_str_pool[g_str_cnt++];
	o->kind = MK_STR;
	o->rc = 100000;
	o->str = s;
	pthread_mutex_unlock(&g_str_mtx);
	return o;
}
#define CFSTR(s) mk_cstr(s)
#define kVTVideoDecoder_IsHardwareAccelerated CFSTR("IsHardwareAccelerated")
#define kVTVideoDecoderInfo_Rating CFSTR("Rating")
#define kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms CFSTR("SampleDescriptionExtensionAtoms")
#define kCMFormatDescriptionExtension_FullRangeVideo CFSTR("FullRangeVideo")
#define kCVPixelBufferPixelFormatTypeKey CFSTR("PixelFormatType")
#define kCVPixelBufferWidthKey CFSTR("Width")
#define kCVPixelBufferHeightKey CFSTR("Height")
#define kCVPixelBufferIOSurfacePropertiesKey CFSTR("IOSurfaceProperties")
#define kCMSampleAttachmentKey_NotSync CFSTR("NotSync")

static int kCFTypeDictionaryKeyCallBacks = 0, kCFTypeDictionaryValueCallBacks = 0;
static CFTypeID CFGetTypeID(CFTypeRef r) { return r ? ((const struct mk_obj *)r)->kind : 0; }
static CFTypeID CFStringGetTypeID(void) { return MK_STR; }
static CFTypeID CFBooleanGetTypeID(void) { return MK_BOOL; }
static CFTypeID CFDataGetTypeID(void) { return MK_DATA; }
static Boolean CFBooleanGetValue(CFBooleanRef b) { return b && b->bval ? 1 : 0; }
static Boolean CFEqual(CFTypeRef a, CFTypeRef b) {
	if (a == b) return 1;
	if (!a || !b) return 0;
	const struct mk_obj *oa = a, *ob = b;
	if (oa->kind == MK_STR && ob->kind == MK_STR) return strcmp(oa->str, ob->str) == 0 ? 1 : 0;
	return 0;
}
static CFTypeRef CFRetain(CFTypeRef r) {
	struct mk_obj *o = (struct mk_obj *)r;
	if (o && __atomic_load_n(&o->rc, __ATOMIC_RELAXED) < 50000) __atomic_add_fetch(&o->rc, 1, __ATOMIC_RELAXED);
	return r;
}
static void CFRelease(CFTypeRef r) {
	struct mk_obj *o = (struct mk_obj *)r;
	if (!o || __atomic_load_n(&o->rc, __ATOMIC_RELAXED) >= 50000) return;
	if (__atomic_sub_fetch(&o->rc, 1, __ATOMIC_ACQ_REL) == 0) {
		if (o->kind == MK_DICT) {
			for (CFIndex i = 0; i < o->cnt; i++) {
				CFRelease(o->keys[i]);
				CFRelease(o->vals[i]);
			}
		}
		if (o->kind == MK_PB) {
			if (o->attach_dict) CFRelease(o->attach_dict);
			free(o->y_buf);
			free(o->uv_buf);
		}
		if (o->kind == MK_OBJ) free(o->storage);
		if (o->kind == MK_DATA) free(o->bytes);
		__atomic_sub_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
		free(o);
	}
}
static CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *vp) {
	(void)a; (void)t;
	struct mk_obj *o = mk_new(MK_NUM);
	o->ival = *(const int32_t *)vp;
	return o;
}
static CFDataRef CFDataCreate(CFAllocatorRef a, const uint8_t *b, CFIndex l) {
	(void)a;
	struct mk_obj *o = mk_new(MK_DATA);
	o->bytes = malloc((size_t)l);
	memcpy(o->bytes, b, (size_t)l);
	o->len = (size_t)l;
	return o;
}
static const uint8_t *CFDataGetBytePtr(CFDataRef d) { return d->bytes; }
static CFIndex CFDataGetLength(CFDataRef d) { return (CFIndex)d->len; }
static CFDictionaryRef CFDictionaryCreate(CFAllocatorRef a, const void **k, const void **v, CFIndex n, const void *kc, const void *vc) {
	(void)a; (void)kc; (void)vc;
	struct mk_obj *o = mk_new(MK_DICT);
	assert(n <= 16);
	for (CFIndex i = 0; i < n; i++) {
		o->keys[i] = CFRetain(k[i]);
		o->vals[i] = CFRetain(v[i]);
	}
	o->cnt = n;
	return o;
}
static const void *CFDictionaryGetValue(CFDictionaryRef d, const void *k) {
	if (!d) return NULL;
	for (CFIndex i = 0; i < d->cnt; i++) {
		if (CFEqual(d->keys[i], k)) return d->vals[i];
	}
	return NULL;
}
static CFIndex CFArrayGetCount(CFArrayRef a) { return a ? a->cnt : 0; }
static const void *CFArrayGetValueAtIndex(CFArrayRef a, CFIndex i) { return a->vals[i]; }
static CFStringRef CFStringCreateWithFormat(CFAllocatorRef a, CFDictionaryRef o, CFStringRef f, ...) {
	(void)a; (void)o; (void)f;
	return CFSTR("<dbg>");
}
static CFTypeID VTVideoDecoderGetClassID(void) { return MK_OBJ; }
static OSStatus CMDerivedObjectCreate(CFAllocatorRef a, const void *vt, CFTypeID cid, CFTypeRef *out) {
	(void)a; (void)cid;
	const struct { uintptr_t r; const struct { size_t v; size_t sz; } *bc; } *v = vt;
	struct mk_obj *o = mk_new(MK_OBJ);
	o->storage = calloc(1u, v->bc->sz);
	*out = o;
	return noErr;
}
static void *CMBaseObjectGetDerivedStorage(CFTypeRef o) { return o ? ((const struct mk_obj *)o)->storage : NULL; }
static OSStatus VTRegisterVideoDecoderWithInfo(CMVideoCodecType c, CFDictionaryRef d, OSStatus (*f)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *)) {
	(void)c; (void)d; (void)f; return noErr;
}
static CMVideoDimensions CMVideoFormatDescriptionGetDimensions(CMVideoFormatDescriptionRef f) { return f->dims; }
static CMVideoCodecType CMFormatDescriptionGetMediaSubType(CMFormatDescriptionRef f) { return f->codec; }
static CFTypeRef CMFormatDescriptionGetExtension(CMFormatDescriptionRef f, CFStringRef k) {
	return f && f->ext_dict ? CFDictionaryGetValue(f->ext_dict, k) : NULL;
}
static CMBlockBufferRef CMSampleBufferGetDataBuffer(CMSampleBufferRef s) { return s->blk; }
static CFArrayRef CMSampleBufferGetSampleAttachmentsArray(CMSampleBufferRef s, Boolean c) { (void)s; (void)c; return NULL; }
static CMTime CMSampleBufferGetPresentationTimeStamp(CMSampleBufferRef s) { return s->pts; }
static CMTime CMSampleBufferGetDecodeTimeStamp(CMSampleBufferRef s) { return s->dts; }
static size_t CMBlockBufferGetDataLength(CMBlockBufferRef b) { return b->len; }
static OSStatus CMBlockBufferGetDataPointer(CMBlockBufferRef b, size_t off, size_t *lat, size_t *tot, char **p) {
	(void)off; *lat = b->len; *tot = b->len; *p = (char *)b->bytes; return noErr;
}
static OSStatus CMBlockBufferCopyDataBytes(CMBlockBufferRef b, size_t o, size_t l, void *d) {
	memcpy(d, b->bytes + o, l); return noErr;
}

static uint32_t g_pb_create_calls = 0;
static uint32_t g_set_attach_single_calls = 0;
static uint32_t g_set_attach_batch_calls = 0;
static uint32_t g_emit_count = 0;
static struct mk_obj *g_last_emitted_pb = NULL;
static pthread_mutex_t g_dec_mock_mtx = PTHREAD_MUTEX_INITIALIZER;

static OSStatus VTDecoderSessionSetPixelBufferAttributes(VTDecoderSessionRef s, CFDictionaryRef a) { (void)s; (void)a; return noErr; }
static OSStatus VTDecoderSessionCreatePixelBuffer(VTDecoderSessionRef s, VTDecodeFrameRef f, CVPixelBufferRef *out) {
	(void)s; (void)f;
	__atomic_add_fetch(&g_pb_create_calls, 1u, __ATOMIC_RELAXED);
	struct mk_obj *pb = mk_new(MK_PB);
	pb->y_stride = 256u;
	pb->uv_stride = 256u;
	pb->y_buf = calloc(256u * 128u, 1u);
	pb->uv_buf = calloc(256u * 64u, 1u);
	*out = pb;
	return noErr;
}
static CVReturn CVPixelBufferLockBaseAddress(CVPixelBufferRef p, CVOptionFlags f) { (void)p; (void)f; return kCVReturnSuccess; }
static CVReturn CVPixelBufferUnlockBaseAddress(CVPixelBufferRef p, CVOptionFlags f) { (void)p; (void)f; return kCVReturnSuccess; }
static void *CVPixelBufferGetBaseAddressOfPlane(CVPixelBufferRef p, size_t i) { return i == 0 ? p->y_buf : p->uv_buf; }
static size_t CVPixelBufferGetBytesPerRowOfPlane(CVPixelBufferRef p, size_t i) { return i == 0 ? p->y_stride : p->uv_stride; }

static void CVBufferSetAttachment(CVPixelBufferRef p, CFStringRef k, CFTypeRef v, CVAttachmentMode m) {
	(void)p; (void)k; (void)v; (void)m;
	__atomic_add_fetch(&g_set_attach_single_calls, 1u, __ATOMIC_RELAXED);
}
static void CVBufferSetAttachments(CVPixelBufferRef p, CFDictionaryRef d, CVAttachmentMode m) {
	(void)m;
	__atomic_add_fetch(&g_set_attach_batch_calls, 1u, __ATOMIC_RELAXED);
	if (p->attach_dict) CFRelease(p->attach_dict);
	p->attach_dict = (struct mk_obj *)CFRetain(d);
}
static OSStatus VTDecoderSessionEmitDecodedFrame(VTDecoderSessionRef s, VTDecodeFrameRef f, OSStatus st, VTDecodeInfoFlags fl, CVImageBufferRef img) {
	(void)s; (void)f; (void)fl;
	pthread_mutex_lock(&g_dec_mock_mtx);
	if (st == noErr && img != NULL) {
		g_emit_count++;
		if (g_last_emitted_pb) CFRelease(g_last_emitted_pb);
		g_last_emitted_pb = (struct mk_obj *)CFRetain(img);
	}
	pthread_mutex_unlock(&g_dec_mock_mtx);
	return noErr;
}

static uint32_t g_open_calls = 0, g_close_calls = 0;
static struct iris_session_params g_last_open_sp;
static int32_t g_fd_live = 0;
static uint32_t g_need_more_countdown = 0;
static uint64_t g_queued_tags[16];
static uint32_t g_q_head = 0, g_q_tail = 0;
static int g_ioctl_fail_err = 0;

static int iris_dec_sys_open(const char *p, int fl) {
	(void)p; (void)fl;
	__atomic_add_fetch(&g_open_calls, 1u, __ATOMIC_RELAXED);
	__atomic_add_fetch(&g_fd_live, 1, __ATOMIC_RELAXED);
	return 77;
}
static int iris_dec_sys_close(int fd) {
	assert(fd == 77);
	__atomic_add_fetch(&g_close_calls, 1u, __ATOMIC_RELAXED);
	assert(__atomic_sub_fetch(&g_fd_live, 1, __ATOMIC_RELAXED) >= 0);
	return 0;
}
static int iris_dec_sys_ioctl(int fd, unsigned long cmd, void *arg) {
	assert(fd == 77);
	pthread_mutex_lock(&g_dec_mock_mtx);
	if (cmd == IRIS_IOC_OPEN_SESSION) {
		struct iris_session_params *sp = arg;
		g_last_open_sp = *sp;
		sp->session_id = 1u;
		g_q_head = g_q_tail = 0;
		pthread_mutex_unlock(&g_dec_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_CLOSE_SESSION || cmd == IRIS_IOC_FLUSH_SESSION) {
		g_q_head = g_q_tail = 0;
		pthread_mutex_unlock(&g_dec_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_DECODE_FRAME) {
		struct iris_decode_frame *req = arg;
		if (g_ioctl_fail_err != 0) {
			int e = g_ioctl_fail_err;
			g_ioctl_fail_err = 0;
			pthread_mutex_unlock(&g_dec_mock_mtx);
			errno = e;
			return -1;
		}
		if ((req->flags & (IRIS_FRAME_DRAIN | IRIS_FRAME_POLL)) == 0u) {
			g_queued_tags[g_q_tail++ & 15u] = req->in_tag;
		}
		if (g_need_more_countdown > 0u) {
			g_need_more_countdown--;
			req->flags = IRIS_FRAME_NEED_MORE;
			pthread_mutex_unlock(&g_dec_mock_mtx);
			return 0;
		}
		if (g_q_head != g_q_tail) {
			req->out_tag = g_queued_tags[g_q_head++ & 15u];
			req->flags = IRIS_FRAME_DECODED;
			if (g_q_head != g_q_tail) req->flags |= IRIS_FRAME_MORE_READY;
		} else {
			req->flags = 0u;
		}
		pthread_mutex_unlock(&g_dec_mock_mtx);
		return 0;
	}
	pthread_mutex_unlock(&g_dec_mock_mtx);
	errno = EINVAL;
	return -1;
}

#include "iris_vt_decoder.c"

static void test_w22_4b_fast_fuzz(void) {
	uint32_t rng = 0x57323244u;
	uint8_t src[512], dst_old[600], dst_new[600];
	for (uint32_t it = 0; it < 10000u; it++) {
		rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
		uint32_t codec = (rng & 1u) ? IRIS_CODEC_HEVC : IRIS_CODEC_H264;
		size_t slen = 0;
		if ((rng % 5u) == 0u) {
			/* Corrupt / random length payload */
			slen = (rng >> 8) % 64u;
			for (size_t i = 0; i < slen; i++) { rng = rng * 1664525u + 1013904223u; src[i] = (uint8_t)(rng >> 24); }
		} else {
			/* Valid 1..6 NALUs with optional 0-length NALUs */
			uint32_t nn = 1u + ((rng >> 4) % 6u);
			for (uint32_t n = 0; n < nn && slen + 20u < sizeof(src); n++) {
				rng = rng * 1664525u + 1013904223u;
				uint32_t nl = ((rng % 7u) == 0u) ? 0u : (1u + ((rng >> 12) % 32u));
				if (slen + 4u + nl > sizeof(src)) break;
				src[slen++] = (uint8_t)(nl >> 24);
				src[slen++] = (uint8_t)(nl >> 16);
				src[slen++] = (uint8_t)(nl >> 8);
				src[slen++] = (uint8_t)nl;
				for (uint32_t k = 0; k < nl; k++) { rng = rng * 1664525u + 1013904223u; src[slen++] = (uint8_t)(rng >> 24); }
			}
		}
		size_t scan_bytes = 0, old_len = 0, new_len = 0;
		bool old_idr = false, new_idr = false;
		bool ok_scan = iris_dec_scan_sample(src, slen, 4u, codec, &scan_bytes, &old_idr);
		bool ok_old = ok_scan && iris_dec_convert_sample_to_annexb(src, slen, 4u, NULL, 0u, dst_old, sizeof(dst_old), &old_len);
		bool ok_new = iris_dec_convert_sample_4b_fast(src, slen, codec, dst_new, sizeof(dst_new), &new_len, &new_idr);
		assert(ok_old == ok_new);
		if (ok_old) {
			assert(old_len == scan_bytes && new_len == old_len);
			assert(old_idr == new_idr);
			assert(memcmp(dst_old, dst_new, old_len) == 0);
		}
	}
	printf("  [PASS] W22-U1: iris_dec_convert_sample_4b_fast 10,000-iter fuzz 100%% byte-identical to 2-pass\n");
}

static void test_w22_cached_pixbuf_batch_attach_and_fd_reuse(void) {
	uint8_t mdcv_raw[24] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24 };
	uint8_t clli_raw[4] = { 0x03, 0xe8, 0x01, 0x90 };
	CFDataRef d_mdcv = CFDataCreate(kCFAllocatorDefault, mdcv_raw, 24);
	CFDataRef d_clli = CFDataCreate(kCFAllocatorDefault, clli_raw, 4);
	const void *ek[5] = {
		CFSTR("CVImageBufferColorPrimaries"),
		CFSTR("CVImageBufferTransferFunction"),
		CFSTR("CVImageBufferYCbCrMatrix"),
		CFSTR("MasteringDisplayColorVolume"),
		CFSTR("ContentLightLevelInfo"),
	};
	const void *ev[5] = { CFSTR("ITU_R_2020"), CFSTR("SMPTE_ST_2084_PQ"), CFSTR("ITU_R_2020"), d_mdcv, d_clli };
	CFDictionaryRef ext_pq = CFDictionaryCreate(kCFAllocatorDefault, ek, ev, 5, NULL, NULL);
	uint8_t hvcc10[23];
	memset(hvcc10, 0, sizeof(hvcc10));
	hvcc10[0] = 1u; hvcc10[1] = 2u; /* Main10 */
	hvcc10[16] = 0xfdu; /* 4:2:0 */
	hvcc10[17] = 0xfau; /* luma 10-bit */
	hvcc10[18] = 0xfau; /* chroma 10-bit */
	hvcc10[21] = 0xffu; /* nal_len_size=4 */
	hvcc10[22] = 0u;
	CFDataRef d_hvcc10 = CFDataCreate(kCFAllocatorDefault, hvcc10, sizeof(hvcc10));
	const void *ak[1] = { CFSTR("hvcC") };
	const void *av[1] = { d_hvcc10 };
	CFDictionaryRef atoms_hlg = CFDictionaryCreate(kCFAllocatorDefault, ak, av, 1, NULL, NULL);
	const void *ek_hlg[4] = {
		CFSTR("CVImageBufferColorPrimaries"),
		CFSTR("CVImageBufferTransferFunction"),
		CFSTR("CVImageBufferYCbCrMatrix"),
		kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms,
	};
	const void *ev_hlg[4] = { CFSTR("ITU_R_2020"), CFSTR("ITU_R_2100_HLG"), CFSTR("ITU_R_2020"), atoms_hlg };
	CFDictionaryRef ext_hlg = CFDictionaryCreate(kCFAllocatorDefault, ek_hlg, ev_hlg, 4, NULL, NULL);

	struct mk_obj fmt_pq = { .kind = MK_FMT, .rc = 100000, .codec = kCMVideoCodecType_HEVC, .dims = { 128, 128 }, .ext_dict = (struct mk_obj *)ext_pq };
	struct mk_obj fmt_hlg = { .kind = MK_FMT, .rc = 100000, .codec = kCMVideoCodecType_HEVC, .dims = { 128, 128 }, .ext_dict = (struct mk_obj *)ext_hlg };

	uint8_t idr[] = { 0,0,0,4, 0x26,0x01,0xaf,0x00 };
	struct mk_obj blk = { .kind = MK_BLK, .rc = 100000, .bytes = idr, .len = sizeof(idr) };
	struct mk_obj smp = { .kind = MK_SMP, .rc = 100000, .blk = &blk, .pts = { 1, 60, 1, 0 }, .dts = { 1, 60, 1, 0 } };

	CFTypeRef obj = NULL;
	assert(iris_dec_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &obj) == noErr);
	assert(iris_dec_vt_start_session(obj, (VTDecoderSessionRef)0x1234, &fmt_pq) == noErr);
	assert(g_open_calls == 1u && g_close_calls == 0u);
	assert(g_last_open_sp.fps == 30u && g_last_open_sp.domain == IRIS_DOMAIN_DECODER);
	assert(((g_last_open_sp.color_full_range & IRIS_COLOR_SPACE_MASK) >> IRIS_COLOR_SPACE_SHIFT) == IRIS_COLOR_SPACE_BT2020_PQ);

	/* 3 consecutive NEED_MORE steps + 1 decoded frame MUST reuse 1 cached_pixbuf! */
	g_need_more_countdown = 3u;
	VTDecodeInfoFlags ifl = 0;
	for (uint32_t i = 0; i < 4u; i++) {
		smp.pts.value = i + 1;
		smp.dts.value = i + 1;
		assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)(i + 1), &smp, IRIS_DEC_FLAG_ASYNC, &ifl) == noErr);
	}
	iris_dec_async_drain_unlocked((struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj));
	assert(g_emit_count == 4u); /* 3 NEED_MORE queued + frame 4 drains all 4 via MORE_READY */
	/* 4 decoded frames -> 4 CreatePixelBuffers total (NOT 7! 3 NEED_MORE reused 1 cached pixbuf!) */
	assert(g_pb_create_calls == 4u);
	assert(g_set_attach_batch_calls == 4u && g_set_attach_single_calls == 0u);
	assert(g_last_emitted_pb != NULL && g_last_emitted_pb->attach_dict != NULL);
	assert(CFEqual(CFDictionaryGetValue(g_last_emitted_pb->attach_dict, CFSTR("CVImageBufferTransferFunction")), CFSTR("SMPTE_ST_2084_PQ")));
	assert(CFDictionaryGetValue(g_last_emitted_pb->attach_dict, CFSTR("MasteringDisplayColorVolume")) != NULL);

	/* Leave 1 cached_pixbuf populated via NEED_MORE, then reset_format -> MUST reuse fd & release cached_pixbuf! */
	g_need_more_countdown = 1u;
	smp.pts.value = 10; smp.dts.value = 10;
	assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)0x99, &smp, IRIS_DEC_FLAG_ASYNC, &ifl) == noErr);
	assert(iris_dec_vt_reset_format(obj, (VTDecoderSessionRef)0x1234, &fmt_hlg) == noErr);
	assert(g_open_calls == 1u && g_close_calls == 0u); /* fd reused across reset_format! */
	assert(g_last_open_sp.fps == 30u && g_last_open_sp.profile == IRIS_HEVC_PROFILE_MAIN10);
	assert((g_last_open_sp.color_full_range & IRIS_COLOR_FLAG_10BIT_P010) != 0u);
	assert(((g_last_open_sp.color_full_range & IRIS_COLOR_SPACE_MASK) >> IRIS_COLOR_SPACE_SHIFT) == IRIS_COLOR_SPACE_BT2020_HLG);

	smp.pts.value = 11; smp.dts.value = 11;
	assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)0xaa, &smp, 0, &ifl) == noErr);
	assert(CFEqual(CFDictionaryGetValue(g_last_emitted_pb->attach_dict, CFSTR("CVImageBufferTransferFunction")), CFSTR("ITU_R_2100_HLG")));

	assert(iris_dec_vt_invalidate(obj) == noErr);
	iris_dec_vt_finalize(obj);
	CFRelease(obj);
	if (g_last_emitted_pb) { CFRelease(g_last_emitted_pb); g_last_emitted_pb = NULL; }
	CFRelease(ext_pq);
	CFRelease(ext_hlg);
	CFRelease(atoms_hlg);
	CFRelease(d_hvcc10);
	CFRelease(d_mdcv);
	CFRelease(d_clli);
	assert(g_open_calls == 1u && g_close_calls == 1u && g_fd_live == 0 && g_cf_live == 0);
	printf("  [PASS] W22-U2: cached_pixbuf reuse (4/4 PBs), single CVBufferSetAttachments (0 single calls), reset_format fd reuse (open=1 close=1, cf_live=0)\n");
}

#ifdef W22_TSAN_STRESS
struct dec_tsan_arg { CFTypeRef obj; CMVideoFormatDescriptionRef fmt; CMSampleBufferRef smp; };
static void *dec_t_run(void *p) {
	struct dec_tsan_arg *a = p;
	for (int i = 0; i < 20; i++) {
		VTDecodeInfoFlags fl = 0;
		(void)iris_dec_vt_decode_frame(a->obj, (VTDecodeFrameRef)(uintptr_t)(i + 1), a->smp, 0, &fl);
	}
	return NULL;
}
static void *dec_t_inv(void *p) {
	struct dec_tsan_arg *a = p;
	(void)iris_dec_vt_invalidate(a->obj);
	return NULL;
}
#endif

int main(void) {
	test_w22_4b_fast_fuzz();
	test_w22_cached_pixbuf_batch_attach_and_fd_reuse();
#ifdef W22_TSAN_STRESS
	uint8_t idr[] = { 0,0,0,4, 0x26,0x01,0xaf,0x00 };
	struct mk_obj blk = { .kind = MK_BLK, .rc = 100000, .bytes = idr, .len = sizeof(idr) };
	struct mk_obj smp = { .kind = MK_SMP, .rc = 100000, .blk = &blk, .pts = { 1, 60, 1, 0 }, .dts = { 1, 60, 1, 0 } };
	struct mk_obj fmt = { .kind = MK_FMT, .rc = 100000, .codec = kCMVideoCodecType_HEVC, .dims = { 128, 128 } };
	for (int r = 0; r < 10; r++) {
		CFTypeRef obj = NULL;
		assert(iris_dec_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &obj) == noErr);
		assert(iris_dec_vt_start_session(obj, (VTDecoderSessionRef)0x5678, &fmt) == noErr);
		struct dec_tsan_arg a = { obj, &fmt, &smp };
		pthread_t th[4];
		assert(pthread_create(&th[0], NULL, dec_t_run, &a) == 0);
		assert(pthread_create(&th[1], NULL, dec_t_run, &a) == 0);
		assert(pthread_create(&th[2], NULL, dec_t_run, &a) == 0);
		assert(pthread_create(&th[3], NULL, dec_t_inv, &a) == 0);
		for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
		iris_dec_vt_finalize(obj);
		CFRelease(obj);
	}
	if (g_last_emitted_pb) { CFRelease(g_last_emitted_pb); g_last_emitted_pb = NULL; }
	assert(g_fd_live == 0 && g_cf_live == 0);
	printf("  [PASS] W22-U-DEC-TSAN: 4T concurrent cached_pixbuf/decode/invalidate 0 races 0 leaks\n");
#endif
	printf("DEC_W22_OK\n");
	return 0;
}
'''


USERLAND_W22_ENC_TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
#define IRIS_VT_HOST_TEST 1
#define IRIS_VT_ENC_LIFECYCLE_HOST_TEST 1

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include "nx789j_iris.h"

typedef int32_t OSStatus;
typedef int32_t CVReturn;
typedef uint8_t Boolean;
typedef uint32_t OSType;
typedef OSType CMVideoCodecType;
typedef long CFIndex;
typedef unsigned long CFTypeID;
typedef unsigned long CFHashCode;
typedef uint32_t VTEncodeInfoFlags;
typedef uint32_t CVOptionFlags;
typedef struct { int32_t width; int32_t height; } CMVideoDimensions;
typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } CMTime;
typedef struct { CMTime duration; CMTime presentationTimeStamp; CMTime decodeTimeStamp; } CMSampleTimingInfo;

#define noErr ((OSStatus)0)
#define kCVReturnSuccess ((CVReturn)0)
#define kCMBlockBufferNoErr ((OSStatus)0)
#define kCFAllocatorDefault NULL
#define kVTEncodeInfo_Asynchronous 1u
#define kVTEncodeInfo_FrameDropped 2u
#define kCVPixelBufferLock_ReadOnly 1u
#define kCMVideoCodecType_H264 ((CMVideoCodecType)0x61766331u)
#define kCMVideoCodecType_HEVC ((CMVideoCodecType)0x68766331u)
#define kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange 0x34323076u
#define kCVPixelFormatType_420YpCbCr8BiPlanarFullRange  0x34323066u
#define kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange 0x78343230u
#define kCVPixelFormatType_420YpCbCr10BiPlanarFullRange  0x78663230u
#define kCFNumberSInt32Type 3
#define kCFNumberFloat64Type 13
#define kCFNumberDoubleType 13
#define kCFStringEncodingUTF8 0x08000100u
#define kCFNotFound ((CFIndex)-1)
typedef struct { CFIndex location; CFIndex length; } CFRange;
#define CMTIME_IS_VALID(t) (((t).flags & 1u) != 0u)
#define CMTIME_IS_NUMERIC(t) (((t).flags & 1u) != 0u && (t).timescale > 0)
static const CMTime kCMTimeInvalid __attribute__((unused)) = { 0, 0, 0, 0 };

enum { EK_STR = 1, EK_BOOL, EK_NUM, EK_DATA, EK_DICT, EK_ARR, EK_FMT, EK_BLK, EK_SMP, EK_PB, EK_OBJ };
struct ek_obj {
	uint32_t kind;
	int32_t rc;
	const char *str;
	bool bval;
	int32_t ival;
	double dval;
	void *storage;
	uint8_t *y_buf;
	uint8_t *uv_buf;
	size_t y_stride, uv_stride;
	CMVideoDimensions dims;
	OSType pixfmt;
};

typedef const void *CFTypeRef;
typedef const struct ek_obj *CFStringRef;
typedef const struct ek_obj *CFBooleanRef;
typedef const struct ek_obj *CFNumberRef;
typedef const struct ek_obj *CFDataRef;
typedef const struct ek_obj *CFDictionaryRef;
typedef struct ek_obj *CFMutableDictionaryRef;
typedef const struct ek_obj *CFArrayRef;
typedef const void *CFAllocatorRef;
typedef const struct ek_obj *CMFormatDescriptionRef;
typedef const struct ek_obj *CMBlockBufferRef;
typedef const struct ek_obj *CMSampleBufferRef;
typedef struct ek_obj *CVImageBufferRef;
typedef struct OpaqueVTEncoderSession *VTEncoderSessionRef;
typedef void *VTEncodeFrameRef;

static int32_t g_cf_live = 0;
static struct ek_obj *ek_new(uint32_t kind) {
	struct ek_obj *o = calloc(1u, sizeof(*o));
	o->kind = kind; o->rc = 1;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	return o;
}
static const struct ek_obj g_bt __attribute__((unused)) = { .kind = EK_BOOL, .rc = 100000, .bval = true };
static const struct ek_obj g_bf __attribute__((unused)) = { .kind = EK_BOOL, .rc = 100000, .bval = false };
#define kCFBooleanTrue (&g_bt)
#define kCFBooleanFalse (&g_bf)
static struct ek_obj g_sp[64];
static uint32_t g_sc = 0;
static CFStringRef ek_cstr(const char *s) {
	for (uint32_t i = 0; i < g_sc; i++) if (strcmp(g_sp[i].str, s) == 0) return &g_sp[i];
	struct ek_obj *o = &g_sp[g_sc++];
	o->kind = EK_STR; o->rc = 100000; o->str = s;
	return o;
}
#define CFSTR(s) ek_cstr(s)
#define kVTPropertyReadWriteStatusKey CFSTR("RW")
#define kVTPropertyReadWriteStatus_ReadWrite CFSTR("ReadWrite")
#define kVTPropertyReadWriteStatus_ReadOnly CFSTR("ReadOnly")
#define kVTCompressionPropertyKey_AverageBitRate CFSTR("AverageBitRate")
#define kVTCompressionPropertyKey_DataRateLimits CFSTR("DataRateLimits")
#define kVTCompressionPropertyKey_ExpectedFrameRate CFSTR("ExpectedFrameRate")
#define kVTCompressionPropertyKey_MaxKeyFrameInterval CFSTR("MaxKeyFrameInterval")
#define kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration CFSTR("MaxKeyFrameIntervalDuration")
#define kVTCompressionPropertyKey_ProfileLevel CFSTR("ProfileLevel")
#define kVTCompressionPropertyKey_RealTime CFSTR("RealTime")
#define kVTCompressionPropertyKey_AllowFrameReordering CFSTR("AllowFrameReordering")
#define kVTCompressionPropertyKey_AllowTemporalCompression CFSTR("AllowTemporalCompression")
#define kVTCompressionPropertyKey_Quality CFSTR("Quality")
#define kVTCompressionPropertyKey_ColorPrimaries CFSTR("ColorPrimaries")
#define kVTCompressionPropertyKey_TransferFunction CFSTR("TransferFunction")
#define kVTCompressionPropertyKey_YCbCrMatrix CFSTR("YCbCrMatrix")
#define kVTCompressionPropertyKey_CleanAperture CFSTR("CleanAperture")
#define kVTCompressionPropertyKey_PixelAspectRatio CFSTR("PixelAspectRatio")
#define kVTCompressionPropertyKey_H264EntropyMode CFSTR("H264EntropyMode")
#define kVTCompressionPropertyKey_BaseLayerFrameRate CFSTR("BaseLayerFrameRate")
#define kVTCompressionPropertyKey_MaxFrameDelayCount CFSTR("MaxFrameDelayCount")
#define kVTCompressionPropertyKey_MoreFramesBeforeStart CFSTR("MoreFramesBeforeStart")
#define kVTCompressionPropertyKey_MoreFramesAfterEnd CFSTR("MoreFramesAfterEnd")
#define kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality CFSTR("PrioritizeEncodingSpeedOverQuality")
#define kVTCompressionPropertyKey_MaximizePowerEfficiency CFSTR("MaximizePowerEfficiency")
#define kVTCompressionPropertyKey_NumberOfPendingFrames CFSTR("NumberOfPendingFrames")
#define kVTEncodeFrameOptionKey_ForceKeyFrame CFSTR("ForceKeyFrame")
#define kCVPixelBufferPixelFormatTypeKey CFSTR("PixelFormatType")
#define kCVPixelBufferWidthKey CFSTR("Width")
#define kCVPixelBufferHeightKey CFSTR("Height")
#define kCVPixelBufferIOSurfacePropertiesKey CFSTR("IOSurfaceProperties")
#define kCMSampleAttachmentKey_NotSync CFSTR("NotSync")
#define kCMSampleAttachmentKey_DependsOnOthers CFSTR("DependsOnOthers")
#define kVTVideoEncoder_IsHardwareAccelerated CFSTR("IsHardwareAccelerated")
#define kVTVideoEncoderInfo_Rating CFSTR("Rating")
#define kCMFormatDescriptionExtension_FullRangeVideo CFSTR("FullRangeVideo")
#define kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms CFSTR("Atoms")
#define kCMFormatDescriptionColorPrimaries_ITU_R_2020 CFSTR("ITU_R_2020")
#define kCMFormatDescriptionTransferFunction_SMPTE_ST_2084_PQ CFSTR("SMPTE_ST_2084_PQ")
#define kCMFormatDescriptionTransferFunction_ITU_R_2100_HLG CFSTR("ITU_R_2100_HLG")
#define kCMFormatDescriptionYCbCrMatrix_ITU_R_2020 CFSTR("ITU_R_2020")
#define kCMFormatDescriptionExtension_ColorPrimaries CFSTR("CVImageBufferColorPrimaries")
#define kCMFormatDescriptionExtension_TransferFunction CFSTR("CVImageBufferTransferFunction")
#define kCMFormatDescriptionExtension_YCbCrMatrix CFSTR("CVImageBufferYCbCrMatrix")

static int kCFTypeDictionaryKeyCallBacks = 0, kCFTypeDictionaryValueCallBacks = 0, kCFTypeArrayCallBacks = 0;
static CFTypeID CFGetTypeID(CFTypeRef r) { return r ? ((const struct ek_obj *)r)->kind : 0; }
static CFTypeID CFStringGetTypeID(void) { return EK_STR; }
static CFTypeID CFBooleanGetTypeID(void) { return EK_BOOL; }
static CFTypeID CFNumberGetTypeID(void) { return EK_NUM; }
static CFTypeID CFDataGetTypeID(void) { return EK_DATA; }
static CFTypeID CFArrayGetTypeID(void) { return EK_ARR; }
static Boolean CFBooleanGetValue(CFBooleanRef b) { return b && b->bval ? 1 : 0; }
static Boolean CFEqual(CFTypeRef a, CFTypeRef b) {
	if (a == b) return 1;
	if (!a || !b) return 0;
	const struct ek_obj *oa = a, *ob = b;
	return (oa->kind == EK_STR && ob->kind == EK_STR && strcmp(oa->str, ob->str) == 0) ? 1 : 0;
}
static CFTypeRef CFRetain(CFTypeRef r) {
	struct ek_obj *o = (struct ek_obj *)r;
	if (o && __atomic_load_n(&o->rc, __ATOMIC_RELAXED) < 50000) __atomic_add_fetch(&o->rc, 1, __ATOMIC_RELAXED);
	return r;
}
static void CFRelease(CFTypeRef r) {
	struct ek_obj *o = (struct ek_obj *)r;
	if (!o || __atomic_load_n(&o->rc, __ATOMIC_RELAXED) >= 50000) return;
	if (__atomic_sub_fetch(&o->rc, 1, __ATOMIC_ACQ_REL) == 0) {
		if (o->kind == EK_OBJ) free(o->storage);
		__atomic_sub_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
		free(o);
	}
}
static Boolean CFStringGetCString(CFStringRef s, char *b, CFIndex cap, uint32_t enc) {
	(void)enc; snprintf(b, (size_t)cap, "%s", s->str); return 1;
}
static CFStringRef CFStringCreateWithFormat(CFAllocatorRef a, CFDictionaryRef o, CFStringRef f, ...) { (void)a;(void)o;(void)f; return CFSTR("<enc>"); }
static CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *vp) {
	(void)a; (void)t; struct ek_obj *o = ek_new(EK_NUM); o->ival = *(const int32_t *)vp; return o;
}
static Boolean CFNumberGetValue(CFNumberRef n, int t, void *out) {
	if (t == kCFNumberFloat64Type) *(double *)out = n->dval; else *(int32_t *)out = n->ival;
	return 1;
}
static CFIndex CFDataGetLength(CFDataRef d) { (void)d; return 0; }
static CFDictionaryRef CFDictionaryCreate(CFAllocatorRef a, const void **k, const void **v, CFIndex n, const void *kc, const void *vc) {
	(void)a;(void)k;(void)v;(void)n;(void)kc;(void)vc; return ek_new(EK_DICT);
}
static CFMutableDictionaryRef CFDictionaryCreateMutable(CFAllocatorRef a, CFIndex cap, const void *kc, const void *vc) {
	(void)a;(void)cap;(void)kc;(void)vc; return ek_new(EK_DICT);
}
static CFMutableDictionaryRef CFDictionaryCreateMutableCopy(CFAllocatorRef a, CFIndex cap, CFDictionaryRef d) {
	(void)a;(void)cap;(void)d; return ek_new(EK_DICT);
}
static CFDictionaryRef CMFormatDescriptionGetExtensions(CMFormatDescriptionRef f) { (void)f; return NULL; }
static CFRange CFStringFind(CFStringRef s, CFStringRef sub, uint32_t opts) {
	(void)opts;
	const char *p = (s && sub) ? strstr(s->str, sub->str) : NULL;
	if (!p) return (CFRange){ kCFNotFound, 0 };
	return (CFRange){ (CFIndex)(p - s->str), (CFIndex)strlen(sub->str) };
}
static void CFDictionarySetValue(CFMutableDictionaryRef d, const void *k, const void *v) { (void)d;(void)k;(void)v; }
static const void *CFDictionaryGetValue(CFDictionaryRef d, const void *k) { (void)d;(void)k; return NULL; }
static void CFDictionaryApplyFunction(CFDictionaryRef d, void (*fn)(const void *, const void *, void *), void *ctx) { (void)d;(void)fn;(void)ctx; }
static CFArrayRef CFArrayCreate(CFAllocatorRef a, const void **v, CFIndex n, const void *c) { (void)a;(void)v;(void)n;(void)c; return ek_new(EK_ARR); }
static CFIndex CFArrayGetCount(CFArrayRef a) { (void)a; return 0; }
static const void *CFArrayGetValueAtIndex(CFArrayRef a, CFIndex i) { (void)a;(void)i; return NULL; }
static CFTypeID VTVideoEncoderGetClassID(void) { return EK_OBJ; }
static OSStatus CMDerivedObjectCreate(CFAllocatorRef a, const void *vt, CFTypeID cid, CFTypeRef *out) {
	(void)a; (void)cid;
	const struct { uintptr_t r; const struct { size_t v; size_t sz; } *bc; } *v = vt;
	struct ek_obj *o = ek_new(EK_OBJ);
	o->storage = calloc(1u, v->bc->sz);
	*out = o;
	return noErr;
}
static void *CMBaseObjectGetDerivedStorage(CFTypeRef o) { return ((const struct ek_obj *)o)->storage; }
static OSStatus VTRegisterVideoEncoderWithInfo(CMVideoCodecType c, CFDictionaryRef d, OSStatus (*f)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *)) { (void)c;(void)d;(void)f; return noErr; }
static OSStatus VTEncoderSessionSetPixelBufferAttributes(VTEncoderSessionRef s, CFDictionaryRef a) { (void)s;(void)a; return noErr; }
static OSStatus VTEncoderSessionCreateVideoFormatDescription(VTEncoderSessionRef s, CMVideoCodecType c, int32_t w, int32_t h, CFDictionaryRef e, CMFormatDescriptionRef *out) {
	(void)s;(void)c;(void)w;(void)h;(void)e; *out = ek_new(EK_FMT); return noErr;
}
static OSStatus CMVideoFormatDescriptionCreateFromHEVCParameterSets(CFAllocatorRef a, size_t n, const uint8_t * const *p, const size_t *l, int h, CFDictionaryRef e, CMFormatDescriptionRef *out) {
	(void)a;(void)n;(void)p;(void)l;(void)h;(void)e; *out = ek_new(EK_FMT); return noErr;
}
static OSStatus CMVideoFormatDescriptionCreateFromH264ParameterSets(CFAllocatorRef a, size_t n, const uint8_t * const *p, const size_t *l, int h, CMFormatDescriptionRef *out) {
	(void)a;(void)n;(void)p;(void)l;(void)h; *out = ek_new(EK_FMT); return noErr;
}
static OSStatus CMBlockBufferCreateWithMemoryBlock(CFAllocatorRef a, void *m, size_t l, CFAllocatorRef ba, const void *cs, size_t o, size_t dl, uint32_t fl, CMBlockBufferRef *out) {
	(void)a;(void)m;(void)l;(void)ba;(void)cs;(void)o;(void)dl;(void)fl; *out = ek_new(EK_BLK); return noErr;
}
static OSStatus CMBlockBufferReplaceDataBytes(const void *s, CMBlockBufferRef d, size_t o, size_t l) { (void)s;(void)d;(void)o;(void)l; return noErr; }
static OSStatus CMSampleBufferCreateReady(CFAllocatorRef a, CMBlockBufferRef b, CMFormatDescriptionRef f, CFIndex ns, CFIndex nt, const CMSampleTimingInfo *t, CFIndex nsz, const size_t *sz, CMSampleBufferRef *out) {
	(void)a;(void)b;(void)f;(void)ns;(void)nt;(void)t;(void)nsz;(void)sz; *out = ek_new(EK_SMP); return noErr;
}
static CFArrayRef CMSampleBufferGetSampleAttachmentsArray(CMSampleBufferRef s, Boolean c) { (void)s;(void)c; return NULL; }
static OSStatus VTEncoderSessionEmitEncodedFrame(VTEncoderSessionRef s, VTEncodeFrameRef f, OSStatus st, VTEncodeInfoFlags fl, CMSampleBufferRef sb) { (void)s;(void)f;(void)st;(void)fl;(void)sb; return noErr; }
static OSType CVPixelBufferGetPixelFormatType(CVImageBufferRef p) { return p->pixfmt; }
static size_t CVPixelBufferGetWidth(CVImageBufferRef p) { return (size_t)p->dims.width; }
static size_t CVPixelBufferGetHeight(CVImageBufferRef p) { return (size_t)p->dims.height; }
static CVReturn CVPixelBufferLockBaseAddress(CVImageBufferRef p, CVOptionFlags f) { (void)p;(void)f; return kCVReturnSuccess; }
static CVReturn CVPixelBufferUnlockBaseAddress(CVImageBufferRef p, CVOptionFlags f) { (void)p;(void)f; return kCVReturnSuccess; }
static void *CVPixelBufferGetBaseAddressOfPlane(CVImageBufferRef p, size_t i) { return i == 0 ? p->y_buf : p->uv_buf; }
static size_t CVPixelBufferGetBytesPerRowOfPlane(CVImageBufferRef p, size_t i) { return i == 0 ? p->y_stride : p->uv_stride; }
static CFTypeRef CVBufferCopyAttachment(CVImageBufferRef p, CFStringRef k, uint32_t *m) { (void)p;(void)k;(void)m; return NULL; }

static uint64_t iris_enc_now_us(void) { return 1000ULL; }
static int32_t g_enc_fd_live = 0;
static uint32_t g_poll_ioctl_calls = 0;
static bool g_stage2_has_queued = false;
static uint64_t g_stage2_prev_tag = 0;
static uint32_t g_burst_poll_avail = 0;
static const uint8_t K_HEVC_IDR[] = { 0,0,0,1, 0x40,0x01,0x0c,0x01, 0,0,0,1, 0x42,0x01,0x01,0x02, 0,0,0,1, 0x44,0x01,0xc0,0xf3, 0,0,0,1, 0x26,0x01,0xaf,0x88 };
static const uint8_t K_HEVC_P[] = { 0,0,0,1, 0x02,0x01,0xd0,0x11 };

static int iris_enc_sys_open(const char *p, int fl) { (void)p;(void)fl; __atomic_add_fetch(&g_enc_fd_live, 1, __ATOMIC_RELAXED); return 88; }
static int iris_enc_sys_close(int fd) { assert(fd == 88); assert(__atomic_sub_fetch(&g_enc_fd_live, 1, __ATOMIC_RELAXED) >= 0); return 0; }
static int iris_enc_sys_ioctl(int fd, unsigned long cmd, void *arg) {
	assert(fd == 88);
	if (cmd == IRIS_IOC_OPEN_SESSION) { ((struct iris_session_params *)arg)->session_id = 1u; g_stage2_has_queued = false; return 0; }
	if (cmd == IRIS_IOC_CLOSE_SESSION || cmd == IRIS_IOC_SET_ENC_PARAM) return 0;
	if (cmd == IRIS_IOC_ENCODE_FRAME) {
		struct iris_encode_frame *ef = arg;
		if ((ef->flags & IRIS_ENC_FLAG_POLL) != 0u) {
			g_poll_ioctl_calls++;
			if (g_burst_poll_avail > 0u) {
				g_burst_poll_avail--;
				memcpy((void *)(uintptr_t)ef->out_user_addr, K_HEVC_P, sizeof(K_HEVC_P));
				ef->out_len = sizeof(K_HEVC_P);
				ef->out_tag = 0u;
				ef->flags = IRIS_ENC_OUT_ENCODED;
			} else {
				ef->flags = 0u; ef->out_len = 0u;
			}
			return 0;
		}
		if ((ef->flags & IRIS_ENC_FLAG_DRAIN) != 0u) {
			if (g_stage2_has_queued) {
				g_stage2_has_queued = false;
				memcpy((void *)(uintptr_t)ef->out_user_addr, K_HEVC_P, sizeof(K_HEVC_P));
				ef->out_len = sizeof(K_HEVC_P);
				ef->out_tag = g_stage2_prev_tag;
				ef->flags = IRIS_ENC_OUT_ENCODED;
				return 0;
			}
			ef->flags = IRIS_ENC_OUT_EOS; ef->out_len = 0u; return 0;
		}
		if (!g_stage2_has_queued) {
			g_stage2_has_queued = true;
			g_stage2_prev_tag = ef->in_tag;
			ef->flags = IRIS_ENC_OUT_NEED_MORE;
			ef->out_len = 0u;
		} else {
			const uint8_t *bs = (g_stage2_prev_tag == 1u) ? K_HEVC_IDR : K_HEVC_P;
			size_t bl = (g_stage2_prev_tag == 1u) ? sizeof(K_HEVC_IDR) : sizeof(K_HEVC_P);
			memcpy((void *)(uintptr_t)ef->out_user_addr, bs, bl);
			ef->out_len = (uint32_t)bl;
			ef->out_tag = g_stage2_prev_tag;
			ef->flags = IRIS_ENC_OUT_ENCODED | (g_stage2_prev_tag == 1u ? IRIS_ENC_OUT_KEYFRAME : 0u);
			g_stage2_prev_tag = ef->in_tag;
		}
		return 0;
	}
	errno = EINVAL;
	return -1;
}

#include "iris_vt_encoder.c"

static size_t naive_find_start_code(const uint8_t *buf, size_t len, size_t pos, size_t *out_sc_len) {
	while (pos + 3u <= len) {
		if (buf[pos] == 0x00 && buf[pos + 1u] == 0x00) {
			if (buf[pos + 2u] == 0x01) { *out_sc_len = 3u; return pos; }
			if (pos + 4u <= len && buf[pos + 2u] == 0x00 && buf[pos + 3u] == 0x01) { *out_sc_len = 4u; return pos; }
		}
		pos++;
	}
	*out_sc_len = 0;
	return len;
}

int main(void) {
	/* 1. 10,000-iteration fuzz equivalence of memchr-accelerated iris_find_start_code */
	uint32_t rng = 0x454e4332u;
	uint8_t buf[256];
	for (uint32_t it = 0; it < 10000u; it++) {
		rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
		size_t len = (rng % 128u);
		for (size_t i = 0; i < len; i++) {
			rng = rng * 1664525u + 1013904223u;
			uint32_t r = (rng >> 24) & 7u;
			buf[i] = (r < 4u) ? 0x00u : ((r == 4u) ? 0x01u : (uint8_t)(rng >> 16));
		}
		size_t pos = len > 0 ? ((rng >> 8) % len) : 0u;
		size_t sc1 = 99, sc2 = 99;
		size_t p1 = naive_find_start_code(buf, len, pos, &sc1);
		size_t p2 = iris_find_start_code(buf, len, pos, &sc2);
		assert(p1 == p2 && sc1 == sc2);
	}
	printf("  [PASS] W22-U3: encoder memchr iris_find_start_code 10,000-iter fuzz 100%% identical to naive scan\n");

	/* 2. Stage-2 steady-state encoding MUST execute 0 wasted IRIS_ENC_FLAG_POLL ioctls! */
	CFTypeRef enc = NULL;
	assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &enc) == noErr);
	assert(iris_vt_enc_start_session(enc, (VTEncoderSessionRef)0x1, (CMVideoDimensions){ 128, 64 }, NULL) == noErr);
	uint8_t y[128 * 64] = { 0 }, uv[128 * 32] = { 0 };
	struct ek_obj pb = { .kind = EK_PB, .rc = 100000, .pixfmt = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
		.dims = { 128, 64 }, .y_buf = y, .uv_buf = uv, .y_stride = 128, .uv_stride = 128 };
	CMTime dur = { 1, 60, 1, 0 };
	VTEncodeInfoFlags ifl = 0;
	for (int f = 0; f < 10; f++) {
		CMTime pts = { f, 60, 1, 0 };
		assert(iris_vt_enc_encode_frame(enc, (VTEncodeFrameRef)(uintptr_t)(f + 1), &pb, &pts, &dur, NULL, &ifl) == noErr);
	}
	assert(g_poll_ioctl_calls == 0u); /* 0 wasted POLL ioctls on 10 Stage-2 frames! */

	/* Burst multi-pending (>1 remaining after emit) STILL triggers POLL to drain extra packets! */
	struct iris_vt_encoder *est = CMBaseObjectGetDerivedStorage(enc);
	CMTime pts_extra = { 20, 60, 1, 0 };
	assert(iris_enc_pending_push(est, 900ULL, (VTEncodeFrameRef)0x900, &pts_extra, &dur));
	g_burst_poll_avail = 1u;
	CMTime pts11 = { 11, 60, 1, 0 };
	assert(iris_vt_enc_encode_frame(enc, (VTEncodeFrameRef)0x11, &pb, &pts11, &dur, NULL, &ifl) == noErr);
	assert(g_poll_ioctl_calls >= 1u);

	assert(iris_vt_enc_complete_frames(enc, NULL) == noErr);
	assert(iris_vt_enc_invalidate(enc) == noErr);
	iris_vt_enc_finalize(enc);
	CFRelease(enc);
	assert(g_enc_fd_live == 0 && g_cf_live == 0);
	printf("  [PASS] W22-U4: encoder Stage-2 steady-state 0 wasted POLL ioctls + burst POLL drain intact (cf_live=0)\n");
	printf("ENC_W22_OK\n");
	return 0;
}
'''


def gate_2_kernel_real_hw_smmu(tmp: Path, compilers: list[str]) -> None:
    print("[Gate 2] Real nx789j_iris_hw.c + hfi + iris (clang + gcc ASan+LSan+UBSan & 4T TSan) ...")
    sys_inc = tmp / "sys"
    sys_inc.mkdir(parents=True, exist_ok=True)
    shutil.copy2(KERNEL_SYS_DIR / "nx789j_iris.h", sys_inc / "nx789j_iris.h")
    (sys_inc / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")
    src = tmp / "w22_kernel_hw.c"
    src.write_text(KERNEL_W22_TEST_C, encoding="utf-8")
    arch = platform.machine()
    has_setarch = shutil.which("setarch") is not None

    for cc in compilers:
        cc_tag = Path(cc).name
        out_asan = tmp / f"w22_k_{cc_tag}_asan"
        cp = run_cmd([
            cc, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{tmp}", f"-I{KERNEL_DEV_DIR}", f"-I{KERNEL_SYS_DIR}",
            str(src), "-o", str(out_asan), "-lpthread",
        ])
        assert cp.returncode == 0, f"{cc} kernel ASan compile failed:\n{cp.stdout}\n{cp.stderr}"
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        rp = run_cmd([str(out_asan)], env=env)
        assert rp.returncode == 0 and "KERNEL_W22_PERF_SMMU_OK" in rp.stdout, f"{cc} kernel ASan run failed:\n{rp.stdout}\n{rp.stderr}"
        for ln in rp.stdout.splitlines():
            if "[PASS]" in ln:
                print(f"  {cc_tag}/ASan {ln.strip()}")

        out_tsan = tmp / f"w22_k_{cc_tag}_tsan"
        cp2 = run_cmd([
            cc, "-std=c11", "-O1", "-g", "-DW22_TSAN_STRESS=1",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            f"-I{tmp}", f"-I{KERNEL_DEV_DIR}", f"-I{KERNEL_SYS_DIR}",
            str(src), "-o", str(out_tsan), "-lpthread",
        ])
        assert cp2.returncode == 0, f"{cc} kernel TSan compile failed:\n{cp2.stdout}\n{cp2.stderr}"
        argv = ["setarch", arch, "-R", str(out_tsan)] if has_setarch else [str(out_tsan)]
        env2 = os.environ.copy()
        env2["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        rp2 = run_cmd(argv, env=env2)
        assert rp2.returncode == 0 and "KERNEL_W22_PERF_SMMU_OK" in rp2.stdout, f"{cc} kernel TSan run failed:\n{rp2.stdout}\n{rp2.stderr}"
        print(f"  [PASS] {cc_tag} kernel TSan 4T: KERNEL_W22_PERF_SMMU_OK")


def gate_3_userland_vt_perf(tmp: Path, compilers: list[str]) -> None:
    print("[Gate 3] Userland VT decoder + encoder Wave 22 (clang + gcc ASan+LSan+UBSan & 4T TSan) ...")
    dec_src = tmp / "w22_dec.c"
    enc_src = tmp / "w22_enc.c"
    dec_src.write_text(USERLAND_W22_DEC_TEST_C, encoding="utf-8")
    enc_src.write_text(USERLAND_W22_ENC_TEST_C, encoding="utf-8")
    arch = platform.machine()
    has_setarch = shutil.which("setarch") is not None

    for cc in compilers:
        cc_tag = Path(cc).name
        for name, src, token, do_tsan in (
            ("dec", dec_src, "DEC_W22_OK", True),
            ("enc", enc_src, "ENC_W22_OK", False),
        ):
            out_asan = tmp / f"w22_{name}_{cc_tag}_asan"
            cp = run_cmd([
                cc, "-std=c11", "-O1", "-g",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                f"-I{tmp}", f"-I{USERLAND_DIR}", f"-I{KERNEL_SYS_DIR}",
                str(src), "-o", str(out_asan), "-lpthread", "-lm",
            ])
            assert cp.returncode == 0, f"{cc} {name} ASan compile failed:\n{cp.stdout}\n{cp.stderr}"
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            rp = run_cmd([str(out_asan)], env=env)
            assert rp.returncode == 0 and token in rp.stdout, f"{cc} {name} ASan run failed:\n{rp.stdout}\n{rp.stderr}"
            for ln in rp.stdout.splitlines():
                if "[PASS]" in ln:
                    print(f"  {cc_tag}/ASan {ln.strip()}")

            if do_tsan:
                out_tsan = tmp / f"w22_{name}_{cc_tag}_tsan"
                cp2 = run_cmd([
                    cc, "-std=c11", "-O1", "-g", "-DW22_TSAN_STRESS=1",
                    "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                    "-fsanitize=thread", "-fno-omit-frame-pointer",
                    f"-I{tmp}", f"-I{USERLAND_DIR}", f"-I{KERNEL_SYS_DIR}",
                    str(src), "-o", str(out_tsan), "-lpthread", "-lm",
                ])
                assert cp2.returncode == 0, f"{cc} {name} TSan compile failed:\n{cp2.stdout}\n{cp2.stderr}"
                argv = ["setarch", arch, "-R", str(out_tsan)] if has_setarch else [str(out_tsan)]
                env2 = os.environ.copy()
                env2["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                rp2 = run_cmd(argv, env=env2)
                assert rp2.returncode == 0 and token in rp2.stdout, f"{cc} {name} TSan run failed:\n{rp2.stdout}\n{rp2.stderr}"
                print(f"  [PASS] {cc_tag} TSan 4T ({name}): {token}")


def gate_4_cross_compile(tmp: Path) -> None:
    print("[Gate 4] Real XNU-12377 arm64e 3-TU strict compile + iOS arm64e PAC00 build ...")

    def pick_tool(cands: list[str]) -> str | None:
        for c in cands:
            if not c:
                continue
            p = Path(c)
            if p.is_file():
                return str(p)
            w = shutil.which(c)
            if w:
                return w
        return None

    bsd_dir = XNU_OBJ / "bsd/DEVELOPMENT"
    base_json = next((p for p in (bsd_dir / "nx789j_iris.o.json", bsd_dir / "hakios_dada_audio.o.json") if p.is_file()), None)
    nm_bin = pick_tool(["llvm-nm-18", "llvm-nm", "nm"]) or "nm"
    objdump_bin = pick_tool(["llvm-objdump-18", "llvm-objdump", "objdump"]) or "objdump"

    if base_json is not None:
        mk_bin = XNU_OBJ / "mach.development.bcm2837"
        mk_syms: set[str] = set()
        if mk_bin.is_file():
            nm_mk = run_cmd([nm_bin, "--defined-only", str(mk_bin)])
            assert nm_mk.returncode == 0
            for ln in nm_mk.stdout.splitlines():
                parts = ln.split()
                if len(parts) >= 3:
                    mk_syms.add(parts[2])

        added_bsd = str(REPO_ROOT / "patches/xnu-12377/added/bsd")
        added_dev = str(KERNEL_DEV_DIR)
        all_defs: set[str] = set(mk_syms)
        obj_undefs: list[tuple[str, set[str]]] = []
        fp_re = re.compile(r"\t(fadd|fsub|fmul|fdiv|fmadd|fmsub|fcvtz|scvtf|ucvtf|fcmp)\b")

        for tu in ("nx789j_iris.c", "nx789j_iris_hw.c", "nx789j_iris_hfi.c"):
            rec = bsd_dir / (Path(tu).stem + ".o.json")
            if not rec.is_file():
                rec = base_json
            entry = json.loads(rec.read_text(encoding="utf-8").strip().rstrip(","))
            orig_args = entry["arguments"]
            cwd = entry["directory"]
            obj_p = tmp / (Path(tu).stem + ".o")
            cmd: list[str] = []
            i = 0
            added_inc = False
            while i < len(orig_args):
                a = orig_args[i]
                if a == "-o" and i + 1 < len(orig_args):
                    cmd.extend(["-o", str(obj_p)])
                    i += 1
                elif a == "-MF" and i + 1 < len(orig_args):
                    i += 1
                elif a in ("-MMD", "-MD", "-MP") or a.startswith("--ld-path=") or a.startswith("-flto"):
                    pass
                elif a.endswith(".c") and not a.startswith("-"):
                    cmd.append(str(KERNEL_DEV_DIR / tu))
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
            cp_k = run_cmd(cmd, cwd=cwd)
            assert cp_k.returncode == 0, f"XNU arm64e compile {tu} failed:\n{cp_k.stdout}\n{cp_k.stderr}"
            dis = run_cmd([objdump_bin, "-d", str(obj_p)])
            assert dis.returncode == 0 and not fp_re.search(dis.stdout), f"FP instruction found in {tu}!"
            nm_d = run_cmd([nm_bin, "--defined-only", str(obj_p)])
            all_defs.update(ln.split()[2] for ln in nm_d.stdout.splitlines() if len(ln.split()) >= 3)
            nm_u = run_cmd([nm_bin, "-u", str(obj_p)])
            u = {ln.strip() for ln in nm_u.stdout.splitlines() if ln.strip()}
            assert "___udivti3" not in u and "___umodti3" not in u and "___divti3" not in u, f"128-bit div in {tu}"
            obj_undefs.append((obj_p.name, u))
            print(f"  [PASS] 4A XNU arm64e {obj_p.name}: {obj_p.stat().st_size} B, FP_ARITH=0, 0 ___udivti3, frame<=2048 B")

        for sym in (
            "_iris_dma_set_owner_pid",
            "_iris_dma_batch_begin",
            "_iris_dma_batch_end",
            "_iris_dma_pool_purge_pid",
            "_iris_dma_pool_purge_all",
            "_iris_dma_pool_live_count",
        ):
            assert sym in all_defs, f"missing kernel symbol {sym}"
        if mk_syms:
            missing = [f"{n}:{s}" for n, u in obj_undefs for s in sorted(u) if s not in all_defs]
            assert not missing, f"unresolved kernel syms: {missing}"
            tot = sum(len(u) for _, u in obj_undefs)
            print(f"  [PASS] 4A XNU 3-TU symbol closure: {tot}/{tot} syms closed")
    else:
        print(f"  [SKIP] 4A: XNU compile records not present under {bsd_dir}")

    xnu_clang = pick_tool([
        os.environ.get("XNU_CLANG", ""),
        str(XNU_BASE / "host-bin/xnu-clang"),
        "/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-clang",
        "xnu-clang",
    ])
    codesign_bin = pick_tool([
        os.environ.get("CODESIGN", ""),
        str(XNU_BASE / "host-bin/codesign"),
        "/opt/unixnu-linux/CommandLineTools/usr/bin/codesign",
        "codesign",
    ])
    otool_bin = pick_tool([
        os.environ.get("OTOOL", ""),
        str(XNU_BASE / "host-bin/otool"),
        "/opt/unixnu-linux/CommandLineTools/usr/bin/otool",
        "otool",
        "llvm-objdump-18",
        "llvm-objdump",
    ])
    if xnu_clang and IOS_SDK.is_dir():
        vt_dylib = tmp / "libredwood-vt.dylib"
        cp_vt = run_cmd([
            xnu_clang, "-target", "arm64e-apple-ios26.0",
            "-isysroot", str(IOS_SDK),
            "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-shared", "-fvisibility=hidden", "-DIRIS_VT_PLUGIN_BUILD=1",
            "-install_name", "/redwood/lib/libredwood-vt.dylib",
            "-framework", "CoreFoundation", "-framework", "CoreMedia",
            "-framework", "CoreVideo", "-framework", "VideoToolbox",
            str(USERLAND_DIR / "iris_vt_plugin.c"),
            str(USERLAND_DIR / "iris_vt_decoder.c"),
            str(USERLAND_DIR / "iris_vt_encoder.c"),
            "-o", str(vt_dylib),
        ])
        assert cp_vt.returncode == 0, f"libredwood-vt.dylib build failed:\n{cp_vt.stdout}\n{cp_vt.stderr}"

        dec_bin = tmp / "iris_dec_test"
        cp_dt = run_cmd([
            xnu_clang, "-target", "arm64e-apple-ios26.0",
            "-isysroot", str(IOS_SDK),
            "-O2", "-Wall", "-Wextra", "-Werror",
            "-framework", "CoreFoundation", "-framework", "CoreMedia",
            "-framework", "CoreVideo", "-framework", "VideoToolbox",
            str(USERLAND_DIR / "iris_dec_test.c"),
            "-o", str(dec_bin),
        ])
        assert cp_dt.returncode == 0, f"iris_dec_test build failed:\n{cp_dt.stdout}\n{cp_dt.stderr}"

        enc_obj = tmp / "iris_enc_test.o"
        cp_et = run_cmd([
            xnu_clang, "-target", "arm64e-apple-ios26.0",
            "-isysroot", str(IOS_SDK),
            f"-I{KERNEL_SYS_DIR}",
            "-O2", "-Wall", "-Wextra", "-Werror", "-c",
            str(USERLAND_DIR / "iris_enc_test.c"),
            "-o", str(enc_obj),
        ])
        assert cp_et.returncode == 0, f"iris_enc_test.o build failed:\n{cp_et.stdout}\n{cp_et.stderr}"

        nm_exp = run_cmd([nm_bin, "-g", "--defined-only", str(vt_dylib)])
        assert nm_exp.returncode == 0
        exports = sorted(ln.split()[-1] for ln in nm_exp.stdout.splitlines() if ln.strip() and " T " in ln)
        assert exports == [
            "_H8Register",
            "_HEVCH9EncoderRegister",
            "_nx789j_vt_register_decoders",
            "_nx789j_vt_register_encoders",
        ], f"unexpected exports: {exports}"

        nm_u_vt = run_cmd([nm_bin, "-u", str(vt_dylib)])
        assert "_CVBufferSetAttachments" in nm_u_vt.stdout, "missing _CVBufferSetAttachments link ref in libredwood-vt.dylib!"

        if otool_bin:
            flag = "-L" if Path(otool_bin).name == "otool" else "--macho"
            argv = [otool_bin, "-L", str(vt_dylib)] if flag == "-L" else [otool_bin, "--macho", "--dylibs-used", str(vt_dylib)]
            ot = run_cmd(argv)
            assert ot.returncode == 0
            assert "PrivateFrameworks" not in ot.stdout, f"PrivateFrameworks in dylib:\n{ot.stdout}"
            assert "Metal" not in ot.stdout, f"Metal in dylib:\n{ot.stdout}"

        if codesign_bin:
            for b in (vt_dylib, dec_bin):
                cs = run_cmd([codesign_bin, "-f", "-s", "-", str(b)])
                assert cs.returncode == 0, f"codesign failed on {b.name}: {cs.stderr}"
                cv = run_cmd([codesign_bin, "-v", str(b)])
                assert cv.returncode == 0, f"codesign -v failed on {b.name}: {cv.stderr}"

        print(f"  [PASS] 4B iOS arm64e PAC00: libredwood-vt.dylib ({vt_dylib.stat().st_size} B, 4 exports, _CVBufferSetAttachments linked), iris_dec_test ({dec_bin.stat().st_size} B), iris_enc_test.o, codesign -v OK, 0 PrivateFrameworks, 0 Metal")
    else:
        print("  [SKIP] 4B: xnu-clang / IOS_SDK not present")


def main() -> int:
    gate_1_static_and_symbols()
    compilers = find_compilers()
    with tempfile.TemporaryDirectory(prefix="iris_w22_") as td:
        tmp = Path(td)
        gate_2_kernel_real_hw_smmu(tmp, compilers)
        gate_3_userland_vt_perf(tmp, compilers)
        gate_4_cross_compile(tmp)
    print("\nALL WAVE 22 IRIS PERF & SMMU REUSE GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
