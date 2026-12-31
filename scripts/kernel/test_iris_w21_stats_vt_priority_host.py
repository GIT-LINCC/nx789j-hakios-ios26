#!/usr/bin/env python3
"""Wave 21 host ASan+LSan+UBSan, 4T TSan & arm64e cross-compile gate for SM8750 Iris VPU v3.5:
  1. Static hygiene, dual sysctl contract (`hw.nx789j_iris_diag` intact + new read-only
     `hw.nx789j_iris_stats`), RPMh non-regression (`0 "MM0"`, `0 SVS/OFF`), `len(FIXTURES) == 9`,
     and exact 23G90 VideoToolbox.tbd symbol verification (zero non-existent symbols).
  2. Kernel `nx789j_iris.c` + `nx789j_iris_hfi.c` + `nx789j_iris_enc.inc` (clang + gcc,
     ASan+LSan+UBSan & 4T TSan):
       - Clean 4K 10-bit P010 encode+decode lifecycle -> `iris_format_stats()` reports
         `p010_sess/p010_enc/p010_dec` > 0 and `faults=0 hangs=0 timeouts=0 oob_drops=0
         smmu_tlb_fails=0 dma_live=0 rpmh_active=0 mc0_kbps=0 last_err=0`.
       - Injected OOB buffer return, `HFI_INFO_DATA_CORRUPT`, session error, system error
         (`iris_protocol_fault`), and `ETIMEDOUT` increment exact fault telemetry counters.
       - 4T TSan concurrent `iris_format_stats()` + `iris_format_diag()` + session open/close.
  3. Userland `iris_vt_encoder.c` & `iris_vt_decoder.c` (clang + gcc, ASan+LSan+UBSan & 4T TSan):
       - Full 23G90 priority/list registration keys (`Rating=500`, `PerformanceRating=500`,
         `QualityRating=100`, `InstanceLimit=4`, `IsHardwareAccelerated=true`,
         `SupportsTiledCompression=false` / `SupportsTiledDecompression=false`,
         `SupportsFrameReordering=false`, `SupportsMultiPass=false`, `SupportedProfileArray`).
       - `iris_vt_enc_start_session()` `encoder_specification` filtering (`EnableHardware=false`,
         `TiledCompression=true`, explicit VCPHEVC `EncoderID` -> `kVTCouldNotFindVideoEncoderErr`;
         `NULL` / Iris `EncoderID` / `RequireHardware=true` -> `noErr`).
       - `OPEN_SESSION` `EBUSY` -> `kVTVideoEncoderNotAvailableNowErr` /
         `kVTVideoDecoderNotAvailableNowErr` with zero fd/CF leaks; `ENOMEM` -> `memFullErr`.
       - Token-boundary `iris_enc=0` / `iris_hw=0` kill-switch matcher.
       - 4T TSan concurrent start_session / prepare / decode / invalidate / finalize.
  4. C->Python `verify_iris_video_e2e.py` (`9/9` fixtures, `--require-stats` pos & 5x neg fault
     injection, mock `hot.py --live --require-stats`) + XNU-12377 `arm64e` 3-TU strict compile
     (`FP_ARITH=0`, `0 ___udivti3`, `frame<=2048 B`, 100% symbol closure) + iOS `arm64e PAC00`
     `libredwood-vt.dylib`, `iris_dec_test`, and `iris_enc_test` (`codesign -v`, `0 PrivateFrameworks`).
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
VERIFY_SCRIPT = REPO_ROOT / "scripts/kernel/verify_iris_video_e2e.py"

XNU_BASE = Path(os.environ.get("HAKIOS_XNU_BASE", "/root/hakios-nx789j"))
XNU_ROOT = Path(os.environ.get("XNU_ROOT", str(XNU_BASE / "xnu-12377")))
XNU_OBJ = Path(os.environ.get("XNU_OBJ", str(XNU_ROOT / "BUILD/obj/DEVELOPMENT_ARM64_BCM2837")))
IOS_SDK = Path(os.environ.get("IOS_SDK", str(XNU_BASE / "sdk/iPhoneOS.sdk")))


def run_cmd(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
    cwd: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        input=stdin_text,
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
    print("[Gate 1] Static hygiene, hw.nx789j_iris_stats contract & 23G90 VideoToolbox.tbd symbols ...")
    files = [
        KERNEL_DEV_DIR / "nx789j_iris_private.h",
        KERNEL_DEV_DIR / "nx789j_iris.c",
        KERNEL_DEV_DIR / "nx789j_iris_hw.c",
        KERNEL_DEV_DIR / "nx789j_iris_hfi.c",
        KERNEL_DEV_DIR / "nx789j_iris_enc.inc",
        USERLAND_DIR / "iris_vt_encoder.c",
        USERLAND_DIR / "iris_vt_decoder.c",
        USERLAND_DIR / "iris_vt_plugin.c",
        USERLAND_DIR / "iris_dec_test.c",
        USERLAND_DIR / "iris_enc_test.c",
        VERIFY_SCRIPT,
        Path(__file__).resolve(),
    ]
    stale_tok = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p.name}"
        assert stale_tok not in raw.lower(), f"stale token in {p.name}"

    iris_c = (KERNEL_DEV_DIR / "nx789j_iris.c").read_text(encoding="utf-8")
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_iris_diag, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED," in iris_c
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_iris_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED," in iris_c
    assert "iris_format_stats(" in iris_c

    hw_c = (KERNEL_DEV_DIR / "nx789j_iris_hw.c").read_text(encoding="utf-8")
    assert '"MM0"' not in hw_c, 'shared "MM0" must never be touched by Iris'
    assert "HAKIOS_RPMPD_LEVEL_SVS" not in hw_c
    assert "HAKIOS_RPMPD_LEVEL_OFF" not in hw_c
    assert '"MM1", 0u, 1u, false' in hw_c
    assert "IRIS_BCM_MC0_BUSWIDTH   4u" in hw_c
    assert "g_iris.smmu_l3_batches++" in hw_c
    assert "g_iris.smmu_pages_mapped += n;" in hw_c
    assert "g_iris.smmu_tlb_syncs++" in hw_c
    assert "g_iris.smmu_tlb_fails++" in hw_c

    enc_c = (USERLAND_DIR / "iris_vt_encoder.c").read_text(encoding="utf-8")
    dec_c = (USERLAND_DIR / "iris_vt_decoder.c").read_text(encoding="utf-8")
    for p_name, src in (
        ("iris_vt_encoder.c", enc_c),
        ("iris_vt_decoder.c", dec_c),
        ("iris_vt_plugin.c", (USERLAND_DIR / "iris_vt_plugin.c").read_text(encoding="utf-8")),
        ("iris_dec_test.c", (USERLAND_DIR / "iris_dec_test.c").read_text(encoding="utf-8")),
        ("iris_enc_test.c", (USERLAND_DIR / "iris_enc_test.c").read_text(encoding="utf-8")),
    ):
        assert "PrivateFrameworks" not in src, f"PrivateFrameworks forbidden in {p_name}"

    # Verify non-existent 23G90 decoder symbols are completely gone
    assert "kVTVideoDecoderList_DecoderName" not in dec_c
    assert "kVTVideoDecoderList_DisplayName" not in dec_c
    for sym in (
        "kVTVideoDecoderList_CodecName",
        "kVTVideoDecoderList_PerformanceRating",
        "kVTVideoDecoderList_InstanceLimit",
        "kVTVideoDecoder_IsParavirtualizationAware",
        "kVTVideoDecoder_SupportsTiledDecompression",
        "kVTVideoDecoderInfo_SupportedProfileArray",
        "kVTVideoDecoderNotAvailableNowErr",
    ):
        assert sym in dec_c, f"missing 23G90 decoder symbol {sym}"

    for sym in (
        "kVTVideoEncoderList_DisplayName",
        "kVTVideoEncoderList_CodecName",
        "kVTVideoEncoderList_PerformanceRating",
        "kVTVideoEncoderList_QualityRating",
        "kVTVideoEncoder_InstanceLimit",
        "kVTVideoEncoderList_InstanceLimit",
        "kVTVideoEncoderList_SupportsFrameReordering",
        "kVTVideoEncoder_SupportsMultiPass",
        "kVTVideoEncoderList_SupportsMultiPass",
        "kVTVideoEncoder_SupportsTiledCompression",
        "kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder",
        "kVTVideoEncoderSpecification_EncoderID",
        "kVTVideoEncoderSpecification_TiledCompression",
        "kVTVideoEncoderNotAvailableNowErr",
    ):
        assert sym in enc_c, f"missing 23G90 encoder symbol {sym}"

    # Cross-check EVERY dlsym-resolved VT symbol string against real 23G90 VideoToolbox.tbd when available
    vt_tbd = IOS_SDK / "System/Library/Frameworks/VideoToolbox.framework/VideoToolbox.tbd"
    if vt_tbd.is_file():
        tbd_text = vt_tbd.read_text(encoding="utf-8", errors="replace")
        enc_syms = set(re.findall(r'IRIS_ENC_RESOLVE_SYM\("([^"]+)"\)', enc_c))
        enc_syms.update(re.findall(r'dlsym\(vt,\s*"([^"]+)"\)', enc_c))
        dec_syms = set(re.findall(r'IRIS_DEC_RESOLVE_SYM\("([^"]+)"\)', dec_c))
        assert len(enc_syms) >= 19, f"unexpected encoder sym count: {len(enc_syms)}"
        assert len(dec_syms) >= 9, f"unexpected decoder sym count: {len(dec_syms)}"
        for sym in sorted(enc_syms | dec_syms):
            assert f"_{sym}" in tbd_text, f"symbol {sym} not exported in 23G90 VideoToolbox.tbd!"
        print(f"  [PASS] 23G90 VideoToolbox.tbd verified {len(enc_syms)} enc + {len(dec_syms)} dec symbols (0 missing)")

    v_src = VERIFY_SCRIPT.read_text(encoding="utf-8")
    assert '"hw.nx789j_iris_stats"' in v_src
    assert '"hw.nx789j_iris_diag"' in v_src
    print("  [PASS] Gate 1: pure LF, dual sysctl, 0 PrivateFrameworks, 0 MM0/SVS/OFF, real 23G90 symbols")


KERNEL_STATS_TEST_C = r'''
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

#undef iris_say
#define iris_say(...) do { if (0) printf(__VA_ARGS__); } while (0)

static pthread_mutex_t g_host_iris_mtx = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_mock_us = 1000;
static uint32_t g_mock_mmio[0x100000 / 4];
static uint32_t g_mock_dma_live = 0;

static void iris_lock_acquire(void) { pthread_mutex_lock(&g_host_iris_mtx); }
static void iris_lock_release(void) { pthread_mutex_unlock(&g_host_iris_mtx); }
static int iris_caller_pid(struct proc *p) { return p ? p->pid : 100; }
static bool iris_pid_alive(int pid) { return pid > 0; }

uint64_t iris_now_us(void) { return __atomic_add_fetch(&g_mock_us, 100u, __ATOMIC_RELAXED); }
void iris_sleep_us(uint32_t us) { (void)__atomic_add_fetch(&g_mock_us, us, __ATOMIC_RELAXED); }
void iris_cache_clean_inval(const void *addr, size_t len) { (void)addr; (void)len; }

bool iris_dma_alloc_map(struct iris_dma_buf *buf, uint32_t iova, uint32_t size, bool cached) {
	(void)cached;
	if (iova == 0 || size == 0) return false;
	uint32_t aligned = (size + PAGE_MASK) & ~PAGE_MASK;
	void *p = calloc(1, aligned);
	if (!p) return false;
	buf->kva = (vm_offset_t)p;
	buf->iova = iova;
	buf->size = aligned;
	uint32_t pages = aligned >> 12;
	uint32_t batches = (pages + 511u) / 512u;
	g_iris.smmu_l3_batches += batches;
	g_iris.smmu_pages_mapped += pages;
	g_iris.smmu_tlb_syncs++;
	if (g_iris.table_count + batches <= IRIS_SMMU_MAX_TABLES) {
		g_iris.table_count += batches;
	}
	g_mock_dma_live++;
	return true;
}

bool iris_dma_free_unmap(struct iris_dma_buf *buf) {
	if (!buf || buf->kva == 0 || buf->size == 0) return true;
	uint32_t pages = buf->size >> 12;
	uint32_t batches = (pages + 511u) / 512u;
	g_iris.smmu_l3_batches += batches;
	g_iris.smmu_tlb_syncs++;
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
	(void)iris_hw_probe_firmware();
	g_iris.hw_ready = true;
	g_iris.rpmh_voted = true;
	return true;
}

void iris_hw_set_rpmh_active(bool active) {
	if (!active) {
		if (g_iris.rpmh_active) g_iris.rpmh_drops++;
		g_iris.rpmh_active = false;
		g_iris.mc0_bw_kbps = 0u;
	} else {
		g_iris.rpmh_active = true;
		g_iris.mc0_bw_kbps = g_iris.target_mc0_bw_kbps ?
		    g_iris.target_mc0_bw_kbps : (uint32_t)IRIS_BCM_MC0_BW_STD_KBPS;
	}
}

static bool g_mock_vpu_auto = false;
static bool g_mock_dec_10bit = false;
static bool g_mock_dec_corrupt = false;
static bool g_mock_dec_psc_sent = false;
static uint32_t g_mock_enc_bs_next = 0;
static uint32_t g_mock_dec_raw_next = 0;

static void mock_vpu_on_doorbell(void);

uint32_t iris_host_mmio_r32(vm_offset_t base, uint32_t off) {
	(void)base;
	return off < sizeof(g_mock_mmio) ? g_mock_mmio[off / 4u] : 0u;
}
void iris_host_mmio_w32(vm_offset_t base, uint32_t off, uint32_t val) {
	(void)base;
	if (off < sizeof(g_mock_mmio)) g_mock_mmio[off / 4u] = val;
	if (g_mock_vpu_auto && off == VPU_HOST2XTENSA_INTR && val != 0u) {
		mock_vpu_on_doorbell();
	}
}

#include "nx789j_iris.c"
#include "nx789j_iris_hfi.c"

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

static void mock_vpu_on_doorbell(void) {
	static const uint8_t k_hevc_idr[] = { 0,0,0,1, 0x26,0x01, 0xaa,0xbb,0xcc,0xdd };
	struct hfi_queue_header *qh = iris_qhdr(0u);
	uint32_t *ring = iris_qring(IRIS_HFI_CMDQ_OFF);
	uint8_t buf[2048];

	while (qh->read_idx != qh->write_idx) {
		uint32_t rd = qh->read_idx;
		uint32_t bytes = ring[rd];
		uint32_t dw = iris_align(bytes, 4u) / 4u;
		assert(dw * 4u <= sizeof(buf));
		uint32_t *out = (uint32_t *)buf;
		for (uint32_t i = 0; i < dw; i++) out[i] = ring[(rd + i) % IRIS_HFI_Q_DWORDS];
		qh->read_idx = (rd + dw) % IRIS_HFI_Q_DWORDS;

		const struct hfi_header *hdr = (const struct hfi_header *)buf;
		struct iris_session *s = iris_wire_session(hdr->session_id);
		uint32_t off = sizeof(*hdr);
		while (off < dw * 4u) {
			const struct hfi_packet *p = (const struct hfi_packet *)(buf + off);
			uint32_t sh = g_iris.next_header_id, sp = g_iris.next_packet_id;
			if (s != NULL && (p->type == HFI_CMD_STOP || p->type == HFI_CMD_CLOSE || p->type == HFI_CMD_RESUME)) {
				struct iris_pkt_buf rb;
				pkt_begin(&rb, s->wire_session_id);
				pkt_add(&rb, p->type, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_NONE, p->port, NULL, 0);
				struct hfi_packet *rp = (struct hfi_packet *)(rb.bytes + sizeof(struct hfi_header));
				rp->packet_id = p->packet_id;
				mock_msgq_push(&rb);
			} else if (s != NULL && p->type == HFI_CMD_BUFFER &&
			    p->payload_info == HFI_PAYLOAD_STRUCTURE &&
			    p->size - sizeof(*p) >= sizeof(struct hfi_buffer)) {
				const struct hfi_buffer *in_hb = (const struct hfi_buffer *)((const uint8_t *)p + sizeof(*p));
				if (s->domain == IRIS_DOMAIN_ENCODER && p->port == HFI_PORT_RAW &&
				    in_hb->type == HFI_BUFFER_RAW) {
					uint32_t bs_idx = (g_mock_enc_bs_next++) % s->bs_count;
					memcpy((void *)s->enc_bs[bs_idx].kva, k_hevc_idr, sizeof(k_hevc_idr));
					struct iris_pkt_buf rb;
					pkt_begin(&rb, s->wire_session_id);
					struct hfi_buffer hraw = *in_hb;
					hraw.data_size = 0;
					pkt_add(&rb, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE,
					    HFI_PORT_RAW, &hraw, sizeof(hraw));
					pkt_add_u32(&rb, HFI_PROP_PICTURE_TYPE, 0u, HFI_PAYLOAD_U32,
					    HFI_PORT_BITSTREAM, HFI_GEN2_PICTURE_IDR);
					struct hfi_buffer hbs;
					memset(&hbs, 0, sizeof(hbs));
					hbs.type = HFI_BUFFER_BITSTREAM;
					hbs.index = bs_idx;
					hbs.base_address = s->enc_bs[bs_idx].iova;
					hbs.buffer_size = s->enc_bs[bs_idx].size;
					hbs.data_size = sizeof(k_hevc_idr);
					hbs.timestamp = in_hb->timestamp;
					pkt_add(&rb, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE,
					    HFI_PORT_BITSTREAM, &hbs, sizeof(hbs));
					mock_msgq_push(&rb);
				} else if (s->domain == IRIS_DOMAIN_DECODER && p->port == HFI_PORT_BITSTREAM &&
				    in_hb->type == HFI_BUFFER_BITSTREAM) {
					if (!g_mock_dec_psc_sent) {
						g_mock_dec_psc_sent = true;
						struct iris_pkt_buf pb;
						pkt_begin(&pb, s->wire_session_id);
						pkt_add(&pb, HFI_CMD_SETTINGS_CHANGE, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_NONE,
						    HFI_PORT_BITSTREAM, NULL, 0);
						pkt_add_u32(&pb, HFI_PROP_BITSTREAM_RESOLUTION, 0u, HFI_PAYLOAD_32_PACKED,
						    HFI_PORT_BITSTREAM, (s->width << 16) | s->height);
						uint32_t crop[2] = { 0u, 0u };
						pkt_add(&pb, HFI_PROP_CROP_OFFSETS, 0u, HFI_PAYLOAD_64_PACKED,
						    HFI_PORT_BITSTREAM, crop, sizeof(crop));
						pkt_add_u32(&pb, HFI_PROP_LUMA_CHROMA_BIT_DEPTH, 0u, HFI_PAYLOAD_U32,
						    HFI_PORT_BITSTREAM, g_mock_dec_10bit ? HFI_BIT_DEPTH_10 : HFI_BIT_DEPTH_8);
						pkt_add_u32(&pb, HFI_PROP_BUFFER_FW_MIN_OUTPUT_COUNT, 0u, HFI_PAYLOAD_U32,
						    HFI_PORT_BITSTREAM, 4u);
						mock_msgq_push(&pb);
					}
					uint32_t ridx = (g_mock_dec_raw_next++) % 4u;
					uint32_t y_stride = g_mock_dec_10bit ? iris_align(s->width * 2u, 256u) : iris_align(s->width, 128u);
					uint32_t y_scan = iris_align(s->height, 32u);
					uint32_t uv_scan = iris_align(s->height / 2u, 16u);
					uint32_t raw_sz = iris_align(y_stride * y_scan + y_stride * uv_scan, (uint32_t)PAGE_SIZE);
					struct iris_pkt_buf rb;
					pkt_begin(&rb, s->wire_session_id);
					struct hfi_buffer hbs = *in_hb;
					hbs.data_size = 0;
					pkt_add(&rb, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE,
					    HFI_PORT_BITSTREAM, &hbs, sizeof(hbs));
					if (g_mock_dec_corrupt) {
						pkt_add(&rb, HFI_INFO_DATA_CORRUPT, HFI_FW_FLAGS_INFORMATION, HFI_PAYLOAD_NONE,
						    HFI_PORT_RAW, NULL, 0);
					}
					struct hfi_buffer hraw;
					memset(&hraw, 0, sizeof(hraw));
					hraw.type = HFI_BUFFER_RAW;
					hraw.index = ridx;
					hraw.base_address = IRIS_IOVA_RAW_BASE +
					    (s->session_id - 1u) * IRIS_IOVA_RAW_SESSION_STRIDE + ridx * raw_sz;
					hraw.buffer_size = raw_sz;
					hraw.data_size = g_mock_dec_corrupt ? 0u : raw_sz;
					hraw.timestamp = in_hb->timestamp;
					pkt_add(&rb, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE,
					    HFI_PORT_RAW, &hraw, sizeof(hraw));
					mock_msgq_push(&rb);
				}
			}
			g_iris.next_header_id = sh;
			g_iris.next_packet_id = sp;
			off += p->size;
		}
	}
}

static void mock_vpu_reset(void) {
	if (g_iris.uc_region.kva) free((void *)g_iris.uc_region.kva);
	if (g_iris.sfr_region.kva) free((void *)g_iris.sfr_region.kva);
	memset(&g_iris, 0, sizeof(g_iris));
	memset(g_mock_mmio, 0, sizeof(g_mock_mmio));
	g_mock_dma_live = 0;
	g_mock_vpu_auto = true;
	g_mock_dec_10bit = false;
	g_mock_dec_corrupt = false;
	g_mock_dec_psc_sent = false;
	g_mock_enc_bs_next = 0;
	g_mock_dec_raw_next = 0;

	g_iris.mmio = (vm_offset_t)g_mock_mmio;
	g_iris.uc_region.kva = (vm_offset_t)calloc(1, IRIS_IOVA_UC_SIZE);
	g_iris.uc_region.iova = IRIS_IOVA_UC_BASE;
	g_iris.uc_region.size = IRIS_IOVA_UC_SIZE;
	g_iris.sfr_region.kva = (vm_offset_t)calloc(1, IRIS_IOVA_SFR_SIZE);
	g_iris.sfr_region.iova = IRIS_IOVA_SFR_BASE;
	g_iris.sfr_region.size = IRIS_IOVA_SFR_SIZE;
	g_iris.fw_checked = true;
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

static void test_clean_p010_stats(void) {
	mock_vpu_reset();
	struct proc p = { .pid = 201 };

	/* 1. 4K 10-bit P010 HEVC encode (2 frames) */
	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.codec_type = IRIS_CODEC_HEVC;
	sp.width = 3840u;
	sp.height = 2160u;
	sp.domain = IRIS_DOMAIN_ENCODER;
	sp.fps = 60u;
	sp.profile = IRIS_HEVC_PROFILE_MAIN10;
	sp.color_full_range = IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_HLG, 1u);
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0);
	assert(sp.session_id == 1u);

	size_t y_stride = 3840u * 2u;
	uint8_t *y = calloc(1, y_stride * 2160u);
	uint8_t *uv = calloc(1, y_stride * 1080u);
	uint8_t *out = calloc(1, 65536u);
	assert(y && uv && out);

	for (uint32_t f = 0; f < 2u; f++) {
		struct iris_encode_frame ef;
		memset(&ef, 0, sizeof(ef));
		ef.session_id = sp.session_id;
		ef.in_user_y = (uint64_t)(uintptr_t)y;
		ef.in_user_uv = (uint64_t)(uintptr_t)uv;
		ef.in_y_stride = (uint32_t)y_stride;
		ef.in_uv_stride = (uint32_t)y_stride;
		ef.in_tag = f + 1u;
		ef.out_user_addr = (uint64_t)(uintptr_t)out;
		ef.out_capacity = 65536u;
		assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ef, 0, &p) == 0);
		assert((ef.flags & IRIS_ENC_OUT_ENCODED) != 0 && ef.out_len > 0);
	}
	uint32_t esid = sp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&esid, 0, &p) == 0);

	/* 2. 1080p 10-bit P010 HEVC decode (2 frames) */
	g_mock_dec_10bit = true;
	g_mock_dec_corrupt = false;
	g_mock_dec_psc_sent = false;
	g_mock_dec_raw_next = 0;
	struct iris_session_params dsp;
	memset(&dsp, 0, sizeof(dsp));
	dsp.codec_type = IRIS_CODEC_HEVC;
	dsp.width = 1920u;
	dsp.height = 1080u;
	dsp.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, &p) == 0);

	uint8_t bs_in[64] = { 0,0,0,1, 0x26,0x01, 0x11,0x22 };
	for (uint32_t f = 0; f < 2u; f++) {
		struct iris_decode_frame df;
		memset(&df, 0, sizeof(df));
		df.session_id = dsp.session_id;
		df.input_user_addr = (uint64_t)(uintptr_t)bs_in;
		df.input_len = sizeof(bs_in);
		df.in_tag = 100u + f;
		df.out_user_y = (uint64_t)(uintptr_t)y;
		df.out_user_uv = (uint64_t)(uintptr_t)uv;
		df.out_stride = 1920u * 2u;
		assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p) == 0);
		assert((df.flags & IRIS_FRAME_DECODED) != 0);
	}
	uint32_t dsid = dsp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&dsid, 0, &p) == 0);

	free(y); free(uv); free(out);

	char stats[512];
	size_t n = iris_format_stats(stats, sizeof(stats));
	assert(n > 60 && n < sizeof(stats));
	assert(g_iris.p010_sessions_opened == 2u);
	assert(g_iris.p010_enc_frames_total == 2u);
	assert(g_iris.p010_dec_frames_total == 2u);
	assert(g_iris.fault_count == 0u);
	assert(g_iris.hang_count == 0u);
	assert(g_iris.timeout_count == 0u);
	assert(g_iris.oob_drop_count == 0u);
	assert(g_iris.corrupt_frame_count == 0u);
	assert(g_iris.smmu_l3_batches > 0u);
	assert(g_iris.smmu_pages_mapped > 0u);
	assert(g_iris.smmu_tlb_syncs > 0u);
	assert(g_iris.smmu_tlb_fails == 0u);
	assert(g_mock_dma_live == 0u);
	assert(strstr(stats, "p010_sess=2") != NULL);
	assert(strstr(stats, "p010_enc=2") != NULL);
	assert(strstr(stats, "p010_dec=2") != NULL);
	assert(strstr(stats, "faults=0 hangs=0 timeouts=0 oob_drops=0 corrupt_frames=0") != NULL);
	assert(strstr(stats, "smmu_tlb_fails=0 dma_live=0 rpmh_active=0 mc0_kbps=0") != NULL);
	printf("C2PY_W21_STATS_CLEAN: %s\n", stats);
}

static void test_fault_counters(void) {
	mock_vpu_reset();
	g_mock_dec_10bit = false;
	g_mock_dec_corrupt = true;
	struct proc p = { .pid = 202 };

	struct iris_session_params dsp;
	memset(&dsp, 0, sizeof(dsp));
	dsp.codec_type = IRIS_CODEC_HEVC;
	dsp.width = 1280u;
	dsp.height = 720u;
	dsp.domain = IRIS_DOMAIN_DECODER;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, &p) == 0);
	struct iris_session *ds = &g_iris.sessions[dsp.session_id - 1u];

	/* 1. Corrupt frame return */
	uint8_t bs_in[32] = { 0,0,0,1, 0x26,0x01 };
	uint8_t *y = calloc(1, 1280u * 720u);
	uint8_t *uv = calloc(1, 1280u * 360u);
	struct iris_decode_frame df;
	memset(&df, 0, sizeof(df));
	df.session_id = dsp.session_id;
	df.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	df.input_len = sizeof(bs_in);
	df.in_tag = 1u;
	df.out_user_y = (uint64_t)(uintptr_t)y;
	df.out_user_uv = (uint64_t)(uintptr_t)uv;
	df.out_stride = 1280u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p) == 0);
	assert((df.flags & IRIS_FRAME_CORRUPT) != 0);
	assert(g_iris.corrupt_frame_count == 1u);

	/* 2. OOB buffer return (spoofed base_address) */
	struct iris_pkt_buf b;
	pkt_begin(&b, ds->wire_session_id);
	struct hfi_buffer bad_hb;
	memset(&bad_hb, 0, sizeof(bad_hb));
	bad_hb.type = HFI_BUFFER_RAW;
	bad_hb.index = 1u;
	bad_hb.base_address = 0xdeadbeefULL;
	bad_hb.buffer_size = ds->raw[1].size;
	pkt_add(&b, HFI_CMD_BUFFER, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_STRUCTURE, HFI_PORT_RAW, &bad_hb, sizeof(bad_hb));
	assert(iris_dispatch_message(b.bytes, b.used, ds, NULL) == EIO);
	assert(g_iris.oob_drop_count == 1u);
	ds->error = 0;

	/* 3. Session error */
	pkt_begin(&b, ds->wire_session_id);
	pkt_add(&b, HFI_SESSION_ERROR_BEGIN + 1u, HFI_FW_FLAGS_SESSION_ERROR, HFI_PAYLOAD_NONE, HFI_PORT_NONE, NULL, 0);
	assert(iris_dispatch_message(b.bytes, b.used, ds, NULL) == EIO);
	assert(g_iris.fault_count == 1u);
	ds->error = 0;

	/* 4. Wait reply timeout */
	assert(iris_wait_reply(ds, HFI_CMD_STOP, 9999u, HFI_PORT_RAW, 1u) == ETIMEDOUT);
	assert(g_iris.timeout_count == 1u);

	/* 5. System error -> protocol_fault -> faults++ and hangs++ and rpmh_active=0 */
	pkt_begin(&b, ds->wire_session_id);
	pkt_add(&b, HFI_SYSTEM_ERROR_BEGIN + 3u, HFI_FW_FLAGS_SYSTEM_ERROR, HFI_PAYLOAD_NONE, HFI_PORT_NONE, NULL, 0);
	assert(iris_dispatch_message(b.bytes, b.used, ds, NULL) == EIO);
	assert(g_iris.fault_count == 2u);
	assert(g_iris.hang_count == 1u);
	assert(!g_iris.hw_ready && !g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u);

	/* Clean up allocated mock DMA buffers */
	g_iris.hw_ready = true;
	ds->opened = false;
	assert(iris_hfi_session_close(ds) == 0);
	memset(ds, 0, sizeof(*ds));
	free(y); free(uv);
	assert(g_mock_dma_live == 0u);
}

#ifdef W21_TSAN_STRESS
static volatile int g_tsan_stop = 0;

static void *tsan_reader_fn(void *arg) {
	(void)arg;
	char buf[512];
	while (!__atomic_load_n(&g_tsan_stop, __ATOMIC_ACQUIRE)) {
		size_t n1 = iris_format_stats(buf, sizeof(buf));
		assert(n1 > 40);
		size_t n2 = iris_format_diag(buf, sizeof(buf));
		assert(n2 > 40);
	}
	return NULL;
}

static void *tsan_worker_fn(void *arg) {
	int wid = *(int *)arg;
	struct proc p = { .pid = 300 + wid };
	for (int it = 0; it < 20; it++) {
		struct iris_session_params sp;
		memset(&sp, 0, sizeof(sp));
		sp.codec_type = IRIS_CODEC_HEVC;
		sp.width = 1280u;
		sp.height = 720u;
		sp.domain = IRIS_DOMAIN_ENCODER;
		sp.fps = 30u;
		sp.profile = IRIS_HEVC_PROFILE_MAIN10;
		sp.color_full_range = IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_HLG, 1u);
		if (iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0) {
			uint32_t sid = sp.session_id;
			assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p) == 0);
		}
	}
	return NULL;
}

static void test_tsan_4t(void) {
	mock_vpu_reset();
	__atomic_store_n(&g_tsan_stop, 0, __ATOMIC_RELEASE);
	pthread_t r[2], w[2];
	int wids[2] = { 1, 2 };
	pthread_create(&r[0], NULL, tsan_reader_fn, NULL);
	pthread_create(&r[1], NULL, tsan_reader_fn, NULL);
	pthread_create(&w[0], NULL, tsan_worker_fn, &wids[0]);
	pthread_create(&w[1], NULL, tsan_worker_fn, &wids[1]);
	pthread_join(w[0], NULL);
	pthread_join(w[1], NULL);
	__atomic_store_n(&g_tsan_stop, 1, __ATOMIC_RELEASE);
	pthread_join(r[0], NULL);
	pthread_join(r[1], NULL);
	assert(g_mock_dma_live == 0u);
	assert(!g_iris.rpmh_active && g_iris.mc0_bw_kbps == 0u);
}
#endif

int main(void) {
	test_clean_p010_stats();
	test_fault_counters();
#ifdef W21_TSAN_STRESS
	test_tsan_4t();
#endif
	if (g_iris.uc_region.kva) free((void *)g_iris.uc_region.kva);
	if (g_iris.sfr_region.kva) free((void *)g_iris.sfr_region.kva);
	printf("KERNEL_W21_STATS_OK\n");
	return 0;
}
'''

USERLAND_ENC_W21_TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
#define IRIS_VT_HOST_TEST 1
#define IRIS_VT_ENC_LIFECYCLE_HOST_TEST 1
#define IRIS_VT_ENC_W17_HOST_TEST 1
#define IRIS_VT_ENC_W21_HOST_TEST 1

#include <assert.h>
#include <errno.h>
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
typedef uint32_t VTEncodeInfoFlags;
typedef long CFIndex;
typedef uint64_t CFTypeID;
typedef uint64_t CFHashCode;
typedef uint8_t Boolean;

#define noErr 0
#define kCMBlockBufferNoErr 0
#define kCVReturnSuccess 0
#define kCFNotFound (-1)
#define kCVPixelBufferLock_ReadOnly 1
#define kVTEncodeInfo_Asynchronous 1u
#define kVTEncodeInfo_FrameDropped 2u
#define kCFStringEncodingUTF8 0x08000100u

#define kCMVideoCodecType_H264 0x61766331u
#define kCMVideoCodecType_HEVC 0x68766331u
#define kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange  0x34323076u
#define kCVPixelFormatType_420YpCbCr8BiPlanarFullRange   0x34323066u
#define kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange 0x78343230u
#define kCVPixelFormatType_420YpCbCr10BiPlanarFullRange  0x78663230u

enum {
	MOCK_CF_STRING = 1, MOCK_CF_BOOLEAN = 2, MOCK_CF_NUMBER = 3, MOCK_CF_DATA = 4,
	MOCK_CF_DICT = 5, MOCK_CF_ARRAY = 6, MOCK_CF_FMTDESC = 7, MOCK_CF_BLOCKBUF = 8,
	MOCK_CF_SAMPLEBUF = 9, MOCK_CF_ENCODER = 10, MOCK_CF_PIXELBUF = 11,
};

struct mock_cf_hdr { CFTypeID tid; int refcnt; bool immortal; };
typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
#define kCFAllocatorDefault ((CFAllocatorRef)0)

struct mock_cf_string { struct mock_cf_hdr hdr; char *s; };
typedef const struct mock_cf_string *CFStringRef;
struct mock_cf_bool { struct mock_cf_hdr hdr; bool v; };
typedef const struct mock_cf_bool *CFBooleanRef;
struct mock_cf_num { struct mock_cf_hdr hdr; double d; int64_t i64; };
typedef const struct mock_cf_num *CFNumberRef;
enum { kCFNumberSInt32Type = 3, kCFNumberDoubleType = 13 };
struct mock_cf_data { struct mock_cf_hdr hdr; uint8_t *bytes; size_t len; };
typedef const struct mock_cf_data *CFDataRef;
struct mock_dict_kv { CFTypeRef k; CFTypeRef v; };
struct mock_cf_dict { struct mock_cf_hdr hdr; struct mock_dict_kv kv[48]; size_t n; };
typedef const struct mock_cf_dict *CFDictionaryRef;
typedef struct mock_cf_dict *CFMutableDictionaryRef;
typedef struct { int32_t width; int32_t height; } CMVideoDimensions;
struct mock_cf_array { struct mock_cf_hdr hdr; CFTypeRef items[16]; size_t n; };
typedef const struct mock_cf_array *CFArrayRef;
typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } CMTime;
static const CMTime kCMTimeInvalid = { 0, 0, 0, 0 };
typedef struct { CMTime duration; CMTime presentationTimeStamp; CMTime decodeTimeStamp; } CMSampleTimingInfo;
struct mock_cf_fmtdesc { struct mock_cf_hdr hdr; CMVideoCodecType codec; int32_t w; int32_t h; CFDictionaryRef ext; };
typedef const struct mock_cf_fmtdesc *CMFormatDescriptionRef;
typedef CMFormatDescriptionRef CMVideoFormatDescriptionRef;
struct mock_cf_blockbuf { struct mock_cf_hdr hdr; uint8_t *buf; size_t len; };
typedef struct mock_cf_blockbuf *CMBlockBufferRef;
struct mock_cf_samplebuf { struct mock_cf_hdr hdr; CMBlockBufferRef bb; CMFormatDescriptionRef fd; CFMutableDictionaryRef att; struct mock_cf_array att_arr; };
typedef struct mock_cf_samplebuf *CMSampleBufferRef;
struct mock_cf_pixelbuf { struct mock_cf_hdr hdr; OSType pf; uint32_t w, h; void *y_ptr; void *uv_ptr; size_t y_stride; size_t uv_stride; CFMutableDictionaryRef attachments; };
typedef struct mock_cf_pixelbuf *CVImageBufferRef;
typedef CVImageBufferRef CVPixelBufferRef;
typedef uint32_t CVAttachmentMode;
typedef struct OpaqueVTEncoderSession *VTEncoderSessionRef;
typedef void *VTEncodeFrameRef;

static struct mock_cf_bool g_cf_true = { { MOCK_CF_BOOLEAN, 1, true }, true };
static struct mock_cf_bool g_cf_false = { { MOCK_CF_BOOLEAN, 1, true }, false };
#define kCFBooleanTrue  (&g_cf_true)
#define kCFBooleanFalse (&g_cf_false)

static int g_cf_live = 0;
static int g_fd_live = 0;
static pthread_mutex_t g_mock_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_open_errno = 0;

static CFTypeID CFGetTypeID(CFTypeRef cf) { return ((const struct mock_cf_hdr *)cf)->tid; }
static CFTypeID CFStringGetTypeID(void) { return MOCK_CF_STRING; }
static CFTypeID CFBooleanGetTypeID(void) { return MOCK_CF_BOOLEAN; }
static CFTypeID CFNumberGetTypeID(void) { return MOCK_CF_NUMBER; }
static CFTypeID CFDataGetTypeID(void) { return MOCK_CF_DATA; }
static CFTypeID CFArrayGetTypeID(void) { return MOCK_CF_ARRAY; }

static CFTypeRef CFRetain(CFTypeRef cf) {
	if (!cf) return NULL;
	struct mock_cf_hdr *h = (struct mock_cf_hdr *)(uintptr_t)cf;
	if (!h->immortal) __atomic_add_fetch(&h->refcnt, 1, __ATOMIC_RELAXED);
	return cf;
}
static void CFRelease(CFTypeRef cf) {
	if (!cf) return;
	struct mock_cf_hdr *h = (struct mock_cf_hdr *)(uintptr_t)cf;
	if (h->immortal) return;
	int rem = __atomic_sub_fetch(&h->refcnt, 1, __ATOMIC_ACQ_REL);
	assert(rem >= 0);
	if (rem > 0) return;
	__atomic_sub_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	switch (h->tid) {
	case MOCK_CF_STRING: free(((struct mock_cf_string *)h)->s); free(h); break;
	case MOCK_CF_NUMBER: free(h); break;
	case MOCK_CF_DATA: free(((struct mock_cf_data *)h)->bytes); free(h); break;
	case MOCK_CF_DICT: {
		struct mock_cf_dict *d = (struct mock_cf_dict *)h;
		for (size_t i = 0; i < d->n; i++) { CFRelease(d->kv[i].k); CFRelease(d->kv[i].v); }
		free(d);
		break;
	}
	case MOCK_CF_ARRAY: {
		struct mock_cf_array *a = (struct mock_cf_array *)h;
		for (size_t i = 0; i < a->n; i++) CFRelease(a->items[i]);
		free(a);
		break;
	}
	case MOCK_CF_FMTDESC: CFRelease(((struct mock_cf_fmtdesc *)h)->ext); free(h); break;
	case MOCK_CF_BLOCKBUF: free(((struct mock_cf_blockbuf *)h)->buf); free(h); break;
	case MOCK_CF_SAMPLEBUF: {
		struct mock_cf_samplebuf *sb = (struct mock_cf_samplebuf *)h;
		CFRelease(sb->bb); CFRelease(sb->fd); CFRelease(sb->att); free(sb); break;
	}
	case MOCK_CF_ENCODER: free(h); break;
	default: free(h); break;
	}
}

static struct mock_cf_string g_str_pool[256];
static size_t g_str_pool_n = 0;
static CFStringRef mock_cfstr(const char *s) {
	pthread_mutex_lock(&g_mock_mtx);
	for (size_t i = 0; i < g_str_pool_n; i++) {
		if (strcmp(g_str_pool[i].s, s) == 0) {
			CFStringRef r = &g_str_pool[i];
			pthread_mutex_unlock(&g_mock_mtx);
			return r;
		}
	}
	assert(g_str_pool_n < 256);
	struct mock_cf_string *o = &g_str_pool[g_str_pool_n++];
	o->hdr.tid = MOCK_CF_STRING; o->hdr.refcnt = 1; o->hdr.immortal = true;
	o->s = strdup(s);
	pthread_mutex_unlock(&g_mock_mtx);
	return o;
}
#define CFSTR(s) mock_cfstr(s)

static Boolean CFEqual(CFTypeRef a, CFTypeRef b) {
	if (a == b) return 1;
	if (!a || !b) return 0;
	if (CFGetTypeID(a) != CFGetTypeID(b)) return 0;
	if (CFGetTypeID(a) == MOCK_CF_STRING) {
		return strcmp(((CFStringRef)a)->s, ((CFStringRef)b)->s) == 0 ? 1 : 0;
	}
	return 0;
}
static Boolean CFBooleanGetValue(CFBooleanRef b) { return b && b->v ? 1 : 0; }
static CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *vp) {
	(void)a;
	struct mock_cf_num *n = calloc(1, sizeof(*n));
	n->hdr.tid = MOCK_CF_NUMBER; n->hdr.refcnt = 1;
	if (t == kCFNumberSInt32Type) { n->i64 = *(const int32_t *)vp; n->d = (double)n->i64; }
	else { n->d = *(const double *)vp; n->i64 = (int64_t)n->d; }
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	return n;
}
static Boolean CFNumberGetValue(CFNumberRef n, int t, void *vp) {
	if (!n) return 0;
	if (t == kCFNumberSInt32Type) *(int32_t *)vp = (int32_t)n->i64;
	else *(double *)vp = n->d;
	return 1;
}
static Boolean CFStringGetCString(CFStringRef s, char *buf, CFIndex sz, uint32_t enc) {
	(void)enc;
	if (!s || !buf || sz <= 0) return 0;
	size_t n = strlen(s->s);
	if (n + 1 > (size_t)sz) return 0;
	memcpy(buf, s->s, n + 1);
	return 1;
}
typedef struct { CFIndex location; CFIndex length; } CFRange;
static CFRange CFStringFind(CFStringRef s, CFStringRef sub, uint32_t opts) {
	(void)opts;
	CFRange r = { kCFNotFound, 0 };
	if (!s || !sub || !s->s || !sub->s) return r;
	const char *p = strstr(s->s, sub->s);
	if (p) { r.location = (CFIndex)(p - s->s); r.length = (CFIndex)strlen(sub->s); }
	return r;
}
static CFStringRef CFStringCreateWithFormat(CFAllocatorRef a, CFDictionaryRef o, CFStringRef fmt, ...) {
	(void)a; (void)o; (void)fmt;
	struct mock_cf_string *s = calloc(1, sizeof(*s));
	s->hdr.tid = MOCK_CF_STRING; s->hdr.refcnt = 1; s->s = strdup("mock");
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	return s;
}
static CFIndex CFDataGetLength(CFDataRef d) { return d ? (CFIndex)d->len : 0; }

static int g_cb_dummy;
#define kCFTypeDictionaryKeyCallBacks   g_cb_dummy
#define kCFTypeDictionaryValueCallBacks g_cb_dummy
#define kCFTypeArrayCallBacks           g_cb_dummy

static CFMutableDictionaryRef CFDictionaryCreateMutable(CFAllocatorRef a, CFIndex cap, const void *kc, const void *vc) {
	(void)a; (void)cap; (void)kc; (void)vc;
	struct mock_cf_dict *d = calloc(1, sizeof(*d));
	d->hdr.tid = MOCK_CF_DICT; d->hdr.refcnt = 1;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	return d;
}
static void CFDictionarySetValue(CFMutableDictionaryRef d, CFTypeRef k, CFTypeRef v) {
	for (size_t i = 0; i < d->n; i++) {
		if (CFEqual(d->kv[i].k, k)) {
			CFRelease(d->kv[i].v); d->kv[i].v = CFRetain(v); return;
		}
	}
	assert(d->n < 48);
	d->kv[d->n].k = CFRetain(k);
	d->kv[d->n].v = CFRetain(v);
	d->n++;
}
static CFDictionaryRef CFDictionaryCreate(CFAllocatorRef a, const void **ks, const void **vs, CFIndex n, const void *kc, const void *vc) {
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(a, n, kc, vc);
	for (CFIndex i = 0; i < n; i++) CFDictionarySetValue(d, ks[i], vs[i]);
	return d;
}
static CFMutableDictionaryRef CFDictionaryCreateMutableCopy(CFAllocatorRef a, CFIndex cap, CFDictionaryRef src) {
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(a, cap, NULL, NULL);
	if (src) for (size_t i = 0; i < src->n; i++) CFDictionarySetValue(d, src->kv[i].k, src->kv[i].v);
	return d;
}
static CFTypeRef CFDictionaryGetValue(CFDictionaryRef d, CFTypeRef k) {
	if (!d) return NULL;
	for (size_t i = 0; i < d->n; i++) if (CFEqual(d->kv[i].k, k)) return d->kv[i].v;
	return NULL;
}
static void CFDictionaryApplyFunction(CFDictionaryRef d, void (*fn)(const void *, const void *, void *), void *ctx) {
	if (!d) return;
	for (size_t i = 0; i < d->n; i++) fn(d->kv[i].k, d->kv[i].v, ctx);
}
static CFArrayRef CFArrayCreate(CFAllocatorRef a, const void **vals, CFIndex n, const void *cb) {
	(void)a; (void)cb;
	struct mock_cf_array *arr = calloc(1, sizeof(*arr));
	arr->hdr.tid = MOCK_CF_ARRAY; arr->hdr.refcnt = 1;
	assert(n >= 0 && n <= 16);
	for (CFIndex i = 0; i < n; i++) arr->items[i] = CFRetain(vals[i]);
	arr->n = (size_t)n;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	return arr;
}
static CFIndex CFArrayGetCount(CFArrayRef a) { return a ? (CFIndex)a->n : 0; }
static CFTypeRef CFArrayGetValueAtIndex(CFArrayRef a, CFIndex i) { return a->items[i]; }

#define kVTPropertyReadWriteStatusKey                           CFSTR("ReadWriteStatus")
#define kVTPropertyReadWriteStatus_ReadWrite                    CFSTR("ReadWrite")
#define kVTPropertyReadWriteStatus_ReadOnly                     CFSTR("ReadOnly")
#define kVTCompressionPropertyKey_AverageBitRate                CFSTR("AverageBitRate")
#define kVTCompressionPropertyKey_DataRateLimits                CFSTR("DataRateLimits")
#define kVTCompressionPropertyKey_ExpectedFrameRate             CFSTR("ExpectedFrameRate")
#define kVTCompressionPropertyKey_MaxKeyFrameInterval           CFSTR("MaxKeyFrameInterval")
#define kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration   CFSTR("MaxKeyFrameIntervalDuration")
#define kVTCompressionPropertyKey_ProfileLevel                  CFSTR("ProfileLevel")
#define kVTCompressionPropertyKey_RealTime                      CFSTR("RealTime")
#define kVTCompressionPropertyKey_AllowFrameReordering          CFSTR("AllowFrameReordering")
#define kVTCompressionPropertyKey_AllowTemporalCompression      CFSTR("AllowTemporalCompression")
#define kVTCompressionPropertyKey_Quality                       CFSTR("Quality")
#define kVTCompressionPropertyKey_ColorPrimaries                CFSTR("ColorPrimaries")
#define kVTCompressionPropertyKey_TransferFunction              CFSTR("TransferFunction")
#define kVTCompressionPropertyKey_YCbCrMatrix                   CFSTR("YCbCrMatrix")
#define kVTCompressionPropertyKey_CleanAperture                 CFSTR("CleanAperture")
#define kVTCompressionPropertyKey_PixelAspectRatio              CFSTR("PixelAspectRatio")
#define kVTCompressionPropertyKey_H264EntropyMode               CFSTR("H264EntropyMode")
#define kVTCompressionPropertyKey_BaseLayerFrameRate            CFSTR("BaseLayerFrameRate")
#define kVTCompressionPropertyKey_MaxFrameDelayCount            CFSTR("MaxFrameDelayCount")
#define kVTCompressionPropertyKey_MoreFramesBeforeStart         CFSTR("MoreFramesBeforeStart")
#define kVTCompressionPropertyKey_MoreFramesAfterEnd            CFSTR("MoreFramesAfterEnd")
#define kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality CFSTR("PrioritizeEncodingSpeedOverQuality")
#define kVTCompressionPropertyKey_MaximizePowerEfficiency       CFSTR("MaximizePowerEfficiency")
#define kVTCompressionPropertyKey_NumberOfPendingFrames         CFSTR("NumberOfPendingFrames")
#define kVTEncodeFrameOptionKey_ForceKeyFrame                   CFSTR("ForceKeyFrame")
#define kCVPixelBufferPixelFormatTypeKey                        CFSTR("PixelFormatType")
#define kCVPixelBufferWidthKey                                  CFSTR("Width")
#define kCVPixelBufferHeightKey                                 CFSTR("Height")
#define kCVPixelBufferIOSurfacePropertiesKey                    CFSTR("IOSurfaceProperties")
#define kCMFormatDescriptionColorPrimaries_ITU_R_2020           CFSTR("ITU_R_2020")
#define kCMFormatDescriptionTransferFunction_SMPTE_ST_2084_PQ   CFSTR("SMPTE_ST_2084_PQ")
#define kCMFormatDescriptionTransferFunction_ITU_R_2100_HLG     CFSTR("ITU_R_2100_HLG")
#define kCMFormatDescriptionYCbCrMatrix_ITU_R_2020              CFSTR("ITU_R_2020")
#define kCMFormatDescriptionExtension_ColorPrimaries            CFSTR("CVImageBufferColorPrimaries")
#define kCMFormatDescriptionExtension_TransferFunction          CFSTR("CVImageBufferTransferFunction")
#define kCMFormatDescriptionExtension_YCbCrMatrix               CFSTR("CVImageBufferYCbCrMatrix")
#define kCMFormatDescriptionExtension_FullRangeVideo            CFSTR("FullRangeVideo")
#define kCMSampleAttachmentKey_NotSync                          CFSTR("NotSync")
#define kCMSampleAttachmentKey_DependsOnOthers                  CFSTR("DependsOnOthers")

static CFTypeRef CVBufferCopyAttachment(CVImageBufferRef b, CFStringRef k, CVAttachmentMode *m) {
	(void)m;
	CFTypeRef v = b && b->attachments ? CFDictionaryGetValue(b->attachments, k) : NULL;
	return v ? CFRetain(v) : NULL;
}
static OSType CVPixelBufferGetPixelFormatType(CVImageBufferRef b) { return b->pf; }
static size_t CVPixelBufferGetWidth(CVImageBufferRef b) { return b->w; }
static size_t CVPixelBufferGetHeight(CVImageBufferRef b) { return b->h; }
static CVReturn CVPixelBufferLockBaseAddress(CVImageBufferRef b, uint64_t f) { (void)b; (void)f; return kCVReturnSuccess; }
static CVReturn CVPixelBufferUnlockBaseAddress(CVImageBufferRef b, uint64_t f) { (void)b; (void)f; return kCVReturnSuccess; }
static void *CVPixelBufferGetBaseAddressOfPlane(CVImageBufferRef b, size_t p) { return p == 0 ? b->y_ptr : b->uv_ptr; }
static size_t CVPixelBufferGetBytesPerRowOfPlane(CVImageBufferRef b, size_t p) { return p == 0 ? b->y_stride : b->uv_stride; }

static CFDictionaryRef CMFormatDescriptionGetExtensions(CMFormatDescriptionRef fd) { return fd ? fd->ext : NULL; }
static OSStatus CMVideoFormatDescriptionCreateFromHEVCParameterSets(CFAllocatorRef a, size_t cnt,
    const uint8_t *const *ps, const size_t *lens, int nlen, CFDictionaryRef ext, CMFormatDescriptionRef *out) {
	(void)a; (void)cnt; (void)ps; (void)lens; (void)nlen;
	struct mock_cf_fmtdesc *f = calloc(1, sizeof(*f));
	f->hdr.tid = MOCK_CF_FMTDESC; f->hdr.refcnt = 1;
	f->ext = ext ? (CFDictionaryRef)CFRetain(ext) : NULL;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	*out = f;
	return noErr;
}
static OSStatus CMVideoFormatDescriptionCreateFromH264ParameterSets(CFAllocatorRef a, size_t cnt,
    const uint8_t *const *ps, const size_t *lens, int nlen, CMFormatDescriptionRef *out) {
	return CMVideoFormatDescriptionCreateFromHEVCParameterSets(a, cnt, ps, lens, nlen, NULL, out);
}
static OSStatus CMBlockBufferCreateWithMemoryBlock(CFAllocatorRef a, void *mb, size_t len,
    CFAllocatorRef ba, void *cbs, size_t off, size_t dlen, uint32_t fl, CMBlockBufferRef *out) {
	(void)a; (void)mb; (void)ba; (void)cbs; (void)off; (void)dlen; (void)fl;
	struct mock_cf_blockbuf *b = calloc(1, sizeof(*b));
	b->hdr.tid = MOCK_CF_BLOCKBUF; b->hdr.refcnt = 1; b->buf = calloc(1, len ? len : 1); b->len = len;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	*out = b;
	return kCMBlockBufferNoErr;
}
static OSStatus CMBlockBufferReplaceDataBytes(const void *src, CMBlockBufferRef dst, size_t off, size_t len) {
	memcpy(dst->buf + off, src, len);
	return kCMBlockBufferNoErr;
}
static OSStatus CMSampleBufferCreateReady(CFAllocatorRef a, CMBlockBufferRef bb, CMFormatDescriptionRef fd,
    CFIndex ns, CFIndex nt, const CMSampleTimingInfo *t, CFIndex nss, const size_t *ss, CMSampleBufferRef *out) {
	(void)a; (void)ns; (void)nt; (void)t; (void)nss; (void)ss;
	struct mock_cf_samplebuf *sb = calloc(1, sizeof(*sb));
	sb->hdr.tid = MOCK_CF_SAMPLEBUF; sb->hdr.refcnt = 1;
	sb->bb = (CMBlockBufferRef)CFRetain(bb);
	sb->fd = (CMFormatDescriptionRef)CFRetain(fd);
	sb->att = CFDictionaryCreateMutable(a, 4, NULL, NULL);
	sb->att_arr.hdr.tid = MOCK_CF_ARRAY; sb->att_arr.hdr.refcnt = 1; sb->att_arr.hdr.immortal = true;
	sb->att_arr.items[0] = sb->att; sb->att_arr.n = 1;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	*out = sb;
	return noErr;
}
static CFArrayRef CMSampleBufferGetSampleAttachmentsArray(CMSampleBufferRef sb, Boolean create) {
	(void)create; return &sb->att_arr;
}

struct mock_enc_obj { struct mock_cf_hdr hdr; uint8_t storage[8192]; };
static CFTypeID VTVideoEncoderGetClassID(void) { return 0x454e4331u; }
static OSStatus CMDerivedObjectCreate(CFAllocatorRef a, const void *vt, CFTypeID cid, CFTypeRef *out) {
	(void)a; (void)vt; (void)cid;
	struct mock_enc_obj *o = calloc(1, sizeof(*o));
	o->hdr.tid = MOCK_CF_ENCODER; o->hdr.refcnt = 1;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	*out = o;
	return noErr;
}
static void *CMBaseObjectGetDerivedStorage(CFTypeRef obj) { return ((struct mock_enc_obj *)(uintptr_t)obj)->storage; }
static OSStatus VTEncoderSessionSetPixelBufferAttributes(VTEncoderSessionRef s, CFDictionaryRef attrs) { (void)s; (void)attrs; return noErr; }
static OSStatus VTEncoderSessionCreateVideoFormatDescription(VTEncoderSessionRef s, CMVideoCodecType c, int32_t w, int32_t h,
    CFDictionaryRef ext, CMFormatDescriptionRef *out) {
	(void)s; (void)c; (void)w; (void)h;
	struct mock_cf_fmtdesc *f = calloc(1, sizeof(*f));
	f->hdr.tid = MOCK_CF_FMTDESC; f->hdr.refcnt = 1;
	f->ext = ext ? (CFDictionaryRef)CFRetain(ext) : NULL;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	*out = f;
	return noErr;
}
static OSStatus VTEncoderSessionEmitEncodedFrame(VTEncoderSessionRef s, VTEncodeFrameRef ref, OSStatus st,
    VTEncodeInfoFlags fl, CMSampleBufferRef sb) { (void)s; (void)ref; (void)st; (void)fl; (void)sb; return noErr; }

/* Capture registered encoder dictionaries */
static CFDictionaryRef g_reg_hevc = NULL;
static CFDictionaryRef g_reg_avc = NULL;
static OSStatus VTRegisterVideoEncoderWithInfo(CMVideoCodecType c, CFDictionaryRef info,
    OSStatus (*fn)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *)) {
	(void)fn;
	if (c == kCMVideoCodecType_HEVC) {
		if (g_reg_hevc) CFRelease(g_reg_hevc);
		g_reg_hevc = (CFDictionaryRef)CFRetain(info);
	} else if (c == kCMVideoCodecType_H264) {
		if (g_reg_avc) CFRelease(g_reg_avc);
		g_reg_avc = (CFDictionaryRef)CFRetain(info);
	}
	return noErr;
}

/* Mock 23G90 dlsym table */
static CFStringRef g_sym_ptrs[32];
static const char *g_sym_names[32];
static size_t g_sym_cnt = 0;
static CFStringRef *iris_enc_w21_dlsym(const char *sym) {
	pthread_mutex_lock(&g_mock_mtx);
	for (size_t i = 0; i < g_sym_cnt; i++) {
		if (strcmp(g_sym_names[i], sym) == 0) {
			CFStringRef *r = &g_sym_ptrs[i];
			pthread_mutex_unlock(&g_mock_mtx);
			return r;
		}
	}
	assert(g_sym_cnt < 32);
	g_sym_names[g_sym_cnt] = sym;
	pthread_mutex_unlock(&g_mock_mtx);
	CFStringRef s = mock_cfstr(sym);
	pthread_mutex_lock(&g_mock_mtx);
	g_sym_ptrs[g_sym_cnt] = s;
	CFStringRef *r = &g_sym_ptrs[g_sym_cnt++];
	pthread_mutex_unlock(&g_mock_mtx);
	return r;
}

static uint64_t g_enc_us = 1000;
static uint64_t iris_enc_now_us(void) { return __atomic_add_fetch(&g_enc_us, 50u, __ATOMIC_RELAXED); }
static int iris_enc_sys_open(const char *path, int flags) {
	(void)path; (void)flags;
	__atomic_add_fetch(&g_fd_live, 1, __ATOMIC_RELAXED);
	return 88;
}
static int iris_enc_sys_close(int fd) {
	assert(fd == 88);
	int rem = __atomic_sub_fetch(&g_fd_live, 1, __ATOMIC_RELAXED);
	assert(rem >= 0);
	return 0;
}
static uint32_t g_next_sid = 0;
static int iris_enc_sys_ioctl(int fd, unsigned long cmd, void *arg) {
	assert(fd == 88);
	if (cmd == IRIS_IOC_GET_INFO) {
		struct iris_device_info *info = (struct iris_device_info *)arg;
		info->version = IRIS_ABI_VERSION;
		info->flags = IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT | IRIS_INFO_ENCODER | IRIS_INFO_HEVC_MAIN10;
		info->codecs_mask = IRIS_CODEC_MASK_HEVC | IRIS_CODEC_MASK_H264;
		info->max_width = 4096u; info->max_height = 4096u; info->fw_size = 2388680u;
		return 0;
	}
	if (cmd == IRIS_IOC_OPEN_SESSION) {
		int inj = __atomic_load_n(&g_open_errno, __ATOMIC_ACQUIRE);
		if (inj != 0) { errno = inj; return -1; }
		struct iris_session_params *sp = (struct iris_session_params *)arg;
		sp->session_id = __atomic_add_fetch(&g_next_sid, 1u, __ATOMIC_RELAXED);
		return 0;
	}
	if (cmd == IRIS_IOC_CLOSE_SESSION) return 0;
	return 0;
}

#include "iris_vt_encoder.c"

static int32_t dict_i32(CFDictionaryRef d, const char *k) {
	CFTypeRef v = CFDictionaryGetValue(d, CFSTR(k));
	assert(v != NULL && CFGetTypeID(v) == MOCK_CF_NUMBER);
	int32_t out = 0;
	assert(CFNumberGetValue((CFNumberRef)v, kCFNumberSInt32Type, &out));
	return out;
}

static void test_registration_priority(void) {
	iris_register_encoders_once();
	assert(g_reg_hevc != NULL && g_reg_avc != NULL);

	/* Verify HEVC priority & capability keys */
	assert(dict_i32(g_reg_hevc, "kVTVideoEncoder_Rating") == 500);
	assert(dict_i32(g_reg_hevc, "kVTVideoEncoderList_PerformanceRating") == 500);
	assert(dict_i32(g_reg_hevc, "kVTVideoEncoder_QualityRating") == 100);
	assert(dict_i32(g_reg_hevc, "kVTVideoEncoderList_QualityRating") == 100);
	assert(dict_i32(g_reg_hevc, "kVTVideoEncoder_InstanceLimit") == 4);
	assert(dict_i32(g_reg_hevc, "kVTVideoEncoderList_InstanceLimit") == 4);
	assert(CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoder_IsHardwareAccelerated")) == kCFBooleanTrue);
	assert(CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoderList_IsHardwareAccelerated")) == kCFBooleanTrue);
	assert(CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoder_AllowSandboxedEncode")) == kCFBooleanTrue);
	assert(CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoder_IsParavirtualizationAware")) == kCFBooleanTrue);
	assert(CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoderList_SupportsFrameReordering")) == kCFBooleanFalse);
	assert(CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoder_SupportsMultiPass")) == kCFBooleanFalse);
	assert(CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoderList_SupportsMultiPass")) == kCFBooleanFalse);
	assert(CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoder_SupportsTiledCompression")) == kCFBooleanFalse);
	assert(CFEqual(CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoderList_EncoderID")),
	    CFSTR("com.apple.videotoolbox.videoencoder.hevc")));
	assert(CFEqual(CFDictionaryGetValue(g_reg_hevc, CFSTR("CMClassImplementationID")),
	    CFSTR("com.apple.videotoolbox.videoencoder.hevc")));
	assert(CFEqual(CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoderList_CodecName")), CFSTR("HEVC")));
	assert(CFEqual(CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoderList_DisplayName")),
	    CFSTR("HEVC (Qualcomm Iris VPU 3.5)")));
	CFArrayRef hprofs = (CFArrayRef)CFDictionaryGetValue(g_reg_hevc, CFSTR("kVTVideoEncoderInfo_SupportedProfileArray"));
	assert(hprofs != NULL && CFArrayGetCount(hprofs) == 2);

	/* Verify H.264 priority & capability keys */
	assert(dict_i32(g_reg_avc, "kVTVideoEncoder_Rating") == 500);
	assert(dict_i32(g_reg_avc, "kVTVideoEncoderList_PerformanceRating") == 500);
	assert(dict_i32(g_reg_avc, "kVTVideoEncoderList_InstanceLimit") == 4);
	assert(CFEqual(CFDictionaryGetValue(g_reg_avc, CFSTR("kVTVideoEncoderList_EncoderID")),
	    CFSTR("com.apple.videotoolbox.videoencoder.h264")));
	assert(CFEqual(CFDictionaryGetValue(g_reg_avc, CFSTR("CMClassImplementationID")),
	    CFSTR("com.apple.videotoolbox.videoencoder.h264")));
	assert(CFEqual(CFDictionaryGetValue(g_reg_avc, CFSTR("kVTVideoEncoderList_CodecName")), CFSTR("H.264")));
	CFArrayRef aprofs = (CFArrayRef)CFDictionaryGetValue(g_reg_avc, CFSTR("kVTVideoEncoderInfo_SupportedProfileArray"));
	assert(aprofs != NULL && CFArrayGetCount(aprofs) == 3);

	CFRelease(g_reg_hevc); g_reg_hevc = NULL;
	CFRelease(g_reg_avc);  g_reg_avc = NULL;
}

static void test_spec_filtering_and_ebusy(void) {
	CFTypeRef obj = NULL;
	assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &obj) == noErr);
	VTEncoderSessionRef fake_sess = (VTEncoderSessionRef)(uintptr_t)0x1000u;
	CMVideoDimensions d1080 = { 1920, 1080 };
	CMVideoDimensions d12mp = { 4032, 3024 };

	/* 1. EnableHardwareAcceleratedVideoEncoder=false -> reject -> VCPHEVC */
	{
		const void *k[1] = { CFSTR("EnableHardwareAcceleratedVideoEncoder") };
		const void *v[1] = { kCFBooleanFalse };
		CFDictionaryRef spec = CFDictionaryCreate(kCFAllocatorDefault, k, v, 1, NULL, NULL);
		assert(iris_vt_enc_start_session(obj, fake_sess, d1080, spec) == kVTCouldNotFindVideoEncoderErr);
		CFRelease(spec);
	}
	/* 2. TiledCompression=true (HEIC grid tiles) -> reject -> VCPHEVC */
	{
		const void *k[1] = { CFSTR("TiledCompression") };
		const void *v[1] = { kCFBooleanTrue };
		CFDictionaryRef spec = CFDictionaryCreate(kCFAllocatorDefault, k, v, 1, NULL, NULL);
		assert(iris_vt_enc_start_session(obj, fake_sess, d1080, spec) == kVTCouldNotFindVideoEncoderErr);
		CFRelease(spec);
	}
	/* 3. Explicit VCPHEVC EncoderID -> reject */
	{
		const void *k[1] = { CFSTR("EncoderID") };
		const void *v[1] = { CFSTR("com.apple.videotoolbox.videoencoder.hevc.vcp") };
		CFDictionaryRef spec = CFDictionaryCreate(kCFAllocatorDefault, k, v, 1, NULL, NULL);
		assert(iris_vt_enc_start_session(obj, fake_sess, d1080, spec) == kVTCouldNotFindVideoEncoderErr);
		CFRelease(spec);
	}
	/* 4. 12.2MP still -> reject */
	assert(iris_vt_enc_start_session(obj, fake_sess, d12mp, NULL) == kVTCouldNotFindVideoEncoderErr);

	/* 5a. Canonical Apple AVE HEVC EncoderID (VCP / FaceTime) -> accept; cross-codec H.264 -> reject */
	{
		const void *k[1] = { CFSTR("EncoderID") };
		const void *v[1] = { CFSTR("com.apple.videotoolbox.videoencoder.h264") };
		CFDictionaryRef spec = CFDictionaryCreate(kCFAllocatorDefault, k, v, 1, NULL, NULL);
		assert(iris_vt_enc_start_session(obj, fake_sess, d1080, spec) == kVTCouldNotFindVideoEncoderErr);
		CFRelease(spec);
	}
	{
		const void *k[2] = { CFSTR("EncoderID"), CFSTR("RequireHardwareAcceleratedVideoEncoder") };
		const void *v[2] = { CFSTR("com.apple.videotoolbox.videoencoder.hevc"), kCFBooleanTrue };
		CFDictionaryRef spec = CFDictionaryCreate(kCFAllocatorDefault, k, v, 2, NULL, NULL);
		assert(iris_vt_enc_start_session(obj, fake_sess, d1080, spec) == noErr);
		CFRelease(spec);
		CFTypeRef id_out = NULL;
		assert(iris_vt_enc_copy_property(obj, CFSTR("EncoderID"), kCFAllocatorDefault, &id_out) == noErr);
		assert(id_out != NULL && CFEqual(id_out, CFSTR("com.apple.videotoolbox.videoencoder.hevc")));
		CFRelease(id_out);
	}
	/* 5b. Canonical Apple AVE H.264 EncoderID (VCP / FaceTime) -> accept on avc1, reject hevc */
	{
		CFTypeRef avc_obj = NULL;
		assert(iris_encoder_create_instance(kCMVideoCodecType_H264, kCFAllocatorDefault, &avc_obj) == noErr);
		const void *k[1] = { CFSTR("EncoderID") };
		const void *v_bad[1] = { CFSTR("com.apple.videotoolbox.videoencoder.hevc") };
		CFDictionaryRef s_bad = CFDictionaryCreate(kCFAllocatorDefault, k, v_bad, 1, NULL, NULL);
		assert(iris_vt_enc_start_session(avc_obj, fake_sess, d1080, s_bad) == kVTCouldNotFindVideoEncoderErr);
		CFRelease(s_bad);
		const void *v_ok[1] = { CFSTR("com.apple.videotoolbox.videoencoder.h264") };
		CFDictionaryRef s_ok = CFDictionaryCreate(kCFAllocatorDefault, k, v_ok, 1, NULL, NULL);
		assert(iris_vt_enc_start_session(avc_obj, fake_sess, d1080, s_ok) == noErr);
		CFRelease(s_ok);
		CFTypeRef id_out = NULL;
		assert(iris_vt_enc_copy_property(avc_obj, CFSTR("EncoderID"), kCFAllocatorDefault, &id_out) == noErr);
		assert(id_out != NULL && CFEqual(id_out, CFSTR("com.apple.videotoolbox.videoencoder.h264")));
		CFRelease(id_out);
		iris_vt_enc_invalidate(avc_obj);
		iris_vt_enc_finalize(avc_obj);
		CFRelease(avc_obj);
	}
	/* 5c. Legacy Redwood EncoderID + RequireHardware=true -> still accepted */
	{
		const void *k[2] = { CFSTR("EncoderID"), CFSTR("RequireHardwareAcceleratedVideoEncoder") };
		const void *v[2] = { CFSTR("com.redwood.videotoolbox.videoencoder.iris.hevc"), kCFBooleanTrue };
		CFDictionaryRef spec = CFDictionaryCreate(kCFAllocatorDefault, k, v, 2, NULL, NULL);
		assert(iris_vt_enc_start_session(obj, fake_sess, d1080, spec) == noErr);
		CFRelease(spec);
	}

	/* 6. EBUSY -> kVTVideoEncoderNotAvailableNowErr, fd_live==0 */
	__atomic_store_n(&g_open_errno, EBUSY, __ATOMIC_RELEASE);
	assert(iris_vt_enc_prepare_to_encode_frames(obj) == kVTVideoEncoderNotAvailableNowErr);
	assert(__atomic_load_n(&g_fd_live, __ATOMIC_ACQUIRE) == 0);

	/* 7. ENOMEM -> memFullErr, fd_live==0 */
	__atomic_store_n(&g_open_errno, ENOMEM, __ATOMIC_RELEASE);
	assert(iris_vt_enc_prepare_to_encode_frames(obj) == memFullErr);
	assert(__atomic_load_n(&g_fd_live, __ATOMIC_ACQUIRE) == 0);

	/* 8. Recovery -> noErr */
	__atomic_store_n(&g_open_errno, 0, __ATOMIC_RELEASE);
	assert(iris_vt_enc_prepare_to_encode_frames(obj) == noErr);
	assert(__atomic_load_n(&g_fd_live, __ATOMIC_ACQUIRE) == 1);

	iris_vt_enc_invalidate(obj);
	iris_vt_enc_finalize(obj);
	CFRelease(obj);
	assert(__atomic_load_n(&g_fd_live, __ATOMIC_ACQUIRE) == 0);
}

static void test_bootarg_tokens(void) {
	assert(iris_enc_bootarg_has_token("iris_enc=0", "iris_enc=0"));
	assert(iris_enc_bootarg_has_token("debug=0x1 iris_enc=0 serial=3", "iris_enc=0"));
	assert(iris_enc_bootarg_has_token("debug=0x1\tiris_hw=0\n", "iris_hw=0"));
	assert(!iris_enc_bootarg_has_token("myiris_enc=0 iris_enc=01 noiris_hw=0", "iris_enc=0"));
	assert(!iris_enc_bootarg_has_token("myiris_hw=0 iris_hw=00", "iris_hw=0"));
}

#ifdef W21_TSAN_STRESS
static void *enc_tsan_thread(void *arg) {
	int tid = *(int *)arg;
	VTEncoderSessionRef fake_sess = (VTEncoderSessionRef)(uintptr_t)(0x2000u + (uintptr_t)tid);
	CMVideoDimensions d1080 = { 1920, 1080 };
	for (int i = 0; i < 40; i++) {
		CFTypeRef obj = NULL;
		assert(iris_encoder_create_instance((i & 1) ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264,
		    kCFAllocatorDefault, &obj) == noErr);
		assert(iris_vt_enc_start_session(obj, fake_sess, d1080, NULL) == noErr);
		assert(iris_vt_enc_prepare_to_encode_frames(obj) == noErr);
		iris_vt_enc_invalidate(obj);
		iris_vt_enc_finalize(obj);
		CFRelease(obj);
	}
	return NULL;
}
#endif

int main(void) {
	test_registration_priority();
	test_spec_filtering_and_ebusy();
	test_bootarg_tokens();
#ifdef W21_TSAN_STRESS
	pthread_t th[4];
	int ids[4] = { 0, 1, 2, 3 };
	for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, enc_tsan_thread, &ids[i]);
	for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
#endif
	assert(__atomic_load_n(&g_fd_live, __ATOMIC_ACQUIRE) == 0);
	assert(__atomic_load_n(&g_cf_live, __ATOMIC_ACQUIRE) == 0);
	for (size_t i = 0; i < g_str_pool_n; i++) free(g_str_pool[i].s);
	printf("ENC_W21_OK\n");
	return 0;
}
'''

USERLAND_DEC_W21_TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
#define IRIS_VT_HOST_TEST 1
#define IRIS_VT_DEC_W17_HOST_TEST 1
#define IRIS_VT_DEC_W21_HOST_TEST 1

#include <assert.h>
#include <errno.h>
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
typedef uint32_t VTDecodeFrameFlags;
typedef uint32_t VTDecodeInfoFlags;
typedef long CFIndex;
typedef uint64_t CFTypeID;
typedef uint64_t CFHashCode;
typedef uint8_t Boolean;

#define noErr 0
#define kCMBlockBufferNoErr 0
#define kCVReturnSuccess 0
#define kVTCouldNotFindVideoDecoderErr         ((OSStatus)-12906)
#define kVTVideoDecoderBadDataErr              ((OSStatus)-12909)
#define kVTVideoDecoderUnsupportedDataFormatErr ((OSStatus)-12910)
#define kVTVideoDecoderMalfunctionErr          ((OSStatus)-12911)
#define kVTDecodeInfo_FrameDropped             2u
#define kCVAttachmentMode_ShouldPropagate      1u

#define kCMVideoCodecType_H264 0x61766331u
#define kCMVideoCodecType_HEVC 0x68766331u
#define kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange  0x34323076u
#define kCVPixelFormatType_420YpCbCr8BiPlanarFullRange   0x34323066u
#define kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange 0x78343230u
#define kCVPixelFormatType_420YpCbCr10BiPlanarFullRange  0x78663230u

enum {
	MK_STR = 1, MK_BOOL = 2, MK_NUM = 3, MK_DATA = 4,
	MK_DICT = 5, MK_ARR = 6, MK_FMT = 7, MK_BLK = 8,
	MK_SMP = 9, MK_PB = 10, MK_DEC = 11,
};

struct mock_hdr { CFTypeID tid; int refcnt; bool immortal; };
typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
#define kCFAllocatorDefault ((CFAllocatorRef)0)

struct mock_str { struct mock_hdr h; char *s; };
typedef const struct mock_str *CFStringRef;
struct mock_bool { struct mock_hdr h; bool v; };
typedef const struct mock_bool *CFBooleanRef;
struct mock_num { struct mock_hdr h; int32_t val; };
typedef const struct mock_num *CFNumberRef;
enum { kCFNumberSInt32Type = 3 };
struct mock_data { struct mock_hdr h; uint8_t *ptr; size_t len; };
typedef const struct mock_data *CFDataRef;
struct mock_dict { struct mock_hdr h; CFTypeRef keys[24]; CFTypeRef vals[24]; size_t n; };
typedef const struct mock_dict *CFDictionaryRef;
struct mock_arr { struct mock_hdr h; CFTypeRef items[16]; size_t n; };
typedef const struct mock_arr *CFArrayRef;
typedef struct { int32_t width; int32_t height; } CMVideoDimensions;
typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } CMTime;
#define CMTIME_IS_NUMERIC(t) (((t).flags & 1u) != 0u && (t).timescale > 0)
struct mock_fmt { struct mock_hdr h; CMVideoCodecType subtype; CMVideoDimensions dims; CFDictionaryRef atoms; bool full_range; CFStringRef cp, tf, ym; };
typedef const struct mock_fmt *CMFormatDescriptionRef;
typedef CMFormatDescriptionRef CMVideoFormatDescriptionRef;
struct mock_blk { struct mock_hdr h; const uint8_t *ptr; size_t len; };
typedef const struct mock_blk *CMBlockBufferRef;
struct mock_smp { struct mock_hdr h; CMBlockBufferRef blk; CFArrayRef att; CMTime pts, dts; };
typedef const struct mock_smp *CMSampleBufferRef;
struct mock_pb { struct mock_hdr h; uint8_t *y, *uv; size_t ys, uvs; };
typedef struct mock_pb *CVPixelBufferRef;
typedef CVPixelBufferRef CVImageBufferRef;
typedef struct OpaqueVTDecoderSession *VTDecoderSessionRef;
typedef void *VTDecodeFrameRef;
typedef uint32_t CVAttachmentMode;

static struct mock_bool g_true = { { MK_BOOL, 1, true }, true };
static struct mock_bool g_false = { { MK_BOOL, 1, true }, false };
#define kCFBooleanTrue  (&g_true)
#define kCFBooleanFalse (&g_false)

static int g_cf_live = 0;
static int g_fd_live = 0;
static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_open_errno = 0;
static OSStatus g_set_pb_attr_err = noErr;

static CFTypeID CFGetTypeID(CFTypeRef o) { return ((const struct mock_hdr *)o)->tid; }
static CFTypeID CFStringGetTypeID(void) { return MK_STR; }
static CFTypeID CFBooleanGetTypeID(void) { return MK_BOOL; }
static CFTypeID CFDataGetTypeID(void) { return MK_DATA; }
static Boolean CFBooleanGetValue(CFBooleanRef b) { return b && b->v ? 1 : 0; }

static CFTypeRef CFRetain(CFTypeRef o) {
	if (!o) return NULL;
	struct mock_hdr *h = (struct mock_hdr *)(uintptr_t)o;
	if (!h->immortal) __atomic_add_fetch(&h->refcnt, 1, __ATOMIC_RELAXED);
	return o;
}
static void CFRelease(CFTypeRef o) {
	if (!o) return;
	struct mock_hdr *h = (struct mock_hdr *)(uintptr_t)o;
	if (h->immortal) return;
	int rem = __atomic_sub_fetch(&h->refcnt, 1, __ATOMIC_ACQ_REL);
	assert(rem >= 0);
	if (rem > 0) return;
	__atomic_sub_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	if (h->tid == MK_DICT) {
		struct mock_dict *d = (struct mock_dict *)h;
		for (size_t i = 0; i < d->n; i++) { CFRelease(d->keys[i]); CFRelease(d->vals[i]); }
	} else if (h->tid == MK_ARR) {
		struct mock_arr *a = (struct mock_arr *)h;
		for (size_t i = 0; i < a->n; i++) CFRelease(a->items[i]);
	} else if (h->tid == MK_PB) {
		struct mock_pb *pb = (struct mock_pb *)h;
		free(pb->y); free(pb->uv);
	}
	free(h);
}

static struct mock_str g_strs[256];
static size_t g_str_n = 0;
static CFStringRef mock_cfstr(const char *s) {
	pthread_mutex_lock(&g_mtx);
	for (size_t i = 0; i < g_str_n; i++) {
		if (strcmp(g_strs[i].s, s) == 0) {
			CFStringRef r = &g_strs[i];
			pthread_mutex_unlock(&g_mtx);
			return r;
		}
	}
	assert(g_str_n < 256);
	struct mock_str *o = &g_strs[g_str_n++];
	o->h.tid = MK_STR; o->h.refcnt = 1; o->h.immortal = true; o->s = strdup(s);
	pthread_mutex_unlock(&g_mtx);
	return o;
}
#define CFSTR(s) mock_cfstr(s)

static Boolean CFEqual(CFTypeRef a, CFTypeRef b) {
	if (a == b) return 1;
	if (!a || !b) return 0;
	if (CFGetTypeID(a) != CFGetTypeID(b)) return 0;
	if (CFGetTypeID(a) == MK_STR) return strcmp(((CFStringRef)a)->s, ((CFStringRef)b)->s) == 0 ? 1 : 0;
	return 0;
}
static CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *vp) {
	(void)a; (void)t;
	struct mock_num *n = calloc(1, sizeof(*n));
	n->h.tid = MK_NUM; n->h.refcnt = 1; n->val = *(const int32_t *)vp;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	return n;
}
static int g_cb_dummy;
#define kCFTypeDictionaryKeyCallBacks   g_cb_dummy
#define kCFTypeDictionaryValueCallBacks g_cb_dummy
#define kCFTypeArrayCallBacks           g_cb_dummy

static CFDictionaryRef CFDictionaryCreate(CFAllocatorRef a, const void **ks, const void **vs, CFIndex n, const void *kc, const void *vc) {
	(void)a; (void)kc; (void)vc;
	struct mock_dict *d = calloc(1, sizeof(*d));
	d->h.tid = MK_DICT; d->h.refcnt = 1;
	assert(n >= 0 && n <= 24);
	for (CFIndex i = 0; i < n; i++) { d->keys[i] = CFRetain(ks[i]); d->vals[i] = CFRetain(vs[i]); }
	d->n = (size_t)n;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	return d;
}
static CFTypeRef CFDictionaryGetValue(CFDictionaryRef d, CFTypeRef k) {
	if (!d) return NULL;
	for (size_t i = 0; i < d->n; i++) if (CFEqual(d->keys[i], k)) return d->vals[i];
	return NULL;
}
static CFArrayRef CFArrayCreate(CFAllocatorRef a, const void **vals, CFIndex n, const void *cb) {
	(void)a; (void)cb;
	struct mock_arr *arr = calloc(1, sizeof(*arr));
	arr->h.tid = MK_ARR; arr->h.refcnt = 1;
	assert(n >= 0 && n <= 16);
	for (CFIndex i = 0; i < n; i++) arr->items[i] = CFRetain(vals[i]);
	arr->n = (size_t)n;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	return arr;
}
static CFIndex CFArrayGetCount(CFArrayRef a) { return a ? (CFIndex)a->n : 0; }
static CFTypeRef CFArrayGetValueAtIndex(CFArrayRef a, CFIndex i) { return a->items[i]; }
static const uint8_t *CFDataGetBytePtr(CFDataRef d) { return d->ptr; }
static CFIndex CFDataGetLength(CFDataRef d) { return (CFIndex)d->len; }
static CFStringRef CFStringCreateWithFormat(CFAllocatorRef a, CFDictionaryRef o, CFStringRef fmt, ...) {
	(void)a; (void)o; (void)fmt; return CFSTR("<mock>");
}
static void CVBufferSetAttachment(CVPixelBufferRef pb, CFStringRef k, CFTypeRef v, CVAttachmentMode m) {
	(void)pb; (void)k; (void)v; (void)m;
}

#define kVTVideoDecoder_IsHardwareAccelerated                           CFSTR("IsHardwareAccelerated")
#define kVTVideoDecoderInfo_Rating                                      CFSTR("Rating")
#define kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms   CFSTR("SampleDescAtoms")
#define kCMFormatDescriptionExtension_FullRangeVideo                    CFSTR("FullRangeVideo")
#define kCMSampleAttachmentKey_NotSync                                  CFSTR("NotSync")
#define kCVPixelBufferPixelFormatTypeKey                                CFSTR("PixelFormatType")
#define kCVPixelBufferWidthKey                                          CFSTR("Width")
#define kCVPixelBufferHeightKey                                         CFSTR("Height")
#define kCVPixelBufferIOSurfacePropertiesKey                            CFSTR("IOSurfaceProps")

static CMVideoDimensions CMVideoFormatDescriptionGetDimensions(CMVideoFormatDescriptionRef f) { return f->dims; }
static CMVideoCodecType CMFormatDescriptionGetMediaSubType(CMFormatDescriptionRef f) { return f->subtype; }
static CFTypeRef CMFormatDescriptionGetExtension(CMFormatDescriptionRef f, CFStringRef k) {
	if (CFEqual(k, kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms)) return f->atoms;
	if (CFEqual(k, kCMFormatDescriptionExtension_FullRangeVideo)) return f->full_range ? kCFBooleanTrue : kCFBooleanFalse;
	if (CFEqual(k, CFSTR("CVImageBufferColorPrimaries"))) return f->cp;
	if (CFEqual(k, CFSTR("CVImageBufferTransferFunction"))) return f->tf;
	if (CFEqual(k, CFSTR("CVImageBufferYCbCrMatrix"))) return f->ym;
	return NULL;
}
static CMBlockBufferRef CMSampleBufferGetDataBuffer(CMSampleBufferRef s) { return s->blk; }
static CFArrayRef CMSampleBufferGetSampleAttachmentsArray(CMSampleBufferRef s, Boolean c) { (void)c; return s->att; }
static CMTime CMSampleBufferGetPresentationTimeStamp(CMSampleBufferRef s) { return s->pts; }
static CMTime CMSampleBufferGetDecodeTimeStamp(CMSampleBufferRef s) { return s->dts; }
static size_t CMBlockBufferGetDataLength(CMBlockBufferRef b) { return b->len; }
static OSStatus CMBlockBufferGetDataPointer(CMBlockBufferRef b, size_t off, size_t *lat, size_t *tot, char **p) {
	*lat = b->len - off; *tot = b->len; *p = (char *)(uintptr_t)(b->ptr + off); return kCMBlockBufferNoErr;
}
static OSStatus CMBlockBufferCopyDataBytes(CMBlockBufferRef b, size_t off, size_t len, void *dst) {
	memcpy(dst, b->ptr + off, len); return kCMBlockBufferNoErr;
}
static CVReturn CVPixelBufferLockBaseAddress(CVPixelBufferRef pb, uint64_t f) { (void)pb; (void)f; return kCVReturnSuccess; }
static CVReturn CVPixelBufferUnlockBaseAddress(CVPixelBufferRef pb, uint64_t f) { (void)pb; (void)f; return kCVReturnSuccess; }
static void *CVPixelBufferGetBaseAddressOfPlane(CVPixelBufferRef pb, size_t p) { return p == 0 ? pb->y : pb->uv; }
static size_t CVPixelBufferGetBytesPerRowOfPlane(CVPixelBufferRef pb, size_t p) { return p == 0 ? pb->ys : pb->uvs; }

struct mock_dec_obj { struct mock_hdr h; uint8_t storage[8192]; };
static CFTypeID VTVideoDecoderGetClassID(void) { return 0x44454331u; }
static OSStatus CMDerivedObjectCreate(CFAllocatorRef a, const void *vt, CFTypeID cid, CFTypeRef *out) {
	(void)a; (void)vt; (void)cid;
	struct mock_dec_obj *o = calloc(1, sizeof(*o));
	o->h.tid = MK_DEC; o->h.refcnt = 1;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	*out = o;
	return noErr;
}
static void *CMBaseObjectGetDerivedStorage(CFTypeRef o) { return ((struct mock_dec_obj *)(uintptr_t)o)->storage; }

static CFDictionaryRef g_reg_avc = NULL;
static CFDictionaryRef g_reg_hvc1 = NULL;
static CFDictionaryRef g_reg_hev1 = NULL;
static OSStatus VTRegisterVideoDecoderWithInfo(CMVideoCodecType c, CFDictionaryRef info,
    OSStatus (*fn)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *)) {
	(void)fn;
	if (c == kCMVideoCodecType_H264) {
		if (g_reg_avc) CFRelease(g_reg_avc);
		g_reg_avc = (CFDictionaryRef)CFRetain(info);
	} else if (c == kCMVideoCodecType_HEVC) {
		if (g_reg_hvc1) CFRelease(g_reg_hvc1);
		g_reg_hvc1 = (CFDictionaryRef)CFRetain(info);
	} else {
		if (g_reg_hev1) CFRelease(g_reg_hev1);
		g_reg_hev1 = (CFDictionaryRef)CFRetain(info);
	}
	return noErr;
}
static OSStatus VTDecoderSessionSetPixelBufferAttributes(VTDecoderSessionRef s, CFDictionaryRef a) {
	(void)s; (void)a;
	return __atomic_load_n(&g_set_pb_attr_err, __ATOMIC_ACQUIRE);
}
static OSStatus VTDecoderSessionCreatePixelBuffer(VTDecoderSessionRef s, VTDecodeFrameRef ref, CVPixelBufferRef *out) {
	(void)s; (void)ref;
	struct mock_pb *pb = calloc(1, sizeof(*pb));
	pb->h.tid = MK_PB; pb->h.refcnt = 1;
	pb->ys = 1280u; pb->uvs = 1280u;
	pb->y = calloc(1, 1280u * 720u); pb->uv = calloc(1, 1280u * 360u);
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	*out = pb;
	return noErr;
}
static OSStatus VTDecoderSessionEmitDecodedFrame(VTDecoderSessionRef s, VTDecodeFrameRef ref, OSStatus st,
    VTDecodeInfoFlags fl, CVImageBufferRef img) { (void)s; (void)ref; (void)st; (void)fl; (void)img; return noErr; }

static CFStringRef g_dsym_ptrs[32];
static const char *g_dsym_names[32];
static size_t g_dsym_cnt = 0;
static CFStringRef *iris_dec_w21_dlsym(const char *sym) {
	pthread_mutex_lock(&g_mtx);
	for (size_t i = 0; i < g_dsym_cnt; i++) {
		if (strcmp(g_dsym_names[i], sym) == 0) {
			CFStringRef *r = &g_dsym_ptrs[i];
			pthread_mutex_unlock(&g_mtx);
			return r;
		}
	}
	assert(g_dsym_cnt < 32);
	g_dsym_names[g_dsym_cnt] = sym;
	pthread_mutex_unlock(&g_mtx);
	CFStringRef s = mock_cfstr(sym);
	pthread_mutex_lock(&g_mtx);
	g_dsym_ptrs[g_dsym_cnt] = s;
	CFStringRef *r = &g_dsym_ptrs[g_dsym_cnt++];
	pthread_mutex_unlock(&g_mtx);
	return r;
}

static int iris_dec_sys_open(const char *path, int fl) {
	(void)path; (void)fl;
	__atomic_add_fetch(&g_fd_live, 1, __ATOMIC_RELAXED);
	return 79;
}
static int iris_dec_sys_close(int fd) {
	assert(fd == 79);
	int rem = __atomic_sub_fetch(&g_fd_live, 1, __ATOMIC_RELAXED);
	assert(rem >= 0);
	return 0;
}
static uint32_t g_dec_sid = 0;
static int iris_dec_sys_ioctl(int fd, unsigned long cmd, void *arg) {
	assert(fd == 79);
	if (cmd == IRIS_IOC_GET_INFO) {
		struct iris_device_info *info = (struct iris_device_info *)arg;
		info->version = IRIS_ABI_VERSION;
		info->flags = IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT | IRIS_INFO_DECODER | IRIS_INFO_HEVC_MAIN10;
		info->codecs_mask = IRIS_CODEC_MASK_H264 | IRIS_CODEC_MASK_HEVC;
		info->max_width = 4096u; info->max_height = 4096u;
		return 0;
	}
	if (cmd == IRIS_IOC_OPEN_SESSION) {
		int inj = __atomic_load_n(&g_open_errno, __ATOMIC_ACQUIRE);
		if (inj != 0) { errno = inj; return -1; }
		struct iris_session_params *sp = (struct iris_session_params *)arg;
		sp->session_id = __atomic_add_fetch(&g_dec_sid, 1u, __ATOMIC_RELAXED);
		return 0;
	}
	if (cmd == IRIS_IOC_CLOSE_SESSION || cmd == IRIS_IOC_FLUSH_SESSION) return 0;
	if (cmd == IRIS_IOC_DECODE_FRAME) {
		struct iris_decode_frame *req = (struct iris_decode_frame *)arg;
		req->flags = IRIS_FRAME_DECODED;
		req->out_tag = req->in_tag;
		return 0;
	}
	return 0;
}

#include "iris_vt_decoder.c"

static int32_t dec_dict_i32(CFDictionaryRef d, CFStringRef k) {
	CFTypeRef v = CFDictionaryGetValue(d, k);
	assert(v != NULL && CFGetTypeID(v) == MK_NUM);
	return ((CFNumberRef)v)->val;
}

static void test_dec_registration_priority(void) {
	unsetenv("REDWOOD_IRIS_DEC");
	unsetenv("REDWOOD_IRIS_DEC_P010");
	iris_dec_register_once();
	assert(g_reg_avc != NULL && g_reg_hvc1 != NULL && g_reg_hev1 != NULL);

	assert(dec_dict_i32(g_reg_hvc1, kVTVideoDecoderInfo_Rating) == 500);
	assert(dec_dict_i32(g_reg_hvc1, CFSTR("kVTVideoDecoderList_PerformanceRating")) == 500);
	assert(dec_dict_i32(g_reg_hvc1, CFSTR("kVTVideoDecoderList_InstanceLimit")) == 4);
	assert(CFDictionaryGetValue(g_reg_hvc1, CFSTR("kVTVideoDecoder_AllowSandboxedDecode")) == kCFBooleanTrue);
	assert(CFDictionaryGetValue(g_reg_hvc1, CFSTR("kVTVideoDecoder_IsParavirtualizationAware")) == kCFBooleanTrue);
	assert(CFDictionaryGetValue(g_reg_hvc1, CFSTR("kVTVideoDecoder_SupportsTiledDecompression")) == kCFBooleanFalse);
	assert(CFDictionaryGetValue(g_reg_hvc1, CFSTR("kVTVideoDecoderList_IsHardwareAccelerated")) == kCFBooleanTrue);
	assert(CFEqual(CFDictionaryGetValue(g_reg_hvc1, CFSTR("kVTVideoDecoderList_CodecName")),
	    CFSTR("HEVC (Qualcomm Iris VPU 3.5)")));
	CFArrayRef hp = (CFArrayRef)CFDictionaryGetValue(g_reg_hvc1, CFSTR("kVTVideoDecoderInfo_SupportedProfileArray"));
	assert(hp != NULL && CFArrayGetCount(hp) == 2);

	assert(dec_dict_i32(g_reg_avc, CFSTR("kVTVideoDecoderList_PerformanceRating")) == 500);
	CFArrayRef ap = (CFArrayRef)CFDictionaryGetValue(g_reg_avc, CFSTR("kVTVideoDecoderInfo_SupportedProfileArray"));
	assert(ap != NULL && CFArrayGetCount(ap) == 4);

	/* Verify P010 kill-switch trims HEVC SupportedProfileArray to Main [1] only */
	setenv("REDWOOD_IRIS_DEC_P010", "0", 1);
	iris_dec_register_once();
	hp = (CFArrayRef)CFDictionaryGetValue(g_reg_hvc1, CFSTR("kVTVideoDecoderInfo_SupportedProfileArray"));
	assert(hp != NULL && CFArrayGetCount(hp) == 1);
	unsetenv("REDWOOD_IRIS_DEC_P010");

	CFRelease(g_reg_avc);  g_reg_avc = NULL;
	CFRelease(g_reg_hvc1); g_reg_hvc1 = NULL;
	CFRelease(g_reg_hev1); g_reg_hev1 = NULL;
}

static void test_dec_ebusy_and_attr_cleanup(void) {
	CFTypeRef obj = NULL;
	assert(iris_dec_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &obj) == noErr);
	VTDecoderSessionRef fake_sess = (VTDecoderSessionRef)(uintptr_t)0x3000u;
	struct mock_fmt fmt;
	memset(&fmt, 0, sizeof(fmt));
	fmt.h.tid = MK_FMT; fmt.h.refcnt = 1; fmt.h.immortal = true;
	fmt.subtype = kCMVideoCodecType_HEVC;
	fmt.dims.width = 1280; fmt.dims.height = 720;
	fmt.cp = CFSTR("ITU_R_2020"); fmt.tf = CFSTR("ITU_R_2100_HLG"); fmt.ym = CFSTR("ITU_R_2020");

	/* EBUSY -> kVTVideoDecoderNotAvailableNowErr (-12913), zero fd leak */
	__atomic_store_n(&g_open_errno, EBUSY, __ATOMIC_RELEASE);
	assert(iris_dec_vt_start_session(obj, fake_sess, &fmt) == kVTVideoDecoderNotAvailableNowErr);
	assert(__atomic_load_n(&g_fd_live, __ATOMIC_ACQUIRE) == 0);

	/* ENOMEM -> memFullErr */
	__atomic_store_n(&g_open_errno, ENOMEM, __ATOMIC_RELEASE);
	assert(iris_dec_vt_start_session(obj, fake_sess, &fmt) == memFullErr);
	assert(__atomic_load_n(&g_fd_live, __ATOMIC_ACQUIRE) == 0);

	/* SetPixelBufferAttributes error -> cleanly releases HW session & color metadata */
	__atomic_store_n(&g_open_errno, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_set_pb_attr_err, kVTVideoDecoderMalfunctionErr, __ATOMIC_RELEASE);
	assert(iris_dec_vt_start_session(obj, fake_sess, &fmt) == kVTVideoDecoderMalfunctionErr);
	assert(__atomic_load_n(&g_fd_live, __ATOMIC_ACQUIRE) == 0);
	__atomic_store_n(&g_set_pb_attr_err, noErr, __ATOMIC_RELEASE);

	/* Normal recovery */
	assert(iris_dec_vt_start_session(obj, fake_sess, &fmt) == noErr);
	assert(__atomic_load_n(&g_fd_live, __ATOMIC_ACQUIRE) == 1);
	iris_dec_vt_invalidate(obj);
	iris_dec_vt_finalize(obj);
	CFRelease(obj);
	assert(__atomic_load_n(&g_fd_live, __ATOMIC_ACQUIRE) == 0);
}

#ifdef W21_TSAN_STRESS
static void *dec_tsan_thread(void *arg) {
	int tid = *(int *)arg;
	VTDecoderSessionRef fake_sess = (VTDecoderSessionRef)(uintptr_t)(0x4000u + (uintptr_t)tid);
	struct mock_fmt fmt;
	memset(&fmt, 0, sizeof(fmt));
	fmt.h.tid = MK_FMT; fmt.h.refcnt = 1; fmt.h.immortal = true;
	fmt.subtype = kCMVideoCodecType_HEVC;
	fmt.dims.width = 1280; fmt.dims.height = 720;
	uint8_t sample_bytes[12] = { 0,0,0,8, 0x26,0x01, 1,2,3,4,5,6 };
	struct mock_blk blk = { { MK_BLK, 1, true }, sample_bytes, sizeof(sample_bytes) };
	struct mock_smp smp = { { MK_SMP, 1, true }, &blk, NULL, { 1, 30, 1, 0 }, { 1, 30, 1, 0 } };
	for (int i = 0; i < 30; i++) {
		CFTypeRef obj = NULL;
		assert(iris_dec_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &obj) == noErr);
		assert(iris_dec_vt_start_session(obj, fake_sess, &fmt) == noErr);
		VTDecodeInfoFlags ifl = 0;
		assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)(i + 1), &smp, 0, &ifl) == noErr);
		assert(iris_dec_vt_can_accept_format(obj, &fmt));
		iris_dec_vt_invalidate(obj);
		iris_dec_vt_finalize(obj);
		CFRelease(obj);
	}
	return NULL;
}
#endif

int main(void) {
	test_dec_registration_priority();
	test_dec_ebusy_and_attr_cleanup();
#ifdef W21_TSAN_STRESS
	pthread_t th[4];
	int ids[4] = { 0, 1, 2, 3 };
	for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, dec_tsan_thread, &ids[i]);
	for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
#endif
	assert(__atomic_load_n(&g_fd_live, __ATOMIC_ACQUIRE) == 0);
	assert(__atomic_load_n(&g_cf_live, __ATOMIC_ACQUIRE) == 0);
	for (size_t i = 0; i < g_str_n; i++) free(g_strs[i].s);
	printf("DEC_W21_OK\n");
	return 0;
}
'''


def write_stub_headers(tmp: Path) -> None:
    sys_dir = tmp / "sys"
    sys_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(KERNEL_SYS_DIR / "nx789j_iris.h", sys_dir / "nx789j_iris.h")
    (sys_dir / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")


def gate_2_kernel_stats(tmp: Path, compilers: list[str]) -> str:
    print("[Gate 2] Kernel hw.nx789j_iris_stats (clang + gcc ASan+LSan+UBSan & 4T TSan) ...")
    src = tmp / "w21_kernel_stats.c"
    src.write_text(KERNEL_STATS_TEST_C, encoding="utf-8")
    arch = platform.machine()
    has_setarch = shutil.which("setarch") is not None
    clean_stats = ""

    for cc in compilers:
        cc_tag = Path(cc).name
        out_asan = tmp / f"w21_kstats_{cc_tag}_asan"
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
        assert rp.returncode == 0 and "KERNEL_W21_STATS_OK" in rp.stdout, f"{cc} kernel ASan run failed:\n{rp.stdout}\n{rp.stderr}"
        for ln in rp.stdout.splitlines():
            if ln.startswith("C2PY_W21_STATS_CLEAN: "):
                clean_stats = ln.split("C2PY_W21_STATS_CLEAN: ", 1)[1].strip()
        print(f"  [PASS] {cc_tag} kernel ASan+LSan+UBSan: KERNEL_W21_STATS_OK")

        out_tsan = tmp / f"w21_kstats_{cc_tag}_tsan"
        cp2 = run_cmd([
            cc, "-std=c11", "-O1", "-g", "-DW21_TSAN_STRESS=1",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            f"-I{tmp}", f"-I{KERNEL_DEV_DIR}", f"-I{KERNEL_SYS_DIR}",
            str(src), "-o", str(out_tsan), "-lpthread",
        ])
        assert cp2.returncode == 0, f"{cc} kernel TSan compile failed:\n{cp2.stdout}\n{cp2.stderr}"
        argv = (["setarch", arch, "-R", str(out_tsan)] if has_setarch else [str(out_tsan)])
        env2 = os.environ.copy()
        env2["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        rp2 = run_cmd(argv, env=env2)
        assert rp2.returncode == 0 and "KERNEL_W21_STATS_OK" in rp2.stdout, f"{cc} kernel TSan run failed:\n{rp2.stdout}\n{rp2.stderr}"
        print(f"  [PASS] {cc_tag} kernel TSan 4T: KERNEL_W21_STATS_OK")

    assert clean_stats, "C2PY_W21_STATS_CLEAN line not captured"
    return clean_stats


def gate_3_userland_vt_priority(tmp: Path, compilers: list[str]) -> None:
    print("[Gate 3] Userland VT priority, encoder_specification & EBUSY (clang + gcc ASan+LSan+UBSan & 4T TSan) ...")
    enc_src = tmp / "w21_enc_vt.c"
    dec_src = tmp / "w21_dec_vt.c"
    enc_src.write_text(USERLAND_ENC_W21_TEST_C, encoding="utf-8")
    dec_src.write_text(USERLAND_DEC_W21_TEST_C, encoding="utf-8")
    arch = platform.machine()
    has_setarch = shutil.which("setarch") is not None

    for cc in compilers:
        cc_tag = Path(cc).name
        for name, src, token in (
            ("enc", enc_src, "ENC_W21_OK"),
            ("dec", dec_src, "DEC_W21_OK"),
        ):
            out_asan = tmp / f"w21_{name}_{cc_tag}_asan"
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
            print(f"  [PASS] {cc_tag} ASan+LSan+UBSan ({name}): {token}")

            out_tsan = tmp / f"w21_{name}_{cc_tag}_tsan"
            cp2 = run_cmd([
                cc, "-std=c11", "-O1", "-g", "-DW21_TSAN_STRESS=1",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                f"-I{tmp}", f"-I{USERLAND_DIR}", f"-I{KERNEL_SYS_DIR}",
                str(src), "-o", str(out_tsan), "-lpthread", "-lm",
            ])
            assert cp2.returncode == 0, f"{cc} {name} TSan compile failed:\n{cp2.stdout}\n{cp2.stderr}"
            argv = (["setarch", arch, "-R", str(out_tsan)] if has_setarch else [str(out_tsan)])
            env2 = os.environ.copy()
            env2["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            rp2 = run_cmd(argv, env=env2)
            assert rp2.returncode == 0 and token in rp2.stdout, f"{cc} {name} TSan run failed:\n{rp2.stdout}\n{rp2.stderr}"
            print(f"  [PASS] {cc_tag} TSan 4T ({name}): {token}")


def gate_4_verifier_and_cross_compile(tmp: Path, clean_stats: str) -> None:
    print("[Gate 4] C->Python verify_iris_video_e2e.py + XNU arm64e 3-TU + iOS arm64e PAC00 ...")

    # 4A. 9/9 offline fixtures verbatim
    cp = run_cmd([sys.executable, str(VERIFY_SCRIPT), "--offline-fixture", "all", "--json"])
    assert cp.returncode == 0, f"offline-fixture all failed:\n{cp.stdout}\n{cp.stderr}"
    fx_res = json.loads(cp.stdout)
    assert fx_res["passed"] is True and fx_res["fixtures_total"] == 9 and fx_res["fixtures_matched"] == 9

    # 4B. C->Python hw.nx789j_iris_stats positive + 5 negative fault injections
    pos_log = f"  [after] hw.nx789j_iris_stats: {clean_stats}\n"
    cp_pos = run_cmd(
        [sys.executable, str(VERIFY_SCRIPT), "--stdin", "--require-stats", "--json", "--fail-on-regression"],
        stdin_text=pos_log,
    )
    assert cp_pos.returncode == 0, f"stats-only positive failed:\n{cp_pos.stdout}\n{cp_pos.stderr}"
    d_pos = json.loads(cp_pos.stdout)
    assert d_pos["passed"] is True and d_pos["runs"][0]["stats_after"]["p010_sess"] == 2

    for bad_field in ("faults=0", "hangs=0", "timeouts=0", "oob_drops=0", "smmu_tlb_fails=0"):
        bad_key = bad_field.split("=")[0]
        bad_log = f"  [after] hw.nx789j_iris_stats: {clean_stats.replace(bad_field, f'{bad_key}=1', 1)}\n"
        cp_neg = run_cmd(
            [sys.executable, str(VERIFY_SCRIPT), "--stdin", "--require-stats", "--json", "--fail-on-regression"],
            stdin_text=bad_log,
        )
        assert cp_neg.returncode != 0, f"failed to catch {bad_key}=1!"
        d_neg = json.loads(cp_neg.stdout)
        assert any("iris_stats_zero_faults" in r for r in d_neg["runs"][0]["failure_reasons"]), d_neg

    # 4C. Mock hot.py --live --com7 COM7 --require-stats (verifies both diag + stats queried RO)
    mock_hot = tmp / "mock_hot.py"
    log_calls = tmp / "hot_calls.json"
    mock_hot.write_text(
        f"""import json, sys
p = {str(log_calls)!r}
calls = json.loads(open(p).read()) if __import__('os').path.exists(p) else []
calls.append(sys.argv[1:])
open(p, 'w').write(json.dumps(calls))
if sys.argv[-1] == 'hw.nx789j_iris_diag':
    print('status=0: fw=1 hw=1 active=0 enc_sess=1 enc_frames=2 enc_avg_us=1000 enc_max_us=1200 dec_sess=1 dec_frames=2 last_err=0 dec_avg_us=900 dec_max_us=1100 rpmh_active=0 dma_live=0 mc0_kbps=0')
elif sys.argv[-1] == 'hw.nx789j_iris_stats':
    print('status=0: {clean_stats}')
else:
    sys.exit(2)
""",
        encoding="utf-8",
    )
    cp_live = run_cmd([
        sys.executable, str(VERIFY_SCRIPT),
        "--live", "--com7", "COM7", "--require-stats", "--hot-py", str(mock_hot), "--json",
    ])
    assert cp_live.returncode == 0, f"live --require-stats failed:\n{cp_live.stdout}\n{cp_live.stderr}"
    calls = json.loads(log_calls.read_text(encoding="utf-8"))
    assert calls == [
        ["--port", "COM7", "sysctl", "hw.nx789j_iris_diag"],
        ["--port", "COM7", "sysctl", "hw.nx789j_iris_stats"],
    ], f"unexpected hot.py argv sequence: {calls}"
    print("  [PASS] 4A-4C: verify_iris_video_e2e.py 9/9 fixtures + stats pos + 5/5 neg + live COM7 dual sysctl")

    # 4D. Real XNU-12377 arm64e 3-TU strict compile (FP_ARITH=0, 0 ___udivti3, frame<=2048 B, dual sysctl + closure)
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
                    cmd.extend(["-o", str(obj_p)]); i += 1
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
            print(f"  [PASS] 4D XNU arm64e {obj_p.name}: {obj_p.stat().st_size} B, FP_ARITH=0, 0 ___udivti3, frame<=2048 B")

        assert "_iris_format_stats" in all_defs, "missing _iris_format_stats"
        assert "_iris_format_diag" in all_defs, "missing _iris_format_diag"
        assert "_sysctl__hw_nx789j_iris_stats" in all_defs, "missing _sysctl__hw_nx789j_iris_stats"
        assert "_sysctl__hw_nx789j_iris_diag" in all_defs, "missing _sysctl__hw_nx789j_iris_diag"
        if mk_syms:
            missing = [f"{n}:{s}" for n, u in obj_undefs for s in sorted(u) if s not in all_defs]
            assert not missing, f"unresolved kernel syms: {missing}"
            tot = sum(len(u) for _, u in obj_undefs)
            print(f"  [PASS] 4D XNU 3-TU symbol closure: {tot}/{tot} syms closed (dual sysctl verified)")
    else:
        print(f"  [SKIP] 4D: XNU compile records not present under {bsd_dir}")

    # 4E. Real iOS arm64e PAC00 libredwood-vt.dylib + iris_dec_test + iris_enc_test.o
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
        cenv = os.environ.copy()
        cenv["PATH"] = f"{XNU_BASE / 'host-bin'}:/opt/unixnu-linux/CommandLineTools/usr/bin:" + cenv.get("PATH", "")

        vt_dylib = tmp / "libredwood-vt.dylib"
        cp_vt = run_cmd([
            xnu_clang, "-arch", "arm64e", "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
            "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
            "-DIRIS_VT_PLUGIN_BUILD", "-install_name", "/redwood/lib/libredwood-vt.dylib",
            f"-I{KERNEL_SYS_DIR}", f"-I{USERLAND_DIR}",
            "-framework", "CoreFoundation", "-framework", "CoreMedia",
            "-framework", "CoreVideo", "-framework", "VideoToolbox", "-lm",
            str(USERLAND_DIR / "iris_vt_plugin.c"),
            str(USERLAND_DIR / "iris_vt_decoder.c"),
            str(USERLAND_DIR / "iris_vt_encoder.c"),
            "-o", str(vt_dylib),
        ], env=cenv)
        assert cp_vt.returncode == 0, f"libredwood-vt.dylib compile failed:\n{cp_vt.stdout}\n{cp_vt.stderr}"

        dec_bin = tmp / "iris_dec_test"
        cp_dec = run_cmd([
            xnu_clang, "-arch", "arm64e", "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
            "-Os", "-Wall", "-Wextra", "-Werror",
            f"-I{KERNEL_SYS_DIR}", f"-I{USERLAND_DIR}",
            "-framework", "CoreFoundation", "-framework", "CoreMedia",
            "-framework", "CoreVideo", "-framework", "VideoToolbox", "-lpthread",
            str(USERLAND_DIR / "iris_dec_test.c"),
            "-o", str(dec_bin),
        ], env=cenv)
        assert cp_dec.returncode == 0, f"iris_dec_test compile failed:\n{cp_dec.stdout}\n{cp_dec.stderr}"

        enc_obj = tmp / "iris_enc_test.o"
        cp_enc = run_cmd([
            xnu_clang, "-arch", "arm64e", "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
            "-Os", "-c", "-Wall", "-Wextra", "-Werror",
            f"-I{KERNEL_SYS_DIR}", f"-I{USERLAND_DIR}",
            str(USERLAND_DIR / "iris_enc_test.c"),
            "-o", str(enc_obj),
        ], env=cenv)
        assert cp_enc.returncode == 0, f"iris_enc_test.c compile failed:\n{cp_enc.stdout}\n{cp_enc.stderr}"

        for b in (vt_dylib, dec_bin):
            if codesign_bin:
                assert run_cmd([codesign_bin, "-f", "-s", "-", str(b)], env=cenv).returncode == 0
                assert run_cmd([codesign_bin, "-v", str(b)], env=cenv).returncode == 0
            if shutil.which("file"):
                ft = run_cmd(["file", str(b)], env=cenv)
                assert "arm64e" in ft.stdout and "PAC00" in ft.stdout
            if otool_bin:
                ocmd = [otool_bin, "-L", str(b)] if Path(otool_bin).name == "otool" else [otool_bin, "--macho", "--dylibs-used", str(b)]
                ot = run_cmd(ocmd, env=cenv)
                assert ot.returncode == 0 and "PrivateFrameworks" not in ot.stdout
                if b == vt_dylib:
                    assert "Metal" not in ot.stdout
        nm_vt = run_cmd([nm_bin, "-gU", str(vt_dylib)], env=cenv)
        for sym in ("_H8Register", "_HEVCH9EncoderRegister", "_nx789j_vt_register_decoders", "_nx789j_vt_register_encoders"):
            assert sym in nm_vt.stdout, f"missing export {sym}"
        assert b"hw.nx789j_iris_stats" in dec_bin.read_bytes()
        assert b"hw.nx789j_iris_stats" in enc_obj.read_bytes()
        print(f"  [PASS] 4E: iOS arm64e PAC00 libredwood-vt.dylib ({vt_dylib.stat().st_size} B), iris_dec_test ({dec_bin.stat().st_size} B) & iris_enc_test.o ({enc_obj.stat().st_size} B), 0 PrivateFrameworks")
    else:
        print("  [SKIP] 4E: xnu-clang or iPhoneOS.sdk not present on host")


def main() -> int:
    gate_1_static_and_symbols()
    compilers = find_compilers()
    with tempfile.TemporaryDirectory(prefix="iris_w21_") as td:
        tmp = Path(td)
        write_stub_headers(tmp)
        clean_stats = gate_2_kernel_stats(tmp, compilers)
        gate_3_userland_vt_priority(tmp, compilers)
        gate_4_verifier_and_cross_compile(tmp, clean_stats)
    print("=== WAVE 21 IRIS STATS & VT PRIORITY SUITE: ALL PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
