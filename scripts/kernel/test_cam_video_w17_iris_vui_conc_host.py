#!/usr/bin/env python3
"""Video Wave 17 host ASan+LSan+UBSan, 4T TSan & arm64e cross-compile gate for SM8750 Iris VPU v3.5:
  1. Static hygiene, UAPI ABI preservation & Wave 17 contracts (pure LF, 0 PrivateFrameworks,
     0 Metal, 0 "MM0"/SVS/OFF, exact 3 boot-args, 23G90 CoreVideo/CoreMedia TBD symbols).
  2. Real kernel nx789j_iris.c + nx789j_iris_hw.c + nx789j_iris_hfi.c + nx789j_iris_enc.inc
     (clang + gcc, ASan+LSan+UBSan & 4T TSan):
       - W17-K1: Exact ITU-T H.273 HFI_PROP_SIGNAL_COLOR_INFO packing across Display P3 ('420v',
         '420f'+BT.601, sRGB), DCI-P3, BT.709, BT.601, BT.2020 HLG/PQ, invalid CICP fail-safe,
         and exact HFI wire-packet verification on OPEN_SESSION.
       - W17-K2: Cross-PID PSC DMA pool isolation (PID A decoder PSC triggered during PID B
         encoder MSGQ drain allocates/pools exclusively under PID A, 0 cross-PID hits) +
         dead-PID pooled DMA reclamation even while another PID holds /dev/redwood-iris open.
       - W17-K3: Multi-session 4-way concurrent encode+decode isolation, stale packet_id reply
         rejection, separate-message HFI_PROP_PICTURE_TYPE -> IRIS_ENC_OUT_KEYFRAME preservation,
         IRIS_ENC_OUT_MORE_READY multi-packet hint, Stage-2 Frame-0 NEED_MORE under MSGQ flood,
         0 faults / 0 hangs / 0 OOB drops / dma_live=0 / kmem_live=0 / rpmh_active=0.
       - W17-K4: Dynamic IRIS_IOC_SET_ENC_PARAM runtime FPS (HFI_PROP_FRAME_RATE Q16 + dynamic
         MC0 BW upgrade/downgrade + EINVAL on fps=0) and Force-IDR (HFI_PROP_REQUEST_SYNC_FRAME).
       - W17-K-TSAN: 4T concurrent mixed decode + encode + runtime params + diag/stats stress.
  3. Real userland iris_vt_encoder.c + iris_vt_decoder.c (clang + gcc, ASan+LSan+UBSan & 4T TSan):
       - W17-U-ENC: Display P3 ('420v'/'420f'/sRGB/10-bit P3_D65 never overwritten to BT.2020 HLG),
         DCI-P3, BT.709, BT.601, BT.2020 HLG/PQ exact IRIS_COLOR_PACK_CICP + CMFormatDescription
         extensions (HEVC + H.264 CMVideoFormatDescriptionCreate fallback), DataRateLimits cap
         (pre-open + mid-session + clear), runtime ExpectedFrameRate -> IRIS_ENC_RT_FLAG_SET_FPS,
         ForceKeyFrame (CFBoolean + CFNumber), MORE_READY drain + 0 steady-state wasted POLLs,
         and 4T TSan stress (0 races, cf_live=0, fd_live=0).
       - W17-U-DEC: Bit-accurate H.264 & HEVC SPS VUI RBSP parser (incl. High scaling matrix,
         HEVC Main10 multi-RPS/long-term-ref, emulation-prevention 00 00 03), VUI-only streams
         (0 container colr) driving Display P3 / BT.709 / BT.601 / BT.2020 HLG/PQ attachments &
         pre-SetPixelBufferAttributes full-range ('420f'/'xf20'), container override precedence,
         in-band SPS VUI fallback, can_accept_format() rejection on color/range transitions,
         10,000-iter adversarial fuzz on H.264 & HEVC SPS VUI parsers, and 4T TSan stress.
  4. Real XNU-12377 arm64e 3-TU strict compile (FP_ARITH=0, 0 ___udivti3, frame<=2048 B, 100%
     symbol closure) + real iOS arm64e PAC00 libredwood-vt.dylib (4 exact exports, 0 PrivateFrameworks,
     0 Metal, _CVBufferSetAttachments & _CMVideoFormatDescriptionCreate linked, codesign -v PASS).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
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


def gate_1_static_and_contracts() -> None:
    print("[Gate 1] Static hygiene, UAPI ABI invariants & Wave 17 VUI/concurrency contracts ...")
    files = [
        KERNEL_SYS_DIR / "nx789j_iris.h",
        KERNEL_DEV_DIR / "nx789j_iris_private.h",
        KERNEL_DEV_DIR / "nx789j_iris.c",
        KERNEL_DEV_DIR / "nx789j_iris_hw.c",
        KERNEL_DEV_DIR / "nx789j_iris_hfi.c",
        KERNEL_DEV_DIR / "nx789j_iris_enc.inc",
        USERLAND_DIR / "iris_vt_decoder.c",
        USERLAND_DIR / "iris_vt_encoder.c",
        Path(__file__).resolve(),
    ]
    stale_tok = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p.name}"
        assert stale_tok not in raw.lower(), f"stale token in {p.name}"

    uapi_h = (KERNEL_SYS_DIR / "nx789j_iris.h").read_text(encoding="utf-8")
    priv_h = (KERNEL_DEV_DIR / "nx789j_iris_private.h").read_text(encoding="utf-8")
    iris_c = (KERNEL_DEV_DIR / "nx789j_iris.c").read_text(encoding="utf-8")
    hw_c = (KERNEL_DEV_DIR / "nx789j_iris_hw.c").read_text(encoding="utf-8")
    hfi_c = (KERNEL_DEV_DIR / "nx789j_iris_hfi.c").read_text(encoding="utf-8")
    enc_inc = (KERNEL_DEV_DIR / "nx789j_iris_enc.inc").read_text(encoding="utf-8")
    dec_c = (USERLAND_DIR / "iris_vt_decoder.c").read_text(encoding="utf-8")
    enc_c = (USERLAND_DIR / "iris_vt_encoder.c").read_text(encoding="utf-8")

    # RPMh / boot-arg / PrivateFrameworks / Metal non-regression
    assert '"MM0"' not in hw_c
    assert "HAKIOS_RPMPD_LEVEL_SVS" not in hw_c
    assert "HAKIOS_RPMPD_LEVEL_OFF" not in hw_c
    bootargs_found = sorted(set(re.findall(r'PE_parse_boot_argn\("([^"]+)"', hw_c + iris_c + hfi_c)))
    assert bootargs_found == ["iris_hw", "lowdma", "lowdma_mb"], f"unexpected boot-args: {bootargs_found}"
    for nm, src in (("iris_vt_decoder.c", dec_c), ("iris_vt_encoder.c", enc_c)):
        assert "PrivateFrameworks" not in src, f"PrivateFrameworks forbidden in {nm}"
        assert "Metal" not in src, f"Metal forbidden in {nm}"

    # Wave 17 UAPI & kernel contracts
    for sym in (
        "IRIS_COLOR_SPACE_BT601",
        "IRIS_COLOR_FLAG_EXACT_CICP",
        "IRIS_COLOR_PACK_CICP",
        "IRIS_ENC_OUT_MORE_READY",
        "IRIS_ENC_RT_FPS_MASK",
        "IRIS_ENC_RT_FLAG_SET_FPS",
        "IRIS_ENC_RT_FLAG_FORCE_IDR",
    ):
        assert sym in uapi_h, f"missing {sym} in nx789j_iris.h"

    for sym in (
        "HFI_PRIMARIES_SMPTE_RP431_2",
        "HFI_TRANSFER_BT601",
        "HFI_MATRIX_COEFF_BT601",
        "iris_h273_primaries_valid",
        "iris_h273_transfer_valid",
        "iris_h273_matrix_valid",
        "iris_dma_get_owner_pid",
    ):
        assert sym in priv_h, f"missing {sym} in nx789j_iris_private.h"

    assert "iris_reap_dead_pool_entries_locked" in iris_c
    assert "IRIS_ENC_RT_FLAG_SET_FPS" in iris_c
    assert "iris_dec_start_output_inner" in hfi_c
    assert "pkt->packet_id == wait->packet_id" in hfi_c
    assert "s->last_picture_type = 0u;" in hfi_c
    assert "received == 0 && s->enc_out_head == s->enc_out_tail" in enc_inc
    assert "IRIS_ENC_OUT_MORE_READY" in enc_inc
    assert "IRIS_ENC_RT_FLAG_SET_FPS" in enc_inc
    assert "IRIS_ENC_RT_FLAG_FORCE_IDR" in enc_inc

    # Wave 17 userland contracts
    assert "REDWOOD_IRIS_W17_VUI_ENC_CORE_BEGIN" in enc_c
    assert "iris_enc_resolve_cicp_from_names" in enc_c
    assert "iris_enc_effective_bitrate_locked" in enc_c
    assert "IRIS_ENC_OUT_MORE_READY" in enc_c
    assert "REDWOOD_IRIS_W17_VUI_DEC_CORE_BEGIN" in dec_c
    assert "iris_dec_parse_h264_sps_vui" in dec_c
    assert "iris_dec_parse_hevc_sps_vui" in dec_c
    assert "iris_dec_extract_annexb_sps_vui" in dec_c

    cv_tbd = IOS_SDK / "System/Library/Frameworks/CoreVideo.framework/CoreVideo.tbd"
    cm_tbd = IOS_SDK / "System/Library/Frameworks/CoreMedia.framework/CoreMedia.tbd"
    if cv_tbd.is_file() and cm_tbd.is_file():
        assert "_CVBufferSetAttachments" in cv_tbd.read_text(encoding="utf-8", errors="replace")
        assert "_CMVideoFormatDescriptionCreate" in cm_tbd.read_text(encoding="utf-8", errors="replace")
        print("  [PASS] Gate 1: hygiene/ABI/Wave-17 contracts clean + 23G90 CoreVideo/CoreMedia TBD verified")
    else:
        print("  [PASS] Gate 1: hygiene/ABI/Wave-17 contracts clean (SDK TBD check skipped outside xiaoxin)")


KERNEL_W17_TEST_C = r'''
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

/* UAPI ABI size invariants must never drift */
_Static_assert(sizeof(struct iris_session_params) == 48u, "iris_session_params ABI changed");
_Static_assert(sizeof(struct iris_enc_runtime_params) == 16u, "iris_enc_runtime_params ABI changed");
_Static_assert(sizeof(struct iris_encode_frame) == 72u, "iris_encode_frame ABI changed");
_Static_assert(sizeof(struct iris_decode_frame) == 56u, "iris_decode_frame ABI changed");

static pthread_mutex_t g_iris_mtx = PTHREAD_MUTEX_INITIALIZER;
static void iris_lock_acquire(void) { pthread_mutex_lock(&g_iris_mtx); }
static void iris_lock_release(void) { pthread_mutex_unlock(&g_iris_mtx); }
static int iris_caller_pid(struct proc *p) { return p ? p->pid : 0; }
static int g_dead_pid = -1;
static bool iris_pid_alive(int pid) { return pid > 0 && pid != g_dead_pid; }

static uint64_t g_now_us = 100000ULL;
static uint64_t g_mock_slow_psc_us = 0ULL;
static bool g_mock_delayed_f0_armed = false;
static uint32_t g_mock_delayed_f0_sid = 0u;
static uint64_t g_mock_delayed_f0_tag = 0ULL;
static uint64_t g_mock_delayed_f0_ready_us = 0ULL;
static void mock_try_deliver_delayed_f0(void);
uint64_t iris_now_us(void) { return __atomic_add_fetch(&g_now_us, 10ULL, __ATOMIC_RELAXED); }
void iris_sleep_us(uint32_t us) {
	__atomic_add_fetch(&g_now_us, (uint64_t)us, __ATOMIC_RELAXED);
	mock_try_deliver_delayed_f0();
}
void iris_cache_clean_inval(const void *addr, size_t len) { (void)addr; (void)len; }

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

#define MOCK_ALLOC_MAX 4096u
struct mock_kmem_rec {
	void    *ptr;
	uint32_t size;
	uint64_t pa_base;
	bool     live;
};
static struct mock_kmem_rec g_kmem[MOCK_ALLOC_MAX];
static uint32_t g_kmem_live = 0u;
static uint64_t g_next_pa = 0x100000000ULL;

bool iris_host_hw_kmem_alloc(vm_offset_t *kva_out, uint32_t size) {
	uint32_t aligned = (size + 16383u) & ~16383u;
	void *p = NULL;
	if (posix_memalign(&p, 16384u, aligned) != 0 || p == NULL) return false;
	memset(p, 0, aligned);
	for (uint32_t i = 0; i < MOCK_ALLOC_MAX; i++) {
		if (!g_kmem[i].live) {
			g_kmem[i].ptr = p;
			g_kmem[i].size = size;
			g_kmem[i].pa_base = g_next_pa;
			g_kmem[i].live = true;
			g_next_pa += (uint64_t)aligned + 16384ULL;
			g_kmem_live++;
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
	if (g_mock_slow_psc_us > 0ULL) {
		__atomic_add_fetch(&g_now_us, g_mock_slow_psc_us, __ATOMIC_RELAXED);
	}
	return true;
}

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

/* ---- Capturing HFI Gen2 Mock Firmware ------------------------------------------------------- */

static uint32_t g_wire_last_color_info = 0u;
static uint32_t g_wire_last_frame_rate = 0u;
static uint32_t g_wire_last_frame_rate_port = 0u;
static uint32_t g_wire_sync_req_count = 0u;
static uint32_t g_wire_sync_req_val = 0u;
static uint32_t g_wire_sync_req_port = 0u;
static uint32_t g_wire_last_bitrate = 0u;
static uint32_t g_wire_last_gop = 0u;
static uint32_t g_wire_last_comv_count = 0u;
static uint32_t g_mock_psc_min_count = 4u;

static bool g_mock_defer_psc_push = false;
static uint32_t g_mock_deferred_psc_wire_sid = 0u;
static bool g_mock_separate_pictype_idr = false;
static bool g_mock_enc_burst_two = false;
static bool g_mock_enc_stage2_delay_first = false;
static uint32_t g_mock_enc_stage2_seen = 0u;
static bool g_mock_inject_stale_resume_reply = false;
static bool g_mock_stop_echo_start_id = false;
static uint32_t g_mock_last_start_pkt_id = 0u;
static bool g_mock_flood_dec_on_enc = false;
static uint32_t g_mock_flood_dec_wire_sid = 0u;

static void mock_msgq_push(const uint8_t *msg, uint32_t len) {
	struct hfi_queue_header *qh = iris_qhdr(1u);
	uint32_t *ring = iris_qring(IRIS_HFI_MSGQ_OFF);
	uint32_t dwords = len / 4u;
	uint32_t wr = qh->write_idx;
	uint32_t first = IRIS_HFI_Q_DWORDS - wr;
	if (first > dwords) first = dwords;
	memcpy(&ring[wr], msg, first * 4u);
	if (dwords > first) memcpy(&ring[0], msg + first * 4u, (dwords - first) * 4u);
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
	pkt_add_u32(&b, HFI_PROP_LUMA_CHROMA_BIT_DEPTH, 0u, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM,
	    s->is_10bit ? 0x000a000au : 0x00080008u);
	pkt_add_u32(&b, HFI_PROP_BUFFER_FW_MIN_OUTPUT_COUNT, 0u, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM,
	    g_mock_psc_min_count ? g_mock_psc_min_count : 4u);
	pkt_add_u32(&b, HFI_PROP_SIGNAL_COLOR_INFO, 0u, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, 0x350c0101u);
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

static void mock_send_pictype_msg(uint32_t sid, uint32_t pic_type) {
	struct iris_pkt_buf b;
	pkt_begin(&b, sid);
	pkt_add_u32(&b, HFI_PROP_PICTURE_TYPE, 0u, HFI_PAYLOAD_U32, HFI_PORT_BITSTREAM, pic_type);
	mock_msgq_push(b.bytes, b.used);
}

static void mock_try_deliver_delayed_f0(void) {
	if (!g_mock_delayed_f0_armed || g_mock_delayed_f0_sid == 0u) return;
	if (__atomic_load_n(&g_now_us, __ATOMIC_RELAXED) < g_mock_delayed_f0_ready_us) return;
	struct iris_session *s = iris_wire_session(g_mock_delayed_f0_sid);
	if (s == NULL || (s->started_ports & (1u << HFI_PORT_RAW)) == 0u) return;
	for (uint32_t r = 0; r < s->raw_count; r++) {
		if (s->raw_state[r] == IRIS_BUF_QUEUED) {
			struct hfi_buffer rhb;
			memset(&rhb, 0, sizeof(rhb));
			rhb.type = HFI_BUFFER_RAW;
			rhb.index = r;
			rhb.base_address = s->raw[r].iova;
			rhb.buffer_size = s->raw[r].size;
			memset((void *)s->raw[r].kva, 0x55u, s->raw[r].size);
			mock_send_buf_done(s->wire_session_id, HFI_PORT_RAW, &rhb, s->raw[r].size, g_mock_delayed_f0_tag);
			g_mock_delayed_f0_armed = false;
			return;
		}
	}
}

static void mock_vpu_process_cmdq(void) {
	if (g_iris.uc_region.kva == 0) return;
	struct hfi_queue_header *qh = iris_qhdr(0u);
	uint32_t *ring = iris_qring(IRIS_HFI_CMDQ_OFF);
	uint8_t buf[2048];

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
			if (pkt->size < sizeof(*pkt) || off + pkt->size > byte_len) break;
			if (pkt->type == HFI_PROP_SIGNAL_COLOR_INFO && pkt->size >= sizeof(*pkt) + 4u) {
				memcpy(&g_wire_last_color_info, (const uint8_t *)pkt + sizeof(*pkt), 4u);
			} else if (pkt->type == HFI_PROP_FRAME_RATE && pkt->size >= sizeof(*pkt) + 4u) {
				memcpy(&g_wire_last_frame_rate, (const uint8_t *)pkt + sizeof(*pkt), 4u);
				g_wire_last_frame_rate_port = pkt->port;
			} else if (pkt->type == HFI_PROP_REQUEST_SYNC_FRAME && pkt->size >= sizeof(*pkt) + 4u) {
				memcpy(&g_wire_sync_req_val, (const uint8_t *)pkt + sizeof(*pkt), 4u);
				g_wire_sync_req_port = pkt->port;
				g_wire_sync_req_count++;
			} else if (pkt->type == HFI_PROP_TOTAL_BITRATE && pkt->size >= sizeof(*pkt) + 4u) {
				memcpy(&g_wire_last_bitrate, (const uint8_t *)pkt + sizeof(*pkt), 4u);
			} else if (pkt->type == HFI_PROP_MAX_GOP_FRAMES && pkt->size >= sizeof(*pkt) + 4u) {
				memcpy(&g_wire_last_gop, (const uint8_t *)pkt + sizeof(*pkt), 4u);
			} else if (pkt->type == HFI_PROP_COMV_BUFFER_COUNT && pkt->size >= sizeof(*pkt) + 4u) {
				memcpy(&g_wire_last_comv_count, (const uint8_t *)pkt + sizeof(*pkt), 4u);
			} else if (pkt->type == HFI_CMD_DRAIN) {
				mock_send_reply(hdr->session_id, HFI_CMD_DRAIN, pkt->port, pkt->packet_id);
				struct iris_pkt_buf db;
				pkt_begin(&db, hdr->session_id);
				pkt_add(&db, HFI_INFO_HFI_FLAG_DRAIN_LAST, HFI_FW_FLAGS_SUCCESS, HFI_PAYLOAD_NONE, pkt->port, NULL, 0);
				mock_msgq_push(db.bytes, db.used);
			} else if (pkt->type == HFI_CMD_START) {
				g_mock_last_start_pkt_id = pkt->packet_id;
				if (pkt->port == HFI_PORT_RAW && g_mock_delayed_f0_armed &&
				    s != NULL && s->wire_session_id == g_mock_delayed_f0_sid) {
					g_mock_delayed_f0_ready_us = __atomic_load_n(&g_now_us, __ATOMIC_RELAXED) + 2500ULL;
				}
			} else if (pkt->type == HFI_CMD_STOP || pkt->type == HFI_CMD_CLOSE || pkt->type == HFI_CMD_RESUME) {
				if (pkt->type == HFI_CMD_RESUME && g_mock_inject_stale_resume_reply) {
					g_mock_inject_stale_resume_reply = false;
					/* Stale reply with wrong packet_id MUST be ignored by iris_wait_reply! */
					mock_send_reply(hdr->session_id, HFI_CMD_RESUME, pkt->port, pkt->packet_id ^ 0x5555u);
				}
				uint32_t reply_id = pkt->packet_id;
				if (pkt->type == HFI_CMD_STOP && g_mock_stop_echo_start_id && g_mock_last_start_pkt_id != 0u) {
					/* SM8750 vpu35_4v.mbn encoder HFI_CMD_STOP echoes HFI_CMD_START's packet_id */
					reply_id = g_mock_last_start_pkt_id;
				}
				mock_send_reply(hdr->session_id, pkt->type, pkt->port, reply_id);
			} else if (pkt->type == HFI_CMD_BUFFER && s != NULL &&
			    pkt->payload_info == HFI_PAYLOAD_STRUCTURE &&
			    pkt->size >= sizeof(*pkt) + sizeof(struct hfi_buffer)) {
				const struct hfi_buffer *hb = (const struct hfi_buffer *)((const uint8_t *)pkt + sizeof(*pkt));
				if (s->domain == IRIS_DOMAIN_DECODER && hb->type == HFI_BUFFER_BITSTREAM) {
					if ((s->started_ports & (1u << HFI_PORT_RAW)) == 0u) {
						if (g_mock_defer_psc_push) {
							g_mock_deferred_psc_wire_sid = s->wire_session_id;
							mock_send_buf_done(hdr->session_id, HFI_PORT_BITSTREAM, hb, 0u, hb->timestamp);
						} else {
							mock_send_psc(s);
							mock_send_buf_done(hdr->session_id, HFI_PORT_BITSTREAM, hb, 0u, hb->timestamp);
						}
					} else {
						mock_send_buf_done(hdr->session_id, HFI_PORT_BITSTREAM, hb, 0u, hb->timestamp);
						for (uint32_t r = 0; r < s->raw_count; r++) {
							if (s->raw_state[r] == IRIS_BUF_QUEUED) {
								struct hfi_buffer rhb;
								memset(&rhb, 0, sizeof(rhb));
								rhb.type = HFI_BUFFER_RAW;
								rhb.index = r;
								rhb.base_address = s->raw[r].iova;
								rhb.buffer_size = s->raw[r].size;
								memset((void *)s->raw[r].kva, 0x3cu, s->raw[r].size);
								mock_send_buf_done(hdr->session_id, HFI_PORT_RAW, &rhb, s->raw[r].size, hb->timestamp);
								break;
							}
						}
					}
				} else if (s->domain == IRIS_DOMAIN_ENCODER && hb->type == HFI_BUFFER_RAW) {
					if (g_mock_deferred_psc_wire_sid != 0u) {
						struct iris_session *ds = iris_wire_session(g_mock_deferred_psc_wire_sid);
						g_mock_deferred_psc_wire_sid = 0u;
						if (ds != NULL) {
							mock_send_psc(ds);
						}
					}
					if (g_mock_flood_dec_on_enc && g_mock_flood_dec_wire_sid != 0u) {
						g_mock_flood_dec_on_enc = false;
						/* Flood MSGQ with unrelated decoder events during encoder Stage-2 Frame-0 */
						for (int f = 0; f < 4; f++) {
							mock_send_reply(g_mock_flood_dec_wire_sid, HFI_CMD_START, HFI_PORT_BITSTREAM, 900u + (uint32_t)f);
						}
					}
					if (g_mock_enc_stage2_delay_first && g_mock_enc_stage2_seen == 0u) {
						g_mock_enc_stage2_seen++;
						/* Stage-2 Frame-0: firmware holds RAW in pipeline without emitting yet */
						continue;
					}
					g_mock_enc_stage2_seen++;
					mock_send_buf_done(hdr->session_id, HFI_PORT_RAW, hb, 0u, hb->timestamp);
					uint32_t emit_want = g_mock_enc_burst_two ? 2u : 1u;
					g_mock_enc_burst_two = false;
					uint32_t emitted = 0u;
					for (uint32_t bidx = 0; bidx < s->bs_count && emitted < emit_want; bidx++) {
						if (s->enc_bs_state[bidx] == IRIS_BUF_QUEUED) {
							static const uint8_t k_hevc_idr[12] = { 0,0,0,1, 0x26,0x01, 0x11,0x22,0x33,0x44,0x55,0x66 };
							memcpy((void *)s->enc_bs[bidx].kva, k_hevc_idr, sizeof(k_hevc_idr));
							if (g_mock_separate_pictype_idr && emitted == 0u) {
								/* Separate HFI message carrying HFI_PROP_PICTURE_TYPE BEFORE HFI_BUFFER_BITSTREAM */
								mock_send_pictype_msg(hdr->session_id, HFI_GEN2_PICTURE_IDR);
							}
							struct hfi_buffer bhb;
							memset(&bhb, 0, sizeof(bhb));
							bhb.type = HFI_BUFFER_BITSTREAM;
							bhb.index = bidx;
							bhb.base_address = s->enc_bs[bidx].iova;
							bhb.buffer_size = s->enc_bs[bidx].size;
							mock_send_buf_done(hdr->session_id, HFI_PORT_BITSTREAM, &bhb,
							    sizeof(k_hevc_idr), hb->timestamp + emitted);
							emitted++;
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
	g_dead_pid = -1;
	g_wire_last_color_info = 0u;
	g_wire_last_frame_rate = 0u;
	g_wire_last_frame_rate_port = 0u;
	g_wire_sync_req_count = 0u;
	g_wire_sync_req_val = 0u;
	g_wire_sync_req_port = 0u;
	g_wire_last_bitrate = 0u;
	g_wire_last_gop = 0u;
	g_mock_defer_psc_push = false;
	g_mock_deferred_psc_wire_sid = 0u;
	g_mock_separate_pictype_idr = false;
	g_mock_enc_burst_two = false;
	g_mock_enc_stage2_delay_first = false;
	g_mock_enc_stage2_seen = 0u;
	g_mock_inject_stale_resume_reply = false;
	g_mock_stop_echo_start_id = false;
	g_mock_last_start_pkt_id = 0u;
	g_mock_slow_psc_us = 0ULL;
	g_mock_delayed_f0_armed = false;
	g_mock_delayed_f0_sid = 0u;
	g_mock_delayed_f0_tag = 0ULL;
	g_mock_delayed_f0_ready_us = 0ULL;
	g_mock_flood_dec_on_enc = false;
	g_mock_flood_dec_wire_sid = 0u;
}

static void test_w17_k1_vui_signal_color_info(void) {
	reset_hw_env();
	/* Legacy compatibility: exact bit-for-bit match */
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT709, 0u)) == 0x35010101u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(1u, IRIS_COLOR_SPACE_BT709, 0u)) == 0x37010101u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_HLG, 1u)) == 0x35091209u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(1u, IRIS_COLOR_SPACE_BT2020_HLG, 1u)) == 0x37091209u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT2020_PQ, 1u)) == 0x35091009u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(1u, IRIS_COLOR_SPACE_BT2020_PQ, 1u)) == 0x37091009u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_P3_D65, 0u)) == 0x350c0101u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(1u, IRIS_COLOR_SPACE_P3_D65, 0u)) == 0x370c0101u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(0u, IRIS_COLOR_SPACE_BT601, 0u)) == 0x35060106u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK(1u, IRIS_COLOR_SPACE_BT601, 0u)) == 0x37060106u);

	/* Wave 17 exact ITU-T H.273 CICP packing */
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK_CICP(1u, IRIS_COLOR_SPACE_P3_D65, 0u, 12u, 1u, 6u)) == 0x370c0106u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK_CICP(0u, IRIS_COLOR_SPACE_P3_D65, 0u, 12u, 13u, 1u)) == 0x350c0d01u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK_CICP(0u, IRIS_COLOR_SPACE_P3_D65, 0u, 11u, 1u, 1u)) == 0x350b0101u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK_CICP(0u, IRIS_COLOR_SPACE_P3_D65, 1u, 12u, 1u, 1u)) == 0x350c0101u);
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK_CICP(0u, IRIS_COLOR_SPACE_BT601, 0u, 5u, 6u, 5u)) == 0x35050605u);
	/* Invalid/reserved CICP falls back safely to legacy defaults */
	assert(iris_enc_pack_signal_color_info(IRIS_COLOR_PACK_CICP(0u, IRIS_COLOR_SPACE_P3_D65, 0u, 0xffu, 0u, 0xffu)) == 0x350c0101u);

	/* End-to-end OPEN_SESSION wire verification for Display P3 full-range + BT.601 matrix ('420f') */
	struct proc p = { .pid = 1001 };
	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.domain = IRIS_DOMAIN_ENCODER;
	sp.codec_type = IRIS_CODEC_HEVC;
	sp.width = 1920u;
	sp.height = 1080u;
	sp.fps = 60u;
	sp.color_full_range = IRIS_COLOR_PACK_CICP(1u, IRIS_COLOR_SPACE_P3_D65, 0u, 12u, 1u, 6u);
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0);
	assert(g_wire_last_color_info == 0x370c0106u);
	uint32_t sid = sp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p) == 0);
	assert(iris_dev_close(0, 0, 0, &p) == 0);
	assert(iris_count_session_dma_live_locked() == 0u);
	printf("  [PASS] W17-K1: HFI_PROP_SIGNAL_COLOR_INFO exact hex (P3/BT.709/BT.601/BT.2020 HLG+PQ + invalid fallback + wire 0x370c0106)\n");
}

static void test_w17_k2_cross_pid_psc_and_dead_pid_pool_reap(void) {
	reset_hw_env();
	struct proc p_dec = { .pid = 2001 };
	struct proc p_enc = { .pid = 2002 };

	/* 1. PID 2001 opens HEVC decoder (pre-PSC), PID 2002 opens HEVC encoder */
	struct iris_session_params dsp, esp;
	memset(&dsp, 0, sizeof(dsp));
	dsp.domain = IRIS_DOMAIN_DECODER;
	dsp.codec_type = IRIS_CODEC_HEVC;
	dsp.width = 1280u;
	dsp.height = 720u;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, &p_dec) == 0);

	memset(&esp, 0, sizeof(esp));
	esp.domain = IRIS_DOMAIN_ENCODER;
	esp.codec_type = IRIS_CODEC_HEVC;
	esp.width = 1280u;
	esp.height = 720u;
	esp.fps = 30u;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&esp, 0, &p_enc) == 0);

	/* 2. PID 2001 sends bitstream; mock defers PSC into MSGQ until PID 2002 runs ENCODE_FRAME */
	g_mock_defer_psc_push = true;
	uint8_t bs_in[16] = { 0,0,0,1, 0x42,0x01, 0,0,0,1, 0x26,0x01, 1,2,3,4 };
	uint8_t *outy = calloc(1280u * 720u, 1u);
	uint8_t *outuv = calloc(1280u * 360u, 1u);
	struct iris_decode_frame df;
	memset(&df, 0, sizeof(df));
	df.session_id = dsp.session_id;
	df.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	df.input_len = sizeof(bs_in);
	df.in_tag = 1ULL;
	df.out_user_y = (uint64_t)(uintptr_t)outy;
	df.out_user_uv = (uint64_t)(uintptr_t)outuv;
	df.out_stride = 1280u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p_dec) == 0);
	assert(g_mock_deferred_psc_wire_sid != 0u);

	/* Now PID 2002 runs ENCODE_FRAME -> drains MSGQ -> fires iris_dec_start_output(PID 2001)! */
	uint8_t bs_out[64];
	struct iris_encode_frame ef;
	memset(&ef, 0, sizeof(ef));
	ef.session_id = esp.session_id;
	ef.in_user_y = (uint64_t)(uintptr_t)outy;
	ef.in_user_uv = (uint64_t)(uintptr_t)outuv;
	ef.in_y_stride = 1280u;
	ef.in_uv_stride = 1280u;
	ef.in_tag = 10ULL;
	ef.out_user_addr = (uint64_t)(uintptr_t)bs_out;
	ef.out_capacity = sizeof(bs_out);
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ef, 0, &p_enc) == 0);
	assert((ef.flags & IRIS_ENC_OUT_ENCODED) != 0u);
	assert(g_mock_deferred_psc_wire_sid == 0u);
	assert(g_iris.sessions[dsp.session_id - 1u].raw_count >= 4u); /* PSC ran during PID 2002 ioctl! */
	assert(g_iris.dma_owner_pid == p_enc.pid); /* Caller owner_pid restored cleanly! */

	/* 3. PID 2001 closes its decoder session (buffers enter dma_pool tagged with PID 2001) */
	uint32_t dsid = dsp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&dsid, 0, &p_dec) == 0);
	uint32_t pool_2001 = 0u, pool_2002 = 0u;
	for (uint32_t i = 0; i < IRIS_DMA_POOL_MAX; i++) {
		if (!g_iris.dma_pool[i].in_use) continue;
		if (g_iris.dma_pool[i].owner_pid == p_dec.pid) pool_2001++;
		if (g_iris.dma_pool[i].owner_pid == p_enc.pid) pool_2002++;
	}
	assert(pool_2001 > 0u);
	assert(pool_2002 == 0u); /* ZERO cross-PID ownership contamination! */

	/* PID 2002 opens a decoder at the exact same slot 1 -> MUST get 0 cross-PID dma_pool_hits! */
	uint64_t hits_before = g_iris.dma_pool_hits;
	struct iris_session_params dsp2 = dsp;
	dsp2.session_id = 0u;
	g_mock_defer_psc_push = false;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp2, 0, &p_enc) == 0);
	assert(g_iris.dma_pool_hits == hits_before); /* ZERO cross-PID reuse! */
	uint32_t dsid2 = dsp2.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&dsid2, 0, &p_enc) == 0);

	/* 4. Dead-PID pooled DMA reclamation while PID 2002 keeps /dev/redwood-iris open */
	/* Re-populate PID 2001 pool entries first */
	dsp.session_id = 0u;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, &p_dec) == 0);
	dsid = dsp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&dsid, 0, &p_dec) == 0);
	pool_2001 = 0u;
	for (uint32_t i = 0; i < IRIS_DMA_POOL_MAX; i++) {
		if (g_iris.dma_pool[i].in_use && g_iris.dma_pool[i].owner_pid == p_dec.pid) pool_2001++;
	}
	assert(pool_2001 > 0u);

	/* Mark PID 2001 dead WITHOUT calling iris_dev_close(p_dec) (simulating XNU shared vnode!) */
	g_dead_pid = p_dec.pid;
	uint32_t esid = esp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&esid, 0, &p_enc) == 0);
	/* Dead PID 2001's pooled DMA MUST now be 0! */
	pool_2001 = 0u;
	for (uint32_t i = 0; i < IRIS_DMA_POOL_MAX; i++) {
		if (g_iris.dma_pool[i].in_use && g_iris.dma_pool[i].owner_pid == p_dec.pid) pool_2001++;
	}
	assert(pool_2001 == 0u);
	assert(iris_dev_close(0, 0, 0, &p_enc) == 0);
	assert(iris_count_session_dma_live_locked() == 0u);
	assert(g_kmem_live == g_iris.table_count);
	free(outy);
	free(outuv);
	printf("  [PASS] W17-K2: cross-PID PSC owner isolation (0 cross-PID hits) + dead-PID DMA pool reclaim (0 leaks)\n");
}

static void test_w17_k3_concurrent_isolation_pktid_pictype_moreready(void) {
	reset_hw_env();
	struct proc p[4] = { { 3001 }, { 3002 }, { 3003 }, { 3004 } };
	struct iris_session_params sp[4];
	for (int i = 0; i < 4; i++) {
		memset(&sp[i], 0, sizeof(sp[i]));
		sp[i].domain = (i < 2) ? IRIS_DOMAIN_DECODER : IRIS_DOMAIN_ENCODER;
		sp[i].codec_type = (i & 1) ? IRIS_CODEC_H264 : IRIS_CODEC_HEVC;
		sp[i].width = 640u;
		sp[i].height = 360u;
		sp[i].fps = 30u;
		assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp[i], 0, &p[i]) == 0);
	}

	uint8_t bs_in[16] = { 0,0,0,1, 0x42,0x01, 0,0,0,1, 0x26,0x01, 9,8,7,6 };
	uint8_t *ybuf = calloc(640u * 360u, 1u);
	uint8_t *uvbuf = calloc(640u * 180u, 1u);
	uint8_t bs_out[64];

	/* 1. Stage-2 Frame-0 NEED_MORE while decoder floods MSGQ (self_progress isolation) */
	g_mock_enc_stage2_delay_first = true;
	g_mock_enc_stage2_seen = 0u;
	g_mock_flood_dec_on_enc = true;
	g_mock_flood_dec_wire_sid = g_iris.sessions[sp[0].session_id - 1u].wire_session_id;
	struct iris_encode_frame ef;
	memset(&ef, 0, sizeof(ef));
	ef.session_id = sp[2].session_id;
	ef.in_user_y = (uint64_t)(uintptr_t)ybuf;
	ef.in_user_uv = (uint64_t)(uintptr_t)uvbuf;
	ef.in_y_stride = 640u;
	ef.in_uv_stride = 640u;
	ef.in_tag = 100ULL;
	ef.out_user_addr = (uint64_t)(uintptr_t)bs_out;
	ef.out_capacity = sizeof(bs_out);
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ef, 0, &p[2]) == 0);
	assert((ef.flags & IRIS_ENC_OUT_NEED_MORE) != 0u);
	assert(ef.out_len == 0u);

	/* 2. Separate-message HFI_PROP_PICTURE_TYPE (IDR) + 2-packet burst -> KEYFRAME + MORE_READY */
	g_mock_separate_pictype_idr = true;
	g_mock_enc_burst_two = true;
	ef.in_tag = 101ULL;
	ef.flags = 0u;
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ef, 0, &p[2]) == 0);
	assert((ef.flags & IRIS_ENC_OUT_ENCODED) != 0u);
	assert((ef.flags & IRIS_ENC_OUT_KEYFRAME) != 0u);
	assert((ef.flags & IRIS_ENC_OUT_MORE_READY) != 0u);
	assert(ef.out_tag == 101ULL);

	/* Poll second queued frame -> MORE_READY clears */
	ef.flags = IRIS_ENC_FLAG_POLL;
	ef.out_len = 0u;
	assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ef, 0, &p[2]) == 0);
	assert((ef.flags & IRIS_ENC_OUT_ENCODED) != 0u);
	assert((ef.flags & IRIS_ENC_OUT_MORE_READY) == 0u);
	assert(ef.out_tag == 102ULL);

	/* 3. Interleaved 4-session decode + encode */
	g_mock_enc_stage2_delay_first = false;
	g_mock_separate_pictype_idr = false;
	for (int f = 0; f < 4; f++) {
		for (int i = 0; i < 2; i++) {
			struct iris_decode_frame df;
			memset(&df, 0, sizeof(df));
			df.session_id = sp[i].session_id;
			df.input_user_addr = (uint64_t)(uintptr_t)bs_in;
			df.input_len = sizeof(bs_in);
			df.in_tag = (uint64_t)(f + 1);
			df.out_user_y = (uint64_t)(uintptr_t)ybuf;
			df.out_user_uv = (uint64_t)(uintptr_t)uvbuf;
			df.out_stride = 640u;
			assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p[i]) == 0);
		}
		for (int i = 2; i < 4; i++) {
			struct iris_encode_frame ef2;
			memset(&ef2, 0, sizeof(ef2));
			ef2.session_id = sp[i].session_id;
			ef2.in_user_y = (uint64_t)(uintptr_t)ybuf;
			ef2.in_user_uv = (uint64_t)(uintptr_t)uvbuf;
			ef2.in_y_stride = 640u;
			ef2.in_uv_stride = 640u;
			ef2.in_tag = (uint64_t)(200 + f);
			ef2.out_user_addr = (uint64_t)(uintptr_t)bs_out;
			ef2.out_capacity = sizeof(bs_out);
			assert(iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ef2, 0, &p[i]) == 0);
			assert((ef2.flags & IRIS_ENC_OUT_ENCODED) != 0u);
		}
	}

	/* 4. Stale HFI_CMD_RESUME reply with mismatched packet_id ignored on FLUSH (MSGQ drained past stale to exact match) */
	g_mock_inject_stale_resume_reply = true;
	uint32_t fl_sid = sp[0].session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_FLUSH_SESSION, (caddr_t)&fl_sid, 0, &p[0]) == 0);
	assert(!g_mock_inject_stale_resume_reply);
	assert(iris_qhdr(1u)->read_idx == iris_qhdr(1u)->write_idx);

	for (int i = 0; i < 4; i++) {
		uint32_t sid = sp[i].session_id;
		assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p[i]) == 0);
		assert(iris_dev_close(0, 0, 0, &p[i]) == 0);
	}
	assert(g_iris.fault_count == 0u && g_iris.hang_count == 0u && g_iris.oob_drop_count == 0u);
	assert(!g_iris.rpmh_active && iris_count_session_dma_live_locked() == 0u);
	assert(g_kmem_live == g_iris.table_count);
	free(ybuf);
	free(uvbuf);
	printf("  [PASS] W17-K3: 4-session mixed concurrency + packet_id reply isolation + separate IDR + MORE_READY + 0 faults/leaks\n");
}

static void test_w17_k4_runtime_fps_idr_and_mc0_bw(void) {
	reset_hw_env();
	struct proc p = { .pid = 4001 };
	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.domain = IRIS_DOMAIN_ENCODER;
	sp.codec_type = IRIS_CODEC_HEVC;
	sp.width = 1920u;
	sp.height = 1080u;
	sp.fps = 30u;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0);
	uint32_t bw_30 = g_iris.mc0_bw_kbps;
	assert(bw_30 == IRIS_BCM_MC0_BW_LIGHT_KBPS);

	/* Invalid fps=0 with SET_FPS MUST return EINVAL */
	struct iris_enc_runtime_params rp;
	memset(&rp, 0, sizeof(rp));
	rp.session_id = sp.session_id;
	rp.flags = IRIS_ENC_RT_FLAG_SET_FPS;
	assert(iris_dev_ioctl(0, IRIS_IOC_SET_ENC_PARAM, (caddr_t)&rp, 0, &p) == EINVAL);

	/* Upgrade runtime FPS 30 -> 120 + bitrate + gop + Force-IDR */
	rp.bitrate_bps = 28000000u;
	rp.gop_frames = 120u;
	rp.flags = IRIS_ENC_RT_FLAG_SET_FPS | IRIS_ENC_RT_FLAG_FORCE_IDR | 120u;
	assert(iris_dev_ioctl(0, IRIS_IOC_SET_ENC_PARAM, (caddr_t)&rp, 0, &p) == 0);
	assert(g_wire_last_bitrate == 28000000u);
	assert(g_wire_last_gop == 120u);
	assert(g_wire_last_frame_rate == (120u << 16) && g_wire_last_frame_rate_port == HFI_PORT_BITSTREAM);
	assert(g_wire_sync_req_count == 1u && g_wire_sync_req_val == HFI_SYNC_FRAME_REQUEST_WITH_PREFIX_SEQ_HDR);
	assert(g_wire_sync_req_port == HFI_PORT_RAW);
	assert(g_iris.sessions[sp.session_id - 1u].enc_fps == 120u);
	assert(g_iris.mc0_bw_kbps >= IRIS_BCM_MC0_BW_STD_KBPS && g_iris.mc0_bw_kbps > bw_30);

	/* Downgrade runtime FPS 120 -> 30 -> MC0 BW steps back down cleanly */
	memset(&rp, 0, sizeof(rp));
	rp.session_id = sp.session_id;
	rp.flags = IRIS_ENC_RT_FLAG_SET_FPS | 30u;
	assert(iris_dev_ioctl(0, IRIS_IOC_SET_ENC_PARAM, (caddr_t)&rp, 0, &p) == 0);
	assert(g_wire_last_frame_rate == (30u << 16));
	uint32_t bw_back = g_iris.mc0_bw_kbps;
	assert(bw_back == bw_30);

	uint32_t sid = sp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p) == 0);
	assert(iris_dev_close(0, 0, 0, &p) == 0);
	assert(!g_iris.rpmh_active && iris_count_session_dma_live_locked() == 0u);
	printf("  [PASS] W17-K4: dynamic SET_FPS (Q16 + MC0 BW %u->high->%u + fps=0 EINVAL) & FORCE_IDR verified\n",
	    bw_30, bw_back);
}

static void test_w17_k5_comv_dynamic_count(void) {
	/* 1. Pure COMV count tiers: <=2560x1600=16, 2.8K..3K=12, >=4K=8 (preserves 4K 10b 12-DPB <=320 MiB) */
	assert(iris_dec_comv_count(720u, 1280u) == 16u);
	assert(iris_dec_comv_count(1920u, 1080u) == 16u);
	assert(iris_dec_comv_count(2560u, 1440u) == 16u);
	assert(iris_dec_comv_count(2560u, 1600u) == 16u);
	assert(iris_dec_comv_count(2880u, 1800u) == 12u);
	assert(iris_dec_comv_count(3840u, 2160u) == 8u);
	assert(iris_dec_comv_count(4096u, 2160u) == 8u);
	assert(iris_dec_comv_count(4096u, 4096u) == 8u);

	/* 2. Coolapk 720x1280 HEVC PSC min=11: wire COMV=16 -> PSC accepted cleanly (0 0x4000003) */
	reset_hw_env();
	g_wire_last_comv_count = 0u;
	g_mock_psc_min_count = 11u;
	struct proc p = { .pid = 4101 };
	struct iris_session_params sp;
	memset(&sp, 0, sizeof(sp));
	sp.domain = IRIS_DOMAIN_DECODER;
	sp.codec_type = IRIS_CODEC_HEVC;
	sp.width = 720u;
	sp.height = 1280u;
	sp.fps = 30u;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0);
	assert(g_wire_last_comv_count == 16u);
	uint8_t bs_in[16] = { 0,0,0,1, 0x42,0x01, 0,0,0,1, 0x26,0x01, 5,6,7,8 };
	uint8_t *ybuf = calloc(768u * 1280u, 1u);
	uint8_t *uvbuf = calloc(768u * 640u, 1u);
	struct iris_decode_frame df;
	memset(&df, 0, sizeof(df));
	df.session_id = sp.session_id;
	df.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	df.input_len = sizeof(bs_in);
	df.in_tag = 1ULL;
	df.out_user_y = (uint64_t)(uintptr_t)ybuf;
	df.out_user_uv = (uint64_t)(uintptr_t)uvbuf;
	df.out_stride = 768u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p) == 0);
	assert(g_iris.sessions[sp.session_id - 1u].dpb_count == 11u);
	assert(g_iris.sessions[sp.session_id - 1u].raw_count == 11u);
	uint32_t sid = sp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p) == 0);
	assert(iris_dev_close(0, 0, 0, &p) == 0);
	assert(!g_iris.rpmh_active && iris_count_session_dma_live_locked() == 0u);
	free(ybuf);
	free(uvbuf);

	/* 3. 4K 10-bit (3840x2160) with PSC min=12 fits 320 MiB IOVA stride cleanly (wire COMV=8) */
	reset_hw_env();
	g_wire_last_comv_count = 0u;
	g_mock_psc_min_count = 12u;
	memset(&sp, 0, sizeof(sp));
	sp.domain = IRIS_DOMAIN_DECODER;
	sp.codec_type = IRIS_CODEC_HEVC;
	sp.width = 3840u;
	sp.height = 2160u;
	sp.fps = 30u;
	sp.profile = IRIS_HEVC_PROFILE_MAIN10;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0);
	assert(g_wire_last_comv_count == 8u);
	memset(&df, 0, sizeof(df));
	df.session_id = sp.session_id;
	df.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	df.input_len = sizeof(bs_in);
	df.in_tag = 1ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p) == 0);
	assert(g_iris.sessions[sp.session_id - 1u].dpb_count == 12u);
	sid = sp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p) == 0);
	assert(iris_dev_close(0, 0, 0, &p) == 0);
	assert(!g_iris.rpmh_active && iris_count_session_dma_live_locked() == 0u);
	g_mock_psc_min_count = 4u;
	printf("  [PASS] W17-K5: dynamic COMV tiers (720x1280 min=11 wire=16 PASS, 4K 10b min=12 wire=8 <=320MiB PASS, dma_live=0)\n");
}

static void test_w17_k6_stop_pktid_and_slow_psc_frame0(void) {
	/* 1. Encoder HFI_CMD_STOP echoing HFI_CMD_START packet_id must close with timeouts=0 */
	reset_hw_env();
	g_mock_stop_echo_start_id = true;
	struct proc p = { .pid = 4201 };
	struct iris_session_params esp;
	memset(&esp, 0, sizeof(esp));
	esp.domain = IRIS_DOMAIN_ENCODER;
	esp.codec_type = IRIS_CODEC_HEVC;
	esp.width = 1280u;
	esp.height = 720u;
	esp.fps = 30u;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&esp, 0, &p) == 0);
	assert(g_mock_last_start_pkt_id != 0u);
	uint32_t esid = esp.session_id;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&esid, 0, &p) == 0);
	assert(g_iris.timeout_count == 0u);
	assert(iris_dev_close(0, 0, 0, &p) == 0);
	assert(!g_iris.rpmh_active && iris_count_session_dma_live_locked() == 0u);

	/* 2. Slow cold decoder PSC (>15ms) must reset t0 on RAW activation and decode Frame 0 (not premature NEED_MORE) */
	reset_hw_env();
	struct iris_session_params dsp;
	memset(&dsp, 0, sizeof(dsp));
	dsp.domain = IRIS_DOMAIN_DECODER;
	dsp.codec_type = IRIS_CODEC_HEVC;
	dsp.width = 720u;
	dsp.height = 1080u;
	dsp.fps = 30u;
	assert(iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&dsp, 0, &p) == 0);
	g_mock_slow_psc_us = 15000ULL;
	g_mock_delayed_f0_armed = true;
	g_mock_delayed_f0_sid = g_iris.sessions[dsp.session_id - 1u].wire_session_id;
	g_mock_delayed_f0_tag = 777ULL;
	g_mock_delayed_f0_ready_us = UINT64_MAX;
	uint8_t bs_in[16] = { 0,0,0,1, 0x42,0x01, 0,0,0,1, 0x26,0x01, 1,2,3,4 };
	uint8_t *ybuf = calloc(768u * 1080u, 1u);
	uint8_t *uvbuf = calloc(768u * 540u, 1u);
	struct iris_decode_frame df;
	memset(&df, 0, sizeof(df));
	df.session_id = dsp.session_id;
	df.input_user_addr = (uint64_t)(uintptr_t)bs_in;
	df.input_len = sizeof(bs_in);
	df.in_tag = 777ULL;
	df.out_user_y = (uint64_t)(uintptr_t)ybuf;
	df.out_user_uv = (uint64_t)(uintptr_t)uvbuf;
	df.out_stride = 768u;
	assert(iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p) == 0);
	assert((df.flags & IRIS_FRAME_DECODED) != 0u);
	assert((df.flags & IRIS_FRAME_NEED_MORE) == 0u);
	assert(df.out_tag == 777ULL);
	assert(ybuf[0] == 0x55u && uvbuf[0] == 0x55u);
	assert(g_iris.timeout_count == 0u);
	uint32_t dsid = dsp.session_id;
	g_mock_slow_psc_us = 0ULL;
	assert(iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&dsid, 0, &p) == 0);
	assert(iris_dev_close(0, 0, 0, &p) == 0);
	assert(!g_iris.rpmh_active && iris_count_session_dma_live_locked() == 0u);
	free(ybuf);
	free(uvbuf);
	printf("  [PASS] W17-K6: encoder HFI_CMD_STOP echoed-start-id (timeouts=0) + cold slow-PSC Frame-0 decode (no premature NEED_MORE)\n");
}

#ifdef W17_TSAN_STRESS
struct k_tsan_arg { int pid; bool is_enc; };
static void *k_tsan_worker(void *arg) {
	struct k_tsan_arg *a = arg;
	struct proc p = { .pid = a->pid };
	uint8_t bs_in[16] = { 0,0,0,1, 0x42,0x01, 0,0,0,1, 0x26,0x01, 1,2,3,4 };
	uint8_t *y = calloc(640u * 360u, 1u);
	uint8_t *uv = calloc(640u * 180u, 1u);
	uint8_t bs_out[64];
	for (int iter = 0; iter < 6; iter++) {
		struct iris_session_params sp;
		memset(&sp, 0, sizeof(sp));
		sp.domain = a->is_enc ? IRIS_DOMAIN_ENCODER : IRIS_DOMAIN_DECODER;
		sp.codec_type = IRIS_CODEC_HEVC;
		sp.width = 640u;
		sp.height = 360u;
		sp.fps = 30u;
		sp.color_full_range = IRIS_COLOR_PACK_CICP(0u, IRIS_COLOR_SPACE_P3_D65, 0u, 12u, 1u, 1u);
		if (iris_dev_ioctl(0, IRIS_IOC_OPEN_SESSION, (caddr_t)&sp, 0, &p) == 0) {
			if (a->is_enc) {
				struct iris_encode_frame ef;
				memset(&ef, 0, sizeof(ef));
				ef.session_id = sp.session_id;
				ef.in_user_y = (uint64_t)(uintptr_t)y;
				ef.in_user_uv = (uint64_t)(uintptr_t)uv;
				ef.in_y_stride = 640u;
				ef.in_uv_stride = 640u;
				ef.in_tag = (uint64_t)(iter + 1);
				ef.out_user_addr = (uint64_t)(uintptr_t)bs_out;
				ef.out_capacity = sizeof(bs_out);
				(void)iris_dev_ioctl(0, IRIS_IOC_ENCODE_FRAME, (caddr_t)&ef, 0, &p);
				struct iris_enc_runtime_params rp = { sp.session_id, 6000000u, 60u, IRIS_ENC_RT_FLAG_SET_FPS | IRIS_ENC_RT_FLAG_FORCE_IDR | 60u };
				(void)iris_dev_ioctl(0, IRIS_IOC_SET_ENC_PARAM, (caddr_t)&rp, 0, &p);
			} else {
				struct iris_decode_frame df;
				memset(&df, 0, sizeof(df));
				df.session_id = sp.session_id;
				df.input_user_addr = (uint64_t)(uintptr_t)bs_in;
				df.input_len = sizeof(bs_in);
				df.in_tag = (uint64_t)(iter + 1);
				df.out_user_y = (uint64_t)(uintptr_t)y;
				df.out_user_uv = (uint64_t)(uintptr_t)uv;
				df.out_stride = 640u;
				(void)iris_dev_ioctl(0, IRIS_IOC_DECODE_FRAME, (caddr_t)&df, 0, &p);
			}
			char d[256];
			(void)iris_format_diag(d, sizeof(d));
			(void)iris_format_stats(d, sizeof(d));
			uint32_t sid = sp.session_id;
			(void)iris_dev_ioctl(0, IRIS_IOC_CLOSE_SESSION, (caddr_t)&sid, 0, &p);
		}
	}
	(void)iris_dev_close(0, 0, 0, &p);
	free(y);
	free(uv);
	return NULL;
}
#endif

int main(void) {
	test_w17_k1_vui_signal_color_info();
	test_w17_k2_cross_pid_psc_and_dead_pid_pool_reap();
	test_w17_k3_concurrent_isolation_pktid_pictype_moreready();
	test_w17_k4_runtime_fps_idr_and_mc0_bw();
	test_w17_k5_comv_dynamic_count();
	test_w17_k6_stop_pktid_and_slow_psc_frame0();
#ifdef W17_TSAN_STRESS
	reset_hw_env();
	struct k_tsan_arg args[4] = { { 5001, false }, { 5002, true }, { 5003, false }, { 5004, true } };
	pthread_t th[4];
	for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, k_tsan_worker, &args[i]) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
	assert(!g_iris.rpmh_active && iris_count_session_dma_live_locked() == 0u);
	assert(g_kmem_live == g_iris.table_count);
	printf("  [PASS] W17-K-TSAN: 4T concurrent mixed dec+enc+rt_params+diag 0 races 0 leaks\n");
#endif
	reset_hw_env();
	free(g_uc_mem);
	g_uc_mem = NULL;
	printf("KERNEL_W17_VUI_CONC_OK\n");
	return 0;
}
'''


USERLAND_W17_ENC_TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
#define IRIS_VT_HOST_TEST 1
#define IRIS_VT_ENC_LIFECYCLE_HOST_TEST 1
#define IRIS_VT_ENC_W17_HOST_TEST 1
#define IRIS_VT_ENC_W17_VUI_HOST_TEST 1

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
typedef struct { CFIndex location; CFIndex length; } CFRange;

#define noErr ((OSStatus)0)
#define kCVReturnSuccess ((CVReturn)0)
#define kCMBlockBufferNoErr ((OSStatus)0)
#define kCFAllocatorDefault NULL
#define kCFNotFound ((CFIndex)-1)
#define kCFStringEncodingUTF8 0x08000100u
#define kCFNumberSInt32Type 3
#define kCFNumberDoubleType 13
#define kVTEncodeInfo_Asynchronous 1u
#define kVTEncodeInfo_FrameDropped 2u
#define kCVPixelBufferLock_ReadOnly 1u
#define kCMVideoCodecType_H264 ((CMVideoCodecType)0x61766331u)
#define kCMVideoCodecType_HEVC ((CMVideoCodecType)0x68766331u)
#define kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange 0x34323076u
#define kCVPixelFormatType_420YpCbCr8BiPlanarFullRange  0x34323066u
#define kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange 0x78343230u
#define kCVPixelFormatType_420YpCbCr10BiPlanarFullRange  0x78663230u

static const CMTime kCMTimeInvalid = { 0, 0, 0, 0 };

enum ek_kind { EK_STR = 1, EK_BOOL, EK_NUM, EK_DATA, EK_DICT, EK_ARR, EK_FMT, EK_BLK, EK_SMP, EK_PB, EK_OBJ };
struct ek_obj {
	enum ek_kind kind;
	int32_t rc;
	const char *str;
	bool bval;
	double dval;
	int32_t ival;
	uint8_t *bytes;
	size_t len;
	const void *keys[32];
	const void *vals[32];
	CFIndex cnt;
	struct ek_obj *ext_dict;
	CMVideoDimensions dims;
	OSType pixfmt;
	uint8_t *y_buf;
	uint8_t *uv_buf;
	size_t y_stride;
	size_t uv_stride;
	void *storage;
};

typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
typedef const struct ek_obj *CFStringRef;
typedef const struct ek_obj *CFBooleanRef;
typedef const struct ek_obj *CFNumberRef;
typedef const struct ek_obj *CFDataRef;
typedef const struct ek_obj *CFDictionaryRef;
typedef struct ek_obj *CFMutableDictionaryRef;
typedef const struct ek_obj *CFArrayRef;
typedef struct ek_obj *CMFormatDescriptionRef;
typedef struct ek_obj *CMBlockBufferRef;
typedef struct ek_obj *CMSampleBufferRef;
typedef struct ek_obj *CVImageBufferRef;
typedef struct OpaqueVTEncoderSession *VTEncoderSessionRef;
typedef void *VTEncodeFrameRef;

static int32_t g_cf_live = 0;
static struct ek_obj *ek_new(enum ek_kind k) {
	struct ek_obj *o = calloc(1u, sizeof(*o));
	o->kind = k;
	o->rc = 1;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	return o;
}

static pthread_mutex_t g_ek_str_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct ek_obj g_ek_str_pool[256];
static size_t g_ek_str_cnt = 0u;
static CFStringRef ek_cfstr(const char *s) {
	pthread_mutex_lock(&g_ek_str_mtx);
	for (size_t i = 0; i < g_ek_str_cnt; i++) {
		if (strcmp(g_ek_str_pool[i].str, s) == 0) {
			CFStringRef r = &g_ek_str_pool[i];
			pthread_mutex_unlock(&g_ek_str_mtx);
			return r;
		}
	}
	assert(g_ek_str_cnt < 256u);
	struct ek_obj *o = &g_ek_str_pool[g_ek_str_cnt++];
	o->kind = EK_STR;
	o->rc = 100000;
	o->str = s;
	pthread_mutex_unlock(&g_ek_str_mtx);
	return o;
}
#define CFSTR(s) ek_cfstr(s)
static const struct ek_obj g_ek_true = { .kind = EK_BOOL, .rc = 100000, .bval = true };
static const struct ek_obj g_ek_false = { .kind = EK_BOOL, .rc = 100000, .bval = false };
#define kCFBooleanTrue (&g_ek_true)
#define kCFBooleanFalse (&g_ek_false)

#define kCVPixelBufferPixelFormatTypeKey CFSTR("PixelFormatType")
#define kCVPixelBufferWidthKey CFSTR("Width")
#define kCVPixelBufferHeightKey CFSTR("Height")
#define kCVPixelBufferIOSurfacePropertiesKey CFSTR("IOSurfaceProperties")
#define kVTPropertyReadWriteStatusKey CFSTR("ReadWriteStatus")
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
#define kCMFormatDescriptionExtension_ColorPrimaries CFSTR("CVImageBufferColorPrimaries")
#define kCMFormatDescriptionExtension_TransferFunction CFSTR("CVImageBufferTransferFunction")
#define kCMFormatDescriptionExtension_YCbCrMatrix CFSTR("CVImageBufferYCbCrMatrix")
#define kCMFormatDescriptionExtension_FullRangeVideo CFSTR("FullRangeVideo")
#define kCMFormatDescriptionColorPrimaries_ITU_R_2020 CFSTR("ITU_R_2020")
#define kCMFormatDescriptionTransferFunction_SMPTE_ST_2084_PQ CFSTR("SMPTE_ST_2084_PQ")
#define kCMFormatDescriptionTransferFunction_ITU_R_2100_HLG CFSTR("ITU_R_2100_HLG")
#define kCMFormatDescriptionYCbCrMatrix_ITU_R_2020 CFSTR("ITU_R_2020")
#define kCMSampleAttachmentKey_NotSync CFSTR("NotSync")
#define kCMSampleAttachmentKey_DependsOnOthers CFSTR("DependsOnOthers")
#define kVTVideoEncoderInfo_IsHardwareAccelerated CFSTR("IsHardwareAccelerated")
#define kVTVideoEncoderInfo_Rating CFSTR("Rating")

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
	if (oa->kind == EK_STR && ob->kind == EK_STR) return strcmp(oa->str, ob->str) == 0 ? 1 : 0;
	return 0;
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
		if (o->kind == EK_DICT) {
			for (CFIndex i = 0; i < o->cnt; i++) { CFRelease(o->keys[i]); CFRelease(o->vals[i]); }
		} else if (o->kind == EK_ARR) {
			for (CFIndex i = 0; i < o->cnt; i++) CFRelease(o->vals[i]);
		} else if (o->kind == EK_FMT) {
			if (o->ext_dict) CFRelease(o->ext_dict);
		} else if (o->kind == EK_OBJ) {
			free(o->storage);
		} else if (o->kind == EK_DATA) {
			free(o->bytes);
		}
		__atomic_sub_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
		free(o);
	}
}
static CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *vp) {
	(void)a;
	struct ek_obj *o = ek_new(EK_NUM);
	if (t == kCFNumberDoubleType) { o->dval = *(const double *)vp; o->ival = (int32_t)o->dval; }
	else { o->ival = *(const int32_t *)vp; o->dval = (double)o->ival; }
	return o;
}
static Boolean CFNumberGetValue(CFNumberRef n, int t, void *vp) {
	if (!n) return 0;
	if (t == kCFNumberDoubleType) *(double *)vp = n->dval;
	else *(int32_t *)vp = n->ival;
	return 1;
}
static CFDataRef CFDataCreate(CFAllocatorRef a, const uint8_t *b, CFIndex l) {
	(void)a;
	struct ek_obj *o = ek_new(EK_DATA);
	o->bytes = malloc((size_t)l);
	memcpy(o->bytes, b, (size_t)l);
	o->len = (size_t)l;
	return o;
}
static CFIndex CFDataGetLength(CFDataRef d) { return d ? (CFIndex)d->len : 0; }
static CFStringRef CFStringCreateWithFormat(CFAllocatorRef a, CFDictionaryRef o, CFStringRef f, ...) {
	(void)a; (void)o; (void)f; return CFSTR("<enc>");
}
static Boolean CFStringGetCString(CFStringRef s, char *buf, CFIndex sz, uint32_t enc) {
	(void)enc;
	if (!s || !buf || sz <= 0) return 0;
	snprintf(buf, (size_t)sz, "%s", s->str);
	return 1;
}
static CFRange CFStringFind(CFStringRef s, CFStringRef sub, uint32_t opts) {
	(void)opts;
	const char *p = (s && sub) ? strstr(s->str, sub->str) : NULL;
	if (!p) return (CFRange){ kCFNotFound, 0 };
	return (CFRange){ (CFIndex)(p - s->str), (CFIndex)strlen(sub->str) };
}
static void CFDictionarySetValue(CFMutableDictionaryRef d, const void *k, const void *v) {
	if (!d || !k || !v) return;
	for (CFIndex i = 0; i < d->cnt; i++) {
		if (CFEqual(d->keys[i], k)) {
			CFRelease(d->vals[i]);
			d->vals[i] = CFRetain(v);
			return;
		}
	}
	assert(d->cnt < 32);
	d->keys[d->cnt] = CFRetain(k);
	d->vals[d->cnt] = CFRetain(v);
	d->cnt++;
}
static const void *CFDictionaryGetValue(CFDictionaryRef d, const void *k) {
	if (!d || !k) return NULL;
	for (CFIndex i = 0; i < d->cnt; i++) {
		if (CFEqual(d->keys[i], k)) return d->vals[i];
	}
	return NULL;
}
static CFDictionaryRef CFDictionaryCreate(CFAllocatorRef a, const void **k, const void **v, CFIndex n, const void *kc, const void *vc) {
	(void)a; (void)kc; (void)vc;
	struct ek_obj *o = ek_new(EK_DICT);
	for (CFIndex i = 0; i < n; i++) CFDictionarySetValue(o, k[i], v[i]);
	return o;
}
static CFMutableDictionaryRef CFDictionaryCreateMutable(CFAllocatorRef a, CFIndex cap, const void *kc, const void *vc) {
	(void)a; (void)cap; (void)kc; (void)vc; return ek_new(EK_DICT);
}
static CFMutableDictionaryRef CFDictionaryCreateMutableCopy(CFAllocatorRef a, CFIndex cap, CFDictionaryRef d) {
	(void)a; (void)cap;
	struct ek_obj *o = ek_new(EK_DICT);
	if (d) {
		for (CFIndex i = 0; i < d->cnt; i++) CFDictionarySetValue(o, d->keys[i], d->vals[i]);
	}
	return o;
}
static void CFDictionaryApplyFunction(CFDictionaryRef d, void (*fn)(const void *, const void *, void *), void *ctx) {
	if (!d || !fn) return;
	for (CFIndex i = 0; i < d->cnt; i++) fn(d->keys[i], d->vals[i], ctx);
}
static CFArrayRef CFArrayCreate(CFAllocatorRef a, const void **v, CFIndex n, const void *c) {
	(void)a; (void)c;
	struct ek_obj *o = ek_new(EK_ARR);
	assert(n <= 32);
	for (CFIndex i = 0; i < n; i++) o->vals[i] = CFRetain(v[i]);
	o->cnt = n;
	return o;
}
static CFIndex CFArrayGetCount(CFArrayRef a) { return a ? a->cnt : 0; }
static const void *CFArrayGetValueAtIndex(CFArrayRef a, CFIndex i) { return a->vals[i]; }

static CFDictionaryRef CMFormatDescriptionGetExtensions(CMFormatDescriptionRef f) { return f ? f->ext_dict : NULL; }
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

static bool g_fail_vt_create_fmt_desc = false;
static uint32_t g_cm_video_fmt_desc_fallback_calls = 0u;
static pthread_mutex_t g_enc_mock_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct ek_obj *g_last_fmt_desc = NULL;

static OSStatus VTEncoderSessionCreateVideoFormatDescription(VTEncoderSessionRef s, CMVideoCodecType c, int32_t w, int32_t h, CFDictionaryRef e, CMFormatDescriptionRef *out) {
	(void)s;(void)c;(void)w;(void)h;
	if (g_fail_vt_create_fmt_desc) return -12900;
	struct ek_obj *f = ek_new(EK_FMT);
	if (e) f->ext_dict = (struct ek_obj *)CFRetain(e);
	*out = f;
	return noErr;
}
static OSStatus CMVideoFormatDescriptionCreate(CFAllocatorRef a, CMVideoCodecType c, int32_t w, int32_t h, CFDictionaryRef e, CMFormatDescriptionRef *out) {
	(void)a;(void)c;(void)w;(void)h;
	__atomic_add_fetch(&g_cm_video_fmt_desc_fallback_calls, 1u, __ATOMIC_RELAXED);
	struct ek_obj *f = ek_new(EK_FMT);
	if (e) f->ext_dict = (struct ek_obj *)CFRetain(e);
	*out = f;
	return noErr;
}
static OSStatus CMVideoFormatDescriptionCreateFromHEVCParameterSets(CFAllocatorRef a, size_t n, const uint8_t * const *p, const size_t *l, int h, CFDictionaryRef e, CMFormatDescriptionRef *out) {
	(void)a;(void)n;(void)p;(void)l;(void)h;
	struct ek_obj *f = ek_new(EK_FMT);
	if (e) f->ext_dict = (struct ek_obj *)CFRetain(e);
	*out = f;
	return noErr;
}
static OSStatus CMVideoFormatDescriptionCreateFromH264ParameterSets(CFAllocatorRef a, size_t n, const uint8_t * const *p, const size_t *l, int h, CMFormatDescriptionRef *out) {
	(void)a;(void)n;(void)p;(void)l;(void)h;
	struct ek_obj *f = ek_new(EK_FMT);
	*out = f;
	return noErr;
}
static OSStatus CMBlockBufferCreateWithMemoryBlock(CFAllocatorRef a, void *m, size_t l, CFAllocatorRef ba, const void *cs, size_t o, size_t dl, uint32_t fl, CMBlockBufferRef *out) {
	(void)a;(void)m;(void)l;(void)ba;(void)cs;(void)o;(void)dl;(void)fl; *out = ek_new(EK_BLK); return noErr;
}
static OSStatus CMBlockBufferReplaceDataBytes(const void *s, CMBlockBufferRef d, size_t o, size_t l) { (void)s;(void)d;(void)o;(void)l; return noErr; }
static OSStatus CMSampleBufferCreateReady(CFAllocatorRef a, CMBlockBufferRef b, CMFormatDescriptionRef f, CFIndex ns, CFIndex nt, const CMSampleTimingInfo *t, CFIndex nsz, const size_t *sz, CMSampleBufferRef *out) {
	(void)a;(void)b;(void)ns;(void)nt;(void)t;(void)nsz;(void)sz;
	pthread_mutex_lock(&g_enc_mock_mtx);
	if (g_last_fmt_desc) CFRelease(g_last_fmt_desc);
	g_last_fmt_desc = f ? (struct ek_obj *)CFRetain(f) : NULL;
	pthread_mutex_unlock(&g_enc_mock_mtx);
	*out = ek_new(EK_SMP);
	return noErr;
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
static CFTypeRef CVBufferCopyAttachment(CVImageBufferRef p, CFStringRef k, uint32_t *m) {
	(void)m;
	if (!p || !p->ext_dict) return NULL;
	const void *v = CFDictionaryGetValue(p->ext_dict, k);
	return v ? CFRetain(v) : NULL;
}

static uint64_t iris_enc_now_us(void) { return 1000ULL; }
static int32_t g_enc_fd_live = 0;
static struct iris_session_params g_last_open_sp;
static struct iris_enc_runtime_params g_last_rt_rp;
static uint32_t g_rt_ioctl_calls = 0u;
static uint32_t g_force_kf_seen = 0u;
static uint32_t g_poll_ioctl_calls = 0u;
static bool g_mock_emit_more_ready = false;
static bool g_mock_use_h264_bs = false;
static bool g_mock_stage2_mode = false;
static bool g_mock_stage2_has_queued = false;
static uint64_t g_mock_stage2_prev_tag = 0u;

static const uint8_t K_HEVC_IDR[] = { 0,0,0,1, 0x40,0x01,0x0c,0x01, 0,0,0,1, 0x42,0x01,0x01,0x02, 0,0,0,1, 0x44,0x01,0xc0,0xf3, 0,0,0,1, 0x26,0x01,0xaf,0x88 };
static const uint8_t K_HEVC_P[]   = { 0,0,0,1, 0x02,0x01,0xd0,0x11 };
static const uint8_t K_H264_IDR[] = { 0,0,0,1, 0x67,0x64,0x00,0x28, 0,0,0,1, 0x68,0xee,0x3c,0x80, 0,0,0,1, 0x65,0x88,0x84,0x21 };

static int iris_enc_sys_open(const char *p, int fl) { (void)p;(void)fl; __atomic_add_fetch(&g_enc_fd_live, 1, __ATOMIC_RELAXED); return 91; }
static int iris_enc_sys_close(int fd) { assert(fd == 91); assert(__atomic_sub_fetch(&g_enc_fd_live, 1, __ATOMIC_RELAXED) >= 0); return 0; }
static int iris_enc_sys_ioctl(int fd, unsigned long cmd, void *arg) {
	assert(fd == 91);
	pthread_mutex_lock(&g_enc_mock_mtx);
	if (cmd == IRIS_IOC_OPEN_SESSION) {
		struct iris_session_params *sp = arg;
		g_last_open_sp = *sp;
		sp->session_id = 1u;
		g_mock_stage2_has_queued = false;
		pthread_mutex_unlock(&g_enc_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_SET_ENC_PARAM) {
		g_last_rt_rp = *(const struct iris_enc_runtime_params *)arg;
		g_rt_ioctl_calls++;
		pthread_mutex_unlock(&g_enc_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_CLOSE_SESSION) {
		pthread_mutex_unlock(&g_enc_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_ENCODE_FRAME) {
		struct iris_encode_frame *ef = arg;
		if ((ef->flags & IRIS_ENC_FLAG_FORCE_KEYFRAME) != 0u) g_force_kf_seen++;
		if ((ef->flags & IRIS_ENC_FLAG_POLL) != 0u) {
			g_poll_ioctl_calls++;
			if (g_mock_emit_more_ready) {
				g_mock_emit_more_ready = false;
				memcpy((void *)(uintptr_t)ef->out_user_addr, K_HEVC_P, sizeof(K_HEVC_P));
				ef->out_len = sizeof(K_HEVC_P);
				ef->out_tag = 0u;
				ef->flags = IRIS_ENC_OUT_ENCODED;
			} else {
				ef->flags = 0u; ef->out_len = 0u;
			}
			pthread_mutex_unlock(&g_enc_mock_mtx);
			return 0;
		}
		if ((ef->flags & IRIS_ENC_FLAG_DRAIN) != 0u) {
			if (g_mock_stage2_mode && g_mock_stage2_has_queued) {
				g_mock_stage2_has_queued = false;
				memcpy((void *)(uintptr_t)ef->out_user_addr, K_HEVC_P, sizeof(K_HEVC_P));
				ef->out_len = sizeof(K_HEVC_P);
				ef->out_tag = g_mock_stage2_prev_tag;
				ef->flags = IRIS_ENC_OUT_ENCODED;
			} else {
				ef->flags = IRIS_ENC_OUT_EOS; ef->out_len = 0u;
			}
			pthread_mutex_unlock(&g_enc_mock_mtx);
			return 0;
		}
		if (g_mock_stage2_mode) {
			if (!g_mock_stage2_has_queued) {
				g_mock_stage2_has_queued = true;
				g_mock_stage2_prev_tag = ef->in_tag;
				ef->flags = IRIS_ENC_OUT_NEED_MORE;
				ef->out_len = 0u;
			} else {
				const uint8_t *bs = (g_mock_stage2_prev_tag == 1u) ? K_HEVC_IDR : K_HEVC_P;
				size_t bl = (g_mock_stage2_prev_tag == 1u) ? sizeof(K_HEVC_IDR) : sizeof(K_HEVC_P);
				memcpy((void *)(uintptr_t)ef->out_user_addr, bs, bl);
				ef->out_len = (uint32_t)bl;
				ef->out_tag = g_mock_stage2_prev_tag;
				ef->flags = IRIS_ENC_OUT_ENCODED | (g_mock_stage2_prev_tag == 1u ? IRIS_ENC_OUT_KEYFRAME : 0u);
				if (g_mock_emit_more_ready) ef->flags |= IRIS_ENC_OUT_MORE_READY;
				g_mock_stage2_prev_tag = ef->in_tag;
			}
		} else {
			const uint8_t *bs = g_mock_use_h264_bs ? K_H264_IDR : K_HEVC_IDR;
			size_t bl = g_mock_use_h264_bs ? sizeof(K_H264_IDR) : sizeof(K_HEVC_IDR);
			memcpy((void *)(uintptr_t)ef->out_user_addr, bs, bl);
			ef->out_len = (uint32_t)bl;
			ef->out_tag = ef->in_tag;
			ef->flags = IRIS_ENC_OUT_ENCODED | IRIS_ENC_OUT_KEYFRAME;
			if (g_mock_emit_more_ready) ef->flags |= IRIS_ENC_OUT_MORE_READY;
		}
		pthread_mutex_unlock(&g_enc_mock_mtx);
		return 0;
	}
	pthread_mutex_unlock(&g_enc_mock_mtx);
	errno = EINVAL;
	return -1;
}

#include "iris_vt_encoder.c"

static void check_enc_color_case(CMVideoCodecType codec, OSType pixfmt,
    CFStringRef cp, CFStringRef tf, CFStringRef ym,
    uint32_t exp_full, uint32_t exp_cs, uint32_t exp_10b,
    uint8_t exp_p, uint8_t exp_t, uint8_t exp_m,
    const char *exp_cp_s, const char *exp_tf_s, const char *exp_ym_s,
    bool test_h264_fallback) {
	g_mock_stage2_mode = false;
	g_mock_use_h264_bs = (codec == kCMVideoCodecType_H264);
	g_fail_vt_create_fmt_desc = test_h264_fallback;
	uint32_t fb_before = g_cm_video_fmt_desc_fallback_calls;

	CFTypeRef enc = NULL;
	assert(iris_encoder_create_instance(codec, kCFAllocatorDefault, &enc) == noErr);
	assert(iris_vt_enc_start_session(enc, (VTEncoderSessionRef)0x1, (CMVideoDimensions){ 128, 64 }, NULL) == noErr);
	if (cp) assert(iris_vt_enc_set_property(enc, kVTCompressionPropertyKey_ColorPrimaries, cp) == noErr);
	if (tf) assert(iris_vt_enc_set_property(enc, kVTCompressionPropertyKey_TransferFunction, tf) == noErr);
	if (ym) assert(iris_vt_enc_set_property(enc, kVTCompressionPropertyKey_YCbCrMatrix, ym) == noErr);

	uint8_t y[256 * 64] = { 0 }, uv[256 * 32] = { 0 };
	struct ek_obj pb = { .kind = EK_PB, .rc = 100000, .pixfmt = pixfmt,
		.dims = { 128, 64 }, .y_buf = y, .uv_buf = uv,
		.y_stride = exp_10b ? 256u : 128u, .uv_stride = exp_10b ? 256u : 128u };
	CMTime pts = { 1, 60, 1, 0 }, dur = { 1, 60, 1, 0 };
	VTEncodeInfoFlags ifl = 0;
	assert(iris_vt_enc_encode_frame(enc, (VTEncodeFrameRef)0x11, &pb, &pts, &dur, NULL, &ifl) == noErr);

	uint32_t exp_packed = IRIS_COLOR_PACK_CICP(exp_full, exp_cs, exp_10b, exp_p, exp_t, exp_m);
	assert(g_last_open_sp.color_full_range == exp_packed);
	assert(g_last_fmt_desc != NULL && g_last_fmt_desc->ext_dict != NULL);
	assert(CFEqual(CFDictionaryGetValue(g_last_fmt_desc->ext_dict, kCMFormatDescriptionExtension_ColorPrimaries), CFSTR(exp_cp_s)));
	assert(CFEqual(CFDictionaryGetValue(g_last_fmt_desc->ext_dict, kCMFormatDescriptionExtension_TransferFunction), CFSTR(exp_tf_s)));
	assert(CFEqual(CFDictionaryGetValue(g_last_fmt_desc->ext_dict, kCMFormatDescriptionExtension_YCbCrMatrix), CFSTR(exp_ym_s)));
	assert(CFBooleanGetValue((CFBooleanRef)CFDictionaryGetValue(g_last_fmt_desc->ext_dict, kCMFormatDescriptionExtension_FullRangeVideo)) == (exp_full ? 1 : 0));
	if (test_h264_fallback) {
		assert(g_cm_video_fmt_desc_fallback_calls == fb_before + 1u);
	}

	assert(iris_vt_enc_invalidate(enc) == noErr);
	iris_vt_enc_finalize(enc);
	CFRelease(enc);
}

#ifdef W17_TSAN_STRESS
struct enc_tsan_arg { CFTypeRef enc; struct ek_obj *pb; };
static void *enc_t_encode(void *p) {
	struct enc_tsan_arg *a = p;
	CMTime dur = { 1, 60, 1, 0 };
	VTEncodeInfoFlags ifl = 0;
	for (int i = 0; i < 12; i++) {
		CMTime pts = { i + 1, 60, 1, 0 };
		(void)iris_vt_enc_encode_frame(a->enc, (VTEncodeFrameRef)(uintptr_t)(i + 1), a->pb, &pts, &dur, NULL, &ifl);
	}
	return NULL;
}
static void *enc_t_props(void *p) {
	struct enc_tsan_arg *a = p;
	for (int i = 0; i < 12; i++) {
		double fps = (i & 1) ? 60.0 : 30.0;
		CFNumberRef cf_fps = CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &fps);
		(void)iris_vt_enc_set_property(a->enc, kVTCompressionPropertyKey_ExpectedFrameRate, cf_fps);
		CFRelease(cf_fps);
		double br = (i & 1) ? 12000000.0 : 8000000.0;
		CFNumberRef cf_br = CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &br);
		(void)iris_vt_enc_set_property(a->enc, kVTCompressionPropertyKey_AverageBitRate, cf_br);
		CFRelease(cf_br);
	}
	return NULL;
}
static void *enc_t_inv(void *p) {
	struct enc_tsan_arg *a = p;
	(void)iris_vt_enc_invalidate(a->enc);
	return NULL;
}
#endif

int main(void) {
	/* 1. Full VUI / CICP matrix for Encoder (HEVC + H.264 + 10-bit P3_D65 protection!) */
	check_enc_color_case(kCMVideoCodecType_HEVC, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
	    CFSTR("P3_D65"), CFSTR("ITU_R_709_2"), CFSTR("ITU_R_709_2"),
	    0u, IRIS_COLOR_SPACE_P3_D65, 0u, 12u, 1u, 1u, "P3_D65", "ITU_R_709_2", "ITU_R_709_2", false);
	check_enc_color_case(kCMVideoCodecType_HEVC, kCVPixelFormatType_420YpCbCr8BiPlanarFullRange,
	    CFSTR("P3_D65"), CFSTR("ITU_R_709_2"), CFSTR("ITU_R_601_4"),
	    1u, IRIS_COLOR_SPACE_P3_D65, 0u, 12u, 1u, 6u, "P3_D65", "ITU_R_709_2", "ITU_R_601_4", false);
	check_enc_color_case(kCMVideoCodecType_HEVC, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
	    CFSTR("P3_D65"), CFSTR("IEC_sRGB"), CFSTR("ITU_R_709_2"),
	    0u, IRIS_COLOR_SPACE_P3_D65, 0u, 12u, 13u, 1u, "P3_D65", "IEC_sRGB", "ITU_R_709_2", false);
	/* Critical regression test: 10-bit P010 + P3_D65 MUST stay P3_D65 (NOT overwritten to BT.2020 HLG!) */
	check_enc_color_case(kCMVideoCodecType_HEVC, kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
	    CFSTR("P3_D65"), CFSTR("ITU_R_709_2"), CFSTR("ITU_R_709_2"),
	    0u, IRIS_COLOR_SPACE_P3_D65, 1u, 12u, 1u, 1u, "P3_D65", "ITU_R_709_2", "ITU_R_709_2", false);
	check_enc_color_case(kCMVideoCodecType_HEVC, kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
	    CFSTR("ITU_R_2020"), CFSTR("ITU_R_2100_HLG"), CFSTR("ITU_R_2020"),
	    0u, IRIS_COLOR_SPACE_BT2020_HLG, 1u, 9u, 18u, 9u, "ITU_R_2020", "ITU_R_2100_HLG", "ITU_R_2020", false);
	check_enc_color_case(kCMVideoCodecType_HEVC, kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
	    CFSTR("ITU_R_2020"), CFSTR("SMPTE_ST_2084_PQ"), CFSTR("ITU_R_2020"),
	    0u, IRIS_COLOR_SPACE_BT2020_PQ, 1u, 9u, 16u, 9u, "ITU_R_2020", "SMPTE_ST_2084_PQ", "ITU_R_2020", false);
	check_enc_color_case(kCMVideoCodecType_H264, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
	    CFSTR("SMPTE_C"), CFSTR("ITU_R_709_2"), CFSTR("ITU_R_601_4"),
	    0u, IRIS_COLOR_SPACE_BT601, 0u, 6u, 1u, 6u, "SMPTE_C", "ITU_R_709_2", "ITU_R_601_4", true);
	check_enc_color_case(kCMVideoCodecType_H264, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
	    CFSTR("P3_D65"), CFSTR("ITU_R_709_2"), CFSTR("ITU_R_709_2"),
	    0u, IRIS_COLOR_SPACE_P3_D65, 0u, 12u, 1u, 1u, "P3_D65", "ITU_R_709_2", "ITU_R_709_2", true);
	printf("  [PASS] W17-U-ENC1: Display P3 ('420v'/'420f'/sRGB/10-bit P3_D65), BT.601, BT.2020 HLG/PQ + H.264 fallback extensions verified\n");

	/* 2. DataRateLimits cap (pre-open + mid-session + clear), runtime ExpectedFrameRate, ForceKeyFrame, MORE_READY */
	g_fail_vt_create_fmt_desc = false;
	g_mock_use_h264_bs = false;
	g_mock_stage2_mode = true;
	g_rt_ioctl_calls = 0u;
	g_force_kf_seen = 0u;
	g_poll_ioctl_calls = 0u;
	g_mock_emit_more_ready = false;

	CFTypeRef enc = NULL;
	assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &enc) == noErr);
	assert(iris_vt_enc_start_session(enc, (VTEncoderSessionRef)0x2, (CMVideoDimensions){ 128, 64 }, NULL) == noErr);

	double br20 = 20000000.0;
	CFNumberRef n_br20 = CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &br20);
	assert(iris_vt_enc_set_property(enc, kVTCompressionPropertyKey_AverageBitRate, n_br20) == noErr);
	CFRelease(n_br20);

	/* DataRateLimits = 1,000,000 B/s = 8 Mbps caps AverageBitRate=20 Mbps pre-open */
	double lim_b = 1000000.0, lim_s = 1.0;
	CFNumberRef n_lb = CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &lim_b);
	CFNumberRef n_ls = CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &lim_s);
	const void *av[2] = { n_lb, n_ls };
	CFArrayRef drl = CFArrayCreate(kCFAllocatorDefault, av, 2, &kCFTypeArrayCallBacks);
	assert(iris_vt_enc_set_property(enc, kVTCompressionPropertyKey_DataRateLimits, drl) == noErr);
	CFRelease(drl); CFRelease(n_lb); CFRelease(n_ls);

	double gop_dur = 2.0;
	CFNumberRef n_gd = CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &gop_dur);
	assert(iris_vt_enc_set_property(enc, kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration, n_gd) == noErr);
	CFRelease(n_gd);

	uint8_t y[128 * 64] = { 0 }, uv[128 * 32] = { 0 };
	struct ek_obj pb = { .kind = EK_PB, .rc = 100000, .pixfmt = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
		.dims = { 128, 64 }, .y_buf = y, .uv_buf = uv, .y_stride = 128u, .uv_stride = 128u };
	CMTime dur = { 1, 60, 1, 0 };
	VTEncodeInfoFlags ifl = 0;
	for (int f = 0; f < 4; f++) {
		CMTime pts = { f + 1, 60, 1, 0 };
		assert(iris_vt_enc_encode_frame(enc, (VTEncodeFrameRef)(uintptr_t)(f + 1), &pb, &pts, &dur, NULL, &ifl) == noErr);
	}
	assert(g_last_open_sp.bitrate_bps == 8000000u);
	assert(g_poll_ioctl_calls == 0u); /* 0 wasted POLLs on steady-state Stage-2! */

	/* Mid-session DataRateLimits = NULL restores AverageBitRate=20 Mbps via SET_ENC_PARAM */
	assert(iris_vt_enc_set_property(enc, kVTCompressionPropertyKey_DataRateLimits, NULL) == noErr);
	assert(g_rt_ioctl_calls == 1u && g_last_rt_rp.bitrate_bps == 20000000u);

	/* Mid-session ExpectedFrameRate = 60 pushes SET_FPS + gop_frames=120 (2.0s * 60fps) */
	double fps60 = 60.0;
	CFNumberRef n_fps60 = CFNumberCreate(kCFAllocatorDefault, kCFNumberDoubleType, &fps60);
	assert(iris_vt_enc_set_property(enc, kVTCompressionPropertyKey_ExpectedFrameRate, n_fps60) == noErr);
	CFRelease(n_fps60);
	assert(g_rt_ioctl_calls == 2u);
	assert((g_last_rt_rp.flags & IRIS_ENC_RT_FLAG_SET_FPS) != 0u);
	assert((g_last_rt_rp.flags & IRIS_ENC_RT_FPS_MASK) == 60u);
	assert(g_last_rt_rp.gop_frames == 120u);

	/* ForceKeyFrame with CFBooleanTrue AND CFNumber(1) + IRIS_ENC_OUT_MORE_READY poll drain */
	const void *fkk[1] = { kVTEncodeFrameOptionKey_ForceKeyFrame };
	const void *fkv1[1] = { kCFBooleanTrue };
	CFDictionaryRef fp1 = CFDictionaryCreate(kCFAllocatorDefault, fkk, fkv1, 1, NULL, NULL);
	int32_t one = 1;
	CFNumberRef n_one = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &one);
	const void *fkv2[1] = { n_one };
	CFDictionaryRef fp2 = CFDictionaryCreate(kCFAllocatorDefault, fkk, fkv2, 1, NULL, NULL);

	g_mock_emit_more_ready = true;
	CMTime pts5 = { 5, 60, 1, 0 }, pts6 = { 6, 60, 1, 0 };
	assert(iris_vt_enc_encode_frame(enc, (VTEncodeFrameRef)0x55, &pb, &pts5, &dur, fp1, &ifl) == noErr);
	assert(g_poll_ioctl_calls >= 1u); /* MORE_READY triggered immediate POLL drain! */
	assert(iris_vt_enc_encode_frame(enc, (VTEncodeFrameRef)0x56, &pb, &pts6, &dur, fp2, &ifl) == noErr);
	assert(g_force_kf_seen == 2u);
	CFRelease(fp1); CFRelease(fp2); CFRelease(n_one);

	assert(iris_vt_enc_complete_frames(enc, NULL) == noErr);
	assert(iris_vt_enc_invalidate(enc) == noErr);
	iris_vt_enc_finalize(enc);
	CFRelease(enc);
	if (g_last_fmt_desc) { CFRelease(g_last_fmt_desc); g_last_fmt_desc = NULL; }
	assert(g_enc_fd_live == 0 && g_cf_live == 0);
	printf("  [PASS] W17-U-ENC2: DataRateLimits cap/restore + runtime ExpectedFrameRate SET_FPS + ForceKeyFrame(Bool+Num) + MORE_READY (0 leaks)\n");

#ifdef W17_TSAN_STRESS
	g_mock_stage2_mode = false;
	for (int r = 0; r < 6; r++) {
		CFTypeRef e2 = NULL;
		assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &e2) == noErr);
		assert(iris_vt_enc_start_session(e2, (VTEncoderSessionRef)0x9, (CMVideoDimensions){ 128, 64 }, NULL) == noErr);
		struct enc_tsan_arg a = { e2, &pb };
		pthread_t th[4];
		assert(pthread_create(&th[0], NULL, enc_t_encode, &a) == 0);
		assert(pthread_create(&th[1], NULL, enc_t_encode, &a) == 0);
		assert(pthread_create(&th[2], NULL, enc_t_props, &a) == 0);
		assert(pthread_create(&th[3], NULL, enc_t_inv, &a) == 0);
		for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
		iris_vt_enc_finalize(e2);
		CFRelease(e2);
	}
	if (g_last_fmt_desc) { CFRelease(g_last_fmt_desc); g_last_fmt_desc = NULL; }
	assert(g_enc_fd_live == 0 && g_cf_live == 0);
	printf("  [PASS] W17-U-ENC-TSAN: 4T concurrent encode + runtime props + invalidate 0 races 0 leaks\n");
#endif
	printf("ENC_W17_VUI_OK\n");
	return 0;
}
'''


USERLAND_W17_DEC_TEST_C = r'''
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
typedef uint32_t CVOptionFlags;
typedef uint32_t CVAttachmentMode;
typedef struct { int32_t width; int32_t height; } CMVideoDimensions;
typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } CMTime;

#define noErr ((OSStatus)0)
#define kCVReturnSuccess ((CVReturn)0)
#define kCMBlockBufferNoErr ((OSStatus)0)
#define kCFAllocatorDefault NULL
#define kCFNumberSInt32Type 3
#define kCVAttachmentMode_ShouldPropagate 1u
#define kVTDecodeInfo_FrameDropped 2u
#define kVTVideoDecoderUnsupportedDataFormatErr ((OSStatus)-12910)
#define kVTVideoDecoderMalfunctionErr ((OSStatus)-12911)
#define kVTVideoDecoderBadDataErr ((OSStatus)-12909)
#define kVTCouldNotFindVideoDecoderErr ((OSStatus)-12906)
#define CMTIME_IS_NUMERIC(t) (((t).flags & 1u) != 0u && (t).timescale > 0)
#define kCMVideoCodecType_H264 ((CMVideoCodecType)0x61766331u)
#define kCMVideoCodecType_HEVC ((CMVideoCodecType)0x68766331u)
#define kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange 0x34323076u
#define kCVPixelFormatType_420YpCbCr8BiPlanarFullRange  0x34323066u
#define kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange 0x78343230u
#define kCVPixelFormatType_420YpCbCr10BiPlanarFullRange  0x78663230u

enum mk_kind { MK_STR = 1, MK_BOOL, MK_NUM, MK_DATA, MK_DICT, MK_ARR, MK_FMT, MK_BLK, MK_SMP, MK_PB, MK_OBJ };
struct mk_obj {
	enum mk_kind kind;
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
typedef const void *CFAllocatorRef;
typedef const struct mk_obj *CFStringRef;
typedef const struct mk_obj *CFBooleanRef;
typedef const struct mk_obj *CFNumberRef;
typedef const struct mk_obj *CFDataRef;
typedef const struct mk_obj *CFDictionaryRef;
typedef const struct mk_obj *CFArrayRef;
typedef struct mk_obj *CMFormatDescriptionRef;
typedef struct mk_obj *CMVideoFormatDescriptionRef;
typedef struct mk_obj *CMBlockBufferRef;
typedef struct mk_obj *CMSampleBufferRef;
typedef struct mk_obj *CVPixelBufferRef;
typedef struct mk_obj *CVImageBufferRef;
typedef struct OpaqueVTDecoderSession *VTDecoderSessionRef;
typedef void *VTDecodeFrameRef;

static int32_t g_cf_live = 0;
static struct mk_obj *mk_new(enum mk_kind k) {
	struct mk_obj *o = calloc(1u, sizeof(*o));
	o->kind = k;
	o->rc = 1;
	__atomic_add_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
	return o;
}

static pthread_mutex_t g_mk_str_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct mk_obj g_mk_str_pool[256];
static size_t g_mk_str_cnt = 0u;
static CFStringRef mk_cfstr(const char *s) {
	pthread_mutex_lock(&g_mk_str_mtx);
	for (size_t i = 0; i < g_mk_str_cnt; i++) {
		if (strcmp(g_mk_str_pool[i].str, s) == 0) {
			CFStringRef r = &g_mk_str_pool[i];
			pthread_mutex_unlock(&g_mk_str_mtx);
			return r;
		}
	}
	assert(g_mk_str_cnt < 256u);
	struct mk_obj *o = &g_mk_str_pool[g_mk_str_cnt++];
	o->kind = MK_STR;
	o->rc = 100000;
	o->str = s;
	pthread_mutex_unlock(&g_mk_str_mtx);
	return o;
}
#define CFSTR(s) mk_cfstr(s)
static const struct mk_obj g_mk_true __attribute__((unused)) = { .kind = MK_BOOL, .rc = 100000, .bval = true };
static const struct mk_obj g_mk_false __attribute__((unused)) = { .kind = MK_BOOL, .rc = 100000, .bval = false };
#define kCFBooleanTrue (&g_mk_true)
#define kCFBooleanFalse (&g_mk_false)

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
			for (CFIndex i = 0; i < o->cnt; i++) { CFRelease(o->keys[i]); CFRelease(o->vals[i]); }
		} else if (o->kind == MK_PB) {
			if (o->attach_dict) CFRelease(o->attach_dict);
			free(o->y_buf); free(o->uv_buf);
		} else if (o->kind == MK_OBJ) {
			free(o->storage);
		} else if (o->kind == MK_DATA) {
			free(o->bytes);
		}
		__atomic_sub_fetch(&g_cf_live, 1, __ATOMIC_RELAXED);
		free(o);
	}
}
static CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *vp) {
	(void)a;(void)t;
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
	(void)a;(void)kc;(void)vc;
	struct mk_obj *o = mk_new(MK_DICT);
	assert(n <= 16);
	for (CFIndex i = 0; i < n; i++) { o->keys[i] = CFRetain(k[i]); o->vals[i] = CFRetain(v[i]); }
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
static CFStringRef CFStringCreateWithFormat(CFAllocatorRef a, CFDictionaryRef o, CFStringRef f, ...) { (void)a;(void)o;(void)f; return CFSTR("<dbg>"); }
static CFTypeID VTVideoDecoderGetClassID(void) { return MK_OBJ; }
static OSStatus CMDerivedObjectCreate(CFAllocatorRef a, const void *vt, CFTypeID cid, CFTypeRef *out) {
	(void)a;(void)cid;
	const struct { uintptr_t r; const struct { size_t v; size_t sz; } *bc; } *v = vt;
	struct mk_obj *o = mk_new(MK_OBJ);
	o->storage = calloc(1u, v->bc->sz);
	*out = o;
	return noErr;
}
static void *CMBaseObjectGetDerivedStorage(CFTypeRef o) { return o ? ((const struct mk_obj *)o)->storage : NULL; }
static OSStatus VTRegisterVideoDecoderWithInfo(CMVideoCodecType c, CFDictionaryRef d, OSStatus (*f)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *)) { (void)c;(void)d;(void)f; return noErr; }
static CMVideoDimensions CMVideoFormatDescriptionGetDimensions(CMVideoFormatDescriptionRef f) { return f->dims; }
static CMVideoCodecType CMFormatDescriptionGetMediaSubType(CMFormatDescriptionRef f) { return f->codec; }
static CFTypeRef CMFormatDescriptionGetExtension(CMFormatDescriptionRef f, CFStringRef k) {
	return f && f->ext_dict ? CFDictionaryGetValue(f->ext_dict, k) : NULL;
}
static CMBlockBufferRef CMSampleBufferGetDataBuffer(CMSampleBufferRef s) { return s->blk; }
static CFArrayRef CMSampleBufferGetSampleAttachmentsArray(CMSampleBufferRef s, Boolean c) { (void)s;(void)c; return NULL; }
static CMTime CMSampleBufferGetPresentationTimeStamp(CMSampleBufferRef s) { return s->pts; }
static CMTime CMSampleBufferGetDecodeTimeStamp(CMSampleBufferRef s) { return s->dts; }
static size_t CMBlockBufferGetDataLength(CMBlockBufferRef b) { return b->len; }
static OSStatus CMBlockBufferGetDataPointer(CMBlockBufferRef b, size_t off, size_t *lat, size_t *tot, char **p) {
	(void)off; *lat = b->len; *tot = b->len; *p = (char *)b->bytes; return noErr;
}
static OSStatus CMBlockBufferCopyDataBytes(CMBlockBufferRef b, size_t o, size_t l, void *d) { memcpy(d, b->bytes + o, l); return noErr; }

static pthread_mutex_t g_dec_mock_mtx = PTHREAD_MUTEX_INITIALIZER;
static int32_t g_last_requested_pixfmt = 0;
static struct mk_obj *g_last_emitted_pb = NULL;
static struct iris_session_params g_last_open_sp;
static int32_t g_fd_live = 0;
static int g_dec_mock_mode = 0; /* 0=1:1, 1=B-frame NEED_MORE+MORE_READY+DRAIN, 2=EIO */
static uint64_t g_dec_q_tags[8];
static uint32_t g_dec_q_head = 0u, g_dec_q_tail = 0u;
static uint32_t g_dec_emit_ok = 0u, g_dec_emit_err = 0u, g_dec_pb_null_ref = 0u;

static OSStatus VTDecoderSessionSetPixelBufferAttributes(VTDecoderSessionRef s, CFDictionaryRef a) {
	(void)s;
	pthread_mutex_lock(&g_dec_mock_mtx);
	const struct mk_obj *pf = CFDictionaryGetValue(a, kCVPixelBufferPixelFormatTypeKey);
	if (pf && pf->kind == MK_NUM) g_last_requested_pixfmt = pf->ival;
	pthread_mutex_unlock(&g_dec_mock_mtx);
	return noErr;
}
static OSStatus VTDecoderSessionCreatePixelBuffer(VTDecoderSessionRef s, VTDecodeFrameRef f, CVPixelBufferRef *out) {
	(void)s;
	/* Match real iOS 26 VideoToolbox: NULL VTDecodeFrameRef returns -12911 (kVTVideoDecoderMalfunctionErr)! */
	if (f == NULL) {
		__atomic_add_fetch(&g_dec_pb_null_ref, 1u, __ATOMIC_RELAXED);
		return kVTVideoDecoderMalfunctionErr;
	}
	struct mk_obj *pb = mk_new(MK_PB);
	pb->y_stride = 256u; pb->uv_stride = 256u;
	pb->y_buf = calloc(256u * 128u, 1u);
	pb->uv_buf = calloc(256u * 64u, 1u);
	*out = pb;
	return noErr;
}
static CVReturn CVPixelBufferLockBaseAddress(CVPixelBufferRef p, CVOptionFlags f) { (void)p;(void)f; return kCVReturnSuccess; }
static CVReturn CVPixelBufferUnlockBaseAddress(CVPixelBufferRef p, CVOptionFlags f) { (void)p;(void)f; return kCVReturnSuccess; }
static void *CVPixelBufferGetBaseAddressOfPlane(CVPixelBufferRef p, size_t i) { return i == 0 ? p->y_buf : p->uv_buf; }
static size_t CVPixelBufferGetBytesPerRowOfPlane(CVPixelBufferRef p, size_t i) { return i == 0 ? p->y_stride : p->uv_stride; }
static void CVBufferSetAttachment(CVPixelBufferRef p, CFStringRef k, CFTypeRef v, CVAttachmentMode m) { (void)p;(void)k;(void)v;(void)m; }
static void CVBufferSetAttachments(CVPixelBufferRef p, CFDictionaryRef d, CVAttachmentMode m) {
	(void)m;
	if (p->attach_dict) CFRelease(p->attach_dict);
	p->attach_dict = (struct mk_obj *)CFRetain(d);
}
static OSStatus VTDecoderSessionEmitDecodedFrame(VTDecoderSessionRef s, VTDecodeFrameRef f, OSStatus st, VTDecodeInfoFlags fl, CVImageBufferRef img) {
	(void)s;(void)f;(void)fl;
	pthread_mutex_lock(&g_dec_mock_mtx);
	if (st == noErr && img != NULL) {
		g_dec_emit_ok++;
		if (g_last_emitted_pb) CFRelease(g_last_emitted_pb);
		g_last_emitted_pb = (struct mk_obj *)CFRetain(img);
	} else {
		g_dec_emit_err++;
	}
	pthread_mutex_unlock(&g_dec_mock_mtx);
	return noErr;
}

static int iris_dec_sys_open(const char *p, int fl) { (void)p;(void)fl; __atomic_add_fetch(&g_fd_live, 1, __ATOMIC_RELAXED); return 78; }
static int iris_dec_sys_close(int fd) { assert(fd == 78); assert(__atomic_sub_fetch(&g_fd_live, 1, __ATOMIC_RELAXED) >= 0); return 0; }
static int iris_dec_sys_ioctl(int fd, unsigned long cmd, void *arg) {
	assert(fd == 78);
	pthread_mutex_lock(&g_dec_mock_mtx);
	if (cmd == IRIS_IOC_OPEN_SESSION) {
		struct iris_session_params *sp = arg;
		g_last_open_sp = *sp;
		sp->session_id = 1u;
		pthread_mutex_unlock(&g_dec_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_CLOSE_SESSION || cmd == IRIS_IOC_FLUSH_SESSION) {
		pthread_mutex_unlock(&g_dec_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_DECODE_FRAME) {
		struct iris_decode_frame *req = arg;
		if (g_dec_mock_mode == 2) {
			pthread_mutex_unlock(&g_dec_mock_mtx);
			errno = EIO;
			return -1;
		}
		if (g_dec_mock_mode == 1) {
			if ((req->flags & IRIS_FRAME_DRAIN) != 0u) {
				if (g_dec_q_head < g_dec_q_tail) {
					req->out_tag = g_dec_q_tags[g_dec_q_head++ & 7u];
					req->flags = IRIS_FRAME_DECODED;
				} else {
					req->flags = 0u;
				}
			} else if ((req->flags & IRIS_FRAME_POLL) != 0u) {
				if (g_dec_q_head < g_dec_q_tail) {
					req->out_tag = g_dec_q_tags[g_dec_q_head++ & 7u];
					req->flags = IRIS_FRAME_DECODED | (g_dec_q_head < g_dec_q_tail ? IRIS_FRAME_MORE_READY : 0u);
				} else {
					req->flags = 0u;
				}
			} else {
				g_dec_q_tags[g_dec_q_tail++ & 7u] = req->in_tag;
				uint32_t qdepth = g_dec_q_tail - g_dec_q_head;
				if (qdepth < 3u) {
					req->flags = IRIS_FRAME_NEED_MORE;
				} else {
					/* Emit first frame and advertise MORE_READY to force IRIS_FRAME_POLL! */
					req->out_tag = g_dec_q_tags[g_dec_q_head++ & 7u];
					req->flags = IRIS_FRAME_DECODED | IRIS_FRAME_MORE_READY;
				}
			}
			pthread_mutex_unlock(&g_dec_mock_mtx);
			return 0;
		}
		if ((req->flags & (IRIS_FRAME_DRAIN | IRIS_FRAME_POLL)) == 0u) {
			req->out_tag = req->in_tag;
			req->flags = IRIS_FRAME_DECODED;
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

/* ---- Bit-accurate H.264 & HEVC SPS VUI RBSP + EPB (00 00 03) Builder ------------------------ */

struct bw_ctx { uint8_t rbsp[512]; size_t bit_len; };
static void bw_put(struct bw_ctx *bw, uint32_t val, uint32_t n) {
	for (uint32_t i = 0; i < n; i++) {
		uint32_t bit = (val >> (n - 1u - i)) & 1u;
		size_t byte_i = bw->bit_len >> 3;
		uint32_t bit_i = 7u - (uint32_t)(bw->bit_len & 7u);
		if (bit) bw->rbsp[byte_i] |= (uint8_t)(1u << bit_i);
		bw->bit_len++;
	}
}
static void bw_ue(struct bw_ctx *bw, uint32_t v) {
	uint32_t code = v + 1u;
	uint32_t bits = 0u;
	while ((code >> bits) != 0u) bits++;
	uint32_t lz = bits - 1u;
	for (uint32_t i = 0; i < lz; i++) bw_put(bw, 0u, 1u);
	bw_put(bw, code, bits);
}
static void bw_se(struct bw_ctx *bw, int32_t v) {
	uint32_t u = (v > 0) ? (uint32_t)(2 * v - 1) : (uint32_t)(-2 * v);
	bw_ue(bw, u);
}
static size_t bw_to_nal_epb(const uint8_t *hdr, size_t hdr_len, const struct bw_ctx *bw, uint8_t *out) {
	size_t rbsp_bytes = (bw->bit_len + 7u) >> 3;
	size_t w = 0u;
	memcpy(out, hdr, hdr_len);
	w = hdr_len;
	uint8_t zr = 0u;
	for (size_t i = 0; i < rbsp_bytes; i++) {
		uint8_t b = bw->rbsp[i];
		if (zr >= 2u && b <= 3u) {
			out[w++] = 0x03u;
			zr = 0u;
		}
		out[w++] = b;
		zr = (b == 0u) ? (zr < 2u ? (uint8_t)(zr + 1u) : 2u) : 0u;
	}
	return w;
}

static size_t build_h264_sps_vui(uint8_t *out, bool full, bool has_cdesc, uint8_t p, uint8_t t, uint8_t m) {
	struct bw_ctx bw;
	memset(&bw, 0, sizeof(bw));
	bw_put(&bw, 100u, 8u); /* High profile_idc */
	bw_put(&bw, 0x00u, 8u); /* constraints */
	bw_put(&bw, 40u, 8u); /* level 4.0 */
	bw_ue(&bw, 0u); /* sps_id */
	bw_ue(&bw, 1u); /* chroma 4:2:0 */
	bw_ue(&bw, 0u); bw_ue(&bw, 0u); /* 8-bit */
	bw_put(&bw, 0u, 1u); /* qpprime */
	/* Include 1 scaling list (4x4, early zero stop) to verify scaling-matrix skip! */
	bw_put(&bw, 1u, 1u); /* seq_scaling_matrix_present */
	bw_put(&bw, 1u, 1u); bw_se(&bw, -8); /* list 0: next_scale becomes 0 -> remaining 15 skipped */
	for (int i = 1; i < 8; i++) bw_put(&bw, 0u, 1u);
	bw_ue(&bw, 0u); /* log2_max_frame_num_minus4 */
	bw_ue(&bw, 0u); bw_ue(&bw, 0u); /* poc_type=0 */
	bw_ue(&bw, 4u); /* max_num_ref_frames */
	bw_put(&bw, 0u, 1u);
	bw_ue(&bw, 7u); bw_ue(&bw, 7u); /* 128x128 */
	bw_put(&bw, 1u, 1u); /* frame_mbs_only */
	bw_put(&bw, 1u, 1u); /* direct_8x8 */
	bw_put(&bw, 1u, 1u); bw_ue(&bw, 0u); bw_ue(&bw, 0u); bw_ue(&bw, 0u); bw_ue(&bw, 0u); /* crop */
	bw_put(&bw, 1u, 1u); /* vui_parameters_present */
	bw_put(&bw, 1u, 1u); bw_put(&bw, 1u, 8u); /* aspect_ratio 1:1 */
	bw_put(&bw, 0u, 1u); /* overscan */
	bw_put(&bw, 1u, 1u); /* video_signal_type_present */
	bw_put(&bw, 5u, 3u); /* unspecified format */
	bw_put(&bw, full ? 1u : 0u, 1u);
	bw_put(&bw, has_cdesc ? 1u : 0u, 1u);
	if (has_cdesc) {
		bw_put(&bw, p, 8u);
		bw_put(&bw, t, 8u);
		bw_put(&bw, m, 8u);
	}
	bw_put(&bw, 1u, 1u); /* trailing stop bit */
	uint8_t hdr[1] = { 0x67u };
	return bw_to_nal_epb(hdr, 1u, &bw, out);
}

static size_t build_hevc_sps_vui(uint8_t *out, uint8_t depth, bool full, bool has_cdesc, uint8_t p, uint8_t t, uint8_t m) {
	struct bw_ctx bw;
	memset(&bw, 0, sizeof(bw));
	bw_put(&bw, 0u, 4u); /* vps_id */
	bw_put(&bw, 0u, 3u); /* max_sub_layers_minus1 = 0 */
	bw_put(&bw, 1u, 1u); /* temporal_id_nesting */
	/* profile_tier_level(1, 0): 12 bytes with intentional 0x00 0x00 runs to test EPB (00 00 03)! */
	bw_put(&bw, (depth == 10u) ? 2u : 1u, 8u);
	for (int i = 0; i < 10; i++) bw_put(&bw, 0u, 8u);
	bw_put(&bw, 120u, 8u); /* level 4.0 */
	bw_ue(&bw, 0u); /* sps_id */
	bw_ue(&bw, 1u); /* chroma 4:2:0 */
	bw_ue(&bw, 128u); bw_ue(&bw, 128u);
	bw_put(&bw, 0u, 1u); /* conformance_window */
	bw_ue(&bw, (depth == 10u) ? 2u : 0u);
	bw_ue(&bw, (depth == 10u) ? 2u : 0u);
	bw_ue(&bw, 4u); /* log2_max_pic_order_cnt_lsb_minus4 */
	bw_put(&bw, 0u, 1u); /* sub_layer_ordering */
	bw_ue(&bw, 4u); bw_ue(&bw, 0u); bw_ue(&bw, 0u);
	for (int i = 0; i < 6; i++) bw_ue(&bw, 0u);
	bw_put(&bw, 0u, 1u); /* scaling_list_enabled */
	bw_put(&bw, 1u, 1u); bw_put(&bw, 1u, 1u); /* amp + sao */
	bw_put(&bw, 0u, 1u); /* pcm_enabled */
	/* 2 short-term RPS entries (one explicit + one inter-predicted) to verify RPS parser */
	bw_ue(&bw, 2u);
	bw_ue(&bw, 1u); bw_ue(&bw, 0u); bw_ue(&bw, 0u); bw_put(&bw, 1u, 1u); /* RPS 0: 1 neg ref */
	bw_put(&bw, 1u, 1u); bw_put(&bw, 0u, 1u); bw_ue(&bw, 0u); bw_put(&bw, 1u, 1u); bw_put(&bw, 0u, 1u); bw_put(&bw, 1u, 1u); /* RPS 1 inter */
	bw_put(&bw, 1u, 1u); bw_ue(&bw, 1u); bw_put(&bw, 0x12u, 8u); bw_put(&bw, 1u, 1u); /* long_term_ref_pics */
	bw_put(&bw, 1u, 1u); bw_put(&bw, 1u, 1u); /* temporal_mvp + strong_intra */
	bw_put(&bw, 1u, 1u); /* vui_parameters_present */
	bw_put(&bw, 0u, 1u); /* aspect_ratio */
	bw_put(&bw, 0u, 1u); /* overscan */
	bw_put(&bw, 1u, 1u); /* video_signal_type_present */
	bw_put(&bw, 5u, 3u);
	bw_put(&bw, full ? 1u : 0u, 1u);
	bw_put(&bw, has_cdesc ? 1u : 0u, 1u);
	if (has_cdesc) {
		bw_put(&bw, p, 8u);
		bw_put(&bw, t, 8u);
		bw_put(&bw, m, 8u);
	}
	bw_put(&bw, 1u, 1u);
	uint8_t hdr[2] = { 0x42u, 0x01u };
	return bw_to_nal_epb(hdr, 2u, &bw, out);
}

static CFDataRef make_avcc_with_sps(const uint8_t *sps, size_t sps_len) {
	uint8_t buf[512];
	size_t w = 0u;
	buf[w++] = 1u; buf[w++] = 100u; buf[w++] = 0u; buf[w++] = 40u; buf[w++] = 0xffu;
	buf[w++] = 0xe1u; /* 1 SPS */
	buf[w++] = (uint8_t)(sps_len >> 8); buf[w++] = (uint8_t)sps_len;
	memcpy(buf + w, sps, sps_len); w += sps_len;
	buf[w++] = 0u; /* 0 PPS */
	return CFDataCreate(kCFAllocatorDefault, buf, (CFIndex)w);
}

static CFDataRef make_hvcc_with_sps(uint8_t depth, const uint8_t *sps, size_t sps_len) {
	uint8_t buf[512];
	memset(buf, 0, 23u);
	buf[0] = 1u; buf[1] = (depth == 10u) ? 2u : 1u;
	buf[16] = 0xfdu;
	buf[17] = (depth == 10u) ? 0xfau : 0xf8u;
	buf[18] = (depth == 10u) ? 0xfau : 0xf8u;
	buf[21] = 0xffu;
	buf[22] = (sps_len > 0u) ? 1u : 0u;
	size_t w = 23u;
	if (sps_len > 0u) {
		buf[w++] = 33u; /* SPS array */
		buf[w++] = 0u; buf[w++] = 1u;
		buf[w++] = (uint8_t)(sps_len >> 8); buf[w++] = (uint8_t)sps_len;
		memcpy(buf + w, sps, sps_len); w += sps_len;
	}
	return CFDataCreate(kCFAllocatorDefault, buf, (CFIndex)w);
}

static void check_dec_vui_only(CMVideoCodecType codec, uint8_t depth, bool full,
    uint8_t p, uint8_t t, uint8_t m,
    int32_t exp_pixfmt, const char *exp_cp, const char *exp_tf, const char *exp_ym,
    uint32_t exp_open_cs) {
	uint8_t sps[512];
	size_t sps_len = (codec == kCMVideoCodecType_H264) ?
	    build_h264_sps_vui(sps, full, true, p, t, m) :
	    build_hevc_sps_vui(sps, depth, full, true, p, t, m);
	CFDataRef cfg = (codec == kCMVideoCodecType_H264) ?
	    make_avcc_with_sps(sps, sps_len) : make_hvcc_with_sps(depth, sps, sps_len);

	const void *ak[1] = { codec == kCMVideoCodecType_H264 ? CFSTR("avcC") : CFSTR("hvcC") };
	const void *av[1] = { cfg };
	CFDictionaryRef atoms = CFDictionaryCreate(kCFAllocatorDefault, ak, av, 1, NULL, NULL);
	/* ZERO container colr/FullRangeVideo extensions -> MUST come 100% from SPS VUI! */
	const void *ek[1] = { kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms };
	const void *ev[1] = { atoms };
	CFDictionaryRef ext = CFDictionaryCreate(kCFAllocatorDefault, ek, ev, 1, NULL, NULL);
	struct mk_obj fmt = { .kind = MK_FMT, .rc = 100000, .codec = codec, .dims = { 128, 128 }, .ext_dict = (struct mk_obj *)ext };

	uint8_t idr_h264[] = { 0,0,0,4, 0x65,0x88,0x84,0x21 };
	uint8_t idr_hevc[] = { 0,0,0,4, 0x26,0x01,0xaf,0x00 };
	struct mk_obj blk = { .kind = MK_BLK, .rc = 100000,
		.bytes = (codec == kCMVideoCodecType_H264) ? idr_h264 : idr_hevc, .len = 4u + 4u };
	struct mk_obj smp = { .kind = MK_SMP, .rc = 100000, .blk = &blk, .pts = { 1, 60, 1, 0 }, .dts = { 1, 60, 1, 0 } };

	CFTypeRef dec = NULL;
	assert(iris_dec_create_instance(codec, kCFAllocatorDefault, &dec) == noErr);
	assert(iris_dec_vt_start_session(dec, (VTDecoderSessionRef)0x100, &fmt) == noErr);
	assert(g_last_requested_pixfmt == exp_pixfmt);
	assert(((g_last_open_sp.color_full_range & IRIS_COLOR_SPACE_MASK) >> IRIS_COLOR_SPACE_SHIFT) == exp_open_cs);
	assert((g_last_open_sp.color_full_range & IRIS_COLOR_RANGE_FULL) == (full ? 1u : 0u));

	VTDecodeInfoFlags ifl = 0;
	assert(iris_dec_vt_decode_frame(dec, (VTDecodeFrameRef)0x1, &smp, 0, &ifl) == noErr);
	assert(g_last_emitted_pb != NULL && g_last_emitted_pb->attach_dict != NULL);
	assert(CFEqual(CFDictionaryGetValue(g_last_emitted_pb->attach_dict, CFSTR("CVImageBufferColorPrimaries")), CFSTR(exp_cp)));
	assert(CFEqual(CFDictionaryGetValue(g_last_emitted_pb->attach_dict, CFSTR("CVImageBufferTransferFunction")), CFSTR(exp_tf)));
	assert(CFEqual(CFDictionaryGetValue(g_last_emitted_pb->attach_dict, CFSTR("CVImageBufferYCbCrMatrix")), CFSTR(exp_ym)));

	assert(iris_dec_vt_invalidate(dec) == noErr);
	iris_dec_vt_finalize(dec);
	CFRelease(dec);
	CFRelease(ext); CFRelease(atoms); CFRelease(cfg);
}

static void test_w17_dec_vui_fuzz_10k(void) {
	uint32_t rng = 0x56554931u;
	uint8_t buf[256];
	for (uint32_t it = 0; it < 10000u; it++) {
		rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
		size_t len = rng % 200u;
		for (size_t i = 0; i < len; i++) {
			rng = rng * 1664525u + 1013904223u;
			uint32_t r = (rng >> 24) & 7u;
			buf[i] = (r == 0u) ? 0x00u : ((r == 1u) ? 0x03u : (uint8_t)(rng >> 16));
		}
		if (len >= 2u) {
			buf[0] = (it & 1u) ? 0x67u : 0x42u;
			buf[1] = 0x01u;
		}
		struct iris_vui_color_info vui;
		(void)iris_dec_parse_h264_sps_vui(buf, len, &vui);
		(void)iris_dec_parse_hevc_sps_vui(buf, len, &vui);
		(void)iris_dec_extract_annexb_sps_vui(buf, len, (it & 1u) ? IRIS_CODEC_H264 : IRIS_CODEC_HEVC, &vui);
	}
	printf("  [PASS] W17-U-DEC3: 10,000-iter adversarial fuzz on H.264 & HEVC SPS VUI RBSP parser (0 OOB, 0 UB)\n");
}

#ifdef W17_TSAN_STRESS
struct dec_tsan_arg { CFTypeRef dec; CMVideoFormatDescriptionRef fmt; CMSampleBufferRef smp; };
static void *dec_t_decode(void *p) {
	struct dec_tsan_arg *a = p;
	VTDecodeInfoFlags fl = 0;
	for (int i = 0; i < 16; i++) {
		(void)iris_dec_vt_decode_frame(a->dec, (VTDecodeFrameRef)(uintptr_t)(i + 1), a->smp, 0, &fl);
	}
	return NULL;
}
static void *dec_t_accept(void *p) {
	struct dec_tsan_arg *a = p;
	for (int i = 0; i < 16; i++) (void)iris_dec_vt_can_accept_format(a->dec, a->fmt);
	return NULL;
}
static void *dec_t_inv(void *p) {
	struct dec_tsan_arg *a = p;
	(void)iris_dec_vt_invalidate(a->dec);
	return NULL;
}
#endif

int main(void) {
	/* 1. VUI-only streams (ZERO MP4 colr atom): Display P3, BT.709, BT.601, BT.2020 HLG/PQ + full-range! */
	check_dec_vui_only(kCMVideoCodecType_HEVC, 8u, false, 12u, 1u, 1u,
	    (int32_t)kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange, "P3_D65", "ITU_R_709_2", "ITU_R_709_2", IRIS_COLOR_SPACE_P3_D65);
	check_dec_vui_only(kCMVideoCodecType_HEVC, 8u, true, 12u, 1u, 6u,
	    (int32_t)kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, "P3_D65", "ITU_R_709_2", "ITU_R_601_4", IRIS_COLOR_SPACE_P3_D65);
	check_dec_vui_only(kCMVideoCodecType_HEVC, 8u, false, 12u, 13u, 1u,
	    (int32_t)kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange, "P3_D65", "IEC_sRGB", "ITU_R_709_2", IRIS_COLOR_SPACE_P3_D65);
	check_dec_vui_only(kCMVideoCodecType_HEVC, 10u, false, 9u, 18u, 9u,
	    (int32_t)kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange, "ITU_R_2020", "ITU_R_2100_HLG", "ITU_R_2020", IRIS_COLOR_SPACE_BT2020_HLG);
	check_dec_vui_only(kCMVideoCodecType_HEVC, 10u, true, 9u, 16u, 9u,
	    (int32_t)kCVPixelFormatType_420YpCbCr10BiPlanarFullRange, "ITU_R_2020", "SMPTE_ST_2084_PQ", "ITU_R_2020", IRIS_COLOR_SPACE_BT2020_PQ);
	check_dec_vui_only(kCMVideoCodecType_H264, 8u, true, 12u, 1u, 1u,
	    (int32_t)kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, "P3_D65", "ITU_R_709_2", "ITU_R_709_2", IRIS_COLOR_SPACE_P3_D65);
	check_dec_vui_only(kCMVideoCodecType_H264, 8u, false, 6u, 6u, 6u,
	    (int32_t)kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange, "SMPTE_C", "ITU_R_709_2", "ITU_R_601_4", IRIS_COLOR_SPACE_BT601);
	printf("  [PASS] W17-U-DEC1: VUI-only H.264 & HEVC Display P3/BT.601/BT.2020 HLG+PQ + pre-PB full-range ('420f'/'xf20') verified\n");

	/* 2. Container override priority + can_accept_format() rejection + in-band SPS VUI fallback */
	uint8_t sps_p3_709[512], sps_p3_srgb[512];
	size_t l1 = build_hevc_sps_vui(sps_p3_709, 8u, false, true, 12u, 1u, 1u);
	size_t l2 = build_hevc_sps_vui(sps_p3_srgb, 8u, false, true, 12u, 13u, 1u);
	CFDataRef cfg1 = make_hvcc_with_sps(8u, sps_p3_709, l1);
	CFDataRef cfg2 = make_hvcc_with_sps(8u, sps_p3_srgb, l2);
	CFDataRef cfg_empty = make_hvcc_with_sps(8u, NULL, 0u);

	const void *ak1[1] = { CFSTR("hvcC") };
	const void *av1[1] = { cfg1 }, *av2[1] = { cfg2 }, *ave[1] = { cfg_empty };
	CFDictionaryRef at1 = CFDictionaryCreate(kCFAllocatorDefault, ak1, av1, 1, NULL, NULL);
	CFDictionaryRef at2 = CFDictionaryCreate(kCFAllocatorDefault, ak1, av2, 1, NULL, NULL);
	CFDictionaryRef ate = CFDictionaryCreate(kCFAllocatorDefault, ak1, ave, 1, NULL, NULL);

	/* Container sets Primaries=ITU_R_709_2 overriding SPS P3_D65, while Transfer/Matrix still come from VUI */
	const void *ek_ov[2] = { kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms, CFSTR("CVImageBufferColorPrimaries") };
	const void *ev_ov[2] = { at2, CFSTR("ITU_R_709_2") };
	CFDictionaryRef ext_ov = CFDictionaryCreate(kCFAllocatorDefault, ek_ov, ev_ov, 2, NULL, NULL);
	const void *ek1[1] = { kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms };
	const void *ev1[1] = { at1 }, *ev2[1] = { at2 }, *eve[1] = { ate };
	CFDictionaryRef ext1 = CFDictionaryCreate(kCFAllocatorDefault, ek1, ev1, 1, NULL, NULL);
	CFDictionaryRef ext2 = CFDictionaryCreate(kCFAllocatorDefault, ek1, ev2, 1, NULL, NULL);
	CFDictionaryRef exte = CFDictionaryCreate(kCFAllocatorDefault, ek1, eve, 1, NULL, NULL);

	struct mk_obj f_ov = { .kind = MK_FMT, .rc = 100000, .codec = kCMVideoCodecType_HEVC, .dims = { 128, 128 }, .ext_dict = (struct mk_obj *)ext_ov };
	struct mk_obj f1 = { .kind = MK_FMT, .rc = 100000, .codec = kCMVideoCodecType_HEVC, .dims = { 128, 128 }, .ext_dict = (struct mk_obj *)ext1 };
	struct mk_obj f2 = { .kind = MK_FMT, .rc = 100000, .codec = kCMVideoCodecType_HEVC, .dims = { 128, 128 }, .ext_dict = (struct mk_obj *)ext2 };
	struct mk_obj fe = { .kind = MK_FMT, .rc = 100000, .codec = kCMVideoCodecType_HEVC, .dims = { 128, 128 }, .ext_dict = (struct mk_obj *)exte };

	uint8_t idr[] = { 0,0,0,4, 0x26,0x01,0xaf,0x00 };
	struct mk_obj blk = { .kind = MK_BLK, .rc = 100000, .bytes = idr, .len = sizeof(idr) };
	struct mk_obj smp = { .kind = MK_SMP, .rc = 100000, .blk = &blk, .pts = { 1, 60, 1, 0 }, .dts = { 1, 60, 1, 0 } };

	CFTypeRef dec = NULL;
	assert(iris_dec_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &dec) == noErr);
	/* Container override check */
	assert(iris_dec_vt_start_session(dec, (VTDecoderSessionRef)0x200, &f_ov) == noErr);
	VTDecodeInfoFlags ifl = 0;
	assert(iris_dec_vt_decode_frame(dec, (VTDecodeFrameRef)0x1, &smp, 0, &ifl) == noErr);
	assert(CFEqual(CFDictionaryGetValue(g_last_emitted_pb->attach_dict, CFSTR("CVImageBufferColorPrimaries")), CFSTR("ITU_R_709_2")));
	assert(CFEqual(CFDictionaryGetValue(g_last_emitted_pb->attach_dict, CFSTR("CVImageBufferTransferFunction")), CFSTR("IEC_sRGB")));

	/* can_accept_format rejects P3+709 vs P3+sRGB! */
	assert(iris_dec_vt_reset_format(dec, (VTDecoderSessionRef)0x200, &f1) == noErr);
	assert(iris_dec_vt_can_accept_format(dec, &f1) == 1);
	assert(iris_dec_vt_can_accept_format(dec, &f2) == 0);

	/* In-band SPS VUI fallback when hvcC has 0 parameter sets */
	assert(iris_dec_vt_reset_format(dec, (VTDecoderSessionRef)0x200, &fe) == noErr);
	uint8_t inband[600];
	size_t iw = 0u;
	inband[iw++] = (uint8_t)(l2 >> 24); inband[iw++] = (uint8_t)(l2 >> 16);
	inband[iw++] = (uint8_t)(l2 >> 8); inband[iw++] = (uint8_t)l2;
	memcpy(inband + iw, sps_p3_srgb, l2); iw += l2;
	memcpy(inband + iw, idr, sizeof(idr)); iw += sizeof(idr);
	struct mk_obj blk_ib = { .kind = MK_BLK, .rc = 100000, .bytes = inband, .len = iw };
	struct mk_obj smp_ib = { .kind = MK_SMP, .rc = 100000, .blk = &blk_ib, .pts = { 2, 60, 1, 0 }, .dts = { 2, 60, 1, 0 } };
	assert(iris_dec_vt_decode_frame(dec, (VTDecodeFrameRef)0x2, &smp_ib, 0, &ifl) == noErr);
	assert(CFEqual(CFDictionaryGetValue(g_last_emitted_pb->attach_dict, CFSTR("CVImageBufferColorPrimaries")), CFSTR("P3_D65")));
	assert(CFEqual(CFDictionaryGetValue(g_last_emitted_pb->attach_dict, CFSTR("CVImageBufferTransferFunction")), CFSTR("IEC_sRGB")));

	assert(iris_dec_vt_invalidate(dec) == noErr);
	iris_dec_vt_finalize(dec);
	CFRelease(dec);
	if (g_last_emitted_pb) { CFRelease(g_last_emitted_pb); g_last_emitted_pb = NULL; }
	CFRelease(ext_ov); CFRelease(ext1); CFRelease(ext2); CFRelease(exte);
	CFRelease(at1); CFRelease(at2); CFRelease(ate);
	CFRelease(cfg1); CFRelease(cfg2); CFRelease(cfg_empty);
	assert(g_fd_live == 0 && g_cf_live == 0);
	printf("  [PASS] W17-U-DEC2: container override precedence + can_accept_format VUI diff + in-band SPS VUI fallback (0 leaks)\n");

	test_w17_dec_vui_fuzz_10k();

	/* 4. Coolapk B-frame POLL/DRAIN non-NULL frame_ref + consecutive EIO slot teardown & 0-deadlock emit */
	{
		struct mk_obj fmt_b = { .kind = MK_FMT, .rc = 100000, .codec = kCMVideoCodecType_HEVC, .dims = { 128, 128 } };
		CFTypeRef d4 = NULL;
		assert(iris_dec_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &d4) == noErr);
		assert(iris_dec_vt_start_session(d4, (VTDecoderSessionRef)0x400, &fmt_b) == noErr);
		g_dec_mock_mode = 1;
		g_dec_q_head = g_dec_q_tail = 0u;
		g_dec_emit_ok = g_dec_emit_err = g_dec_pb_null_ref = 0u;
		/* Submit 5 frames: frames 1..2 NEED_MORE, frame 3 bursts 3 via POLL, frames 4..5 drained in FinishDelayedFrames */
		for (uintptr_t k = 1; k <= 5; k++) {
			VTDecodeInfoFlags f4 = 0;
			assert(iris_dec_vt_decode_frame(d4, (VTDecodeFrameRef)(0x1000u + k), &smp, 0, &f4) == noErr);
		}
		assert(iris_dec_vt_finish_delayed_frames(d4) == noErr);
		assert(g_dec_emit_ok == 5u && g_dec_emit_err == 0u && g_dec_pb_null_ref == 0u);

		/* Consecutive EIO: 1st returns BadDataErr (keeps slot), 2nd closes HW slot (g_fd_live==0) & returns MalfunctionErr,
		 * 3rd follow-up decode_frame STILL emits FrameDropped (dec->session preserved -> 0 FigSemaphoreWaitRelative deadlock!) */
		g_dec_mock_mode = 2;
		g_dec_emit_err = 0u;
		VTDecodeInfoFlags f4 = 0;
		assert(iris_dec_vt_decode_frame(d4, (VTDecodeFrameRef)0x2001u, &smp, 0, &f4) == kVTVideoDecoderBadDataErr);
		assert(g_fd_live == 1 && g_dec_emit_err == 1u);
		assert(iris_dec_vt_decode_frame(d4, (VTDecodeFrameRef)0x2002u, &smp, 0, &f4) == kVTVideoDecoderMalfunctionErr);
		assert(g_fd_live == 0 && g_dec_emit_err == 2u);
		assert(iris_dec_vt_decode_frame(d4, (VTDecodeFrameRef)0x2003u, &smp, 0, &f4) == kVTVideoDecoderMalfunctionErr);
		assert(g_fd_live == 0 && g_dec_emit_err == 3u);
		g_dec_mock_mode = 0;
		assert(iris_dec_vt_invalidate(d4) == noErr);
		iris_dec_vt_finalize(d4);
		CFRelease(d4);
		if (g_last_emitted_pb) { CFRelease(g_last_emitted_pb); g_last_emitted_pb = NULL; }
		assert(g_fd_live == 0 && g_cf_live == 0);
		printf("  [PASS] W17-U-DEC4: POLL/DRAIN non-NULL frame_ref (5/5, 0 -12911) + consec-EIO slot teardown + 0-deadlock emit\n");
	}

#ifdef W17_TSAN_STRESS
	struct mk_obj fmt_t = { .kind = MK_FMT, .rc = 100000, .codec = kCMVideoCodecType_HEVC, .dims = { 128, 128 } };
	for (int r = 0; r < 6; r++) {
		CFTypeRef d2 = NULL;
		assert(iris_dec_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &d2) == noErr);
		assert(iris_dec_vt_start_session(d2, (VTDecoderSessionRef)0x300, &fmt_t) == noErr);
		struct dec_tsan_arg a = { d2, &fmt_t, &smp };
		pthread_t th[4];
		assert(pthread_create(&th[0], NULL, dec_t_decode, &a) == 0);
		assert(pthread_create(&th[1], NULL, dec_t_decode, &a) == 0);
		assert(pthread_create(&th[2], NULL, dec_t_accept, &a) == 0);
		assert(pthread_create(&th[3], NULL, dec_t_inv, &a) == 0);
		for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
		iris_dec_vt_finalize(d2);
		CFRelease(d2);
	}
	if (g_last_emitted_pb) { CFRelease(g_last_emitted_pb); g_last_emitted_pb = NULL; }
	assert(g_fd_live == 0 && g_cf_live == 0);
	printf("  [PASS] W17-U-DEC-TSAN: 4T concurrent decode + can_accept_format + invalidate 0 races 0 leaks\n");
#endif
	printf("DEC_W17_VUI_OK\n");
	return 0;
}
'''


def gate_2_kernel_vui_and_concurrency(tmp: Path, compilers: list[str]) -> None:
    print("[Gate 2] Real kernel Iris VUI + concurrency + dead-PID pool reclaim (clang + gcc ASan+LSan+UBSan & 4T TSan) ...")
    sys_inc = tmp / "sys"
    sys_inc.mkdir(parents=True, exist_ok=True)
    shutil.copy2(KERNEL_SYS_DIR / "nx789j_iris.h", sys_inc / "nx789j_iris.h")
    (sys_inc / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")
    src = tmp / "w17_kernel_vui_conc.c"
    src.write_text(KERNEL_W17_TEST_C, encoding="utf-8")
    arch = platform.machine()
    has_setarch = shutil.which("setarch") is not None

    for cc in compilers:
        cc_tag = Path(cc).name
        out_asan = tmp / f"w17_k_{cc_tag}_asan"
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
        assert rp.returncode == 0 and "KERNEL_W17_VUI_CONC_OK" in rp.stdout, (
            f"{cc} kernel ASan run failed:\n{rp.stdout}\n{rp.stderr}"
        )
        for ln in rp.stdout.splitlines():
            if "[PASS]" in ln:
                print(f"  {cc_tag}/ASan {ln.strip()}")

        out_tsan = tmp / f"w17_k_{cc_tag}_tsan"
        cp2 = run_cmd([
            cc, "-std=c11", "-O1", "-g", "-DW17_TSAN_STRESS=1",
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
        assert rp2.returncode == 0 and "KERNEL_W17_VUI_CONC_OK" in rp2.stdout, (
            f"{cc} kernel TSan run failed:\n{rp2.stdout}\n{rp2.stderr}"
        )
        print(f"  [PASS] {cc_tag} kernel TSan 4T: KERNEL_W17_VUI_CONC_OK")


def gate_3_userland_vui_and_concurrency(tmp: Path, compilers: list[str]) -> None:
    print("[Gate 3] Real userland VT encoder + decoder VUI & concurrency (clang + gcc ASan+LSan+UBSan & 4T TSan) ...")
    enc_src = tmp / "w17_enc_vui.c"
    dec_src = tmp / "w17_dec_vui.c"
    enc_src.write_text(USERLAND_W17_ENC_TEST_C, encoding="utf-8")
    dec_src.write_text(USERLAND_W17_DEC_TEST_C, encoding="utf-8")
    arch = platform.machine()
    has_setarch = shutil.which("setarch") is not None

    for cc in compilers:
        cc_tag = Path(cc).name
        for name, src, token in (
            ("enc", enc_src, "ENC_W17_VUI_OK"),
            ("dec", dec_src, "DEC_W17_VUI_OK"),
        ):
            out_asan = tmp / f"w17_{name}_{cc_tag}_asan"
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
            assert rp.returncode == 0 and token in rp.stdout, (
                f"{cc} {name} ASan run failed:\n{rp.stdout}\n{rp.stderr}"
            )
            for ln in rp.stdout.splitlines():
                if "[PASS]" in ln:
                    print(f"  {cc_tag}/ASan {ln.strip()}")

            out_tsan = tmp / f"w17_{name}_{cc_tag}_tsan"
            cp2 = run_cmd([
                cc, "-std=c11", "-O1", "-g", "-DW17_TSAN_STRESS=1",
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
            assert rp2.returncode == 0 and token in rp2.stdout, (
                f"{cc} {name} TSan run failed:\n{rp2.stdout}\n{rp2.stderr}"
            )
            print(f"  [PASS] {cc_tag} TSan 4T ({name}): {token}")


def gate_4_cross_compile(tmp: Path) -> None:
    print("[Gate 4] Real XNU-12377 arm64e 3-TU strict compile + iOS arm64e PAC00 libredwood-vt.dylib ...")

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
        assert "_CVBufferSetAttachments" in nm_u_vt.stdout
        assert "_CMVideoFormatDescriptionCreate" in nm_u_vt.stdout

        if otool_bin:
            flag = "-L" if Path(otool_bin).name == "otool" else "--macho"
            argv = [otool_bin, "-L", str(vt_dylib)] if flag == "-L" else [otool_bin, "--macho", "--dylibs-used", str(vt_dylib)]
            ot = run_cmd(argv)
            assert ot.returncode == 0
            assert "PrivateFrameworks" not in ot.stdout
            assert "Metal" not in ot.stdout

        if codesign_bin:
            cs = run_cmd([codesign_bin, "-f", "-s", "-", str(vt_dylib)])
            assert cs.returncode == 0, f"codesign failed: {cs.stderr}"
            cv = run_cmd([codesign_bin, "-v", str(vt_dylib)])
            assert cv.returncode == 0, f"codesign -v failed: {cv.stderr}"

        print(f"  [PASS] 4B iOS arm64e PAC00: libredwood-vt.dylib ({vt_dylib.stat().st_size} B, 4 exports, _CVBufferSetAttachments + _CMVideoFormatDescriptionCreate linked, codesign -v PASS, 0 PrivateFrameworks, 0 Metal)")
    else:
        print("  [SKIP] 4B: xnu-clang / IOS_SDK not present")


def main() -> int:
    gate_1_static_and_contracts()
    compilers = find_compilers()
    with tempfile.TemporaryDirectory(prefix="iris_w17_vui_") as td:
        tmp = Path(td)
        gate_2_kernel_vui_and_concurrency(tmp, compilers)
        gate_3_userland_vui_and_concurrency(tmp, compilers)
        gate_4_cross_compile(tmp)
    print("\nALL VIDEO WAVE 17 VUI & CONCURRENCY GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
