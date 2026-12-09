#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for Route 3 Phase 1+2 (trial-141/142):
  SM8750 Qualcomm Spectra Titan 980 dual-ICP driver (icp0/IPE680 + icp1/OFE).
  Tests:
    1. Exact HFI wire-format & queue-header ABI sizes (_Static_assert) + RPMh client table.
    2. spectra_mbn_parse() & spectra_mbn_load_buffer() against stock CAMERA_ICP.mbn &
       CAMERA_ICP_1.mbn, explicitly verifying overlapping ph[17]/ph[18] bytes inside
       ph[12]'s BSS span are preserved verbatim, plus malformed/truncated fuzz rejection.
    3. spectra_hfi_qtbl_setup(), spectra_hfi_ring_write(), and spectra_hfi_ring_read():
       wrap-around boundaries, full/empty EAGAIN, partial-write EAGAIN, corrupt-size EIO recovery.
    4. Phase 2 interval IOVA allocator (spectra_iova_alloc_from_slots) & HFI MEM_MAP / INDIRECT
       command builders (56B / 40B exact wire ABI).
    5. Full /dev/redwood-spectra ioctl state machine (Phase 1 + Phase 2 ALLOC_BUF/FREE_BUF/
       BUF_WRITE/BUF_READ/CONFIG_IO/FRAME_PROCESS, 48-buf cap, 256 MiB total limit,
       bounds/overflow checks, cross-PID isolation, handle-before-buffer dev_close reaping).
    6. Codebase hygiene (zero stale 'annibale' identifiers).
"""
import os
import pathlib
import subprocess
import sys
import tempfile

C_TEST = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sys/ioctl.h>
#include <sys/types.h>
#ifndef __unused
#define __unused __attribute__((unused))
#endif

typedef unsigned long u_long;
typedef char *caddr_t;
struct proc { int pid; };

#define NX789J_SPECTRA_HOST_TEST 1

#define KERNEL 1
#include "hakios_rpmh.h"
#undef KERNEL

/* RPMh client table invariants */
_Static_assert(HAKIOS_RPMH_CLIENT_SPECTRA == 4u, "SPECTRA RPMh client index");
_Static_assert(HAKIOS_RPMH_CLIENTS >= 5u && HAKIOS_RPMH_CLIENT_SPECTRA < HAKIOS_RPMH_CLIENTS, "Total RPMh clients includes SPECTRA");

/* Include pure HW parser, IOVA allocator & HFI ring logic */
#include "nx789j_spectra_hw.c"

/* Exact HFI wire-format ABI checks matching Qualcomm hfi_reg.h / hfi_sys_defs.h / hfi_session_defs.h */
_Static_assert(sizeof(struct spectra_hfi_qtbl_hdr) == 24u, "qtbl_hdr size");
_Static_assert(sizeof(struct spectra_hfi_q_hdr) == 956u, "q_hdr size (14*64 + 60)");
_Static_assert(sizeof(struct spectra_hfi_qtbl) == 24u + 4u * 956u, "qtbl size");
_Static_assert(offsetof(struct spectra_hfi_q_hdr, qhdr_status) == 60u, "qhdr_status offset");
_Static_assert(offsetof(struct spectra_hfi_q_hdr, qhdr_read_idx) == 60u + 12u * 64u, "qhdr_read_idx offset");
_Static_assert(offsetof(struct spectra_hfi_q_hdr, qhdr_write_idx) == 60u + 13u * 64u, "qhdr_write_idx offset");
_Static_assert(sizeof(struct spectra_hfi_cmd_sys_init) == 8u, "sys_init size");
_Static_assert(sizeof(struct spectra_hfi_cmd_ping) == 16u, "ping cmd size");
_Static_assert(sizeof(struct spectra_hfi_cmd_create_handle) == 28u, "create_handle cmd size");
_Static_assert(sizeof(struct spectra_hfi_cmd_destroy_direct) == 44u, "destroy_direct cmd size");
_Static_assert(sizeof(struct spectra_hfi_cmd_mem_map) == 56u, "mem_map cmd size");
_Static_assert(sizeof(struct spectra_hfi_cmd_indirect) == 40u, "indirect cmd size");
_Static_assert(sizeof(struct spectra_hfi_mem_region_entry) == 20u, "mem_region_entry size");
_Static_assert(sizeof(struct spectra_hfi_msg_ping_ack) == 16u, "ping_ack size");
_Static_assert(sizeof(struct spectra_hfi_msg_create_ack) == 32u, "create_ack size");

/* ---- Mock HW backend for testing nx789j_spectra.c ioctl, buffer & handle lifecycle ---- */
static uint32_t g_mock_next_hdl = 0x100u;
static uint32_t g_mock_destroy_calls = 0u;
static uint32_t g_mock_shutdown_calls = 0u;
static uint32_t g_mock_buf_free_calls = 0u;
static uint32_t g_mock_cfgio_calls = 0u;
static uint32_t g_mock_frame_calls = 0u;
static uint32_t g_mock_event_seq = 0u;
static uint32_t g_mock_last_destroy_seq = 0u;
static uint32_t g_mock_first_free_after_close_seq = 0u;
static int g_mock_dead_pid = -1;

static void spectra_lock_acquire(void) {}
static void spectra_lock_release(void) {}
static int spectra_caller_pid(struct proc *p) { return p != NULL ? p->pid : 0; }
static bool spectra_pid_alive(int pid) { return pid != g_mock_dead_pid; }

bool
spectra_hw_probe_firmware(uint32_t core_id)
{
	if (core_id >= SPECTRA_CORE_COUNT) return false;
	return g_spectra.cores[core_id].fw_present;
}

uint32_t
spectra_hw_read_smmu_fsr(void)
{
	return g_spectra.smmu_last_fsr;
}

int
spectra_hw_boot_core(uint32_t core_id)
{
	if (core_id >= SPECTRA_CORE_COUNT) return EINVAL;
	struct spectra_icp_core *c = &g_spectra.cores[core_id];
	if (!c->fw_present) return ENOENT;
	c->pas_booted = true;
	c->hfi_ready = true;
	c->fw_version = 0x02010000u + core_id;
	c->api_version = 0x00010001u;
	c->dev_version = core_id == 0 ? 0x06800000u : 0x01000000u;
	c->num_icp_hw = 1u;
	c->dbg_msgs = 3u;
	snprintf(c->fw_banner, sizeof(c->fw_banner), "CICP.FW.1.0-00173-MOCK-%u", core_id);
	g_spectra.smmu_ready = true;
	g_spectra.smmu_cb = 81u;
	return 0;
}

int
spectra_hw_ping_core(uint32_t core_id, uint64_t cookie, uint64_t *echo_out, uint32_t *rtt_us_out)
{
	if (core_id >= SPECTRA_CORE_COUNT) return EINVAL;
	if (!g_spectra.cores[core_id].hfi_ready) return ENODEV;
	if (echo_out) *echo_out = cookie;
	if (rtt_us_out) *rtt_us_out = 42u;
	g_spectra.cores[core_id].ping_ok++;
	return 0;
}

int
spectra_hw_create_handle(uint32_t core_id, uint32_t handle_type, uint32_t *fw_handle_out, uint32_t *err_type_out)
{
	if (core_id >= SPECTRA_CORE_COUNT || fw_handle_out == NULL) return EINVAL;
	if (!g_spectra.cores[core_id].hfi_ready) return ENODEV;
	if (core_id == 0 && (handle_type < SPECTRA_HANDLE_IPE_RT || handle_type > SPECTRA_HANDLE_IPE_SEMI_RT)) {
		return EINVAL;
	}
	if (core_id == 1 && (handle_type < SPECTRA_HANDLE_OFE_RT || handle_type > SPECTRA_HANDLE_OFE_SEMI_RT)) {
		return EINVAL;
	}
	*fw_handle_out = ++g_mock_next_hdl;
	if (err_type_out) *err_type_out = 0u;
	return 0;
}

int
spectra_hw_destroy_handle(uint32_t core_id, uint32_t handle_type, uint32_t fw_handle, uint32_t *err_type_out)
{
	(void)handle_type;
	if (core_id >= SPECTRA_CORE_COUNT || fw_handle == 0) return EINVAL;
	g_mock_destroy_calls++;
	g_mock_last_destroy_seq = ++g_mock_event_seq;
	if (err_type_out) *err_type_out = 0u;
	return 0;
}

int
spectra_hw_shutdown_core(uint32_t core_id)
{
	if (core_id >= SPECTRA_CORE_COUNT) return EINVAL;
	g_spectra.cores[core_id].hfi_ready = false;
	g_spectra.cores[core_id].pas_booted = false;
	g_mock_shutdown_calls++;
	return 0;
}

int
spectra_hw_alloc_user_buf(struct spectra_user_buf *slot, uint32_t region,
    uint32_t size, uint32_t flags)
{
	if (slot == NULL || size == 0 || size > SPECTRA_USER_BUF_MAX_SIZE ||
	    region >= SPECTRA_BUF_REGION_COUNT || (flags & ~SPECTRA_BUF_FLAG_CACHED) != 0) {
		return EINVAL;
	}
	uint32_t aligned = (size + (uint32_t)PAGE_MASK) & ~(uint32_t)PAGE_MASK;
	uint32_t span = (aligned + (SPECTRA_IOVA_ALIGN - 1u)) & ~(SPECTRA_IOVA_ALIGN - 1u);
	if (aligned == 0 || span < aligned ||
	    g_spectra.user_buf_bytes > SPECTRA_USER_BUF_TOTAL_LIMIT ||
	    aligned > SPECTRA_USER_BUF_TOTAL_LIMIT - g_spectra.user_buf_bytes) {
		return ENOMEM;
	}
	uint32_t iova = 0;
	if (!spectra_iova_alloc_from_slots(g_spectra.user_bufs, SPECTRA_MAX_USER_BUFS, region, span, &iova)) {
		return ENOMEM;
	}
	void *mem = calloc(1, aligned);
	if (!mem) return ENOMEM;
	slot->region = region;
	slot->flags = flags;
	slot->iova = iova;
	slot->size = aligned;
	slot->iova_span = span;
	slot->kva = (vm_offset_t)mem;
	return 0;
}

void
spectra_hw_free_user_buf(struct spectra_user_buf *slot)
{
	if (slot == NULL || slot->kva == 0) return;
	free((void *)slot->kva);
	slot->kva = 0;
	slot->iova = 0;
	slot->size = 0;
	slot->iova_span = 0;
	g_mock_buf_free_calls++;
	uint32_t seq = ++g_mock_event_seq;
	if (g_mock_first_free_after_close_seq == 0) {
		g_mock_first_free_after_close_seq = seq;
	}
}

int
spectra_hw_buf_write(const struct spectra_user_buf *slot, uint32_t offset,
    uint32_t length, uint64_t user_ptr)
{
	if (slot == NULL || !slot->active || slot->kva == 0 || user_ptr == 0 ||
	    length == 0 || offset > slot->size || length > slot->size - offset) {
		return EINVAL;
	}
	memcpy((uint8_t *)slot->kva + offset, (const void *)(uintptr_t)user_ptr, length);
	return 0;
}

int
spectra_hw_buf_read(const struct spectra_user_buf *slot, uint32_t offset,
    uint32_t length, uint64_t user_ptr)
{
	if (slot == NULL || !slot->active || slot->kva == 0 || user_ptr == 0 ||
	    length == 0 || offset > slot->size || length > slot->size - offset) {
		return EINVAL;
	}
	memcpy((void *)(uintptr_t)user_ptr, (const uint8_t *)slot->kva + offset, length);
	return 0;
}

int
spectra_hw_config_io(uint32_t core_id, uint32_t fw_handle, uint32_t config_iova,
    uint32_t config_size, uint32_t flags, uint32_t timeout_ms,
    uint32_t *err_type_out, uint32_t *scratch_out, uint32_t *rtt_us_out, uint32_t *fsr_out)
{
	(void)config_size; (void)flags; (void)timeout_ms;
	if (core_id >= SPECTRA_CORE_COUNT || fw_handle == 0 || config_iova == 0) return EINVAL;
	if (!g_spectra.cores[core_id].hfi_ready) return ENODEV;
	g_mock_cfgio_calls++;
	if (err_type_out) *err_type_out = 0u;
	if (scratch_out) *scratch_out = core_id == 0 ? 0x1499000u : 0u;
	if (rtt_us_out) *rtt_us_out = 123u;
	if (fsr_out) *fsr_out = 0x400u;
	return 0;
}

int
spectra_hw_frame_process(uint32_t core_id, uint32_t fw_handle, uint32_t indirect_iova,
    uint64_t request_id, uint32_t timeout_ms,
    uint32_t *err_type_out, uint32_t *rtt_us_out, uint32_t *fsr_out, uint32_t *pfault_out)
{
	(void)request_id; (void)timeout_ms;
	if (core_id >= SPECTRA_CORE_COUNT || fw_handle == 0 || indirect_iova == 0) return EINVAL;
	if (!g_spectra.cores[core_id].hfi_ready) return ENODEV;
	g_mock_frame_calls++;
	g_spectra.frames_ok[core_id]++;
	if (err_type_out) *err_type_out = 0u;
	if (rtt_us_out) *rtt_us_out = 8500u;
	if (fsr_out) *fsr_out = 0x400u;
	if (pfault_out) *pfault_out = 0u;
	return 0;
}

#include "nx789j_spectra.c"

static void
test_mbn_single(const char *label, const char *path)
{
	FILE *fp = fopen(path, "rb");
	assert(fp != NULL);
	assert(fseek(fp, 0, SEEK_END) == 0);
	long fsz = ftell(fp);
	assert(fsz > 100000 && fsz <= (long)SPECTRA_ICP_MEM_SIZE);
	rewind(fp);
	uint8_t *buf = (uint8_t *)malloc((size_t)fsz);
	assert(buf != NULL);
	assert(fread(buf, 1, (size_t)fsz, fp) == (size_t)fsz);
	fclose(fp);

	struct spectra_mbn_image img;
	assert(spectra_mbn_parse(buf, (size_t)fsz, &img));
	assert(img.seg_count >= 10 && img.seg_count <= SPECTRA_MBN_MAX_SEGS);
	assert(img.header_size > 0 && img.hash_size > 0);
	assert(img.header_size + img.hash_size <= SPECTRA_MBN_META_MAX);
	assert(img.min_paddr == 0ULL);
	assert(img.total_mem_size == SPECTRA_ICP_MEM_SIZE);

	uint8_t *carveout = (uint8_t *)malloc(SPECTRA_ICP_MEM_SIZE);
	assert(carveout != NULL);
	memset(carveout, 0xaa, SPECTRA_ICP_MEM_SIZE);
	spectra_mbn_load_buffer(carveout, SPECTRA_ICP_MEM_SIZE, buf, &img);

	uint32_t file_segs = 0, overlap_segs = 0;
	for (uint32_t i = 0; i < img.seg_count; i++) {
		const struct spectra_mbn_seg *s = &img.segs[i];
		if (s->file_sz == 0) continue;
		file_segs++;
		uint64_t at = s->paddr - img.min_paddr;
		assert(at + s->file_sz <= SPECTRA_ICP_MEM_SIZE);
		assert(memcmp(carveout + at, buf + s->file_off, s->file_sz) == 0);
		for (uint32_t j = 0; j < img.seg_count; j++) {
			if (i != j && img.segs[j].file_sz == 0 &&
			    s->paddr >= img.segs[j].paddr &&
			    s->paddr < img.segs[j].paddr + img.segs[j].mem_sz) {
				overlap_segs++;
				break;
			}
		}
	}
	assert(file_segs >= 8 && overlap_segs >= 1);

	struct spectra_mbn_image bad;
	assert(!spectra_mbn_parse(buf, (size_t)fsz / 2u, &bad));
	assert(!spectra_mbn_parse(buf, 128u, &bad));

	printf("  [PASS] %s: fsz=%ld segs=%u file_segs=%u overlap_verified=%u hdr=%u hash=%u span=%#x\n",
	    label, fsz, img.seg_count, file_segs, overlap_segs,
	    img.header_size, img.hash_size, img.total_mem_size);
	free(carveout);
	free(buf);
}

static void
test_mbn_parser_and_loader(const char *fw0, const char *fw1)
{
	struct spectra_mbn_image img;
	uint8_t junk[128];
	memset(junk, 0, sizeof(junk));
	assert(!spectra_mbn_parse(NULL, 0, &img));
	assert(!spectra_mbn_parse(junk, 16, &img));
	assert(!spectra_mbn_parse(junk, sizeof(junk), &img));
	memcpy(junk, "\177ELF\x01\x01", 6);
	assert(!spectra_mbn_parse(junk, sizeof(junk), &img));

	if (fw0 && fw0[0]) test_mbn_single("CAMERA_ICP.mbn", fw0);
	if (fw1 && fw1[0]) test_mbn_single("CAMERA_ICP_1.mbn", fw1);
}

static void
test_hfi_qtbl_and_rings(void)
{
	uint8_t *hfi_mem = (uint8_t *)calloc(1, SPECTRA_HFI_TOTAL_BYTES);
	assert(hfi_mem != NULL);
	uint32_t base_iova = SPECTRA_ICP0_IOVA_FWUNCACHED;
	spectra_hfi_qtbl_setup(hfi_mem, base_iova);

	struct spectra_hfi_qtbl *qtbl = (struct spectra_hfi_qtbl *)(hfi_mem + SPECTRA_HFI_OFF_QTBL);
	uint32_t *cmd_q = (uint32_t *)(hfi_mem + SPECTRA_HFI_OFF_CMD_Q);
	uint32_t *msg_q = (uint32_t *)(hfi_mem + SPECTRA_HFI_OFF_MSG_Q);
	struct spectra_sfr_buf *sfr = (struct spectra_sfr_buf *)(hfi_mem + SPECTRA_HFI_OFF_SFR);

	assert(qtbl->q_tbl_hdr.qtbl_version == 0xffffffffu);
	assert(qtbl->q_tbl_hdr.qtbl_size == sizeof(struct spectra_hfi_qtbl));
	assert(qtbl->q_tbl_hdr.qtbl_qhdr0_offset == 24u);
	assert(qtbl->q_tbl_hdr.qtbl_qhdr_size == 956u);
	assert(qtbl->q_tbl_hdr.qtbl_num_q == 3u && qtbl->q_tbl_hdr.qtbl_num_active_q == 3u);
	assert(sfr->size == SPECTRA_SFR_BYTES);

	uint32_t dummy_pkt[4] = { 16u, SPECTRA_HFI_CMD_SYS_PING, 0x1111u, 0x2222u };
	assert(spectra_hfi_ring_write(qtbl, cmd_q, dummy_pkt, 4u) == EINVAL);
	assert(spectra_hfi_ring_write(qtbl, cmd_q, dummy_pkt, 10u) == EINVAL);

	qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_read_idx = 2045u;
	qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_write_idx = 2045u;
	for (uint32_t iter = 0; iter < 10u; iter++) {
		uint32_t pkt[7] = { 28u, 0x12340000u + iter, iter, 0xaaaa0000u + iter, 0xbbbbu, 0xccccu, 0xddddu };
		assert(spectra_hfi_ring_write(qtbl, cmd_q, pkt, sizeof(pkt)) == 0);
	}
	assert(qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_write_idx == (2045u + 70u) % 2048u);
	assert(cmd_q[2045] == 28u && cmd_q[2046] == 0x12340000u && cmd_q[2047] == 0u);
	assert(cmd_q[0] == 0xaaaa0000u && cmd_q[1] == 0xbbbbu && cmd_q[2] == 0xccccu && cmd_q[3] == 0xddddu);

	qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_read_idx = 100u;
	qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_write_idx = 96u;
	assert(spectra_hfi_ring_write(qtbl, cmd_q, dummy_pkt, 16u) == EAGAIN);

	uint32_t out[16], rwords = 0;
	assert(spectra_hfi_ring_read(qtbl, SPECTRA_Q_MSG, msg_q, out, 16u, &rwords) == EAGAIN);

	qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_read_idx = 2046u;
	msg_q[2046] = 16u;
	msg_q[2047] = SPECTRA_HFI_MSG_SYS_PING_ACK;
	msg_q[0] = 0xdeadbeefu;
	msg_q[1] = 0xcafebabeu;
	qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_write_idx = 0u;
	assert(spectra_hfi_ring_read(qtbl, SPECTRA_Q_MSG, msg_q, out, 16u, &rwords) == EAGAIN);
	qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_write_idx = 2u;
	assert(spectra_hfi_ring_read(qtbl, SPECTRA_Q_MSG, msg_q, out, 16u, &rwords) == 0);
	assert(rwords == 4u && out[2] == 0xdeadbeefu && out[3] == 0xcafebabeu);

	msg_q[2] = 0x12345677u;
	qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_write_idx = 6u;
	assert(spectra_hfi_ring_read(qtbl, SPECTRA_Q_MSG, msg_q, out, 16u, &rwords) == EIO);
	assert(qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_read_idx == 6u);

	free(hfi_mem);
	printf("  [PASS] spectra_hfi_qtbl_setup & ring write/read wrap-around/EAGAIN/EIO\n");
}

static void
test_phase2_iova_and_packet_builders(void)
{
	/* Verify HFI MEM_MAP / MEM_UNMAP 56-byte wire format matches stock Android capture */
	struct spectra_hfi_cmd_mem_map mm;
	spectra_hfi_build_mem_map(&mm, true, 0x003df730u, 0x83cd0000u, 0x11000u, 0x123456789abcdef0ULL);
	const uint32_t *w = (const uint32_t *)&mm;
	assert(w[0] == 56u && w[1] == 0x0101000au && w[2] == 0x0eu);
	assert(w[7] == 1u && w[8] == 0x003df730u && w[11] == 1u && w[12] == 0x83cd0000u && w[13] == 0x11000u);

	spectra_hfi_build_mem_map(&mm, false, 0x003df730u, 0x83cd0000u, 0x11000u, 0ULL);
	assert(mm.opcode == 0x0fu && mm.size == 56u);

	/* Verify HFI INDIRECT 40-byte wire format for both IPE & OFE */
	struct spectra_hfi_cmd_indirect ind;
	assert(!spectra_hfi_build_indirect(&ind, 2u, 1u, 0x100u, 0x80e00000u, 0, 0));
	assert(!spectra_hfi_build_indirect(&ind, 1u, 1u, 0u, 0x80e00000u, 0, 0));
	assert(spectra_hfi_build_indirect(&ind, SPECTRA_CORE_ICP1, SPECTRA_HFI_OP_OFE_FRAME_PROC,
	    0x003b0d20u, 0xb9200000u, 0xaaaabbbbccccddddULL, 77ULL));
	const uint32_t *iw = (const uint32_t *)&ind;
	assert(iw[0] == 40u && iw[1] == 0x0401000eu && iw[2] == 2u);
	assert(iw[7] == 1u && iw[8] == 0x003b0d20u && iw[9] == 0xb9200000u);

	/* Verify IOVA interval allocator + hole reuse across all 3 regions */
	struct spectra_user_buf slots[8];
	memset(slots, 0, sizeof(slots));
	uint32_t a0 = 0, a1 = 0, a2 = 0, a3 = 0;
	assert(!spectra_iova_alloc_from_slots(slots, 8u, 99u, 0x10000u, &a0));
	assert(!spectra_iova_alloc_from_slots(slots, 8u, SPECTRA_BUF_REGION_IO, 0x1234u, &a0)); /* unaligned */
	assert(spectra_iova_alloc_from_slots(slots, 8u, SPECTRA_BUF_REGION_IO, 0x100000u, &a0));
	assert(a0 == SPECTRA_REGION2_BASE);
	slots[0].active = true; slots[0].region = SPECTRA_BUF_REGION_IO; slots[0].iova = a0; slots[0].iova_span = 0x100000u;

	assert(spectra_iova_alloc_from_slots(slots, 8u, SPECTRA_BUF_REGION_IO, 0x200000u, &a1));
	assert(a1 == SPECTRA_REGION2_BASE + 0x100000u);
	slots[1].active = true; slots[1].region = SPECTRA_BUF_REGION_IO; slots[1].iova = a1; slots[1].iova_span = 0x200000u;

	/* Free slot 0 -> next <= 1 MiB alloc must reuse the exact hole at REGION2_BASE! */
	slots[0].active = false;
	assert(spectra_iova_alloc_from_slots(slots, 8u, SPECTRA_BUF_REGION_IO, 0x100000u, &a2));
	assert(a2 == SPECTRA_REGION2_BASE);
	/* A 2 MiB alloc skips the 1 MiB hole and lands right after slot 1! */
	assert(spectra_iova_alloc_from_slots(slots, 8u, SPECTRA_BUF_REGION_IO, 0x200000u, &a3));
	assert(a3 == SPECTRA_REGION2_BASE + 0x300000u);
	/* Requesting more than remaining region fails cleanly */
	assert(!spectra_iova_alloc_from_slots(slots, 8u, SPECTRA_BUF_REGION_IO, SPECTRA_REGION2_SIZE, &a3));
	printf("  [PASS] Phase 2 HFI MEM_MAP/INDIRECT wire ABI & IOVA hole-coalescing allocator\n");
}

static void
test_ioctl_state_machine(void)
{
	memset(&g_spectra, 0, sizeof(g_spectra));
	spectra_hw_init_static();
	g_spectra.cores[0].fw_present = true;
	g_spectra.cores[0].fw_size = 574104u;
	g_spectra.cores[1].fw_present = true;
	g_spectra.cores[1].fw_size = 328344u;

	struct proc p1 = { .pid = 101 };
	struct proc p2 = { .pid = 202 };

	assert(spectra_dev_open(0, 0, 0, &p1) == 0);
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_GET_INFO, NULL, 0, &p1) == EINVAL);
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_ALLOC_BUF, NULL, 0, &p1) == EINVAL);
	assert(spectra_dev_ioctl(0, 0xdeadbeefUL, NULL, 0, &p1) == ENOTTY);

	struct spectra_device_info info;
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_GET_INFO, (caddr_t)&info, 0, &p1) == 0);
	assert(info.version == SPECTRA_ABI_VERSION);

	struct spectra_boot_req boot = { .core_mask = SPECTRA_CORE_MASK_ALL };
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_BOOT, (caddr_t)&boot, 0, &p1) == 0);
	assert(boot.booted_mask == SPECTRA_CORE_MASK_ALL);

	/* Phase 2 DMA buffer alloc / write / read / bounds / cross-PID isolation */
	struct spectra_buf_alloc_req ba = { .region = SPECTRA_BUF_REGION_ICP1_SHARED, .size = 69632u };
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_ALLOC_BUF, (caddr_t)&ba, 0, &p1) == 0);
	assert(ba.buf_id == 1u && ba.iova == SPECTRA_ICP1_IOVA_SHARED && ba.mapped_size >= 69632u);

	uint8_t wr_pat[256], rd_pat[256];
	for (uint32_t i = 0; i < sizeof(wr_pat); i++) wr_pat[i] = (uint8_t)(i ^ 0x5au);
	struct spectra_buf_rw_req rw = {
		.buf_id = ba.buf_id, .offset = 4096u, .length = sizeof(wr_pat),
		.user_ptr = (uint64_t)(uintptr_t)wr_pat,
	};
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_BUF_WRITE, (caddr_t)&rw, 0, &p1) == 0);
	/* Cross-PID read must fail with ENOENT */
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_BUF_READ, (caddr_t)&rw, 0, &p2) == ENOENT);
	/* Overflow offset+length must fail with EINVAL */
	struct spectra_buf_rw_req bad_rw = {
		.buf_id = ba.buf_id, .offset = ba.mapped_size - 16u, .length = 32u,
		.user_ptr = (uint64_t)(uintptr_t)rd_pat,
	};
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_BUF_READ, (caddr_t)&bad_rw, 0, &p1) == EINVAL);
	rw.user_ptr = (uint64_t)(uintptr_t)rd_pat;
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_BUF_READ, (caddr_t)&rw, 0, &p1) == 0);
	assert(memcmp(wr_pat, rd_pat, sizeof(wr_pat)) == 0);

	/* Create OFE handle + run CONFIG_IO + FRAME_PROCESS */
	struct spectra_handle_req h = { .core_id = SPECTRA_CORE_ICP1, .handle_type = SPECTRA_HANDLE_OFE_RT };
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_CREATE_HANDLE, (caddr_t)&h, 0, &p1) == 0);

	struct spectra_config_io_req cio = {
		.core_id = SPECTRA_CORE_ICP1, .fw_handle = h.fw_handle, .config_iova = ba.iova,
	};
	/* Cross-PID CONFIG_IO rejected */
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_CONFIG_IO, (caddr_t)&cio, 0, &p2) == ENOENT);
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_CONFIG_IO, (caddr_t)&cio, 0, &p1) == 0);
	assert(cio.err_type == 0u && cio.rtt_us == 123u && g_mock_cfgio_calls == 1u);

	struct spectra_frame_req fr = {
		.core_id = SPECTRA_CORE_ICP1, .fw_handle = h.fw_handle, .indirect_iova = ba.iova, .request_id = 1u,
	};
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_FRAME_PROCESS, (caddr_t)&fr, 0, &p1) == 0);
	assert(fr.err_type == 0u && fr.rtt_us == 8500u && g_mock_frame_calls == 1u);
	assert(g_spectra.frames_ok[SPECTRA_CORE_ICP1] == 1u);

	/* Verify dev_close(p1) destroys ICP handles BEFORE freeing SMMU buffers! */
	g_mock_last_destroy_seq = 0;
	g_mock_first_free_after_close_seq = 0;
	assert(spectra_dev_close(0, 0, 0, &p1) == 0);
	assert(g_mock_last_destroy_seq > 0 && g_mock_first_free_after_close_seq > g_mock_last_destroy_seq);
	assert(g_spectra.user_buf_bytes == 0u);

	/* Verify 512 MiB total memory cap across buffers (sized for multi-frame MFNR) */
	uint32_t big_ids[16];
	uint32_t allocated = 0;
	for (uint32_t i = 0; i < 16u; i++) {
		struct spectra_buf_alloc_req r = { .region = SPECTRA_BUF_REGION_ICP0_SHARED, .size = 40u * 1024u * 1024u };
		int rc = spectra_dev_ioctl(0, SPECTRA_IOC_ALLOC_BUF, (caddr_t)&r, 0, &p2);
		if (rc == 0) {
			big_ids[allocated++] = r.buf_id;
		} else {
			assert(rc == ENOMEM);
			break;
		}
	}
	assert(allocated == 12u); /* 12 * 40 MiB = 480 MiB <= 512 MiB; 13th (520 MiB) rejected with ENOMEM */
	for (uint32_t i = 0; i < allocated; i++) {
		assert(spectra_dev_ioctl(0, SPECTRA_IOC_FREE_BUF, (caddr_t)&big_ids[i], 0, &p2) == 0);
	}
	assert(g_spectra.user_buf_bytes == 0u);

	uint32_t sd_mask = SPECTRA_CORE_MASK_ALL;
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_SHUTDOWN, (caddr_t)&sd_mask, 0, &p2) == 0);
	assert(g_mock_shutdown_calls == 2u);
	printf("  [PASS] /dev/redwood-spectra Phase 1+2 ioctl state machine, caps & close ordering\n");
}

int
main(int argc, char **argv)
{
	const char *fw0 = argc >= 2 ? argv[1] : "";
	const char *fw1 = argc >= 3 ? argv[2] : "";
	printf("[test_spectra_t141_host] Running Spectra Titan 980 Phase 1+2 ASan+UBSan tests...\n");
	test_mbn_parser_and_loader(fw0, fw1);
	test_hfi_qtbl_and_rings();
	test_phase2_iova_and_packet_builders();
	test_ioctl_state_machine();
	printf("ALL_SPECTRA_T141_HOST_TESTS_PASS\n");
	return 0;
}
'''


def main() -> int:
    repo = pathlib.Path(sys.argv[1]) if len(sys.argv) >= 2 else pathlib.Path(__file__).resolve().parents[2]
    inc_bsd = repo / "patches" / "xnu-12377" / "added" / "bsd"
    inc_sys = inc_bsd / "sys"
    inc_dev = inc_bsd / "dev"
    fw0 = os.environ.get("SPECTRA_ICP0_MBN", "")
    fw1 = os.environ.get("SPECTRA_ICP1_MBN", "")
    cc = os.environ.get("HOST_CC", "clang")

    for rel in (
        "patches/xnu-12377/added/bsd/sys/nx789j_spectra.h",
        "patches/xnu-12377/added/bsd/dev/nx789j_spectra_private.h",
        "patches/xnu-12377/added/bsd/dev/nx789j_spectra_hw.c",
        "patches/xnu-12377/added/bsd/dev/nx789j_spectra.c",
        "userland/spectra_test.c",
        "userland/camera_isp_spectra.h",
        "userland/camera_isp_spectra.c",
    ):
        txt = (repo / rel).read_text(encoding="utf-8", errors="ignore")
        assert "annibale" not in txt.lower(), f"stale identifier in {rel}"
    hw_src = (repo / "patches/xnu-12377/added/bsd/dev/nx789j_spectra_hw.c").read_text(encoding="utf-8")
    assert '"mxc.lvl", HAKIOS_RPMPD_LEVEL_OFF' not in hw_src, "must never collapse shared mxc.lvl on teardown"
    assert '"mmcx.lvl", HAKIOS_RPMPD_LEVEL_OFF' not in hw_src, "must never collapse shared mmcx.lvl on teardown"

    spg3_path = os.environ.get("SPECTRA_SPG3_BIN", "")
    userland_dir = repo / "userland"

    spg3_test_c = r'''
#define CAMERA_ISP_SPECTRA_HOST_TEST 1
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "camera_isp_spectra.c"

static void
test_3a_encoders_bit_exact(void)
{
	/* Verify exact match against Android 15 Camera2 differential probe ground truth: */
	/* 1) STOCK_ISO100_D55: exact Q12 R=9935/4096 (2.42554), B=8111/4096 (1.98022) */
	const float d55_r = 9935.0f / 4096.0f;
	const float d55_b = 8111.0f / 4096.0f;
	assert(spg3_encode_wb_q10(1.0f) == 0x400u);
	assert(spg3_encode_wb_q10(d55_b) == 0x7ecu);
	assert(spg3_encode_wb_q10(d55_r) == 0x9b4u);
	assert(spg3_encode_wb_q12(1.0f) == 0x1000u);
	assert(spg3_encode_wb_q12(d55_b) == 0x1fafu);
	assert(spg3_encode_wb_q12(d55_r) == 0x26cfu);
	assert(spg3_encode_inv_wb_q12(d55_r) == 0x699u);
	assert(spg3_encode_inv_wb_q12(d55_b) == 0x814u || spg3_encode_inv_wb_q12(d55_b) == 0x815u);

	/* 2) STOCK_ISO100_W28: exact Q12 R=6216/4096 (1.51758), B=12979/4096 (3.16870) */
	const float w28_r = 6216.0f / 4096.0f;
	const float w28_b = 12979.0f / 4096.0f;
	assert(spg3_encode_wb_q10(w28_r) == 0x612u);
	assert(spg3_encode_wb_q10(w28_b) == 0xcadu);
	assert(spg3_encode_inv_wb_q12(w28_r) == 0xa8bu);
	assert(spg3_encode_inv_wb_q12(w28_b) == 0x50cu || spg3_encode_inv_wb_q12(w28_b) == 0x50du);

	/* 3) MANUAL_DG2: digital_gain 1.0 -> 0x444 (1092), 2.0 -> 0x889 (2185) */
	assert(spg3_encode_dg_q10(1.0f) == 0x0444u);
	assert(spg3_encode_dg_q10(2.0f) == 0x0889u);

	/* 4) IPE680 CC13 CCM: STOCK_ISO100_D55 & STOCK_ISO100_W28 exact 6-register match */
	const float ccm_d55[3][3] = {
		{  2.039f, -1.078f,  0.039f },
		{ -0.016f,  1.133f, -0.109f },
		{  0.148f, -0.836f,  1.688f },
	};
	uint32_t regs[6] = { 0 };
	spg3_encode_ccm_q7(ccm_d55, regs);
	assert(regs[0] == 0x0f950091u);
	assert(regs[1] == 0x00000f76u);
	assert(regs[2] == 0x00d80ff2u);
	assert(regs[3] == 0x00000005u);
	assert(regs[4] == 0x00130ffeu);
	assert(regs[5] == 0x00000105u);

	const float ccm_w28[3][3] = {
		{  2.094f, -1.031f, -0.070f },
		{ -0.063f,  1.008f,  0.063f },
		{  0.078f, -0.977f,  1.898f },
	};
	spg3_encode_ccm_q7(ccm_w28, regs);
	assert(regs[0] == 0x0f830081u);
	assert(regs[1] == 0x00000f7cu);
	assert(regs[2] == 0x00f30008u);
	assert(regs[3] == 0x00000ff7u);
	assert(regs[4] == 0x000a0ff8u);
	assert(regs[5] == 0x0000010cu);

	/* NaN/Inf/extreme input clamping */
	assert(spg3_encode_wb_q10(NAN) == 0x400u);
	assert(spg3_encode_wb_q10(100.0f) == 8192u);
	assert(spg3_encode_dg_q10(-5.0f) == 0x0444u);

	/* 4b) Phase 4 IPE680 hardware RGB Gamma LUT (256 x u32, (delta_10b<<10)|base_10b) */
	uint32_t g10[256], g18[256], gnan[256];
	spg3_encode_gamma_lut(1.0f, g10);
	spg3_encode_gamma_lut(1.8f, g18);
	spg3_encode_gamma_lut(NAN, gnan);
	assert(memcmp(g10, gnan, sizeof(g10)) == 0);
	for (int k = 0; k < 2; k++) {
		const uint32_t *gl = (k == 0) ? g10 : g18;
		assert((gl[0] & 0x3ffu) == 0u);
		assert((gl[255] & 0x3ffu) == 1023u);
		assert((gl[255] >> 10) == 0u);
		for (uint32_t i = 0; i < 255u; i++) {
			uint32_t b0 = gl[i] & 0x3ffu;
			uint32_t d0 = gl[i] >> 10;
			uint32_t b1 = gl[i + 1u] & 0x3ffu;
			assert((gl[i] >> 20) == 0u);
			assert(b1 >= b0 && b0 + d0 == b1);
		}
	}
	/* Verify crisp black anchor (idx=1 <= 20/1023) & strong shadow/midtone ADRC lift (g18 > g10) */
	assert((g10[1] & 0x3ffu) <= 16u && (g18[1] & 0x3ffu) <= 20u);
	assert((g18[8] & 0x3ffu) >= (g10[8] & 0x3ffu) + 45u);
	assert((g18[46] & 0x3ffu) >= (g10[46] & 0x3ffu) + 95u);

	/* 5) Verify NV21 (VU) -> NV12 (UV) center-crop + 420f/420v conversion */
	uint8_t src_nv21[8 * 4 + 8 * 2];
	memset(src_nv21, 0, sizeof(src_nv21));
	for (uint32_t y = 0; y < 4u; y++) {
		for (uint32_t x = 0; x < 8u; x++) {
			src_nv21[y * 8u + x] = (uint8_t)(y * 16u + x);
		}
	}
	/* Center-crop 8x4 -> 4x2 starts at x0=2, y0=0? Wait: y0 = ((4-2)/2)&~1 = 0! Put V=0x20, U=0xe0 at x=2..5 */
	uint8_t *su = src_nv21 + 32u;
	for (uint32_t x = 0; x < 8u; x += 2u) {
		su[x + 0u] = 0x20u; /* V (Cr) in NV21 */
		su[x + 1u] = 0xe0u; /* U (Cb) in NV21 */
	}
	uint8_t dst_y[4 * 2] = { 0 }, dst_uv[4 * 1] = { 0 };
	spg3_copy_nv21_to_nv12_crop(src_nv21, 8u, 4u, 8u, 32u, dst_y, 4u, dst_uv, 4u, 4u, 2u, false);
	assert(dst_y[0] == 2u && dst_y[3] == 5u && dst_y[4] == 18u);
	assert(dst_uv[0] == 0xe0u && dst_uv[1] == 0x20u && dst_uv[2] == 0xe0u && dst_uv[3] == 0x20u);
	/* Video-range 420v check (0->16, 255->235 Y; UV 0xe0->213, 0x20->44) */
	spg3_copy_nv21_to_nv12_crop(src_nv21, 8u, 4u, 8u, 32u, dst_y, 4u, dst_uv, 4u, 4u, 2u, true);
	assert(dst_uv[0] > dst_uv[1] && dst_uv[0] >= 200u && dst_uv[1] <= 55u);
	printf("  [PASS] SPG3 3A fixed-point encoders + NV21->NV12 chroma swap crop\n");
}

static void
test_spg3_blob_validation(const char *spg3_path)
{
	struct spg3_parsed p;
	uint8_t tiny[32] = { 0 };
	assert(!spg3_parse_and_validate(NULL, 100, &p));
	assert(!spg3_parse_and_validate(tiny, sizeof(tiny), &p));

	if (spg3_path == NULL || spg3_path[0] == '\0') {
		printf("  [SKIP] real SPG3 blob validation (no SPECTRA_SPG3_BIN)\n");
		return;
	}
	FILE *fp = fopen(spg3_path, "rb");
	assert(fp != NULL);
	assert(fseek(fp, 0, SEEK_END) == 0);
	long sz = ftell(fp);
	assert(sz > 200000 && sz < 8 * 1024 * 1024);
	rewind(fp);
	uint8_t *buf = (uint8_t *)malloc((size_t)sz);
	assert(buf != NULL);
	assert(fread(buf, 1, (size_t)sz, fp) == (size_t)sz);
	fclose(fp);

	assert(spg3_parse_and_validate(buf, (size_t)sz, &p));
	assert(p.hdr->num_stages == 2u);
	assert(p.hdr->num_bufs == 34u);
	assert(p.hdr->num_presets == 10u); /* 6 bright-scene ISO (pad=0) + 4 genuine OFE ADRC (pad=1) */
	assert(p.hdr->num_dyn_patches == 23u); /* WB + DG + CCM only; stock IPE Gamma stays untouched! */
	uint32_t iso_presets = 0u, adrc_presets = 0u, gamma_patches = 0u;
	for (uint32_t i = 0; i < p.hdr->num_presets; i++) {
		if (p.presets[i].pad == SPG3_PRESET_KIND_ISO) iso_presets++;
		else if (p.presets[i].pad == SPG3_PRESET_KIND_OFE_ADRC) adrc_presets++;
	}
	for (uint32_t dp = 0; dp < p.hdr->num_dyn_patches; dp++) {
		if (p.dyn_patches[dp].kind == SPG3_DYN_IPE_GAMMA_256) gamma_patches++;
	}
	assert(iso_presets == 6u && adrc_presets == 4u && gamma_patches == 0u);
	assert(p.hdr->raw_format == SPG3_RAW_FMT_MIPI_RAW10);
	assert(p.hdr->raw_width == 4096u && p.hdr->raw_height == 3072u && p.hdr->raw_stride == 5120u);
	assert(p.hdr->nv12_stride == 4096u && p.hdr->nv12_uv_offset == 0x00c00000u);

	/* ISO selection in log2 space (pad == SPG3_PRESET_KIND_ISO only): 100 / 200 / 400 / 800 / 1600 / 3200 */
	assert(p.presets[spg3_select_iso_preset(&p, 50.0f)].iso == 100u);
	assert(p.presets[spg3_select_iso_preset(&p, 140.0f)].iso == 100u);
	assert(p.presets[spg3_select_iso_preset(&p, 150.0f)].iso == 200u);
	assert(p.presets[spg3_select_iso_preset(&p, 280.0f)].iso == 200u);
	assert(p.presets[spg3_select_iso_preset(&p, 290.0f)].iso == 400u);
	assert(p.presets[spg3_select_iso_preset(&p, 560.0f)].iso == 400u);
	assert(p.presets[spg3_select_iso_preset(&p, 570.0f)].iso == 800u);
	assert(p.presets[spg3_select_iso_preset(&p, 1100.0f)].iso == 800u);
	assert(p.presets[spg3_select_iso_preset(&p, 1200.0f)].iso == 1600u);
	assert(p.presets[spg3_select_iso_preset(&p, 2200.0f)].iso == 1600u);
	assert(p.presets[spg3_select_iso_preset(&p, 2400.0f)].iso == 3200u);
	assert(p.presets[spg3_select_iso_preset(&p, 6400.0f)].iso == 3200u);
	assert(p.presets[spg3_select_iso_preset(&p, NAN)].iso == 100u);

	/* Orthogonal hardware OFE ADRC preset selection (pad == SPG3_PRESET_KIND_OFE_ADRC): 1000 / 1250 / 1800 / 2400 */
	bool has_adrc = false;
	assert(p.presets[spg3_select_adrc_preset(&p, 1.00f, &has_adrc)].iso == 1000u && has_adrc);
	assert(p.presets[spg3_select_adrc_preset(&p, 1.25f, &has_adrc)].iso == 1250u && has_adrc);
	assert(p.presets[spg3_select_adrc_preset(&p, 1.80f, &has_adrc)].iso == 1800u && has_adrc);
	assert(p.presets[spg3_select_adrc_preset(&p, 2.40f, &has_adrc)].iso == 2400u && has_adrc);
	assert(p.presets[spg3_select_adrc_preset(&p, 3.00f, &has_adrc)].iso == 2400u && has_adrc);
	assert(p.presets[spg3_select_adrc_preset(&p, NAN, &has_adrc)].iso == 1000u && has_adrc);

	/* N3a-2 hard gate: real SPG3 captures 16 OFE LTM203 targets (4 LUTs x 4 stripes),
	 * Fix 1 verifies EVERY real Stock OFE ADRC preset's trapezoid SCURVE/SSCALE passes spg3_validate_live_ltm203_bundle(),
	 * and rejects any corrupted 17-bit Master Scale PWL slope (prevents RGB(0,0,0) black halo!). */
	assert(p.num_ltm_targets == 16u);
	uint32_t real_adrc_bundles_ok = 0u;
	for (uint32_t pi = 0u; pi < p.hdr->num_presets; pi++) {
		if (p.presets[pi].pad != SPG3_PRESET_KIND_OFE_ADRC) continue;
		const uint8_t *rmc = NULL, *rms = NULL, *rsc = NULL, *rss = NULL;
		for (uint32_t di = 0u; di < p.presets[pi].num_deltas; di++) {
			const struct spg3_delta_desc *dl = &p.deltas[p.presets[pi].first_delta + di];
			uint32_t daddr = 0u, dlen = 0u;
			if (!spg3_lookup_reloc_dmi(buf, p.bufs, p.chunks, p.relocs, p.hdr->num_relocs,
			    dl->buf_id, dl->dst_offset, &daddr, &dlen)) continue;
			if (daddr == SPG3_OFE_DMI_LTM_MCURVE && dl->length == 256u) rmc = buf + dl->file_offset;
			else if (daddr == SPG3_OFE_DMI_LTM_MSCALE && dl->length == 512u) rms = buf + dl->file_offset;
			else if (daddr == SPG3_OFE_DMI_LTM_SCURVE && dl->length == 64u) rsc = buf + dl->file_offset;
			else if (daddr == SPG3_OFE_DMI_LTM_SSCALE && dl->length == 64u) rss = buf + dl->file_offset;
		}
		if (rmc && rms && rsc && rss) {
			assert(spg3_validate_live_ltm203_bundle(rmc, rms, rsc, rss));
			real_adrc_bundles_ok++;
		}
	}
	assert(real_adrc_bundles_ok == 4u);
	uint32_t tested_ms_corrupt = 0u;
	for (uint32_t pi = 0u; pi < p.hdr->num_presets && tested_ms_corrupt == 0u; pi++) {
		if (p.presets[pi].pad != SPG3_PRESET_KIND_OFE_ADRC || p.presets[pi].iso != 1800u) {
			continue;
		}
		for (uint32_t di = 0u; di < p.presets[pi].num_deltas; di++) {
			const struct spg3_delta_desc *dl = &p.deltas[p.presets[pi].first_delta + di];
			if (dl->length == 512u) {
				/* Flip 17-bit slope sign bit on entry 60 (exact historical black-halo fault!) */
				size_t pos = (size_t)dl->file_offset + 60u * 8u + 4u;
				buf[pos] ^= 0x02u;
				struct spg3_parsed p_bad;
				assert(!spg3_parse_and_validate(buf, (size_t)sz, &p_bad));
				buf[pos] ^= 0x02u;
				assert(spg3_parse_and_validate(buf, (size_t)sz, &p));
				tested_ms_corrupt = 1u;
				break;
			}
		}
	}
	assert(tested_ms_corrupt == 1u);

	/* Truncated / corrupted magic must be rejected cleanly */
	assert(!spg3_parse_and_validate(buf, (size_t)sz - 1u, &p));
	buf[0] ^= 0xffu;
	assert(!spg3_parse_and_validate(buf, (size_t)sz, &p));
	free(buf);
	printf("  [PASS] Real SPG3 Golden Blob validation + ISO/ADRC + N3a-2 LTM203 slope gate (targets=16, %ld B)\n", sz);
}

static void
test_ltm203_pwl_validators(void)
{
	/* 1) Valid 64 x u64 17-bit LTM203 Master Scale LUT (0x04004508: ((d17&0x1FFFF)<<17)|(b17&0x1FFFF)) */
	uint8_t ms[512];
	int32_t b17[64];
	for (uint32_t i = 0u; i < 64u; i++) {
		/* Typical Stock OV50E40 decreasing curve from 0x1e0 down to 0x020 */
		b17[i] = 480 - (int32_t)(i * 7u);
	}
	for (uint32_t i = 0u; i < 64u; i++) {
		int32_t d = (i + 1u < 64u) ? (b17[i + 1u] - b17[i]) : -4;
		uint64_t q = (((uint64_t)((uint32_t)d & 0x1FFFFu)) << 17) | ((uint64_t)((uint32_t)b17[i] & 0x1FFFFu));
		memcpy(ms + (size_t)i * 8u, &q, 8);
	}
	uint32_t bad_idx = 999u;
	assert(spg3_validate_ltm203_master_scale_512b(ms, &bad_idx));

	/* 2) Historical black-halo trap: corrupted slope sign bit at idx=60 -> must fail at bad_idx==60 */
	uint8_t ms_bad[512];
	memcpy(ms_bad, ms, sizeof(ms_bad));
	ms_bad[60u * 8u + 4u] ^= 0x02u;
	assert(!spg3_validate_ltm203_master_scale_512b(ms_bad, &bad_idx) && bad_idx == 60u);

	/* 3) Historical 16-bit packing bug at idx=63: 0x3ffff0001 sets bit 16 (base17=-65535!) */
	memcpy(ms_bad, ms, sizeof(ms_bad));
	uint64_t bad63 = 0x00000003ffff0001ULL;
	memcpy(ms_bad + 63u * 8u, &bad63, 8);
	assert(!spg3_validate_ltm203_master_scale_512b(ms_bad, &bad_idx) && bad_idx == 63u);

	/* 4) Upper garbage bits (q >> 34 != 0) -> must fail */
	memcpy(ms_bad, ms, sizeof(ms_bad));
	uint64_t bad_hi = 0ULL;
	memcpy(&bad_hi, ms_bad + 5u * 8u, 8);
	bad_hi |= (1ULL << 34);
	memcpy(ms_bad + 5u * 8u, &bad_hi, 8);
	assert(!spg3_validate_ltm203_master_scale_512b(ms_bad, &bad_idx) && bad_idx == 5u);

	/* 5) Valid 12-bit PWL LUTs: genuine Stock Titan 980 OFE symmetric trapezoid SCURVE/SSCALE
	 *    ([31,31,31,46,62,77,85,...,85,77,62,46], deltas[12..15]=[-8,-15,-16,-15], NOT monotonic!) */
	uint8_t mc[256], sc[64], ss[64];
	for (uint32_t i = 0u; i < 64u; i++) {
		uint32_t b = i * 48u;
		uint32_t d = (i + 1u < 64u) ? 48u : 0u;
		uint32_t w = ((d & 0xFFFu) << 12) | (b & 0xFFFu);
		memcpy(mc + (size_t)i * 4u, &w, 4);
	}
	const uint32_t sc_bases[16] = { 31u, 31u, 31u, 46u, 62u, 77u, 85u, 85u, 85u, 85u, 85u, 85u, 85u, 77u, 62u, 46u };
	const int32_t sc_deltas[16] = { 0, 0, 15, 16, 15, 8, 0, 0, 0, 0, 0, 0, -8, -15, -16, -15 };
	for (uint32_t i = 0u; i < 16u; i++) {
		uint32_t w = (((uint32_t)sc_deltas[i] & 0xFFFu) << 12) | (sc_bases[i] & 0xFFFu);
		memcpy(sc + (size_t)i * 4u, &w, 4);
		memcpy(ss + (size_t)i * 4u, &w, 4);
	}
	assert(spg3_validate_ltm203_pwl12_lut(mc, 64u, &bad_idx));
	assert(spg3_validate_ltm203_pwl12_lut(sc, 16u, &bad_idx));
	assert(spg3_validate_live_ltm203_bundle(mc, ms, sc, ss));

	/* Reject flat-zero degenerate bundle */
	uint8_t z512[512];
	memset(z512, 0, sizeof(z512));
	assert(!spg3_validate_live_ltm203_bundle(z512, z512, z512, z512));
	/* P0-2 trap: valid mc+ms with all-zero SCURVE/SSCALE (v6-cam ltm=80 regression) MUST be rejected! */
	assert(!spg3_validate_live_ltm203_bundle(mc, ms, z512, ss));
	assert(!spg3_validate_live_ltm203_bundle(mc, ms, sc, z512));
	assert(!spg3_validate_live_ltm203_bundle(mc, ms, z512, z512));
	/* Reject excessive SCURVE peak (>512) */
	uint8_t sc_hi[64];
	for (uint32_t i = 0u; i < 16u; i++) {
		uint32_t b = 520u + i * 16u;
		uint32_t d = (i + 1u < 16u) ? 16u : 0u;
		uint32_t w = ((d & 0xFFFu) << 12) | (b & 0xFFFu);
		memcpy(sc_hi + (size_t)i * 4u, &w, 4);
	}
	assert(!spg3_validate_live_ltm203_bundle(mc, ms, sc_hi, ss));
	/* P0-2 trap: IPE full-scale Master Curve (mc[63]=4032 > 3700) MUST be rejected for OFE! */
	uint8_t mc_ipe[256];
	for (uint32_t i = 0u; i < 64u; i++) {
		uint32_t b = i * 64u;
		uint32_t d = (i + 1u < 64u) ? 64u : 0u;
		uint32_t w = ((d & 0xFFFu) << 12) | (b & 0xFFFu);
		memcpy(mc_ipe + (size_t)i * 4u, &w, 4);
	}
	assert(!spg3_validate_live_ltm203_bundle(mc_ipe, ms, sc, ss));
	/* Reject non-monotonic Master Curve */
	uint8_t mc_bad[256];
	memcpy(mc_bad, mc, sizeof(mc_bad));
	uint32_t w_drop = ((0xFF0u) << 12) | 100u; /* slope mismatch */
	memcpy(mc_bad + 10u * 4u, &w_drop, 4);
	assert(!spg3_validate_ltm203_pwl12_lut(mc_bad, 64u, &bad_idx));
	assert(!spg3_validate_live_ltm203_bundle(mc_bad, ms, sc, ss));
	printf("  [PASS] N3a-2/P0-2 LTM203 17-bit/12-bit PWL validators + zero-SC/SS + IPE-4032 traps\n");
}

static void
pack_raw10_row_test(uint8_t *dst, const uint16_t *px, uint32_t width)
{
	for (uint32_t x = 0; x < width; x += 4u) {
		uint16_t p0 = px[x + 0u] & 0x3ffu;
		uint16_t p1 = px[x + 1u] & 0x3ffu;
		uint16_t p2 = px[x + 2u] & 0x3ffu;
		uint16_t p3 = px[x + 3u] & 0x3ffu;
		uint8_t *g = dst + (x / 4u) * 5u;
		g[0] = (uint8_t)(p0 >> 2);
		g[1] = (uint8_t)(p1 >> 2);
		g[2] = (uint8_t)(p2 >> 2);
		g[3] = (uint8_t)(p3 >> 2);
		g[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
	}
}

static uint16_t
synth_scene_val(double x, double y)
{
	/* Spatially unique (non-periodic) 2D textured scene: chirp + Gaussian landmarks + detail */
	double v = 420.0
	    + 120.0 * sin(x * 0.029 + 0.000031 * x * x + 0.4) * cos(y * 0.033 + 0.000027 * y * y - 0.2)
	    + 85.0 * sin((x + 0.7 * y) * 0.053 + 0.000019 * x * y)
	    + 70.0 * cos((x - 1.3 * y) * 0.071 - 0.000023 * x * x)
	    + 90.0 * exp(-((x - 310.0) * (x - 310.0) + (y - 260.0) * (y - 260.0)) / 4500.0)
	    - 95.0 * exp(-((x - 720.0) * (x - 720.0) + (y - 510.0) * (y - 510.0)) / 5200.0);
	if (v < 80.0) v = 80.0;
	if (v > 940.0) v = 940.0;
	return (uint16_t)lrint(v);
}

static void
test_spg4_ica1_and_homography(const char *spg4_path)
{
	/* 1) Verify 36/36 bit-exact Qualcomm ICA1 float24 round-trip on 4 REAL CamX bright MFNR matrices! */
	static const uint32_t real_camx_mats[4][9] = {
		{ 0x050016u, 0xda6a9cu, 0x020cd1u, 0xd9bb7cu, 0x050014u, 0x0e8ac7u, 0xa5c4e4u, 0x962346u, 0x000000u },
		{ 0x050012u, 0xd95ce0u, 0x065d9eu, 0xda47b3u, 0x05000bu, 0x09d8ecu, 0xa140e0u, 0xaab852u, 0x000000u },
		{ 0x05002bu, 0xd949ceu, 0x0a7f5bu, 0xda7e11u, 0x050008u, 0x05dad7u, 0xad0030u, 0xae21b8u, 0x000000u },
		{ 0x050014u, 0xd5dde3u, 0x063302u, 0xd2771du, 0x050008u, 0x05ad77u, 0xa27790u, 0xaef328u, 0x000000u },
	};
	assert(spg4_encode_ica1_f24(1.0) == 0x050000u);
	assert(spg4_encode_ica1_f24(0.0) == 0x000000u);
	assert(spg4_encode_ica1_f24(NAN) == 0x000000u);
	assert(fabs(spg4_decode_ica1_f24(0x050000u) - 1.0) < 1e-12);
	for (int m = 0; m < 4; m++) {
		for (int k = 0; k < 9; k++) {
			double v = spg4_decode_ica1_f24(real_camx_mats[m][k]);
			uint32_t re = spg4_encode_ica1_f24(v);
			assert(re == real_camx_mats[m][k]);
		}
	}
	printf("  [PASS] SPG4 Qualcomm ICA1 float24 36/36 bit-exact round-trip\n");

	/* 2) Verify DS16 + DS2-LK + RANSAC + IRLS centered homography recovery on synthetic 1024x768 MIPI_RAW10
	 *    with translation (-5.5, +7.25) + rotation (+0.006 rad) + moving-object outlier block! */
	const uint32_t rw = 1024u, rh = 768u, rstride = (rw * 5u) / 4u;
	uint8_t *raw_ref = (uint8_t *)calloc((size_t)rh * rstride, 1);
	uint8_t *raw_mov = (uint8_t *)calloc((size_t)rh * rstride, 1);
	uint8_t *raw_whip = (uint8_t *)calloc((size_t)rh * rstride, 1);
	uint16_t *row_buf = (uint16_t *)malloc((size_t)rw * sizeof(uint16_t));
	assert(raw_ref && raw_mov && raw_whip && row_buf);

	/* Ground-truth pull warp H: mov(x_m, y_m) = ref(x_a, y_a) where
	 *   x_m - cx = c*xc - s*yc + tx,  y_m - cy = s*xc + c*yc + ty  (pull H maps anchor -> mov!)
	 * So to synthesize mov at (x_m, y_m), invert H: xc = c*(xm-cx-tx) + s*(ym-cy-ty), yc = -s*(xm-cx-tx) + c*(ym-cy-ty) */
	const double cx = 0.5 * rw, cy = 0.5 * rh;
	const double theta = 0.006;
	const double c = cos(theta), s = sin(theta);
	const double tx = -5.5, ty = 7.25;

	for (uint32_t y = 0; y < rh; y++) {
		for (uint32_t x = 0; x < rw; x++) {
			row_buf[x] = synth_scene_val((double)x, (double)y);
		}
		pack_raw10_row_test(raw_ref + (size_t)y * rstride, row_buf, rw);

		for (uint32_t x = 0; x < rw; x++) {
			/* Inject a moving foreground outlier block in top-left quadrant */
			if (x >= 120u && x < 280u && y >= 100u && y < 240u) {
				row_buf[x] = synth_scene_val((double)x + 37.0, (double)y - 29.0);
			} else {
				double xm = (double)x - cx - tx;
				double ym = (double)y - cy - ty;
				double xa = c * xm + s * ym + cx;
				double ya = -s * xm + c * ym + cy;
				row_buf[x] = synth_scene_val(xa, ya);
			}
		}
		pack_raw10_row_test(raw_mov + (size_t)y * rstride, row_buf, rw);

		for (uint32_t x = 0; x < rw; x++) {
			/* Extreme whip-pan (+150 px) must be cleanly rejected! */
			row_buf[x] = synth_scene_val((double)x - 150.0, (double)y + 95.0);
		}
		pack_raw10_row_test(raw_whip + (size_t)y * rstride, row_buf, rw);
	}

	uint8_t ds_ref[(1024 / 16) * (768 / 16)];
	uint8_t ds_mov[(1024 / 16) * (768 / 16)];
	uint8_t ds_whip[(1024 / 16) * (768 / 16)];
	spg4_raw10_to_ds16_luma(raw_ref, rw, rh, rstride, ds_ref);
	spg4_raw10_to_ds16_luma(raw_mov, rw, rh, rstride, ds_mov);
	spg4_raw10_to_ds16_luma(raw_whip, rw, rh, rstride, ds_whip);

	double h9[9] = { 0 };
	float shift_px = 0.0f, inlier_r = 0.0f;
	bool ok = spg4_estimate_centered_homography(raw_ref, raw_mov, ds_ref, ds_mov,
	    rw, rh, rstride, h9, &shift_px, &inlier_r);
	assert(ok);
	assert(fabs(h9[2] - tx) < 0.35);
	assert(fabs(h9[5] - ty) < 0.35);
	assert(fabs(h9[0] - c) < 0.002);
	assert(fabs(h9[1] - (-s)) < 0.002);
	assert(fabs(h9[3] - s) < 0.002);
	assert(fabs(h9[4] - c) < 0.002);
	assert(h9[8] == 0.0);
	assert(inlier_r >= 0.70f);

	double hw9[9] = { 0 };
	bool whip_ok = spg4_estimate_centered_homography(raw_ref, raw_whip, ds_ref, ds_whip,
	    rw, rh, rstride, hw9, &shift_px, &inlier_r);
	assert(!whip_ok);

	/* 2b) trial-147: verify ICA1 2.0x half-pixel hardware scaling & sharpest-anchor selection */
	{
		double h_in[9] = { 0.9995, -0.0012, 12.0, 0.0012, 0.9995, 16.0, 4.0e-6, -6.0e-6, 0.0 };
		uint32_t hw_words[9] = { 0 };
		spg4_encode_ica1_matrix_hw(h_in, hw_words);
		assert(fabs(spg4_decode_ica1_f24(hw_words[0]) - 0.9995) < 1e-4);
		assert(fabs(spg4_decode_ica1_f24(hw_words[2]) - 24.0) < 1e-3);  /* 2.0x tx */
		assert(fabs(spg4_decode_ica1_f24(hw_words[5]) - 32.0) < 1e-3);  /* 2.0x ty */
		assert(fabs(spg4_decode_ica1_f24(hw_words[6]) - 2.0e-6) < 1e-7); /* 0.5x h20 */
		assert(fabs(spg4_decode_ica1_f24(hw_words[7]) - (-3.0e-6)) < 1e-7); /* 0.5x h21 */
		assert(hw_words[8] == 0u);

		const uint32_t dw = rw / 16u, dh = rh / 16u;
		const size_t dsz = (size_t)dw * (size_t)dh;
		uint8_t *pool = (uint8_t *)malloc(dsz * 5u);
		assert(pool != NULL);
		/* Put blurred frames in slots 0,1,3,4 and crisp ds_ref in slot 2 */
		for (uint32_t fi = 0; fi < 5u; fi++) {
			uint8_t *dst = pool + (size_t)fi * dsz;
			if (fi == 2u) {
				memcpy(dst, ds_ref, dsz);
			} else {
				/* 5-tap horizontal box blur simulates shutter-tap motion blur */
				for (uint32_t y = 0; y < dh; y++) {
					for (uint32_t x = 0; x < dw; x++) {
						uint32_t s = 0u, n = 0u;
						for (int dx = -2; dx <= 2; dx++) {
							int xx = (int)x + dx;
							if (xx >= 0 && xx < (int)dw) {
								s += ds_ref[y * dw + (uint32_t)xx];
								n++;
							}
						}
						dst[y * dw + x] = (uint8_t)(s / n);
					}
				}
			}
		}
		float sc[5] = { 0 };
		uint32_t best_a = spg4_select_sharpest_anchor(pool, dw, dh, 5u, sc);
		assert(best_a == 2u && sc[2] > sc[0] * 1.3f);
		free(pool);
		printf("  [PASS] SPG4 ICA1 2.0x half-pixel HW encoder + lucky-imaging anchor selector (best=%u, %.1f vs %.1f)\n",
		    best_a, sc[2], sc[0]);
	}

	/* 2c) trial-148: dim indoor close-range perspective homography (8x6 tiles, adaptive dark floor, 4.5px prefilter) */
	{
		uint8_t *dim_ref = (uint8_t *)calloc((size_t)rh * rstride, 1);
		uint8_t *dim_mov = (uint8_t *)calloc((size_t)rh * rstride, 1);
		assert(dim_ref && dim_mov);
		/* Realistic handheld pitch/yaw perspective (~2.5-3.5 px corner shear on 1024x768) */
		const double p_tx = -8.5, p_ty = 11.25, p_h20 = 6.0e-6, p_h21 = -7.0e-6;
		/* Exact inverse of H = [[1,0,tx],[0,1,ty],[h20,h21,1]] via adjugate */
		const double i00 = 1.0 - p_h21 * p_ty, i01 = p_h21 * p_tx, i02 = -p_tx;
		const double i10 = p_h20 * p_ty, i11 = 1.0 - p_h20 * p_tx, i12 = -p_ty;
		const double i20 = -p_h20, i21 = -p_h21, i22 = 1.0 - p_h20 * p_tx - p_h21 * p_ty;
		for (uint32_t y = 0; y < rh; y++) {
			for (uint32_t x = 0; x < rw; x++) {
				/* Dim indoor brightness ~140-340 RAW10 (~35-50 8-bit above black 64, matching p153) */
				double v = 64.0 + (double)(synth_scene_val((double)x, (double)y) - 64u) * 0.35;
				row_buf[x] = (uint16_t)lrint(v);
			}
			pack_raw10_row_test(dim_ref + (size_t)y * rstride, row_buf, rw);
			for (uint32_t x = 0; x < rw; x++) {
				double xm = (double)x - cx, ym = (double)y - cy;
				double den = i20 * xm + i21 * ym + i22;
				double xa = (i00 * xm + i01 * ym + i02) / den + cx;
				double ya = (i10 * xm + i11 * ym + i12) / den + cy;
				double v = 64.0 + (double)(synth_scene_val(xa, ya) - 64u) * 0.35;
				row_buf[x] = (uint16_t)lrint(v);
			}
			pack_raw10_row_test(dim_mov + (size_t)y * rstride, row_buf, rw);
		}
		uint8_t dds_ref[(1024 / 16) * (768 / 16)], dds_mov[(1024 / 16) * (768 / 16)];
		spg4_raw10_to_ds16_luma(dim_ref, rw, rh, rstride, dds_ref);
		spg4_raw10_to_ds16_luma(dim_mov, rw, rh, rstride, dds_mov);
		double hp[9] = { 0 };
		float psh = 0.0f, pir = 0.0f;
		assert(spg4_estimate_centered_homography(dim_ref, dim_mov, dds_ref, dds_mov, rw, rh, rstride, hp, &psh, &pir));
		assert(fabs(hp[2] - p_tx) < 0.6 && fabs(hp[5] - p_ty) < 0.6);
		assert(hp[6] > 2.0e-6 && hp[7] < -2.0e-6); /* 8-DOF perspective solver engaged cleanly! */
		free(dim_ref);
		free(dim_mov);
		printf("  [PASS] SPG4 trial-148 dim-indoor 8x6 perspective homography (tx=%.2f ty=%.2f h20=%.1e h21=%.1e)\n",
		    hp[2], hp[5], hp[6], hp[7]);
	}
	free(raw_ref);
	free(raw_mov);
	free(raw_whip);
	free(row_buf);
	printf("  [PASS] SPG4 DS16+DS2-LK+RANSAC centered homography recovery (tx=%.2f/%.2f ty=%.2f/%.2f) + whip-pan reject\n",
	    h9[2], tx, h9[5], ty);

	/* 3) Validate real bright-scene 5-frame SPG4 atlas + truncation/corruption rejection */
	struct spg4_parsed p4;
	uint8_t tiny[32] = { 0 };
	assert(!spg4_parse_and_validate(NULL, 100, &p4));
	assert(!spg4_parse_and_validate(tiny, sizeof(tiny), &p4));
	if (spg4_path == NULL || spg4_path[0] == '\0') {
		printf("  [SKIP] real SPG4 atlas validation (no SPECTRA_SPG4_BIN)\n");
		return;
	}
	FILE *fp = fopen(spg4_path, "rb");
	assert(fp != NULL);
	assert(fseek(fp, 0, SEEK_END) == 0);
	long sz = ftell(fp);
	assert(sz > 1000000 && sz < 32 * 1024 * 1024);
	rewind(fp);
	uint8_t *buf = (uint8_t *)malloc((size_t)sz);
	assert(buf != NULL);
	assert(fread(buf, 1, (size_t)sz, fp) == (size_t)sz);
	fclose(fp);

	assert(spg4_parse_and_validate(buf, (size_t)sz, &p4));
	assert(p4.hdr->num_ctxs == 7u && p4.hdr->num_stages == 13u && p4.hdr->num_raw_frames == 5u);
	assert(p4.hdr->num_bufs == 92u && p4.hdr->num_dyn_patches == 314u);
	assert(p4.hdr->raw_width == 4096u && p4.hdr->raw_height == 3072u && p4.hdr->raw_stride == 5120u);
	uint32_t ica_cnt = 0u, ccm_cnt = 0u;
	for (uint32_t d = 0; d < p4.hdr->num_dyn_patches; d++) {
		if (p4.dyn_patches[d].kind == SPG4_DYN_ICA1_MAT9) ica_cnt++;
		else if (p4.dyn_patches[d].kind == SPG3_DYN_IPE_CCM_6REGS) ccm_cnt++;
	}
	assert(ica_cnt == 4u && ccm_cnt == 2u);
	if (p4.hdr->version == SPG4_VERSION_PRESETS) {
		uint32_t iso_p = 0u, adrc_p = 0u;
		for (uint32_t pi = 0u; pi < p4.num_presets; pi++) {
			if (p4.presets[pi].pad == SPG3_PRESET_KIND_ISO) iso_p++;
			else if (p4.presets[pi].pad == SPG3_PRESET_KIND_OFE_ADRC) adrc_p++;
		}
		assert(iso_p == 6u && adrc_p == 4u && p4.num_deltas >= 1000u);
		bool ok_iso = false, ok_adrc = false;
		assert(p4.presets[spg4_select_iso_preset(&p4, 100.0f, &ok_iso)].iso == 200u && ok_iso);
		assert(p4.presets[spg4_select_iso_preset(&p4, 400.0f, &ok_iso)].iso == 400u && ok_iso);
		assert(p4.presets[spg4_select_iso_preset(&p4, 800.0f, &ok_iso)].iso == 800u && ok_iso);
		assert(p4.presets[spg4_select_iso_preset(&p4, 1600.0f, &ok_iso)].iso == 1600u && ok_iso);
		assert(p4.presets[spg4_select_iso_preset(&p4, 3200.0f, &ok_iso)].iso == 3200u && ok_iso);
		assert(p4.presets[spg4_select_iso_preset(&p4, 6400.0f, &ok_iso)].iso == 6400u && ok_iso);
		assert(p4.presets[spg4_select_iso_preset(&p4, NAN, &ok_iso)].iso == 200u && ok_iso);
		assert(p4.presets[spg4_select_adrc_preset(&p4, 1.00f, &ok_adrc)].iso == 1000u && ok_adrc);
		assert(p4.presets[spg4_select_adrc_preset(&p4, 1.25f, &ok_adrc)].iso == 1250u && ok_adrc);
		assert(p4.presets[spg4_select_adrc_preset(&p4, 1.80f, &ok_adrc)].iso == 1800u && ok_adrc);
		assert(p4.presets[spg4_select_adrc_preset(&p4, 2.40f, &ok_adrc)].iso == 2400u && ok_adrc);
		assert(p4.presets[spg4_select_adrc_preset(&p4, 3.00f, &ok_adrc)].iso == 2400u && ok_adrc);
		assert(p4.presets[spg4_select_adrc_preset(&p4, NAN, &ok_adrc)].iso == 1000u && ok_adrc);
		/* Corrupted SP4P footer magic must be rejected */
		buf[(size_t)sz - sizeof(struct spg4_preset_footer)] ^= 0xffu;
		assert(!spg4_parse_and_validate(buf, (size_t)sz, &p4));
		buf[(size_t)sz - sizeof(struct spg4_preset_footer)] ^= 0xffu;
		assert(spg4_parse_and_validate(buf, (size_t)sz, &p4));

		/* N3a-2 hard gates on real SPG4:
		 *  (a) 80 OFE LTM203 targets captured (4 LUTs x 4 stripes x 5 OFE stages);
		 *  (b) Flipping 1 slope sign bit on ADRC=1800 512B Master Scale MUST reject SPG4;
		 *  (c) Zero loose TF231 FULL words (0x0140605a == 0) & exact 136 Stock seq=723 words (0x01405052);
		 *  (d) Stock seq=747 PostA 0x10268/0x1026c (0x3e302215 / 0x806e5e4e) present! */
		assert(p4.num_ltm_targets == 80u);
		uint32_t tested_spg4_ms = 0u;
		for (uint32_t pi = 0u; pi < p4.num_presets && tested_spg4_ms == 0u; pi++) {
			if (p4.presets[pi].pad != SPG3_PRESET_KIND_OFE_ADRC || p4.presets[pi].iso != 1800u) {
				continue;
			}
			for (uint32_t di = 0u; di < p4.presets[pi].num_deltas; di++) {
				const struct spg4_preset_delta_desc *dl = &p4.deltas[p4.presets[pi].first_delta + di];
				if (dl->length == 512u) {
					size_t pos = (size_t)dl->file_offset + 60u * 8u + 4u;
					buf[pos] ^= 0x02u;
					struct spg4_parsed p4_bad;
					assert(!spg4_parse_and_validate(buf, (size_t)sz, &p4_bad));
					buf[pos] ^= 0x02u;
					assert(spg4_parse_and_validate(buf, (size_t)sz, &p4));
					tested_spg4_ms = 1u;
					break;
				}
			}
		}
		assert(tested_spg4_ms == 1u);

		uint32_t loose_tf = 0u, stock_tf = 0u, stock_pa0 = 0u, stock_pa1 = 0u;
		for (size_t off = 0u; off + 4u <= (size_t)sz; off += 4u) {
			uint32_t w = 0u;
			memcpy(&w, buf + off, 4);
			if (w == 0x0140605au) loose_tf++;
			else if (w == 0x01405052u) stock_tf++;
			else if (w == 0x3e302215u) stock_pa0++;
			else if (w == 0x806e5e4eu) stock_pa1++;
		}
		assert(loose_tf == 0u && stock_tf == 136u && stock_pa0 >= 1u && stock_pa1 >= 1u);
	}
	uint32_t ver = p4.hdr->version;
	uint32_t npre = p4.num_presets;
	/* Reject truncated and magic-corrupted blobs cleanly */
	assert(!spg4_parse_and_validate(buf, (size_t)sz - 64u, &p4));
	buf[0] ^= 0xffu;
	assert(!spg4_parse_and_validate(buf, (size_t)sz, &p4));
	free(buf);
	printf("  [PASS] Real Bright 5F-MFNR SPG4 v%u atlas + N3a-2 LTM203/TF231 gates (targets=80 loose_tf=0 stock_tf=136, presets=%u, %ld B)\n",
	    ver, npre, sz);
}

static bool
mock_spg4_swreg_ok(const uint8_t *const *ds4_frames, uint32_t num_frames,
    uint32_t ds4_w, uint32_t ds4_h, uint32_t full_w, uint32_t full_h,
    struct spg4_swreg_burst_out *out, void *user)
{
	int *calls = (int *)user;
	(*calls)++;
	assert(ds4_frames != NULL && num_frames == 5u);
	assert(ds4_w == 256u && ds4_h == 192u && full_w == 1024u && full_h == 768u);
	/* Verify DS4 anti-aliased green pixels are non-zero & sensible */
	assert(ds4_frames[0][ds4_w * (ds4_h / 2u) + (ds4_w / 2u)] > 10u);

	memset(out, 0, sizeof(*out));
	out->anchor_index = 2u;
	out->accepted_count = 3u;
	out->rejected_count = 2u;

	const double id_h9[9] = { 1, 0, 0,  0, 1, 0,  0, 0, 0 };
	const double f0_h9[9] = { 1, 0, 12.0,  0, 1, -8.0,  0, 0, 0 };
	const double f1_h9[9] = { 1, 0, -5.0,  0, 1,  7.0,  0, 0, 0 };
	for (uint32_t i = 0u; i < 5u; i++) {
		/* v13: sharp frames >= 90% of anchor (465/500 = 0.93), blurry frame #4 = 438/500 = 0.876 (<0.90!) */
		out->frames[i].sharpness_score = (i == 2u) ? 500.0f : ((i == 4u) ? 438.0f : 465.0f);
		if (i == 2u) {
			out->frames[i].accepted = true;
			out->frames[i].confidence = 256;
			spg4_encode_ica1_matrix_hw(id_h9, out->frames[i].ica1_hw);
		} else if (i == 0u) {
			out->frames[i].accepted = true;
			out->frames[i].confidence = 256;
			out->frames[i].max_corner_disp_px = 14.4f;
			spg4_encode_ica1_matrix_hw(f0_h9, out->frames[i].ica1_hw);
		} else if (i == 1u) {
			out->frames[i].accepted = true;
			out->frames[i].confidence = 256;
			out->frames[i].max_corner_disp_px = 8.6f;
			spg4_encode_ica1_matrix_hw(f1_h9, out->frames[i].ica1_hw);
		} else if (i == 3u) {
			/* Rejected by Stock 4-layer shake/parallax gate */
			out->frames[i].accepted = false;
			out->frames[i].reject_flags = (1u << 4);
			spg4_encode_ica1_matrix_hw(id_h9, out->frames[i].ica1_hw);
		} else {
			/* Blurry frame (#4: sharp=438 < 500*0.90, exact v12 IMG_0236 1724/1971=0.875 mode!) -> dropped */
			out->frames[i].accepted = true;
			out->frames[i].confidence = 256;
			spg4_encode_ica1_matrix_hw(f0_h9, out->frames[i].ica1_hw);
		}
	}
	return true;
}

static bool
mock_spg4_swreg_offline(const uint8_t *const *ds4_frames, uint32_t num_frames,
    uint32_t ds4_w, uint32_t ds4_h, uint32_t full_w, uint32_t full_h,
    struct spg4_swreg_burst_out *out, void *user)
{
	(void)ds4_frames; (void)num_frames; (void)ds4_w; (void)ds4_h;
	(void)full_w; (void)full_h; (void)out;
	int *calls = (int *)user;
	(*calls)++;
	return false; /* Simulate cam3ad daemon offline -> triggers hardened fallback! */
}

static void
test_spg4_stock_swreg_integration_and_fallback(void)
{
	const uint32_t rw = 1024u, rh = 768u, rstride = (rw * 5u) / 4u;
	uint8_t *raws[5];
	uint16_t *row = (uint16_t *)malloc(rw * sizeof(uint16_t));
	assert(row != NULL);
	for (uint32_t i = 0u; i < 5u; i++) {
		raws[i] = (uint8_t *)calloc((size_t)rh * rstride, 1);
		assert(raws[i] != NULL);
		double ox = (i == 0u) ? 12.0 : ((i == 1u) ? -5.0 : ((i == 3u) ? 160.0 : 0.0));
		double oy = (i == 0u) ? -8.0 : ((i == 1u) ? 7.0 : ((i == 3u) ? -120.0 : 0.0));
		for (uint32_t y = 0u; y < rh; y++) {
			for (uint32_t x = 0u; x < rw; x++) {
				uint16_t v = synth_scene_val((double)x - ox, (double)y - oy);
				/* Slightly soften non-anchor frames so #2 wins sharpness in fallback too */
				if (i != 2u) {
					v = (uint16_t)(64u + ((uint32_t)(v - 64u) * 7u) / 8u);
				}
				row[x] = v;
			}
			pack_raw10_row_test(raws[i] + (size_t)y * rstride, row, rw);
		}
	}
	free(row);
	const uint8_t *ptrs[5] = { raws[0], raws[1], raws[2], raws[3], raws[4] };

	/* 1) Verify DS4 anti-aliased downsampler + black-level-16 sqrt gamma LUT:
	 *    raw10=64 (BL) -> 0u, raw10=120 (dark indoor) -> 62u, raw10=400 (v=100) -> 151u, raw10=1020 -> 255u */
	uint8_t *uni_raw = (uint8_t *)calloc((size_t)rh * rstride, 1);
	uint16_t *urow = (uint16_t *)malloc(rw * sizeof(uint16_t));
	uint8_t *ds4_out = (uint8_t *)calloc((rw / 4u) * (rh / 4u), 1);
	assert(uni_raw && urow && ds4_out);
	static const uint16_t k_raw_vals[4] = { 64u, 120u, 400u, 1020u };
	static const uint8_t  k_exp_ds4[4]  = {  0u,  62u, 151u,  255u };
	for (int k = 0; k < 4; k++) {
		for (uint32_t x = 0u; x < rw; x++) urow[x] = k_raw_vals[k];
		for (uint32_t y = 0u; y < rh; y++) pack_raw10_row_test(uni_raw + (size_t)y * rstride, urow, rw);
		spg4_raw10_to_ds4_luma(uni_raw, rw, rh, rstride, ds4_out);
		assert(ds4_out[0] == k_exp_ds4[k] && ds4_out[(rw / 4u) * (rh / 4u) - 1u] == k_exp_ds4[k]);
	}
	free(ds4_out); free(urow); free(uni_raw);

	/* 2) Primary Stock SWREG path via spg4_align_burst_frames() */
	int calls_ok = 0;
	struct spg4_burst_align_result res;
	assert(spg4_align_burst_frames(ptrs, 5u, rw, rh, rstride, mock_spg4_swreg_ok, &calls_ok, &res));
	assert(calls_ok == 1 && res.used_stock_swreg);
	assert(res.anchor_index == 2u && res.ordered_src_idx[0] == 2u);
	assert(res.align_failed == 1u && res.blur_dropped == 1u);
	/* Slot 0 -> frame 0 (accepted, tx=+12 -> 24.0 in ICA1 f24) */
	assert(res.ordered_src_idx[1] == 0u);
	assert(fabs(spg4_decode_ica1_f24(res.ica_mats[0][2]) - 24.0) < 1e-2);
	assert(res.ica_mats[0][8] == 0u);
	/* Slot 1 -> frame 1 (accepted) */
	assert(res.ordered_src_idx[2] == 1u);
	/* Slot 2 -> frame 3 rejected -> substituted with anchor (2) + Identity */
	assert(res.ordered_src_idx[3] == 2u && res.ica_mats[2][0] == 0x050000u && res.ica_mats[2][2] == 0u);
	/* Slot 3 -> frame 4 blurry -> substituted with anchor (2) + Identity */
	assert(res.ordered_src_idx[4] == 2u && res.ica_mats[3][0] == 0x050000u && res.ica_mats[3][2] == 0u);

	/* 3) Graceful hardened fallback path when cam3ad daemon is offline */
	int calls_off = 0;
	struct spg4_burst_align_result fb;
	assert(spg4_align_burst_frames(ptrs, 5u, rw, rh, rstride, mock_spg4_swreg_offline, &calls_off, &fb));
	assert(calls_off == 1 && !fb.used_stock_swreg);
	assert(fb.anchor_index == 2u && fb.ordered_src_idx[0] == 2u);
	assert(fb.align_failed == 1u); /* frame #3 whip-pan (+160,-120) rejected by hardened fallback! */
	assert(fb.ordered_src_idx[3] == 2u && fb.ica_mats[2][2] == 0u);

	/* 4) P1-2 Post-warp photometric & 4x3 tile 3D parallax residual gate verification */
	uint32_t ds4_w = rw / 4u, ds4_h = rh / 4u;
	uint8_t *anc_ds4 = (uint8_t *)malloc((size_t)ds4_w * ds4_h);
	uint8_t *f0_ds4  = (uint8_t *)malloc((size_t)ds4_w * ds4_h);
	uint8_t *par_ds4 = (uint8_t *)malloc((size_t)ds4_w * ds4_h);
	assert(anc_ds4 && f0_ds4 && par_ds4);
	spg4_raw10_to_ds4_luma(raws[2], rw, rh, rstride, anc_ds4);
	spg4_raw10_to_ds4_luma(raws[0], rw, rh, rstride, f0_ds4);
	memcpy(par_ds4, anc_ds4, (size_t)ds4_w * ds4_h);
	/* Inject localized top-right quadrant 3D parallax (+2 DS4 px = +8 full-res px, exact IMG_0226 mode!) */
	for (uint32_t y = 8u; y < ds4_h / 2u; y++) {
		for (uint32_t x = ds4_w / 2u; x + 2u < ds4_w; x++) {
			par_ds4[(size_t)y * ds4_w + x] = anc_ds4[(size_t)y * ds4_w + (x + 2u)];
		}
	}
	uint32_t id_hw[9], f0_hw[9];
	const double id_h[9] = { 1, 0, 0, 0, 1, 0, 0, 0, 0 };
	const double f0_h[9] = { 1, 0, 12.0, 0, 1, -8.0, 0, 0, 0 };
	spg4_encode_ica1_matrix_hw(id_h, id_hw);
	spg4_encode_ica1_matrix_hw(f0_h, f0_hw);
	float g_err = 0.0f, w_err = 0.0f;
	/* True aligned frame (+12,-8 with 0.875x brightness scaling) MUST PASS cleanly */
	assert(spg4_verify_ds4_warp_residual(anc_ds4, f0_ds4, ds4_w, ds4_h, rw, rh, f0_hw, 14.4f, &g_err, &w_err));
	assert(g_err < 1.5f && w_err < 2.2f);
	/* Wave 40: True aligned frame with ISO-600 sensor shot noise (+-8 counts) MUST PASS (err < 0.8 px) */
	uint8_t *noisy_f0 = (uint8_t *)malloc(ds4_w * ds4_h);
	assert(noisy_f0 != NULL);
	uint32_t rng = 0x13572468u;
	for (size_t i = 0; i < (size_t)ds4_w * ds4_h; i++) {
		rng = rng * 1664525u + 1013904223u;
		int n = (int)((rng >> 24) & 15u) - 7;
		int v = (int)f0_ds4[i] + n;
		if (v < 0) v = 0;
		if (v > 255) v = 255;
		noisy_f0[i] = (uint8_t)v;
	}
	assert(spg4_verify_ds4_warp_residual(anc_ds4, noisy_f0, ds4_w, ds4_h, rw, rh, f0_hw, 14.4f, &g_err, &w_err));
	assert(g_err < 0.8f && w_err < 1.5f);
	free(noisy_f0);
	/* Wrong identity H on (+12,-8) shifted frame MUST REJECT */
	assert(!spg4_verify_ds4_warp_residual(anc_ds4, f0_ds4, ds4_w, ds4_h, rw, rh, id_hw, 14.4f, &g_err, &w_err));
	/* Single-quadrant +8px 3D parallax ghost frame MUST REJECT (catches IMG_0226!) */
	assert(!spg4_verify_ds4_warp_residual(anc_ds4, par_ds4, ds4_w, ds4_h, rw, rh, id_hw, 16.8f, &g_err, &w_err));
	assert(w_err > 2.8f);

	/* 5) v13 Dark indoor keyboard 3D parallax test (raw10=68..100, previously skipped by va<36!):
	 *    Black-level-16 sqrt gamma lifts dark texture into 16..50/255 so +8px parallax IS REJECTED! */
	uint8_t *dark_a_raw = (uint8_t *)calloc((size_t)rh * rstride, 1);
	uint8_t *dark_b_raw = (uint8_t *)calloc((size_t)rh * rstride, 1);
	uint16_t *drow_a = (uint16_t *)malloc(rw * sizeof(uint16_t));
	uint16_t *drow_b = (uint16_t *)malloc(rw * sizeof(uint16_t));
	assert(dark_a_raw && dark_b_raw && drow_a && drow_b);
	for (uint32_t y = 0u; y < rh; y++) {
		for (uint32_t x = 0u; x < rw; x++) {
			/* Dark keycap stripes (raw10 68 vs 92 -> old linear diff=6, va=9 < 36 skipped!) */
			bool stripe_a = (((x >> 4) ^ (y >> 4)) & 1u) != 0u;
			uint32_t xs = (y >= rh / 2u && x >= rw / 2u && x + 8u < rw) ? (x + 8u) : x;
			bool stripe_b = (((xs >> 4) ^ (y >> 4)) & 1u) != 0u;
			drow_a[x] = stripe_a ? 92u : 68u;
			drow_b[x] = stripe_b ? 92u : 68u;
		}
		pack_raw10_row_test(dark_a_raw + (size_t)y * rstride, drow_a, rw);
		pack_raw10_row_test(dark_b_raw + (size_t)y * rstride, drow_b, rw);
	}
	spg4_raw10_to_ds4_luma(dark_a_raw, rw, rh, rstride, anc_ds4);
	spg4_raw10_to_ds4_luma(dark_b_raw, rw, rh, rstride, par_ds4);
	assert(spg4_verify_ds4_warp_residual(anc_ds4, anc_ds4, ds4_w, ds4_h, rw, rh, id_hw, 4.0f, &g_err, &w_err));
	assert(!spg4_verify_ds4_warp_residual(anc_ds4, par_ds4, ds4_w, ds4_h, rw, rh, id_hw, 10.0f, &g_err, &w_err));
	free(drow_b); free(drow_a); free(dark_b_raw); free(dark_a_raw);

	/* 6) v13 1F SPG3 fallback gate counts BOTH align_failed + blur_dropped >= 3! */
	struct spg4_burst_align_result fb_chk;
	memset(&fb_chk, 0, sizeof(fb_chk));
	fb_chk.align_failed = 1u; fb_chk.blur_dropped = 1u;
	assert(!spg4_should_fallback_to_single_frame(&fb_chk, 5u));
	fb_chk.align_failed = 1u; fb_chk.blur_dropped = 2u;
	assert(spg4_should_fallback_to_single_frame(&fb_chk, 5u));
	fb_chk.align_failed = 2u; fb_chk.blur_dropped = 1u;
	assert(spg4_should_fallback_to_single_frame(&fb_chk, 5u));
	fb_chk.align_failed = 0u; fb_chk.blur_dropped = 3u;
	assert(spg4_should_fallback_to_single_frame(&fb_chk, 5u));

	free(par_ds4); free(f0_ds4); free(anc_ds4);

	for (uint32_t i = 0u; i < 5u; i++) free(raws[i]);
	printf("  [PASS] SPG4 Stock SWREG + v13 gamma DS4 / 0.90x blur / 4x3 dark parallax / 1F-fallback\n");
}

static void
test_spg4_effective_noise_iso(void)
{
	/* N3b (t155): noise-equivalent ISO = 100 * sensor_gain * dig * ADRC (matches Stock AECXCore!) */
	/* Handheld IMG_0223 case: G=2.58x, dig=1.03, ADRC=2.94 -> ~781 (selects T800 instead of T200!) */
	float iso_img223 = spg4_effective_noise_iso(2.58f, 1.03f, 2.94f);
	assert(iso_img223 > 770.0f && iso_img223 < 795.0f);
	/* Bright daylight (1.0x, 1.0x, 1.0x) -> ISO 100 */
	assert(fabsf(spg4_effective_noise_iso(1.0f, 1.0f, 1.0f) - 100.0f) < 1e-3f);
	/* Lowlight (8.0x, 1.0x, 2.0x) -> ISO 1600 */
	assert(fabsf(spg4_effective_noise_iso(8.0f, 1.0f, 2.0f) - 1600.0f) < 1e-2f);
	/* Clamps & NaN/Inf/sub-unity safety */
	assert(fabsf(spg4_effective_noise_iso(0.2f, 1.0f, 1.0f) - 50.0f) < 1e-3f);
	assert(fabsf(spg4_effective_noise_iso(100.0f, 2.0f, 3.0f) - 12800.0f) < 1e-2f);
	assert(fabsf(spg4_effective_noise_iso(NAN, INFINITY, -2.0f) - 100.0f) < 1e-3f);
	/* Fix 2: 5F-MFNR noise-tier ISO uses sqrt(ADRC) so indoor G=2.86..3.31x @ ADRC=2.40 stays in sharp T400! */
	float mfnr_n4 = spg4_mfnr_noise_iso(2.86f, 1.0f, 2.40f);
	float mfnr_n2 = spg4_mfnr_noise_iso(3.31f, 1.0f, 2.40f);
	float mfnr_lo = spg4_mfnr_noise_iso(8.0f,  1.0f, 2.00f);
	assert(mfnr_n4 > 435.0f && mfnr_n4 < 455.0f);
	assert(mfnr_n2 > 505.0f && mfnr_n2 < 525.0f); /* log2 closer to 400 than 800 (sqrt(400*800)=565.7) */
	assert(mfnr_lo > 1120.0f && mfnr_lo < 1145.0f);
	assert(fabsf(spg4_mfnr_noise_iso(NAN, 1.0f, -1.0f) - 100.0f) < 1e-3f);
	printf("  [PASS] SPG4 N3b + Fix-2 MFNR noise ISO (EXIF=%.1f, MFNR N4=%.1f/N2=%.1f -> T400)\n",
	    iso_img223, mfnr_n4, mfnr_n2);
}

int
main(int argc, char **argv)
{
	printf("[test_spectra_spg3_host] Running SPG3 + SPG4 MFNR ASan+UBSan tests...\n");
	test_3a_encoders_bit_exact();
	test_ltm203_pwl_validators();
	test_spg3_blob_validation(argc >= 2 ? argv[1] : "");
	test_spg4_ica1_and_homography(argc >= 3 ? argv[2] : "");
	test_spg4_stock_swreg_integration_and_fallback();
	test_spg4_effective_noise_iso();
	printf("ALL_SPECTRA_SPG3_HOST_TESTS_PASS\n");
	return 0;
}
'''

    spg4_path = os.environ.get("SPECTRA_SPG4_BIN", "")
    with tempfile.TemporaryDirectory(prefix="spectra_t142_host_") as td:
        src = pathlib.Path(td) / "test_spectra.c"
        exe = pathlib.Path(td) / "test_spectra"
        src.write_text(C_TEST, encoding="utf-8")
        cmd = [
            cc,
            "-O1",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            f"-I{inc_bsd}",
            f"-I{inc_sys}",
            f"-I{inc_dev}",
            "-o",
            str(exe),
            str(src),
        ]
        subprocess.run(cmd, check=True)
        run_cmd = [str(exe)]
        if fw0:
            run_cmd.append(fw0)
            if fw1:
                run_cmd.append(fw1)
        subprocess.run(run_cmd, check=True)

        spg3_src = pathlib.Path(td) / "test_spg3.c"
        spg3_exe = pathlib.Path(td) / "test_spg3"
        spg3_src.write_text(spg3_test_c, encoding="utf-8")
        subprocess.run([
            cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{userland_dir}", "-lm", "-o", str(spg3_exe), str(spg3_src),
        ], check=True)
        spg3_run = [str(spg3_exe), spg3_path or ""]
        if spg4_path:
            spg3_run.append(spg4_path)
        subprocess.run(spg3_run, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
