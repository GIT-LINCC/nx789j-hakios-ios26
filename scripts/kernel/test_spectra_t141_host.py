#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for Route 3 Phase 1 (trial-141):
  SM8750 Qualcomm Spectra Titan 980 dual-ICP driver (icp0/IPE680 + icp1/OFE).
  Tests:
    1. Exact HFI wire-format & queue-header ABI sizes (_Static_assert) + RPMh client table.
    2. spectra_mbn_parse() & spectra_mbn_load_buffer() against stock CAMERA_ICP.mbn &
       CAMERA_ICP_1.mbn, explicitly verifying overlapping ph[17]/ph[18] bytes inside
       ph[12]'s BSS span are preserved verbatim, plus malformed/truncated fuzz rejection.
    3. spectra_hfi_qtbl_setup(), spectra_hfi_ring_write(), and spectra_hfi_ring_read():
       wrap-around boundaries, full/empty EAGAIN, partial-write EAGAIN, corrupt-size EIO recovery.
    4. Full /dev/redwood-spectra ioctl state machine (GET_INFO, BOOT, PING, CREATE/DESTROY_HANDLE,
       8-handle cap EBUSY, per-PID dev_close handle reaping, SHUTDOWN, invalid args).
    5. Codebase hygiene (zero stale 'annibale' identifiers).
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

/* Provide BSD _IO/_IOR/_IOW/_IOWR macros on Linux host for nx789j_spectra.h */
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
_Static_assert(HAKIOS_RPMH_CLIENTS == 5u, "Total RPMh clients");

/* Include pure HW parser & HFI ring logic */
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
_Static_assert(sizeof(struct spectra_hfi_mem_region_entry) == 20u, "mem_region_entry size");
_Static_assert(sizeof(struct spectra_hfi_msg_ping_ack) == 16u, "ping_ack size");
_Static_assert(sizeof(struct spectra_hfi_msg_create_ack) == 32u, "create_ack size");

/* ---- Mock HW backend for testing nx789j_spectra.c ioctl & handle lifecycle ---- */
static uint32_t g_mock_next_hdl = 0x100u;
static uint32_t g_mock_destroy_calls = 0u;
static uint32_t g_mock_shutdown_calls = 0u;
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
	g_spectra.smmu_cb = 12u;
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

	/* Load into an 8 MiB simulated carveout pre-filled with 0xaa poison */
	uint8_t *carveout = (uint8_t *)malloc(SPECTRA_ICP_MEM_SIZE);
	assert(carveout != NULL);
	memset(carveout, 0xaa, SPECTRA_ICP_MEM_SIZE);
	spectra_mbn_load_buffer(carveout, SPECTRA_ICP_MEM_SIZE, buf, &img);

	/* Every file-backed segment (INCLUDING ph[17]/ph[18] overlapping ph[12] BSS!) must match verbatim */
	uint32_t file_segs = 0, overlap_segs = 0;
	for (uint32_t i = 0; i < img.seg_count; i++) {
		const struct spectra_mbn_seg *s = &img.segs[i];
		if (s->file_sz == 0) {
			continue;
		}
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
	assert(file_segs >= 8);
	assert(overlap_segs >= 1); /* Explicitly confirm the known BSS-overlap segments were tested */

	/* Truncated images must fail cleanly */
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
	assert(qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_start_addr == base_iova + SPECTRA_HFI_OFF_CMD_Q);
	assert(qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_start_addr == base_iova + SPECTRA_HFI_OFF_MSG_Q);
	assert(qtbl->q_hdr[SPECTRA_Q_DBG].qhdr_start_addr == base_iova + SPECTRA_HFI_OFF_DBG_Q);
	assert(qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_q_size == 2048u);
	assert(qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_q_size == 2048u);
	assert(qtbl->q_hdr[SPECTRA_Q_DBG].qhdr_q_size == 25600u);
	assert(sfr->size == SPECTRA_SFR_BYTES);

	/* Invalid write args */
	uint32_t dummy_pkt[4] = { 16u, SPECTRA_HFI_CMD_SYS_PING, 0x1111u, 0x2222u };
	assert(spectra_hfi_ring_write(qtbl, cmd_q, dummy_pkt, 4u) == EINVAL);
	assert(spectra_hfi_ring_write(qtbl, cmd_q, dummy_pkt, 10u) == EINVAL);

	/* Wrap-around test on CMD queue: position wr_idx & rd_idx near end of ring */
	qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_read_idx = 2045u;
	qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_write_idx = 2045u;
	for (uint32_t iter = 0; iter < 10u; iter++) {
		uint32_t pkt[7] = { 28u, 0x12340000u + iter, iter, 0xaaaa0000u + iter, 0xbbbbu, 0xccccu, 0xddddu };
		assert(spectra_hfi_ring_write(qtbl, cmd_q, pkt, sizeof(pkt)) == 0);
	}
	assert(qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_write_idx == (2045u + 70u) % 2048u);
	/* Verify wrapped words directly at tail (2045, 2046, 2047) and head (0, 1, 2, 3) */
	assert(cmd_q[2045] == 28u && cmd_q[2046] == 0x12340000u && cmd_q[2047] == 0u);
	assert(cmd_q[0] == 0xaaaa0000u && cmd_q[1] == 0xbbbbu && cmd_q[2] == 0xccccu && cmd_q[3] == 0xddddu);

	/* Full CMD queue must return EAGAIN without corrupting indices */
	qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_read_idx = 100u;
	qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_write_idx = 96u; /* only 4 empty words */
	assert(spectra_hfi_ring_write(qtbl, cmd_q, dummy_pkt, 16u) == EAGAIN);
	assert(qtbl->q_hdr[SPECTRA_Q_CMD].qhdr_write_idx == 96u);

	/* MSG queue empty -> EAGAIN */
	uint32_t out[16];
	uint32_t rwords = 0;
	assert(spectra_hfi_ring_read(qtbl, SPECTRA_Q_MSG, msg_q, out, 16u, &rwords) == EAGAIN);

	/* MSG queue wrap-around read */
	qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_read_idx = 2046u;
	msg_q[2046] = 16u; /* 4 words */
	msg_q[2047] = SPECTRA_HFI_MSG_SYS_PING_ACK;
	msg_q[0] = 0xdeadbeefu;
	msg_q[1] = 0xcafebabeu;
	/* Partial write (only 2 words visible) -> EAGAIN */
	qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_write_idx = 0u;
	assert(spectra_hfi_ring_read(qtbl, SPECTRA_Q_MSG, msg_q, out, 16u, &rwords) == EAGAIN);
	/* Complete write (4 words visible) -> 0 */
	qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_write_idx = 2u;
	assert(spectra_hfi_ring_read(qtbl, SPECTRA_Q_MSG, msg_q, out, 16u, &rwords) == 0);
	assert(rwords == 4u && out[0] == 16u && out[1] == SPECTRA_HFI_MSG_SYS_PING_ACK &&
	       out[2] == 0xdeadbeefu && out[3] == 0xcafebabeu);
	assert(qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_read_idx == 2u);

	/* Corrupt packet length -> EIO + resync read_idx to write_idx */
	msg_q[2] = 0x12345677u; /* unaligned + oversized */
	qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_write_idx = 6u;
	assert(spectra_hfi_ring_read(qtbl, SPECTRA_Q_MSG, msg_q, out, 16u, &rwords) == EIO);
	assert(qtbl->q_hdr[SPECTRA_Q_MSG].qhdr_read_idx == 6u);

	free(hfi_mem);
	printf("  [PASS] spectra_hfi_qtbl_setup & ring write/read wrap-around/EAGAIN/EIO\n");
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
	/* NULL data / unknown cmd */
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_GET_INFO, NULL, 0, &p1) == EINVAL);
	assert(spectra_dev_ioctl(0, 0xdeadbeefUL, NULL, 0, &p1) == ENOTTY);

	/* GET_INFO before boot */
	struct spectra_device_info info;
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_GET_INFO, (caddr_t)&info, 0, &p1) == 0);
	assert(info.version == SPECTRA_ABI_VERSION);
	assert((info.flags & (SPECTRA_INFO_FW0_PRESENT | SPECTRA_INFO_FW1_PRESENT)) ==
	       (SPECTRA_INFO_FW0_PRESENT | SPECTRA_INFO_FW1_PRESENT));
	assert((info.flags & (SPECTRA_INFO_ICP0_READY | SPECTRA_INFO_ICP1_READY)) == 0);

	/* Invalid boot masks / flags */
	struct spectra_boot_req boot;
	memset(&boot, 0, sizeof(boot));
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_BOOT, (caddr_t)&boot, 0, &p1) == EINVAL);
	boot.core_mask = SPECTRA_CORE_MASK_ALL;
	boot.flags = 1u;
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_BOOT, (caddr_t)&boot, 0, &p1) == EINVAL);

	/* Boot both cores */
	boot.flags = 0u;
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_BOOT, (caddr_t)&boot, 0, &p1) == 0);
	assert(boot.booted_mask == SPECTRA_CORE_MASK_ALL);

	/* Ping both cores */
	for (uint32_t c = 0; c < 2u; c++) {
		struct spectra_ping_req pr = { .core_id = c, .cookie_in = 0x1122334455667700ULL + c };
		assert(spectra_dev_ioctl(0, SPECTRA_IOC_PING, (caddr_t)&pr, 0, &p1) == 0);
		assert(pr.cookie_out == pr.cookie_in && pr.rtt_us == 42u);
	}

	/* Create handles up to SPECTRA_MAX_HANDLES (8), then verify 9th returns EBUSY */
	struct spectra_handle_req hlist[SPECTRA_MAX_HANDLES];
	for (uint32_t i = 0; i < SPECTRA_MAX_HANDLES; i++) {
		memset(&hlist[i], 0, sizeof(hlist[i]));
		hlist[i].core_id = i & 1u;
		hlist[i].handle_type = (i & 1u) == 0 ? SPECTRA_HANDLE_IPE_NON_RT : SPECTRA_HANDLE_OFE_NON_RT;
		assert(spectra_dev_ioctl(0, SPECTRA_IOC_CREATE_HANDLE, (caddr_t)&hlist[i], 0, (i < 4) ? &p1 : &p2) == 0);
		assert(hlist[i].fw_handle != 0);
	}
	struct spectra_handle_req extra = { .core_id = 0, .handle_type = SPECTRA_HANDLE_IPE_NON_RT };
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_CREATE_HANDLE, (caddr_t)&extra, 0, &p1) == EBUSY);

	/* Cross-PID destroy must return ENOENT */
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_DESTROY_HANDLE, (caddr_t)&hlist[0], 0, &p2) == ENOENT);
	/* Owner destroy succeeds */
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_DESTROY_HANDLE, (caddr_t)&hlist[0], 0, &p1) == 0);

	/* dev_close(p1) must reap p1's remaining 3 handles without touching p2's 4 handles */
	uint32_t before_reap = g_mock_destroy_calls;
	assert(spectra_dev_close(0, 0, 0, &p1) == 0);
	assert(g_mock_destroy_calls == before_reap + 3u);

	assert(spectra_dev_ioctl(0, SPECTRA_IOC_GET_INFO, (caddr_t)&info, 0, &p2) == 0);
	assert(info.active_handles[0] + info.active_handles[1] == 4u);

	/* SHUTDOWN must destroy p2's remaining 4 handles and power down both cores */
	uint32_t sd_mask = SPECTRA_CORE_MASK_ALL;
	assert(spectra_dev_ioctl(0, SPECTRA_IOC_SHUTDOWN, (caddr_t)&sd_mask, 0, &p2) == 0);
	assert(g_mock_destroy_calls == before_reap + 7u);
	assert(g_mock_shutdown_calls == 2u);
	printf("  [PASS] /dev/redwood-spectra ioctl state machine, handle cap & PID reaping\n");
}

int
main(int argc, char **argv)
{
	const char *fw0 = argc >= 2 ? argv[1] : "";
	const char *fw1 = argc >= 3 ? argv[2] : "";
	printf("[test_spectra_t141_host] Running Spectra Titan 980 Phase 1 ASan+UBSan tests...\n");
	test_mbn_parser_and_loader(fw0, fw1);
	test_hfi_qtbl_and_rings();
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

    # Hygiene audit: zero stale 'annibale' strings in Spectra files
    for rel in (
        "patches/xnu-12377/added/bsd/sys/nx789j_spectra.h",
        "patches/xnu-12377/added/bsd/dev/nx789j_spectra_private.h",
        "patches/xnu-12377/added/bsd/dev/nx789j_spectra_hw.c",
        "patches/xnu-12377/added/bsd/dev/nx789j_spectra.c",
        "userland/spectra_test.c",
    ):
        txt = (repo / rel).read_text(encoding="utf-8", errors="ignore")
        assert "annibale" not in txt.lower(), f"stale identifier in {rel}"

    with tempfile.TemporaryDirectory(prefix="spectra_t141_host_") as td:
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
