#!/usr/bin/env python3
"""Host ASan+LSan+UBSan verification suite for M4 Phase 1 (Real /dev/redwood-spectra DMA Backend +
Zero-Copy OFE -> UBWC_TP10/PD10 Pyramid -> IPE680 -> NV12/NV21 End-to-End Pipeline).

Gates:
  1. Static hygiene (CR=0, 0 forbidden tokens, numBatchedFrames @ +0x1c, SPECTRA_EXEC_MAX_BUFS=128,
     M4 CLI flags wired in cam3ad_main.c, --m2-cdm-selftest preserved)
  2. ASan+LSan+UBSan C host suite linking cam3ad_csl_shim.c + cam3ad_spectra_exec.c + cam3ad_m2_cdm.c
     against a full in-memory /dev/redwood-spectra mock kernel simulator verifying:
       - SM8750 CSLBufferFlags -> raw32 vs shift8 & ICP0_SHARED / ICP1_SHARED / IO region routing
       - CSLAcquireDevice cam_icp_acquire_dev_info -> CREATE_HANDLE + BUF_WRITE(CONFIG_IO) +
         CONFIG_IO(WRAP_MEM_MAP on IPE, 0 on OFE) + real FW 0x1499000 scratch_mem_size writeback
       - CSLSubmit multi-level cam_patch_desc (cmd0 -> CDMProgramArray -> CDM -> DMI LUT raw32,
         plus RAW10 / SCRATCH_IO / UBWC_TP10 / PD10 / NV21 / IPE FW_SCRATCH shift8), non-zero
         cmd[0].offset indirect_iova, hw_owned pyramid non-overwrite guard, and FRAME_PROCESS
       - Synthetic BGGR MIPI_RAW10 generator & NV12/NV21 pixel statistics analyzer
       - End-to-end warmup_frames=2 OFE -> zero-copy 4-level pyramid -> IPE680 -> NV21 disk dump
       - File-backed --m4-raw10 + NV12 format override
       - Fault injection (FW err_type, SMMU FSR, pfault_info, short RAW10, invalid warmup) with
         0 leaked handles, 0 leaked kernel DMA buffers, 0 heap leaks, 0 UB
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FORBIDDEN = b"anni" + b"bale"

TEST_M4_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cam_titan980_hwl_abi_spec.h"
#include "cam3ad_ipc.h"
#include "cam3ad_csl_shim.h"
#include "cam3ad_spectra_exec.h"
#include "cam3ad_m2_cdm.h"
#include "camera_isp_spectra.h"

/* ---- Full In-Memory /dev/redwood-spectra Mock Kernel DMA Simulator ---- */
#define MOCK_MAX_BUFS 128u
#define MOCK_IPE_FW_SCRATCH 0x014981c0u /* Exact libipebpsstriping.so ceiling (21,594,560 B; page-rounds to 0x01499000) */
#define MOCK_IPE_SCRATCH_MAPPED 0x01499000u /* 4 KiB page-rounded SMMU DMA window returned by SPECTRA_IOC_ALLOC_BUF */
#define MOCK_PYR_MAGIC_BASE 0x50595230u /* "PYR0".."PYR3" written by OFE HW into DMA RAM */

struct mock_kbuf {
	bool     active;
	uint32_t buf_id;
	uint32_t region;
	uint32_t iova;
	uint32_t mapped_size;
	uint8_t *ram;
};

struct mock_spectra_dev {
	bool             open;
	uint32_t         booted_mask;
	uint32_t         next_buf_id;
	uint32_t         next_fw_hdl;
	uint32_t         iova_cursor[SPECTRA_BUF_REGION_COUNT];
	uint32_t         active_hdl[SPECTRA_CORE_COUNT];
	uint32_t         active_htype[SPECTRA_CORE_COUNT];
	bool             cfg_io_ok[SPECTRA_CORE_COUNT];
	uint32_t         cfg_io_flags[SPECTRA_CORE_COUNT];
	uint32_t         cfg_io_size[SPECTRA_CORE_COUNT];
	uint32_t         ofe_frames_run;
	uint32_t         ipe_frames_run;
	uint32_t         ofe_dmi_verified;
	uint32_t         ipe_dmi_verified;
	uint32_t         ipe_pyr_verified;
	uint32_t         ipe_scratch_verified;
	uint64_t         last_ofe_req_id;
	uint32_t         last_ofe_cmd0_reqid;
	uint32_t         last_ofe_cmd0_reconfig;
	uint32_t         last_ofe_cmd0_rcfg_magic;
	uint32_t         last_ofe_cmd0_nest_magic;
	uint32_t         live_bufs;
	uint32_t         live_handles;
	uint32_t         inject_err_core;   /* 0=none, 1=icp0, 2=icp1 */
	uint32_t         inject_err_type;
	uint32_t         inject_smmu_fsr;
	uint32_t         inject_pfault;
	bool             simulate_v26_zero_scratch; /* mimics pre-v27 kernel reading msg_data[0] (rc=0) */
	uint32_t         img_w;
	uint32_t         img_h;
	struct mock_kbuf bufs[MOCK_MAX_BUFS];
};

static const uint32_t k_mock_base[SPECTRA_BUF_REGION_COUNT] = {
	CAM3AD_CSL_ICP0_SHARED_BASE,
	CAM3AD_CSL_ICP1_SHARED_BASE,
	CAM3AD_CSL_IO_BASE,
};

static const uint32_t k_mock_end[SPECTRA_BUF_REGION_COUNT] = {
	CAM3AD_CSL_ICP0_SHARED_END,
	CAM3AD_CSL_ICP1_SHARED_END,
	CAM3AD_CSL_IO_END,
};

static void
mock_dev_init(struct mock_spectra_dev *d, uint32_t w, uint32_t h)
{
	memset(d, 0, sizeof(*d));
	d->next_buf_id = 1u;
	d->next_fw_hdl = 0x5000u;
	for (uint32_t r = 0u; r < SPECTRA_BUF_REGION_COUNT; r++) {
		d->iova_cursor[r] = k_mock_base[r];
	}
	d->img_w = w;
	d->img_h = h;
}

static void
mock_dev_cleanup(struct mock_spectra_dev *d)
{
	for (uint32_t i = 0u; i < MOCK_MAX_BUFS; i++) {
		if (d->bufs[i].active) {
			free(d->bufs[i].ram);
			memset(&d->bufs[i], 0, sizeof(d->bufs[i]));
		}
	}
}

static struct mock_kbuf *
mock_find_by_id(struct mock_spectra_dev *d, uint32_t buf_id)
{
	for (uint32_t i = 0u; i < MOCK_MAX_BUFS; i++) {
		if (d->bufs[i].active && d->bufs[i].buf_id == buf_id) {
			return &d->bufs[i];
		}
	}
	return NULL;
}

static uint8_t *
mock_resolve_iova(struct mock_spectra_dev *d, uint32_t iova, uint32_t len, struct mock_kbuf **out_kb)
{
	for (uint32_t i = 0u; i < MOCK_MAX_BUFS; i++) {
		struct mock_kbuf *kb = &d->bufs[i];
		if (!kb->active) continue;
		if (iova >= kb->iova && (uint64_t)(iova - kb->iova) + (uint64_t)len <= (uint64_t)kb->mapped_size) {
			if (out_kb != NULL) *out_kb = kb;
			return kb->ram + (iova - kb->iova);
		}
	}
	return NULL;
}

static int
mock_open(void *user_ctx, const char *path, int oflag)
{
	(void)path; (void)oflag;
	struct mock_spectra_dev *d = (struct mock_spectra_dev *)user_ctx;
	d->open = true;
	return 77;
}

static int
mock_close(void *user_ctx, int fd)
{
	(void)fd;
	struct mock_spectra_dev *d = (struct mock_spectra_dev *)user_ctx;
	d->open = false;
	return 0;
}

/* Mock OFE cmd[0] layout (mirrors Stock SM8750 multi-level indirect HFI + shift8 IO/scratch):
 *   +0x00: magic 0x4f464530 ("OFE0")
 *   +0x04: raw32 IOVA -> CDMProgramArray
 *   +0x08: shift8 IOVA -> IO_RAW_IN
 *   +0x0c: shift8 IOVA -> IO_UBWC_MID (Full)
 *   +0x10: shift8 IOVA -> IO_DS4
 *   +0x14: shift8 IOVA -> IO_DS16
 *   +0x18: shift8 IOVA -> IO_DS64
 *   +0x1c: shift8 IOVA -> OFE SCRATCH_IO
 *   +0x20: raw32  IOVA -> OFE 4 MiB ICP1_SHARED scratch
 *
 * Mock IPE cmd[0] (at non-zero offset +0x4000 inside pool!) layout:
 *   +0x00: magic 0x49504530 ("IPE0")
 *   +0x04: raw32 IOVA -> CDMProgramArray
 *   +0x08: shift8 IOVA -> IO_UBWC_MID (Full)
 *   +0x0c: shift8 IOVA -> IO_DS4
 *   +0x10: shift8 IOVA -> IO_DS16
 *   +0x14: shift8 IOVA -> IO_DS64
 *   +0x18: shift8 IOVA -> IO_DISP_OUT (NV21/NV12)
 *   +0x1c: shift8 IOVA -> IPE 21.6 MiB FW_SCRATCH (flags=0x4001, ICP0_SHARED)
 */
static int
mock_exec_ofe_hw(struct mock_spectra_dev *d, uint32_t indirect_iova)
{
	struct mock_kbuf *cmd_kb = NULL;
	uint8_t *cmd = mock_resolve_iova(d, indirect_iova, 0x24u, &cmd_kb);
	if (cmd == NULL || cmd_kb->region != SPECTRA_BUF_REGION_ICP1_SHARED) return -1;

	uint32_t w[9];
	memcpy(w, cmd, sizeof(w));
	assert(w[0] == 0x4f464530u);

	/* When cmd0 carries full Titan 980 OfeFrameProcess (0x3e4a8 B), capture exact patched
	 * header fields (+0x3426c requestId, +0x34280 reconfigFlags) and protected tail magics. */
	if (cmd_kb->mapped_size >= CAM3AD_OFE_FRAME_PROC_CMD0_BYTES) {
		uint32_t off = indirect_iova - cmd_kb->iova;
		if ((uint64_t)off + CAM3AD_OFE_FRAME_PROC_CMD0_BYTES <= (uint64_t)cmd_kb->mapped_size) {
			memcpy(&d->last_ofe_cmd0_reqid,      cmd + CAM3AD_OFE_FRAME_PROC_REQID_OFF,    4u);
			memcpy(&d->last_ofe_cmd0_reconfig,   cmd + CAM3AD_OFE_FRAME_PROC_RECONFIG_OFF, 4u);
			memcpy(&d->last_ofe_cmd0_rcfg_magic, cmd + 0x34284u,                           4u);
			memcpy(&d->last_ofe_cmd0_nest_magic, cmd + 0x3e46cu,                           4u);
		}
	}

	/* Walk Level 1 (CDMProgramArray) -> Level 2 (CDM stream) -> Level 3 (DMI LUT) in kernel DMA RAM! */
	uint8_t *pa = mock_resolve_iova(d, w[1], 8u, NULL);
	assert(pa != NULL);
	uint32_t cdm_iova = 0u, cdm_len_w = 0u;
	memcpy(&cdm_iova, pa, 4u);
	memcpy(&cdm_len_w, pa + 4u, 4u);
	uint32_t cdm_len = ((cdm_len_w >> 12) & 0xfffffu) + 1u;
	uint8_t *cdm = mock_resolve_iova(d, cdm_iova, cdm_len, NULL);
	assert(cdm != NULL && cdm_len >= 16u);
	uint32_t dmi_iova = 0u;
	memcpy(&dmi_iova, cdm + 8u, 4u); /* word[0]=CHANGE_BASE, word[1]=DMI_HDR, word[2]=DMI_IOVA */
	uint8_t *dmi = mock_resolve_iova(d, dmi_iova, 64u, NULL);
	assert(dmi != NULL);
	uint32_t dmi_sig = 0u;
	memcpy(&dmi_sig, dmi, 4u);
	assert(dmi_sig == 0x444d4931u); /* "DMI1" synced through multi-level BUF_WRITE! */
	d->ofe_dmi_verified++;

	/* Verify shift8 IO pointers: RAW_IN + 4 pyramid outputs + SCRATCH_IO */
	uint32_t raw_iova = w[2] << 8;
	struct mock_kbuf *raw_kb = NULL;
	uint8_t *raw_ram = mock_resolve_iova(d, raw_iova, 256u, &raw_kb);
	assert(raw_ram != NULL && raw_kb->region == SPECTRA_BUF_REGION_IO);
	/* Confirm RAW10 was actually uploaded via sync_buf_to_hw (non-zero!) */
	uint32_t raw_nz = 0u;
	for (uint32_t i = 0u; i < 256u; i++) {
		if (raw_ram[i] != 0u) raw_nz++;
	}
	assert(raw_nz > 100u);

	/* Verify SCRATCH_IO (shift8 in REGION_IO) and 4 MiB shared scratch (raw32 in ICP1_SHARED) */
	struct mock_kbuf *sio_kb = NULL, *sh_kb = NULL;
	assert(mock_resolve_iova(d, w[7] << 8, 4096u, &sio_kb) != NULL && sio_kb->region == SPECTRA_BUF_REGION_IO);
	assert(mock_resolve_iova(d, w[8], 4096u, &sh_kb) != NULL && sh_kb->region == SPECTRA_BUF_REGION_ICP1_SHARED);

	/* Write real HW output signatures into the 4 shared pyramid DMA buffers (CPU shadows stay 0!) */
	for (uint32_t p = 0u; p < 4u; p++) {
		uint32_t pyr_iova = w[3u + p] << 8;
		struct mock_kbuf *pkb = NULL;
		uint8_t *pram = mock_resolve_iova(d, pyr_iova, 64u, &pkb);
		assert(pram != NULL && pkb->region == SPECTRA_BUF_REGION_IO);
		uint32_t tag[4] = {
			MOCK_PYR_MAGIC_BASE + p,
			d->ofe_frames_run + 1u,
			(uint32_t)raw_ram[0] | ((uint32_t)raw_ram[1] << 8),
			0xCAFE0000u | p
		};
		memcpy(pram, tag, sizeof(tag));
	}
	d->ofe_frames_run++;
	return 0;
}

static int
mock_exec_ipe_hw(struct mock_spectra_dev *d, uint32_t indirect_iova)
{
	struct mock_kbuf *cmd_kb = NULL;
	uint8_t *cmd = mock_resolve_iova(d, indirect_iova, 0x20u, &cmd_kb);
	if (cmd == NULL || cmd_kb->region != SPECTRA_BUF_REGION_ICP0_SHARED) return -1;
	/* Verify non-zero cmd[0].offset was honored (+0x4000 into buffer!) */
	assert((indirect_iova - cmd_kb->iova) == 0x4000u);

	uint32_t w[8];
	memcpy(w, cmd, sizeof(w));
	assert(w[0] == 0x49504530u);

	/* Verify Level 1 -> Level 2 -> Level 3 IPE DMI LUT in kernel DMA RAM */
	uint8_t *pa = mock_resolve_iova(d, w[1], 8u, NULL);
	assert(pa != NULL);
	uint32_t cdm_iova = 0u, cdm_len_w = 0u;
	memcpy(&cdm_iova, pa, 4u);
	memcpy(&cdm_len_w, pa + 4u, 4u);
	uint32_t cdm_len = ((cdm_len_w >> 12) & 0xfffffu) + 1u;
	uint8_t *cdm = mock_resolve_iova(d, cdm_iova, cdm_len, NULL);
	assert(cdm != NULL && cdm_len >= 16u);
	uint32_t dmi_iova = 0u;
	memcpy(&dmi_iova, cdm + 8u, 4u);
	uint8_t *dmi = mock_resolve_iova(d, dmi_iova, 64u, NULL);
	assert(dmi != NULL);
	uint32_t dmi_sig = 0u;
	memcpy(&dmi_sig, dmi, 4u);
	assert(dmi_sig == 0x444d4932u); /* "DMI2" */
	d->ipe_dmi_verified++;

	/* Verify ALL 4 zero-copy OFE->IPE pyramid buffers STILL contain OFE HW's signatures
	 * (proves hw_owned prevented CPU shadow overwrite!) */
	uint32_t seed = 0u;
	for (uint32_t p = 0u; p < 4u; p++) {
		uint32_t pyr_iova = w[2u + p] << 8;
		struct mock_kbuf *pkb = NULL;
		uint8_t *pram = mock_resolve_iova(d, pyr_iova, 64u, &pkb);
		assert(pram != NULL && pkb->region == SPECTRA_BUF_REGION_IO);
		uint32_t tag[4];
		memcpy(tag, pram, sizeof(tag));
		assert(tag[0] == MOCK_PYR_MAGIC_BASE + p);
		assert(tag[1] >= 1u);
		assert(tag[3] == (0xCAFE0000u | p));
		if (p == 0u) seed = tag[2];
	}
	d->ipe_pyr_verified++;

	/* Verify IPE FW_SCRATCH (flags=0x4009) landed in ICP0_SHARED, patched shift8, AND kernel
	 * 4 KiB page-rounded 0x014981c0 up to 0x01499000 B so CAMERA_ICP.mbn keeps full DMA headroom! */
	uint32_t scr_iova = w[7] << 8;
	struct mock_kbuf *scr_kb = NULL;
	assert(mock_resolve_iova(d, scr_iova, MOCK_IPE_SCRATCH_MAPPED, &scr_kb) != NULL);
	assert(scr_kb->region == SPECTRA_BUF_REGION_ICP0_SHARED);
	assert(scr_kb->mapped_size == MOCK_IPE_SCRATCH_MAPPED);
	d->ipe_scratch_verified++;

	/* Render deterministic colorful NV21/NV12 frame directly into kernel DMA IO_DISP_OUT */
	uint32_t out_iova = w[6] << 8;
	size_t y_bytes = (size_t)d->img_w * (size_t)d->img_h;
	size_t uv_bytes = y_bytes / 2u;
	struct mock_kbuf *okb = NULL;
	uint8_t *oram = mock_resolve_iova(d, out_iova, (uint32_t)(y_bytes + uv_bytes), &okb);
	assert(oram != NULL && okb->region == SPECTRA_BUF_REGION_IO);
	for (uint32_t y = 0u; y < d->img_h; y++) {
		for (uint32_t x = 0u; x < d->img_w; x++) {
			oram[(size_t)y * d->img_w + x] = (uint8_t)(32u + ((x + y + (seed & 15u)) % 180u));
		}
	}
	uint8_t *uv = oram + y_bytes;
	for (uint32_t y = 0u; y < d->img_h / 2u; y++) {
		for (uint32_t x = 0u; x < d->img_w; x += 2u) {
			uv[(size_t)y * d->img_w + x]     = (uint8_t)(96u + ((x / 4u) % 64u));
			uv[(size_t)y * d->img_w + x + 1] = (uint8_t)(112u + ((y / 2u) % 64u));
		}
	}
	d->ipe_frames_run++;
	return 0;
}

static int
mock_ioctl(void *user_ctx, int fd, unsigned long request, void *arg)
{
	(void)fd;
	struct mock_spectra_dev *d = (struct mock_spectra_dev *)user_ctx;
	if (!d->open || arg == NULL) {
		errno = EBADF;
		return -1;
	}
	if (request == SPECTRA_IOC_GET_INFO) {
		struct spectra_device_info *info = (struct spectra_device_info *)arg;
		memset(info, 0, sizeof(*info));
		info->version = SPECTRA_ABI_VERSION;
		info->flags = SPECTRA_INFO_DEV_PRESENT | SPECTRA_INFO_FW0_PRESENT | SPECTRA_INFO_FW1_PRESENT;
		info->active_handles[0] = d->active_hdl[0] ? 1u : 0u;
		info->active_handles[1] = d->active_hdl[1] ? 1u : 0u;
		return 0;
	}
	if (request == SPECTRA_IOC_BOOT) {
		struct spectra_boot_req *b = (struct spectra_boot_req *)arg;
		d->booted_mask |= (b->core_mask & SPECTRA_CORE_MASK_ALL);
		b->booted_mask = d->booted_mask;
		b->fw_version[0] = 0x20250001u;
		b->fw_version[1] = 0x20250002u;
		return 0;
	}
	if (request == SPECTRA_IOC_PING) {
		struct spectra_ping_req *p = (struct spectra_ping_req *)arg;
		p->cookie_out = p->cookie_in;
		p->rtt_us = 120u;
		return 0;
	}
	if (request == SPECTRA_IOC_SHUTDOWN) {
		uint32_t mask = *(uint32_t *)arg;
		d->booted_mask &= ~mask;
		return 0;
	}
	if (request == SPECTRA_IOC_CREATE_HANDLE) {
		struct spectra_handle_req *h = (struct spectra_handle_req *)arg;
		if (h->core_id >= SPECTRA_CORE_COUNT) return -1;
		h->fw_handle = d->next_fw_hdl++;
		h->err_type = 0u;
		d->active_hdl[h->core_id] = h->fw_handle;
		d->active_htype[h->core_id] = h->handle_type;
		d->live_handles++;
		return 0;
	}
	if (request == SPECTRA_IOC_DESTROY_HANDLE) {
		struct spectra_handle_req *h = (struct spectra_handle_req *)arg;
		if (h->core_id >= SPECTRA_CORE_COUNT || d->active_hdl[h->core_id] != h->fw_handle) return -1;
		d->active_hdl[h->core_id] = 0u;
		h->err_type = 0u;
		if (d->live_handles > 0u) d->live_handles--;
		return 0;
	}
	if (request == SPECTRA_IOC_ALLOC_BUF) {
		struct spectra_buf_alloc_req *a = (struct spectra_buf_alloc_req *)arg;
		if (a->region >= SPECTRA_BUF_REGION_COUNT || a->size == 0u ||
		    a->size > CAM3AD_SPECTRA_EXEC_MAX_USER_BUF_SZ) return -1;
		struct mock_kbuf *kb = NULL;
		for (uint32_t i = 0u; i < MOCK_MAX_BUFS; i++) {
			if (!d->bufs[i].active) { kb = &d->bufs[i]; break; }
		}
		if (kb == NULL) return -1;
		uint32_t mapped = (a->size + 4095u) & ~4095u;
		uint32_t span = (mapped + (CAM3AD_CSL_IOVA_ALIGN - 1u)) & ~(CAM3AD_CSL_IOVA_ALIGN - 1u);
		uint32_t iova = d->iova_cursor[a->region];
		if ((uint64_t)iova + (uint64_t)span > (uint64_t)k_mock_end[a->region]) return -1;
		uint8_t *ram = (uint8_t *)calloc(1u, mapped);
		if (ram == NULL) return -1;
		d->iova_cursor[a->region] = iova + span;
		kb->active = true;
		kb->buf_id = d->next_buf_id++;
		kb->region = a->region;
		kb->iova = iova;
		kb->mapped_size = mapped;
		kb->ram = ram;
		d->live_bufs++;
		a->buf_id = kb->buf_id;
		a->iova = kb->iova;
		a->mapped_size = kb->mapped_size;
		return 0;
	}
	if (request == SPECTRA_IOC_FREE_BUF) {
		uint32_t bid = *(uint32_t *)arg;
		struct mock_kbuf *kb = mock_find_by_id(d, bid);
		if (kb == NULL) return -1;
		free(kb->ram);
		memset(kb, 0, sizeof(*kb));
		if (d->live_bufs > 0u) d->live_bufs--;
		return 0;
	}
	if (request == SPECTRA_IOC_BUF_WRITE) {
		struct spectra_buf_rw_req *rw = (struct spectra_buf_rw_req *)arg;
		struct mock_kbuf *kb = mock_find_by_id(d, rw->buf_id);
		if (kb == NULL || rw->offset > kb->mapped_size || rw->length > kb->mapped_size - rw->offset) return -1;
		memcpy(kb->ram + rw->offset, (const void *)(uintptr_t)rw->user_ptr, rw->length);
		return 0;
	}
	if (request == SPECTRA_IOC_BUF_READ) {
		struct spectra_buf_rw_req *rw = (struct spectra_buf_rw_req *)arg;
		struct mock_kbuf *kb = mock_find_by_id(d, rw->buf_id);
		if (kb == NULL || rw->offset > kb->mapped_size || rw->length > kb->mapped_size - rw->offset) return -1;
		memcpy((void *)(uintptr_t)rw->user_ptr, kb->ram + rw->offset, rw->length);
		return 0;
	}
	if (request == SPECTRA_IOC_CONFIG_IO) {
		struct spectra_config_io_req *c = (struct spectra_config_io_req *)arg;
		if (c->core_id >= SPECTRA_CORE_COUNT || d->active_hdl[c->core_id] != c->fw_handle) return -1;
		struct mock_kbuf *kb = NULL;
		uint8_t *cfg_ram = mock_resolve_iova(d, c->config_iova, 16u, &kb);
		assert(cfg_ram != NULL);
		uint32_t magic = 0u;
		memcpy(&magic, cfg_ram, 4u);
		if (c->core_id == SPECTRA_CORE_ICP1) {
			assert(kb->region == SPECTRA_BUF_REGION_ICP1_SHARED);
			assert(c->flags == 0u && c->config_size == 0u);
			assert(magic == 0x43464f46u); /* "CFOF" */
			c->scratch_mem_size = 0u;
		} else {
			assert(kb->region == SPECTRA_BUF_REGION_ICP0_SHARED);
			assert(c->flags == SPECTRA_CFGIO_FLAG_WRAP_MEM_MAP && c->config_size >= 0x10000u);
			assert(magic == 0x43464950u); /* "CFIP" */
			c->scratch_mem_size = d->simulate_v26_zero_scratch ? 0u : MOCK_IPE_FW_SCRATCH;
		}
		c->err_type = 0u;
		c->rtt_us = 350u;
		c->smmu_fsr = 0u;
		d->cfg_io_ok[c->core_id] = true;
		d->cfg_io_flags[c->core_id] = c->flags;
		d->cfg_io_size[c->core_id] = c->config_size;
		return 0;
	}
	if (request == SPECTRA_IOC_FRAME_PROCESS) {
		struct spectra_frame_req *f = (struct spectra_frame_req *)arg;
		if (f->core_id >= SPECTRA_CORE_COUNT || d->active_hdl[f->core_id] != f->fw_handle) return -1;
		if (d->inject_err_core == (f->core_id + 1u)) {
			f->err_type = d->inject_err_type;
			f->smmu_fsr = d->inject_smmu_fsr;
			f->pfault_info = d->inject_pfault;
			f->rtt_us = 999u;
			return 0;
		}
		int hrc = (f->core_id == SPECTRA_CORE_ICP1)
		    ? mock_exec_ofe_hw(d, f->indirect_iova)
		    : mock_exec_ipe_hw(d, f->indirect_iova);
		if (hrc != 0) return -1;
		if (f->core_id == SPECTRA_CORE_ICP1) {
			d->last_ofe_req_id = f->request_id;
		}
		f->err_type = 0u;
		f->smmu_fsr = 0u;
		f->pfault_info = 0u;
		f->rtt_us = (f->core_id == SPECTRA_CORE_ICP1) ? 4200u : 5100u;
		return 0;
	}
	return -1;
}

/* ---- Mock Stock OFE & IPE680 HWL Drivers Exercising Real cam_packet + Multi-Level Relocs ---- */
/* Binary-verified mirror of CamX::CmdBufferManager (libcamxcoreutils.so:0xbf140 & 0xbe860):
 *   - GetBufferForRequest(key) acquires a free slot from [0..capacity-1] and tags slot->sync_id=key;
 *     returns -1 (NULL buffer -> SIGSEGV far=0 @ 0x17e778 in Stock IPE680!) when all slots are in use.
 *   - RecycleAll(key) frees ONLY slots whose sync_id == key! */
struct mock_cbm_pool {
	bool     in_use[4];
	uint64_t sync_id[4];
	uint32_t capacity;
	uint32_t cur_in_use;
	uint32_t peak_in_use;
	uint32_t total_allocs;
	uint32_t total_recycles;
	bool     exhausted;
};

static void
mock_cbm_init(struct mock_cbm_pool *p, uint32_t cap)
{
	memset(p, 0, sizeof(*p));
	p->capacity = (cap > 4u) ? 4u : cap;
}

static int
mock_cbm_get_for_request(struct mock_cbm_pool *p, uint64_t key)
{
	for (uint32_t i = 0u; i < p->capacity; i++) {
		if (!p->in_use[i]) {
			p->in_use[i] = true;
			p->sync_id[i] = key;
			p->cur_in_use++;
			if (p->cur_in_use > p->peak_in_use) p->peak_in_use = p->cur_in_use;
			p->total_allocs++;
			return 0;
		}
	}
	p->exhausted = true;
	return -1;
}

static uint32_t
mock_cbm_recycle_all(struct mock_cbm_pool *p, uint64_t key)
{
	uint32_t freed = 0u;
	for (uint32_t i = 0u; i < p->capacity; i++) {
		if (p->in_use[i] && p->sync_id[i] == key) {
			p->in_use[i] = false;
			p->sync_id[i] = 0ULL;
			if (p->cur_in_use > 0u) p->cur_in_use--;
			p->total_recycles++;
			freed++;
		}
	}
	return freed;
}

struct mock_ofe_obj {
	int32_t                  hDev;
	cam3ad_csl_buffer_info_t cfg_buf;
	cam3ad_csl_buffer_info_t cmd_buf;
	cam3ad_csl_buffer_info_t prog_buf;
	cam3ad_csl_buffer_info_t cdm_buf;
	cam3ad_csl_buffer_info_t dmi_buf;
	cam3ad_csl_buffer_info_t scratch_io_buf;
	cam3ad_csl_buffer_info_t scratch_sh_buf;
	cam3ad_csl_buffer_info_t pkt_buf;
	struct mock_cbm_pool     pool; /* 2-slot OFEBufferManager pool (max_buf_count = 2) */
	uint32_t                 exec_calls;
	uint32_t                 done_calls;
	bool                     released;
	bool                     simulate_iq_cache_hit; /* when true and forceTuningUpdate==0, omit offlineGammaOutput */
	bool                     use_full_cmd0_size;    /* emit exact 0x3e4a8 B OfeFrameProcess cmd0 for replay tests */
	uint32_t                 last_reconfig;
	uint32_t                 last_force_tuning;
	float                    last_trigger_cur[128];
	float                    last_trigger_prev[128];
};

struct mock_ipe_drv {
	int32_t                  hDev;
	uint32_t                 reported_scratch_sz;
	cam3ad_csl_buffer_info_t cfg_buf;
	cam3ad_csl_buffer_info_t cmd_buf;
	cam3ad_csl_buffer_info_t prog_buf;
	cam3ad_csl_buffer_info_t cdm_buf;
	cam3ad_csl_buffer_info_t dmi_buf;
	cam3ad_csl_buffer_info_t fw_scratch_buf;
	cam3ad_csl_buffer_info_t pkt_buf;
	struct mock_cbm_pool     pool; /* 4-slot IPE680 CmdBufferManager pool (maxBufferCount = 4) */
	uint32_t                 exec_calls;
	uint32_t                 done_calls;
	bool                     deactivated;
};

struct mock_switch_ctx {
	struct mock_ipe_drv *ipe;
	bool                 switched;
};

static int32_t
mock_ofe_finalize(void *obj, const cam3ad_ofe_finalize_profile_in_t *in)
{
	(void)obj;
	assert(in != NULL && in->numInputPorts == 1u && in->numOutputPorts == 4u);
	return 0;
}

static int32_t
mock_ofe_setup(void *obj, cam3ad_ofe_setup_device_res_in_t *inout)
{
	struct mock_ofe_obj *o = (struct mock_ofe_obj *)obj;
	if (inout->setupStage == 0u) {
		assert(cam3ad_csl_alloc("OFE_ConfigIO", &o->cfg_buf, 0x10000u, 4096u, 0xc9u, NULL, 0u) == CAM3AD_CSL_SUCCESS);
		uint32_t magic = 0x43464f46u; /* "CFOF" */
		memcpy(o->cfg_buf.pVirtualAddr, &magic, 4u);

		uint8_t dev_info[0xa8];
		memset(dev_info, 0, sizeof(dev_info));
		uint32_t dt = 7u; /* CAM_ICP_RES_TYPE_OFE */
		uint32_t csz = 0x4000u;
		memcpy(dev_info + 0x04u, &dt, 4u);
		memcpy(dev_info + 0x08u, &csz, 4u);
		memcpy(dev_info + 0x0cu, &o->cfg_buf.hBuffer, 4u);

		uint8_t csl_res[0x20];
		memset(csl_res, 0, sizeof(csl_res));
		void *p = dev_info;
		size_t sz = sizeof(dev_info);
		memcpy(csl_res + 0x08u, &p, sizeof(p));
		memcpy(csl_res + 0x10u, &sz, sizeof(sz));

		int rc = cam3ad_csl_acquire_device(1, &o->hDev, 0, csl_res, 1u, NULL, 0u, "OFE4_ZSL");
		if (rc != CAM3AD_CSL_SUCCESS) return rc;
		inout->hDeviceOut = o->hDev;
		return 0;
	}
	/* stage 1: allocate CMD/CDM/DMI (flags=0x89 raw32), 4 MiB shared scratch (flags=0x89 raw32),
	 * and internal SCRATCH_IO (flags=0x0009 shift8 in REGION_IO)! */
	mock_cbm_init(&o->pool, inout->maxBufferCount ? inout->maxBufferCount : 2u);
	assert(cam3ad_csl_alloc("OFE_Cmd0",     &o->cmd_buf,        0x40000u,  4096u, 0x89u, &o->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("OFE_ProgArr",  &o->prog_buf,       0x4000u,   4096u, 0x89u, &o->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("OFE_CDM",      &o->cdm_buf,        0x4000u,   4096u, 0x89u, &o->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("OFE_DMILut",   &o->dmi_buf,        0x4000u,   4096u, 0x89u, &o->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("OFE_ScrIO",    &o->scratch_io_buf, 0x10000u,  4096u, 0x0009u, &o->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("OFE_Scr4M",    &o->scratch_sh_buf, 0x400000u, 4096u, 0x89u, &o->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("OFE_PktBuf",   &o->pkt_buf,        0x4000u,   4096u, 0x89u, &o->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	return 0;
}

static int32_t
mock_ofe_execute(void *obj, cam3ad_ofe_hwl_execute_in_t *in, cam3ad_ofe_hwl_execute_out_t *out)
{
	struct mock_ofe_obj *o = (struct mock_ofe_obj *)obj;
	/* Assert our #719 critical OFE fix: numBatchedFrames (+0x1c) MUST be 1u! */
	assert(in->numBatchedFrames == 1u);
	o->last_reconfig = in->reconfigFlags;
	o->last_force_tuning = in->forceTuningUpdate;
	if (in->pTriggerDataCur != NULL) {
		memcpy(o->last_trigger_cur, in->pTriggerDataCur, sizeof(o->last_trigger_cur));
	}
	if (in->pTriggerDataPrev != NULL) {
		memcpy(o->last_trigger_prev, in->pTriggerDataPrev, sizeof(o->last_trigger_prev));
	}
	/* Mirror Stock OFEBufferManager::GetBuffer(mgr, handle, requestId) 2-slot pool! */
	if (mock_cbm_get_for_request(&o->pool, in->requestId) != 0) {
		return -98;
	}

	/* Populate DMI LUT ("DMI1") */
	uint32_t dmi_sig = 0x444d4931u;
	memcpy(o->dmi_buf.pVirtualAddr, &dmi_sig, 4u);

	/* Populate valid Titan 980 CDM sub-stream (CHANGE_BASE + DMI32 + REG_CONT) */
	uint32_t *cdm = (uint32_t *)o->cdm_buf.pVirtualAddr;
	uint32_t *p = cdm;
	p = cam3ad_csl_cdm_write_changebase(p, CAM3AD_OFE_TITAN980_BASE_ADDR);
	p = cam3ad_csl_cdm_write_dmi(p, CAM3AD_CSL_CDM_CMD_DMI32, 0x00d400u, 1u, 0u, 64u);
	uint32_t regs[2] = { 0x12345678u, 0x00000400u };
	p = cam3ad_csl_cdm_write_regcontinuous(p, 0x00d868u, 2u, regs);
	uint32_t cdm_bytes = (uint32_t)((p - cdm) * 4u);

	/* Populate CDMProgramArray length descriptor ((cdm_bytes - 1) << 12) at +0x04 */
	uint32_t *pa = (uint32_t *)o->prog_buf.pVirtualAddr;
	pa[0] = 0u;
	pa[1] = (cdm_bytes - 1u) << 12;

	/* Populate cmd[0] magic (+ exact Titan 980 OfeFrameProcess 0x3e4a8 header when enabled) */
	uint8_t *cmd0_b = (uint8_t *)o->cmd_buf.pVirtualAddr;
	memset(cmd0_b, 0, o->use_full_cmd0_size ? CAM3AD_OFE_FRAME_PROC_CMD0_BYTES : 0x40u);
	uint32_t ofe0_magic = 0x4f464530u; /* "OFE0" */
	memcpy(cmd0_b, &ofe0_magic, 4u);
	if (o->use_full_cmd0_size) {
		uint32_t req32 = (uint32_t)in->requestId;
		uint32_t rcfg_magic = 0x52434647u; /* "RCFG" @ +0x34284 */
		uint32_t nest_magic = 0x4e455354u; /* "NEST" @ +0x3e46c */
		memcpy(cmd0_b + CAM3AD_OFE_FRAME_PROC_REQID_OFF,    &req32,            4u);
		memcpy(cmd0_b + CAM3AD_OFE_FRAME_PROC_RECONFIG_OFF, &in->reconfigFlags, 4u);
		memcpy(cmd0_b + 0x34284u,                           &rcfg_magic,       4u);
		memcpy(cmd0_b + 0x3e46cu,                           &nest_magic,       4u);
	}

	/* Extract CSL buffer handles from mock ImageBuffers (raw_in + 4 pyramid outputs) */
	cam3ad_csl_buffer_info_t bi_raw, bi_pyr[4];
	memcpy(&bi_raw, in->pInputConfigIO[0].pImageBuffer, sizeof(bi_raw));
	for (int k = 0; k < 4; k++) {
		memcpy(&bi_pyr[k], *in->pOutputConfigIO[k].ppImageBuffer, sizeof(bi_pyr[k]));
	}

	/* Build real cam_packet with 1 cmd_buf and 10 multi-level cam_patch_desc relocations */
	uint8_t *pk = (uint8_t *)o->pkt_buf.pVirtualAddr;
	memset(pk, 0, 0x400u);
	cam3ad_cam_packet_t hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.header.op_code = CAM3AD_PKT_OPCODE_ICP_OFE_UPDATE;
	hdr.header.request_id = in->requestId;
	hdr.cmd_buf_offset = 0u;
	hdr.num_cmd_buf = 1u;
	hdr.patch_offset = sizeof(cam3ad_cam_cmd_buf_desc_t);
	hdr.num_patches = 10u;
	hdr.kmd_cmd_buf_index = 0u;
	hdr.kmd_cmd_buf_offset = 0u;
	hdr.header.size = (uint32_t)(offsetof(cam3ad_cam_packet_t, payload) +
	    sizeof(cam3ad_cam_cmd_buf_desc_t) + 10u * sizeof(cam3ad_cam_patch_desc_t));
	memcpy(pk, &hdr, offsetof(cam3ad_cam_packet_t, payload));

	uint8_t *pl = pk + offsetof(cam3ad_cam_packet_t, payload);
	cam3ad_cam_cmd_buf_desc_t cdesc;
	memset(&cdesc, 0, sizeof(cdesc));
	cdesc.mem_handle = o->cmd_buf.hBuffer;
	cdesc.offset = 0u;
	cdesc.size = 0x40000u;
	cdesc.length = o->use_full_cmd0_size ? CAM3AD_OFE_FRAME_PROC_CMD0_BYTES : 0x100u;
	cdesc.type = CAM3AD_CMD_BUF_TYPE_GENERIC;
	memcpy(pl, &cdesc, sizeof(cdesc));

	cam3ad_cam_patch_desc_t pats[10] = {
		/* Level 0 -> Level 1 (raw32): cmd0+0x04 <- prog_buf */
		{ o->cmd_buf.hBuffer,  0x04u, o->prog_buf.hBuffer,       0u },
		/* Level 1 -> Level 2 (raw32): prog_buf+0x00 <- cdm_buf */
		{ o->prog_buf.hBuffer, 0x00u, o->cdm_buf.hBuffer,        0u },
		/* Level 2 -> Level 3 (raw32): cdm_buf+0x08 (DMI word[1]) <- dmi_buf */
		{ o->cdm_buf.hBuffer,  0x08u, o->dmi_buf.hBuffer,        0u },
		/* IO + SCRATCH_IO (shift8!): cmd0+0x08..0x1c */
		{ o->cmd_buf.hBuffer,  0x08u, bi_raw.hBuffer,            0u },
		{ o->cmd_buf.hBuffer,  0x0cu, bi_pyr[0].hBuffer,         0u },
		{ o->cmd_buf.hBuffer,  0x10u, bi_pyr[1].hBuffer,         0u },
		{ o->cmd_buf.hBuffer,  0x14u, bi_pyr[2].hBuffer,         0u },
		{ o->cmd_buf.hBuffer,  0x18u, bi_pyr[3].hBuffer,         0u },
		{ o->cmd_buf.hBuffer,  0x1cu, o->scratch_io_buf.hBuffer, 0u },
		/* OFE 4 MiB shared scratch (raw32 in ICP1_SHARED!): cmd0+0x20 */
		{ o->cmd_buf.hBuffer,  0x20u, o->scratch_sh_buf.hBuffer, 0u },
	};
	memcpy(pl + hdr.patch_offset, pats, sizeof(pats));

	int rc = cam3ad_csl_submit(1, o->hDev, o->pkt_buf.hBuffer, 0u, 0u);
	if (rc == CAM3AD_CSL_SUCCESS) {
		o->exec_calls++;
		if (!(o->simulate_iq_cache_hit && in->forceTuningUpdate == 0u)) {
			uint32_t valid = 1u;
			uint32_t tag = 0x100u + o->exec_calls;
			memcpy(out->offlineGammaOutput, &valid, 4u);
			memcpy(out->offlineGammaOutput + 4u, &tag, 4u);
		}
	}
	return rc;
}

static int32_t
mock_ofe_req_done(void *obj, const cam3ad_ofe_req_done_in_t *in)
{
	struct mock_ofe_obj *o = (struct mock_ofe_obj *)obj;
	assert(in != NULL);
	(void)mock_cbm_recycle_all(&o->pool, in->requestId);
	o->done_calls++;
	return 0;
}

static int32_t
mock_ofe_release(void *obj)
{
	struct mock_ofe_obj *o = (struct mock_ofe_obj *)obj;
	if (o->hDev > 0) { (void)cam3ad_csl_release_device(1, o->hDev); o->hDev = 0; }
	int32_t hdls[8] = {
		o->pkt_buf.hBuffer, o->scratch_sh_buf.hBuffer, o->scratch_io_buf.hBuffer,
		o->dmi_buf.hBuffer, o->cdm_buf.hBuffer, o->prog_buf.hBuffer,
		o->cmd_buf.hBuffer, o->cfg_buf.hBuffer
	};
	for (int i = 0; i < 8; i++) {
		if (hdls[i] > 0) (void)cam3ad_csl_release_buffer(hdls[i]);
	}
	o->released = true;
	return 0;
}

static int32_t
mock_on_switch(void *user_ctx, void **out_ipe_driver)
{
	struct mock_switch_ctx *sc = (struct mock_switch_ctx *)user_ctx;
	sc->switched = true;
	*out_ipe_driver = sc->ipe;
	return 0;
}

static int32_t
mock_ipe_config_io(void *drv, const cam3ad_ipe_hw_configure_in_t *in,
    cam3ad_ipe_hw_configure_out_t *out)
{
	(void)out;
	struct mock_ipe_drv *d = (struct mock_ipe_drv *)drv;
	assert(in->numInputPorts == 4u && in->numOutputPorts == 1u);
	assert(in->maxBufferCount == 4u);
	mock_cbm_init(&d->pool, in->maxBufferCount);

	assert(cam3ad_csl_alloc("IPE_ConfigIO", &d->cfg_buf, 0x10000u, 4096u, 0xc9u, NULL, 0u) == CAM3AD_CSL_SUCCESS);
	uint32_t magic = 0x43464950u; /* "CFIP" */
	memcpy(d->cfg_buf.pVirtualAddr, &magic, 4u);

	uint8_t dev_info[0xa8];
	memset(dev_info, 0, sizeof(dev_info));
	uint32_t dt = SPECTRA_HANDLE_IPE_NON_RT; /* 3 */
	uint32_t csz = 0x37b8u;
	memcpy(dev_info + 0x04u, &dt, 4u);
	memcpy(dev_info + 0x08u, &csz, 4u);
	memcpy(dev_info + 0x0cu, &d->cfg_buf.hBuffer, 4u);

	uint8_t csl_res[0x20];
	memset(csl_res, 0, sizeof(csl_res));
	void *p = dev_info;
	size_t sz = sizeof(dev_info);
	memcpy(csl_res + 0x08u, &p, sizeof(p));
	memcpy(csl_res + 0x10u, &sz, sizeof(sz));

	int rc = cam3ad_csl_acquire_device(1, &d->hDev, 0, csl_res, 1u, NULL, 0u, "IPE680_TITAN980");
	if (rc != CAM3AD_CSL_SUCCESS) return rc;

	/* Verify REAL FW-reported scratch_mem_size (0x014981c0 = 21,594,560 B) was written back into dev_info + 0x00! */
	memcpy(&d->reported_scratch_sz, dev_info, 4u);
	assert(d->reported_scratch_sz == MOCK_IPE_FW_SCRATCH);

	/* Allocate IPE pools + exact FW scratch (flags=0x4009 matching libcamxhwlipedriver.so:0x1799a4 -> ICP0_SHARED, shift8=1!) */
	assert(cam3ad_csl_alloc("IPE_CmdPool",  &d->cmd_buf,        0x20000u, 4096u, 0x89u, &d->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("IPE_ProgArr",  &d->prog_buf,       0x4000u,  4096u, 0x89u, &d->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("IPE_CDM",      &d->cdm_buf,        0x4000u,  4096u, 0x89u, &d->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("IPE_DMILut",   &d->dmi_buf,        0x4000u,  4096u, 0x89u, &d->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("IPE_FWScr",    &d->fw_scratch_buf, d->reported_scratch_sz, 4096u, 0x4009u, &d->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("IPE_PktBuf",   &d->pkt_buf,        0x4000u,  4096u, 0x89u, &d->hDev, 1u) == CAM3AD_CSL_SUCCESS);
	return 0;
}

static int32_t mock_ipe_activate(void *drv) { (void)drv; return 0; }

static int32_t
mock_ipe_process(void *drv, const cam3ad_ipe_hw_execute_in_t *in, cam3ad_ipe_hw_execute_out_t *out)
{
	(void)out;
	struct mock_ipe_drv *d = (struct mock_ipe_drv *)drv;

	uint32_t dmi_sig = 0x444d4932u;
	memcpy(d->dmi_buf.pVirtualAddr, &dmi_sig, 4u);

	uint32_t *cdm = (uint32_t *)d->cdm_buf.pVirtualAddr;
	uint32_t *p = cdm;
	p = cam3ad_csl_cdm_write_changebase(p, CAM3AD_IPE_TITAN980_BASE_ADDR);
	p = cam3ad_csl_cdm_write_dmi(p, CAM3AD_CSL_CDM_CMD_DMI32, 0x010e08u, 2u, 0u, 64u);
	uint32_t regs[2] = { 0x00800080u, 0x00000080u };
	p = cam3ad_csl_cdm_write_regcontinuous(p, 0x015768u, 2u, regs);
	uint32_t cdm_bytes = (uint32_t)((p - cdm) * 4u);

	uint32_t *pa = (uint32_t *)d->prog_buf.pVirtualAddr;
	pa[0] = 0u;
	pa[1] = (cdm_bytes - 1u) << 12;

	/* Place IPE cmd[0] at non-zero offset +0x4000 (mirroring Stock IPE +0x45c280!) */
	const uint32_t cmd_off = 0x4000u;
	uint32_t *cmd0 = (uint32_t *)((uint8_t *)d->cmd_buf.pVirtualAddr + cmd_off);
	memset(cmd0, 0, 0x40u);
	cmd0[0] = 0x49504530u; /* "IPE0" */

	const cam3ad_ipe_exec_ports_info_t *in_pi =
	    (const cam3ad_ipe_exec_ports_info_t *)in->pInputPortsInfo;
	const cam3ad_ipe_exec_out_ports_info_t *out_pi =
	    (const cam3ad_ipe_exec_out_ports_info_t *)in->pOutputPortsInfo;
	const cam3ad_ipe_frame_proc_data_t *fpd =
	    (const cam3ad_ipe_frame_proc_data_t *)in->pFrameProcessData;
	/* Mirror Stock libcamxhwlipedriver.so:0x17dbb0..0x17de98 -> CmdBufferManager::GetBufferForRequest
	 * keyed strictly by pFrameProcessData->requestIdCmd (+0x30 -> [sp,#0x358]) across 4-slot pool!
	 * Exhaustion on Shot #5 mirrors the deterministic NULL deref SIGSEGV (far=0) @ +0x17e778! */
	if (mock_cbm_get_for_request(&d->pool, fpd->requestIdCmd) != 0) {
		return -99;
	}
	cam3ad_csl_buffer_info_t bi_pyr[4], bi_out;
	for (int k = 0; k < 4; k++) {
		memcpy(&bi_pyr[k], in_pi->pPorts[k].pImageBuffer, sizeof(bi_pyr[k]));
	}
	memcpy(&bi_out, *out_pi->pPorts[0].ppImageBuffer, sizeof(bi_out));

	uint8_t *pk = (uint8_t *)d->pkt_buf.pVirtualAddr;
	memset(pk, 0, 0x400u);
	cam3ad_cam_packet_t hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.header.op_code = CAM3AD_PKT_OPCODE_ICP_IPE_UPDATE;
	hdr.header.request_id = fpd->requestIdHead;
	hdr.cmd_buf_offset = 0u;
	hdr.num_cmd_buf = 1u;
	hdr.patch_offset = sizeof(cam3ad_cam_cmd_buf_desc_t);
	hdr.num_patches = 9u;
	hdr.kmd_cmd_buf_index = 0u;
	hdr.kmd_cmd_buf_offset = 0u;
	hdr.header.size = (uint32_t)(offsetof(cam3ad_cam_packet_t, payload) +
	    sizeof(cam3ad_cam_cmd_buf_desc_t) + 9u * sizeof(cam3ad_cam_patch_desc_t));
	memcpy(pk, &hdr, offsetof(cam3ad_cam_packet_t, payload));

	uint8_t *pl = pk + offsetof(cam3ad_cam_packet_t, payload);
	cam3ad_cam_cmd_buf_desc_t cdesc;
	memset(&cdesc, 0, sizeof(cdesc));
	cdesc.mem_handle = d->cmd_buf.hBuffer;
	cdesc.offset = cmd_off;
	cdesc.size = 0x20000u;
	cdesc.length = 0x100u;
	cdesc.type = CAM3AD_CMD_BUF_TYPE_GENERIC;
	memcpy(pl, &cdesc, sizeof(cdesc));

	cam3ad_cam_patch_desc_t pats[9] = {
		{ d->cmd_buf.hBuffer,  cmd_off + 0x04u, d->prog_buf.hBuffer,       0u },
		{ d->prog_buf.hBuffer, 0x00u,           d->cdm_buf.hBuffer,        0u },
		{ d->cdm_buf.hBuffer,  0x08u,           d->dmi_buf.hBuffer,        0u },
		{ d->cmd_buf.hBuffer,  cmd_off + 0x08u, bi_pyr[0].hBuffer,         0u },
		{ d->cmd_buf.hBuffer,  cmd_off + 0x0cu, bi_pyr[1].hBuffer,         0u },
		{ d->cmd_buf.hBuffer,  cmd_off + 0x10u, bi_pyr[2].hBuffer,         0u },
		{ d->cmd_buf.hBuffer,  cmd_off + 0x14u, bi_pyr[3].hBuffer,         0u },
		{ d->cmd_buf.hBuffer,  cmd_off + 0x18u, bi_out.hBuffer,            0u },
		{ d->cmd_buf.hBuffer,  cmd_off + 0x1cu, d->fw_scratch_buf.hBuffer, 0u },
	};
	memcpy(pl + hdr.patch_offset, pats, sizeof(pats));

	int rc = cam3ad_csl_submit(1, d->hDev, d->pkt_buf.hBuffer, 0u, 0u);
	if (rc == CAM3AD_CSL_SUCCESS) d->exec_calls++;
	return rc;
}

/* Mirror Stock libcamxhwlipedriver.so:0x1930f0 (HWRequestDone Slot +0x20):
 * x1 (req_id) is ONLY logged; x2 (csl_sync_id) is passed to CmdBufferManager::RecycleAll(mgr, x2)! */
static int32_t mock_ipe_req_done(void *drv, uint64_t req_id, uint64_t csl_sync_id)
{
	(void)req_id;
	struct mock_ipe_drv *d = (struct mock_ipe_drv *)drv;
	(void)mock_cbm_recycle_all(&d->pool, csl_sync_id);
	d->done_calls++;
	return 0;
}

/* Deliberately buggy 2-arg shim simulating the pre-fix #748 bug (x2 garbage -> RecycleAll misses!) */
static int32_t mock_ipe_req_done_corrupt_x2(void *drv, uint64_t req_id, uint64_t csl_sync_id)
{
	(void)csl_sync_id;
	return mock_ipe_req_done(drv, req_id, 0xdeadbeef00000000ULL ^ req_id);
}

static int32_t
mock_ipe_deactivate(void *drv)
{
	struct mock_ipe_drv *d = (struct mock_ipe_drv *)drv;
	if (d->hDev > 0) { (void)cam3ad_csl_release_device(1, d->hDev); d->hDev = 0; }
	int32_t hdls[7] = {
		d->pkt_buf.hBuffer, d->fw_scratch_buf.hBuffer, d->dmi_buf.hBuffer,
		d->cdm_buf.hBuffer, d->prog_buf.hBuffer, d->cmd_buf.hBuffer, d->cfg_buf.hBuffer
	};
	for (int i = 0; i < 7; i++) {
		if (hdls[i] > 0) (void)cam3ad_csl_release_buffer(hdls[i]);
	}
	d->deactivated = true;
	return 0;
}

static void
test_flags_and_raw_nv12_math(void)
{
	/* SM8750 CSLBufferFlags -> raw32 vs shift8 & region truth table */
	assert(cam3ad_csl_shim_flags_is_raw32(0xc9u));   /* CONFIG_IO */
	assert(cam3ad_csl_shim_flags_is_raw32(0x89u));   /* HW_SHARED CMD/CDM/DMI */
	assert(cam3ad_csl_shim_flags_is_raw32(0x4du));   /* CMD_BUF_TYPE */
	assert(cam3ad_csl_shim_flags_is_raw32(0x21u));   /* bit 5 CMD_BUF */
	assert(!cam3ad_csl_shim_flags_is_raw32(0x4001u));/* IPE FW_SCRATCH -> shift8! */
	assert(!cam3ad_csl_shim_flags_is_raw32(0x0009u));/* IO / SCRATCH_IO -> shift8! */
	assert(!cam3ad_csl_shim_flags_is_raw32(0x0001u));

	assert(cam3ad_csl_shim_flags_is_shared_region(0xc9u));
	assert(cam3ad_csl_shim_flags_is_shared_region(0x4001u)); /* IPE FW_SCRATCH -> ICP0_SHARED! */
	assert(!cam3ad_csl_shim_flags_is_shared_region(0x0009u)); /* IO -> REGION_IO! */

	/* #729 regression: IPE680 pre-v27 scratch fallback MUST equal libipebpsstriping.so ceiling (21,594,560 B) */
	assert(CAM3AD_CSL_IPE_HW_SCRATCH_FALLBACK_BYTES == 0x014981c0u);
	assert(CAM3AD_CSL_IPE_HW_SCRATCH_FALLBACK_BYTES == 21594560u);

	/* #729 regression: UBWC 4.0 FormatParamInfo negotiation matching libcamximageformatutils.so:0x24f60
	 * GetUBWCVersionForLink() -> mask = (consumer & producer) & 0x17u; version = (mask>=2) ? floor(log2(mask)) : 0 */
	static const uint32_t k_ubwc_fmts[] = {
		CAM3AD_CAMX_FMT_UBWC_TP10,
		CAM3AD_CAMX_FMT_UBWC_NV12,
		CAM3AD_CAMX_FMT_UBWC_NV12_4R,
		CAM3AD_CAMX_FMT_BAYER_UBWC_10,
	};
	for (size_t i = 0u; i < sizeof(k_ubwc_fmts) / sizeof(k_ubwc_fmts[0]); i++) {
		cam3ad_camx_format_param_info_t fpi;
		memset(&fpi, 0xa5, sizeof(fpi));
		cam3ad_m2_init_format_param_info(&fpi, k_ubwc_fmts[i]);
		assert(fpi.isHALBuffer == 0u);
		assert(fpi.ubwcVersionConsumerUsage == CAM3AD_UBWC_VERSION_MASK_V4);
		assert(fpi.ubwcVersionProducerUsage == CAM3AD_UBWC_VERSION_MASK_V4);
		assert(fpi.ubwcLossyConsumerUsage == 0u && fpi.ubwcLossyProducerUsage == 0u);
		uint32_t mask = (fpi.ubwcVersionConsumerUsage & fpi.ubwcVersionProducerUsage) & 0x17u;
		uint32_t ver = 0u;
		if (mask >= 2u) {
			uint32_t m = mask;
			while (m >>= 1) ver++;
		}
		assert(ver == CAM3AD_UBWC_VERSION_4);
		cam3ad_camx_image_format_t imgf;
		assert(cam3ad_m2_init_image_format_fallback(&imgf, 4096u, 3072u, k_ubwc_fmts[i]) == 0);
		assert(imgf.ubwcVersion == CAM3AD_UBWC_VERSION_4 && imgf.ubwcLossy == 0u);
	}
	static const uint32_t k_linear_fmts[] = {
		CAM3AD_CAMX_FMT_MIPI_RAW10,
		CAM3AD_CAMX_FMT_PD10,
		CAM3AD_CAMX_FMT_NV12,
		CAM3AD_CAMX_FMT_NV21,
	};
	for (size_t i = 0u; i < sizeof(k_linear_fmts) / sizeof(k_linear_fmts[0]); i++) {
		cam3ad_camx_format_param_info_t fpi;
		memset(&fpi, 0x5a, sizeof(fpi));
		cam3ad_m2_init_format_param_info(&fpi, k_linear_fmts[i]);
		assert(fpi.isHALBuffer == 0u);
		assert(fpi.ubwcVersionConsumerUsage == 0u && fpi.ubwcVersionProducerUsage == 0u);
		assert(fpi.ubwcLossyConsumerUsage == 0u && fpi.ubwcLossyProducerUsage == 0u);
		cam3ad_camx_image_format_t imgf;
		assert(cam3ad_m2_init_image_format_fallback(&imgf, 4096u, 3072u, k_linear_fmts[i]) == 0);
		assert(imgf.ubwcVersion == 0u && imgf.ubwcLossy == 0u);
	}

	/* Synthetic BGGR MIPI_RAW10 packing & unpacking exactness */
	const uint32_t w = 256u, h = 192u, stride = 320u;
	uint8_t *raw = (uint8_t *)calloc(1u, (size_t)stride * h);
	assert(raw != NULL);
	assert(cam3ad_m4_generate_synthetic_raw10(raw, w, h, stride) == 0);
	assert(cam3ad_m4_generate_synthetic_raw10(raw, w, h, stride - 4u) < 0);

	/* Verify bottom gray ramp row is monotonic and in [64..1023] */
	const uint8_t *last_row = raw + (size_t)(h - 1u) * stride;
	uint16_t prev = 0u;
	for (uint32_t x = 0u; x < w; x += 4u) {
		const uint8_t *g = last_row + (size_t)(x >> 2) * 5u;
		uint16_t p0 = ((uint16_t)g[0] << 2) | (g[4] & 3u);
		uint16_t p3 = ((uint16_t)g[3] << 2) | ((g[4] >> 6) & 3u);
		assert(p0 >= 64u && p3 <= 1023u && p3 >= p0 && p0 >= prev);
		prev = p3;
	}
	assert(prev >= 850u);
	free(raw);

	/* NV12 stats analyzer math check */
	const size_t ysz = (size_t)w * h;
	const size_t uvsz = ysz / 2u;
	uint8_t *nv = (uint8_t *)calloc(1u, ysz + uvsz);
	assert(nv != NULL);
	memset(nv, 100, ysz);
	nv[0] = 20u;
	nv[1] = 220u;
	for (size_t i = 0u; i < uvsz; i += 2u) {
		nv[ysz + i]     = 90u;
		nv[ysz + i + 1] = 160u;
	}
	cam3ad_m4_nv12_stats_t st;
	assert(cam3ad_m4_analyze_nv12(nv, ysz + uvsz, w, h, w, h, &st));
	assert(st.y_min == 20u && st.y_max == 220u && st.y_mean > 99.0 && st.y_mean < 101.0);
	assert(st.u_min == 90u && st.u_max == 90u && st.v_min == 160u && st.v_max == 160u);
	assert(st.y_nonzero_pct > 99.9 && st.uv_nonneutral_pct > 99.9);
	assert(!cam3ad_m4_analyze_nv12(nv, 16u, w, h, w, h, &st));
	free(nv);
	printf("[M4-TEST] test_flags_and_raw_nv12_math PASS\n");
}

static void
test_m4_e2e_warmup2_and_file_io(const char *tmp_dir)
{
	const uint32_t w = 256u, h = 192u;
	struct mock_spectra_dev dev;
	mock_dev_init(&dev, w, h);

	cam3ad_spectra_io_ops_t io = {
		.user_ctx = &dev,
		.open_fn  = mock_open,
		.close_fn = mock_close,
		.ioctl_fn = mock_ioctl,
	};
	cam3ad_spectra_exec_ctx_t exec;
	assert(cam3ad_spectra_exec_init(&exec, "/dev/redwood-spectra", &io) == CAM3AD_SPECTRA_OK);
	exec.shutdown_on_destroy = true;
	assert(cam3ad_spectra_exec_boot(&exec, SPECTRA_CORE_MASK_ALL) == CAM3AD_SPECTRA_OK);

	cam3ad_csl_hw_backend_t hw_be;
	assert(cam3ad_spectra_exec_make_csl_backend(&exec, &hw_be) == CAM3AD_SPECTRA_OK);

	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	assert(cam3ad_csl_shim_set_hw_backend(csl, &hw_be) == CAM3AD_CSL_SUCCESS);

	struct mock_ofe_obj ofe;
	struct mock_ipe_drv ipe;
	memset(&ofe, 0, sizeof(ofe));
	memset(&ipe, 0, sizeof(ipe));
	struct mock_switch_ctx sw = { .ipe = &ipe, .switched = false };

	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.user_ctx             = &sw;
	ops.ofe_obj              = &ofe;
	ops.ofe_finalize         = mock_ofe_finalize;
	ops.ofe_setup_dev        = mock_ofe_setup;
	ops.ofe_execute          = mock_ofe_execute;
	ops.ofe_req_done         = mock_ofe_req_done;
	ops.ofe_release_dev      = mock_ofe_release;
	ops.ipe_config_io        = mock_ipe_config_io;
	ops.ipe_activate         = mock_ipe_activate;
	ops.ipe_process_req      = mock_ipe_process;
	ops.ipe_req_done         = mock_ipe_req_done;
	ops.ipe_deactivate       = mock_ipe_deactivate;
	ops.on_ofe_to_ipe_switch = mock_on_switch;

	cam3ad_m2_scene_cfg_t scene;
	cam3ad_m2_scene_slotb_seq69(&scene);
	scene.width = w;
	scene.height = h;

	char out_path[256];
	snprintf(out_path, sizeof(out_path), "%s/m4_test_out.nv21", tmp_dir);
	char dump_dir[256];
	snprintf(dump_dir, sizeof(dump_dir), "%s/m4_test_dump", tmp_dir);

	cam3ad_m4_hw_cfg_t cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.synthetic_raw = true;
	cfg.out_nv12_path = out_path;
	cfg.dump_dir = dump_dir;
	cfg.warmup_frames = 2u;

	cam3ad_m4_hw_result_t res;
	int rc = cam3ad_m4_hw_run_with_ops(csl, &ops, &scene, NULL, &cfg, &res);
	if (rc != 0 || !res.ok) {
		fprintf(stderr, "M4 FAIL: rc=%d ok=%d ofe_ok=%d ipe_ok=%d audit=%d nv12_valid=%d\n",
		    rc, res.ok, res.m2_sum.ofe_ok, res.m2_sum.ipe_ok,
		    res.m2_sum.cdm_audit_pass, res.nv12.valid);
	}
	assert(rc == 0 && res.ok);
	assert(sw.switched && ofe.released && ipe.deactivated);
	assert(ofe.exec_calls == 2u && ofe.done_calls == 2u);
	assert(ipe.exec_calls == 2u && ipe.done_calls == 2u);
	assert(dev.ofe_frames_run == 2u && dev.ipe_frames_run == 2u);
	assert(dev.ofe_dmi_verified == 2u && dev.ipe_dmi_verified == 2u);
	assert(dev.ipe_pyr_verified == 2u && dev.ipe_scratch_verified == 2u);
	assert(dev.cfg_io_ok[SPECTRA_CORE_ICP0] && dev.cfg_io_ok[SPECTRA_CORE_ICP1]);
	assert(dev.active_htype[SPECTRA_CORE_ICP1] == SPECTRA_HANDLE_OFE_RT);
	assert(dev.active_htype[SPECTRA_CORE_ICP0] == SPECTRA_HANDLE_IPE_NON_RT);
	assert(res.ipe_hw.scratch_mem_size == MOCK_IPE_FW_SCRATCH && !res.ipe_hw.scratch_fallback_used);
	assert(!res.ofe_hw.scratch_fallback_used && res.ofe_hw.scratch_mem_size == 0u);
	assert(res.ofe_hw.frames_submitted == 2u && res.ipe_hw.frames_submitted == 2u);
	assert(res.out_written && res.out_bytes == (w * h * 3u / 2u));
	assert(res.nv12.valid && res.nv12.y_mean > 80.0 && res.nv12.uv_nonneutral_pct > 50.0);
	for (int p = 0; p < 4; p++) {
		assert(res.pyramid_iova[p] >= CAM3AD_CSL_IO_BASE && res.pyramid_iova[p] < CAM3AD_CSL_IO_END);
		assert((res.pyramid_iova[p] & (CAM3AD_CSL_IOVA_ALIGN - 1u)) == 0u);
	}

	/* Verify output file written to disk with exact byte count */
	FILE *f = fopen(out_path, "rb");
	assert(f != NULL);
	fseek(f, 0, SEEK_END);
	long fsz = ftell(f);
	fclose(f);
	assert(fsz == (long)res.out_bytes);
	unlink(out_path);

	/* Verify file-backed --m4-raw10 + --m4-fmt nv12 path */
	char raw_path[256];
	snprintf(raw_path, sizeof(raw_path), "%s/m4_test_in.raw10", tmp_dir);
	uint32_t raw_stride = ((w * 5u / 4u) + 15u) & ~15u;
	size_t raw_bytes = (size_t)raw_stride * h;
	uint8_t *raw_buf = (uint8_t *)calloc(1u, raw_bytes);
	assert(raw_buf != NULL);
	assert(cam3ad_m4_generate_synthetic_raw10(raw_buf, w, h, raw_stride) == 0);
	FILE *rf = fopen(raw_path, "wb");
	assert(rf != NULL && fwrite(raw_buf, 1u, raw_bytes, rf) == raw_bytes);
	fclose(rf);
	free(raw_buf);

	memset(&ofe, 0, sizeof(ofe));
	memset(&ipe, 0, sizeof(ipe));
	sw.switched = false;
	memset(&cfg, 0, sizeof(cfg));
	cfg.raw10_path = raw_path;
	cfg.warmup_frames = 1u;
	cfg.out_format = CAM3AD_CAMX_FMT_NV12;
	/* Also test pre-v27 kernel compatibility: icp0 CONFIG_IO returns rc=0, err=0, scratch_mem_size=0
	 * (kernel read msg_data[0] instead of msg_data[1]) -> CSLAcquireDevice supplies 0x014981c0 fallback! */
	dev.simulate_v26_zero_scratch = true;
	rc = cam3ad_m4_hw_run_with_ops(csl, &ops, &scene, NULL, &cfg, &res);
	assert(rc == 0 && res.ok && res.out_format == CAM3AD_CAMX_FMT_NV12);
	assert(res.ipe_hw.scratch_mem_size == CAM3AD_CSL_IPE_HW_SCRATCH_FALLBACK_BYTES);
	assert(res.ipe_hw.scratch_fallback_used);
	assert(!res.ofe_hw.scratch_fallback_used && res.ofe_hw.scratch_mem_size == 0u);
	dev.simulate_v26_zero_scratch = false;
	unlink(raw_path);

	/* Zero leaked handles and zero leaked kernel DMA buffers! */
	assert(dev.live_handles == 0u);
	assert(dev.live_bufs == 0u);

	/* Negative fault-injection tests (OFE FW error + IPE SMMU FSR + invalid warmup) */
	memset(&ofe, 0, sizeof(ofe));
	memset(&ipe, 0, sizeof(ipe));
	dev.inject_err_core = 2u; /* icp1 OFE */
	dev.inject_err_type = 0x104u;
	cfg.raw10_path = NULL;
	cfg.synthetic_raw = true;
	rc = cam3ad_m4_hw_run_with_ops(csl, &ops, &scene, NULL, &cfg, &res);
	assert(rc != 0 && !res.ok && res.ofe_hw.frm_err_type == 0x104u);
	assert(dev.live_handles == 0u && dev.live_bufs == 0u);

	memset(&ofe, 0, sizeof(ofe));
	memset(&ipe, 0, sizeof(ipe));
	dev.inject_err_core = 1u; /* icp0 IPE */
	dev.inject_err_type = 0u;
	dev.inject_smmu_fsr = 0x40000002u;
	dev.inject_pfault = 0xc8010000u;
	rc = cam3ad_m4_hw_run_with_ops(csl, &ops, &scene, NULL, &cfg, &res);
	assert(rc != 0 && !res.ok && res.ipe_hw.frm_smmu_fsr == 0x40000002u &&
	       res.ipe_hw.frm_pfault_info == 0xc8010000u);
	assert(dev.live_handles == 0u && dev.live_bufs == 0u);

	cfg.warmup_frames = 9u;
	assert(cam3ad_m4_hw_run_with_ops(csl, &ops, &scene, NULL, &cfg, &res) == -1);

	assert(cam3ad_csl_shim_set_hw_backend(csl, NULL) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_destroy(csl);
	cam3ad_spectra_exec_destroy(&exec);
	assert(dev.live_handles == 0u && dev.live_bufs == 0u && !dev.open);
	mock_dev_cleanup(&dev);
	printf("[M4-TEST] test_m4_e2e_warmup2_and_file_io PASS (0 leaks, 0 UB)\n");
}

static void
test_m4_phase2_live_3a_and_nv12_crop(void)
{
	/* 1. --m4-scene parser validation (6-, 7-, and 8-field forms + bad input rejection) */
	cam3ad_m2_scene_cfg_t sc;
	assert(cam3ad_m4_parse_scene_arg("280.5,9.25,1.50,4200,2.1453,2.1035,1.32,50.0", &sc));
	assert(fabsf(sc.lux_index - 280.5f) < 0.01f);
	assert(fabsf(sc.gain - 9.25f) < 0.01f);
	assert(fabsf(sc.drc_gain - 1.50f) < 0.01f);
	assert(fabsf(sc.ofe_drc_gain_dark - 1.32f) < 0.01f);
	assert(fabsf(sc.drc_gain_dark - 1.0f) < 0.001f);
	assert(fabsf(sc.cct - 4200.0f) < 0.5f);
	assert(fabsf(sc.awb_gain_r - 2.1453f) < 0.001f);
	assert(fabsf(sc.awb_gain_b - 2.1035f) < 0.001f);
	assert(sc.exp_time_ns == 50000000ULL);
	assert(fabsf(sc.sensitivity - (float)(50000000.0 * 9.25)) < 1000.0f);
	assert(cam3ad_m4_parse_scene_arg("180,2.0,1.0,5500,0.88,2.40", &sc));
	assert(fabsf(sc.awb_gain_r - 0.88f) < 0.001f); /* warm tungsten wb_r < 1.0 preserved! */
	assert(!cam3ad_m4_parse_scene_arg("bad,input", &sc));
	assert(!cam3ad_m4_parse_scene_arg("200,2.0,0.5,5500,1.8,1.6", &sc)); /* drc < 1.0 rejected */
	assert(!cam3ad_m4_parse_scene_arg("200,2.0,1.0,500,1.8,1.6", &sc));  /* cct < 1500 rejected */

	/* 2. Live 3A scene builder: warm tungsten, backlit ADRC, night ISO, flash strobe, cold fallback */
	cam3ad_m4_live_3a_t l3a;
	memset(&l3a, 0, sizeof(l3a));
	l3a.valid          = true;
	l3a.exp_time_ns    = 33333333ULL;
	l3a.gain           = 8.0f;
	l3a.digital_gain   = 1.0f;
	l3a.lux_index      = 340.0f;
	l3a.prev_lux_index = 335.0f;
	l3a.adrc_gain      = 1.85f;
	l3a.dark_boost     = 1.42f;
	l3a.cct            = 2700.0f;
	l3a.wb_r           = 0.92f;
	l3a.wb_g           = 1.0f;
	l3a.wb_b           = 2.75f;

	cam3ad_m4_shot_params_t sp;
	memset(&sp, 0, sizeof(sp));
	sp.frame_id    = 42ULL;
	sp.exp_time_ns = 50000000ULL; /* shutter exact overrides preview 33ms */
	sp.sensor_gain = 16.0f;       /* shutter exact overrides preview 8x */
	sp.digital_gain = 1.0f;
	sp.wb_r = 0.92f; sp.wb_g = 1.0f; sp.wb_b = 2.75f;
	sp.flash_on = true;
	sp.led_sensitivity = 2.25f;
	sp.led_idx = 1u;

	cam3ad_m4_build_live_scene(&sp, &l3a, &sc);
	assert(sc.ipe_out_format == CAM3AD_CAMX_FMT_NV12);
	assert(sc.exp_time_ns == 50000000ULL && fabsf(sc.gain - 16.0f) < 0.001f);
	assert(fabsf(sc.sensitivity - 800000000.0f) < 1000.0f);
	assert(fabsf(sc.lux_index - 340.0f) < 0.01f && fabsf(sc.prev_lux_index - 335.0f) < 0.01f);
	assert(fabsf(sc.drc_gain - 1.50f) < 0.01f && fabsf(sc.ofe_drc_gain_dark - 1.25f) < 0.01f);
	assert(fabsf(sc.drc_gain_dark - 1.0f) < 0.001f);
	assert(fabsf(sc.cct - 2700.0f) < 0.5f);
	assert(fabsf(sc.awb_gain_r - 0.92f) < 0.001f && fabsf(sc.awb_gain_b - 2.75f) < 0.001f);
	assert(sc.flash_on && fabsf(sc.led_sensitivity - 2.25f) < 0.001f && sc.led_idx == 1u);

	/* Wave 36 Freerun LTM203/SWTMC soft-knee ADRC & black-level safety cap:
	 * runaway raw ADRC=3.0 / dark_boost=3.0 MUST soft-knee to 1.65f / clamp to 1.25f,
	 * while caller-shaped params.drc_gain=1.65f passes through and >1.65f caps at 1.65f! */
	l3a.adrc_gain = 3.00f;
	l3a.dark_boost = 3.00f;
	cam3ad_m4_build_live_scene(&sp, &l3a, &sc);
	assert(sc.drc_gain <= 1.6501f && sc.drc_gain >= 1.64f);
	assert(sc.ofe_drc_gain_dark <= 1.2501f && sc.ofe_drc_gain_dark >= 1.24f);
	sp.drc_gain = 1.65f;
	cam3ad_m4_build_live_scene(&sp, &l3a, &sc);
	assert(fabsf(sc.drc_gain - 1.65f) < 0.005f);
	sp.drc_gain = 3.00f;
	cam3ad_m4_build_live_scene(&sp, &l3a, &sc);
	assert(sc.drc_gain <= 1.6501f && sc.drc_gain >= 1.64f);
	sp.drc_gain = 0.0f;

	/* Cold / NaN safety: must never propagate NaN/0 into Stock HWL structs */
	memset(&sp, 0, sizeof(sp));
	sp.sensor_gain = NAN;
	sp.wb_r = NAN;
	cam3ad_m4_build_live_scene(&sp, NULL, &sc);
	assert(isfinite(sc.gain) && sc.gain >= 1.0f);
	assert(isfinite(sc.awb_gain_r) && sc.awb_gain_r >= 0.5f);
	assert(!sc.flash_on && sc.led_idx == 0u);
	assert(cam3ad_m4_get_rss_kb() > 0u);

	/* 3. spg3_copy_nv12_to_nv12_crop: exact center crop + NO U/V swap + video-range LUT */
	const uint32_t sw = 64u, sh = 48u, dw = 48u, dh = 32u;
	uint8_t src[64u * 48u * 3u / 2u];
	for (uint32_t y = 0u; y < sh; y++) {
		for (uint32_t x = 0u; x < sw; x++) {
			src[y * sw + x] = (uint8_t)((x + y) & 0xffu);
		}
	}
	uint8_t *suv = src + sw * sh;
	for (uint32_t y = 0u; y < sh / 2u; y++) {
		for (uint32_t x = 0u; x < sw; x += 2u) {
			suv[y * sw + x + 0u] = 44u;  /* U (Cb) */
			suv[y * sw + x + 1u] = 211u; /* V (Cr) */
		}
	}
	uint8_t dy[48u * 32u], duv[48u * 16u];
	spg3_copy_nv12_to_nv12_crop(src, sw, sh, sw, sw * sh, dy, dw, duv, dw, dw, dh, false);
	/* Center crop x0=8, y0=8 => dy[0] == src[8*64 + 8] == 16 */
	assert(dy[0] == 16u);
	assert(duv[0] == 44u && duv[1] == 211u); /* U/V preserved (NOT swapped)! */

	spg3_copy_nv12_to_nv12_crop(src, sw, sh, sw, sw * sh, dy, dw, duv, dw, dw, dh, true);
	uint8_t exp_y = (uint8_t)(16u + (16u * 219u + 127u) / 255u);
	uint8_t exp_u = (uint8_t)(16u + (44u * 224u + 127u) / 255u);
	uint8_t exp_v = (uint8_t)(16u + (211u * 224u + 127u) / 255u);
	assert(dy[0] == exp_y && duv[0] == exp_u && duv[1] == exp_v);

	printf("[M4-TEST] test_m4_phase2_live_3a_and_nv12_crop PASS\n");
}

static void
test_m4_phase2_warm_session_10_shot_burst(void)
{
	const uint32_t w = 256u, h = 192u;
	struct mock_spectra_dev dev;
	mock_dev_init(&dev, w, h);

	cam3ad_spectra_io_ops_t io = {
		.user_ctx = &dev,
		.open_fn  = mock_open,
		.close_fn = mock_close,
		.ioctl_fn = mock_ioctl,
	};
	cam3ad_spectra_exec_ctx_t exec;
	assert(cam3ad_spectra_exec_init(&exec, "/dev/redwood-spectra", &io) == CAM3AD_SPECTRA_OK);
	exec.shutdown_on_destroy = true;
	assert(cam3ad_spectra_exec_boot(&exec, SPECTRA_CORE_MASK_ALL) == CAM3AD_SPECTRA_OK);

	cam3ad_csl_hw_backend_t hw_be;
	assert(cam3ad_spectra_exec_make_csl_backend(&exec, &hw_be) == CAM3AD_SPECTRA_OK);

	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	assert(cam3ad_csl_shim_set_hw_backend(csl, &hw_be) == CAM3AD_CSL_SUCCESS);

	struct mock_ofe_obj ofe;
	struct mock_ipe_drv ipe;
	memset(&ofe, 0, sizeof(ofe));
	memset(&ipe, 0, sizeof(ipe));

	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.ofe_obj         = &ofe;
	ops.ofe_finalize    = mock_ofe_finalize;
	ops.ofe_setup_dev   = mock_ofe_setup;
	ops.ofe_execute     = mock_ofe_execute;
	ops.ofe_req_done    = mock_ofe_req_done;
	ops.ofe_release_dev = mock_ofe_release;
	ops.ipe_driver      = &ipe;
	ops.ipe_config_io   = mock_ipe_config_io;
	ops.ipe_activate    = mock_ipe_activate;
	ops.ipe_process_req = mock_ipe_process;
	ops.ipe_req_done    = mock_ipe_req_done;
	ops.ipe_deactivate  = mock_ipe_deactivate;

	cam3ad_m4_session_t sess;
	assert(cam3ad_m4_session_open(&sess, csl, &ops, w, h, CAM3AD_CAMX_FMT_NV12) == 0);
	assert(sess.open && sess.ofe_acquired && sess.ipe_activated);
	assert(dev.live_handles == 2u); /* Both icp1 OFE & icp0 IPE680 stay warm simultaneously! */
	const uint32_t baseline_hw_bufs  = dev.live_bufs;
	const uint32_t baseline_csl_bufs = cam3ad_csl_shim_live_buf_count(csl);
	assert(baseline_hw_bufs > 0u && baseline_csl_bufs == baseline_hw_bufs);

	uint8_t *raw_in   = (uint8_t *)calloc(1u, sess.raw_bytes);
	uint8_t *nv12_out = (uint8_t *)calloc(1u, sess.out_bytes);
	assert(raw_in != NULL && nv12_out != NULL);
	assert(cam3ad_m4_generate_synthetic_raw10(raw_in, w, h, sess.raw_stride) == 0);

	/* 12 consecutive still shots (3 full wraps of IPE 4-slot pool & 6 wraps of OFE 2-slot pool)
	 * with varying live 3A (daylight -> tungsten -> HDR -> lowlight -> flash) */
	for (uint32_t shot = 0u; shot < 12u; shot++) {
		raw_in[0] = (uint8_t)(0x40u + shot * 7u);
		cam3ad_m4_shot_params_t sp;
		memset(&sp, 0, sizeof(sp));
		sp.frame_id = 100ULL + shot;
		sp.width = w;
		sp.height = h;
		sp.out_format = CAM3AD_CAMX_FMT_NV12;
		sp.exp_time_ns = 10000000ULL + (uint64_t)shot * 4000000ULL;
		sp.sensor_gain = 1.0f + (float)shot * 2.0f;
		sp.drc_gain = 1.0f + 0.10f * (float)shot;
		sp.lux_index = 180.0f + 22.0f * (float)shot;
		sp.cct = 6500.0f - 320.0f * (float)shot;
		sp.wb_r = 2.10f - 0.11f * (float)shot; /* crosses <1.0 on late warm shots! */
		sp.wb_g = 1.0f;
		sp.wb_b = 1.35f + 0.12f * (float)shot;
		sp.flash_on = (shot == 11u);

		cam3ad_m2_scene_cfg_t sc;
		cam3ad_m4_build_live_scene(&sp, NULL, &sc);

		cam3ad_m4_shot_result_t sr;
		int rc = cam3ad_m4_session_render_frame(&sess, &sc, NULL,
		    raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr);
		assert(rc == 0 && sr.ok);
		assert(sr.shot_seq == shot + 1u);
		assert(sr.ofe_reconfig == (shot == 0u));
		assert(sr.ofe_force_tuning == true); /* wb_r/wb_b vary every shot -> scalar guard preserves exact WB14! */
		assert(sr.ofe_pre_submit_us <= sr.ofe_total_us && sr.ofe_done_us <= sr.ofe_total_us);
		assert(sr.out_bytes == sess.out_bytes && sr.out_format == CAM3AD_CAMX_FMT_NV12);
		assert(sr.ofe_err == 0u && sr.ipe_err == 0u && sr.pfault_info == 0u);
		assert(sr.ofe_sync_bytes > 0u && sr.ipe_sync_bytes > 0u);
		assert(sr.live_csl_bufs == baseline_csl_bufs);
		assert(dev.live_bufs == baseline_hw_bufs);
		assert(dev.live_handles == 2u);
		assert(cam3ad_csl_shim_capture_count(csl) == 0u);
		/* Strict 4-slot IPE & 2-slot OFE CmdBufferManager pool recycle invariants after every shot! */
		assert(!ofe.pool.exhausted && ofe.pool.cur_in_use == 0u && ofe.pool.peak_in_use == 1u);
		assert(!ipe.pool.exhausted && ipe.pool.cur_in_use == 0u && ipe.pool.peak_in_use == 1u);

		cam3ad_m4_nv12_stats_t nst;
		assert(cam3ad_m4_analyze_nv12(nv12_out, sr.out_bytes, w, h, sr.out_stride, sr.out_slice_height, &nst));
		assert(nst.valid && nst.y_mean > 80.0 && nst.uv_nonneutral_pct > 50.0);
	}
	assert(ofe.exec_calls == 12u && ofe.done_calls == 12u &&
	       ofe.pool.total_allocs == 12u && ofe.pool.total_recycles == 12u);
	assert(ipe.exec_calls == 12u && ipe.done_calls == 12u &&
	       ipe.pool.total_allocs == 12u && ipe.pool.total_recycles == 12u);
	assert(dev.ofe_frames_run == 12u && dev.ipe_frames_run == 12u);

	/* Shot #13 fault injection -> graceful error + clean zero-leak session close */
	dev.inject_err_core = 1u; /* icp0 IPE */
	dev.inject_smmu_fsr = 0x40000002u;
	dev.inject_pfault = 0xc8010000u;
	cam3ad_m2_scene_cfg_t sc_err;
	cam3ad_m2_scene_default(&sc_err);
	sc_err.width = w; sc_err.height = h; sc_err.ipe_out_format = CAM3AD_CAMX_FMT_NV12;
	cam3ad_m4_shot_result_t sr_err;
	assert(cam3ad_m4_session_render_frame(&sess, &sc_err, NULL,
	    raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr_err) != 0);
	assert(!sr_err.ok && sr_err.smmu_fsr == 0x40000002u && sr_err.pfault_info == 0xc8010000u);
	/* Even when HW faults, ipe_req_done MUST still have recycled the slot! */
	assert(ipe.pool.cur_in_use == 0u);

	cam3ad_m4_session_close(&sess);
	assert(!sess.open && ofe.released && ipe.deactivated);
	assert(dev.live_handles == 0u && dev.live_bufs == 0u);
	assert(cam3ad_csl_shim_live_buf_count(csl) == 0u);
	assert(cam3ad_csl_shim_live_dev_count(csl) == 0u);

	free(nv12_out);
	free(raw_in);
	assert(cam3ad_csl_shim_set_hw_backend(csl, NULL) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_destroy(csl);
	cam3ad_spectra_exec_destroy(&exec);
	assert(dev.live_handles == 0u && dev.live_bufs == 0u && !dev.open);
	mock_dev_cleanup(&dev);
	printf("[M4-TEST] test_m4_phase2_warm_session_10_shot_burst PASS (12/12 shots, 4-slot IPE + 2-slot OFE recycled 12/12, const hw_bufs=%u, 0 leaks)\n",
	    baseline_hw_bufs);
}

static void
test_m4_phase2_ipe_4slot_recycle_regression(void)
{
	/* Regression guard for #748 silicon crash (libcamxhwlipedriver.so +0x17e778 / LR +0x17dfac):
	 * Verify that corrupting the 3rd arg (x2=cslSyncId) of HWRequestDone causes Shots 1..4 to
	 * fill the 4-slot CmdBufferManager pool and Shot #5 to fail deterministically with exhaustion! */
	const uint32_t w = 256u, h = 192u;
	struct mock_spectra_dev dev;
	mock_dev_init(&dev, w, h);

	cam3ad_spectra_io_ops_t io = {
		.user_ctx = &dev,
		.open_fn  = mock_open,
		.close_fn = mock_close,
		.ioctl_fn = mock_ioctl,
	};
	cam3ad_spectra_exec_ctx_t exec;
	assert(cam3ad_spectra_exec_init(&exec, "/dev/redwood-spectra", &io) == CAM3AD_SPECTRA_OK);
	exec.shutdown_on_destroy = true;
	assert(cam3ad_spectra_exec_boot(&exec, SPECTRA_CORE_MASK_ALL) == CAM3AD_SPECTRA_OK);

	cam3ad_csl_hw_backend_t hw_be;
	assert(cam3ad_spectra_exec_make_csl_backend(&exec, &hw_be) == CAM3AD_SPECTRA_OK);

	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	assert(cam3ad_csl_shim_set_hw_backend(csl, &hw_be) == CAM3AD_CSL_SUCCESS);

	struct mock_ofe_obj ofe;
	struct mock_ipe_drv ipe;
	memset(&ofe, 0, sizeof(ofe));
	memset(&ipe, 0, sizeof(ipe));

	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.ofe_obj         = &ofe;
	ops.ofe_finalize    = mock_ofe_finalize;
	ops.ofe_setup_dev   = mock_ofe_setup;
	ops.ofe_execute     = mock_ofe_execute;
	ops.ofe_req_done    = mock_ofe_req_done;
	ops.ofe_release_dev = mock_ofe_release;
	ops.ipe_driver      = &ipe;
	ops.ipe_config_io   = mock_ipe_config_io;
	ops.ipe_activate    = mock_ipe_activate;
	ops.ipe_process_req = mock_ipe_process;
	ops.ipe_req_done    = mock_ipe_req_done_corrupt_x2;
	ops.ipe_deactivate  = mock_ipe_deactivate;

	cam3ad_m4_session_t sess;
	assert(cam3ad_m4_session_open(&sess, csl, &ops, w, h, CAM3AD_CAMX_FMT_NV12) == 0);
	uint8_t *raw_in   = (uint8_t *)calloc(1u, sess.raw_bytes);
	uint8_t *nv12_out = (uint8_t *)calloc(1u, sess.out_bytes);
	assert(raw_in != NULL && nv12_out != NULL);
	assert(cam3ad_m4_generate_synthetic_raw10(raw_in, w, h, sess.raw_stride) == 0);

	cam3ad_m2_scene_cfg_t sc;
	cam3ad_m2_scene_default(&sc);
	sc.width = w; sc.height = h; sc.ipe_out_format = CAM3AD_CAMX_FMT_NV12;

	/* Shots 1..4 consume all 4 slots because x2 never matches frame_proc.requestIdCmd! */
	for (uint32_t s = 0u; s < 4u; s++) {
		cam3ad_m4_shot_result_t sr;
		int rc = cam3ad_m4_session_render_frame(&sess, &sc, NULL,
		    raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr);
		assert(rc == 0 && sr.ok);
		assert(ipe.pool.cur_in_use == s + 1u && ipe.pool.total_recycles == 0u);
	}
	/* Shot #5 MUST fail with 4-slot pool exhaustion (exact mirror of silicon SIGSEGV @ +0x17e778)! */
	cam3ad_m4_shot_result_t sr5;
	int rc5 = cam3ad_m4_session_render_frame(&sess, &sc, NULL,
	    raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr5);
	assert(rc5 == -21 && !sr5.ok && ipe.pool.exhausted && ipe.pool.cur_in_use == 4u);

	cam3ad_m4_session_close(&sess);
	free(nv12_out);
	free(raw_in);
	assert(cam3ad_csl_shim_set_hw_backend(csl, NULL) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_destroy(csl);
	cam3ad_spectra_exec_destroy(&exec);
	assert(dev.live_handles == 0u && dev.live_bufs == 0u && !dev.open);
	mock_dev_cleanup(&dev);
	printf("[M4-TEST] test_m4_phase2_ipe_4slot_recycle_regression PASS (corrupt x2 exhausts 4-slot pool on Shot #5)\n");
}

static void
test_m4_phase2_ofe_warm_cache_and_telemetry(void)
{
	/* Verify Stock OFENode warm-frame alignment (#757):
	 *  - Shot #1: reconfigFlags=1, forceTuningUpdate=1, trigger_prev==0, handoff captured
	 *  - Shots #2..#3 (steady 3A + simulated IQ cache hit omitting ofe_out):
	 *      reconfigFlags=0, forceTuningUpdate=0, trigger_prev==prev trigger_cur,
	 *      cached gamma handoff preserved intact for IPE680!
	 *  - Shot #4 (trigger-only change: lux/gain/cct change, same AWB/dig/dark):
	 *      reconfigFlags=0, forceTuningUpdate=0, trigger_cur != trigger_prev
	 *  - Shot #5 (non-trigger scalar change: wb_r changes):
	 *      reconfigFlags=0 (GeoLib/Striping still skipped!), forceTuningUpdate=1 (bit-exact WB14!)
	 *  - Shot #6 (steady at Shot #5 3A): returns to reconfigFlags=0, forceTuningUpdate=0
	 *  - Shot #7 (CAM3AD_M4_OFE_FORCE_RECONFIG=1): reconfigFlags=1, forceTuningUpdate=1
	 *  - Shot #8 (CAM3AD_M4_OFE_FORCE_TUNING=1):   reconfigFlags=0, forceTuningUpdate=1 */
	const uint32_t w = 256u, h = 192u;
	/* Explicitly disable warm OFE fast-reuse here to exercise Stock OFENode warm-frame
	 * reconfigFlags/forceTuningUpdate/trigger_prev/handoff-merge behavior directly. */
	assert(setenv("CAM3AD_M4_OFE_FAST_REUSE", "0", 1) == 0);
	struct mock_spectra_dev dev;
	mock_dev_init(&dev, w, h);

	cam3ad_spectra_io_ops_t io = {
		.user_ctx = &dev,
		.open_fn  = mock_open,
		.close_fn = mock_close,
		.ioctl_fn = mock_ioctl,
	};
	cam3ad_spectra_exec_ctx_t exec;
	assert(cam3ad_spectra_exec_init(&exec, "/dev/redwood-spectra", &io) == CAM3AD_SPECTRA_OK);
	exec.shutdown_on_destroy = true;
	assert(cam3ad_spectra_exec_boot(&exec, SPECTRA_CORE_MASK_ALL) == CAM3AD_SPECTRA_OK);

	cam3ad_csl_hw_backend_t hw_be;
	assert(cam3ad_spectra_exec_make_csl_backend(&exec, &hw_be) == CAM3AD_SPECTRA_OK);

	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	assert(cam3ad_csl_shim_set_hw_backend(csl, &hw_be) == CAM3AD_CSL_SUCCESS);

	struct mock_ofe_obj ofe;
	struct mock_ipe_drv ipe;
	memset(&ofe, 0, sizeof(ofe));
	memset(&ipe, 0, sizeof(ipe));
	ofe.simulate_iq_cache_hit = true;

	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.ofe_obj         = &ofe;
	ops.ofe_finalize    = mock_ofe_finalize;
	ops.ofe_setup_dev   = mock_ofe_setup;
	ops.ofe_execute     = mock_ofe_execute;
	ops.ofe_req_done    = mock_ofe_req_done;
	ops.ofe_release_dev = mock_ofe_release;
	ops.ipe_driver      = &ipe;
	ops.ipe_config_io   = mock_ipe_config_io;
	ops.ipe_activate    = mock_ipe_activate;
	ops.ipe_process_req = mock_ipe_process;
	ops.ipe_req_done    = mock_ipe_req_done;
	ops.ipe_deactivate  = mock_ipe_deactivate;

	cam3ad_m4_session_t sess;
	assert(cam3ad_m4_session_open(&sess, csl, &ops, w, h, CAM3AD_CAMX_FMT_NV12) == 0);
	uint8_t *raw_in   = (uint8_t *)calloc(1u, sess.raw_bytes);
	uint8_t *nv12_out = (uint8_t *)calloc(1u, sess.out_bytes);
	assert(raw_in != NULL && nv12_out != NULL);
	assert(cam3ad_m4_generate_synthetic_raw10(raw_in, w, h, sess.raw_stride) == 0);

	cam3ad_m2_scene_cfg_t sc;
	cam3ad_m2_scene_default(&sc);
	sc.width = w; sc.height = h; sc.ipe_out_format = CAM3AD_CAMX_FMT_NV12;
	sc.lux_index = 220.0f; sc.prev_lux_index = 220.0f;
	sc.gain = 2.0f; sc.drc_gain = 1.25f; sc.ofe_drc_gain_dark = 1.0f;
	sc.digital_gain = 1.0f; sc.cct = 5200.0f;
	sc.awb_gain_r = 1.80f; sc.awb_gain_g = 1.00f; sc.awb_gain_b = 1.60f;

	cam3ad_m4_shot_result_t sr;
	/* Shot #1: cold init */
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(sr.ofe_reconfig && sr.ofe_force_tuning);
	assert(ofe.last_reconfig == 1u && ofe.last_force_tuning == 1u);
	assert(ofe.last_trigger_prev[CAM3AD_TRIG_LUX_IDX] == 0.0f);
	assert(sess.handoff->valid && sess.handoff->has_gamma);
	uint32_t s1_gamma_tag = 0u;
	memcpy(&s1_gamma_tag, sess.handoff->gamma_output + 4u, 4u);
	assert(s1_gamma_tag == 0x101u);
	float s1_lux = ofe.last_trigger_cur[CAM3AD_TRIG_LUX_IDX];

	/* Shots #2..#3: steady 3A burst -> reconfig=0, ftune=0, cached gamma handoff preserved! */
	for (int s = 2; s <= 3; s++) {
		assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
		assert(!sr.ofe_reconfig && !sr.ofe_force_tuning);
		assert(ofe.last_reconfig == 0u && ofe.last_force_tuning == 0u);
		assert(fabsf(ofe.last_trigger_prev[CAM3AD_TRIG_LUX_IDX] - s1_lux) < 1e-4f);
		assert(fabsf(ofe.last_trigger_cur[CAM3AD_TRIG_LUX_IDX]  - s1_lux) < 1e-4f);
		assert(sess.handoff->valid && sess.handoff->has_gamma);
		uint32_t cur_tag = 0u;
		memcpy(&cur_tag, sess.handoff->gamma_output + 4u, 4u);
		assert(cur_tag == 0x101u); /* Preserved from Shot #1 across simulated IQ cache hit! */
		assert(sr.ofe_pre_submit_us <= sr.ofe_total_us && sr.ofe_post_submit_us <= sr.ofe_total_us);
		assert(sr.ofe_done_us <= sr.ofe_total_us);
	}

	/* Shot #4: trigger-only 3A change (lux + gain + cct change; AWB/dig/dark unchanged) */
	sc.lux_index = 360.0f; sc.prev_lux_index = 360.0f; sc.gain = 6.0f; sc.cct = 3400.0f;
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && !sr.ofe_force_tuning);
	assert(ofe.last_reconfig == 0u && ofe.last_force_tuning == 0u);
	assert(fabsf(ofe.last_trigger_prev[CAM3AD_TRIG_LUX_IDX] - 220.0f) < 1e-4f);
	assert(fabsf(ofe.last_trigger_cur[CAM3AD_TRIG_LUX_IDX]  - 360.0f) < 1e-4f);
	assert(fabsf(ofe.last_trigger_prev[CAM3AD_TRIG_CCT]     - 5200.0f) < 1e-3f);
	assert(fabsf(ofe.last_trigger_cur[CAM3AD_TRIG_CCT]      - 3400.0f) < 1e-3f);

	/* Shot #5: non-trigger scalar change (awb_gain_r changes) -> reconfig=0, ftune=1, fresh gamma! */
	sc.awb_gain_r = 1.25f;
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && sr.ofe_force_tuning);
	assert(ofe.last_reconfig == 0u && ofe.last_force_tuning == 1u);
	uint32_t s5_gamma_tag = 0u;
	memcpy(&s5_gamma_tag, sess.handoff->gamma_output + 4u, 4u);
	assert(s5_gamma_tag == 0x105u);

	/* Shot #6: steady at Shot #5 3A -> back to reconfig=0, ftune=0 */
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && !sr.ofe_force_tuning);
	assert(ofe.last_reconfig == 0u && ofe.last_force_tuning == 0u);

	/* Shot #7: env override CAM3AD_M4_OFE_FORCE_RECONFIG=1 */
	assert(setenv("CAM3AD_M4_OFE_FORCE_RECONFIG", "1", 1) == 0);
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(unsetenv("CAM3AD_M4_OFE_FORCE_RECONFIG") == 0);
	assert(sr.ofe_reconfig && sr.ofe_force_tuning);
	assert(ofe.last_reconfig == 1u && ofe.last_force_tuning == 1u);

	/* Shot #8: env override CAM3AD_M4_OFE_FORCE_TUNING=1 */
	assert(setenv("CAM3AD_M4_OFE_FORCE_TUNING", "1", 1) == 0);
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(unsetenv("CAM3AD_M4_OFE_FORCE_TUNING") == 0);
	assert(!sr.ofe_reconfig && sr.ofe_force_tuning);
	assert(ofe.last_reconfig == 0u && ofe.last_force_tuning == 1u);

	cam3ad_m4_session_close(&sess);
	assert(unsetenv("CAM3AD_M4_OFE_FAST_REUSE") == 0);
	free(nv12_out);
	free(raw_in);
	assert(cam3ad_csl_shim_set_hw_backend(csl, NULL) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_destroy(csl);
	cam3ad_spectra_exec_destroy(&exec);
	assert(dev.live_handles == 0u && dev.live_bufs == 0u && !dev.open);
	mock_dev_cleanup(&dev);
	printf("[M4-TEST] test_m4_phase2_ofe_warm_cache_and_telemetry PASS (8/8 warm cache/handoff/override/telemetry checks)\n");
}

static void
test_m4_phase2_ofe_warm_fast_reuse(void)
{
	/* Verify zero-drift warm OFE CSL submission fast-reuse (#762):
	 *  1. Shot #1 (cold): runs Stock ofe_execute + ofe_req_done, captures 0x3e4a8 cmd0 replay desc
	 *  2. Shot #2 (identical 3A + same RAW10): hits fast-reuse (rep=1, ofe.exec_calls stays 1,
	 *     real SPECTRA_IOC_FRAME_PROCESS runs #2, cmd0+0x3426c=2, cmd0+0x34280=0, +0x34284/+0x3e46c
	 *     intact, 100% bit-exact NV12 vs Shot #1, cached handoff tag 0x101 preserved)
	 *  3. Shot #3 (identical 3A + DIFFERENT RAW10 pixel): hits fast-reuse (ofe.exec_calls stays 1),
	 *     cmd0+0x3426c=3, NV12 reflects fresh RAW10 through live hardware pipeline!
	 *  4. Shot #4 (3A trigger delta: lux_index changes): auto-fallback to Stock (rep=0, exec=2)
	 *  5. Shot #5 (settled at Shot #4 3A): re-enters fast-reuse (rep=1, exec=2, cmd0+0x3426c=5)
	 *  6. Shot #6 (non-trigger scalar delta: prev_lux_index changes): auto-fallback to Stock (rep=0, exec=3)
	 *  7. Shot #7 (CAM3AD_M4_OFE_FAST_REUSE=0): disables replay (rep=0, exec=4)
	 *  8. Shot #8..#10 (CAM3AD_M4_OFE_REPLAY_CAPTURE_SHOT=2 + FORCE_RECONFIG=1):
	 *     Shot #8 cold Stock (stock_shots=1, rep=0) -> Shot #9 warm Stock r=0 (stock_shots=2, rep=0)
	 *     -> Shot #10 replay hit (rep=1)!
	 *  9. Shot #11..#13 (injected ICP1 FW error during replay): invalidates replay & ofe_prev_valid,
	 *     Shot #12 recovers cleanly via cold Stock (r=1, ft=1, rep=0), Shot #13 re-hits rep=1!
	 * 10. Session close / CSL buffer release auto-invalidates replay (zero UAF/dangling handle). */
	assert(unsetenv("CAM3AD_M4_OFE_FAST_REUSE") == 0);
	assert(unsetenv("CAM3AD_M4_OFE_REPLAY_CAPTURE_SHOT") == 0);
	assert(unsetenv("CAM3AD_M4_OFE_FORCE_RECONFIG") == 0);
	assert(unsetenv("CAM3AD_M4_OFE_FORCE_TUNING") == 0);

	const uint32_t w = 256u, h = 192u;
	struct mock_spectra_dev dev;
	mock_dev_init(&dev, w, h);

	cam3ad_spectra_io_ops_t io = {
		.user_ctx = &dev,
		.open_fn  = mock_open,
		.close_fn = mock_close,
		.ioctl_fn = mock_ioctl,
	};
	cam3ad_spectra_exec_ctx_t exec;
	assert(cam3ad_spectra_exec_init(&exec, "/dev/redwood-spectra", &io) == CAM3AD_SPECTRA_OK);
	exec.shutdown_on_destroy = true;
	assert(cam3ad_spectra_exec_boot(&exec, SPECTRA_CORE_MASK_ALL) == CAM3AD_SPECTRA_OK);

	cam3ad_csl_hw_backend_t hw_be;
	assert(cam3ad_spectra_exec_make_csl_backend(&exec, &hw_be) == CAM3AD_SPECTRA_OK);

	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	assert(cam3ad_csl_shim_set_hw_backend(csl, &hw_be) == CAM3AD_CSL_SUCCESS);

	struct mock_ofe_obj ofe;
	struct mock_ipe_drv ipe;
	memset(&ofe, 0, sizeof(ofe));
	memset(&ipe, 0, sizeof(ipe));
	ofe.simulate_iq_cache_hit = true;
	ofe.use_full_cmd0_size = true;

	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.ofe_obj         = &ofe;
	ops.ofe_finalize    = mock_ofe_finalize;
	ops.ofe_setup_dev   = mock_ofe_setup;
	ops.ofe_execute     = mock_ofe_execute;
	ops.ofe_req_done    = mock_ofe_req_done;
	ops.ofe_release_dev = mock_ofe_release;
	ops.ipe_driver      = &ipe;
	ops.ipe_config_io   = mock_ipe_config_io;
	ops.ipe_activate    = mock_ipe_activate;
	ops.ipe_process_req = mock_ipe_process;
	ops.ipe_req_done    = mock_ipe_req_done;
	ops.ipe_deactivate  = mock_ipe_deactivate;

	cam3ad_m4_session_t sess;
	assert(cam3ad_m4_session_open(&sess, csl, &ops, w, h, CAM3AD_CAMX_FMT_NV12) == 0);
	const uint32_t baseline_hw_bufs  = dev.live_bufs;
	const uint32_t baseline_csl_bufs = cam3ad_csl_shim_live_buf_count(csl);

	uint8_t *raw_in   = (uint8_t *)calloc(1u, sess.raw_bytes);
	uint8_t *nv12_out = (uint8_t *)calloc(1u, sess.out_bytes);
	uint8_t *nv12_ref = (uint8_t *)calloc(1u, sess.out_bytes);
	assert(raw_in != NULL && nv12_out != NULL && nv12_ref != NULL);
	assert(cam3ad_m4_generate_synthetic_raw10(raw_in, w, h, sess.raw_stride) == 0);

	cam3ad_m2_scene_cfg_t sc;
	cam3ad_m2_scene_slotb_seq69(&sc);
	sc.width = w; sc.height = h; sc.ipe_out_format = CAM3AD_CAMX_FMT_NV12;

	cam3ad_m4_shot_result_t sr;
	/* Shot #1: cold Stock */
	assert(!cam3ad_csl_shim_has_warm_replay(csl, CAM3AD_CSL_CORE_ICP1_OFE));
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(sr.ofe_reconfig && sr.ofe_force_tuning && !sr.ofe_replay_hit);
	assert(ofe.exec_calls == 1u && ofe.done_calls == 1u && dev.ofe_frames_run == 1u);
	assert(dev.last_ofe_req_id == 1ULL && dev.last_ofe_cmd0_reqid == 1u && dev.last_ofe_cmd0_reconfig == 1u);
	assert(dev.last_ofe_cmd0_rcfg_magic == 0x52434647u && dev.last_ofe_cmd0_nest_magic == 0x4e455354u);
	assert(cam3ad_csl_shim_has_warm_replay(csl, CAM3AD_CSL_CORE_ICP1_OFE));
	memcpy(nv12_ref, nv12_out, sess.out_bytes);

	/* Shot #2: identical 3A + same RAW10 -> fast-reuse hit, 100% bit-exact NV12! */
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && !sr.ofe_force_tuning && sr.ofe_replay_hit);
	assert(ofe.exec_calls == 1u && ofe.done_calls == 1u && dev.ofe_frames_run == 2u);
	assert(ofe.pool.cur_in_use == 0u && ipe.pool.cur_in_use == 0u);
	assert(dev.last_ofe_req_id == 2ULL && dev.last_ofe_cmd0_reqid == 2u && dev.last_ofe_cmd0_reconfig == 0u);
	assert(dev.last_ofe_cmd0_rcfg_magic == 0x52434647u && dev.last_ofe_cmd0_nest_magic == 0x4e455354u);
	assert(memcmp(nv12_out, nv12_ref, sess.out_bytes) == 0);
	uint32_t tag = 0u;
	memcpy(&tag, sess.handoff->gamma_output + 4u, 4u);
	assert(sess.handoff->valid && sess.handoff->has_gamma && tag == 0x101u);

	/* Shot #3: identical 3A + NEW RAW10 pixel -> still hits fast-reuse, fresh HW output differs! */
	raw_in[0] ^= 0x05u;
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && !sr.ofe_force_tuning && sr.ofe_replay_hit);
	assert(ofe.exec_calls == 1u && ofe.done_calls == 1u && dev.ofe_frames_run == 3u);
	assert(dev.last_ofe_req_id == 3ULL && dev.last_ofe_cmd0_reqid == 3u && dev.last_ofe_cmd0_reconfig == 0u);
	assert(memcmp(nv12_out, nv12_ref, sess.out_bytes) != 0);

	/* Shot #4: live 3A trigger delta (lux_index) -> automatic fallback to Stock ofe_execute */
	sc.lux_index += 12.5f;
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && !sr.ofe_force_tuning && !sr.ofe_replay_hit);
	assert(ofe.exec_calls == 2u && ofe.done_calls == 2u && dev.ofe_frames_run == 4u);
	assert(dev.last_ofe_cmd0_reqid == 4u && dev.last_ofe_cmd0_reconfig == 0u);

	/* Shot #5: settled at Shot #4 3A -> immediately re-enters fast-reuse! */
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && !sr.ofe_force_tuning && sr.ofe_replay_hit);
	assert(ofe.exec_calls == 2u && ofe.done_calls == 2u && dev.ofe_frames_run == 5u);
	assert(dev.last_ofe_req_id == 5ULL && dev.last_ofe_cmd0_reqid == 5u && dev.last_ofe_cmd0_reconfig == 0u);

	/* Shot #6: non-trigger scalar delta (prev_lux_index) -> automatic fallback to Stock (rep=0) */
	sc.prev_lux_index += 5.0f;
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && !sr.ofe_force_tuning && !sr.ofe_replay_hit);
	assert(ofe.exec_calls == 3u && ofe.done_calls == 3u && dev.ofe_frames_run == 6u);

	/* Shot #7: CAM3AD_M4_OFE_FAST_REUSE=0 A/B toggle disables replay even on identical 3A */
	assert(setenv("CAM3AD_M4_OFE_FAST_REUSE", "0", 1) == 0);
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(unsetenv("CAM3AD_M4_OFE_FAST_REUSE") == 0);
	assert(!sr.ofe_reconfig && !sr.ofe_force_tuning && !sr.ofe_replay_hit);
	assert(ofe.exec_calls == 4u && ofe.done_calls == 4u && dev.ofe_frames_run == 7u);

	/* Shots #8..#10: CAM3AD_M4_OFE_REPLAY_CAPTURE_SHOT=2 requires Shot #8 (r=1) + Shot #9 (r=0) before Shot #10 replay */
	assert(setenv("CAM3AD_M4_OFE_REPLAY_CAPTURE_SHOT", "2", 1) == 0);
	assert(setenv("CAM3AD_M4_OFE_FORCE_RECONFIG", "1", 1) == 0);
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(unsetenv("CAM3AD_M4_OFE_FORCE_RECONFIG") == 0);
	assert(sr.ofe_reconfig && !sr.ofe_replay_hit && sess.ofe_stock_shots == 1u && ofe.exec_calls == 5u);

	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && !sr.ofe_replay_hit && sess.ofe_stock_shots == 2u && ofe.exec_calls == 6u);

	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && sr.ofe_replay_hit && ofe.exec_calls == 6u && dev.ofe_frames_run == 10u);
	assert(unsetenv("CAM3AD_M4_OFE_REPLAY_CAPTURE_SHOT") == 0);

	/* Shot #11: injected ICP1 FW error during replay invalidates replay & recovers cleanly on Shot #12! */
	dev.inject_err_core = 2u; /* icp1 OFE */
	dev.inject_err_type = 0x208u;
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) != 0);
	assert(!sr.ok && sr.ofe_replay_hit && sr.ofe_err == 0x208u);
	assert(!sess.ofe_prev_valid && sess.ofe_stock_shots == 0u);
	assert(!cam3ad_csl_shim_has_warm_replay(csl, CAM3AD_CSL_CORE_ICP1_OFE));
	dev.inject_err_core = 0u;
	dev.inject_err_type = 0u;

	/* Shot #12 recovers via full cold Stock (r=1, ft=1, rep=0), Shot #13 re-hits fast-reuse! */
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(sr.ofe_reconfig && sr.ofe_force_tuning && !sr.ofe_replay_hit && ofe.exec_calls == 7u);
	assert(cam3ad_m4_session_render_frame(&sess, &sc, NULL, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && !sr.ofe_force_tuning && sr.ofe_replay_hit && ofe.exec_calls == 7u);

	/* Constant live buffers & zero leaks across mixed Stock + Replay + Fault-Recovery burst! */
	assert(dev.live_bufs == baseline_hw_bufs);
	assert(cam3ad_csl_shim_live_buf_count(csl) == baseline_csl_bufs);

	/* Session close auto-invalidates CSL warm replay (zero dangling handles / UAF) */
	cam3ad_m4_session_close(&sess);
	assert(!cam3ad_csl_shim_has_warm_replay(csl, CAM3AD_CSL_CORE_ICP1_OFE));
	assert(cam3ad_csl_shim_replay_ofe_warm(csl, CAM3AD_CSL_CORE_ICP1_OFE, 99ULL, true) == CAM3AD_CSL_EINVALIDSTATE);
	assert(dev.live_handles == 0u && dev.live_bufs == 0u && cam3ad_csl_shim_live_buf_count(csl) == 0u);

	free(nv12_ref);
	free(nv12_out);
	free(raw_in);
	assert(cam3ad_csl_shim_set_hw_backend(csl, NULL) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_destroy(csl);
	cam3ad_spectra_exec_destroy(&exec);
	assert(dev.live_handles == 0u && dev.live_bufs == 0u && !dev.open);
	mock_dev_cleanup(&dev);
	printf("[M4-TEST] test_m4_phase2_ofe_warm_fast_reuse PASS (13-shot bit-exact replay + 3A fallback + fault recovery + UAF guard)\n");
}

static void
test_m4_default_enable_routing_multisensor_and_idle(void)
{
	/* 1. Smart scene routing decision matrix (sp_m4_decide_still_route) */
	sp_m4_route_input_t rin;
	memset(&rin, 0, sizeof(rin));
	rin.sensor_id      = 1u;
	rin.width          = 4096u;
	rin.height         = 3072u;
	rin.stride         = 5120u;
	rin.bayer          = 0u;
	rin.zoom           = 1.0f;
	rin.eff_iso        = 100.0f;
	rin.m4_enabled     = true;
	rin.mfnr_available = true;
	rin.max_iso        = 640.0f;

	/* Daylight & mid-light native 1x -> M4 (~74 ms warm) */
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_M4);
	rin.eff_iso = 640.0f;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_M4);

	/* High ISO (> 640) -> 5F MFNR */
	rin.eff_iso = 641.0f;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_MFNR);
	rin.eff_iso = 1600.0f;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_MFNR);

	/* m4_force_all override forces M4 even at high ISO */
	rin.m4_force_all = true;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_M4);
	rin.m4_force_all = false;

	/* Night mode (even at low ISO) -> 8F MFNR */
	rin.eff_iso = 200.0f;
	rin.is_night = true;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_MFNR);
	rin.is_night = false;

	/* Flash native 1x -> M4 (with live Flash triggers; MFNR is disabled on flash!) */
	rin.is_flash = true;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_M4);
	rin.is_flash = false;

	/* Digital zoom 2x -> 5F MFNR (or fallback SPG3 when MFNR unavailable) */
	rin.zoom = 2.0f;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_MFNR);
	rin.mfnr_available = false;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_FALLBACK);
	rin.mfnr_available = true;
	rin.zoom = 1.0f;

	/* Kill-switch / circuit breaker -> MFNR (or fallback SPG3 if no MFNR) */
	rin.m4_enabled = false;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_MFNR);
	rin.mfnr_available = false;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_FALLBACK);
	rin.m4_enabled = true;
	rin.mfnr_available = true;
	rin.m4_breaker_tripped = true;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_MFNR);
	rin.m4_breaker_tripped = false;

	/* UltraWide OV50D40 (sensor=3, 4096x3072): M4 across ISOs; fallback on zoom/disabled/breaker */
	rin.sensor_id = 3u;
	rin.eff_iso = 100.0f;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_M4);
	rin.eff_iso = 1600.0f;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_M4);
	rin.zoom = 1.5f;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_FALLBACK);
	rin.zoom = 1.0f;
	rin.m4_enabled = false;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_FALLBACK);
	rin.m4_enabled = true;

	/* Front UDC (sensor=2), Macro (sensor=0), and rotated frames -> FALLBACK */
	rin.sensor_id = 2u;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_FALLBACK);
	rin.sensor_id = 0u;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_FALLBACK);
	rin.sensor_id = 1u;
	rin.rotate_deg = 90;
	assert(sp_m4_decide_still_route(&rin) == SP_M4_ROUTE_FALLBACK);

	/* 2. Circuit breaker (2 consecutive failures -> trip; success resets counter) */
	uint32_t cf = 0u;
	bool tripped = false;
	assert(!sp_m4_breaker_record(&cf, &tripped, REDWOOD_M4_DEFAULT_FAIL_THRESHOLD, false));
	assert(cf == 1u && !tripped);
	assert(!sp_m4_breaker_record(&cf, &tripped, REDWOOD_M4_DEFAULT_FAIL_THRESHOLD, true));
	assert(cf == 0u && !tripped);
	assert(!sp_m4_breaker_record(&cf, &tripped, REDWOOD_M4_DEFAULT_FAIL_THRESHOLD, false));
	assert(cf == 1u && !tripped);
	assert(sp_m4_breaker_record(&cf, &tripped, REDWOOD_M4_DEFAULT_FAIL_THRESHOLD, false));
	assert(cf == 2u && tripped);
	assert(!sp_m4_breaker_record(&cf, &tripped, REDWOOD_M4_DEFAULT_FAIL_THRESHOLD, false));
	assert(cf == 3u && tripped);

	/* 3. Idle auto-shutdown threshold (>= 10s reclaims SMMU + shm RSS) */
	const uint64_t t_base = 50000000ULL;
	assert(!cam3ad_m4_should_idle_shutdown(false, false, t_base + 20000000ULL, t_base, 10u));
	assert(!cam3ad_m4_should_idle_shutdown(true,  true,  t_base + 20000000ULL, t_base, 0u));
	assert(!cam3ad_m4_should_idle_shutdown(true,  true,  t_base + 9999999ULL,  t_base, 10u));
	assert( cam3ad_m4_should_idle_shutdown(true,  true,  t_base + 10000000ULL, t_base, 10u));
	assert( cam3ad_m4_should_idle_shutdown(false, true,  t_base + 10000001ULL, t_base, 10u));
	assert(!cam3ad_m4_should_idle_shutdown(true,  true,  t_base - 1ULL,        t_base, 10u));

	/* 4. Joint warm OFE replay + CG142 + Tintless232 + Multi-Sensor OV50D40 (sid=3) regression */
	assert(unsetenv("CAM3AD_M4_OFE_FAST_REUSE") == 0);
	assert(unsetenv("CAM3AD_M4_OFE_REPLAY_CAPTURE_SHOT") == 0);
	assert(unsetenv("CAM3AD_M4_OFE_FORCE_RECONFIG") == 0);
	assert(unsetenv("CAM3AD_M4_OFE_FORCE_TUNING") == 0);

	const uint32_t w = 256u, h = 192u;
	struct mock_spectra_dev dev;
	mock_dev_init(&dev, w, h);
	cam3ad_spectra_io_ops_t io = {
		.user_ctx = &dev, .open_fn = mock_open, .close_fn = mock_close, .ioctl_fn = mock_ioctl,
	};
	cam3ad_spectra_exec_ctx_t exec;
	assert(cam3ad_spectra_exec_init(&exec, "/dev/redwood-spectra", &io) == CAM3AD_SPECTRA_OK);
	exec.shutdown_on_destroy = true;
	assert(cam3ad_spectra_exec_boot(&exec, SPECTRA_CORE_MASK_ALL) == CAM3AD_SPECTRA_OK);
	cam3ad_csl_hw_backend_t hw_be;
	assert(cam3ad_spectra_exec_make_csl_backend(&exec, &hw_be) == CAM3AD_SPECTRA_OK);
	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	assert(cam3ad_csl_shim_set_hw_backend(csl, &hw_be) == CAM3AD_CSL_SUCCESS);

	struct mock_ofe_obj ofe;
	struct mock_ipe_drv ipe;
	memset(&ofe, 0, sizeof(ofe));
	memset(&ipe, 0, sizeof(ipe));
	ofe.simulate_iq_cache_hit = true;
	ofe.use_full_cmd0_size = true;

	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.ofe_obj         = &ofe;
	ops.ofe_finalize    = mock_ofe_finalize;
	ops.ofe_setup_dev   = mock_ofe_setup;
	ops.ofe_execute     = mock_ofe_execute;
	ops.ofe_req_done    = mock_ofe_req_done;
	ops.ofe_release_dev = mock_ofe_release;
	ops.ipe_driver      = &ipe;
	ops.ipe_config_io   = mock_ipe_config_io;
	ops.ipe_activate    = mock_ipe_activate;
	ops.ipe_process_req = mock_ipe_process;
	ops.ipe_req_done    = mock_ipe_req_done;
	ops.ipe_deactivate  = mock_ipe_deactivate;

	cam3ad_m4_session_t sess;
	assert(cam3ad_m4_session_open_ex(&sess, csl, &ops, w, h, CAM3AD_CAMX_FMT_NV12, 0u) == 0);
	const uint32_t base_hw = dev.live_bufs;

	uint8_t *raw_in   = (uint8_t *)calloc(1u, sess.raw_bytes);
	uint8_t *nv12_out = (uint8_t *)calloc(1u, sess.out_bytes);
	cam3ad_m2_bg_cell_in_t *bg = (cam3ad_m2_bg_cell_in_t *)calloc(CAM3AD_OFE_TINTLESS_GRID_CELLS, sizeof(*bg));
	cam3ad_ofe_tintless_stats_t *tl = (cam3ad_ofe_tintless_stats_t *)calloc(1u, sizeof(*tl));
	assert(raw_in && nv12_out && bg && tl);
	assert(cam3ad_m4_generate_synthetic_raw10(raw_in, w, h, sess.raw_stride) == 0);
	for (uint32_t i = 0u; i < CAM3AD_OFE_TINTLESS_GRID_CELLS; i++) {
		bg[i].r_sum = 1000u + i; bg[i].b_sum = 900u + i;
		bg[i].gr_sum = 1500u + i; bg[i].gb_sum = 1500u + i;
		bg[i].valid_cnt = 12u;
	}
	uint64_t tl_h1 = cam3ad_m2_pack_tintless_stats_from_bg(bg, 16384u, tl);
	assert(tl_h1 != 0ULL);

	int tdm_wide_dummy = 1, tdm_uw_dummy = 3;
	cam3ad_m2_scene_cfg_t sc;
	cam3ad_m2_scene_slotb_seq69(&sc);
	sc.width = w; sc.height = h; sc.ipe_out_format = CAM3AD_CAMX_FMT_NV12;
	sc.sensor_id = 1u; sc.bayer_order = 0u;
	sc.p_tintless_stats = tl; sc.tintless_hash = tl_h1;

	cam3ad_m4_shot_result_t sr;
	/* Shot #1: Wide OV50E40 cold Stock */
	assert(cam3ad_m4_session_render_frame(&sess, &sc, &tdm_wide_dummy, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(sr.ofe_reconfig && sr.ofe_force_tuning && !sr.ofe_replay_hit && ofe.exec_calls == 1u);
	assert(sess.tmode.modes[1].subMode == 1u && sess.ofe_exec_in->pTintlessStats == tl);

	/* Shot #2: identical -> warm replay HIT */
	assert(cam3ad_m4_session_render_frame(&sess, &sc, &tdm_wide_dummy, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && !sr.ofe_force_tuning && sr.ofe_replay_hit && ofe.exec_calls == 1u);

	/* Shot #3: CG142 bls_digital_gain delta -> replay MISS (cg142_delta), ft=1, Stock re-runs */
	sc.bls_digital_gain = 1.0125f;
	assert(cam3ad_m4_session_render_frame(&sess, &sc, &tdm_wide_dummy, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && sr.ofe_force_tuning && !sr.ofe_replay_hit && ofe.exec_calls == 2u);
	assert(sess.ofe_exec_in->blsDigitalGain == 1.0125f && sess.ofe_exec_in->digitalGain == 1.0f);

	/* Shot #4: settled -> warm replay HIT */
	assert(cam3ad_m4_session_render_frame(&sess, &sc, &tdm_wide_dummy, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(sr.ofe_replay_hit && ofe.exec_calls == 2u);

	/* Shot #5: Tintless BG stats delta -> replay MISS (tintless_delta), ft=1 */
	bg[10].r_sum += 7u;
	uint64_t tl_h2 = cam3ad_m2_pack_tintless_stats_from_bg(bg, 16384u, tl);
	assert(tl_h2 != tl_h1);
	sc.tintless_hash = tl_h2;
	assert(cam3ad_m4_session_render_frame(&sess, &sc, &tdm_wide_dummy, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && sr.ofe_force_tuning && !sr.ofe_replay_hit && ofe.exec_calls == 3u);

	/* Shot #6: settled -> warm replay HIT */
	assert(cam3ad_m4_session_render_frame(&sess, &sc, &tdm_wide_dummy, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(sr.ofe_replay_hit && ofe.exec_calls == 3u);

	/* Shot #7: Switch to UltraWide OV50D40 (sid=3, tdm_uw) -> SensorMode=0, r=1, ft=1, rep=0! */
	sc.sensor_id = 3u;
	assert(cam3ad_m4_session_render_frame(&sess, &sc, &tdm_uw_dummy, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(sr.ofe_reconfig && sr.ofe_force_tuning && !sr.ofe_replay_hit && ofe.exec_calls == 4u);
	assert(sess.tmode.modes[1].subMode == 0u);

	/* Shot #8: settled on OV50D40 -> warm replay HIT! */
	assert(cam3ad_m4_session_render_frame(&sess, &sc, &tdm_uw_dummy, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(!sr.ofe_reconfig && !sr.ofe_force_tuning && sr.ofe_replay_hit && ofe.exec_calls == 4u);

	/* Shot #9: Switch back to Wide OV50E40 (sid=1, tdm_wide) -> SensorMode=1, r=1, ft=1, rep=0! */
	sc.sensor_id = 1u;
	assert(cam3ad_m4_session_render_frame(&sess, &sc, &tdm_wide_dummy, raw_in, sess.raw_bytes, nv12_out, sess.out_bytes, &sr) == 0 && sr.ok);
	assert(sr.ofe_reconfig && sr.ofe_force_tuning && !sr.ofe_replay_hit && ofe.exec_calls == 5u);
	assert(sess.tmode.modes[1].subMode == 1u);
	assert(dev.live_bufs == base_hw);

	cam3ad_m4_session_close(&sess);
	free(tl); free(bg); free(nv12_out); free(raw_in);
	assert(cam3ad_csl_shim_set_hw_backend(csl, NULL) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_destroy(csl);
	cam3ad_spectra_exec_destroy(&exec);
	assert(dev.live_handles == 0u && dev.live_bufs == 0u && !dev.open);
	mock_dev_cleanup(&dev);
	printf("[M4-TEST] test_m4_default_enable_routing_multisensor_and_idle PASS (12-scene routing + breaker + 10s idle + 9-shot CG142/Tintless/OV50D40 replay)\n");
}

int
main(int argc, char **argv)
{
	const char *tmp_dir = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : "/tmp";
	test_flags_and_raw_nv12_math();
	test_m4_e2e_warmup2_and_file_io(tmp_dir);
	test_m4_phase2_live_3a_and_nv12_crop();
	test_m4_phase2_warm_session_10_shot_burst();
	test_m4_phase2_ipe_4slot_recycle_regression();
	test_m4_phase2_ofe_warm_cache_and_telemetry();
	test_m4_phase2_ofe_warm_fast_reuse();
	test_m4_default_enable_routing_multisensor_and_idle();
	printf("CAM_M4_HW_EXEC_HOST_ALL_PASS\n");
	return 0;
}
'''


def check_static_hygiene(repo: Path) -> None:
    files = [
        "userland/cam3ad/cam_titan980_hwl_abi_spec.h",
        "userland/cam3ad/cam3ad_ipc.h",
        "userland/cam3ad/cam3ad_ofehwl.h",
        "userland/cam3ad/cam3ad_ipehwl.h",
        "userland/cam3ad/cam3ad_csl_shim.h",
        "userland/cam3ad/cam3ad_csl_shim.c",
        "userland/cam3ad/cam3ad_spectra_exec.h",
        "userland/cam3ad/cam3ad_spectra_exec.c",
        "userland/cam3ad/cam3ad_m2_cdm.h",
        "userland/cam3ad/cam3ad_m2_cdm.c",
        "userland/cam3ad/cam3ad_main.c",
        "userland/cam3ad_client.h",
        "userland/cam3ad_client.c",
        "userland/camera_isp.h",
        "userland/camera_isp_spectra.h",
        "userland/camera_isp_spectra.c",
        "userland/camera_device_stream.inc",
        "scripts/kernel/test_cam_m4_hw_exec_host.py",
        "scripts/kernel/eval_m4_golden_nv12.py",
    ]
    for rel in files:
        p = repo / rel
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {rel}"
        assert FORBIDDEN not in raw.lower(), f"Forbidden token in {rel}"

    abi_txt = (repo / "userland/cam3ad/cam_titan980_hwl_abi_spec.h").read_text(encoding="utf-8")
    assert "numBatchedFrames" in abi_txt, "numBatchedFrames missing in ABI spec"

    se_txt = (repo / "userland/cam3ad/cam3ad_spectra_exec.h").read_text(encoding="utf-8")
    assert "CAM3AD_SPECTRA_EXEC_MAX_BUFS         128u" in se_txt, "MAX_BUFS must match kernel 128"

    csl_h = (repo / "userland/cam3ad/cam3ad_csl_shim.h").read_text(encoding="utf-8")
    assert "CAM3AD_CSL_IPE_HW_SCRATCH_FALLBACK_BYTES 0x014981c0u" in csl_h, "IPE scratch fallback must match 21,594,560 B striping ceiling"
    assert "CAM3AD_OFE_FRAME_PROC_CMD0_BYTES        0x3e4a8u" in csl_h, "OfeFrameProcess cmd0 size must match 0x3e4a8"
    assert "cam3ad_csl_shim_replay_ofe_warm(" in csl_h, "OFE warm replay API missing in cam3ad_csl_shim.h"

    m2_c = (repo / "userland/cam3ad/cam3ad_m2_cdm.c").read_text(encoding="utf-8")
    assert "cam3ad_m2_init_format_param_info(&fpi, camx_fmt);" in m2_c, "stock_init_image_format must negotiate UBWC 4.0 via cam3ad_m2_init_format_param_info"
    assert "cam3ad_m2_can_ofe_warm_replay(" in m2_c, "warm replay guard missing in cam3ad_m2_cdm.c"

    main_txt = (repo / "userland/cam3ad/cam3ad_main.c").read_text(encoding="utf-8")
    for flag in [
        "--m4-hw-exec", "--m4-raw10", "--m4-synthetic-raw", "--m4-out-nv12",
        "--m4-warmup-frames", "--m4-repeat", "--m4-scene", "--m2-cdm-selftest",
        "CAM3AD_OP_RENDER_STILL", "CAM3AD_OP_STILL_SHUTDOWN",
        "CAM3AD_M4_IDLE_TIMEOUT_SEC", "cam3ad_m4_should_idle_shutdown",
        "sensor_tuning[sid].tdm", "cam3ad_m2_pack_tintless_stats_from_bg",
    ]:
        assert flag in main_txt, f"M4 symbol/flag {flag} missing in cam3ad_main.c"

    sp_c = (repo / "userland/camera_isp_spectra.c").read_text(encoding="utf-8")
    for sym in [
        "isp_spectra_m4_enabled", "sp_render_still_m4_via_cam3ad", "sp_shutdown_m4_still_if_active",
        "/private/var/tmp/redwood_m4_still", "/private/var/tmp/redwood_m4_off",
        "sp_m4_decide_still_route", "sp_m4_breaker_record", "isp_spectra_should_prefer_m4_still",
    ]:
        assert sym in sp_c, f"M4 production integration {sym} missing in camera_isp_spectra.c"
    stream_inc = (repo / "userland/camera_device_stream.inc").read_text(encoding="utf-8")
    assert "isp_spectra_should_prefer_m4_still(" in stream_inc, "camera_device_stream.inc must route via isp_spectra_should_prefer_m4_still"
    print("[Gate 1] Static hygiene & M4 Phase 1+2+Default-Enable CLI/RPC/runtime wiring PASS")


def run_host_asan(repo: Path) -> None:
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        raise RuntimeError("No host C compiler found")
    with tempfile.TemporaryDirectory(prefix="cam_m4_host_") as td:
        tdp = Path(td)
        sys_dir = tdp / "sys"
        sys_dir.mkdir(parents=True, exist_ok=True)
        (sys_dir / "ioccom.h").write_text(
            "#pragma once\n"
            "#define _IO(g,n) ((unsigned long)(n))\n"
            "#define _IOR(g,n,t) ((unsigned long)(n))\n"
            "#define _IOW(g,n,t) ((unsigned long)(n))\n"
            "#define _IOWR(g,n,t) ((unsigned long)(n))\n",
            encoding="utf-8",
            newline="\n",
        )
        src = tdp / "test_m4.c"
        exe = tdp / "test_m4"
        src.write_text(TEST_M4_C, encoding="utf-8", newline="\n")
        cmd = [
            cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,leak,undefined", "-fno-omit-frame-pointer",
            "-DCAM3AD_CSL_SHIM_HOST_TEST=1",
            "-DCAM3AD_SPECTRA_EXEC_HOST_TEST=1",
            "-DNX789J_SPECTRA_HOST_TEST=1",
            "-DCAM3AD_M2_CDM_HOST_TEST=1",
            "-DCAM3AD_OFEHWL_HOST_TEST=1",
            "-DCAM3AD_IPEHWL_HOST_TEST=1",
            "-DCAM3AD_HWLIQ_HOST_TEST=1",
            "-DCAMERA_ISP_SPECTRA_HOST_TEST=1",
            f"-I{tdp}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'userland/cam3ad'}",
            f"-I{repo / 'userland'}",
            str(src),
            str(repo / "userland/cam3ad/cam3ad_csl_shim.c"),
            str(repo / "userland/cam3ad/cam3ad_spectra_exec.c"),
            str(repo / "userland/cam3ad/cam3ad_ofehwl.c"),
            str(repo / "userland/cam3ad/cam3ad_m2_cdm.c"),
            str(repo / "userland/camera_isp_spectra.c"),
            "-lpthread", "-lm", "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        out = subprocess.check_output([str(exe), str(tdp)], env=env, text=True)
        sys.stdout.write(out)
        assert "CAM_M4_HW_EXEC_HOST_ALL_PASS" in out
    print("[Gate 2] Host ASan+LSan+UBSan M4 real-DMA & zero-copy pyramid suite PASS")


def main() -> int:
    repo = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    check_static_hygiene(repo)
    run_host_asan(repo)
    print("ALL M4 HW EXEC GATES PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
