#!/usr/bin/env python3
"""
Host & arm64 verification suite for cam3ad_spectra_exec (Native Stock CSL -> /dev/redwood-spectra).

4 Gates:
  1. Hygiene & UAPI parity: CR=0 pure LF, 0 forbidden tokens, >=12 _Static_asserts, all SPECTRA_IOC_*.
  2. ASan+LSan+UBSan (-Wall -Wextra -Werror) full closed-loop simulation:
       cam3ad_ofehwl + cam3ad_ipehwl -> cam3ad_csl_shim -> cam3ad_spectra_exec -> stateful mock /dev/redwood-spectra
     Verifies icp1 (OFE) & icp0 (IPE680 1F + 5F-MFNR 4-pass), 64 KiB SMMU IOVA alignment, region
     apertures, live DMI LUT upload & relocation, zero OOB CDM/DMI bytes, negative fault guards,
     strict teardown order (DESTROY_HANDLE before FREE_BUF), and 0 memory/DMA leaks.
  3. Cross-compile cam3ad_spectra_exec.arm64.o via xnu-clang -arch arm64 -O2 -Wall -Wextra -Werror.
  4. Full multi-module arm64 zero-collision symbol link audit across all cam3ad_* & bionic_* objects.
"""
from __future__ import annotations

import collections
import os
import pathlib
import subprocess
import sys
import tempfile


FORBIDDEN_TOKEN = b"anni" + b"bale"

HARNESS_C = r"""
#define CAM3AD_SPECTRA_EXEC_HOST_TEST 1
#define CAM3AD_CSL_SHIM_HOST_TEST     1
#define CAM3AD_OFEHWL_HOST_TEST       1
#define CAM3AD_IPEHWL_HOST_TEST       1
#define NX789J_SPECTRA_HOST_TEST      1

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad_csl_shim.h"
#include "cam3ad_ofehwl.h"
#include "cam3ad_ipehwl.h"
#include "cam3ad_spectra_exec.h"

/* ---- Stateful Mock /dev/redwood-spectra Kernel Driver ---- */
#define MOCK_MAX_BUFS    64u
#define MOCK_MAX_HANDLES 16u

typedef struct {
	bool     active;
	uint32_t buf_id;
	uint32_t region;
	uint32_t iova;
	uint32_t size;
	uint8_t *mem;
} mock_buf_t;

typedef struct {
	bool     active;
	uint32_t core_id;
	uint32_t handle_type;
	uint32_t fw_handle;
} mock_handle_t;

typedef struct {
	int           fd_open;
	uint32_t      booted_mask;
	uint32_t      next_buf_id;
	uint32_t      next_handle[2];
	uint32_t      iova_cursor[3];
	mock_buf_t    bufs[MOCK_MAX_BUFS];
	mock_handle_t handles[MOCK_MAX_HANDLES];

	/* Fault injection knobs */
	bool          inject_bad_align;
	uint32_t      inject_frame_err;
	uint32_t      inject_frame_fsr;
	uint32_t      inject_frame_pfault;

	/* Telemetry & teardown ordering assertions */
	uint32_t      cnt_boot;
	uint32_t      cnt_ping;
	uint32_t      cnt_create_hdl;
	uint32_t      cnt_destroy_hdl;
	uint32_t      cnt_alloc_buf;
	uint32_t      cnt_free_buf;
	uint32_t      cnt_buf_write;
	uint32_t      cnt_buf_read;
	uint32_t      cnt_config_io[2];
	uint32_t      cnt_frame_proc[2];
	uint32_t      cnt_shutdown;
	uint32_t      cnt_cdm_dmi_verified;
	uint32_t      last_dmi_bytes_matched;
	bool          saw_free_after_all_handles_destroyed;
	bool          had_teardown_order_violation;
	bool          in_teardown_phase;

	/* Optional expected DMI byte pattern to cross-check inside mock kernel DMA */
	const uint8_t *expect_dmi_bytes;
	uint32_t       expect_dmi_len;
} mock_spectra_dev_t;

static void
mock_dev_init(mock_spectra_dev_t *m)
{
	memset(m, 0, sizeof(*m));
	m->next_buf_id = 1u;
	m->next_handle[0] = 0x1001u;
	m->next_handle[1] = 0x2001u;
	/* Offset kernel SMMU cursors intentionally away from cam3ad_csl_shim defaults (+1 MiB)
	 * so every virtual->real SMMU IOVA relocation MUST genuinely rewrite addresses! */
	m->iova_cursor[0] = CAM3AD_CSL_ICP0_SHARED_BASE + 0x00100000u; /* 0x80f00000 */
	m->iova_cursor[1] = CAM3AD_CSL_ICP1_SHARED_BASE + 0x00200000u; /* 0xa8200000 */
	m->iova_cursor[2] = CAM3AD_CSL_IO_BASE          + 0x00300000u; /* 0xc8300000 */
}

static uint32_t
mock_active_handles(const mock_spectra_dev_t *m)
{
	uint32_t n = 0u;
	for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; i++) {
		if (m->handles[i].active) n++;
	}
	return n;
}

static uint32_t
mock_active_bufs(const mock_spectra_dev_t *m)
{
	uint32_t n = 0u;
	for (uint32_t i = 0u; i < MOCK_MAX_BUFS; i++) {
		if (m->bufs[i].active) n++;
	}
	return n;
}

static mock_buf_t *
mock_find_buf_by_id(mock_spectra_dev_t *m, uint32_t id)
{
	for (uint32_t i = 0u; i < MOCK_MAX_BUFS; i++) {
		if (m->bufs[i].active && m->bufs[i].buf_id == id) {
			return &m->bufs[i];
		}
	}
	return NULL;
}

static mock_buf_t *
mock_find_buf_by_iova(mock_spectra_dev_t *m, uint32_t iova, uint32_t len, uint32_t *off_out)
{
	for (uint32_t i = 0u; i < MOCK_MAX_BUFS; i++) {
		mock_buf_t *b = &m->bufs[i];
		if (!b->active) continue;
		if (iova >= b->iova && (uint64_t)(iova - b->iova) + (uint64_t)len <= (uint64_t)b->size) {
			if (off_out != NULL) *off_out = iova - b->iova;
			return b;
		}
	}
	return NULL;
}

static mock_handle_t *
mock_find_handle(mock_spectra_dev_t *m, uint32_t core_id, uint32_t fw_handle)
{
	for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; i++) {
		if (m->handles[i].active &&
		    m->handles[i].core_id == core_id &&
		    m->handles[i].fw_handle == fw_handle) {
			return &m->handles[i];
		}
	}
	return NULL;
}

/* Deep mock-hardware CDM & SMMU IOVA verifier executed on CONFIG_IO / FRAME_PROCESS */
static bool
mock_audit_submitted_cdm(mock_spectra_dev_t *m, uint32_t core_id, uint32_t cmd_iova, uint32_t max_len)
{
	uint32_t want_region = (core_id == SPECTRA_CORE_ICP1)
	    ? SPECTRA_BUF_REGION_ICP1_SHARED : SPECTRA_BUF_REGION_ICP0_SHARED;
	uint32_t want_base = (core_id == SPECTRA_CORE_ICP1)
	    ? CAM3AD_SPECTRA_EXEC_OFE_BASE_ADDR : CAM3AD_SPECTRA_EXEC_IPE_BASE_ADDR;

	uint32_t off = 0u;
	mock_buf_t *cb = mock_find_buf_by_iova(m, cmd_iova, 4u, &off);
	if (cb == NULL || cb->region != want_region) {
		fprintf(stderr, "[mock] submitted IOVA %#x not in active core %u SHARED buffer!\n",
		    cmd_iova, core_id);
		return false;
	}
	if ((cb->iova & 0xffffu) != 0u) {
		fprintf(stderr, "[mock] submitted buffer IOVA %#x not 64 KiB aligned!\n", cb->iova);
		return false;
	}

	uint32_t avail = cb->size - off;
	if (max_len > 0u && max_len < avail) {
		avail = max_len;
	}
	const uint8_t *p = cb->mem + off;
	uint32_t pos = 0u;
	bool saw_base = false;

	while (pos + 4u <= avail) {
		uint32_t w0 = 0u;
		memcpy(&w0, p + pos, 4u);
		if (w0 == 0u) {
			/* Trailing zero padding in page-rounded DMA buffer */
			break;
		}
		uint32_t op = (w0 >> 24) & 0xffu;
		if (op == CAM3AD_CSL_CDM_CMD_CHANGE_BASE) {
			uint32_t base = w0 & 0x00ffffffu;
			if (base != want_base) {
				fprintf(stderr, "[mock] core %u saw wrong CHANGE_BASE %#x (want %#x)\n",
				    core_id, base, want_base);
				return false;
			}
			saw_base = true;
			pos += 4u;
		} else if (op == CAM3AD_CSL_CDM_CMD_PERF_CTRL) {
			pos += 4u;
		} else if (op == CAM3AD_CSL_CDM_CMD_REG_CONT) {
			uint32_t cnt = w0 & 0xffffu;
			uint32_t step = (2u + cnt) * 4u;
			if (step > avail - pos) return false;
			pos += step;
		} else if (op == CAM3AD_CSL_CDM_CMD_REG_RANDOM) {
			uint32_t cnt = w0 & 0xffffu;
			uint32_t step = (1u + 2u * cnt) * 4u;
			if (step > avail - pos) return false;
			pos += step;
		} else if (op == CAM3AD_CSL_CDM_CMD_DMI ||
		           op == CAM3AD_CSL_CDM_CMD_DMI32 ||
		           op == CAM3AD_CSL_CDM_CMD_DMI64) {
			if (12u > avail - pos) return false;
			uint32_t dmi_len = (w0 & 0xffffu) + 1u;
			uint32_t dmi_iova = 0u;
			memcpy(&dmi_iova, p + pos + 4u, 4u);
			uint32_t dmi_off = 0u;
			mock_buf_t *db = mock_find_buf_by_iova(m, dmi_iova, dmi_len, &dmi_off);
			if (db == NULL || db->region != want_region) {
				fprintf(stderr, "[mock] core %u DMI iova=%#x len=%u not mapped in SHARED region!\n",
				    core_id, dmi_iova, dmi_len);
				return false;
			}
			if ((db->iova & 0xffffu) != 0u) return false;
			m->cnt_cdm_dmi_verified++;
			if (m->expect_dmi_bytes != NULL && m->expect_dmi_len == dmi_len) {
				if (memcmp(db->mem + dmi_off, m->expect_dmi_bytes, dmi_len) == 0) {
					m->last_dmi_bytes_matched++;
				}
			}
			pos += 12u;
		} else if (op == CAM3AD_CSL_CDM_CMD_BUFF_INDIRECT) {
			if (8u > avail - pos) return false;
			pos += 8u;
		} else if (op == CAM3AD_CSL_CDM_CMD_GEN_IRQ) {
			if (8u > avail - pos) return false;
			pos += 8u;
		} else if (op == CAM3AD_CSL_CDM_CMD_WAIT_EVENT) {
			if (12u > avail - pos) return false;
			pos += 12u;
		} else {
			fprintf(stderr, "[mock] unexpected CDM opcode %#x @+%u\n", op, pos);
			return false;
		}
	}
	return saw_base && (pos > 0u);
}

static int
mock_open(void *user, const char *path, int oflag)
{
	(void)oflag;
	mock_spectra_dev_t *m = (mock_spectra_dev_t *)user;
	if (strcmp(path, SPECTRA_DEVICE_PATH) != 0) {
		errno = ENOENT;
		return -1;
	}
	m->fd_open = 42;
	return m->fd_open;
}

static int
mock_close(void *user, int fd)
{
	mock_spectra_dev_t *m = (mock_spectra_dev_t *)user;
	assert(fd == m->fd_open);
	m->fd_open = -1;
	return 0;
}

static int
mock_ioctl(void *user, int fd, unsigned long req, void *arg)
{
	mock_spectra_dev_t *m = (mock_spectra_dev_t *)user;
	assert(fd == m->fd_open);

	if (req == SPECTRA_IOC_GET_INFO) {
		struct spectra_device_info *info = (struct spectra_device_info *)arg;
		memset(info, 0, sizeof(*info));
		info->version = SPECTRA_ABI_VERSION;
		info->flags = SPECTRA_INFO_DEV_PRESENT | SPECTRA_INFO_FW0_PRESENT | SPECTRA_INFO_FW1_PRESENT;
		if (m->booted_mask & SPECTRA_CORE_MASK_ICP0) info->flags |= SPECTRA_INFO_ICP0_READY;
		if (m->booted_mask & SPECTRA_CORE_MASK_ICP1) info->flags |= SPECTRA_INFO_ICP1_READY;
		info->fw_version[0] = 0x00090800u;
		info->fw_version[1] = 0x00090801u;
		info->smmu_cb = 12u;
		return 0;
	}
	if (req == SPECTRA_IOC_BOOT) {
		struct spectra_boot_req *b = (struct spectra_boot_req *)arg;
		m->booted_mask |= (b->core_mask & SPECTRA_CORE_MASK_ALL);
		b->booted_mask = m->booted_mask;
		b->fw_version[0] = 0x00090800u;
		b->fw_version[1] = 0x00090801u;
		b->api_version[0] = 0x00020001u;
		b->api_version[1] = 0x00020001u;
		m->cnt_boot++;
		return 0;
	}
	if (req == SPECTRA_IOC_PING) {
		struct spectra_ping_req *p = (struct spectra_ping_req *)arg;
		if (p->core_id >= SPECTRA_CORE_COUNT || !(m->booted_mask & (1u << p->core_id))) {
			errno = ENODEV;
			return -1;
		}
		p->cookie_out = p->cookie_in;
		p->rtt_us = 275u;
		m->cnt_ping++;
		return 0;
	}
	if (req == SPECTRA_IOC_CREATE_HANDLE) {
		struct spectra_handle_req *h = (struct spectra_handle_req *)arg;
		if (h->core_id >= SPECTRA_CORE_COUNT || !(m->booted_mask & (1u << h->core_id))) {
			errno = EINVAL;
			return -1;
		}
		/* Enforce exact handle_type <-> core_id match */
		if (h->core_id == SPECTRA_CORE_ICP0 &&
		    h->handle_type != SPECTRA_HANDLE_IPE_NON_RT &&
		    h->handle_type != SPECTRA_HANDLE_IPE_RT &&
		    h->handle_type != SPECTRA_HANDLE_IPE_SEMI_RT) {
			errno = EINVAL;
			return -1;
		}
		if (h->core_id == SPECTRA_CORE_ICP1 &&
		    h->handle_type != SPECTRA_HANDLE_OFE_NON_RT &&
		    h->handle_type != SPECTRA_HANDLE_OFE_RT &&
		    h->handle_type != SPECTRA_HANDLE_OFE_SEMI_RT) {
			errno = EINVAL;
			return -1;
		}
		for (uint32_t i = 0u; i < MOCK_MAX_HANDLES; i++) {
			if (!m->handles[i].active) {
				m->handles[i].active = true;
				m->handles[i].core_id = h->core_id;
				m->handles[i].handle_type = h->handle_type;
				m->handles[i].fw_handle = m->next_handle[h->core_id]++;
				h->fw_handle = m->handles[i].fw_handle;
				h->err_type = 0u;
				m->cnt_create_hdl++;
				return 0;
			}
		}
		errno = EBUSY;
		return -1;
	}
	if (req == SPECTRA_IOC_DESTROY_HANDLE) {
		struct spectra_handle_req *h = (struct spectra_handle_req *)arg;
		mock_handle_t *slot = mock_find_handle(m, h->core_id, h->fw_handle);
		if (slot == NULL) {
			errno = ENOENT;
			return -1;
		}
		memset(slot, 0, sizeof(*slot));
		h->err_type = 0u;
		m->cnt_destroy_hdl++;
		return 0;
	}
	if (req == SPECTRA_IOC_ALLOC_BUF) {
		struct spectra_buf_alloc_req *ba = (struct spectra_buf_alloc_req *)arg;
		if (ba->region >= SPECTRA_BUF_REGION_COUNT || ba->size == 0u ||
		    ba->size > CAM3AD_SPECTRA_EXEC_MAX_USER_BUF_SZ) {
			errno = EINVAL;
			return -1;
		}
		uint32_t mapped = (ba->size + 16383u) & ~16383u;
		uint32_t span   = (mapped + 0xffffu) & ~0xffffu;
		uint32_t iova   = m->iova_cursor[ba->region];
		m->iova_cursor[ba->region] += span;
		if (m->inject_bad_align) {
			iova += 0x1000u; /* intentionally misaligned! */
			m->inject_bad_align = false;
		}
		for (uint32_t i = 0u; i < MOCK_MAX_BUFS; i++) {
			if (!m->bufs[i].active) {
				m->bufs[i].mem = (uint8_t *)calloc(1u, mapped);
				assert(m->bufs[i].mem != NULL);
				m->bufs[i].active = true;
				m->bufs[i].buf_id = m->next_buf_id++;
				m->bufs[i].region = ba->region;
				m->bufs[i].iova = iova;
				m->bufs[i].size = mapped;
				ba->buf_id = m->bufs[i].buf_id;
				ba->iova = iova;
				ba->mapped_size = mapped;
				m->cnt_alloc_buf++;
				return 0;
			}
		}
		errno = EBUSY;
		return -1;
	}
	if (req == SPECTRA_IOC_FREE_BUF) {
		uint32_t bid = *(const uint32_t *)arg;
		if (m->in_teardown_phase) {
			if (mock_active_handles(m) > 0u) {
				m->had_teardown_order_violation = true;
			} else {
				m->saw_free_after_all_handles_destroyed = true;
			}
		}
		mock_buf_t *b = mock_find_buf_by_id(m, bid);
		if (b == NULL) {
			errno = ENOENT;
			return -1;
		}
		free(b->mem);
		memset(b, 0, sizeof(*b));
		m->cnt_free_buf++;
		return 0;
	}
	if (req == SPECTRA_IOC_BUF_WRITE) {
		const struct spectra_buf_rw_req *rw = (const struct spectra_buf_rw_req *)arg;
		mock_buf_t *b = mock_find_buf_by_id(m, rw->buf_id);
		if (b == NULL || rw->offset > b->size || rw->length > b->size - rw->offset) {
			errno = EINVAL;
			return -1;
		}
		memcpy(b->mem + rw->offset, (const void *)(uintptr_t)rw->user_ptr, rw->length);
		m->cnt_buf_write++;
		return 0;
	}
	if (req == SPECTRA_IOC_BUF_READ) {
		const struct spectra_buf_rw_req *rw = (const struct spectra_buf_rw_req *)arg;
		mock_buf_t *b = mock_find_buf_by_id(m, rw->buf_id);
		if (b == NULL || rw->offset > b->size || rw->length > b->size - rw->offset) {
			errno = EINVAL;
			return -1;
		}
		memcpy((void *)(uintptr_t)rw->user_ptr, b->mem + rw->offset, rw->length);
		m->cnt_buf_read++;
		return 0;
	}
	if (req == SPECTRA_IOC_CONFIG_IO) {
		struct spectra_config_io_req *cio = (struct spectra_config_io_req *)arg;
		if (mock_find_handle(m, cio->core_id, cio->fw_handle) == NULL) {
			errno = ENOENT;
			return -1;
		}
		if (cio->config_size > 0u && (cio->flags & SPECTRA_CFGIO_FLAG_WRAP_MEM_MAP) == 0u) {
			errno = EINVAL;
			return -1;
		}
		if (!mock_audit_submitted_cdm(m, cio->core_id, cio->config_iova, cio->config_size)) {
			errno = EFAULT;
			return -1;
		}
		cio->err_type = 0u;
		cio->scratch_mem_size = (cio->core_id == SPECTRA_CORE_ICP1) ? 0x180000u : 0x240000u;
		cio->rtt_us = 820u;
		cio->smmu_fsr = 0u;
		m->cnt_config_io[cio->core_id]++;
		return 0;
	}
	if (req == SPECTRA_IOC_FRAME_PROCESS) {
		struct spectra_frame_req *fr = (struct spectra_frame_req *)arg;
		if (mock_find_handle(m, fr->core_id, fr->fw_handle) == NULL) {
			errno = ENOENT;
			return -1;
		}
		if (!mock_audit_submitted_cdm(m, fr->core_id, fr->indirect_iova, 0u)) {
			errno = EFAULT;
			return -1;
		}
		fr->err_type    = m->inject_frame_err;
		fr->smmu_fsr    = m->inject_frame_fsr;
		fr->pfault_info = m->inject_frame_pfault;
		fr->rtt_us      = (fr->core_id == SPECTRA_CORE_ICP1) ? 4100u : 5300u;
		m->inject_frame_err = 0u;
		m->inject_frame_fsr = 0u;
		m->inject_frame_pfault = 0u;
		m->cnt_frame_proc[fr->core_id]++;
		return 0;
	}
	if (req == SPECTRA_IOC_SHUTDOWN) {
		uint32_t mask = *(const uint32_t *)arg;
		m->booted_mask &= ~mask;
		m->cnt_shutdown++;
		return 0;
	}
	errno = ENOTTY;
	return -1;
}

/* ---- Adapter bridging cam3ad_ofehwl -> cam3ad_csl_shim (mirrors cam3ad_main.c) ---- */
static int32_t
ofe_bridge_acquire(void *u, uint32_t hSession, int32_t *phDev, uint32_t devIdx,
    void *a, uint32_t b, void *c, void *d, const char *pName)
{
	(void)a; (void)b; (void)c; (void)d;
	cam3ad_csl_shim_set_active((cam3ad_csl_shim_ctx_t *)u);
	return cam3ad_csl_acquire_device((int32_t)hSession, phDev, (int32_t)devIdx, NULL, 0u, NULL, 0u, pName);
}

static int32_t
ofe_bridge_release_dev(void *u, uint32_t hSession, int32_t hDev)
{
	cam3ad_csl_shim_set_active((cam3ad_csl_shim_ctx_t *)u);
	return cam3ad_csl_release_device((int32_t)hSession, hDev);
}

static int32_t
ofe_bridge_alloc(void *u, const char *pName, cam3ad_csl_buf_info_t *out,
    uint32_t size, uint32_t align, uint32_t flags, uint64_t heapMask, uint32_t reserved)
{
	(void)heapMask; (void)reserved;
	cam3ad_csl_shim_ctx_t *shim = (cam3ad_csl_shim_ctx_t *)u;
	cam3ad_csl_shim_set_active(shim);
	cam3ad_csl_buffer_info_t bi;
	memset(&bi, 0, sizeof(bi));
	int32_t rc = cam3ad_csl_alloc(pName, &bi, size, align, flags, NULL, 0u);
	if (rc != CAM3AD_CSL_SUCCESS) return rc;
	uint32_t iova = 0u;
	(void)cam3ad_csl_shim_lookup_iova(shim, bi.hBuffer, &iova, NULL, NULL);
	memset(out, 0, sizeof(*out));
	out->hBuffer = bi.hBuffer;
	out->pVirtualAddr = bi.pVirtualAddr;
	out->offset = iova;
	out->fd = bi.fd;
	out->size = bi.size;
	out->flags = bi.flags;
	return CAM3AD_CSL_SUCCESS;
}

static int32_t
ofe_bridge_release_buf(void *u, uint32_t hBuf)
{
	cam3ad_csl_shim_set_active((cam3ad_csl_shim_ctx_t *)u);
	return cam3ad_csl_release_buffer((int32_t)hBuf);
}

static int32_t
ofe_bridge_submit(void *u, uint32_t hSession, int32_t hDev, uint32_t hPktBuf, uint64_t off, uint32_t flags)
{
	cam3ad_csl_shim_ctx_t *shim = (cam3ad_csl_shim_ctx_t *)u;
	cam3ad_csl_shim_set_active(shim);
	int rc = cam3ad_csl_submit((int32_t)hSession, hDev, (int32_t)hPktBuf, off, flags);
	if (rc == CAM3AD_CSL_SUCCESS) return rc;

	/* Wrap raw OFE CDM stream into SM8750 cam_packet */
	cam3ad_csl_buffer_info_t bi;
	if (cam3ad_csl_get_buffer_info((int32_t)hPktBuf, &bi) != CAM3AD_CSL_SUCCESS) return rc;
	uint32_t cmd_len = (flags > 0u && flags <= bi.size) ? flags : (uint32_t)bi.size;
	const uint32_t pkt_sz = (uint32_t)offsetof(cam3ad_cam_packet_t, payload) +
	    (uint32_t)sizeof(cam3ad_cam_cmd_buf_desc_t);
	cam3ad_csl_buffer_info_t wrap;
	if (cam3ad_csl_alloc("OFE_WrapPkt", &wrap, pkt_sz, 64u, 0u, &hDev, 1u) != CAM3AD_CSL_SUCCESS) {
		return CAM3AD_CSL_ENOMEMORY;
	}
	cam3ad_cam_packet_t hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.header.op_code = (off == 1ULL) ? CAM3AD_PKT_OPCODE_OFE_CONFIG : CAM3AD_PKT_OPCODE_UPDATE_DEV;
	hdr.header.size = pkt_sz;
	hdr.header.request_id = (off == 1ULL) ? 0ULL : (cam3ad_csl_shim_total_submits(shim) + 1u);
	hdr.cmd_buf_offset = 0u;
	hdr.num_cmd_buf = 1u;
	memcpy(wrap.pVirtualAddr, &hdr, offsetof(cam3ad_cam_packet_t, payload));
	cam3ad_cam_cmd_buf_desc_t cd;
	memset(&cd, 0, sizeof(cd));
	cd.mem_handle = (int32_t)hPktBuf;
	cd.offset = 0u;
	cd.size = (uint32_t)bi.size;
	cd.length = cmd_len;
	cd.type = CAM3AD_CMD_BUF_TYPE_DIRECT;
	memcpy((uint8_t *)wrap.pVirtualAddr + offsetof(cam3ad_cam_packet_t, payload), &cd, sizeof(cd));
	rc = cam3ad_csl_submit((int32_t)hSession, hDev, wrap.hBuffer, 0u, flags);
	(void)cam3ad_csl_release_buffer(wrap.hBuffer);
	return rc;
}

static uint32_t
ofe_bridge_cdm_hdr(void *u, uint32_t cmd_type)
{
	(void)u;
	return cam3ad_csl_cdm_get_cmd_header_size(cmd_type);
}

/* ---- Test 1: Dual-Core Lifecycle, Chunked DMA RW (>1 MiB) & Persistent IO Binding ---- */
static void
test_lifecycle_and_dma_io(mock_spectra_dev_t *mock, cam3ad_spectra_exec_ctx_t *exec,
    cam3ad_csl_shim_ctx_t *shim,
    cam3ad_csl_buffer_info_t *out_raw, cam3ad_csl_buffer_info_t *out_ref, cam3ad_csl_buffer_info_t *out_nv12)
{
	cam3ad_spectra_io_ops_t io = {
		.user_ctx = mock,
		.open_fn  = mock_open,
		.close_fn = mock_close,
		.ioctl_fn = mock_ioctl,
	};
	assert(cam3ad_spectra_exec_init(exec, SPECTRA_DEVICE_PATH, &io) == CAM3AD_SPECTRA_OK);

	struct spectra_device_info info;
	assert(cam3ad_spectra_exec_get_info(exec, &info) == CAM3AD_SPECTRA_OK);
	assert(info.version == SPECTRA_ABI_VERSION);
	assert((info.flags & SPECTRA_INFO_DEV_PRESENT) != 0u);

	assert(cam3ad_spectra_exec_boot(exec, SPECTRA_CORE_MASK_ALL) == CAM3AD_SPECTRA_OK);
	assert(exec->booted_mask == SPECTRA_CORE_MASK_ALL);

	uint32_t rtt0 = 0u, rtt1 = 0u;
	assert(cam3ad_spectra_exec_ping(exec, SPECTRA_CORE_ICP0, 0x1122334455667788ULL, &rtt0) == CAM3AD_SPECTRA_OK);
	assert(cam3ad_spectra_exec_ping(exec, SPECTRA_CORE_ICP1, 0xaabbccddeeff0011ULL, &rtt1) == CAM3AD_SPECTRA_OK);
	assert(rtt0 == 275u && rtt1 == 275u);

	/* Allocate persistent IO buffers in SPECTRA_BUF_REGION_IO (>1 MiB tests multi-chunk BUF_WRITE/READ) */
	cam3ad_spectra_buf_slot_t b_raw, b_ref, b_nv12;
	const uint32_t io_sz = 1536u * 1024u; /* 1.5 MiB -> 2 chunks */
	assert(cam3ad_spectra_exec_alloc_buf(exec, SPECTRA_BUF_REGION_IO, io_sz, 0u, true, "raw10_in", &b_raw) == CAM3AD_SPECTRA_OK);
	assert(cam3ad_spectra_exec_alloc_buf(exec, SPECTRA_BUF_REGION_IO, io_sz, 0u, true, "ref_in",   &b_ref) == CAM3AD_SPECTRA_OK);
	assert(cam3ad_spectra_exec_alloc_buf(exec, SPECTRA_BUF_REGION_IO, io_sz, 0u, true, "nv12_out", &b_nv12) == CAM3AD_SPECTRA_OK);

	assert((b_raw.iova & 0xffffu) == 0u && cam3ad_spectra_exec_iova_in_region(SPECTRA_BUF_REGION_IO, b_raw.iova, b_raw.mapped_size));
	assert((b_ref.iova & 0xffffu) == 0u && b_ref.iova != b_raw.iova);
	assert((b_nv12.iova & 0xffffu) == 0u && b_nv12.iova != b_ref.iova);

	/* Multi-chunk write/read round-trip integrity check */
	uint8_t *tx = (uint8_t *)malloc(io_sz);
	uint8_t *rx = (uint8_t *)calloc(1u, io_sz);
	assert(tx != NULL && rx != NULL);
	for (uint32_t i = 0u; i < io_sz; i++) tx[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
	assert(cam3ad_spectra_exec_buf_write(exec, b_raw.buf_id, 0u, tx, io_sz) == CAM3AD_SPECTRA_OK);
	assert(cam3ad_spectra_exec_buf_read(exec, b_raw.buf_id, 0u, rx, io_sz) == CAM3AD_SPECTRA_OK);
	assert(memcmp(tx, rx, io_sz) == 0);
	/* Out-of-bounds write/read rejected */
	assert(cam3ad_spectra_exec_buf_write(exec, b_raw.buf_id, b_raw.mapped_size - 4u, tx, 8u) == CAM3AD_SPECTRA_ERANGE);
	free(tx);
	free(rx);

	/* Bind real hardware IO buffers into cam3ad_csl_shim */
	assert(cam3ad_spectra_exec_bind_csl_buf(exec, shim, b_raw.buf_id,  NULL, 0u, out_raw) == CAM3AD_SPECTRA_OK);
	assert(cam3ad_spectra_exec_bind_csl_buf(exec, shim, b_ref.buf_id,  NULL, 0u, out_ref) == CAM3AD_SPECTRA_OK);
	assert(cam3ad_spectra_exec_bind_csl_buf(exec, shim, b_nv12.buf_id, NULL, 0u, out_nv12) == CAM3AD_SPECTRA_OK);

	uint32_t check_iova = 0u;
	assert(cam3ad_csl_shim_lookup_iova(shim, out_raw->hBuffer, &check_iova, NULL, NULL));
	assert(check_iova == b_raw.iova);

	printf("  [PASS] Dual-core lifecycle, >1 MiB chunked DMA RW & persistent IO SMMU binding\n");
}

/* ---- Test 2: Stock OFE (cam3ad_ofehwl) -> cam3ad_csl_shim -> cam3ad_spectra_exec -> icp1 ---- */
static void
test_ofe_to_icp1_closed_loop(mock_spectra_dev_t *mock, cam3ad_spectra_exec_ctx_t *exec,
    cam3ad_csl_shim_ctx_t *shim)
{
	/* Attach live deadlock-free submit callback to cam3ad_csl_shim! */
	cam3ad_csl_shim_set_submit_cb(shim, cam3ad_spectra_exec_csl_submit_cb, exec);

	cam3ad_ofehwl_csl_ops_t ofe_ops = {
		.user_ctx = shim,
		.acquire_device = ofe_bridge_acquire,
		.release_device = ofe_bridge_release_dev,
		.alloc_buf = ofe_bridge_alloc,
		.release_buf = ofe_bridge_release_buf,
		.submit = ofe_bridge_submit,
		.cdm_get_cmd_header_size = ofe_bridge_cdm_hdr,
	};
	cam3ad_ofehwl_set_active_csl_ops(&ofe_ops);

	int32_t h_ofe_dev = 0;
	assert(cam3ad_ofehwl_csl_acquire_device(1u, &h_ofe_dev, 1u, NULL, 1u, NULL, NULL, "OFE_TITAN980") == 0);

	/* 2a. OFE CONFIG_IO via live callback */
	cam3ad_csl_buf_info_t cfg_buf;
	assert(cam3ad_ofehwl_csl_alloc("ofe_cfg_io", &cfg_buf, 1024u, 64u, 0xc9u, 0ULL, 1u) == 0);
	uint32_t *cw = (uint32_t *)cfg_buf.pVirtualAddr;
	uint32_t *cw0 = cw;
	cw = cam3ad_cdm_write_changebase(cw, CAM3AD_OFE_TITAN980_BASE_ADDR);
	uint32_t cfg_regs[4] = { 4096u, 3072u, 2u, 0u };
	cw = cam3ad_cdm_write_regcontinuous(cw, 0x0040u, 4u, cfg_regs);
	uint32_t cfg_bytes = (uint32_t)((cw - cw0) * 4u);
	assert(cam3ad_ofehwl_csl_submit(1u, h_ofe_dev, cfg_buf.hBuffer, 1ULL, cfg_bytes) == 0);
	assert(cam3ad_ofehwl_csl_release_buffer(cfg_buf.hBuffer) == 0);

	assert(exec->last_result.ok);
	assert(exec->last_result.core_id == SPECTRA_CORE_ICP1);
	assert(exec->last_result.is_config_io == true);
	assert(exec->config_io_done[SPECTRA_CORE_ICP1] == true);
	assert(mock->cnt_config_io[SPECTRA_CORE_ICP1] == 1u);
	assert(exec->live_bufs == 3u); /* only the 3 persistent IO buffers remain! */

	/* 2b. OFE FRAME_PROCESS with LTM203 + GTM133 DMI commands via live callback */
	cam3ad_csl_buf_info_t cmd_buf, ltm_buf, gtm_buf;
	assert(cam3ad_ofehwl_csl_alloc("ofe_cdm_cmd", &cmd_buf, 4096u, 64u, 0xc9u, 0ULL, 1u) == 0);
	assert(cam3ad_ofehwl_csl_alloc("ofe_dmi_ltm", &ltm_buf, 512u,  64u, 0xc9u, 0ULL, 1u) == 0);
	assert(cam3ad_ofehwl_csl_alloc("ofe_dmi_gtm", &gtm_buf, 256u,  64u, 0xc9u, 0ULL, 1u) == 0);

	uint32_t *w = (uint32_t *)cmd_buf.pVirtualAddr;
	uint32_t *w0 = w;
	w = cam3ad_cdm_write_changebase(w, CAM3AD_OFE_TITAN980_BASE_ADDR);
	uint32_t wb_regs[4] = { 0x400u, 0x620u, 0x580u, 0x400u };
	w = cam3ad_cdm_write_regcontinuous(w, 0x0d868u, 4u, wb_regs);
	w = cam3ad_cdm_write_dmi(w, CAM3AD_CDM_CMD_DMI, 0x0100u, 0x10u, (uint32_t)ltm_buf.offset, 512u);
	w = cam3ad_cdm_write_dmi(w, CAM3AD_CDM_CMD_DMI, 0x0200u, 0x14u, (uint32_t)gtm_buf.offset, 256u);
	uint32_t cdm_bytes = (uint32_t)((w - w0) * 4u);

	assert(cam3ad_ofehwl_csl_submit(1u, h_ofe_dev, cmd_buf.hBuffer, 0ULL, cdm_bytes) == 0);
	assert(cam3ad_ofehwl_csl_release_buffer(gtm_buf.hBuffer) == 0);
	assert(cam3ad_ofehwl_csl_release_buffer(ltm_buf.hBuffer) == 0);
	assert(cam3ad_ofehwl_csl_release_buffer(cmd_buf.hBuffer) == 0);
	assert(cam3ad_ofehwl_csl_release_device(1u, h_ofe_dev) == 0);
	cam3ad_ofehwl_set_active_csl_ops(NULL);

	assert(exec->last_result.ok);
	assert(exec->last_result.core_id == SPECTRA_CORE_ICP1);
	assert(exec->last_result.is_config_io == false);
	assert(exec->last_result.cdm_dmi_remapped == 2u);
	assert(exec->last_result.dmi_bufs_staged == 2u);
	assert(mock->cnt_frame_proc[SPECTRA_CORE_ICP1] == 1u);
	assert(exec->live_bufs == 3u);

	/* 2c. Direct submit_plan with explicit LTM203 LUT bytes verified byte-for-byte in mock kernel DMA! */
	uint8_t ltm_lut[512];
	for (uint32_t i = 0u; i < sizeof(ltm_lut); i++) ltm_lut[i] = (uint8_t)((i * 19u + 7u) & 0xffu);
	uint32_t plan_cdm[16];
	uint32_t *pw = plan_cdm;
	pw = cam3ad_csl_cdm_write_changebase(pw, CAM3AD_OFE_TITAN980_BASE_ADDR);
	pw = cam3ad_csl_cdm_write_dmi(pw, CAM3AD_CSL_CDM_CMD_DMI, 0x0100u, 0x10u, 0xa8050000u, sizeof(ltm_lut));
	uint32_t plan_cdm_bytes = (uint32_t)((pw - plan_cdm) * 4u);

	cam3ad_csl_spectra_plan_t plan;
	memset(&plan, 0, sizeof(plan));
	plan.core_id = SPECTRA_CORE_ICP1;
	plan.is_config_io = false;
	plan.request_id = 77ULL;

	cam3ad_spectra_dmi_blob_t blob = {
		.csl_handle = 0,
		.virtual_iova = 0xa8050000u,
		.data = ltm_lut,
		.size = sizeof(ltm_lut),
	};
	mock->expect_dmi_bytes = ltm_lut;
	mock->expect_dmi_len = sizeof(ltm_lut);
	mock->last_dmi_bytes_matched = 0u;

	cam3ad_spectra_exec_res_t pres;
	assert(cam3ad_spectra_exec_submit_plan(exec, &plan, (const uint8_t *)plan_cdm, plan_cdm_bytes,
	    &blob, 1u, NULL, 0u, &pres) == CAM3AD_SPECTRA_OK);
	mock->expect_dmi_bytes = NULL;
	mock->expect_dmi_len = 0u;

	assert(pres.ok && pres.core_id == SPECTRA_CORE_ICP1 && pres.request_id == 77ULL);
	assert(pres.dmi_bufs_staged == 1u && pres.cdm_dmi_remapped == 1u);
	assert(mock->last_dmi_bytes_matched == 1u);
	assert(exec->live_bufs == 3u);

	printf("  [PASS] Stock OFE -> cam3ad_csl_shim -> cam3ad_spectra_exec -> icp1 (live cb + DMI LUT byte-exact)\n");
}

/* ---- Test 3: Stock IPE680 (cam3ad_ipehwl 1F + 5F-MFNR) -> cam3ad_csl_shim -> icp0 ---- */
static void
test_ipe680_1f_and_5f_mfnr_to_icp0(mock_spectra_dev_t *mock, cam3ad_spectra_exec_ctx_t *exec,
    cam3ad_csl_shim_ctx_t *shim,
    const cam3ad_csl_buffer_info_t *b_in, const cam3ad_csl_buffer_info_t *b_ref,
    const cam3ad_csl_buffer_info_t *b_out)
{
	cam3ad_csl_shim_set_active(shim);
	cam3ad_ipehwl_ctx_t ipe;
	memset(&ipe, 0, sizeof(ipe));
	ipe.ready = true;
	ipe.csl_shim = shim;
	cam3ad_ipehwl_bind_csl_shim_ops(&ipe.csl_ops);
	ipe.max_line_width = CAM3AD_IPE_MAX_LINE_WIDTH;
	ipe.h_session = 1;
	assert(ipe.csl_ops.acquire_device(1, &ipe.h_device, 0, NULL, 0u, NULL, 0u, "IPE680_TITAN980") == 0);
	snprintf(ipe.driver_version, sizeof(ipe.driver_version), "IPEHWLib_9.0.980");

	/* Synthetic LTM203 (512B) + GTM133 (256B) DMI payloads for IPE680 reloc verification */
	uint8_t ltm_lut[512], gtm_lut[256];
	for (uint32_t i = 0u; i < sizeof(ltm_lut); i++) ltm_lut[i] = (uint8_t)((i * 11u + 3u) & 0xffu);
	for (uint32_t i = 0u; i < sizeof(gtm_lut); i++) gtm_lut[i] = (uint8_t)((i * 7u + 5u) & 0xffu);

	/* 3a. 1F Still with LIVE cam3ad_spectra_exec_csl_submit_cb attached! */
	cam3ad_csl_shim_set_submit_cb(shim, cam3ad_spectra_exec_csl_submit_cb, exec);

	cam3ad_ipe_config_io_req_t cfg1;
	memset(&cfg1, 0, sizeof(cfg1));
	cfg1.mode = CAM3AD_IPE_MODE_1F_STILL;
	cfg1.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
	cfg1.width = 4096u;
	cfg1.height = 3072u;
	cfg1.in_format = 0x0cu;  /* UBWC_TP10 */
	cfg1.out_format = 0x03u; /* NV12 */
	cfg1.num_passes = 1u;

	cam3ad_ipe_config_io_out_t cfg1_out;
	assert(cam3ad_ipehwl_config_io(&ipe, &cfg1, &cfg1_out) == 0);
	assert(cfg1_out.ok && cfg1_out.spectra_plan.core_id == SPECTRA_CORE_ICP0 && cfg1_out.spectra_plan.is_config_io == true);
	assert(exec->last_result.ok && exec->last_result.core_id == SPECTRA_CORE_ICP0);
	assert(exec->config_io_done[SPECTRA_CORE_ICP0] == true);
	assert(mock->cnt_config_io[SPECTRA_CORE_ICP0] == 1u);

	cam3ad_hwliq_eval_in_t sc1 = {
		.lux_index = 210.0f, .gain = 2.0f, .drc_gain = 1.25f, .cct = 5400.0f,
		.total_scale_ratio = 1.0f, .img_w = 4096u, .img_h = 3072u, .flash_on = false,
	};
	cam3ad_ipe_frame_req_t fr1;
	memset(&fr1, 0, sizeof(fr1));
	fr1.mode = CAM3AD_IPE_MODE_1F_STILL;
	fr1.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
	fr1.request_id = 101ULL;
	fr1.frame_idx = 0u;
	fr1.total_frames = 1u;
	fr1.in_buf_handle = b_in->hBuffer;
	fr1.out_buf_handle = b_out->hBuffer;
	fr1.scene = sc1;

	cam3ad_ipe_frame_out_t out1;
	assert(cam3ad_ipehwl_compile_frame_with_iq(&ipe, &fr1, NULL,
	    ltm_lut, sizeof(ltm_lut), gtm_lut, sizeof(gtm_lut), &out1) == 0);
	assert(out1.ok && out1.base_addr == CAM3AD_IPE_TITAN980_BASE_ADDR);
	assert(exec->last_result.ok && exec->last_result.core_id == SPECTRA_CORE_ICP0);
	assert(exec->last_result.request_id == 101ULL);
	assert(exec->last_result.relocs_applied == 2u); /* GTM + LTM DMI relocs rewritten to real SMMU IOVAs */
	assert(mock->cnt_frame_proc[SPECTRA_CORE_ICP0] == 1u);
	assert(exec->live_bufs == 3u);

	/* 3b. 5F-MFNR 4-pass (m_AICameraMode=0) drained in batch via cam3ad_spectra_exec_drain_shim! */
	cam3ad_csl_shim_set_submit_cb(shim, NULL, NULL);
	uint32_t cap_start = cam3ad_csl_shim_capture_count(shim);

	cam3ad_ipe_config_io_req_t cfg5 = cfg1;
	cfg5.mode = CAM3AD_IPE_MODE_5F_MFNR;
	cfg5.num_passes = CAM3AD_IPE_PASS_COUNT;
	cam3ad_ipe_config_io_out_t cfg5_out;
	assert(cam3ad_ipehwl_config_io(&ipe, &cfg5, &cfg5_out) == 0);
	assert(cfg5_out.ok && cfg5_out.num_passes == CAM3AD_IPE_PASS_COUNT);

	static const float k_homog[9] = { 1.0f, 0.001f, 3.25f, -0.001f, 1.0f, -1.75f, 0.0f, 0.0f, 1.0f };
	for (uint32_t fidx = 0u; fidx < 5u; fidx++) {
		cam3ad_ipe_frame_req_t fr5;
		memset(&fr5, 0, sizeof(fr5));
		fr5.mode = CAM3AD_IPE_MODE_5F_MFNR;
		fr5.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
		fr5.request_id = 200ULL + fidx;
		fr5.frame_idx = fidx;
		fr5.total_frames = 5u;
		fr5.in_buf_handle = b_in->hBuffer;
		fr5.ref_buf_handle = b_ref->hBuffer;
		fr5.out_buf_handle = b_out->hBuffer;
		fr5.ica1_valid = (fidx > 0u);
		memcpy(fr5.ica1_homography, k_homog, sizeof(k_homog));
		fr5.scene = sc1;
		fr5.scene.gain = 16.0f;
		fr5.scene.lux_index = 415.0f;
		fr5.scene.drc_gain = 2.0f;

		cam3ad_ipe_frame_out_t out5;
		assert(cam3ad_ipehwl_compile_frame_with_iq(&ipe, &fr5, NULL,
		    ltm_lut, sizeof(ltm_lut), gtm_lut, sizeof(gtm_lut), &out5) == 0);
		assert(out5.ok && (fidx == 0u || out5.tf241_active));
	}

	uint32_t drained = 0u;
	cam3ad_spectra_exec_res_t last_res;
	assert(cam3ad_spectra_exec_drain_shim(exec, shim, cap_start, &drained, &last_res) == CAM3AD_SPECTRA_OK);
	assert(drained == 6u); /* 1 CONFIG_IO + 5 MFNR frames */
	assert(last_res.ok && last_res.core_id == SPECTRA_CORE_ICP0 && last_res.request_id == 204ULL);
	assert(mock->cnt_config_io[SPECTRA_CORE_ICP0] == 2u);
	assert(mock->cnt_frame_proc[SPECTRA_CORE_ICP0] == 6u); /* 1F + 5 MFNR frames */
	assert(exec->live_bufs == 3u);

	assert(ipe.csl_ops.release_device(1, ipe.h_device) == 0);
	printf("  [PASS] Stock IPE680 1F still + 5F-MFNR (5 frames / 4-pass) -> cam3ad_spectra_exec -> icp0 (0 DMA leaks)\n");
}

/* ---- Test 4: Negative / Red-Team Fault-Injection & Strict Teardown Order ---- */
static void
test_negative_guards_and_teardown(mock_spectra_dev_t *mock, cam3ad_spectra_exec_ctx_t *exec)
{
	/* 4a. Cross-core base address mismatch (OFE base 0x2a000 submitted to icp0 IPE680) */
	uint32_t wrong_cdm[4];
	uint32_t *w = wrong_cdm;
	w = cam3ad_csl_cdm_write_changebase(w, CAM3AD_OFE_TITAN980_BASE_ADDR);
	cam3ad_csl_spectra_plan_t p_bad;
	memset(&p_bad, 0, sizeof(p_bad));
	p_bad.core_id = SPECTRA_CORE_ICP0; /* IPE expects 0x42000! */
	cam3ad_spectra_exec_res_t res;
	uint32_t pre_frames = mock->cnt_frame_proc[SPECTRA_CORE_ICP0];
	assert(cam3ad_spectra_exec_submit_plan(exec, &p_bad, (const uint8_t *)wrong_cdm, 4u,
	    NULL, 0u, NULL, 0u, &res) == CAM3AD_SPECTRA_ECDM);
	assert(mock->cnt_frame_proc[SPECTRA_CORE_ICP0] == pre_frames);
	assert(exec->live_bufs == 3u);

	/* 4b. Truncated CDM REG_CONT stream */
	uint32_t trunc_cdm[2] = { (CAM3AD_CSL_CDM_CMD_REG_CONT << 24) | 8u, 0x0010u };
	assert(cam3ad_spectra_exec_submit_plan(exec, &p_bad, (const uint8_t *)trunc_cdm, sizeof(trunc_cdm),
	    NULL, 0u, NULL, 0u, &res) == CAM3AD_SPECTRA_ECDM);
	assert(exec->live_bufs == 3u);

	/* 4c. Out-of-bounds reloc offset */
	uint32_t ok_ipe_cdm[4];
	w = cam3ad_csl_cdm_write_changebase(ok_ipe_cdm, CAM3AD_IPE_TITAN980_BASE_ADDR);
	uint32_t regs[1] = { 0x1234u };
	w = cam3ad_csl_cdm_write_regcontinuous(w, 0x0010u, 1u, regs);
	uint32_t ok_len = (uint32_t)((w - ok_ipe_cdm) * 4u);
	cam3ad_csl_reloc_rec_t bad_reloc;
	memset(&bad_reloc, 0, sizeof(bad_reloc));
	bad_reloc.dst_offset = ok_len; /* past end! */
	assert(cam3ad_spectra_exec_submit_plan(exec, &p_bad, (const uint8_t *)ok_ipe_cdm, ok_len,
	    NULL, 0u, &bad_reloc, 1u, &res) == CAM3AD_SPECTRA_ERELOC);
	assert(exec->live_bufs == 3u);

	/* 4d. Hardware SMMU page fault & HFI error cleanly caught with 0 leaked DMA buffers */
	mock->inject_frame_fsr = 0x40000002u;
	assert(cam3ad_spectra_exec_submit_plan(exec, &p_bad, (const uint8_t *)ok_ipe_cdm, ok_len,
	    NULL, 0u, NULL, 0u, &res) == CAM3AD_SPECTRA_EHW);
	assert(!res.ok && res.smmu_fsr == 0x40000002u && exec->live_bufs == 3u);

	mock->inject_frame_err = 0x101u;
	assert(cam3ad_spectra_exec_submit_plan(exec, &p_bad, (const uint8_t *)ok_ipe_cdm, ok_len,
	    NULL, 0u, NULL, 0u, &res) == CAM3AD_SPECTRA_EHW);
	assert(!res.ok && res.err_type == 0x101u && exec->live_bufs == 3u);

	mock->inject_frame_pfault = 0xdeadbeefu;
	assert(cam3ad_spectra_exec_submit_plan(exec, &p_bad, (const uint8_t *)ok_ipe_cdm, ok_len,
	    NULL, 0u, NULL, 0u, &res) == CAM3AD_SPECTRA_EHW);
	assert(!res.ok && res.pfault_info == 0xdeadbeefu && exec->live_bufs == 3u);

	/* 4e. Misaligned SMMU IOVA from faulty kernel rejected and freed immediately */
	mock->inject_bad_align = true;
	cam3ad_spectra_buf_slot_t bad_slot;
	assert(cam3ad_spectra_exec_alloc_buf(exec, SPECTRA_BUF_REGION_ICP0_SHARED, 4096u, 0u, false, "bad", &bad_slot)
	    == CAM3AD_SPECTRA_EALIGN);
	assert(mock_active_bufs(mock) == 3u && exec->live_bufs == 3u);

	/* 4f. Strict teardown ordering: DESTROY_HANDLE MUST precede FREE_BUF and SHUTDOWN! */
	mock->in_teardown_phase = true;
	cam3ad_spectra_exec_destroy(exec);
	assert(!mock->had_teardown_order_violation);
	assert(mock->saw_free_after_all_handles_destroyed);
	assert(mock_active_handles(mock) == 0u);
	assert(mock_active_bufs(mock) == 0u);
	assert(mock->cnt_destroy_hdl == 2u);
	assert(mock->cnt_shutdown >= 1u);
	assert(mock->fd_open == -1);
	assert(mock->cnt_alloc_buf == mock->cnt_free_buf);
	assert(mock->cnt_cdm_dmi_verified >= 13u); /* 2 OFE + 1 plan + 2*5 IPE680 */

	printf("  [PASS] Negative/fault-injection guards & strict teardown order (%u allocs == %u frees, %u DMI verified)\n",
	    mock->cnt_alloc_buf, mock->cnt_free_buf, mock->cnt_cdm_dmi_verified);
}

int
main(void)
{
	mock_spectra_dev_t mock;
	mock_dev_init(&mock);

	cam3ad_csl_shim_ctx_t *shim = cam3ad_csl_shim_create();
	assert(shim != NULL);
	cam3ad_csl_shim_set_active(shim);

	cam3ad_spectra_exec_ctx_t exec;
	cam3ad_csl_buffer_info_t b_raw, b_ref, b_nv12;

	test_lifecycle_and_dma_io(&mock, &exec, shim, &b_raw, &b_ref, &b_nv12);
	test_ofe_to_icp1_closed_loop(&mock, &exec, shim);
	test_ipe680_1f_and_5f_mfnr_to_icp0(&mock, &exec, shim, &b_raw, &b_ref, &b_nv12);
	test_negative_guards_and_teardown(&mock, &exec);

	cam3ad_csl_shim_destroy(shim);
	printf("ALL_CAM_SPECTRA_EXEC_C_TESTS_PASS\n");
	return 0;
}
"""


def gate1_hygiene(repo: pathlib.Path) -> None:
    targets = [
        repo / "userland" / "cam3ad" / "cam3ad_spectra_exec.h",
        repo / "userland" / "cam3ad" / "cam3ad_spectra_exec.c",
        repo / "scripts" / "kernel" / "test_cam_spectra_exec_host.py",
    ]
    for p in targets:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        assert FORBIDDEN_TOKEN not in raw.lower(), f"Forbidden token found in {p}"

    hdr_text = targets[0].read_text(encoding="utf-8")
    src_text = targets[1].read_text(encoding="utf-8")
    sa_cnt = hdr_text.count("_Static_assert(")
    assert sa_cnt >= 12, f"Expected >=12 _Static_asserts in cam3ad_spectra_exec.h, got {sa_cnt}"

    for tok in (
        "SPECTRA_IOC_GET_INFO",
        "SPECTRA_IOC_BOOT",
        "SPECTRA_IOC_PING",
        "SPECTRA_IOC_CREATE_HANDLE",
        "SPECTRA_IOC_DESTROY_HANDLE",
        "SPECTRA_IOC_ALLOC_BUF",
        "SPECTRA_IOC_FREE_BUF",
        "SPECTRA_IOC_BUF_WRITE",
        "SPECTRA_IOC_BUF_READ",
        "SPECTRA_IOC_CONFIG_IO",
        "SPECTRA_IOC_FRAME_PROCESS",
        "SPECTRA_IOC_SHUTDOWN",
    ):
        assert tok in src_text, f"Missing kernel ioctl {tok} in cam3ad_spectra_exec.c"

    print(f"  [PASS] Gate 1 hygiene: 3/3 CR=0, 0 forbidden tokens, {sa_cnt} _Static_asserts, 12/12 SPECTRA_IOC_*")


def gate2_asan_e2e(repo: pathlib.Path, cc: str) -> None:
    cam3ad_dir = repo / "userland" / "cam3ad"
    bsd_sys = repo / "patches" / "xnu-12377" / "added" / "bsd" / "sys"
    with tempfile.TemporaryDirectory(prefix="cam_spectra_exec_") as td:
        tdir = pathlib.Path(td)
        harness = tdir / "harness.c"
        harness.write_text(HARNESS_C, encoding="utf-8")
        exe = tdir / "test_spectra_exec"

        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-DCAM3AD_SPECTRA_EXEC_HOST_TEST=1",
            "-DCAM3AD_CSL_SHIM_HOST_TEST=1",
            "-DCAM3AD_OFEHWL_HOST_TEST=1",
            "-DCAM3AD_IPEHWL_HOST_TEST=1",
            "-DNX789J_SPECTRA_HOST_TEST=1",
            f"-I{cam3ad_dir}",
            f"-I{bsd_sys}",
            str(harness),
            str(cam3ad_dir / "cam3ad_csl_shim.c"),
            str(cam3ad_dir / "cam3ad_ofehwl.c"),
            str(cam3ad_dir / "cam3ad_ipehwl.c"),
            str(cam3ad_dir / "cam3ad_spectra_exec.c"),
            "-lpthread", "-lm",
            "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        proc = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
        sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        assert proc.returncode == 0, f"Harness exited {proc.returncode}"
        assert "ALL_CAM_SPECTRA_EXEC_C_TESTS_PASS" in proc.stdout

    print("  [PASS] Gate 2 ASan+LSan+UBSan: OFE+IPE680 -> CSL_SHIM -> SPECTRA_EXEC -> mock /dev/redwood-spectra 0 errors / 0 leaks")


def gate3_and_4_arm64_and_link_audit(repo: pathlib.Path) -> None:
    xnu_clang = pathlib.Path(os.environ.get("XNU_CLANG", "/root/hakios-nx789j/host-bin/xnu-clang"))
    sdk = pathlib.Path(os.environ.get("IOS_SDK", "/root/hakios-nx789j/sdk/iPhoneOS.sdk"))
    if not xnu_clang.is_file() or not sdk.is_dir():
        print("  [SKIP] Gate 3/4 arm64 cross-compile (xnu-clang or iPhoneOS.sdk not present)")
        return

    cam3ad_dir = repo / "userland" / "cam3ad"
    bsd_dir = repo / "patches" / "xnu-12377" / "added" / "bsd"
    bsd_sys = bsd_dir / "sys"
    out_dir_env = os.environ.get("OUT_DIR", "")
    tmp_ctx = None if out_dir_env else tempfile.TemporaryDirectory(prefix="cam_spectra_exec_arm64_")
    out_dir = pathlib.Path(out_dir_env) if out_dir_env else pathlib.Path(tmp_ctx.name)
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        # Gate 3: Cross-compile cam3ad_spectra_exec.arm64.o
        exec_obj = out_dir / "cam3ad_spectra_exec.arm64.o"
        base_flags = [
            str(xnu_clang),
            "-arch", "arm64",
            "-isysroot", str(sdk),
            "-miphoneos-version-min=16.0",
            "-O2", "-Wall", "-Wextra", "-Werror",
            f"-I{cam3ad_dir}",
            f"-I{bsd_dir}",
            f"-I{bsd_sys}",
        ]
        subprocess.run(base_flags + ["-c", str(cam3ad_dir / "cam3ad_spectra_exec.c"), "-o", str(exec_obj)], check=True)
        raw_obj = exec_obj.read_bytes()
        assert FORBIDDEN_TOKEN not in raw_obj.lower(), "Forbidden token in cam3ad_spectra_exec.arm64.o"
        print(f"  [PASS] Gate 3 arm64 cross-compile: {exec_obj.name} ({len(raw_obj):,} B, -Werror 0 warn, 0 forbidden)")

        # Gate 4: Cross-compile all companion cam3ad_* / bionic_* modules & audit zero duplicate global symbols
        companions = [
            "cam3ad_csl_shim.c",
            "cam3ad_ofehwl.c",
            "cam3ad_ipehwl.c",
            "cam3ad_m2_cdm.c",
            "cam3ad_hwliq.c",
            "cam3ad_swreg.c",
            "bionic_elf.c",
            "bionic_shims.c",
        ]
        objs = [exec_obj]
        for src_name in companions:
            src_path = cam3ad_dir / src_name
            if not src_path.is_file():
                continue
            obj_path = out_dir / (src_name[:-2] + ".arm64.o")
            subprocess.run(base_flags + ["-c", str(src_path), "-o", str(obj_path)], check=True)
            objs.append(obj_path)

        nm_bin = "llvm-nm-18"
        defs: dict[str, list[str]] = collections.defaultdict(list)
        for obj in objs:
            out = subprocess.check_output([nm_bin, "-g", str(obj)], text=True)
            for line in out.splitlines():
                parts = line.split()
                if len(parts) == 3 and parts[1] in ("T", "D", "B", "S", "C"):
                    defs[parts[2]].append(obj.name)

        dups = {sym: who for sym, who in defs.items() if len(who) > 1}
        assert not dups, f"Duplicate global symbols across cam3ad_* modules: {dups}"

        # Verify every internal _cam3ad_* / _bionic_* undef in cam3ad_spectra_exec.arm64.o resolves cleanly
        exec_undefs = set()
        out_u = subprocess.check_output([nm_bin, "-g", "-u", str(exec_obj)], text=True)
        for line in out_u.splitlines():
            parts = line.split()
            if parts:
                sym = parts[-1]
                if sym.startswith("_cam3ad_") or sym.startswith("_bionic_"):
                    exec_undefs.add(sym)
        missing = sorted(exec_undefs - set(defs.keys()))
        assert not missing, f"Unresolved internal cam3ad/bionic symbols from cam3ad_spectra_exec.arm64.o: {missing}"

        print(
            f"  [PASS] Gate 4 multi-module arm64 link audit: 0 duplicate globals across {len(objs)} objects, "
            f"{len(exec_undefs)}/{len(exec_undefs)} internal refs resolved"
        )
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def main() -> int:
    repo = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[2]
    cc = os.environ.get("HOST_CC", "/usr/bin/clang")
    print(f"[test_cam_spectra_exec_host] repo={repo} cc={cc}")
    gate1_hygiene(repo)
    gate2_asan_e2e(repo, cc)
    gate3_and_4_arm64_and_link_audit(repo)
    print("TEST_CAM_SPECTRA_EXEC_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
