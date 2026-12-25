// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_spectra_exec.c — Native Stock CSL-to-/dev/redwood-spectra Hardware Executor.
 *
 * Translates cam3ad_csl_shim_pkt_t & cam3ad_csl_spectra_plan_t packets produced by
 * Stock Titan 980 OFE (cam3ad_ofehwl -> icp1) and IPE680 (cam3ad_ipehwl -> icp0)
 * into real /dev/redwood-spectra SMMU DMA buffer bindings, validated IOVA relocations,
 * and CONFIG_IO / FRAME_PROCESS hardware submissions.
 */
#if !defined(__APPLE__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "cam3ad_spectra_exec.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* ---- Default POSIX /dev/redwood-spectra I/O Backend ---- */
static int
spectra_posix_open(void *user_ctx, const char *path, int oflag)
{
	(void)user_ctx;
	return open(path, oflag);
}

static int
spectra_posix_close(void *user_ctx, int fd)
{
	(void)user_ctx;
	return close(fd);
}

static int
spectra_posix_ioctl(void *user_ctx, int fd, unsigned long request, void *arg)
{
	(void)user_ctx;
	return ioctl(fd, request, arg);
}

/* ---- Pure Region / Core / Alignment / CDM Validation Helpers ---- */
bool
cam3ad_spectra_exec_region_bounds(uint32_t region, uint32_t *base_out, uint32_t *end_out)
{
	uint32_t base = 0u, end = 0u;
	switch (region) {
	case SPECTRA_BUF_REGION_ICP0_SHARED:
		base = CAM3AD_CSL_ICP0_SHARED_BASE; /* 0x80e00000 */
		end  = CAM3AD_CSL_ICP0_SHARED_END;  /* 0xa8000000 */
		break;
	case SPECTRA_BUF_REGION_ICP1_SHARED:
		base = CAM3AD_CSL_ICP1_SHARED_BASE; /* 0xa8000000 */
		end  = CAM3AD_CSL_ICP1_SHARED_END;  /* 0xc8000000 */
		break;
	case SPECTRA_BUF_REGION_IO:
		base = CAM3AD_CSL_IO_BASE;          /* 0xc8000000 */
		end  = CAM3AD_CSL_IO_END;           /* 0xff000000 */
		break;
	default:
		return false;
	}
	if (base_out != NULL) *base_out = base;
	if (end_out != NULL)  *end_out = end;
	return true;
}

bool
cam3ad_spectra_exec_iova_in_region(uint32_t region, uint32_t iova, uint32_t size)
{
	uint32_t base = 0u, end = 0u;
	if (size == 0u || !cam3ad_spectra_exec_region_bounds(region, &base, &end)) {
		return false;
	}
	if (iova < base || iova >= end) {
		return false;
	}
	return ((uint64_t)iova + (uint64_t)size <= (uint64_t)end);
}

static bool
iova_in_any_valid_region(uint32_t iova, uint32_t size)
{
	for (uint32_t r = 0u; r < SPECTRA_BUF_REGION_COUNT; r++) {
		if (cam3ad_spectra_exec_iova_in_region(r, iova, size)) {
			return true;
		}
	}
	return false;
}

uint32_t
cam3ad_spectra_exec_core_shared_region(uint32_t core_id)
{
	return (core_id == SPECTRA_CORE_ICP1)
	    ? SPECTRA_BUF_REGION_ICP1_SHARED
	    : SPECTRA_BUF_REGION_ICP0_SHARED;
}

uint32_t
cam3ad_spectra_exec_default_handle_type(uint32_t core_id)
{
	return (core_id == SPECTRA_CORE_ICP1)
	    ? SPECTRA_HANDLE_OFE_NON_RT
	    : SPECTRA_HANDLE_IPE_NON_RT;
}

uint32_t
cam3ad_spectra_exec_expected_base_addr(uint32_t core_id)
{
	return (core_id == SPECTRA_CORE_ICP1)
	    ? CAM3AD_SPECTRA_EXEC_OFE_BASE_ADDR
	    : CAM3AD_SPECTRA_EXEC_IPE_BASE_ADDR;
}

bool
cam3ad_spectra_exec_validate_cdm(const uint8_t *buf, uint32_t len,
    cam3ad_spectra_cdm_audit_t *out_audit)
{
	cam3ad_spectra_cdm_audit_t st;
	memset(&st, 0, sizeof(st));
	st.total_bytes = len;

	if (buf == NULL || len == 0u || (len & 3u) != 0u || len > CAM3AD_SPECTRA_EXEC_MAX_CMD_BYTES) {
		if (out_audit != NULL) *out_audit = st;
		return false;
	}

	uint32_t pos = 0u;
	while (pos < len) {
		uint32_t w0 = 0u;
		memcpy(&w0, buf + pos, sizeof(w0));
		uint32_t op = (w0 >> 24) & 0xffu;
		uint32_t step_bytes = 0u;

		switch (op) {
		case CAM3AD_CSL_CDM_CMD_CHANGE_BASE:
			step_bytes = 4u;
			st.change_base_cmds++;
			st.last_base_addr = w0 & 0x00ffffffu;
			break;
		case CAM3AD_CSL_CDM_CMD_PERF_CTRL:
			step_bytes = 4u;
			break;
		case CAM3AD_CSL_CDM_CMD_REG_CONT: {
			uint32_t cnt = w0 & 0xffffu;
			if (cnt > (CAM3AD_SPECTRA_EXEC_MAX_CMD_BYTES / 4u)) {
				st.bad_offset = pos;
				st.bad_opcode = op;
				if (out_audit != NULL) *out_audit = st;
				return false;
			}
			step_bytes = (2u + cnt) * 4u;
			st.reg_cont_cmds++;
			st.total_reg_writes += cnt;
			break;
		}
		case CAM3AD_CSL_CDM_CMD_REG_RANDOM: {
			uint32_t cnt = w0 & 0xffffu;
			if (cnt > (CAM3AD_SPECTRA_EXEC_MAX_CMD_BYTES / 8u)) {
				st.bad_offset = pos;
				st.bad_opcode = op;
				if (out_audit != NULL) *out_audit = st;
				return false;
			}
			step_bytes = (1u + 2u * cnt) * 4u;
			st.reg_rand_cmds++;
			st.total_reg_writes += cnt;
			break;
		}
		case CAM3AD_CSL_CDM_CMD_DMI:
		case CAM3AD_CSL_CDM_CMD_DMI32:
		case CAM3AD_CSL_CDM_CMD_DMI64: {
			step_bytes = 12u; /* 3 dwords: hdr + iova + (sel|addr) */
			uint32_t dmi_len = (w0 & 0xffffu) + 1u;
			st.dmi_cmds++;
			st.dmi_total_bytes += dmi_len;
			break;
		}
		case CAM3AD_CSL_CDM_CMD_BUFF_INDIRECT:
			step_bytes = 8u; /* 2 dwords: hdr + iova */
			st.indirect_cmds++;
			break;
		case CAM3AD_CSL_CDM_CMD_GEN_IRQ:
			step_bytes = 8u;
			break;
		case CAM3AD_CSL_CDM_CMD_WAIT_EVENT:
			step_bytes = 12u;
			break;
		default:
			st.bad_offset = pos;
			st.bad_opcode = op;
			if (out_audit != NULL) *out_audit = st;
			return false;
		}

		if (step_bytes == 0u || step_bytes > len - pos) {
			st.bad_offset = pos;
			st.bad_opcode = op;
			if (out_audit != NULL) *out_audit = st;
			return false;
		}
		st.total_cmds++;
		pos += step_bytes;
	}

	st.valid = (st.total_cmds > 0u);
	if (out_audit != NULL) {
		*out_audit = st;
	}
	return st.valid;
}

/* ---- Internal Buffer & IOVA Map Table Lookups ---- */
static cam3ad_spectra_buf_slot_t *
find_buf_slot(cam3ad_spectra_exec_ctx_t *ctx, uint32_t buf_id)
{
	if (ctx == NULL || buf_id == 0u) {
		return NULL;
	}
	for (uint32_t i = 0u; i < CAM3AD_SPECTRA_EXEC_MAX_BUFS; i++) {
		if (ctx->bufs[i].active && ctx->bufs[i].buf_id == buf_id) {
			return &ctx->bufs[i];
		}
	}
	return NULL;
}

static const cam3ad_spectra_iova_map_t *
find_iova_map_by_handle(const cam3ad_spectra_exec_ctx_t *ctx, int32_t csl_handle)
{
	if (ctx == NULL || csl_handle <= 0) {
		return NULL;
	}
	for (uint32_t i = 0u; i < CAM3AD_SPECTRA_EXEC_MAX_IOVA_MAPS; i++) {
		if (ctx->maps[i].active && ctx->maps[i].csl_handle == csl_handle) {
			return &ctx->maps[i];
		}
	}
	return NULL;
}

static const cam3ad_spectra_iova_map_t *
find_iova_map_by_virt(const cam3ad_spectra_exec_ctx_t *ctx, uint32_t virt_iova,
    uint32_t *out_delta)
{
	if (ctx == NULL || virt_iova == 0u) {
		return NULL;
	}
	for (uint32_t i = 0u; i < CAM3AD_SPECTRA_EXEC_MAX_IOVA_MAPS; i++) {
		const cam3ad_spectra_iova_map_t *m = &ctx->maps[i];
		if (!m->active || m->virtual_iova == 0u) {
			continue;
		}
		if (virt_iova >= m->virtual_iova &&
		    (uint64_t)(virt_iova - m->virtual_iova) < (uint64_t)m->size) {
			if (out_delta != NULL) {
				*out_delta = virt_iova - m->virtual_iova;
			}
			return m;
		}
	}
	return NULL;
}

static bool
is_real_allocated_iova(const cam3ad_spectra_exec_ctx_t *ctx, uint32_t iova, uint32_t len)
{
	if (ctx == NULL || iova == 0u) {
		return false;
	}
	uint32_t need = (len > 0u) ? len : 4u;
	for (uint32_t i = 0u; i < CAM3AD_SPECTRA_EXEC_MAX_BUFS; i++) {
		const cam3ad_spectra_buf_slot_t *b = &ctx->bufs[i];
		if (!b->active) {
			continue;
		}
		if (iova >= b->iova &&
		    (uint64_t)(iova - b->iova) + (uint64_t)need <= (uint64_t)b->mapped_size) {
			return true;
		}
	}
	return false;
}

/* ---- Lifecycle Implementation ---- */
int
cam3ad_spectra_exec_init(cam3ad_spectra_exec_ctx_t *ctx, const char *dev_path,
    const cam3ad_spectra_io_ops_t *io_ops)
{
	if (ctx == NULL) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	memset(ctx, 0, sizeof(*ctx));
	ctx->fd = -1;
	ctx->cfg_timeout_ms = CAM3AD_SPECTRA_EXEC_DEFAULT_CFG_MS;
	ctx->frame_timeout_ms = CAM3AD_SPECTRA_EXEC_DEFAULT_FRM_MS;
	ctx->shutdown_on_destroy = true;
	ctx->require_base_addr_match = true;
	ctx->next_request_id = 1ULL;

	const char *path = (dev_path != NULL && dev_path[0] != '\0') ? dev_path : SPECTRA_DEVICE_PATH;
	snprintf(ctx->dev_path, sizeof(ctx->dev_path), "%s", path);

	if (io_ops != NULL) {
		if (io_ops->ioctl_fn == NULL) {
			return CAM3AD_SPECTRA_EINVAL;
		}
		ctx->io = *io_ops;
		ctx->using_custom_io = true;
	} else {
		ctx->io.user_ctx = NULL;
		ctx->io.open_fn  = spectra_posix_open;
		ctx->io.close_fn = spectra_posix_close;
		ctx->io.ioctl_fn = spectra_posix_ioctl;
		ctx->using_custom_io = false;
	}

	if (ctx->io.open_fn != NULL) {
		ctx->fd = ctx->io.open_fn(ctx->io.user_ctx, ctx->dev_path, O_RDWR);
		if (ctx->fd < 0) {
			return CAM3AD_SPECTRA_EIO;
		}
	} else {
		/* Synthetic fd when mock backend only provides ioctl_fn */
		ctx->fd = 1;
	}

	ctx->initialized = true;
	return CAM3AD_SPECTRA_OK;
}

void
cam3ad_spectra_exec_destroy(cam3ad_spectra_exec_ctx_t *ctx)
{
	if (ctx == NULL || !ctx->initialized) {
		return;
	}

	/* Strict hardware order (matching nx789j_spectra.c:117):
	 * 1. Destroy firmware handles BEFORE freeing SMMU DMA buffers so HW cannot DMA freed pages. */
	for (uint32_t c = 0u; c < SPECTRA_CORE_COUNT; c++) {
		if (ctx->fw_handle[c] != 0u) {
			(void)cam3ad_spectra_exec_destroy_handle(ctx, c);
		}
	}

	/* 2. Free every active kernel DMA buffer. */
	for (uint32_t i = 0u; i < CAM3AD_SPECTRA_EXEC_MAX_BUFS; i++) {
		if (ctx->bufs[i].active) {
			(void)cam3ad_spectra_exec_free_buf(ctx, ctx->bufs[i].buf_id);
		}
	}

	/* 3. Cleanly shut down booted ICP cores before closing fd. */
	if (ctx->shutdown_on_destroy && ctx->booted_mask != 0u) {
		(void)cam3ad_spectra_exec_shutdown(ctx, ctx->booted_mask);
	}

	/* 4. Close device fd. */
	if (ctx->fd >= 0 && ctx->io.close_fn != NULL) {
		(void)ctx->io.close_fn(ctx->io.user_ctx, ctx->fd);
	}
	ctx->fd = -1;
	ctx->initialized = false;
	memset(ctx->maps, 0, sizeof(ctx->maps));
}

int
cam3ad_spectra_exec_get_info(cam3ad_spectra_exec_ctx_t *ctx, struct spectra_device_info *out_info)
{
	if (ctx == NULL || !ctx->initialized || out_info == NULL) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	memset(out_info, 0, sizeof(*out_info));
	if (ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_GET_INFO, out_info) != 0) {
		return CAM3AD_SPECTRA_EIO;
	}
	return CAM3AD_SPECTRA_OK;
}

int
cam3ad_spectra_exec_boot(cam3ad_spectra_exec_ctx_t *ctx, uint32_t core_mask)
{
	if (ctx == NULL || !ctx->initialized) {
		return CAM3AD_SPECTRA_ESTATE;
	}
	uint32_t req_mask = core_mask & SPECTRA_CORE_MASK_ALL;
	if (req_mask == 0u) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	if ((ctx->booted_mask & req_mask) == req_mask) {
		return CAM3AD_SPECTRA_OK;
	}

	struct spectra_boot_req req;
	memset(&req, 0, sizeof(req));
	req.core_mask = req_mask;
	req.flags = 0u;
	if (ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_BOOT, &req) != 0) {
		return CAM3AD_SPECTRA_EIO;
	}
	if ((req.booted_mask & req_mask) != req_mask) {
		return CAM3AD_SPECTRA_EHW;
	}
	ctx->booted_mask |= req.booted_mask;
	for (uint32_t c = 0u; c < SPECTRA_CORE_COUNT; c++) {
		if ((req.booted_mask & (1u << c)) != 0u) {
			ctx->fw_version[c]  = req.fw_version[c];
			ctx->api_version[c] = req.api_version[c];
		}
	}
	return CAM3AD_SPECTRA_OK;
}

int
cam3ad_spectra_exec_ping(cam3ad_spectra_exec_ctx_t *ctx, uint32_t core_id,
    uint64_t cookie, uint32_t *rtt_us_out)
{
	if (ctx == NULL || !ctx->initialized || core_id >= SPECTRA_CORE_COUNT) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	struct spectra_ping_req req;
	memset(&req, 0, sizeof(req));
	req.core_id = core_id;
	req.cookie_in = cookie;
	if (ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_PING, &req) != 0) {
		return CAM3AD_SPECTRA_EIO;
	}
	if (req.cookie_out != cookie) {
		return CAM3AD_SPECTRA_EHW;
	}
	if (rtt_us_out != NULL) {
		*rtt_us_out = req.rtt_us;
	}
	return CAM3AD_SPECTRA_OK;
}

int
cam3ad_spectra_exec_ensure_handle(cam3ad_spectra_exec_ctx_t *ctx, uint32_t core_id,
    uint32_t handle_type)
{
	if (ctx == NULL || !ctx->initialized || core_id >= SPECTRA_CORE_COUNT) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	uint32_t want_type = (handle_type != 0u)
	    ? handle_type
	    : cam3ad_spectra_exec_default_handle_type(core_id);

	if (ctx->fw_handle[core_id] != 0u) {
		if (ctx->handle_type[core_id] == want_type) {
			return CAM3AD_SPECTRA_OK;
		}
		int drc = cam3ad_spectra_exec_destroy_handle(ctx, core_id);
		if (drc != CAM3AD_SPECTRA_OK) {
			return drc;
		}
	}

	int brc = cam3ad_spectra_exec_boot(ctx, (1u << core_id));
	if (brc != CAM3AD_SPECTRA_OK) {
		return brc;
	}

	struct spectra_handle_req req;
	memset(&req, 0, sizeof(req));
	req.core_id = core_id;
	req.handle_type = want_type;
	if (ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_CREATE_HANDLE, &req) != 0) {
		return CAM3AD_SPECTRA_EIO;
	}
	if (req.fw_handle == 0u || req.err_type != 0u) {
		return CAM3AD_SPECTRA_EHW;
	}
	ctx->fw_handle[core_id] = req.fw_handle;
	ctx->handle_type[core_id] = want_type;
	ctx->config_io_done[core_id] = false;
	ctx->scratch_mem_size[core_id] = 0u;
	return CAM3AD_SPECTRA_OK;
}

int
cam3ad_spectra_exec_destroy_handle(cam3ad_spectra_exec_ctx_t *ctx, uint32_t core_id)
{
	if (ctx == NULL || !ctx->initialized || core_id >= SPECTRA_CORE_COUNT) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	if (ctx->fw_handle[core_id] == 0u) {
		return CAM3AD_SPECTRA_OK;
	}
	struct spectra_handle_req req;
	memset(&req, 0, sizeof(req));
	req.core_id = core_id;
	req.handle_type = ctx->handle_type[core_id];
	req.fw_handle = ctx->fw_handle[core_id];
	int rc = ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_DESTROY_HANDLE, &req);
	ctx->fw_handle[core_id] = 0u;
	ctx->handle_type[core_id] = 0u;
	ctx->config_io_done[core_id] = false;
	ctx->scratch_mem_size[core_id] = 0u;
	if (rc != 0) {
		return CAM3AD_SPECTRA_EIO;
	}
	return (req.err_type == 0u) ? CAM3AD_SPECTRA_OK : CAM3AD_SPECTRA_EHW;
}

int
cam3ad_spectra_exec_shutdown(cam3ad_spectra_exec_ctx_t *ctx, uint32_t core_mask)
{
	if (ctx == NULL || !ctx->initialized) {
		return CAM3AD_SPECTRA_ESTATE;
	}
	uint32_t mask = core_mask & SPECTRA_CORE_MASK_ALL;
	if (mask == 0u) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	for (uint32_t c = 0u; c < SPECTRA_CORE_COUNT; c++) {
		if ((mask & (1u << c)) != 0u && ctx->fw_handle[c] != 0u) {
			(void)cam3ad_spectra_exec_destroy_handle(ctx, c);
		}
	}
	if (ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_SHUTDOWN, &mask) != 0) {
		return CAM3AD_SPECTRA_EIO;
	}
	ctx->booted_mask &= ~mask;
	return CAM3AD_SPECTRA_OK;
}

/* ---- DMA Buffer Allocation, RW & CSL IOVA Binding ---- */
int
cam3ad_spectra_exec_alloc_buf(cam3ad_spectra_exec_ctx_t *ctx, uint32_t region,
    uint32_t size, uint32_t flags, bool persistent, const char *tag,
    cam3ad_spectra_buf_slot_t *out_slot)
{
	if (ctx == NULL || !ctx->initialized || region >= SPECTRA_BUF_REGION_COUNT ||
	    size == 0u || size > CAM3AD_SPECTRA_EXEC_MAX_USER_BUF_SZ ||
	    (flags & ~SPECTRA_BUF_FLAG_CACHED) != 0u) {
		return CAM3AD_SPECTRA_EINVAL;
	}

	cam3ad_spectra_buf_slot_t *slot = NULL;
	for (uint32_t i = 0u; i < CAM3AD_SPECTRA_EXEC_MAX_BUFS; i++) {
		if (!ctx->bufs[i].active) {
			slot = &ctx->bufs[i];
			break;
		}
	}
	if (slot == NULL) {
		return CAM3AD_SPECTRA_ENOMEM;
	}

	struct spectra_buf_alloc_req req;
	memset(&req, 0, sizeof(req));
	req.region = region;
	req.size = size;
	req.flags = flags;
	if (ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_ALLOC_BUF, &req) != 0) {
		return CAM3AD_SPECTRA_EIO;
	}

	/* Enforce strict 64 KiB SMMU IOVA alignment and region aperture invariants */
	if (req.buf_id == 0u || req.mapped_size < size ||
	    (req.iova & (CAM3AD_SPECTRA_EXEC_IOVA_ALIGN - 1u)) != 0u) {
		if (req.buf_id != 0u) {
			uint32_t bid = req.buf_id;
			(void)ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_FREE_BUF, &bid);
		}
		return CAM3AD_SPECTRA_EALIGN;
	}
	if (!cam3ad_spectra_exec_iova_in_region(region, req.iova, req.mapped_size)) {
		uint32_t bid = req.buf_id;
		(void)ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_FREE_BUF, &bid);
		return CAM3AD_SPECTRA_ERANGE;
	}

	memset(slot, 0, sizeof(*slot));
	slot->active = true;
	slot->persistent = persistent;
	slot->buf_id = req.buf_id;
	slot->region = region;
	slot->flags = flags;
	slot->iova = req.iova;
	slot->requested_size = size;
	slot->mapped_size = req.mapped_size;
	if (tag != NULL) {
		snprintf(slot->tag, sizeof(slot->tag), "%s", tag);
	}
	ctx->live_bufs++;
	ctx->total_buf_allocs++;

	if (out_slot != NULL) {
		*out_slot = *slot;
	}
	return CAM3AD_SPECTRA_OK;
}

int
cam3ad_spectra_exec_free_buf(cam3ad_spectra_exec_ctx_t *ctx, uint32_t buf_id)
{
	if (ctx == NULL || !ctx->initialized || buf_id == 0u) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	cam3ad_spectra_buf_slot_t *slot = find_buf_slot(ctx, buf_id);
	if (slot == NULL) {
		return CAM3AD_SPECTRA_EINVAL;
	}

	uint32_t bid = buf_id;
	int rc = ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_FREE_BUF, &bid);

	/* Drop any IOVA map entries referencing this freed kernel buffer */
	for (uint32_t i = 0u; i < CAM3AD_SPECTRA_EXEC_MAX_IOVA_MAPS; i++) {
		if (ctx->maps[i].active && ctx->maps[i].real_buf_id == buf_id) {
			memset(&ctx->maps[i], 0, sizeof(ctx->maps[i]));
		}
	}
	memset(slot, 0, sizeof(*slot));
	if (ctx->live_bufs > 0u) {
		ctx->live_bufs--;
	}
	ctx->total_buf_frees++;
	return (rc == 0) ? CAM3AD_SPECTRA_OK : CAM3AD_SPECTRA_EIO;
}

int
cam3ad_spectra_exec_buf_write(cam3ad_spectra_exec_ctx_t *ctx, uint32_t buf_id,
    uint32_t offset, const void *src, uint32_t len)
{
	if (ctx == NULL || !ctx->initialized || src == NULL || len == 0u) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	const cam3ad_spectra_buf_slot_t *slot = find_buf_slot(ctx, buf_id);
	if (slot == NULL) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	if (offset > slot->mapped_size || len > slot->mapped_size - offset) {
		return CAM3AD_SPECTRA_ERANGE;
	}

	const uint8_t *p = (const uint8_t *)src;
	uint32_t done = 0u;
	while (done < len) {
		uint32_t chunk = (len - done > CAM3AD_SPECTRA_EXEC_RW_CHUNK)
		    ? CAM3AD_SPECTRA_EXEC_RW_CHUNK : (len - done);
		struct spectra_buf_rw_req rw;
		memset(&rw, 0, sizeof(rw));
		rw.buf_id = buf_id;
		rw.offset = offset + done;
		rw.length = chunk;
		rw.flags = 0u;
		rw.user_ptr = (uint64_t)(uintptr_t)(p + done);
		if (ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_BUF_WRITE, &rw) != 0) {
			return CAM3AD_SPECTRA_EIO;
		}
		done += chunk;
	}
	ctx->total_bytes_written += (uint64_t)len;
	return CAM3AD_SPECTRA_OK;
}

int
cam3ad_spectra_exec_buf_read(cam3ad_spectra_exec_ctx_t *ctx, uint32_t buf_id,
    uint32_t offset, void *dst, uint32_t len)
{
	if (ctx == NULL || !ctx->initialized || dst == NULL || len == 0u) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	const cam3ad_spectra_buf_slot_t *slot = find_buf_slot(ctx, buf_id);
	if (slot == NULL) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	if (offset > slot->mapped_size || len > slot->mapped_size - offset) {
		return CAM3AD_SPECTRA_ERANGE;
	}

	uint8_t *p = (uint8_t *)dst;
	uint32_t done = 0u;
	while (done < len) {
		uint32_t chunk = (len - done > CAM3AD_SPECTRA_EXEC_RW_CHUNK)
		    ? CAM3AD_SPECTRA_EXEC_RW_CHUNK : (len - done);
		struct spectra_buf_rw_req rw;
		memset(&rw, 0, sizeof(rw));
		rw.buf_id = buf_id;
		rw.offset = offset + done;
		rw.length = chunk;
		rw.flags = 0u;
		rw.user_ptr = (uint64_t)(uintptr_t)(p + done);
		if (ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_BUF_READ, &rw) != 0) {
			return CAM3AD_SPECTRA_EIO;
		}
		done += chunk;
	}
	ctx->total_bytes_read += (uint64_t)len;
	return CAM3AD_SPECTRA_OK;
}

int
cam3ad_spectra_exec_register_iova_map(cam3ad_spectra_exec_ctx_t *ctx, int32_t csl_handle,
    uint32_t virtual_iova, uint32_t real_buf_id, uint32_t real_iova, uint32_t size,
    uint32_t region, bool persistent)
{
	if (ctx == NULL || !ctx->initialized || real_buf_id == 0u || size == 0u ||
	    (real_iova & (CAM3AD_SPECTRA_EXEC_IOVA_ALIGN - 1u)) != 0u ||
	    !cam3ad_spectra_exec_iova_in_region(region, real_iova, size)) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	if (csl_handle <= 0 && virtual_iova == 0u) {
		return CAM3AD_SPECTRA_EINVAL;
	}

	/* Update existing slot if same handle or same virtual_iova */
	cam3ad_spectra_iova_map_t *slot = NULL;
	for (uint32_t i = 0u; i < CAM3AD_SPECTRA_EXEC_MAX_IOVA_MAPS; i++) {
		if (ctx->maps[i].active) {
			if ((csl_handle > 0 && ctx->maps[i].csl_handle == csl_handle) ||
			    (virtual_iova != 0u && ctx->maps[i].virtual_iova == virtual_iova)) {
				slot = &ctx->maps[i];
				break;
			}
		} else if (slot == NULL) {
			slot = &ctx->maps[i];
		}
	}
	if (slot == NULL) {
		return CAM3AD_SPECTRA_ENOMEM;
	}

	memset(slot, 0, sizeof(*slot));
	slot->active = true;
	slot->persistent = persistent;
	slot->csl_handle = csl_handle;
	slot->virtual_iova = virtual_iova;
	slot->real_buf_id = real_buf_id;
	slot->real_iova = real_iova;
	slot->size = size;
	slot->region = region;
	return CAM3AD_SPECTRA_OK;
}

void
cam3ad_spectra_exec_clear_transient_maps(cam3ad_spectra_exec_ctx_t *ctx)
{
	if (ctx == NULL) {
		return;
	}
	for (uint32_t i = 0u; i < CAM3AD_SPECTRA_EXEC_MAX_IOVA_MAPS; i++) {
		if (ctx->maps[i].active && !ctx->maps[i].persistent) {
			memset(&ctx->maps[i], 0, sizeof(ctx->maps[i]));
		}
	}
}

int
cam3ad_spectra_exec_bind_csl_buf(cam3ad_spectra_exec_ctx_t *ctx, cam3ad_csl_shim_ctx_t *shim,
    uint32_t buf_id, void *cpu_va, uint32_t csl_flags, cam3ad_csl_buffer_info_t *out_csl_info)
{
	if (ctx == NULL || !ctx->initialized || shim == NULL || buf_id == 0u) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	cam3ad_spectra_buf_slot_t *slot = find_buf_slot(ctx, buf_id);
	if (slot == NULL) {
		return CAM3AD_SPECTRA_EINVAL;
	}

	cam3ad_csl_buffer_info_t bi;
	memset(&bi, 0, sizeof(bi));
	/* cam3ad_csl_shim_register_external_buf requires non-NULL cpu_va (owns_mem=false).
	 * For pure kernel-DMA IO buffers accessed via SPECTRA_IOC_BUF_WRITE/READ, bind &slot->iova
	 * as a non-NULL sentinel when cpu_va is omitted. */
	void *eff_va = (cpu_va != NULL) ? cpu_va : (void *)&slot->iova;
	int rc = cam3ad_csl_shim_register_external_buf(shim,
	    slot->tag[0] ? slot->tag : "spectra_dma",
	    eff_va, slot->iova, (uint64_t)slot->mapped_size, slot->region, csl_flags, &bi);
	if (rc != CAM3AD_CSL_SUCCESS || bi.hBuffer <= 0) {
		return CAM3AD_SPECTRA_EIO;
	}

	slot->csl_handle = bi.hBuffer;
	slot->virtual_iova = slot->iova;
	int mrc = cam3ad_spectra_exec_register_iova_map(ctx, bi.hBuffer, slot->iova,
	    slot->buf_id, slot->iova, slot->mapped_size, slot->region, slot->persistent);
	if (mrc != CAM3AD_SPECTRA_OK) {
		return mrc;
	}
	if (out_csl_info != NULL) {
		*out_csl_info = bi;
	}
	return CAM3AD_SPECTRA_OK;
}

/* ---- Transient Staging Tracker (Guarantees Zero Kernel DMA Leaks on All Exit Paths) ---- */
struct staging_cleanup_list {
	uint32_t buf_ids[CAM3AD_SPECTRA_EXEC_MAX_BUFS];
	uint32_t count;
};

static int
stage_alloc_and_track(cam3ad_spectra_exec_ctx_t *ctx, struct staging_cleanup_list *cl,
    uint32_t region, uint32_t size, const char *tag, cam3ad_spectra_buf_slot_t *out_slot)
{
	if (cl->count >= CAM3AD_SPECTRA_EXEC_MAX_BUFS) {
		return CAM3AD_SPECTRA_ENOMEM;
	}
	int rc = cam3ad_spectra_exec_alloc_buf(ctx, region, size, 0u, false, tag, out_slot);
	if (rc != CAM3AD_SPECTRA_OK) {
		return rc;
	}
	cl->buf_ids[cl->count++] = out_slot->buf_id;
	return CAM3AD_SPECTRA_OK;
}

static void
stage_cleanup_all(cam3ad_spectra_exec_ctx_t *ctx, struct staging_cleanup_list *cl)
{
	for (uint32_t i = 0u; i < cl->count; i++) {
		if (cl->buf_ids[i] != 0u) {
			(void)cam3ad_spectra_exec_free_buf(ctx, cl->buf_ids[i]);
			cl->buf_ids[i] = 0u;
		}
	}
	cl->count = 0u;
	cam3ad_spectra_exec_clear_transient_maps(ctx);
}

/*
 * Scan a writable CDM stream buffer and remap any DMI / DMI32 / DMI64 / BUFF_INDIRECT
 * embedded address word (+4 bytes) that still points to a virtual CSL IOVA into a
 * real /dev/redwood-spectra SMMU IOVA (allocating backing staging memory if needed).
 */
static int
remap_cdm_embedded_iovas(cam3ad_spectra_exec_ctx_t *ctx, struct staging_cleanup_list *cl,
    uint32_t shared_region, uint8_t *cdm_buf, uint32_t cdm_len,
    const uint8_t *patched_mask, uint32_t *out_remapped, uint32_t *out_dmi_staged)
{
	uint32_t remapped = 0u;
	uint32_t dmi_staged = 0u;
	uint32_t pos = 0u;

	while (pos < cdm_len) {
		uint32_t w0 = 0u;
		memcpy(&w0, cdm_buf + pos, sizeof(w0));
		uint32_t op = (w0 >> 24) & 0xffu;
		uint32_t step = 0u;

		if (op == CAM3AD_CSL_CDM_CMD_DMI ||
		    op == CAM3AD_CSL_CDM_CMD_DMI32 ||
		    op == CAM3AD_CSL_CDM_CMD_DMI64 ||
		    op == CAM3AD_CSL_CDM_CMD_BUFF_INDIRECT) {
			uint32_t addr_off = pos + 4u;
			uint32_t payload_len = (w0 & 0xffffu) + 1u;
			step = (op == CAM3AD_CSL_CDM_CMD_BUFF_INDIRECT) ? 8u : 12u;

			bool already_reloc = (patched_mask != NULL &&
			    (patched_mask[addr_off / 4u] != 0u));
			if (!already_reloc) {
				uint32_t cur_iova = 0u;
				memcpy(&cur_iova, cdm_buf + addr_off, sizeof(cur_iova));
				if (cur_iova != 0u && !is_real_allocated_iova(ctx, cur_iova, payload_len)) {
					uint32_t delta = 0u;
					const cam3ad_spectra_iova_map_t *m =
					    find_iova_map_by_virt(ctx, cur_iova, &delta);
					uint32_t real_addr = 0u;
					if (m != NULL) {
						if ((uint64_t)delta + (uint64_t)payload_len > (uint64_t)m->size) {
							return CAM3AD_SPECTRA_ERELOC;
						}
						real_addr = m->real_iova + delta;
					} else {
						/* Allocate a real kernel DMA backing buffer in the core's SHARED region */
						uint32_t alloc_sz = (payload_len < 4096u) ? 4096u : payload_len;
						cam3ad_spectra_buf_slot_t dslot;
						int arc = stage_alloc_and_track(ctx, cl, shared_region, alloc_sz,
						    "cdm_dmi_stage", &dslot);
						if (arc != CAM3AD_SPECTRA_OK) {
							return arc;
						}
						int mrc = cam3ad_spectra_exec_register_iova_map(ctx, 0, cur_iova,
						    dslot.buf_id, dslot.iova, dslot.mapped_size, shared_region, false);
						if (mrc != CAM3AD_SPECTRA_OK) {
							return mrc;
						}
						real_addr = dslot.iova;
						dmi_staged++;
					}
					memcpy(cdm_buf + addr_off, &real_addr, sizeof(real_addr));
					remapped++;
				}
			}
		} else if (op == CAM3AD_CSL_CDM_CMD_CHANGE_BASE || op == CAM3AD_CSL_CDM_CMD_PERF_CTRL) {
			step = 4u;
		} else if (op == CAM3AD_CSL_CDM_CMD_REG_CONT) {
			step = (2u + (w0 & 0xffffu)) * 4u;
		} else if (op == CAM3AD_CSL_CDM_CMD_REG_RANDOM) {
			step = (1u + 2u * (w0 & 0xffffu)) * 4u;
		} else if (op == CAM3AD_CSL_CDM_CMD_GEN_IRQ) {
			step = 8u;
		} else if (op == CAM3AD_CSL_CDM_CMD_WAIT_EVENT) {
			step = 12u;
		} else {
			return CAM3AD_SPECTRA_ECDM;
		}

		if (step == 0u || step > cdm_len - pos) {
			return CAM3AD_SPECTRA_ECDM;
		}
		pos += step;
	}

	if (out_remapped != NULL)   *out_remapped += remapped;
	if (out_dmi_staged != NULL) *out_dmi_staged += dmi_staged;
	return CAM3AD_SPECTRA_OK;
}

/* ---- Shared Hardware Dispatch Helper (CONFIG_IO / FRAME_PROCESS) ---- */
static int
dispatch_spectra_ioctl(cam3ad_spectra_exec_ctx_t *ctx, uint32_t core_id, bool is_config_io,
    uint32_t submit_iova, uint32_t submit_size, uint64_t request_id,
    cam3ad_spectra_exec_res_t *res)
{
	uint32_t shared_region = cam3ad_spectra_exec_core_shared_region(core_id);
	if (!cam3ad_spectra_exec_iova_in_region(shared_region, submit_iova,
	    submit_size > 0u ? submit_size : 4u)) {
		return CAM3AD_SPECTRA_ERANGE;
	}

	int hrc = cam3ad_spectra_exec_ensure_handle(ctx, core_id, 0u);
	if (hrc != CAM3AD_SPECTRA_OK) {
		return hrc;
	}

	res->core_id = core_id;
	res->fw_handle = ctx->fw_handle[core_id];
	res->is_config_io = is_config_io;
	res->submit_iova = submit_iova;
	res->submit_size = submit_size;

	if (is_config_io) {
		struct spectra_config_io_req cio;
		memset(&cio, 0, sizeof(cio));
		cio.core_id = core_id;
		cio.fw_handle = ctx->fw_handle[core_id];
		cio.config_iova = submit_iova;
		cio.config_size = submit_size;
		cio.flags = (submit_size > 0u) ? SPECTRA_CFGIO_FLAG_WRAP_MEM_MAP : 0u;
		cio.timeout_ms = ctx->cfg_timeout_ms;

		if (ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_CONFIG_IO, &cio) != 0) {
			return CAM3AD_SPECTRA_EIO;
		}
		res->err_type = cio.err_type;
		res->scratch_mem_size = cio.scratch_mem_size;
		res->rtt_us = cio.rtt_us;
		res->smmu_fsr = cio.smmu_fsr;
		if (cio.err_type != 0u || (cio.smmu_fsr & CAM3AD_SPECTRA_EXEC_SMMU_FAULT_MASK) != 0u) {
			return CAM3AD_SPECTRA_EHW;
		}
		ctx->config_io_done[core_id] = true;
		ctx->scratch_mem_size[core_id] = cio.scratch_mem_size;
		ctx->total_config_ios++;
		return CAM3AD_SPECTRA_OK;
	}

	uint64_t eff_req_id = (request_id != 0ULL) ? request_id : (ctx->next_request_id++);
	struct spectra_frame_req fr;
	memset(&fr, 0, sizeof(fr));
	fr.core_id = core_id;
	fr.fw_handle = ctx->fw_handle[core_id];
	fr.indirect_iova = submit_iova;
	fr.timeout_ms = ctx->frame_timeout_ms;
	fr.request_id = eff_req_id;

	if (ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_FRAME_PROCESS, &fr) != 0) {
		return CAM3AD_SPECTRA_EIO;
	}
	res->request_id = eff_req_id;
	res->err_type = fr.err_type;
	res->rtt_us = fr.rtt_us;
	res->smmu_fsr = fr.smmu_fsr;
	res->pfault_info = fr.pfault_info;
	if (fr.err_type != 0u ||
	    (fr.smmu_fsr & CAM3AD_SPECTRA_EXEC_SMMU_FAULT_MASK) != 0u ||
	    fr.pfault_info != 0u) {
		return CAM3AD_SPECTRA_EHW;
	}
	ctx->total_frame_procs++;
	return CAM3AD_SPECTRA_OK;
}

/* ---- Primary Entry Point 1: Submit Captured cam3ad_csl_shim_pkt_t ---- */
int
cam3ad_spectra_exec_submit_pkt(cam3ad_spectra_exec_ctx_t *ctx,
    const cam3ad_csl_shim_pkt_t *pkt, cam3ad_spectra_exec_res_t *out_res)
{
	cam3ad_spectra_exec_res_t res;
	memset(&res, 0, sizeof(res));

	if (ctx == NULL || !ctx->initialized || pkt == NULL) {
		res.rc = CAM3AD_SPECTRA_EINVAL;
		if (out_res != NULL) *out_res = res;
		return res.rc;
	}

	uint32_t core_id = pkt->spectra.core_id;
	if (core_id >= SPECTRA_CORE_COUNT) {
		res.rc = CAM3AD_SPECTRA_EINVAL;
		goto fail_early;
	}
	/* Cross-verify dev_kind against core_id (icp0=IPE680, icp1=OFE) */
	if (pkt->dev_kind == CAM3AD_CSL_DEV_OFE && core_id != SPECTRA_CORE_ICP1) {
		res.rc = CAM3AD_SPECTRA_EINVAL;
		goto fail_early;
	}
	if (pkt->dev_kind == CAM3AD_CSL_DEV_IPE && core_id != SPECTRA_CORE_ICP0) {
		res.rc = CAM3AD_SPECTRA_EINVAL;
		goto fail_early;
	}
	if (pkt->num_cmds == 0u || pkt->num_cmds > CAM3AD_CSL_MAX_PKT_CMDS || pkt->cmds == NULL) {
		res.rc = CAM3AD_SPECTRA_EINVAL;
		goto fail_early;
	}

	uint32_t primary_idx = (pkt->kmd_cmd_buf_index < pkt->num_cmds) ? pkt->kmd_cmd_buf_index : 0u;
	uint32_t kmd_off = (pkt->kmd_cmd_buf_index < pkt->num_cmds) ? pkt->kmd_cmd_buf_offset : 0u;
	if ((kmd_off & 3u) != 0u || kmd_off >= pkt->cmds[primary_idx].length) {
		res.rc = CAM3AD_SPECTRA_ERANGE;
		goto fail_early;
	}

	/* Phase 1: Atomic pre-validation of EVERY command buffer, CDM stream, IO config, and reloc */
	uint32_t expected_base = cam3ad_spectra_exec_expected_base_addr(core_id);
	for (uint32_t i = 0u; i < pkt->num_cmds; i++) {
		const cam3ad_csl_cmd_rec_t *c = &pkt->cmds[i];
		cam3ad_spectra_cdm_audit_t audit;
		if (!cam3ad_spectra_exec_validate_cdm(c->data_copy, c->length, &audit)) {
			res.cdm_audit = audit;
			res.rc = CAM3AD_SPECTRA_ECDM;
			goto fail_early;
		}
		if (ctx->require_base_addr_match && audit.change_base_cmds > 0u &&
		    audit.last_base_addr != expected_base) {
			res.cdm_audit = audit;
			res.rc = CAM3AD_SPECTRA_ECDM;
			goto fail_early;
		}
		if (i == primary_idx) {
			res.cdm_audit = audit;
		}
	}

	for (uint32_t i = 0u; i < pkt->num_ios; i++) {
		if (pkt->ios == NULL) {
			res.rc = CAM3AD_SPECTRA_EINVAL;
			goto fail_early;
		}
		const cam3ad_csl_io_rec_t *io = &pkt->ios[i];
		for (uint32_t p = 0u; p < CAM3AD_CSL_MAX_PLANES; p++) {
			if (io->iova[p] != 0u && !iova_in_any_valid_region(io->iova[p], 4u)) {
				res.rc = CAM3AD_SPECTRA_ERANGE;
				goto fail_early;
			}
		}
		res.io_cfgs_verified++;
	}

	for (uint32_t r = 0u; r < pkt->num_relocs; r++) {
		if (pkt->relocs == NULL) {
			res.rc = CAM3AD_SPECTRA_EINVAL;
			goto fail_early;
		}
		const cam3ad_csl_reloc_rec_t *rl = &pkt->relocs[r];
		if ((rl->dst_offset & 3u) != 0u) {
			res.rc = CAM3AD_SPECTRA_ERELOC;
			goto fail_early;
		}
		bool dst_found = false;
		for (uint32_t i = 0u; i < pkt->num_cmds; i++) {
			const cam3ad_csl_cmd_rec_t *c = &pkt->cmds[i];
			if (c->mem_handle == rl->dst_buf_hdl) {
				if (rl->dst_offset < c->offset ||
				    (uint64_t)(rl->dst_offset - c->offset) + 4u > (uint64_t)c->length) {
					res.rc = CAM3AD_SPECTRA_ERELOC;
					goto fail_early;
				}
				dst_found = true;
				break;
			}
		}
		if (!dst_found) {
			res.rc = CAM3AD_SPECTRA_ERELOC;
			goto fail_early;
		}
	}

	/* Phase 2: Allocate real /dev/redwood-spectra SHARED DMA buffers for each command stream */
	uint32_t shared_region = cam3ad_spectra_exec_core_shared_region(core_id);
	struct staging_cleanup_list cl;
	memset(&cl, 0, sizeof(cl));

	cam3ad_spectra_buf_slot_t cmd_slots[CAM3AD_CSL_MAX_PKT_CMDS];
	memset(cmd_slots, 0, sizeof(cmd_slots));

	for (uint32_t i = 0u; i < pkt->num_cmds; i++) {
		const cam3ad_csl_cmd_rec_t *c = &pkt->cmds[i];
		uint32_t alloc_sz = (c->length < 4096u) ? 4096u : c->length;
		int arc = stage_alloc_and_track(ctx, &cl, shared_region, alloc_sz,
		    (core_id == SPECTRA_CORE_ICP1) ? "ofe_cdm" : "ipe_cdm", &cmd_slots[i]);
		if (arc != CAM3AD_SPECTRA_OK) {
			res.rc = arc;
			goto fail_cleanup;
		}
		res.cmd_bufs_staged++;
		int mrc = cam3ad_spectra_exec_register_iova_map(ctx, c->mem_handle, c->buf_iova,
		    cmd_slots[i].buf_id, cmd_slots[i].iova, cmd_slots[i].mapped_size, shared_region, false);
		if (mrc != CAM3AD_SPECTRA_OK) {
			res.rc = mrc;
			goto fail_cleanup;
		}
	}

	/* Phase 3: Ensure every relocation src_buf_hdl resolves to a real kernel SMMU DMA buffer */
	for (uint32_t r = 0u; r < pkt->num_relocs; r++) {
		const cam3ad_csl_reloc_rec_t *rl = &pkt->relocs[r];
		const cam3ad_spectra_iova_map_t *m = find_iova_map_by_handle(ctx, rl->src_buf_hdl);
		if (m != NULL) {
			if ((uint64_t)m->real_iova + (uint64_t)rl->src_offset > UINT32_MAX ||
			    (uint64_t)rl->src_offset >= (uint64_t)m->size) {
				res.rc = CAM3AD_SPECTRA_ERELOC;
				goto fail_cleanup;
			}
			continue;
		}
		/* Unbound transient DMI/aux buffer: allocate real backing DMA buffer in core SHARED region */
		uint32_t virt_base = (rl->patched_iova >= rl->src_offset)
		    ? (rl->patched_iova - rl->src_offset) : 0u;
		uint32_t need_sz = rl->src_offset + 4096u;
		if (need_sz < 4096u || need_sz > CAM3AD_SPECTRA_EXEC_MAX_USER_BUF_SZ) {
			res.rc = CAM3AD_SPECTRA_ERELOC;
			goto fail_cleanup;
		}
		cam3ad_spectra_buf_slot_t dslot;
		int arc = stage_alloc_and_track(ctx, &cl, shared_region, need_sz,
		    "reloc_dmi_stage", &dslot);
		if (arc != CAM3AD_SPECTRA_OK) {
			res.rc = arc;
			goto fail_cleanup;
		}
		res.dmi_bufs_staged++;
		int mrc = cam3ad_spectra_exec_register_iova_map(ctx, rl->src_buf_hdl, virt_base,
		    dslot.buf_id, dslot.iova, dslot.mapped_size, shared_region, false);
		if (mrc != CAM3AD_SPECTRA_OK) {
			res.rc = mrc;
			goto fail_cleanup;
		}
	}

	/* Phase 4: Re-relocate each CDM command buffer to real SMMU IOVAs and upload via BUF_WRITE */
	for (uint32_t i = 0u; i < pkt->num_cmds; i++) {
		const cam3ad_csl_cmd_rec_t *c = &pkt->cmds[i];
		uint8_t *copy = (uint8_t *)malloc(c->length);
		uint8_t *pmask = (uint8_t *)calloc(c->length / 4u, 1u);
		if (copy == NULL || pmask == NULL) {
			free(copy);
			free(pmask);
			res.rc = CAM3AD_SPECTRA_ENOMEM;
			goto fail_cleanup;
		}
		memcpy(copy, c->data_copy, c->length);

		for (uint32_t r = 0u; r < pkt->num_relocs; r++) {
			const cam3ad_csl_reloc_rec_t *rl = &pkt->relocs[r];
			if (rl->dst_buf_hdl != c->mem_handle) {
				continue;
			}
			const cam3ad_spectra_iova_map_t *m = find_iova_map_by_handle(ctx, rl->src_buf_hdl);
			if (m == NULL) {
				free(copy);
				free(pmask);
				res.rc = CAM3AD_SPECTRA_ERELOC;
				goto fail_cleanup;
			}
			uint32_t local_off = rl->dst_offset - c->offset;
			uint32_t real_addr = m->real_iova + rl->src_offset;
			memcpy(copy + local_off, &real_addr, sizeof(real_addr));
			pmask[local_off / 4u] = 1u;
			res.relocs_applied++;
		}

		int rrc = remap_cdm_embedded_iovas(ctx, &cl, shared_region, copy, c->length,
		    pmask, &res.cdm_dmi_remapped, &res.dmi_bufs_staged);
		free(pmask);
		if (rrc != CAM3AD_SPECTRA_OK) {
			free(copy);
			res.rc = rrc;
			goto fail_cleanup;
		}

		int wrc = cam3ad_spectra_exec_buf_write(ctx, cmd_slots[i].buf_id, 0u, copy, c->length);
		free(copy);
		if (wrc != CAM3AD_SPECTRA_OK) {
			res.rc = wrc;
			goto fail_cleanup;
		}
	}

	/* Phase 5: Submit real SMMU IOVA to /dev/redwood-spectra (CONFIG_IO or FRAME_PROCESS) */
	uint32_t submit_iova = cmd_slots[primary_idx].iova + kmd_off;
	uint32_t submit_size = pkt->cmds[primary_idx].length - kmd_off;
	int drc = dispatch_spectra_ioctl(ctx, core_id, pkt->spectra.is_config_io,
	    submit_iova, submit_size, pkt->spectra.request_id, &res);

	stage_cleanup_all(ctx, &cl);
	if (drc != CAM3AD_SPECTRA_OK) {
		res.rc = drc;
		goto fail_early;
	}

	ctx->total_relocs_applied += (uint64_t)(res.relocs_applied + res.cdm_dmi_remapped);
	res.ok = true;
	res.rc = CAM3AD_SPECTRA_OK;
	ctx->last_result = res;
	if (out_res != NULL) {
		*out_res = res;
	}
	return CAM3AD_SPECTRA_OK;

fail_cleanup:
	stage_cleanup_all(ctx, &cl);
fail_early:
	res.ok = false;
	ctx->last_result = res;
	if (out_res != NULL) {
		*out_res = res;
	}
	return res.rc;
}

/* ---- Primary Entry Point 2: Direct Plan + Raw CDM/DMI Blobs Submission ---- */
int
cam3ad_spectra_exec_submit_plan(cam3ad_spectra_exec_ctx_t *ctx,
    const cam3ad_csl_spectra_plan_t *plan,
    const uint8_t *cmd_bytes, uint32_t cmd_len,
    const cam3ad_spectra_dmi_blob_t *dmi_blobs, uint32_t num_dmi_blobs,
    const cam3ad_csl_reloc_rec_t *relocs, uint32_t num_relocs,
    cam3ad_spectra_exec_res_t *out_res)
{
	cam3ad_spectra_exec_res_t res;
	memset(&res, 0, sizeof(res));

	if (ctx == NULL || !ctx->initialized || plan == NULL ||
	    plan->core_id >= SPECTRA_CORE_COUNT ||
	    cmd_bytes == NULL || cmd_len == 0u ||
	    num_dmi_blobs > CAM3AD_SPECTRA_EXEC_MAX_DMI_BLOBS ||
	    (num_dmi_blobs > 0u && dmi_blobs == NULL) ||
	    (num_relocs > 0u && relocs == NULL)) {
		res.rc = CAM3AD_SPECTRA_EINVAL;
		if (out_res != NULL) *out_res = res;
		return res.rc;
	}

	/* Phase 1: Validate CDM stream & reloc offsets before allocating any DMA buffer */
	cam3ad_spectra_cdm_audit_t audit;
	if (!cam3ad_spectra_exec_validate_cdm(cmd_bytes, cmd_len, &audit)) {
		res.cdm_audit = audit;
		res.rc = CAM3AD_SPECTRA_ECDM;
		goto fail_early;
	}
	if (ctx->require_base_addr_match && audit.change_base_cmds > 0u &&
	    audit.last_base_addr != cam3ad_spectra_exec_expected_base_addr(plan->core_id)) {
		res.cdm_audit = audit;
		res.rc = CAM3AD_SPECTRA_ECDM;
		goto fail_early;
	}
	res.cdm_audit = audit;

	for (uint32_t r = 0u; r < num_relocs; r++) {
		if ((relocs[r].dst_offset & 3u) != 0u ||
		    (uint64_t)relocs[r].dst_offset + 4u > (uint64_t)cmd_len) {
			res.rc = CAM3AD_SPECTRA_ERELOC;
			goto fail_early;
		}
	}

	uint32_t shared_region = cam3ad_spectra_exec_core_shared_region(plan->core_id);
	struct staging_cleanup_list cl;
	memset(&cl, 0, sizeof(cl));

	/* Phase 2: Stage explicit DMI LUT blobs into real /dev/redwood-spectra SHARED DMA buffers */
	for (uint32_t i = 0u; i < num_dmi_blobs; i++) {
		const cam3ad_spectra_dmi_blob_t *db = &dmi_blobs[i];
		if (db->data == NULL || db->size == 0u || db->size > CAM3AD_SPECTRA_EXEC_MAX_CMD_BYTES) {
			res.rc = CAM3AD_SPECTRA_EINVAL;
			goto fail_cleanup;
		}
		uint32_t alloc_sz = (db->size < 4096u) ? 4096u : db->size;
		cam3ad_spectra_buf_slot_t dslot;
		int arc = stage_alloc_and_track(ctx, &cl, shared_region, alloc_sz, "plan_dmi_lut", &dslot);
		if (arc != CAM3AD_SPECTRA_OK) {
			res.rc = arc;
			goto fail_cleanup;
		}
		int wrc = cam3ad_spectra_exec_buf_write(ctx, dslot.buf_id, 0u, db->data, db->size);
		if (wrc != CAM3AD_SPECTRA_OK) {
			res.rc = wrc;
			goto fail_cleanup;
		}
		res.dmi_bufs_staged++;
		if (db->csl_handle > 0 || db->virtual_iova != 0u) {
			int mrc = cam3ad_spectra_exec_register_iova_map(ctx, db->csl_handle, db->virtual_iova,
			    dslot.buf_id, dslot.iova, dslot.mapped_size, shared_region, false);
			if (mrc != CAM3AD_SPECTRA_OK) {
				res.rc = mrc;
				goto fail_cleanup;
			}
		}
	}

	/* Phase 3: Allocate primary CDM/CONFIG_IO DMA buffer, apply relocs & embedded DMI remaps */
	uint32_t cmd_alloc_sz = (cmd_len < 4096u) ? 4096u : cmd_len;
	cam3ad_spectra_buf_slot_t cmd_slot;
	int arc = stage_alloc_and_track(ctx, &cl, shared_region, cmd_alloc_sz,
	    (plan->core_id == SPECTRA_CORE_ICP1) ? "ofe_plan_cdm" : "ipe_plan_cdm", &cmd_slot);
	if (arc != CAM3AD_SPECTRA_OK) {
		res.rc = arc;
		goto fail_cleanup;
	}
	res.cmd_bufs_staged = 1u;

	uint8_t *copy = (uint8_t *)malloc(cmd_len);
	uint8_t *pmask = (uint8_t *)calloc(cmd_len / 4u, 1u);
	if (copy == NULL || pmask == NULL) {
		free(copy);
		free(pmask);
		res.rc = CAM3AD_SPECTRA_ENOMEM;
		goto fail_cleanup;
	}
	memcpy(copy, cmd_bytes, cmd_len);

	for (uint32_t r = 0u; r < num_relocs; r++) {
		const cam3ad_spectra_iova_map_t *m = find_iova_map_by_handle(ctx, relocs[r].src_buf_hdl);
		if (m == NULL && relocs[r].patched_iova != 0u) {
			uint32_t delta = 0u;
			m = find_iova_map_by_virt(ctx, relocs[r].patched_iova, &delta);
		}
		if (m == NULL || (uint64_t)relocs[r].src_offset >= (uint64_t)m->size) {
			free(copy);
			free(pmask);
			res.rc = CAM3AD_SPECTRA_ERELOC;
			goto fail_cleanup;
		}
		uint32_t real_addr = m->real_iova + relocs[r].src_offset;
		memcpy(copy + relocs[r].dst_offset, &real_addr, sizeof(real_addr));
		pmask[relocs[r].dst_offset / 4u] = 1u;
		res.relocs_applied++;
	}

	int rrc = remap_cdm_embedded_iovas(ctx, &cl, shared_region, copy, cmd_len,
	    pmask, &res.cdm_dmi_remapped, &res.dmi_bufs_staged);
	free(pmask);
	if (rrc != CAM3AD_SPECTRA_OK) {
		free(copy);
		res.rc = rrc;
		goto fail_cleanup;
	}

	int wrc = cam3ad_spectra_exec_buf_write(ctx, cmd_slot.buf_id, 0u, copy, cmd_len);
	free(copy);
	if (wrc != CAM3AD_SPECTRA_OK) {
		res.rc = wrc;
		goto fail_cleanup;
	}

	/* Phase 4: Execute CONFIG_IO or FRAME_PROCESS on target Titan 980 ICP core */
	int drc = dispatch_spectra_ioctl(ctx, plan->core_id, plan->is_config_io,
	    cmd_slot.iova, cmd_len, plan->request_id, &res);

	stage_cleanup_all(ctx, &cl);
	if (drc != CAM3AD_SPECTRA_OK) {
		res.rc = drc;
		goto fail_early;
	}

	ctx->total_relocs_applied += (uint64_t)(res.relocs_applied + res.cdm_dmi_remapped);
	res.ok = true;
	res.rc = CAM3AD_SPECTRA_OK;
	ctx->last_result = res;
	if (out_res != NULL) {
		*out_res = res;
	}
	return CAM3AD_SPECTRA_OK;

fail_cleanup:
	stage_cleanup_all(ctx, &cl);
fail_early:
	res.ok = false;
	ctx->last_result = res;
	if (out_res != NULL) {
		*out_res = res;
	}
	return res.rc;
}

/* ---- Deadlock-Free cam3ad_csl_submit_cb_t Adapter & Batch Drainer ---- */
int
cam3ad_spectra_exec_csl_submit_cb(const cam3ad_csl_shim_pkt_t *pkt, void *user)
{
	cam3ad_spectra_exec_ctx_t *ctx = (cam3ad_spectra_exec_ctx_t *)user;
	if (ctx == NULL || pkt == NULL) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	/* Strictly never calls cam3ad_csl_* (safe while cam3ad_csl_shim holds ctx->lock) */
	cam3ad_spectra_exec_res_t res;
	int rc = cam3ad_spectra_exec_submit_pkt(ctx, pkt, &res);
	return (rc == CAM3AD_SPECTRA_OK) ? CAM3AD_CSL_SUCCESS : CAM3AD_CSL_EFAILED;
}

int
cam3ad_spectra_exec_drain_shim(cam3ad_spectra_exec_ctx_t *ctx, cam3ad_csl_shim_ctx_t *shim,
    uint32_t start_idx, uint32_t *out_executed, cam3ad_spectra_exec_res_t *out_last)
{
	if (out_executed != NULL) *out_executed = 0u;
	if (out_last != NULL) memset(out_last, 0, sizeof(*out_last));
	if (ctx == NULL || !ctx->initialized || shim == NULL) {
		return CAM3AD_SPECTRA_EINVAL;
	}

	uint32_t total = cam3ad_csl_shim_capture_count(shim);
	if (start_idx > total) {
		return CAM3AD_SPECTRA_EINVAL;
	}

	uint32_t executed = 0u;
	cam3ad_spectra_exec_res_t last;
	memset(&last, 0, sizeof(last));
	for (uint32_t i = start_idx; i < total; i++) {
		const cam3ad_csl_shim_pkt_t *pkt = cam3ad_csl_shim_get_capture(shim, i);
		if (pkt == NULL) {
			return CAM3AD_SPECTRA_ESTATE;
		}
		int rc = cam3ad_spectra_exec_submit_pkt(ctx, pkt, &last);
		if (rc != CAM3AD_SPECTRA_OK) {
			if (out_executed != NULL) *out_executed = executed;
			if (out_last != NULL) *out_last = last;
			return rc;
		}
		executed++;
	}

	if (out_executed != NULL) *out_executed = executed;
	if (out_last != NULL) *out_last = last;
	return CAM3AD_SPECTRA_OK;
}

/* ---- M4 Real /dev/redwood-spectra CSL HW Backend Adapter ---- */
static int
spectra_csl_hw_alloc_buf(void *user_ctx, uint32_t region, uint32_t size, const char *name,
    uint32_t *out_buf_id, uint32_t *out_iova, uint32_t *out_mapped_size)
{
	cam3ad_spectra_exec_ctx_t *ctx = (cam3ad_spectra_exec_ctx_t *)user_ctx;
	if (ctx == NULL || out_buf_id == NULL || out_iova == NULL || out_mapped_size == NULL) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	cam3ad_spectra_buf_slot_t slot;
	memset(&slot, 0, sizeof(slot));
	int rc = cam3ad_spectra_exec_alloc_buf(ctx, region, size, 0u, true,
	    (name != NULL) ? name : "csl_dma", &slot);
	if (rc != CAM3AD_SPECTRA_OK) {
		return rc;
	}
	*out_buf_id = slot.buf_id;
	*out_iova = slot.iova;
	*out_mapped_size = slot.mapped_size;
	return CAM3AD_SPECTRA_OK;
}

static int
spectra_csl_hw_free_buf(void *user_ctx, uint32_t buf_id)
{
	cam3ad_spectra_exec_ctx_t *ctx = (cam3ad_spectra_exec_ctx_t *)user_ctx;
	if (ctx == NULL || buf_id == 0u) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	return cam3ad_spectra_exec_free_buf(ctx, buf_id);
}

static int
spectra_csl_hw_buf_write(void *user_ctx, uint32_t buf_id, uint32_t offset,
    const void *src, uint32_t len)
{
	cam3ad_spectra_exec_ctx_t *ctx = (cam3ad_spectra_exec_ctx_t *)user_ctx;
	return cam3ad_spectra_exec_buf_write(ctx, buf_id, offset, src, len);
}

static int
spectra_csl_hw_buf_read(void *user_ctx, uint32_t buf_id, uint32_t offset,
    void *dst, uint32_t len)
{
	cam3ad_spectra_exec_ctx_t *ctx = (cam3ad_spectra_exec_ctx_t *)user_ctx;
	return cam3ad_spectra_exec_buf_read(ctx, buf_id, offset, dst, len);
}

static uint32_t
spectra_map_csl_dev_type_to_handle(uint32_t core_id, uint32_t dev_type)
{
	if (core_id == SPECTRA_CORE_ICP0) {
		if (dev_type == SPECTRA_HANDLE_IPE_RT ||
		    dev_type == SPECTRA_HANDLE_IPE_NON_RT ||
		    dev_type == SPECTRA_HANDLE_IPE_SEMI_RT) {
			return dev_type;
		}
		return SPECTRA_HANDLE_IPE_NON_RT;
	}
	/* OFE (icp1): Stock ZSLSnapshot (SPG2/SPG3 verified on NX789J silicon) uses
	 * SPECTRA_HANDLE_OFE_RT (0x101) for CAM_ICP_RES_TYPE_OFE (dev_type=7); also accept explicit
	 * SPECTRA_HANDLE_OFE_* values if provided. */
	if (dev_type >= SPECTRA_HANDLE_OFE_RT && dev_type <= SPECTRA_HANDLE_OFE_SEMI_RT) {
		return dev_type;
	}
	if (dev_type == 8u) {
		return SPECTRA_HANDLE_OFE_NON_RT;
	}
	return SPECTRA_HANDLE_OFE_RT;
}

static int
spectra_csl_hw_acquire(void *user_ctx, uint32_t core_id, uint32_t dev_type,
    uint32_t config_iova, uint32_t config_size, uint32_t cfg_flags,
    uint32_t *out_fw_handle, uint32_t *out_scratch_mem_size,
    uint32_t *out_err_type, uint32_t *out_rtt_us, uint32_t *out_smmu_fsr)
{
	cam3ad_spectra_exec_ctx_t *ctx = (cam3ad_spectra_exec_ctx_t *)user_ctx;
	if (out_fw_handle != NULL)        *out_fw_handle = 0u;
	if (out_scratch_mem_size != NULL) *out_scratch_mem_size = 0u;
	if (out_err_type != NULL)         *out_err_type = 0u;
	if (out_rtt_us != NULL)           *out_rtt_us = 0u;
	if (out_smmu_fsr != NULL)         *out_smmu_fsr = 0u;

	if (ctx == NULL || !ctx->initialized || core_id >= SPECTRA_CORE_COUNT) {
		return CAM3AD_SPECTRA_EINVAL;
	}

	uint32_t htype = spectra_map_csl_dev_type_to_handle(core_id, dev_type);
	int hrc = cam3ad_spectra_exec_ensure_handle(ctx, core_id, htype);
	if (hrc != CAM3AD_SPECTRA_OK || ctx->fw_handle[core_id] == 0u) {
		return (hrc != CAM3AD_SPECTRA_OK) ? hrc : CAM3AD_SPECTRA_EHW;
	}
	uint32_t fw_hdl = ctx->fw_handle[core_id];
	if (out_fw_handle != NULL) {
		*out_fw_handle = fw_hdl;
	}

	if (config_iova == 0u) {
		return CAM3AD_SPECTRA_OK;
	}

	uint32_t shared_region = cam3ad_spectra_exec_core_shared_region(core_id);
	if (!cam3ad_spectra_exec_iova_in_region(shared_region, config_iova,
	    config_size > 0u ? config_size : 4u)) {
		(void)cam3ad_spectra_exec_destroy_handle(ctx, core_id);
		if (out_fw_handle != NULL) *out_fw_handle = 0u;
		return CAM3AD_SPECTRA_ERANGE;
	}

	struct spectra_config_io_req cio;
	memset(&cio, 0, sizeof(cio));
	cio.core_id = core_id;
	cio.fw_handle = fw_hdl;
	cio.config_iova = config_iova;
	cio.config_size = config_size;
	cio.flags = (core_id == SPECTRA_CORE_ICP0 &&
	    (cfg_flags & CAM3AD_CSL_CFGIO_FLAG_WRAP_MEM_MAP) != 0u && config_size > 0u)
	    ? SPECTRA_CFGIO_FLAG_WRAP_MEM_MAP : 0u;
	cio.timeout_ms = ctx->cfg_timeout_ms;

	int irc = ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_CONFIG_IO, &cio);
	if (out_err_type != NULL)         *out_err_type = cio.err_type;
	if (out_scratch_mem_size != NULL) *out_scratch_mem_size = cio.scratch_mem_size;
	if (out_rtt_us != NULL)           *out_rtt_us = cio.rtt_us;
	if (out_smmu_fsr != NULL)         *out_smmu_fsr = cio.smmu_fsr;

	if (irc != 0 || cio.err_type != 0u ||
	    (cio.smmu_fsr & CAM3AD_SPECTRA_EXEC_SMMU_FAULT_MASK) != 0u) {
		(void)cam3ad_spectra_exec_destroy_handle(ctx, core_id);
		if (out_fw_handle != NULL) *out_fw_handle = 0u;
		return (irc != 0) ? CAM3AD_SPECTRA_EIO : CAM3AD_SPECTRA_EHW;
	}

	ctx->config_io_done[core_id] = true;
	ctx->scratch_mem_size[core_id] = cio.scratch_mem_size;
	ctx->total_config_ios++;
	return CAM3AD_SPECTRA_OK;
}

static int
spectra_csl_hw_release(void *user_ctx, uint32_t core_id, uint32_t fw_handle)
{
	cam3ad_spectra_exec_ctx_t *ctx = (cam3ad_spectra_exec_ctx_t *)user_ctx;
	if (ctx == NULL || !ctx->initialized || core_id >= SPECTRA_CORE_COUNT) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	if (fw_handle == 0u || ctx->fw_handle[core_id] == 0u) {
		return CAM3AD_SPECTRA_OK;
	}
	return cam3ad_spectra_exec_destroy_handle(ctx, core_id);
}

static int
spectra_csl_hw_frame_process(void *user_ctx, uint32_t core_id, uint32_t fw_handle,
    uint32_t indirect_iova, uint64_t request_id,
    uint32_t *out_err_type, uint32_t *out_rtt_us,
    uint32_t *out_smmu_fsr, uint32_t *out_pfault_info)
{
	cam3ad_spectra_exec_ctx_t *ctx = (cam3ad_spectra_exec_ctx_t *)user_ctx;
	if (out_err_type != NULL)    *out_err_type = 0u;
	if (out_rtt_us != NULL)      *out_rtt_us = 0u;
	if (out_smmu_fsr != NULL)    *out_smmu_fsr = 0u;
	if (out_pfault_info != NULL) *out_pfault_info = 0u;

	if (ctx == NULL || !ctx->initialized || core_id >= SPECTRA_CORE_COUNT ||
	    fw_handle == 0u || indirect_iova == 0u) {
		return CAM3AD_SPECTRA_EINVAL;
	}

	uint32_t shared_region = cam3ad_spectra_exec_core_shared_region(core_id);
	if (!cam3ad_spectra_exec_iova_in_region(shared_region, indirect_iova, 4u)) {
		return CAM3AD_SPECTRA_ERANGE;
	}

	struct spectra_frame_req fr;
	memset(&fr, 0, sizeof(fr));
	fr.core_id = core_id;
	fr.fw_handle = fw_handle;
	fr.indirect_iova = indirect_iova;
	fr.timeout_ms = ctx->frame_timeout_ms;
	fr.request_id = (request_id != 0ULL) ? request_id : ctx->next_request_id++;

	int irc = ctx->io.ioctl_fn(ctx->io.user_ctx, ctx->fd, SPECTRA_IOC_FRAME_PROCESS, &fr);
	if (out_err_type != NULL)    *out_err_type = fr.err_type;
	if (out_rtt_us != NULL)      *out_rtt_us = fr.rtt_us;
	if (out_smmu_fsr != NULL)    *out_smmu_fsr = fr.smmu_fsr;
	if (out_pfault_info != NULL) *out_pfault_info = fr.pfault_info;

	if (irc != 0) {
		return CAM3AD_SPECTRA_EIO;
	}
	if (fr.err_type != 0u || fr.pfault_info != 0u ||
	    (fr.smmu_fsr & CAM3AD_SPECTRA_EXEC_SMMU_FAULT_MASK) != 0u) {
		return CAM3AD_SPECTRA_EHW;
	}
	ctx->total_frame_procs++;
	return CAM3AD_SPECTRA_OK;
}

int
cam3ad_spectra_exec_make_csl_backend(cam3ad_spectra_exec_ctx_t *ctx,
    cam3ad_csl_hw_backend_t *out_backend)
{
	if (ctx == NULL || !ctx->initialized || out_backend == NULL) {
		return CAM3AD_SPECTRA_EINVAL;
	}
	memset(out_backend, 0, sizeof(*out_backend));
	out_backend->user_ctx = ctx;
	out_backend->expanded_memory_shift8 = true;
	out_backend->alloc_buf = spectra_csl_hw_alloc_buf;
	out_backend->free_buf = spectra_csl_hw_free_buf;
	out_backend->buf_write = spectra_csl_hw_buf_write;
	out_backend->buf_read = spectra_csl_hw_buf_read;
	out_backend->acquire_hw = spectra_csl_hw_acquire;
	out_backend->release_hw = spectra_csl_hw_release;
	out_backend->frame_process = spectra_csl_hw_frame_process;
	return CAM3AD_SPECTRA_OK;
}
