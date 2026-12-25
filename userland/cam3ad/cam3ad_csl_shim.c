// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_csl_shim.c — Minimal Qualcomm CSL + CDM Interception Shim for Titan 980 OFE / IPE (N1b).
 *
 * Implements:
 *   1. Thread-safe virtual SMMU IOVA pool matching /dev/redwood-spectra regions
 *      (ICP0_SHARED [0x80e00000..0xa8000000), ICP1_SHARED [0xa8000000..0xc8000000),
 *       IO [0xc8000000..0xff000000)), with 64 KiB alignment and external real-DMA binding.
 *   2. All 13 stock CSL* ABI entry points (incl. CSLQueryDeviceCapabilities Titan 980 caps
 *      at +0x14c/+0x150/+0x154 and CSLSubmit cam_packet/cam_patch_desc/CDM/DMI/IO capture).
 *   3. All 13 bit-exact Titan 980 cdm_* command packers & sizers (libcamxcsl.so:0x30be0..0x310a0).
 *   4. Bionic-safe pthread_rwlock_* pointer-overlay shims (56 B Bionic vs 200 B Darwin)
 *      and no-op stubs for CamX::ISPCffDump::* & CamX::SimInputGenUtil::*.
 */
#if !defined(__APPLE__)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif
#include "cam3ad_csl_shim.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

static uint64_t
csl_mono_us(void)
{
	struct timespec ts;
	memset(&ts, 0, sizeof(ts));
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0ULL;
	}
	return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

#if !defined(MAP_ANON) && defined(MAP_ANONYMOUS)
#define MAP_ANON MAP_ANONYMOUS
#endif

/* ---- Internal Device & Buffer Tables ---- */
struct csl_dev_slot {
	bool                  used;
	int32_t               hSession;
	int32_t               hDevice;
	int32_t               devIndex;
	cam3ad_csl_dev_kind_t kind;
	uint32_t              hw_core_id;
	uint32_t              hw_fw_handle;
	char                  name[64];
};

struct csl_buf_slot {
	bool     used;
	bool     owns_mem;
	bool     is_mmap;
	bool     hw_backed;
	bool     hw_owned;
	bool     is_fw_scratch;
	int32_t  hBuffer;
	int32_t  fd;
	void    *cpu_va;
	uint32_t iova;
	uint32_t region;
	uint32_t hw_buf_id;
	uint32_t hw_mapped_size;
	uint64_t size;
	uint32_t flags;
	char     name[64];
};

struct csl_warm_replay_desc {
	bool     valid;
	uint32_t core_id;
	int32_t  hDevice;
	uint32_t hw_fw_handle;
	uint32_t indirect_iova;
	int32_t  cmd0_buf_hdl;
	uint32_t cmd0_offset;
	uint32_t cmd0_length;
	uint32_t sync_cnt;
	int32_t  sync_hdls[CAM3AD_CSL_MAX_BUFFERS];
	uint32_t dep_cnt;
	int32_t  dep_hdls[CAM3AD_CSL_MAX_BUFFERS];
};

struct cam3ad_csl_shim_ctx {
	pthread_mutex_t           lock;
	int32_t                   next_dev_hdl;
	int32_t                   next_buf_hdl;
	int32_t                   next_fd;
	int32_t                   next_fence;
	uint32_t                  iova_cursor[CAM3AD_CSL_REGION_COUNT];
	struct csl_dev_slot       devs[CAM3AD_CSL_MAX_DEVICES];
	struct csl_buf_slot       bufs[CAM3AD_CSL_MAX_BUFFERS];

	uint64_t                  total_submits;
	uint32_t                  cap_head;  /* index of oldest entry in ring */
	uint32_t                  cap_count; /* active entries <= CAM3AD_CSL_MAX_CAPTURES */
	cam3ad_csl_shim_pkt_t     caps[CAM3AD_CSL_MAX_CAPTURES];

	cam3ad_csl_submit_cb_t    submit_cb;
	void                     *submit_cb_user;

	bool                      has_hw_backend;
	bool                      capture_payloads;
	cam3ad_csl_hw_backend_t   hw;
	uint32_t                  default_core;
	uint32_t                  ipe_scratch_fallback;
	cam3ad_csl_hw_exec_stats_t hw_stats[CAM3AD_CSL_CORE_COUNT];
	struct csl_warm_replay_desc warm_replay[CAM3AD_CSL_CORE_COUNT];
};

static cam3ad_csl_shim_ctx_t *g_active_csl_ctx = NULL;

static const uint32_t k_region_base[CAM3AD_CSL_REGION_COUNT] = {
	CAM3AD_CSL_ICP0_SHARED_BASE,
	CAM3AD_CSL_ICP1_SHARED_BASE,
	CAM3AD_CSL_IO_BASE,
};

static const uint32_t k_region_end[CAM3AD_CSL_REGION_COUNT] = {
	CAM3AD_CSL_ICP0_SHARED_END,
	CAM3AD_CSL_ICP1_SHARED_END,
	CAM3AD_CSL_IO_END,
};

static uint64_t
align_up_u64(uint64_t val, uint64_t align)
{
	if (align <= 1u) {
		return val;
	}
	uint64_t rem = val % align;
	if (rem == 0u) {
		return val;
	}
	if (val > UINT64_MAX - (align - rem)) {
		return 0u;
	}
	return val + (align - rem);
}

static bool
str_contains_ci(const char *hay, const char *needle)
{
	if (hay == NULL || needle == NULL || *needle == '\0') {
		return false;
	}
	size_t nlen = strlen(needle);
	for (const char *p = hay; *p != '\0'; p++) {
		size_t i = 0;
		while (i < nlen && p[i] != '\0' &&
		    tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
			i++;
		}
		if (i == nlen) {
			return true;
		}
	}
	return false;
}

static cam3ad_csl_dev_kind_t
classify_device(const char *name, int32_t devIndex)
{
	if (str_contains_ci(name, "ofe") || str_contains_ci(name, "icp1")) {
		return CAM3AD_CSL_DEV_OFE;
	}
	if (str_contains_ci(name, "ipe") || str_contains_ci(name, "icp0") ||
	    str_contains_ci(name, "bps")) {
		return CAM3AD_CSL_DEV_IPE;
	}
	if (devIndex == (int32_t)CAM3AD_CSL_CORE_ICP1_OFE) {
		return CAM3AD_CSL_DEV_OFE;
	}
	return CAM3AD_CSL_DEV_IPE;
}

bool
cam3ad_csl_shim_flags_is_raw32(uint32_t csl_flags)
{
	return (csl_flags & CAM3AD_CSL_FLAG_CMD_OR_SHARED_MASK) != 0u;
}

bool
cam3ad_csl_shim_flags_is_shared_region(uint32_t csl_flags)
{
	return (csl_flags & (CAM3AD_CSL_FLAG_CMD_OR_SHARED_MASK | CAM3AD_CSL_FLAG_FW_SCRATCH_BIT)) != 0u;
}

static uint32_t
choose_alloc_region(const cam3ad_csl_shim_ctx_t *ctx, const char *name,
    uint32_t flags, const int32_t *phDevices, uint32_t numDevices)
{
	if (ctx != NULL && ctx->has_hw_backend) {
		if (!cam3ad_csl_shim_flags_is_shared_region(flags)) {
			return CAM3AD_CSL_REGION_IO;
		}
		if (phDevices != NULL && numDevices > 0u) {
			for (uint32_t d = 0u; d < numDevices; d++) {
				for (uint32_t i = 0u; i < CAM3AD_CSL_MAX_DEVICES; i++) {
					if (ctx->devs[i].used && ctx->devs[i].hDevice == phDevices[d]) {
						return (ctx->devs[i].kind == CAM3AD_CSL_DEV_OFE)
						    ? CAM3AD_CSL_REGION_ICP1_SHARED
						    : CAM3AD_CSL_REGION_ICP0_SHARED;
					}
				}
			}
		}
		if (str_contains_ci(name, "ofe") || str_contains_ci(name, "icp1")) {
			return CAM3AD_CSL_REGION_ICP1_SHARED;
		}
		if (str_contains_ci(name, "ipe") || str_contains_ci(name, "bps") ||
		    str_contains_ci(name, "icp0")) {
			return CAM3AD_CSL_REGION_ICP0_SHARED;
		}
		return (ctx->default_core == CAM3AD_CSL_CORE_ICP1_OFE)
		    ? CAM3AD_CSL_REGION_ICP1_SHARED
		    : CAM3AD_CSL_REGION_ICP0_SHARED;
	}

	if (str_contains_ci(name, "image") || str_contains_ci(name, "yuv") ||
	    str_contains_ci(name, "raw") || str_contains_ci(name, "io")) {
		return CAM3AD_CSL_REGION_IO;
	}
	if (str_contains_ci(name, "ofe")) {
		return CAM3AD_CSL_REGION_ICP1_SHARED;
	}
	if (str_contains_ci(name, "ipe") || str_contains_ci(name, "bps")) {
		return CAM3AD_CSL_REGION_ICP0_SHARED;
	}
	if (ctx != NULL && phDevices != NULL && numDevices > 0u) {
		for (uint32_t d = 0; d < numDevices; d++) {
			for (uint32_t i = 0; i < CAM3AD_CSL_MAX_DEVICES; i++) {
				if (ctx->devs[i].used && ctx->devs[i].hDevice == phDevices[d]) {
					return (ctx->devs[i].kind == CAM3AD_CSL_DEV_OFE)
					    ? CAM3AD_CSL_REGION_ICP1_SHARED
					    : CAM3AD_CSL_REGION_ICP0_SHARED;
				}
			}
		}
	}
	return CAM3AD_CSL_REGION_ICP0_SHARED;
}

static void
free_captured_pkt_locked(cam3ad_csl_shim_pkt_t *cap)
{
	if (cap == NULL) {
		return;
	}
	if (cap->cmds != NULL) {
		for (uint32_t i = 0; i < cap->num_cmds; i++) {
			free(cap->cmds[i].data_copy);
			cap->cmds[i].data_copy = NULL;
		}
		free(cap->cmds);
		cap->cmds = NULL;
	}
	free(cap->ios);
	cap->ios = NULL;
	free(cap->relocs);
	cap->relocs = NULL;
	if (cap->cdm_streams != NULL) {
		for (uint32_t i = 0; i < cap->num_cdm_streams; i++) {
			if (cap->cdm_streams[i].dmi_luts != NULL) {
				for (uint32_t d = 0; d < cap->cdm_streams[i].num_dmi_luts; d++) {
					free(cap->cdm_streams[i].dmi_luts[d].data_copy);
					cap->cdm_streams[i].dmi_luts[d].data_copy = NULL;
				}
				free(cap->cdm_streams[i].dmi_luts);
				cap->cdm_streams[i].dmi_luts = NULL;
				cap->cdm_streams[i].num_dmi_luts = 0u;
			}
			free(cap->cdm_streams[i].data_copy);
			cap->cdm_streams[i].data_copy = NULL;
		}
		free(cap->cdm_streams);
		cap->cdm_streams = NULL;
	}
	memset(cap, 0, sizeof(*cap));
}

static struct csl_buf_slot *
find_buf_locked(cam3ad_csl_shim_ctx_t *ctx, int32_t hBuffer)
{
	if (ctx == NULL || hBuffer <= 0) {
		return NULL;
	}
	for (uint32_t i = 0; i < CAM3AD_CSL_MAX_BUFFERS; i++) {
		if (ctx->bufs[i].used && ctx->bufs[i].hBuffer == hBuffer) {
			return &ctx->bufs[i];
		}
	}
	return NULL;
}

static struct csl_buf_slot *
find_buf_by_iova_locked(cam3ad_csl_shim_ctx_t *ctx, uint32_t iova, uint32_t *out_offset)
{
	if (ctx == NULL || iova == 0u) {
		return NULL;
	}
	for (uint32_t i = 0; i < CAM3AD_CSL_MAX_BUFFERS; i++) {
		struct csl_buf_slot *slot = &ctx->bufs[i];
		if (!slot->used || slot->cpu_va == NULL || slot->size == 0u) {
			continue;
		}
		if (iova >= slot->iova && (uint64_t)(iova - slot->iova) < slot->size) {
			if (out_offset != NULL) {
				*out_offset = iova - slot->iova;
			}
			return slot;
		}
	}
	return NULL;
}

static struct csl_dev_slot *
find_dev_locked(cam3ad_csl_shim_ctx_t *ctx, int32_t hDevice)
{
	if (ctx == NULL || hDevice <= 0) {
		return NULL;
	}
	for (uint32_t i = 0; i < CAM3AD_CSL_MAX_DEVICES; i++) {
		if (ctx->devs[i].used && ctx->devs[i].hDevice == hDevice) {
			return &ctx->devs[i];
		}
	}
	return NULL;
}

static void
invalidate_warm_replay_core_locked(cam3ad_csl_shim_ctx_t *ctx, uint32_t core_id)
{
	if (ctx == NULL || core_id >= CAM3AD_CSL_CORE_COUNT) {
		return;
	}
	memset(&ctx->warm_replay[core_id], 0, sizeof(ctx->warm_replay[core_id]));
}

static void
invalidate_warm_replay_all_locked(cam3ad_csl_shim_ctx_t *ctx)
{
	if (ctx == NULL) {
		return;
	}
	memset(ctx->warm_replay, 0, sizeof(ctx->warm_replay));
}

static void
invalidate_warm_replay_for_buf_locked(cam3ad_csl_shim_ctx_t *ctx, int32_t hBuffer)
{
	if (ctx == NULL || hBuffer <= 0) {
		return;
	}
	for (uint32_t c = 0u; c < CAM3AD_CSL_CORE_COUNT; c++) {
		struct csl_warm_replay_desc *wr = &ctx->warm_replay[c];
		if (!wr->valid) {
			continue;
		}
		bool hit = (wr->cmd0_buf_hdl == hBuffer);
		for (uint32_t i = 0u; !hit && i < wr->sync_cnt; i++) {
			if (wr->sync_hdls[i] == hBuffer) {
				hit = true;
			}
		}
		for (uint32_t i = 0u; !hit && i < wr->dep_cnt; i++) {
			if (wr->dep_hdls[i] == hBuffer) {
				hit = true;
			}
		}
		if (hit) {
			memset(wr, 0, sizeof(*wr));
		}
	}
}

static void
invalidate_warm_replay_for_dev_locked(cam3ad_csl_shim_ctx_t *ctx, int32_t hDevice)
{
	if (ctx == NULL || hDevice <= 0) {
		return;
	}
	for (uint32_t c = 0u; c < CAM3AD_CSL_CORE_COUNT; c++) {
		if (ctx->warm_replay[c].valid && ctx->warm_replay[c].hDevice == hDevice) {
			memset(&ctx->warm_replay[c], 0, sizeof(ctx->warm_replay[c]));
		}
	}
}

static bool
validate_warm_replay_locked(cam3ad_csl_shim_ctx_t *ctx, uint32_t core_id,
    struct csl_dev_slot **out_dev, struct csl_buf_slot **out_cmd0)
{
	if (ctx == NULL || core_id >= CAM3AD_CSL_CORE_COUNT) {
		return false;
	}
	const struct csl_warm_replay_desc *wr = &ctx->warm_replay[core_id];
	if (!wr->valid || !ctx->has_hw_backend ||
	    ctx->hw.frame_process == NULL || ctx->hw.buf_write == NULL ||
	    wr->hw_fw_handle == 0u || wr->indirect_iova == 0u || wr->cmd0_buf_hdl <= 0) {
		return false;
	}
	struct csl_dev_slot *dev = find_dev_locked(ctx, wr->hDevice);
	if (dev == NULL || dev->hw_core_id != core_id || dev->hw_fw_handle != wr->hw_fw_handle) {
		return false;
	}
	struct csl_buf_slot *cmd0 = find_buf_locked(ctx, wr->cmd0_buf_hdl);
	if (cmd0 == NULL || !cmd0->hw_backed || cmd0->cpu_va == NULL ||
	    (uint64_t)wr->cmd0_offset > cmd0->size ||
	    (uint64_t)wr->cmd0_length > cmd0->size - (uint64_t)wr->cmd0_offset ||
	    cmd0->iova + wr->cmd0_offset != wr->indirect_iova) {
		return false;
	}
	for (uint32_t i = 0u; i < wr->dep_cnt; i++) {
		if (find_buf_locked(ctx, wr->dep_hdls[i]) == NULL) {
			return false;
		}
	}
	for (uint32_t i = 0u; i < wr->sync_cnt; i++) {
		struct csl_buf_slot *sb = find_buf_locked(ctx, wr->sync_hdls[i]);
		if (sb == NULL || !sb->hw_backed || sb->hw_owned || sb->cpu_va == NULL || sb->size == 0u) {
			return false;
		}
	}
	if (out_dev != NULL) {
		*out_dev = dev;
	}
	if (out_cmd0 != NULL) {
		*out_cmd0 = cmd0;
	}
	return true;
}

static void
add_unique_hdl(int32_t *arr, uint32_t *cnt, int32_t hdl)
{
	if (arr == NULL || cnt == NULL || hdl <= 0) {
		return;
	}
	for (uint32_t i = 0u; i < *cnt; i++) {
		if (arr[i] == hdl) {
			return;
		}
	}
	if (*cnt < CAM3AD_CSL_MAX_BUFFERS) {
		arr[(*cnt)++] = hdl;
	}
}

static bool
alloc_virtual_iova_locked(cam3ad_csl_shim_ctx_t *ctx, uint32_t region,
    uint64_t size, uint32_t *out_iova)
{
	if (region >= CAM3AD_CSL_REGION_COUNT || size == 0u || out_iova == NULL) {
		return false;
	}
	uint64_t span = align_up_u64(size, CAM3AD_CSL_IOVA_ALIGN);
	if (span == 0u || span > (uint64_t)(k_region_end[region] - k_region_base[region])) {
		return false;
	}
	uint64_t cur = align_up_u64(ctx->iova_cursor[region], CAM3AD_CSL_IOVA_ALIGN);
	if (cur < k_region_base[region] || cur + span > k_region_end[region]) {
		return false;
	}
	*out_iova = (uint32_t)cur;
	ctx->iova_cursor[region] = (uint32_t)(cur + span);
	return true;
}

/* Scan a CDM uint32_t command buffer stream to count commands, DMI entries, and register writes. */
static void
scan_cdm_stream(const uint8_t *bytes, uint32_t length, cam3ad_csl_cmd_rec_t *rec)
{
	if (bytes == NULL || rec == NULL || length < 4u) {
		return;
	}
	uint32_t nwords = length / 4u;
	uint32_t idx = 0u;
	while (idx < nwords) {
		uint32_t hdr = 0u;
		memcpy(&hdr, bytes + (size_t)idx * 4u, sizeof(hdr));
		uint32_t op = (hdr >> 24) & 0xffu;
		uint32_t step = 0u;

		switch (op) {
		case CAM3AD_CSL_CDM_CMD_DMI:
		case CAM3AD_CSL_CDM_CMD_DMI32:
		case CAM3AD_CSL_CDM_CMD_DMI64:
			step = 3u;
			if (idx + step <= nwords) {
				rec->cdm_dmi_count++;
			}
			break;
		case CAM3AD_CSL_CDM_CMD_REG_CONT: {
			uint32_t cnt = hdr & 0xffffu;
			step = 2u + cnt;
			if (idx + step <= nwords) {
				rec->cdm_reg_writes += cnt;
			}
			break;
		}
		case CAM3AD_CSL_CDM_CMD_REG_RANDOM: {
			uint32_t cnt = hdr & 0xffffu;
			step = 1u + 2u * cnt;
			if (idx + step <= nwords) {
				rec->cdm_reg_writes += cnt;
			}
			break;
		}
		case CAM3AD_CSL_CDM_CMD_BUFF_INDIRECT:
			step = 2u;
			if (idx + step <= nwords) {
				rec->cdm_indirect_count++;
			}
			break;
		case CAM3AD_CSL_CDM_CMD_CHANGE_BASE:
		case CAM3AD_CSL_CDM_CMD_PERF_CTRL:
			step = 1u;
			break;
		case CAM3AD_CSL_CDM_CMD_GEN_IRQ:
			step = 2u;
			break;
		case CAM3AD_CSL_CDM_CMD_WAIT_EVENT:
			step = 3u;
			break;
		default:
			/* Non-CDM payload (e.g., HFI CONFIG_IO blob or zero padding): stop cleanly. */
			return;
		}
		if (step == 0u || idx + step > nwords) {
			return;
		}
		rec->cdm_cmd_count++;
		idx += step;
	}
}

/*
 * Strict whole-buffer Titan 980 CDM opcode validator used for indirect CDM sub-streams
 * discovered via cam_patch_desc -> CDMProgramArray / StripingOutput ((byte_len - 1) << 12).
 * Returns true iff [bytes, bytes + length) parses cleanly to the exact byte end with >= 1
 * meaningful CDM command (REG_CONT / REG_RANDOM / DMI / BUFF_INDIRECT), rejecting non-CDM
 * binary structs (StripingOutput / IQSetting / DMI LUT payloads) with 0 false positives.
 */
static bool
validate_exact_cdm_stream(const uint8_t *bytes, uint32_t length,
    uint32_t *out_cmds, uint32_t *out_dmis, uint32_t *out_indirects, uint32_t *out_regs)
{
	if (bytes == NULL || length < 4u || (length & 3u) != 0u) {
		return false;
	}
	uint32_t nwords = length / 4u;
	uint32_t idx = 0u;
	uint32_t cmds = 0u;
	uint32_t dmis = 0u;
	uint32_t indirects = 0u;
	uint32_t regs = 0u;

	while (idx < nwords) {
		uint32_t hdr = 0u;
		memcpy(&hdr, bytes + (size_t)idx * 4u, sizeof(hdr));
		uint32_t op = (hdr >> 24) & 0xffu;
		uint32_t step = 0u;

		switch (op) {
		case CAM3AD_CSL_CDM_CMD_DMI:
		case CAM3AD_CSL_CDM_CMD_DMI32:
		case CAM3AD_CSL_CDM_CMD_DMI64:
			step = 3u;
			dmis++;
			break;
		case CAM3AD_CSL_CDM_CMD_REG_CONT: {
			uint32_t cnt = hdr & 0xffffu;
			if (cnt == 0u) {
				return false;
			}
			step = 2u + cnt;
			regs += cnt;
			break;
		}
		case CAM3AD_CSL_CDM_CMD_REG_RANDOM: {
			uint32_t cnt = hdr & 0xffffu;
			if (cnt == 0u) {
				return false;
			}
			step = 1u + 2u * cnt;
			regs += cnt;
			break;
		}
		case CAM3AD_CSL_CDM_CMD_BUFF_INDIRECT:
			step = 2u;
			indirects++;
			break;
		case CAM3AD_CSL_CDM_CMD_CHANGE_BASE:
		case CAM3AD_CSL_CDM_CMD_PERF_CTRL:
			step = 1u;
			break;
		case CAM3AD_CSL_CDM_CMD_GEN_IRQ:
			step = 2u;
			break;
		case CAM3AD_CSL_CDM_CMD_WAIT_EVENT:
			step = 3u;
			break;
		default:
			return false;
		}
		if (step == 0u || idx + step > nwords) {
			return false;
		}
		cmds++;
		idx += step;
	}
	if (idx != nwords || cmds == 0u || (regs == 0u && dmis == 0u && indirects == 0u)) {
		return false;
	}
	if (out_cmds != NULL)      *out_cmds = cmds;
	if (out_dmis != NULL)      *out_dmis = dmis;
	if (out_indirects != NULL) *out_indirects = indirects;
	if (out_regs != NULL)      *out_regs = regs;
	return true;
}

/*
 * Phase 3c helper: Deep-copy every DMI / DMI32 / DMI64 LUT payload referenced inside a
 * validated indirect CDM sub-stream so m2_cdm_manifest.json can export byte-exact LUT sidecars
 * ("dmi_luts": [{"cmd_byte_off": ..., "file": ...}]) for verify_m4_cdm_parity.py.
 */
static bool
capture_substream_dmi_luts_locked(cam3ad_csl_shim_ctx_t *ctx,
    const cam3ad_csl_reloc_rec_t *relocs, uint32_t num_relocs,
    cam3ad_csl_cdm_substream_t *st)
{
	if (ctx == NULL || st == NULL || st->data_copy == NULL || st->cdm_dmi_count == 0u) {
		return true;
	}
	uint32_t max_luts = st->cdm_dmi_count;
	if (max_luts > CAM3AD_CSL_MAX_STREAM_DMI_LUTS) {
		max_luts = CAM3AD_CSL_MAX_STREAM_DMI_LUTS;
	}
	cam3ad_csl_dmi_lut_t *luts = (cam3ad_csl_dmi_lut_t *)calloc(max_luts, sizeof(*luts));
	if (luts == NULL) {
		return false;
	}
	uint32_t out_cnt = 0u;
	uint32_t nwords = st->length / 4u;
	uint32_t idx = 0u;

	while (idx < nwords) {
		uint32_t hdr = 0u;
		memcpy(&hdr, st->data_copy + (size_t)idx * 4u, sizeof(hdr));
		uint32_t op = (hdr >> 24) & 0xffu;
		uint32_t step = 0u;

		switch (op) {
		case CAM3AD_CSL_CDM_CMD_DMI:
		case CAM3AD_CSL_CDM_CMD_DMI32:
		case CAM3AD_CSL_CDM_CMD_DMI64:
			step = 3u;
			if (idx + 3u <= nwords && out_cnt < max_luts) {
				uint32_t data_iova = 0u, dmi_word2 = 0u;
				memcpy(&data_iova, st->data_copy + (size_t)(idx + 1u) * 4u, sizeof(data_iova));
				memcpy(&dmi_word2, st->data_copy + (size_t)(idx + 2u) * 4u, sizeof(dmi_word2));
				uint32_t cmd_byte_off = idx * 4u;
				uint32_t lut_len = (hdr & 0xffffu) + 1u;

				struct csl_buf_slot *lut_slot = NULL;
				uint32_t lut_off = 0u;
				uint32_t target_dst_off = st->src_offset + cmd_byte_off + 4u;
				for (uint32_t r = 0u; r < num_relocs; r++) {
					if (relocs[r].dst_buf_hdl == st->src_buf_hdl &&
					    relocs[r].dst_offset == target_dst_off) {
						lut_slot = find_buf_locked(ctx, relocs[r].src_buf_hdl);
						lut_off = relocs[r].src_offset;
						break;
					}
				}
				if (lut_slot == NULL && data_iova != 0u) {
					lut_slot = find_buf_by_iova_locked(ctx, data_iova, &lut_off);
				}
				if (lut_slot != NULL && lut_slot->cpu_va != NULL &&
				    (uint64_t)lut_off + (uint64_t)lut_len <= lut_slot->size) {
					uint8_t *copy = (uint8_t *)malloc(lut_len);
					if (copy == NULL) {
						for (uint32_t k = 0u; k < out_cnt; k++) {
							free(luts[k].data_copy);
						}
						free(luts);
						return false;
					}
					memcpy(copy, (const uint8_t *)lut_slot->cpu_va + lut_off, lut_len);
					luts[out_cnt].cmd_byte_off = cmd_byte_off;
					luts[out_cnt].dmi_sel      = (dmi_word2 >> 24) & 0xffu;
					luts[out_cnt].dmi_addr     = dmi_word2 & 0x00ffffffu;
					luts[out_cnt].data_iova    = data_iova;
					luts[out_cnt].length       = lut_len;
					luts[out_cnt].data_copy    = copy;
					out_cnt++;
				}
			}
			break;
		case CAM3AD_CSL_CDM_CMD_REG_CONT:
			step = 2u + (hdr & 0xffffu);
			break;
		case CAM3AD_CSL_CDM_CMD_REG_RANDOM:
			step = 1u + 2u * (hdr & 0xffffu);
			break;
		case CAM3AD_CSL_CDM_CMD_BUFF_INDIRECT:
		case CAM3AD_CSL_CDM_CMD_GEN_IRQ:
			step = 2u;
			break;
		case CAM3AD_CSL_CDM_CMD_CHANGE_BASE:
		case CAM3AD_CSL_CDM_CMD_PERF_CTRL:
			step = 1u;
			break;
		case CAM3AD_CSL_CDM_CMD_WAIT_EVENT:
			step = 3u;
			break;
		default:
			step = nwords - idx;
			break;
		}
		if (step == 0u || idx + step > nwords) {
			break;
		}
		idx += step;
	}

	if (out_cnt == 0u) {
		free(luts);
		return true;
	}
	st->dmi_luts = luts;
	st->num_dmi_luts = out_cnt;
	return true;
}

/* ---- Lifecycle API ---- */
cam3ad_csl_shim_ctx_t *
cam3ad_csl_shim_create(void)
{
	cam3ad_csl_shim_ctx_t *ctx = calloc(1, sizeof(*ctx));
	if (ctx == NULL) {
		return NULL;
	}
	if (pthread_mutex_init(&ctx->lock, NULL) != 0) {
		free(ctx);
		return NULL;
	}
	ctx->next_dev_hdl = 0x100;
	ctx->next_buf_hdl = 0x1000;
	ctx->next_fd = 1000;
	ctx->next_fence = 0x2000;
	ctx->capture_payloads = true;
	for (uint32_t r = 0; r < CAM3AD_CSL_REGION_COUNT; r++) {
		ctx->iova_cursor[r] = k_region_base[r];
	}
	return ctx;
}

void
cam3ad_csl_shim_destroy(cam3ad_csl_shim_ctx_t *ctx)
{
	if (ctx == NULL) {
		return;
	}
	if (g_active_csl_ctx == ctx) {
		g_active_csl_ctx = NULL;
	}
	pthread_mutex_lock(&ctx->lock);
	invalidate_warm_replay_all_locked(ctx);
	for (uint32_t i = 0; i < CAM3AD_CSL_MAX_CAPTURES; i++) {
		free_captured_pkt_locked(&ctx->caps[i]);
	}
	ctx->cap_head = 0u;
	ctx->cap_count = 0u;
	/* Strict teardown order: destroy any remaining ICP FW handles BEFORE freeing SMMU DMA buffers. */
	if (ctx->has_hw_backend && ctx->hw.release_hw != NULL) {
		for (uint32_t i = 0u; i < CAM3AD_CSL_MAX_DEVICES; i++) {
			if (ctx->devs[i].used && ctx->devs[i].hw_fw_handle != 0u) {
				(void)ctx->hw.release_hw(ctx->hw.user_ctx,
				    ctx->devs[i].hw_core_id, ctx->devs[i].hw_fw_handle);
				ctx->devs[i].hw_fw_handle = 0u;
			}
			ctx->devs[i].used = false;
		}
	}
	for (uint32_t i = 0; i < CAM3AD_CSL_MAX_BUFFERS; i++) {
		if (ctx->bufs[i].used) {
			if (ctx->bufs[i].hw_backed && ctx->has_hw_backend && ctx->hw.free_buf != NULL) {
				(void)ctx->hw.free_buf(ctx->hw.user_ctx, ctx->bufs[i].hw_buf_id);
				ctx->bufs[i].hw_backed = false;
				ctx->bufs[i].hw_buf_id = 0u;
			}
			if (ctx->bufs[i].owns_mem && ctx->bufs[i].cpu_va != NULL) {
				if (ctx->bufs[i].is_mmap) {
					(void)munmap(ctx->bufs[i].cpu_va, (size_t)ctx->bufs[i].size);
				} else {
					free(ctx->bufs[i].cpu_va);
				}
			}
		}
		ctx->bufs[i].used = false;
		ctx->bufs[i].owns_mem = false;
		ctx->bufs[i].is_mmap = false;
		ctx->bufs[i].cpu_va = NULL;
	}
	pthread_mutex_unlock(&ctx->lock);
	pthread_mutex_destroy(&ctx->lock);
	free(ctx);
}

int
cam3ad_csl_shim_set_hw_backend(cam3ad_csl_shim_ctx_t *ctx,
    const cam3ad_csl_hw_backend_t *backend_or_null)
{
	if (ctx == NULL) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	invalidate_warm_replay_all_locked(ctx);
	if (backend_or_null == NULL) {
		memset(&ctx->hw, 0, sizeof(ctx->hw));
		ctx->has_hw_backend = false;
	} else {
		if (backend_or_null->alloc_buf == NULL || backend_or_null->free_buf == NULL ||
		    backend_or_null->buf_write == NULL || backend_or_null->buf_read == NULL) {
			pthread_mutex_unlock(&ctx->lock);
			return CAM3AD_CSL_EINVALIDARG;
		}
		ctx->hw = *backend_or_null;
		ctx->has_hw_backend = true;
	}
	pthread_mutex_unlock(&ctx->lock);
	return CAM3AD_CSL_SUCCESS;
}

void
cam3ad_csl_shim_set_default_core(cam3ad_csl_shim_ctx_t *ctx, uint32_t core_id)
{
	if (ctx == NULL || core_id >= CAM3AD_CSL_CORE_COUNT) {
		return;
	}
	pthread_mutex_lock(&ctx->lock);
	ctx->default_core = core_id;
	pthread_mutex_unlock(&ctx->lock);
}

void
cam3ad_csl_shim_set_ipe_scratch_fallback(cam3ad_csl_shim_ctx_t *ctx, uint32_t bytes)
{
	if (ctx == NULL) {
		return;
	}
	pthread_mutex_lock(&ctx->lock);
	ctx->ipe_scratch_fallback = bytes;
	pthread_mutex_unlock(&ctx->lock);
}

int
cam3ad_csl_shim_mark_buf_hw_owned(cam3ad_csl_shim_ctx_t *ctx, int32_t hBuffer, bool hw_owned)
{
	if (ctx == NULL || hBuffer <= 0) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_buf_slot *slot = find_buf_locked(ctx, hBuffer);
	if (slot == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	slot->hw_owned = hw_owned;
	pthread_mutex_unlock(&ctx->lock);
	return CAM3AD_CSL_SUCCESS;
}

int
cam3ad_csl_shim_sync_buf_to_hw(cam3ad_csl_shim_ctx_t *ctx, int32_t hBuffer,
    uint32_t offset, uint32_t len)
{
	if (ctx == NULL || hBuffer <= 0) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_buf_slot *slot = find_buf_locked(ctx, hBuffer);
	if (slot == NULL || slot->cpu_va == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	uint32_t xfer = (len == 0u) ? (uint32_t)(slot->size - offset) : len;
	if (offset > slot->size || (uint64_t)xfer > slot->size - (uint64_t)offset) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	if (!ctx->has_hw_backend || !slot->hw_backed || xfer == 0u) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_SUCCESS;
	}
	int rc = ctx->hw.buf_write(ctx->hw.user_ctx, slot->hw_buf_id, offset,
	    (const uint8_t *)slot->cpu_va + offset, xfer);
	pthread_mutex_unlock(&ctx->lock);
	return (rc == 0) ? CAM3AD_CSL_SUCCESS : CAM3AD_CSL_EFAILED;
}

int
cam3ad_csl_shim_sync_buf_from_hw(cam3ad_csl_shim_ctx_t *ctx, int32_t hBuffer,
    uint32_t offset, uint32_t len)
{
	if (ctx == NULL || hBuffer <= 0) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_buf_slot *slot = find_buf_locked(ctx, hBuffer);
	if (slot == NULL || slot->cpu_va == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	uint32_t xfer = (len == 0u) ? (uint32_t)(slot->size - offset) : len;
	if (offset > slot->size || (uint64_t)xfer > slot->size - (uint64_t)offset) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	if (!ctx->has_hw_backend || !slot->hw_backed || xfer == 0u) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_SUCCESS;
	}
	int rc = ctx->hw.buf_read(ctx->hw.user_ctx, slot->hw_buf_id, offset,
	    (uint8_t *)slot->cpu_va + offset, xfer);
	pthread_mutex_unlock(&ctx->lock);
	return (rc == 0) ? CAM3AD_CSL_SUCCESS : CAM3AD_CSL_EFAILED;
}

int
cam3ad_csl_shim_write_buf_hw(cam3ad_csl_shim_ctx_t *ctx, int32_t hBuffer,
    uint32_t offset, const void *src, uint32_t len)
{
	if (ctx == NULL || hBuffer <= 0 || src == NULL || len == 0u) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_buf_slot *slot = find_buf_locked(ctx, hBuffer);
	if (slot == NULL || offset > slot->size || (uint64_t)len > slot->size - (uint64_t)offset) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	if (ctx->has_hw_backend && slot->hw_backed) {
		/* Write straight into kernel SMMU DMA without faulting demand-paged CPU shadow pages! */
		int rc = ctx->hw.buf_write(ctx->hw.user_ctx, slot->hw_buf_id, offset, src, len);
		pthread_mutex_unlock(&ctx->lock);
		return (rc == 0) ? CAM3AD_CSL_SUCCESS : CAM3AD_CSL_EFAILED;
	}
	if (slot->cpu_va == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	memcpy((uint8_t *)slot->cpu_va + offset, src, len);
	pthread_mutex_unlock(&ctx->lock);
	return CAM3AD_CSL_SUCCESS;
}

int
cam3ad_csl_shim_read_buf_hw(cam3ad_csl_shim_ctx_t *ctx, int32_t hBuffer,
    uint32_t offset, void *dst, uint32_t len)
{
	if (ctx == NULL || hBuffer <= 0 || dst == NULL || len == 0u) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_buf_slot *slot = find_buf_locked(ctx, hBuffer);
	if (slot == NULL || offset > slot->size || (uint64_t)len > slot->size - (uint64_t)offset) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	if (ctx->has_hw_backend && slot->hw_backed) {
		/* Read straight out of kernel SMMU DMA without faulting demand-paged CPU shadow pages! */
		int rc = ctx->hw.buf_read(ctx->hw.user_ctx, slot->hw_buf_id, offset, dst, len);
		pthread_mutex_unlock(&ctx->lock);
		return (rc == 0) ? CAM3AD_CSL_SUCCESS : CAM3AD_CSL_EFAILED;
	}
	if (slot->cpu_va == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	memcpy(dst, (const uint8_t *)slot->cpu_va + offset, len);
	pthread_mutex_unlock(&ctx->lock);
	return CAM3AD_CSL_SUCCESS;
}

uint32_t
cam3ad_csl_shim_live_buf_count(cam3ad_csl_shim_ctx_t *ctx)
{
	if (ctx == NULL) {
		return 0u;
	}
	pthread_mutex_lock(&ctx->lock);
	uint32_t cnt = 0u;
	for (uint32_t i = 0u; i < CAM3AD_CSL_MAX_BUFFERS; i++) {
		if (ctx->bufs[i].used) {
			cnt++;
		}
	}
	pthread_mutex_unlock(&ctx->lock);
	return cnt;
}

uint32_t
cam3ad_csl_shim_live_dev_count(cam3ad_csl_shim_ctx_t *ctx)
{
	if (ctx == NULL) {
		return 0u;
	}
	pthread_mutex_lock(&ctx->lock);
	uint32_t cnt = 0u;
	for (uint32_t i = 0u; i < CAM3AD_CSL_MAX_DEVICES; i++) {
		if (ctx->devs[i].used) {
			cnt++;
		}
	}
	pthread_mutex_unlock(&ctx->lock);
	return cnt;
}

bool
cam3ad_csl_shim_get_hw_stats(cam3ad_csl_shim_ctx_t *ctx, uint32_t core_id,
    cam3ad_csl_hw_exec_stats_t *out_stats)
{
	if (ctx == NULL || core_id >= CAM3AD_CSL_CORE_COUNT || out_stats == NULL) {
		return false;
	}
	pthread_mutex_lock(&ctx->lock);
	*out_stats = ctx->hw_stats[core_id];
	pthread_mutex_unlock(&ctx->lock);
	return true;
}

void
cam3ad_csl_shim_reset_hw_stats(cam3ad_csl_shim_ctx_t *ctx)
{
	if (ctx == NULL) {
		return;
	}
	pthread_mutex_lock(&ctx->lock);
	memset(ctx->hw_stats, 0, sizeof(ctx->hw_stats));
	ctx->hw_stats[CAM3AD_CSL_CORE_ICP0_IPE].core_id = CAM3AD_CSL_CORE_ICP0_IPE;
	ctx->hw_stats[CAM3AD_CSL_CORE_ICP1_OFE].core_id = CAM3AD_CSL_CORE_ICP1_OFE;
	pthread_mutex_unlock(&ctx->lock);
}

bool
cam3ad_csl_shim_has_warm_replay(cam3ad_csl_shim_ctx_t *ctx, uint32_t core_id)
{
	if (ctx == NULL || core_id >= CAM3AD_CSL_CORE_COUNT) {
		return false;
	}
	pthread_mutex_lock(&ctx->lock);
	bool ok = validate_warm_replay_locked(ctx, core_id, NULL, NULL);
	pthread_mutex_unlock(&ctx->lock);
	return ok;
}

void
cam3ad_csl_shim_invalidate_warm_replay(cam3ad_csl_shim_ctx_t *ctx, uint32_t core_id)
{
	if (ctx == NULL || core_id >= CAM3AD_CSL_CORE_COUNT) {
		return;
	}
	pthread_mutex_lock(&ctx->lock);
	invalidate_warm_replay_core_locked(ctx, core_id);
	pthread_mutex_unlock(&ctx->lock);
}

int
cam3ad_csl_shim_replay_ofe_warm(cam3ad_csl_shim_ctx_t *ctx, uint32_t core_id,
    uint64_t request_id, bool clear_reconfig_flag)
{
	if (ctx == NULL || core_id >= CAM3AD_CSL_CORE_COUNT) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	const uint64_t t_submit_enter = csl_mono_us();

	pthread_mutex_lock(&ctx->lock);
	struct csl_dev_slot *dev = NULL;
	struct csl_buf_slot *cmd0 = NULL;
	if (!validate_warm_replay_locked(ctx, core_id, &dev, &cmd0)) {
		invalidate_warm_replay_core_locked(ctx, core_id);
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDSTATE;
	}
	struct csl_warm_replay_desc *wr = &ctx->warm_replay[core_id];

	/* Patch ONLY the two binary-verified per-frame header dwords inside Titan 980 OfeFrameProcess
	 * (libcamxofehwl.so @ 0x75ed8..0x75f38): +0x3426c requestId (u32) & +0x34280 reconfigFlags=0.
	 * NEVER touch +0x34284..+0x3e49f (preserves valid ReconfigIOData & +0x3e46c nested CDM descs). */
	if (wr->cmd0_length == CAM3AD_OFE_FRAME_PROC_CMD0_BYTES &&
	    (uint64_t)wr->cmd0_offset + CAM3AD_OFE_FRAME_PROC_RECONFIG_OFF + 4u <= cmd0->size) {
		uint8_t *cmd0_base = (uint8_t *)cmd0->cpu_va + wr->cmd0_offset;
		uint32_t req32 = (uint32_t)request_id;
		memcpy(cmd0_base + CAM3AD_OFE_FRAME_PROC_REQID_OFF, &req32, sizeof(req32));
		if (clear_reconfig_flag) {
			uint32_t zero_rcfg = 0u;
			memcpy(cmd0_base + CAM3AD_OFE_FRAME_PROC_RECONFIG_OFF,
			    &zero_rcfg, sizeof(zero_rcfg));
		}
	}

	ctx->hw_stats[core_id].submit_enter_us = t_submit_enter;
	int hw_rc = CAM3AD_CSL_SUCCESS;
	const uint64_t t_sync0 = csl_mono_us();
	for (uint32_t k = 0u; k < wr->sync_cnt; k++) {
		struct csl_buf_slot *sb = find_buf_locked(ctx, wr->sync_hdls[k]);
		if (sb == NULL || !sb->hw_backed || sb->hw_owned ||
		    sb->cpu_va == NULL || sb->size == 0u) {
			hw_rc = CAM3AD_CSL_EINVALIDSTATE;
			break;
		}
		int wrc = ctx->hw.buf_write(ctx->hw.user_ctx, sb->hw_buf_id, 0u,
		    sb->cpu_va, (uint32_t)sb->size);
		if (wrc != 0) {
			hw_rc = CAM3AD_CSL_EFAILED;
			break;
		}
		ctx->hw_stats[core_id].bufs_synced++;
		ctx->hw_stats[core_id].bytes_synced += sb->size;
	}
	const uint64_t t_sync1 = csl_mono_us();
	if (t_sync1 >= t_sync0) {
		ctx->hw_stats[core_id].sync_us += (uint32_t)(t_sync1 - t_sync0);
	}

	if (hw_rc == CAM3AD_CSL_SUCCESS) {
		uint32_t err_type = 0u, rtt_us = 0u, smmu_fsr = 0u, pfault_info = 0u;
		const uint64_t t_fp0 = csl_mono_us();
		int frc = ctx->hw.frame_process(ctx->hw.user_ctx, core_id,
		    dev->hw_fw_handle, wr->indirect_iova, request_id,
		    &err_type, &rtt_us, &smmu_fsr, &pfault_info);
		const uint64_t t_fp1 = csl_mono_us();
		ctx->hw_stats[core_id].core_id = core_id;
		ctx->hw_stats[core_id].fw_handle = dev->hw_fw_handle;
		ctx->hw_stats[core_id].frm_rtt_us = rtt_us;
		ctx->hw_stats[core_id].ioctl_wall_us =
		    (t_fp1 >= t_fp0) ? (uint32_t)(t_fp1 - t_fp0) : 0u;
		ctx->hw_stats[core_id].frm_err_type = err_type;
		ctx->hw_stats[core_id].frm_smmu_fsr = smmu_fsr;
		ctx->hw_stats[core_id].frm_pfault_info = pfault_info;
		ctx->hw_stats[core_id].frames_submitted++;
		if (frc != 0 || err_type != 0u ||
		    (smmu_fsr & CAM3AD_CSL_SMMU_FAULT_MASK) != 0u ||
		    pfault_info != 0u) {
			hw_rc = CAM3AD_CSL_EFAILED;
		}
	}
	ctx->hw_stats[core_id].submit_exit_us = csl_mono_us();
	if (hw_rc != CAM3AD_CSL_SUCCESS) {
		invalidate_warm_replay_core_locked(ctx, core_id);
	} else {
		ctx->total_submits++;
	}
	pthread_mutex_unlock(&ctx->lock);
	return hw_rc;
}

void
cam3ad_csl_shim_set_active(cam3ad_csl_shim_ctx_t *ctx)
{
	g_active_csl_ctx = ctx;
}

cam3ad_csl_shim_ctx_t *
cam3ad_csl_shim_get_active(void)
{
	return g_active_csl_ctx;
}

void
cam3ad_csl_shim_set_submit_cb(cam3ad_csl_shim_ctx_t *ctx, cam3ad_csl_submit_cb_t cb, void *user)
{
	if (ctx == NULL) {
		return;
	}
	pthread_mutex_lock(&ctx->lock);
	ctx->submit_cb = cb;
	ctx->submit_cb_user = user;
	pthread_mutex_unlock(&ctx->lock);
}

void
cam3ad_csl_shim_clear_captures(cam3ad_csl_shim_ctx_t *ctx)
{
	if (ctx == NULL) {
		return;
	}
	pthread_mutex_lock(&ctx->lock);
	for (uint32_t i = 0; i < CAM3AD_CSL_MAX_CAPTURES; i++) {
		free_captured_pkt_locked(&ctx->caps[i]);
	}
	ctx->cap_head = 0u;
	ctx->cap_count = 0u;
	pthread_mutex_unlock(&ctx->lock);
}

void
cam3ad_csl_shim_set_capture_payloads(cam3ad_csl_shim_ctx_t *ctx, bool enabled)
{
	if (ctx == NULL) {
		return;
	}
	pthread_mutex_lock(&ctx->lock);
	ctx->capture_payloads = enabled;
	pthread_mutex_unlock(&ctx->lock);
}

int
cam3ad_csl_shim_register_external_buf(cam3ad_csl_shim_ctx_t *ctx, const char *name,
    void *cpu_va, uint32_t iova, uint64_t size, uint32_t region, uint32_t flags,
    cam3ad_csl_buffer_info_t *out_info)
{
	if (ctx == NULL || cpu_va == NULL || size == 0u || region >= CAM3AD_CSL_REGION_COUNT ||
	    out_info == NULL) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_buf_slot *slot = NULL;
	for (uint32_t i = 0; i < CAM3AD_CSL_MAX_BUFFERS; i++) {
		if (!ctx->bufs[i].used) {
			slot = &ctx->bufs[i];
			break;
		}
	}
	if (slot == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_ENOMEMORY;
	}
	memset(slot, 0, sizeof(*slot));
	slot->used = true;
	slot->owns_mem = false;
	slot->hBuffer = ctx->next_buf_hdl++;
	slot->fd = ctx->next_fd++;
	slot->cpu_va = cpu_va;
	slot->iova = iova;
	slot->region = region;
	slot->size = size;
	slot->flags = flags;
	if (name != NULL) {
		snprintf(slot->name, sizeof(slot->name), "%s", name);
	}

	memset(out_info, 0, sizeof(*out_info));
	out_info->hBuffer = slot->hBuffer;
	out_info->pVirtualAddr = slot->cpu_va;
	out_info->offset = 0u;
	out_info->fd = slot->fd;
	out_info->size = slot->size;
	out_info->flags = slot->flags;
	pthread_mutex_unlock(&ctx->lock);
	return CAM3AD_CSL_SUCCESS;
}

bool
cam3ad_csl_shim_lookup_iova(cam3ad_csl_shim_ctx_t *ctx, int32_t hBuffer,
    uint32_t *out_iova, uint32_t *out_region, uint64_t *out_size)
{
	if (ctx == NULL || hBuffer <= 0) {
		return false;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_buf_slot *slot = find_buf_locked(ctx, hBuffer);
	bool found = (slot != NULL);
	if (found) {
		if (out_iova != NULL)   *out_iova = slot->iova;
		if (out_region != NULL) *out_region = slot->region;
		if (out_size != NULL)   *out_size = slot->size;
	}
	pthread_mutex_unlock(&ctx->lock);
	return found;
}

uint32_t
cam3ad_csl_shim_capture_count(cam3ad_csl_shim_ctx_t *ctx)
{
	if (ctx == NULL) {
		return 0u;
	}
	pthread_mutex_lock(&ctx->lock);
	uint32_t n = ctx->cap_count;
	pthread_mutex_unlock(&ctx->lock);
	return n;
}

const cam3ad_csl_shim_pkt_t *
cam3ad_csl_shim_get_capture(cam3ad_csl_shim_ctx_t *ctx, uint32_t idx)
{
	if (ctx == NULL) {
		return NULL;
	}
	pthread_mutex_lock(&ctx->lock);
	const cam3ad_csl_shim_pkt_t *ret = NULL;
	if (idx < ctx->cap_count) {
		uint32_t slot = (ctx->cap_head + idx) % CAM3AD_CSL_MAX_CAPTURES;
		ret = &ctx->caps[slot];
	}
	pthread_mutex_unlock(&ctx->lock);
	return ret;
}

uint64_t
cam3ad_csl_shim_total_submits(cam3ad_csl_shim_ctx_t *ctx)
{
	if (ctx == NULL) {
		return 0u;
	}
	pthread_mutex_lock(&ctx->lock);
	uint64_t n = ctx->total_submits;
	pthread_mutex_unlock(&ctx->lock);
	return n;
}

bool
cam3ad_csl_build_spectra_plan(const cam3ad_csl_shim_pkt_t *pkt,
    cam3ad_csl_spectra_plan_t *out_plan)
{
	if (pkt == NULL || out_plan == NULL) {
		return false;
	}
	memset(out_plan, 0, sizeof(*out_plan));
	out_plan->core_id = (pkt->dev_kind == CAM3AD_CSL_DEV_OFE)
	    ? CAM3AD_CSL_CORE_ICP1_OFE
	    : CAM3AD_CSL_CORE_ICP0_IPE;
	out_plan->request_id = pkt->request_id;
	out_plan->total_relocs = pkt->num_relocs;
	out_plan->total_io_cfgs = pkt->num_ios;

	/* Exact opcode classification (NEVER mask pkt->op_code & 0xffu!):
	 * Stock Qualcomm ICP FRAME_PROCESS packets use CAM_ICP_OPCODE_IPE_UPDATE (0x10000000) and
	 * CAM_ICP_OPCODE_OFE_UPDATE (0x10000004); masking low byte misclassified 0x10000000 as
	 * CAM3AD_PKT_OPCODE_INIT_DEV (0x00), falsely flagging real IPE frame packets is_config_io=true! */
	out_plan->is_config_io = (pkt->op_code == CAM3AD_PKT_OPCODE_INIT_DEV ||
	    pkt->op_code == CAM3AD_PKT_OPCODE_CONFIG_DEV ||
	    pkt->op_code == CAM3AD_PKT_OPCODE_OFE_CONFIG ||
	    pkt->op_code == CAM3AD_PKT_OPCODE_IPE_CONFIG);

	for (uint32_t i = 0; i < pkt->num_cmds; i++) {
		out_plan->total_cdm_cmds += pkt->cmds[i].cdm_cmd_count;
		out_plan->total_dmi_tables += pkt->cmds[i].cdm_dmi_count;
		out_plan->total_reg_writes += pkt->cmds[i].cdm_reg_writes;
	}
	for (uint32_t i = 0; i < pkt->num_cdm_streams; i++) {
		out_plan->total_cdm_cmds += pkt->cdm_streams[i].cdm_cmd_count;
		out_plan->total_dmi_tables += pkt->cdm_streams[i].cdm_dmi_count;
		out_plan->total_reg_writes += pkt->cdm_streams[i].cdm_reg_writes;
	}

	uint32_t primary_idx = (pkt->kmd_cmd_buf_index < pkt->num_cmds) ? pkt->kmd_cmd_buf_index : 0u;
	if (pkt->num_cmds > 0u && pkt->cmds != NULL) {
		const cam3ad_csl_cmd_rec_t *c = &pkt->cmds[primary_idx];
		uint32_t base_iova = c->buf_iova + c->offset;
		if (pkt->kmd_cmd_buf_index < pkt->num_cmds &&
		    pkt->kmd_cmd_buf_offset <= c->length) {
			base_iova += pkt->kmd_cmd_buf_offset;
		}
		if (out_plan->is_config_io) {
			out_plan->config_iova = base_iova;
			out_plan->config_size = c->length;
		} else {
			out_plan->indirect_iova = base_iova;
		}
	}
	return (pkt->num_cmds > 0u);
}

/* ---- 13 Binary-Verified CSL* Interception Entry Points ---- */
int
cam3ad_csl_acquire_device(int32_t hSession, int32_t *phDevice, int32_t devIndex,
    void *pResource, size_t numResources, void *pAttr, size_t numAttrs, const char *pName)
{
	(void)pAttr;
	(void)numAttrs;

	cam3ad_csl_shim_ctx_t *ctx = g_active_csl_ctx;
	if (ctx == NULL || phDevice == NULL) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_dev_slot *slot = NULL;
	for (uint32_t i = 0; i < CAM3AD_CSL_MAX_DEVICES; i++) {
		if (!ctx->devs[i].used) {
			slot = &ctx->devs[i];
			break;
		}
	}
	if (slot == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_ENOMEMORY;
	}
	memset(slot, 0, sizeof(*slot));
	slot->used = true;
	slot->hSession = hSession;
	slot->hDevice = ctx->next_dev_hdl++;
	slot->devIndex = devIndex;
	slot->kind = classify_device(pName, devIndex);
	slot->hw_core_id = (slot->kind == CAM3AD_CSL_DEV_OFE)
	    ? CAM3AD_CSL_CORE_ICP1_OFE
	    : CAM3AD_CSL_CORE_ICP0_IPE;
	if (pName != NULL) {
		snprintf(slot->name, sizeof(slot->name), "%s", pName);
	}
	cam3ad_csl_dev_kind_t acquired_kind = slot->kind;
	uint32_t core_id = slot->hw_core_id;

	/* Parse Stock cam_icp_acquire_dev_info passed via pResource[0].pData (+0x08 ptr, +0x10 size):
	 *   +0x00 u32 scratch_mem_size (OUT: FW-reported scratch size read by IPE @ 0x1742e8!)
	 *   +0x04 u32 dev_type         (7=OFE; 2/3/4=IPE RT/NON_RT/SEMI_RT)
	 *   +0x08 u32 io_config_cmd_size
	 *   +0x0c s32 io_config_cmd_handle (CSLAlloc hBuffer holding pre-filled HFI CONFIG_IO payload) */
	void *res_data = NULL;
	size_t res_size = 0u;
	if (pResource != NULL && numResources > 0u) {
		memcpy(&res_data, (const uint8_t *)pResource + 0x08u, sizeof(res_data));
		memcpy(&res_size, (const uint8_t *)pResource + 0x10u, sizeof(res_size));
		if (res_data != NULL && res_size >= 0x08u && res_size <= 0x10000u) {
			uint32_t dt_hint = 0u;
			memcpy(&dt_hint, (const uint8_t *)res_data + 0x04u, sizeof(dt_hint));
			if (dt_hint == 7u || dt_hint == 8u || (dt_hint >= 0x101u && dt_hint <= 0x103u)) {
				slot->kind = CAM3AD_CSL_DEV_OFE;
				slot->hw_core_id = CAM3AD_CSL_CORE_ICP1_OFE;
				acquired_kind = slot->kind;
				core_id = slot->hw_core_id;
			}
		}
	}

	if (ctx->has_hw_backend && ctx->hw.acquire_hw != NULL) {
		uint32_t dev_type = 0u;
		uint32_t cfg_iova = 0u;
		uint32_t cfg_map_sz = 0u;
		uint32_t cfg_flags = 0u;
		if (res_data != NULL && res_size >= 0x14u && res_size <= 0x10000u) {
			uint32_t io_cfg_size = 0u;
			int32_t  io_cfg_hdl = 0;
			memcpy(&dev_type,    (const uint8_t *)res_data + 0x04u, sizeof(dev_type));
			memcpy(&io_cfg_size, (const uint8_t *)res_data + 0x08u, sizeof(io_cfg_size));
			memcpy(&io_cfg_hdl,  (const uint8_t *)res_data + 0x0cu, sizeof(io_cfg_hdl));
			if (io_cfg_hdl > 0) {
				struct csl_buf_slot *cfg_slot = find_buf_locked(ctx, io_cfg_hdl);
				if (cfg_slot == NULL || !cfg_slot->hw_backed || cfg_slot->cpu_va == NULL) {
					slot->used = false;
					pthread_mutex_unlock(&ctx->lock);
					return CAM3AD_CSL_EINVALIDARG;
				}
				uint32_t upload_sz = (uint32_t)cfg_slot->size;
				if (upload_sz > 0u) {
					int wrc = ctx->hw.buf_write(ctx->hw.user_ctx, cfg_slot->hw_buf_id,
					    0u, cfg_slot->cpu_va, upload_sz);
					if (wrc != 0) {
						slot->used = false;
						pthread_mutex_unlock(&ctx->lock);
						return CAM3AD_CSL_EFAILED;
					}
					ctx->hw_stats[core_id].bufs_synced++;
					ctx->hw_stats[core_id].bytes_synced += upload_sz;
					/* Log pyr[0] UBWC 4.0 CONFIG_IO descriptor on real Stock OFE (+0x79a0) / IPE (+0x0000)
					 * so live bring-up logs immediately confirm SPG3 bit-exact UBWC fields (v=4, bwl=4, th0/th1). */
					size_t io_off = (core_id == CAM3AD_CSL_CORE_ICP1_OFE) ? 0x79a0u : 0x0000u;
					if (upload_sz >= io_off + 0x64u) {
						uint32_t cfgw[25];
						memcpy(cfgw, (const uint8_t *)cfg_slot->cpu_va + io_off, sizeof(cfgw));
						if (cfgw[0] == 0x0eu || cfgw[0] == 0x0du || cfgw[0] == 0x0cu || cfgw[0] == 0x10u) {
							fprintf(stderr,
							    "[cam3ad_csl] %s CONFIG_IO@+%#zx: fmt=%#x %ux%u ubwc(v=%u,lossy=%u,bwl=%u,th0=%#x,th1=%#x) stride=%#x/%#x meta=%#x/%#x\n",
							    (core_id == CAM3AD_CSL_CORE_ICP1_OFE) ? "OFE" : "IPE",
							    io_off, cfgw[0], cfgw[1], cfgw[2],
							    cfgw[7], cfgw[8], cfgw[9], cfgw[10], cfgw[11],
							    cfgw[16], cfgw[18], cfgw[22], cfgw[23]);
							fflush(stderr);
						}
					}
				}
				cfg_iova = cfg_slot->iova;
				if (core_id == CAM3AD_CSL_CORE_ICP0_IPE) {
					cfg_flags = CAM3AD_CSL_CFGIO_FLAG_WRAP_MEM_MAP;
					cfg_map_sz = (cfg_slot->hw_mapped_size > 0u)
					    ? cfg_slot->hw_mapped_size
					    : ((io_cfg_size > 0u) ? io_cfg_size : (uint32_t)cfg_slot->size);
				} else {
					cfg_flags = 0u;
					cfg_map_sz = 0u;
				}
			}
		}

		uint32_t fw_hdl = 0u, fw_scratch = 0u, fw_err = 0u, cfg_rtt = 0u, cfg_fsr = 0u;
		int arc = ctx->hw.acquire_hw(ctx->hw.user_ctx, core_id, dev_type,
		    cfg_iova, cfg_map_sz, cfg_flags,
		    &fw_hdl, &fw_scratch, &fw_err, &cfg_rtt, &cfg_fsr);
		ctx->hw_stats[core_id].core_id = core_id;
		ctx->hw_stats[core_id].fw_handle = fw_hdl;
		ctx->hw_stats[core_id].scratch_mem_size = fw_scratch;
		ctx->hw_stats[core_id].scratch_fallback_used = false;
		ctx->hw_stats[core_id].cfg_rtt_us = cfg_rtt;
		ctx->hw_stats[core_id].cfg_err_type = fw_err;
		ctx->hw_stats[core_id].cfg_smmu_fsr = cfg_fsr;

		if (arc != 0 || fw_hdl == 0u || fw_err != 0u ||
		    (cfg_fsr & CAM3AD_CSL_SMMU_FAULT_MASK) != 0u) {
			slot->used = false;
			pthread_mutex_unlock(&ctx->lock);
			return CAM3AD_CSL_EFAILED;
		}
		/* On v27+ fixed kernels, nx789j_spectra_hw.c reads ipe_config_ack->scratch_mem_size
		 * at ack->msg_data[1] (+0x24) and returns fw_scratch > 0 verbatim.
		 * On pre-v27 kernels (e.g. v26-all), nx789j_spectra_hw.c:2353 erroneously read
		 * ack->msg_data[0] (+0x20, which is ipe_config_ack->rc == 0 per Stock SM8750
		 * camera.ko:0x12e414/0x12eac4), returning rc=0, err=0, fw_scratch=0. Fall back to
		 * the exact Stock SM8750 4096x3072 4-pass IPE680 striping ceiling (0x014981c0 B = 21,594,560 B,
		 * 4 KiB page-rounded by SPECTRA_IOC_ALLOC_BUF to 0x01499000 B, or caller-configured override),
		 * which libcamxhwlipedriver.so cross-checks against libipebpsstriping.so
		 * IPEStripingLibraryCalculateScratchBufSize(). */
		uint32_t effective_scratch = fw_scratch;
		if (effective_scratch == 0u && core_id == CAM3AD_CSL_CORE_ICP0_IPE) {
			effective_scratch = (ctx->ipe_scratch_fallback > 0u)
			    ? ctx->ipe_scratch_fallback
			    : CAM3AD_CSL_IPE_HW_SCRATCH_FALLBACK_BYTES;
			ctx->hw_stats[core_id].scratch_mem_size = effective_scratch;
			ctx->hw_stats[core_id].scratch_fallback_used = true;
		}
		slot->hw_fw_handle = fw_hdl;
		*phDevice = slot->hDevice;
		pthread_mutex_unlock(&ctx->lock);

		/* Write firmware (or pre-v27 fallback) scratch_mem_size into cam_icp_acquire_dev_info +0x00! */
		if (res_data != NULL && res_size >= 4u && res_size <= 0x10000u && effective_scratch > 0u) {
			memcpy(res_data, &effective_scratch, sizeof(effective_scratch));
		}
		return CAM3AD_CSL_SUCCESS;
	}

	*phDevice = slot->hDevice;
	pthread_mutex_unlock(&ctx->lock);

	/* Mock-mode fallback (no real HW backend attached):
	 * Binary-verified @ libcamxhwlipedriver.so:0x173f84..0x173f98, 0x1742e0..0x1742ec,
	 * 0x175cc8 (stp pData, dataSize, [pResource, #0x8]), and 0x179a28 (CSLAlloc size=[this+0x4d8]):
	 * IPEHWEngine::HWConfigure passes a CSLDeviceResource whose [+0x08] points to
	 * cam_icp_acquire_dev_info (>= 0xa8 B) and reads *(uint32_t *)pData as FW scratch_mem_size.
	 * Leaving it 0 causes AllocateScratchBuffers() -> CSLAlloc(size=0) -> CamxResult (1293). */
	if (acquired_kind == CAM3AD_CSL_DEV_IPE && res_data != NULL &&
	    res_size >= 0xa8u && res_size <= 0x10000u) {
		uint32_t cur_scratch = 0u;
		memcpy(&cur_scratch, res_data, sizeof(cur_scratch));
		if (cur_scratch == 0u) {
			uint32_t fw_scratch = CAM3AD_CSL_IPE_DEFAULT_SCRATCH_BYTES;
			memcpy(res_data, &fw_scratch, sizeof(fw_scratch));
		}
	}
	return CAM3AD_CSL_SUCCESS;
}

int
cam3ad_csl_release_device(int32_t hSession, int32_t hDevice)
{
	(void)hSession;
	cam3ad_csl_shim_ctx_t *ctx = g_active_csl_ctx;
	if (ctx == NULL || hDevice <= 0) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_dev_slot *slot = find_dev_locked(ctx, hDevice);
	if (slot == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	if (slot->hw_fw_handle != 0u && ctx->has_hw_backend && ctx->hw.release_hw != NULL) {
		(void)ctx->hw.release_hw(ctx->hw.user_ctx, slot->hw_core_id, slot->hw_fw_handle);
		slot->hw_fw_handle = 0u;
	}
	invalidate_warm_replay_for_dev_locked(ctx, hDevice);
	slot->used = false;
	pthread_mutex_unlock(&ctx->lock);
	return CAM3AD_CSL_SUCCESS;
}

int
cam3ad_csl_alloc(const char *pName, cam3ad_csl_buffer_info_t *pBufInfo,
    size_t size, size_t alignment, uint32_t flags, const int32_t *phDevices, uint32_t numDevices)
{
	cam3ad_csl_shim_ctx_t *ctx = g_active_csl_ctx;
	if (ctx == NULL || pBufInfo == NULL || size == 0u || size > (128u * 1024u * 1024u)) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	size_t req_align = alignment;
	if (req_align < 64u) {
		req_align = 64u;
	}
	/* posix_memalign requires alignment to be a power-of-2 multiple of sizeof(void*). */
	if ((req_align & (req_align - 1u)) != 0u || req_align > 65536u) {
		req_align = 4096u;
	}

	void *mem = NULL;
	bool used_mmap = false;
	/* Use demand-paged anonymous mmap for large (>=64 KiB, <=4 KiB align) buffers:
	 * kernel-zeroed on first touch so untouched HW-only buffers (UBWC_TP10 26.1 MB,
	 * IPE FW_SCRATCH 21.6 MB, IO RAW10/NV12 34.6 MB) consume 0 physical RSS under iOS
	 * Jetsam and return 100% of pages to the OS on munmap with zero heap fragmentation! */
	if (size >= 65536u && req_align <= 4096u) {
		void *mp = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
		if (mp != MAP_FAILED) {
			mem = mp;
			used_mmap = true;
		}
	}
	if (mem == NULL) {
		if (posix_memalign(&mem, req_align, size) != 0 || mem == NULL) {
			return CAM3AD_CSL_ENOMEMORY;
		}
		memset(mem, 0, size);
	}

	pthread_mutex_lock(&ctx->lock);
	struct csl_buf_slot *slot = NULL;
	for (uint32_t i = 0; i < CAM3AD_CSL_MAX_BUFFERS; i++) {
		if (!ctx->bufs[i].used) {
			slot = &ctx->bufs[i];
			break;
		}
	}
	if (slot == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		if (used_mmap) (void)munmap(mem, size);
		else free(mem);
		return CAM3AD_CSL_ENOMEMORY;
	}
	uint32_t region = choose_alloc_region(ctx, pName, flags, phDevices, numDevices);
	uint32_t iova = 0u;
	uint32_t hw_buf_id = 0u;
	uint32_t hw_mapped_size = 0u;
	bool     hw_backed = false;

	if (ctx->has_hw_backend && ctx->hw.alloc_buf != NULL) {
		if (size > (48u * 1024u * 1024u)) {
			pthread_mutex_unlock(&ctx->lock);
			if (used_mmap) (void)munmap(mem, size);
			else free(mem);
			return CAM3AD_CSL_ENOMEMORY;
		}
		int arc = ctx->hw.alloc_buf(ctx->hw.user_ctx, region, (uint32_t)size, pName,
		    &hw_buf_id, &iova, &hw_mapped_size);
		if (arc != 0 || hw_buf_id == 0u ||
		    (iova & (CAM3AD_CSL_IOVA_ALIGN - 1u)) != 0u ||
		    hw_mapped_size < (uint32_t)size) {
			if (hw_buf_id != 0u && ctx->hw.free_buf != NULL) {
				(void)ctx->hw.free_buf(ctx->hw.user_ctx, hw_buf_id);
			}
			pthread_mutex_unlock(&ctx->lock);
			if (used_mmap) (void)munmap(mem, size);
			else free(mem);
			return CAM3AD_CSL_ENOMEMORY;
		}
		hw_backed = true;
	} else {
		if (!alloc_virtual_iova_locked(ctx, region, size, &iova)) {
			pthread_mutex_unlock(&ctx->lock);
			if (used_mmap) (void)munmap(mem, size);
			else free(mem);
			return CAM3AD_CSL_ENOMEMORY;
		}
	}

	memset(slot, 0, sizeof(*slot));
	slot->used = true;
	slot->owns_mem = true;
	slot->is_mmap = used_mmap;
	slot->hw_backed = hw_backed;
	slot->hw_owned = false;
	slot->is_fw_scratch = ((flags & CAM3AD_CSL_FLAG_FW_SCRATCH_BIT) != 0u);
	slot->hBuffer = ctx->next_buf_hdl++;
	slot->fd = ctx->next_fd++;
	slot->cpu_va = mem;
	slot->iova = iova;
	slot->region = region;
	slot->hw_buf_id = hw_buf_id;
	slot->hw_mapped_size = hw_mapped_size;
	slot->size = size;
	slot->flags = flags;
	if (pName != NULL) {
		snprintf(slot->name, sizeof(slot->name), "%s", pName);
	}

	memset(pBufInfo, 0, sizeof(*pBufInfo));
	pBufInfo->hBuffer = slot->hBuffer;
	pBufInfo->pVirtualAddr = slot->cpu_va;
	pBufInfo->offset = 0u;
	pBufInfo->fd = slot->fd;
	pBufInfo->size = slot->size;
	pBufInfo->flags = slot->flags;
	pthread_mutex_unlock(&ctx->lock);
	return CAM3AD_CSL_SUCCESS;
}

int
cam3ad_csl_release_buffer(int32_t hBuffer)
{
	cam3ad_csl_shim_ctx_t *ctx = g_active_csl_ctx;
	if (ctx == NULL || hBuffer <= 0) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_buf_slot *slot = find_buf_locked(ctx, hBuffer);
	if (slot == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	if (slot->hw_backed && ctx->has_hw_backend && ctx->hw.free_buf != NULL) {
		(void)ctx->hw.free_buf(ctx->hw.user_ctx, slot->hw_buf_id);
		slot->hw_backed = false;
		slot->hw_buf_id = 0u;
	}
	invalidate_warm_replay_for_buf_locked(ctx, hBuffer);
	void *to_free = slot->owns_mem ? slot->cpu_va : NULL;
	bool was_mmap = slot->is_mmap;
	size_t to_free_sz = (size_t)slot->size;
	slot->used = false;
	slot->owns_mem = false;
	slot->is_mmap = false;
	slot->cpu_va = NULL;
	pthread_mutex_unlock(&ctx->lock);
	if (to_free != NULL) {
		if (was_mmap) {
			(void)munmap(to_free, to_free_sz);
		} else {
			free(to_free);
		}
	}
	return CAM3AD_CSL_SUCCESS;
}

int
cam3ad_csl_release_buffer_forced(int32_t hBuffer)
{
	return cam3ad_csl_release_buffer(hBuffer);
}

int
cam3ad_csl_map_buffer(const char *pName, int32_t fd, cam3ad_csl_buffer_info_t *pBufInfo,
    size_t size, uint32_t flags, const int32_t *phDevices, uint32_t numDevices, uint64_t offset)
{
	if (pBufInfo == NULL || size == 0u) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	int rc = cam3ad_csl_alloc(pName, pBufInfo, size, 4096u, flags, phDevices, numDevices);
	if (rc == CAM3AD_CSL_SUCCESS) {
		pBufInfo->offset = (uint32_t)offset;
		if (fd >= 0) {
			pBufInfo->fd = fd;
		}
	}
	return rc;
}

int
cam3ad_csl_get_buffer_info(int32_t hBuffer, cam3ad_csl_buffer_info_t *pBufInfo)
{
	cam3ad_csl_shim_ctx_t *ctx = g_active_csl_ctx;
	if (ctx == NULL || hBuffer <= 0 || pBufInfo == NULL) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_buf_slot *slot = find_buf_locked(ctx, hBuffer);
	if (slot == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	memset(pBufInfo, 0, sizeof(*pBufInfo));
	pBufInfo->hBuffer = slot->hBuffer;
	pBufInfo->pVirtualAddr = slot->cpu_va;
	pBufInfo->offset = 0u;
	pBufInfo->fd = slot->fd;
	pBufInfo->size = slot->size;
	pBufInfo->flags = slot->flags;
	pthread_mutex_unlock(&ctx->lock);
	return CAM3AD_CSL_SUCCESS;
}

int
cam3ad_csl_buffer_cpu_access(int32_t hBuffer, uint32_t op, uint32_t flags)
{
	(void)op;
	(void)flags;
	cam3ad_csl_shim_ctx_t *ctx = g_active_csl_ctx;
	if (ctx == NULL || hBuffer <= 0) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	bool ok = (find_buf_locked(ctx, hBuffer) != NULL);
	pthread_mutex_unlock(&ctx->lock);
	return ok ? CAM3AD_CSL_SUCCESS : CAM3AD_CSL_EINVALIDARG;
}

int
cam3ad_csl_buffer_cache_op(int32_t hBuffer, uint32_t op, uint32_t flags)
{
	return cam3ad_csl_buffer_cpu_access(hBuffer, op, flags);
}

int
cam3ad_csl_create_private_fence(const char *pName, int32_t *phFence)
{
	(void)pName;
	cam3ad_csl_shim_ctx_t *ctx = g_active_csl_ctx;
	if (ctx == NULL || phFence == NULL) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	*phFence = ctx->next_fence++;
	pthread_mutex_unlock(&ctx->lock);
	return CAM3AD_CSL_SUCCESS;
}

int
cam3ad_csl_query_device_caps(int32_t hDevice, void *pCaps, size_t capsSize)
{
	cam3ad_csl_shim_ctx_t *ctx = g_active_csl_ctx;
	if (ctx == NULL || pCaps == NULL || capsSize < 4u || hDevice < 0) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	/*
	 * Binary-verified against RedMagic 10 Pro libcamxhwlipedriver.so @ 0x1730f8..0x173254:
	 * IPEHWEngine::HWConfigure calls CSLQueryDeviceCapabilities(m_deviceIndex, pCaps, 0x168)
	 * BEFORE CSLAcquireDevice, passing the 0-based CSL device index (m_deviceIndex = 0) rather
	 * than an acquired device handle (>= 0x100)! Accept both acquired handles and valid
	 * pre-acquire device indices [0, CAM3AD_CSL_MAX_DEVICES).
	 */
	cam3ad_csl_dev_kind_t kind = CAM3AD_CSL_DEV_IPE;
	pthread_mutex_lock(&ctx->lock);
	struct csl_dev_slot *dev = find_dev_locked(ctx, hDevice);
	if (dev != NULL) {
		kind = dev->kind;
	} else if (hDevice < (int32_t)CAM3AD_CSL_MAX_DEVICES) {
		/* Pre-acquire CSL device index query (only libcamxhwlipedriver.so imports
		 * CSLQueryDeviceCapabilities; never let a previously acquired OFE slot with
		 * devIndex==0 downgrade Titan 980 dual-IPE680 capability v154 from 2 to 1). */
		kind = CAM3AD_CSL_DEV_IPE;
	} else {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_unlock(&ctx->lock);

	memset(pCaps, 0, capsSize);
	uint8_t *b = (uint8_t *)pCaps;
	uint32_t ver = CAM3AD_CSL_TITAN980_HW_VER;
	memcpy(b, &ver, sizeof(ver));

	/*
	 * Verified against RedMagic 10 Pro libcamxhwlipedriver.so:0x1731c4..0x173254:
	 * passes capsSize == 0x168 (360 B) and inspects:
	 *   +0x14c (u32): numValidParams (non-zero -> valid HW caps present)
	 *   +0x150 (u32): validParamMask (bit 0 set -> Titan 980 IPE feature bit)
	 *   +0x154 (u32): == 2 -> dual-IPE680 hardware core topology (m_CSLAquireV2Compatibility=1)
	 */
	if (capsSize >= 0x158u) {
		uint32_t v14c = 1u;
		uint32_t v150 = 1u;
		uint32_t v154 = (kind == CAM3AD_CSL_DEV_OFE) ? 1u : 2u;
		memcpy(b + 0x14cu, &v14c, sizeof(v14c));
		memcpy(b + 0x150u, &v150, sizeof(v150));
		memcpy(b + 0x154u, &v154, sizeof(v154));
	}
	return CAM3AD_CSL_SUCCESS;
}

int
cam3ad_csl_query_camera_platform(void *pPlatform)
{
	if (pPlatform == NULL) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	uint8_t *b = (uint8_t *)pPlatform;
	uint32_t ver = CAM3AD_CSL_TITAN980_HW_VER;
	uint32_t hw_cap = CAM3AD_CSL_PLATFORM_HW_CAP_IPE0_BIT;
	memcpy(b, &ver, sizeof(ver));
	memcpy(b + CAM3AD_CSL_PLATFORM_HW_CAP_OFF, &hw_cap, sizeof(hw_cap));
	return CAM3AD_CSL_SUCCESS;
}

int
cam3ad_csl_submit(int32_t hSession, int32_t hDevice, int32_t hPacketBuf,
    uint64_t packetOffset, uint32_t flags)
{
	cam3ad_csl_shim_ctx_t *ctx = g_active_csl_ctx;
	if (ctx == NULL || hDevice <= 0 || hPacketBuf <= 0) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	const uint64_t t_submit_enter = csl_mono_us();

	pthread_mutex_lock(&ctx->lock);
	struct csl_dev_slot *dev = find_dev_locked(ctx, hDevice);
	struct csl_buf_slot *pkt_buf = find_buf_locked(ctx, hPacketBuf);
	if (dev == NULL || pkt_buf == NULL || pkt_buf->cpu_va == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	if (packetOffset > pkt_buf->size ||
	    pkt_buf->size - packetOffset < offsetof(cam3ad_cam_packet_t, payload)) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}

	const uint8_t *pkt_bytes = (const uint8_t *)pkt_buf->cpu_va + packetOffset;
	cam3ad_cam_packet_t pkt_hdr;
	memcpy(&pkt_hdr, pkt_bytes, offsetof(cam3ad_cam_packet_t, payload));

	const uint64_t payload_base = offsetof(cam3ad_cam_packet_t, payload); /* 0x38 */
	if (pkt_hdr.header.size < payload_base ||
	    pkt_hdr.header.size > pkt_buf->size - packetOffset) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	const uint64_t payload_limit = (uint64_t)pkt_hdr.header.size - payload_base;

	if (pkt_hdr.num_cmd_buf > CAM3AD_CSL_MAX_PKT_CMDS ||
	    pkt_hdr.num_io_configs > CAM3AD_CSL_MAX_PKT_IOS ||
	    pkt_hdr.num_patches > CAM3AD_CSL_MAX_PKT_RELOCS) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}

	/* Overflow-safe bounds verification for all three descriptor tables inside cam_packet. */
	if (pkt_hdr.num_cmd_buf > 0u) {
		uint64_t need = (uint64_t)pkt_hdr.num_cmd_buf * sizeof(cam3ad_cam_cmd_buf_desc_t);
		if ((uint64_t)pkt_hdr.cmd_buf_offset > payload_limit ||
		    need > payload_limit - (uint64_t)pkt_hdr.cmd_buf_offset) {
			pthread_mutex_unlock(&ctx->lock);
			return CAM3AD_CSL_EINVALIDARG;
		}
	}
	if (pkt_hdr.num_io_configs > 0u) {
		uint64_t need = (uint64_t)pkt_hdr.num_io_configs * sizeof(cam3ad_cam_buf_io_cfg_t);
		if ((uint64_t)pkt_hdr.io_configs_offset > payload_limit ||
		    need > payload_limit - (uint64_t)pkt_hdr.io_configs_offset) {
			pthread_mutex_unlock(&ctx->lock);
			return CAM3AD_CSL_EINVALIDARG;
		}
	}
	if (pkt_hdr.num_patches > 0u) {
		uint64_t need = (uint64_t)pkt_hdr.num_patches * sizeof(cam3ad_cam_patch_desc_t);
		if ((uint64_t)pkt_hdr.patch_offset > payload_limit ||
		    need > payload_limit - (uint64_t)pkt_hdr.patch_offset) {
			pthread_mutex_unlock(&ctx->lock);
			return CAM3AD_CSL_EINVALIDARG;
		}
	}

	/* Phase 1: Validate every cam_patch_desc BEFORE mutating any destination buffer (atomic). */
	const uint8_t *payload_ptr = pkt_bytes + payload_base;
	for (uint32_t i = 0; i < pkt_hdr.num_patches; i++) {
		cam3ad_cam_patch_desc_t pd;
		memcpy(&pd, payload_ptr + pkt_hdr.patch_offset + (size_t)i * sizeof(pd), sizeof(pd));
		struct csl_buf_slot *dst = find_buf_locked(ctx, pd.dst_buf_hdl);
		struct csl_buf_slot *src = find_buf_locked(ctx, pd.src_buf_hdl);
		if (dst == NULL || src == NULL || dst->cpu_va == NULL ||
		    (pd.dst_offset & 3u) != 0u ||
		    (uint64_t)pd.dst_offset + 4u > dst->size ||
		    (uint64_t)pd.src_offset > src->size ||
		    (uint64_t)src->iova + (uint64_t)pd.src_offset > UINT32_MAX) {
			pthread_mutex_unlock(&ctx->lock);
			return CAM3AD_CSL_EINVALIDARG;
		}
	}

	/* Also pre-validate every cam_cmd_buf_desc target buffer bounds. */
	for (uint32_t i = 0; i < pkt_hdr.num_cmd_buf; i++) {
		cam3ad_cam_cmd_buf_desc_t cd;
		memcpy(&cd, payload_ptr + pkt_hdr.cmd_buf_offset + (size_t)i * sizeof(cd), sizeof(cd));
		struct csl_buf_slot *cb = find_buf_locked(ctx, cd.mem_handle);
		if (cb == NULL || cb->cpu_va == NULL ||
		    (uint64_t)cd.offset > cb->size ||
		    (uint64_t)cd.length > cb->size - (uint64_t)cd.offset) {
			pthread_mutex_unlock(&ctx->lock);
			return CAM3AD_CSL_EINVALIDARG;
		}
	}

	/* Allocate capture record buffers cleanly before modifying state. */
	cam3ad_csl_shim_pkt_t cap;
	memset(&cap, 0, sizeof(cap));
	cap.seq = ctx->total_submits + 1u;
	cap.hSession = hSession;
	cap.hDevice = hDevice;
	cap.dev_kind = dev->kind;
	cap.op_code = pkt_hdr.header.op_code;
	cap.request_id = pkt_hdr.header.request_id;
	cap.flags = flags;
	cap.packet_size = pkt_hdr.header.size;
	cap.kmd_cmd_buf_index = pkt_hdr.kmd_cmd_buf_index;
	cap.kmd_cmd_buf_offset = pkt_hdr.kmd_cmd_buf_offset;

	if (pkt_hdr.num_patches > 0u) {
		cap.relocs = calloc(pkt_hdr.num_patches, sizeof(*cap.relocs));
		if (cap.relocs == NULL) {
			pthread_mutex_unlock(&ctx->lock);
			return CAM3AD_CSL_ENOMEMORY;
		}
		cap.num_relocs = pkt_hdr.num_patches;
	}
	if (pkt_hdr.num_cmd_buf > 0u) {
		cap.cmds = calloc(pkt_hdr.num_cmd_buf, sizeof(*cap.cmds));
		if (cap.cmds == NULL) {
			free_captured_pkt_locked(&cap);
			pthread_mutex_unlock(&ctx->lock);
			return CAM3AD_CSL_ENOMEMORY;
		}
		cap.num_cmds = pkt_hdr.num_cmd_buf;
	}
	const bool capture_payloads = ctx->capture_payloads;
	if (capture_payloads && pkt_hdr.num_io_configs > 0u) {
		cap.ios = calloc(pkt_hdr.num_io_configs, sizeof(*cap.ios));
		if (cap.ios == NULL) {
			free_captured_pkt_locked(&cap);
			pthread_mutex_unlock(&ctx->lock);
			return CAM3AD_CSL_ENOMEMORY;
		}
		cap.num_ios = pkt_hdr.num_io_configs;
	}

	/* Phase 2: Apply all cam_patch_desc IOVA relocations (matching Qualcomm KMD cam_packet_util).
	 * When real HW expanded-memory shift8 is enabled:
	 *   (src->flags & 0x00a4) != 0 -> raw 32-bit IOVA (CMD/SHARED/CDM/DMI/OFE-4M-scratch)
	 *   otherwise                  -> (iova + offset) >> 8 (IO / SCRATCH_IO / IPE FW_SCRATCH). */
	for (uint32_t i = 0; i < pkt_hdr.num_patches; i++) {
		cam3ad_cam_patch_desc_t pd;
		memcpy(&pd, payload_ptr + pkt_hdr.patch_offset + (size_t)i * sizeof(pd), sizeof(pd));
		struct csl_buf_slot *dst = find_buf_locked(ctx, pd.dst_buf_hdl);
		struct csl_buf_slot *src = find_buf_locked(ctx, pd.src_buf_hdl);

		uint32_t orig_word = 0u;
		uint8_t *dst_ptr = (uint8_t *)dst->cpu_va + pd.dst_offset;
		memcpy(&orig_word, dst_ptr, sizeof(orig_word));
		uint64_t full_addr = (uint64_t)src->iova + (uint64_t)pd.src_offset;
		uint32_t patched_iova;
		if (ctx->has_hw_backend && ctx->hw.expanded_memory_shift8 &&
		    !cam3ad_csl_shim_flags_is_raw32(src->flags)) {
			patched_iova = (uint32_t)(full_addr >> 8);
		} else {
			patched_iova = (uint32_t)full_addr;
		}
		memcpy(dst_ptr, &patched_iova, sizeof(patched_iova));

		cap.relocs[i].dst_buf_hdl = pd.dst_buf_hdl;
		cap.relocs[i].dst_offset = pd.dst_offset;
		cap.relocs[i].src_buf_hdl = pd.src_buf_hdl;
		cap.relocs[i].src_offset = pd.src_offset;
		cap.relocs[i].orig_word = orig_word;
		cap.relocs[i].patched_iova = patched_iova;
	}

	/* Phase 3: Deep-copy post-patch command buffers and scan Titan 980 CDM opcodes. */
	for (uint32_t i = 0; i < pkt_hdr.num_cmd_buf; i++) {
		cam3ad_cam_cmd_buf_desc_t cd;
		memcpy(&cd, payload_ptr + pkt_hdr.cmd_buf_offset + (size_t)i * sizeof(cd), sizeof(cd));
		struct csl_buf_slot *cb = find_buf_locked(ctx, cd.mem_handle);

		cap.cmds[i].mem_handle = cd.mem_handle;
		cap.cmds[i].buf_iova = cb->iova;
		cap.cmds[i].offset = cd.offset;
		cap.cmds[i].length = cd.length;
		cap.cmds[i].type = cd.type;
		cap.cmds[i].meta_data = cd.meta_data;
		if (capture_payloads && cd.length > 0u) {
			cap.cmds[i].data_copy = malloc(cd.length);
			if (cap.cmds[i].data_copy == NULL) {
				free_captured_pkt_locked(&cap);
				pthread_mutex_unlock(&ctx->lock);
				return CAM3AD_CSL_ENOMEMORY;
			}
			memcpy(cap.cmds[i].data_copy, (const uint8_t *)cb->cpu_va + cd.offset, cd.length);
			scan_cdm_stream(cap.cmds[i].data_copy, cd.length, &cap.cmds[i]);
		}
	}

	/* Phase 3b: Follow all cam_patch_desc relocations to capture indirect Titan 980 CDM sub-streams
	 * referenced by ICP FW CDMProgramArray / StripingOutput descriptors:
	 *   dst[dst_offset + 0] = patched SMMU IOVA (src->iova + src_offset)
	 *   dst[dst_offset + 4] = ((byte_len - 1) << 12)  (62/62 verified on Stock OFE seq=69 & IPE seq=71!)
	 * Deduplicated per (src_buf_hdl, src_offset, length); all direct/indirect cmd_bufs that already
	 * scanned inline CDM commands are excluded as dst_bufs so DMI LUT relocs are never misclassified. */
	if (capture_payloads && cap.num_relocs > 0u) {
		cam3ad_csl_cdm_substream_t *tmp_streams = NULL;
		uint32_t tmp_cap = 0u;
		uint32_t tmp_cnt = 0u;
		for (uint32_t i = 0; i < cap.num_relocs; i++) {
			const cam3ad_csl_reloc_rec_t *rel = &cap.relocs[i];
			bool dst_is_inline_cdm = false;
			for (uint32_t c = 0; c < cap.num_cmds; c++) {
				if (cap.cmds[c].mem_handle == rel->dst_buf_hdl &&
				    (cap.cmds[c].type == CAM3AD_CMD_BUF_TYPE_DIRECT ||
				     cap.cmds[c].type == CAM3AD_CMD_BUF_TYPE_INDIRECT) &&
				    cap.cmds[c].cdm_cmd_count > 0u) {
					dst_is_inline_cdm = true;
					break;
				}
			}
			if (dst_is_inline_cdm) {
				continue;
			}
			struct csl_buf_slot *dst = find_buf_locked(ctx, rel->dst_buf_hdl);
			struct csl_buf_slot *src = find_buf_locked(ctx, rel->src_buf_hdl);
			if (dst == NULL || src == NULL || dst->cpu_va == NULL || src->cpu_va == NULL ||
			    src->hw_owned || src->is_fw_scratch ||
			    (rel->src_offset & 3u) != 0u ||
			    (uint64_t)rel->dst_offset + 8u > dst->size) {
				continue;
			}
			uint32_t len_word = 0u;
			memcpy(&len_word, (const uint8_t *)dst->cpu_va + rel->dst_offset + 4u, sizeof(len_word));
			if (len_word == 0u || (len_word & 0xfffu) != 0u) {
				continue;
			}
			uint32_t cand_len = ((len_word >> 12) & 0xfffffu) + 1u;
			if (cand_len < 4u || (cand_len & 3u) != 0u ||
			    (uint64_t)cand_len > src->size - (uint64_t)rel->src_offset) {
				continue;
			}
			/* Deduplicate & merge prefix-subset references sharing (src_buf_hdl, src_offset):
			 * Stock IPE680 HFI cmd0 can reference both a 36 B ICA1 stream and its 24 B prefix
			 * at the same (src_buf_hdl, src_offset); keep the longest valid CDM stream so we
			 * never double-count the 24 B prefix as a phantom 34th stream. */
			int32_t match_idx = -1;
			for (uint32_t s = 0; s < tmp_cnt; s++) {
				if (tmp_streams[s].src_buf_hdl == rel->src_buf_hdl &&
				    tmp_streams[s].src_offset == rel->src_offset) {
					match_idx = (int32_t)s;
					break;
				}
			}
			if (match_idx >= 0 && tmp_streams[match_idx].length == cand_len) {
				tmp_streams[match_idx].ref_count++;
				continue;
			}
			uint32_t n_cmds = 0u, n_dmis = 0u, n_ind = 0u, n_regs = 0u;
			const uint8_t *stream_ptr = (const uint8_t *)src->cpu_va + rel->src_offset;
			if (!validate_exact_cdm_stream(stream_ptr, cand_len, &n_cmds, &n_dmis, &n_ind, &n_regs)) {
				continue;
			}
			if (match_idx >= 0) {
				cam3ad_csl_cdm_substream_t *ex = &tmp_streams[match_idx];
				if (cand_len < ex->length) {
					ex->ref_count++;
					continue;
				}
				/* Longer valid superset at same (src_buf_hdl, src_offset): promote in place. */
				uint8_t *copy = (uint8_t *)malloc(cand_len);
				if (copy == NULL) {
					cap.cdm_streams = tmp_streams;
					cap.num_cdm_streams = tmp_cnt;
					free_captured_pkt_locked(&cap);
					pthread_mutex_unlock(&ctx->lock);
					return CAM3AD_CSL_ENOMEMORY;
				}
				memcpy(copy, stream_ptr, cand_len);
				free(ex->data_copy);
				ex->dst_buf_hdl        = rel->dst_buf_hdl;
				ex->dst_offset         = rel->dst_offset;
				ex->iova               = rel->patched_iova;
				ex->length             = cand_len;
				ex->ref_count++;
				ex->cdm_cmd_count      = n_cmds;
				ex->cdm_dmi_count      = n_dmis;
				ex->cdm_indirect_count = n_ind;
				ex->cdm_reg_writes     = n_regs;
				ex->data_copy          = copy;
				continue;
			}
			if (tmp_cnt >= CAM3AD_CSL_MAX_PKT_CDM_STREAMS) {
				break;
			}
			if (tmp_cnt == tmp_cap) {
				uint32_t new_cap = (tmp_cap == 0u) ? 16u : (tmp_cap * 2u);
				if (new_cap > CAM3AD_CSL_MAX_PKT_CDM_STREAMS) {
					new_cap = CAM3AD_CSL_MAX_PKT_CDM_STREAMS;
				}
				cam3ad_csl_cdm_substream_t *grown = (cam3ad_csl_cdm_substream_t *)realloc(
				    tmp_streams, (size_t)new_cap * sizeof(*grown));
				if (grown == NULL) {
					cap.cdm_streams = tmp_streams;
					cap.num_cdm_streams = tmp_cnt;
					free_captured_pkt_locked(&cap);
					pthread_mutex_unlock(&ctx->lock);
					return CAM3AD_CSL_ENOMEMORY;
				}
				tmp_streams = grown;
				tmp_cap = new_cap;
			}
			uint8_t *copy = (uint8_t *)malloc(cand_len);
			if (copy == NULL) {
				cap.cdm_streams = tmp_streams;
				cap.num_cdm_streams = tmp_cnt;
				free_captured_pkt_locked(&cap);
				pthread_mutex_unlock(&ctx->lock);
				return CAM3AD_CSL_ENOMEMORY;
			}
			memcpy(copy, stream_ptr, cand_len);
			cam3ad_csl_cdm_substream_t *st = &tmp_streams[tmp_cnt++];
			memset(st, 0, sizeof(*st));
			st->src_buf_hdl        = rel->src_buf_hdl;
			st->src_offset         = rel->src_offset;
			st->dst_buf_hdl        = rel->dst_buf_hdl;
			st->dst_offset         = rel->dst_offset;
			st->iova               = rel->patched_iova;
			st->length             = cand_len;
			st->ref_count          = 1u;
			st->cdm_cmd_count      = n_cmds;
			st->cdm_dmi_count      = n_dmis;
			st->cdm_indirect_count = n_ind;
			st->cdm_reg_writes     = n_regs;
			st->data_copy          = copy;
		}
		/* Canonical ascending sort by (src_buf_hdl, src_offset) matching Stock golden layout
		 * so both per-block and index-by-index CDM/DMI comparators align 1-to-1. */
		for (uint32_t i = 1u; i < tmp_cnt; i++) {
			cam3ad_csl_cdm_substream_t key = tmp_streams[i];
			uint32_t j = i;
			while (j > 0u &&
			    (tmp_streams[j - 1u].src_buf_hdl > key.src_buf_hdl ||
			     (tmp_streams[j - 1u].src_buf_hdl == key.src_buf_hdl &&
			      tmp_streams[j - 1u].src_offset > key.src_offset))) {
				tmp_streams[j] = tmp_streams[j - 1u];
				j--;
			}
			tmp_streams[j] = key;
		}
		cap.cdm_streams = tmp_streams;
		cap.num_cdm_streams = tmp_cnt;

		/* Phase 3c: Capture all DMI / DMI32 / DMI64 LUT payloads referenced by indirect streams. */
		for (uint32_t s = 0u; s < cap.num_cdm_streams; s++) {
			if (!capture_substream_dmi_luts_locked(ctx, cap.relocs, cap.num_relocs,
			    &cap.cdm_streams[s])) {
				free_captured_pkt_locked(&cap);
				pthread_mutex_unlock(&ctx->lock);
				return CAM3AD_CSL_ENOMEMORY;
			}
		}
	}

	/* Phase 4: Record IO configs and resolve per-plane SMMU IOVAs (skipped in fast non-capture mode). */
	if (capture_payloads) {
		for (uint32_t i = 0; i < pkt_hdr.num_io_configs; i++) {
			cam3ad_cam_buf_io_cfg_t io;
			memcpy(&io, payload_ptr + pkt_hdr.io_configs_offset + (size_t)i * sizeof(io), sizeof(io));
			for (uint32_t p = 0; p < CAM3AD_CSL_MAX_PLANES; p++) {
				cap.ios[i].mem_handle[p] = io.mem_handle[p];
				cap.ios[i].offsets[p] = io.offsets[p];
				struct csl_buf_slot *ib = find_buf_locked(ctx, io.mem_handle[p]);
				cap.ios[i].iova[p] = (ib != NULL) ? (ib->iova + io.offsets[p]) : 0u;
			}
			cap.ios[i].width = io.planes[0].width;
			cap.ios[i].height = io.planes[0].height;
			cap.ios[i].plane_stride = io.planes[0].plane_stride;
			cap.ios[i].format = io.format;
			cap.ios[i].resource_type = io.resource_type;
			cap.ios[i].direction = io.direction;
		}
	}

	cam3ad_csl_build_spectra_plan(&cap, &cap.spectra);
	ctx->total_submits++;

	/* Store into ring buffer BEFORE HW dispatch so even a failed frame is captured for audit. */
	uint32_t dst_slot;
	if (ctx->cap_count < CAM3AD_CSL_MAX_CAPTURES) {
		dst_slot = (ctx->cap_head + ctx->cap_count) % CAM3AD_CSL_MAX_CAPTURES;
		ctx->cap_count++;
	} else {
		dst_slot = ctx->cap_head;
		free_captured_pkt_locked(&ctx->caps[dst_slot]);
		ctx->cap_head = (ctx->cap_head + 1u) % CAM3AD_CSL_MAX_CAPTURES;
	}
	ctx->caps[dst_slot] = cap;

	const cam3ad_csl_shim_pkt_t *stored = &ctx->caps[dst_slot];
	int hw_rc = CAM3AD_CSL_SUCCESS;

	/* Phase 5 (M4 Real /dev/redwood-spectra Hardware Execution):
	 * Sync all CPU-written cmd/CDM/DMI shadow buffers to kernel SMMU DMA (skipping hw_owned
	 * hardware-written intermediate pyramid/output buffers and untouched scratch/IO buffers),
	 * then dispatch SPECTRA_IOC_FRAME_PROCESS at exact indirect_iova = cmd0->iova + cmd0.offset! */
	if (ctx->has_hw_backend && ctx->hw.frame_process != NULL && !stored->spectra.is_config_io) {
		uint32_t core_id = dev->hw_core_id;
		ctx->hw_stats[core_id].submit_enter_us = t_submit_enter;
		int32_t sync_hdls[CAM3AD_CSL_MAX_BUFFERS];
		bool    sync_is_dst[CAM3AD_CSL_MAX_BUFFERS];
		uint32_t sync_cnt = 0u;

		/* Helper inline deduplication: add cmd_bufs, reloc dsts, and reloc srcs. */
		for (uint32_t c = 0u; c < stored->num_cmds; c++) {
			int32_t h = stored->cmds[c].mem_handle;
			bool found = false;
			for (uint32_t k = 0u; k < sync_cnt; k++) {
				if (sync_hdls[k] == h) { sync_is_dst[k] = true; found = true; break; }
			}
			if (!found && sync_cnt < CAM3AD_CSL_MAX_BUFFERS) {
				sync_hdls[sync_cnt] = h;
				sync_is_dst[sync_cnt] = true;
				sync_cnt++;
			}
		}
		for (uint32_t r = 0u; r < stored->num_relocs; r++) {
			int32_t dh = stored->relocs[r].dst_buf_hdl;
			int32_t sh = stored->relocs[r].src_buf_hdl;
			bool found_d = false, found_s = false;
			for (uint32_t k = 0u; k < sync_cnt; k++) {
				if (sync_hdls[k] == dh) { sync_is_dst[k] = true; found_d = true; }
				if (sync_hdls[k] == sh) { found_s = true; }
			}
			if (!found_d && sync_cnt < CAM3AD_CSL_MAX_BUFFERS) {
				sync_hdls[sync_cnt] = dh;
				sync_is_dst[sync_cnt] = true;
				sync_cnt++;
				if (dh == sh) { found_s = true; }
			}
			if (!found_s && sync_cnt < CAM3AD_CSL_MAX_BUFFERS) {
				sync_hdls[sync_cnt] = sh;
				sync_is_dst[sync_cnt] = false;
				sync_cnt++;
			}
		}

		const uint64_t t_sync0 = csl_mono_us();
		int32_t  actual_sync_hdls[CAM3AD_CSL_MAX_BUFFERS];
		uint32_t actual_sync_cnt = 0u;
		for (uint32_t k = 0u; k < sync_cnt; k++) {
			struct csl_buf_slot *sb = find_buf_locked(ctx, sync_hdls[k]);
			if (sb == NULL || !sb->hw_backed || sb->cpu_va == NULL || sb->size == 0u) {
				continue;
			}
			/* NEVER overwrite hardware-written intermediate pyramid / NV12 output DMA memory! */
			if (sb->hw_owned) {
				continue;
			}
			/* Skip untouched FW scratch & IO / SCRATCH_IO buffers (zeroed in kernel or explicitly synced). */
			if (!sync_is_dst[k] && (sb->is_fw_scratch || sb->region == CAM3AD_CSL_REGION_IO)) {
				continue;
			}
			int wrc = ctx->hw.buf_write(ctx->hw.user_ctx, sb->hw_buf_id, 0u,
			    sb->cpu_va, (uint32_t)sb->size);
			if (wrc != 0) {
				hw_rc = CAM3AD_CSL_EFAILED;
				break;
			}
			add_unique_hdl(actual_sync_hdls, &actual_sync_cnt, sync_hdls[k]);
			ctx->hw_stats[core_id].bufs_synced++;
			ctx->hw_stats[core_id].bytes_synced += sb->size;
		}
		const uint64_t t_sync1 = csl_mono_us();
		if (t_sync1 >= t_sync0) {
			ctx->hw_stats[core_id].sync_us += (uint32_t)(t_sync1 - t_sync0);
		}

		if (hw_rc == CAM3AD_CSL_SUCCESS) {
			if (dev->hw_fw_handle == 0u || stored->spectra.indirect_iova == 0u) {
				hw_rc = CAM3AD_CSL_EINVALIDSTATE;
			} else {
				uint32_t err_type = 0u, rtt_us = 0u, smmu_fsr = 0u, pfault_info = 0u;
				const uint64_t t_fp0 = csl_mono_us();
				int frc = ctx->hw.frame_process(ctx->hw.user_ctx, core_id,
				    dev->hw_fw_handle, stored->spectra.indirect_iova,
				    stored->request_id, &err_type, &rtt_us, &smmu_fsr, &pfault_info);
				const uint64_t t_fp1 = csl_mono_us();
				ctx->hw_stats[core_id].core_id = core_id;
				ctx->hw_stats[core_id].fw_handle = dev->hw_fw_handle;
				ctx->hw_stats[core_id].frm_rtt_us = rtt_us;
				ctx->hw_stats[core_id].ioctl_wall_us =
				    (t_fp1 >= t_fp0) ? (uint32_t)(t_fp1 - t_fp0) : 0u;
				ctx->hw_stats[core_id].frm_err_type = err_type;
				ctx->hw_stats[core_id].frm_smmu_fsr = smmu_fsr;
				ctx->hw_stats[core_id].frm_pfault_info = pfault_info;
				ctx->hw_stats[core_id].frames_submitted++;
				if (frc != 0 || err_type != 0u ||
				    (smmu_fsr & CAM3AD_CSL_SMMU_FAULT_MASK) != 0u ||
				    pfault_info != 0u) {
					hw_rc = CAM3AD_CSL_EFAILED;
				}
			}
		}
		ctx->hw_stats[core_id].submit_exit_us = csl_mono_us();

		/* Capture lightweight warm-replay descriptor on successful HW frame dispatch
		 * (tracks every cmd, reloc, and io_config handle so any release auto-invalidates). */
		if (core_id < CAM3AD_CSL_CORE_COUNT) {
			if (hw_rc == CAM3AD_CSL_SUCCESS && dev->hw_fw_handle != 0u &&
			    stored->spectra.indirect_iova != 0u &&
			    stored->num_cmds > 0u && stored->cmds != NULL) {
				uint32_t primary_idx = (stored->kmd_cmd_buf_index < stored->num_cmds)
				    ? stored->kmd_cmd_buf_index : 0u;
				const cam3ad_csl_cmd_rec_t *c0 = &stored->cmds[primary_idx];
				uint32_t kmd_off = (stored->kmd_cmd_buf_index < stored->num_cmds &&
				    stored->kmd_cmd_buf_offset <= c0->length)
				    ? stored->kmd_cmd_buf_offset : 0u;
				struct csl_warm_replay_desc *wr = &ctx->warm_replay[core_id];
				memset(wr, 0, sizeof(*wr));
				wr->valid         = true;
				wr->core_id       = core_id;
				wr->hDevice       = hDevice;
				wr->hw_fw_handle  = dev->hw_fw_handle;
				wr->indirect_iova = stored->spectra.indirect_iova;
				wr->cmd0_buf_hdl  = c0->mem_handle;
				wr->cmd0_offset   = c0->offset + kmd_off;
				wr->cmd0_length   = c0->length - kmd_off;
				wr->sync_cnt      = actual_sync_cnt;
				if (actual_sync_cnt > 0u) {
					memcpy(wr->sync_hdls, actual_sync_hdls,
					    (size_t)actual_sync_cnt * sizeof(int32_t));
				}
				for (uint32_t k = 0u; k < sync_cnt; k++) {
					add_unique_hdl(wr->dep_hdls, &wr->dep_cnt, sync_hdls[k]);
				}
				for (uint32_t i = 0u; i < pkt_hdr.num_io_configs; i++) {
					cam3ad_cam_buf_io_cfg_t io;
					memcpy(&io, payload_ptr + pkt_hdr.io_configs_offset +
					    (size_t)i * sizeof(io), sizeof(io));
					for (uint32_t p = 0u; p < CAM3AD_CSL_MAX_PLANES; p++) {
						if (io.mem_handle[p] > 0) {
							add_unique_hdl(wr->dep_hdls, &wr->dep_cnt,
							    io.mem_handle[p]);
						}
					}
				}
			} else {
				invalidate_warm_replay_core_locked(ctx, core_id);
			}
		}
	}

	cam3ad_csl_submit_cb_t cb_fn = ctx->submit_cb;
	void *cb_user = ctx->submit_cb_user;
	int cb_rc = hw_rc;
	if (cb_rc == CAM3AD_CSL_SUCCESS && cb_fn != NULL) {
		cb_rc = cb_fn(stored, cb_user);
	}
	pthread_mutex_unlock(&ctx->lock);
	return cb_rc;
}

/* ---- 13 Bit-Exact Titan 980 CDM Encoders / Sizers (libcamxcsl.so:0x30be0..0x310a0) ---- */
uint32_t
cam3ad_csl_cdm_get_cmd_header_size(uint32_t cmd_type)
{
	static const uint32_t k_hdr_words[12] = {
		0u, /* 0: reserved */
		3u, /* 1: DMI */
		0u, /* 2: reserved */
		2u, /* 3: REG_CONT */
		1u, /* 4: REG_RANDOM */
		2u, /* 5: BUFF_INDIRECT */
		2u, /* 6: GEN_IRQ */
		3u, /* 7: WAIT_EVENT */
		1u, /* 8: CHANGE_BASE */
		1u, /* 9: PERF_CTRL */
		3u, /* 10: DMI32 */
		3u, /* 11: DMI64 */
	};
	return (cmd_type < 12u) ? k_hdr_words[cmd_type] : 0u;
}

uint32_t cam3ad_csl_cdm_offsetof_dmi_addr(void)      { return 4u; }
uint32_t cam3ad_csl_cdm_offsetof_indirect_addr(void) { return 4u; }
uint32_t cam3ad_csl_cdm_required_size_changebase(void) { return 1u; }
uint32_t cam3ad_csl_cdm_required_size_dmi(void)        { return 3u; }
uint32_t cam3ad_csl_cdm_required_size_indirect(void)   { return 2u; }

uint32_t
cam3ad_csl_cdm_required_size_reg_continuous(uint32_t count)
{
	return count + 2u;
}

uint32_t
cam3ad_csl_cdm_required_size_reg_random(uint32_t count)
{
	return count * 2u + 1u;
}

uint32_t *
cam3ad_csl_cdm_write_changebase(uint32_t *p, uint32_t base)
{
	if (p == NULL) {
		return NULL;
	}
	p[0] = (CAM3AD_CSL_CDM_CMD_CHANGE_BASE << 24) | (base & 0x00ffffffu);
	return p + 1;
}

uint32_t *
cam3ad_csl_cdm_write_regcontinuous(uint32_t *p, uint32_t offset, uint32_t count, const uint32_t *vals)
{
	if (p == NULL) {
		return NULL;
	}
	p[0] = (CAM3AD_CSL_CDM_CMD_REG_CONT << 24) | (count & 0xffffu);
	p[1] = offset & 0x00ffffffu;
	if (count > 0u && vals != NULL) {
		memcpy(p + 2, vals, (size_t)count * sizeof(uint32_t));
	}
	return p + 2u + count;
}

uint32_t *
cam3ad_csl_cdm_write_regrandom(uint32_t *p, uint32_t count, const uint32_t *pairs)
{
	if (p == NULL) {
		return NULL;
	}
	p[0] = (CAM3AD_CSL_CDM_CMD_REG_RANDOM << 24) | (count & 0xffffu);
	if (count > 0u && pairs != NULL) {
		memcpy(p + 1, pairs, (size_t)count * 2u * sizeof(uint32_t));
	}
	return p + 1u + 2u * count;
}

uint32_t *
cam3ad_csl_cdm_write_dmi(uint32_t *p, uint8_t dmi_cmd, uint32_t dmi_addr, uint8_t dmi_sel,
    uint32_t data_iova, uint32_t len)
{
	if (p == NULL) {
		return NULL;
	}
	uint32_t enc_len = (len > 0u) ? ((len - 1u) & 0xffffu) : 0u;
	p[0] = ((uint32_t)dmi_cmd << 24) | enc_len;
	p[1] = data_iova;
	p[2] = ((uint32_t)dmi_sel << 24) | (dmi_addr & 0x00ffffffu);
	return p + 3;
}

uint32_t *
cam3ad_csl_cdm_write_indirect(uint32_t *p, uint32_t iova, uint32_t len)
{
	if (p == NULL) {
		return NULL;
	}
	uint32_t enc_len = (len > 0u) ? ((len - 1u) & 0xffffu) : 0u;
	p[0] = (CAM3AD_CSL_CDM_CMD_BUFF_INDIRECT << 24) | enc_len;
	p[1] = iova;
	return p + 2;
}

/* ---- Bionic-Safe pthread_rwlock_* Pointer Overlay (56 B Bionic vs 200 B Darwin) ---- */
#define CAM3AD_BIONIC_RWL_MAGIC 0x4252574cu /* "BRWL" */

struct bionic_rwlock_slot {
	uint32_t          init_word;
	uint32_t          magic;
	pthread_rwlock_t *real;
};

static pthread_mutex_t g_rwl_init_mtx = PTHREAD_MUTEX_INITIALIZER;

static pthread_rwlock_t *
bionic_rwlock_ensure(void *vrw)
{
	if (vrw == NULL) {
		return NULL;
	}
	struct bionic_rwlock_slot *s = (struct bionic_rwlock_slot *)vrw;
	if (__atomic_load_n(&s->magic, __ATOMIC_ACQUIRE) == CAM3AD_BIONIC_RWL_MAGIC &&
	    s->real != NULL) {
		return s->real;
	}
	pthread_mutex_lock(&g_rwl_init_mtx);
	if (s->magic != CAM3AD_BIONIC_RWL_MAGIC || s->real == NULL) {
		pthread_rwlock_t *rw = calloc(1, sizeof(*rw));
		if (rw != NULL) {
			if (pthread_rwlock_init(rw, NULL) != 0) {
				free(rw);
				rw = NULL;
			}
		}
		if (rw != NULL) {
			s->real = rw;
			__atomic_store_n(&s->magic, CAM3AD_BIONIC_RWL_MAGIC, __ATOMIC_RELEASE);
		}
	}
	pthread_rwlock_t *ret = s->real;
	pthread_mutex_unlock(&g_rwl_init_mtx);
	return ret;
}

int
cam3ad_bionic_rwlock_init(void *vrw, const void *attr)
{
	(void)attr;
	if (vrw == NULL) {
		return EINVAL;
	}
	struct bionic_rwlock_slot *s = (struct bionic_rwlock_slot *)vrw;
	memset(s, 0, sizeof(*s));
	return (bionic_rwlock_ensure(vrw) != NULL) ? 0 : ENOMEM;
}

int
cam3ad_bionic_rwlock_destroy(void *vrw)
{
	if (vrw == NULL) {
		return EINVAL;
	}
	struct bionic_rwlock_slot *s = (struct bionic_rwlock_slot *)vrw;
	pthread_mutex_lock(&g_rwl_init_mtx);
	if (s->magic == CAM3AD_BIONIC_RWL_MAGIC && s->real != NULL) {
		pthread_rwlock_t *rw = s->real;
		s->real = NULL;
		__atomic_store_n(&s->magic, 0u, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&g_rwl_init_mtx);
		pthread_rwlock_destroy(rw);
		free(rw);
		return 0;
	}
	pthread_mutex_unlock(&g_rwl_init_mtx);
	return 0;
}

int
cam3ad_bionic_rwlock_rdlock(void *vrw)
{
	pthread_rwlock_t *rw = bionic_rwlock_ensure(vrw);
	return (rw != NULL) ? pthread_rwlock_rdlock(rw) : EINVAL;
}

int
cam3ad_bionic_rwlock_wrlock(void *vrw)
{
	pthread_rwlock_t *rw = bionic_rwlock_ensure(vrw);
	return (rw != NULL) ? pthread_rwlock_wrlock(rw) : EINVAL;
}

int
cam3ad_bionic_rwlock_unlock(void *vrw)
{
	pthread_rwlock_t *rw = bionic_rwlock_ensure(vrw);
	return (rw != NULL) ? pthread_rwlock_unlock(rw) : EINVAL;
}

/* ---- No-op Debug Dump Stubs for CamX::ISPCffDump::* & CamX::SimInputGenUtil::* ---- */
#ifndef CAM3AD_CSL_SHIM_HOST_TEST
static int
cam3ad_csl_noop_ok(void)
{
	return CAM3AD_CSL_SUCCESS;
}

static void
cam3ad_csl_noop_void(void)
{
}

int
cam3ad_csl_shim_register(bionic_elf_ctx_t *elf)
{
	if (elf == NULL) {
		return -1;
	}
	static const struct {
		const char *name;
		void       *addr;
		int         tier;
	} k_shims[] = {
		/* 13 CSL* core interception shims */
		{ "CSLAcquireDevice",          (void *)cam3ad_csl_acquire_device,       BIONIC_SHIM_CORE },
		{ "CSLReleaseDevice",          (void *)cam3ad_csl_release_device,       BIONIC_SHIM_CORE },
		{ "CSLAlloc",                  (void *)cam3ad_csl_alloc,                BIONIC_SHIM_CORE },
		{ "CSLReleaseBuffer",          (void *)cam3ad_csl_release_buffer,       BIONIC_SHIM_CORE },
		{ "CSLReleaseBufferForced",    (void *)cam3ad_csl_release_buffer_forced,BIONIC_SHIM_CORE },
		{ "CSLMapBuffer",              (void *)cam3ad_csl_map_buffer,           BIONIC_SHIM_CORE },
		{ "CSLGetBufferInfo",          (void *)cam3ad_csl_get_buffer_info,      BIONIC_SHIM_CORE },
		{ "CSLBufferCPUAccess",        (void *)cam3ad_csl_buffer_cpu_access,    BIONIC_SHIM_CORE },
		{ "CSLBufferCacheOp",          (void *)cam3ad_csl_buffer_cache_op,      BIONIC_SHIM_CORE },
		{ "CSLCreatePrivateFence",     (void *)cam3ad_csl_create_private_fence, BIONIC_SHIM_CORE },
		{ "CSLQueryDeviceCapabilities",(void *)cam3ad_csl_query_device_caps,    BIONIC_SHIM_CORE },
		{ "CSLQueryCameraPlatform",    (void *)cam3ad_csl_query_camera_platform,BIONIC_SHIM_CORE },
		{ "CSLSubmit",                 (void *)cam3ad_csl_submit,               BIONIC_SHIM_CORE },

		/* 13 Bit-exact Titan 980 CDM encoders & sizers */
		{ "cdm_get_cmd_header_size",          (void *)cam3ad_csl_cdm_get_cmd_header_size,          BIONIC_SHIM_CORE },
		{ "cdm_offsetof_dmi_addr",            (void *)cam3ad_csl_cdm_offsetof_dmi_addr,            BIONIC_SHIM_CORE },
		{ "cdm_offsetof_indirect_addr",       (void *)cam3ad_csl_cdm_offsetof_indirect_addr,       BIONIC_SHIM_CORE },
		{ "cdm_required_size_changebase",     (void *)cam3ad_csl_cdm_required_size_changebase,     BIONIC_SHIM_CORE },
		{ "cdm_required_size_dmi",            (void *)cam3ad_csl_cdm_required_size_dmi,            BIONIC_SHIM_CORE },
		{ "cdm_required_size_indirect",       (void *)cam3ad_csl_cdm_required_size_indirect,       BIONIC_SHIM_CORE },
		{ "cdm_required_size_reg_continuous", (void *)cam3ad_csl_cdm_required_size_reg_continuous, BIONIC_SHIM_CORE },
		{ "cdm_required_size_reg_random",     (void *)cam3ad_csl_cdm_required_size_reg_random,     BIONIC_SHIM_CORE },
		{ "cdm_write_changebase",             (void *)cam3ad_csl_cdm_write_changebase,             BIONIC_SHIM_CORE },
		{ "cdm_write_regcontinuous",          (void *)cam3ad_csl_cdm_write_regcontinuous,          BIONIC_SHIM_CORE },
		{ "cdm_write_regrandom",              (void *)cam3ad_csl_cdm_write_regrandom,              BIONIC_SHIM_CORE },
		{ "cdm_write_dmi",                    (void *)cam3ad_csl_cdm_write_dmi,                    BIONIC_SHIM_CORE },
		{ "cdm_write_indirect",               (void *)cam3ad_csl_cdm_write_indirect,               BIONIC_SHIM_CORE },

		/* 5 Bionic-safe pthread_rwlock_* shims (closes libipebpsstriping*.so 32/32 undefs) */
		{ "pthread_rwlock_init",    (void *)cam3ad_bionic_rwlock_init,    BIONIC_SHIM_CORE },
		{ "pthread_rwlock_destroy", (void *)cam3ad_bionic_rwlock_destroy, BIONIC_SHIM_CORE },
		{ "pthread_rwlock_rdlock",  (void *)cam3ad_bionic_rwlock_rdlock,  BIONIC_SHIM_CORE },
		{ "pthread_rwlock_wrlock",  (void *)cam3ad_bionic_rwlock_wrlock,  BIONIC_SHIM_CORE },
		{ "pthread_rwlock_unlock",  (void *)cam3ad_bionic_rwlock_unlock,  BIONIC_SHIM_CORE },

		/* 14 CamX::ISPCffDump::* & CamX::SimInputGenUtil::* debug dump no-op stubs */
		{ "_ZN4CamX10ISPCffDump11DumpCmdDataEPNS_9CmdBufferE",
		  (void *)cam3ad_csl_noop_void, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX10ISPCffDump11DumpLutDataEPNS_9CmdBufferERNSt3__16vectorIS2_NS3_9allocatorIS2_EEEERNS4_IjNS5_IjEEEE",
		  (void *)cam3ad_csl_noop_void, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX10ISPCffDump14DumpIPECmdDataEPNS_9CmdBufferENSt3__113unordered_mapIjjNS3_4hashIjEENS3_8equal_toIjEENS3_9allocatorINS3_4pairIKjjEEEEEEj",
		  (void *)cam3ad_csl_noop_void, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX10ISPCffDump14DumpIPELutDataEPNS_9CmdBufferERNSt3__16vectorIS2_NS3_9allocatorIS2_EEEERNS4_IjNS5_IjEEEENS3_13unordered_mapIjjNS3_4hashIjEENS3_8equal_toIjEENS5_INS3_4pairIKjjEEEEEEj",
		  (void *)cam3ad_csl_noop_void, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX10ISPCffDump17DumpModuleCfgDataERjS1_",
		  (void *)cam3ad_csl_noop_void, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX10ISPCffDump7DumpEOFEv",
		  (void *)cam3ad_csl_noop_void, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX10ISPCffDump8StopDumpEv",
		  (void *)cam3ad_csl_noop_void, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX10ISPCffDump9StartDumpEPc",
		  (void *)cam3ad_csl_noop_void, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX10ISPCffDumpC1ERj",
		  (void *)cam3ad_csl_noop_void, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX10ISPCffDumpD1Ev",
		  (void *)cam3ad_csl_noop_void, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX15SimInputGenUtil11WriteToFileEPNS_12SimInputInfoE",
		  (void *)cam3ad_csl_noop_ok, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX15SimInputGenUtil20GetDebugDataDumpPathEPcjRm12CamxDateTime",
		  (void *)cam3ad_csl_noop_ok, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX15SimInputGenUtil6CreateENS_8NodeTypeEjiPPNS_12SimInputInfoE",
		  (void *)cam3ad_csl_noop_ok, BIONIC_SHIM_FALLBACK },
		{ "_ZN4CamX15SimInputGenUtil7DestroyEPNS_12SimInputInfoE",
		  (void *)cam3ad_csl_noop_void, BIONIC_SHIM_FALLBACK },
	};

	const size_t n = sizeof(k_shims) / sizeof(k_shims[0]);
	for (size_t i = 0; i < n; i++) {
		if (bionic_elf_add_shim(elf, k_shims[i].name, k_shims[i].addr, k_shims[i].tier) != 0) {
			return -1;
		}
	}
	return (int)n;
}
#endif /* !CAM3AD_CSL_SHIM_HOST_TEST */
