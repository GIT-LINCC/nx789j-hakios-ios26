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
#if !defined(__APPLE__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "cam3ad_csl_shim.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Internal Device & Buffer Tables ---- */
struct csl_dev_slot {
	bool                  used;
	int32_t               hSession;
	int32_t               hDevice;
	int32_t               devIndex;
	cam3ad_csl_dev_kind_t kind;
	char                  name[64];
};

struct csl_buf_slot {
	bool     used;
	bool     owns_mem;
	int32_t  hBuffer;
	int32_t  fd;
	void    *cpu_va;
	uint32_t iova;
	uint32_t region;
	uint64_t size;
	uint32_t flags;
	char     name[64];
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

static uint32_t
choose_alloc_region(const cam3ad_csl_shim_ctx_t *ctx, const char *name,
    const int32_t *phDevices, uint32_t numDevices)
{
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
	for (uint32_t i = 0; i < CAM3AD_CSL_MAX_CAPTURES; i++) {
		free_captured_pkt_locked(&ctx->caps[i]);
	}
	ctx->cap_head = 0u;
	ctx->cap_count = 0u;
	for (uint32_t i = 0; i < CAM3AD_CSL_MAX_BUFFERS; i++) {
		if (ctx->bufs[i].used && ctx->bufs[i].owns_mem) {
			free(ctx->bufs[i].cpu_va);
		}
		ctx->bufs[i].used = false;
		ctx->bufs[i].cpu_va = NULL;
	}
	pthread_mutex_unlock(&ctx->lock);
	pthread_mutex_destroy(&ctx->lock);
	free(ctx);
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

	uint32_t op_low = pkt->op_code & 0xffu;
	out_plan->is_config_io = (op_low == CAM3AD_PKT_OPCODE_INIT_DEV ||
	    op_low == CAM3AD_PKT_OPCODE_CONFIG_DEV ||
	    pkt->op_code == CAM3AD_PKT_OPCODE_OFE_CONFIG ||
	    pkt->op_code == CAM3AD_PKT_OPCODE_IPE_CONFIG);

	for (uint32_t i = 0; i < pkt->num_cmds; i++) {
		out_plan->total_cdm_cmds += pkt->cmds[i].cdm_cmd_count;
		out_plan->total_dmi_tables += pkt->cmds[i].cdm_dmi_count;
		out_plan->total_reg_writes += pkt->cmds[i].cdm_reg_writes;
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
	(void)pResource;
	(void)numResources;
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
	if (pName != NULL) {
		snprintf(slot->name, sizeof(slot->name), "%s", pName);
	}
	*phDevice = slot->hDevice;
	pthread_mutex_unlock(&ctx->lock);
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
	if (posix_memalign(&mem, req_align, size) != 0 || mem == NULL) {
		return CAM3AD_CSL_ENOMEMORY;
	}
	memset(mem, 0, size);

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
		free(mem);
		return CAM3AD_CSL_ENOMEMORY;
	}
	uint32_t region = choose_alloc_region(ctx, pName, phDevices, numDevices);
	uint32_t iova = 0u;
	if (!alloc_virtual_iova_locked(ctx, region, size, &iova)) {
		pthread_mutex_unlock(&ctx->lock);
		free(mem);
		return CAM3AD_CSL_ENOMEMORY;
	}

	memset(slot, 0, sizeof(*slot));
	slot->used = true;
	slot->owns_mem = true;
	slot->hBuffer = ctx->next_buf_hdl++;
	slot->fd = ctx->next_fd++;
	slot->cpu_va = mem;
	slot->iova = iova;
	slot->region = region;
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
	void *to_free = slot->owns_mem ? slot->cpu_va : NULL;
	slot->used = false;
	slot->owns_mem = false;
	slot->cpu_va = NULL;
	pthread_mutex_unlock(&ctx->lock);
	free(to_free);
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
	if (ctx == NULL || pCaps == NULL || capsSize < 4u) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	pthread_mutex_lock(&ctx->lock);
	struct csl_dev_slot *dev = find_dev_locked(ctx, hDevice);
	if (dev == NULL) {
		pthread_mutex_unlock(&ctx->lock);
		return CAM3AD_CSL_EINVALIDARG;
	}
	cam3ad_csl_dev_kind_t kind = dev->kind;
	pthread_mutex_unlock(&ctx->lock);

	memset(pCaps, 0, capsSize);
	uint8_t *b = (uint8_t *)pCaps;
	uint32_t ver = CAM3AD_CSL_TITAN980_HW_VER;
	memcpy(b, &ver, sizeof(ver));

	/*
	 * Verified against RedMagic 10 Pro libcamxhwlipedriver.so:0x1731c4..0x173254:
	 * passes capsSize == 0x168 (360 B) and inspects:
	 *   +0x14c (u32): non-zero -> valid HW caps present
	 *   +0x150 (u8):  bit 0 set -> Titan 980 IPE feature bit
	 *   +0x154 (u32): == 2 -> dual-IPE680 hardware core topology
	 */
	if (capsSize >= 0x158u) {
		uint32_t v14c = 1u;
		uint8_t  v150 = 1u;
		uint32_t v154 = (kind == CAM3AD_CSL_DEV_OFE) ? 1u : 2u;
		memcpy(b + 0x14cu, &v14c, sizeof(v14c));
		b[0x150u] = v150;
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
	uint32_t ver = CAM3AD_CSL_TITAN980_HW_VER;
	memcpy(pPlatform, &ver, sizeof(ver));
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
	if (pkt_hdr.num_io_configs > 0u) {
		cap.ios = calloc(pkt_hdr.num_io_configs, sizeof(*cap.ios));
		if (cap.ios == NULL) {
			free_captured_pkt_locked(&cap);
			pthread_mutex_unlock(&ctx->lock);
			return CAM3AD_CSL_ENOMEMORY;
		}
		cap.num_ios = pkt_hdr.num_io_configs;
	}

	/* Phase 2: Apply all cam_patch_desc IOVA relocations (matching Qualcomm KMD cam_packet_util). */
	for (uint32_t i = 0; i < pkt_hdr.num_patches; i++) {
		cam3ad_cam_patch_desc_t pd;
		memcpy(&pd, payload_ptr + pkt_hdr.patch_offset + (size_t)i * sizeof(pd), sizeof(pd));
		struct csl_buf_slot *dst = find_buf_locked(ctx, pd.dst_buf_hdl);
		struct csl_buf_slot *src = find_buf_locked(ctx, pd.src_buf_hdl);

		uint32_t orig_word = 0u;
		uint8_t *dst_ptr = (uint8_t *)dst->cpu_va + pd.dst_offset;
		memcpy(&orig_word, dst_ptr, sizeof(orig_word));
		uint32_t patched_iova = src->iova + pd.src_offset;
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
		if (cd.length > 0u) {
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

	/* Phase 4: Record IO configs and resolve per-plane SMMU IOVAs. */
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

	cam3ad_csl_build_spectra_plan(&cap, &cap.spectra);
	ctx->total_submits++;

	/* Store into ring buffer (evicting oldest if full). */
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

	cam3ad_csl_submit_cb_t cb_fn = ctx->submit_cb;
	void *cb_user = ctx->submit_cb_user;
	const cam3ad_csl_shim_pkt_t *stored = &ctx->caps[dst_slot];
	int cb_rc = CAM3AD_CSL_SUCCESS;
	if (cb_fn != NULL) {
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
