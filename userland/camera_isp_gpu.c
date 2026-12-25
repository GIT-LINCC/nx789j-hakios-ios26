// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Adreno 830 Vulkan Compute ISP acceleration for SM8750 NX789J.
 * Dynamically loads Turnip ICD (/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib)
 * via dlopen + vkGetInstanceProcAddr, completely independent of Metal/NSBundle hooks.
 */
#include <dlfcn.h>
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "camera_isp_gpu.h"

_Static_assert(sizeof(struct isp_gpu_params) == 128u + 221u * 16u,
    "isp_gpu_params must match std140 UBO layout");

/* Populate std140 UBO from struct isp + frame metadata (pure math, host-testable). */
bool
isp_gpu_fill_params(struct isp_gpu_params *p, const struct isp *isp,
    const struct redwood_camera_frame *f, uint32_t out_w, uint32_t out_h,
    size_t y_stride, size_t uv_stride, bool video_range, bool still)
{
	if (p == NULL || isp == NULL || f == NULL) {
		return false;
	}
	if (f->width < 4u || f->height < 4u || f->stride == 0 ||
	    out_w < 64u || out_h < 64u || (out_w & 3u) != 0 || (out_h & 1u) != 0 ||
	    (y_stride & 3u) != 0 || (uv_stride & 3u) != 0 ||
	    y_stride < out_w || uv_stride < out_w) {
		return false;
	}

	memset(p, 0, sizeof(*p));
	p->raw_w = f->width;
	p->raw_h = f->height;
	p->raw_stride = f->stride;
	p->black = f->black;
	p->bayer = f->bayer & 3u;
	p->out_w = out_w;
	p->out_h = out_h;
	p->y_stride_u32 = (uint32_t)(y_stride >> 2);
	p->uv_stride_u32 = (uint32_t)(uv_stride >> 2);
	p->video_range = video_range ? 1u : 0u;
	p->lsc_on = isp->lsc.on ? 1u : 0u;

	if (isp->rotate_deg == 90) {
		p->rot_mode = 1u;
	} else if (isp->rotate_deg == 270) {
		p->rot_mode = 3u;
	} else if (isp->turned || isp->rotate_deg == 180) {
		p->rot_mode = 2u;
	} else {
		p->rot_mode = 0u;
	}

	float zoom = isp->zoom >= 1.0f ? isp->zoom : 1.0f;
	if (p->rot_mode == 1u || p->rot_mode == 3u) {
		uint32_t eff_w = still ? f->height : (f->height / 2u);
		uint32_t eff_h = still ? f->width : (f->width / 2u);
		uint32_t cw = eff_w, ch = eff_h;
		if ((uint64_t)eff_w * out_h > (uint64_t)eff_h * out_w) {
			cw = (uint32_t)((uint64_t)eff_h * out_w / out_h);
		} else {
			ch = (uint32_t)((uint64_t)eff_w * out_h / out_w);
		}
		cw = (uint32_t)((float)cw / zoom);
		ch = (uint32_t)((float)ch / zoom);
		uint32_t min_c = still ? 4u : 2u;
		if (cw < min_c) cw = min_c;
		if (ch < min_c) ch = min_c;
		if (cw > eff_w) cw = eff_w;
		if (ch > eff_h) ch = eff_h;
		p->crop_x0 = (float)((eff_w - cw) / 2u);
		p->crop_y0 = (float)((eff_h - ch) / 2u);
		p->step_x = (float)cw / (float)out_w;
		p->step_y = (float)ch / (float)out_h;
	} else {
		uint32_t cells_w = f->width / 2u;
		uint32_t cells_h = f->height / 2u;
		uint32_t cw, ch;
		if ((uint64_t)out_w * cells_h > (uint64_t)out_h * cells_w) {
			cw = cells_w;
			ch = (uint32_t)((uint64_t)cells_w * out_h / out_w);
		} else {
			ch = cells_h;
			cw = (uint32_t)((uint64_t)cells_h * out_w / out_h);
		}
		cw = (uint32_t)((float)cw / zoom);
		ch = (uint32_t)((float)ch / zoom);
		if (cw < 2u) cw = 2u;
		if (ch < 2u) ch = 2u;
		uint32_t x0 = (cells_w - cw) / 2u;
		uint32_t y0 = (cells_h - ch) / 2u;
		if (still) {
			p->crop_x0 = 2.0f * (float)x0;
			p->crop_y0 = 2.0f * (float)y0;
			p->step_x = (2.0f * (float)cw) / (float)out_w;
			p->step_y = (2.0f * (float)ch) / (float)out_h;
		} else {
			p->crop_x0 = (float)x0;
			p->crop_y0 = (float)y0;
			p->step_x = (float)cw / (float)out_w;
			p->step_y = (float)ch / (float)out_h;
		}
	}

	float inv_white = 1.0f / (float)(f->black < 1023u ? (1023u - f->black) : 1u);
	float dig = isp->digital > 0.0f ? isp->digital : 1.0f;
	float base_m[3][3];
	for (int j = 0; j < 3; j++) {
		float scale = isp->wb[j] * dig * inv_white;
		base_m[0][j] = isp->ccm[0][j] * scale;
		base_m[1][j] = isp->ccm[1][j] * scale;
		base_m[2][j] = isp->ccm[2][j] * scale;
	}
	/* Wave 21: Honor Display P3 (CIE 1931 D65) / BT.2020 linear output gamut identically to CPU pipe_init(). */
	if (isp->output_gamut == ISP_GAMUT_DISPLAY_P3 || isp->output_gamut == ISP_GAMUT_BT2020) {
		static const float k_srgb_to_p3[3][3] = {
			{ 0.8224620f, 0.1775380f, 0.0000000f },
			{ 0.0331942f, 0.9668058f, 0.0000000f },
			{ 0.0170826f, 0.0723974f, 0.9105200f },
		};
		static const float k_709_to_2020[3][3] = {
			{ 0.6274039f, 0.3292830f, 0.0433131f },
			{ 0.0690973f, 0.9195404f, 0.0113623f },
			{ 0.0163914f, 0.0880133f, 0.8955953f },
		};
		const float (*gm)[3] = (isp->output_gamut == ISP_GAMUT_DISPLAY_P3) ? k_srgb_to_p3 : k_709_to_2020;
		for (int j = 0; j < 3; j++) {
			p->m0[j] = gm[0][0] * base_m[0][j] + gm[0][1] * base_m[1][j] + gm[0][2] * base_m[2][j];
			p->m1[j] = gm[1][0] * base_m[0][j] + gm[1][1] * base_m[1][j] + gm[1][2] * base_m[2][j];
			p->m2[j] = gm[2][0] * base_m[0][j] + gm[2][1] * base_m[1][j] + gm[2][2] * base_m[2][j];
		}
	} else {
		for (int j = 0; j < 3; j++) {
			p->m0[j] = base_m[0][j];
			p->m1[j] = base_m[1][j];
			p->m2[j] = base_m[2][j];
		}
	}
	p->m0[3] = isp->drc >= 1.0f ? isp->drc : 1.0f;

	float eff_gain = (f->gain_unity > 0 && f->gain > 0) ?
	    ((float)f->gain / (float)f->gain_unity) * dig : 1.0f;
	if (eff_gain < 1.0f) eff_gain = 1.0f;
	if (eff_gain > 64.0f) eff_gain = 64.0f;
	p->m1[3] = eff_gain;

	int cth, yth, coring, dn_q8, usm_q8;
	if (!still) {
		cth = (int)(22.0f + eff_gain * 3.0f);
		if (cth < 24) cth = 24;
		if (cth > 72) cth = 72;
		yth = (int)(7.0f + eff_gain * 0.45f);
		if (yth < 8) yth = 8;
		if (yth > 14) yth = 14;
		coring = (int)(2.0f + eff_gain * 0.22f);
		if (coring < 2) coring = 2;
		if (coring > 5) coring = 5;
		float t_dn = (eff_gain - 1.5f) / 14.5f;
		if (t_dn < 0.0f) t_dn = 0.0f;
		if (t_dn > 1.0f) t_dn = 1.0f;
		dn_q8 = (int)(28.0f + t_dn * 60.0f + 0.5f);
		float t_usm = (eff_gain - 2.0f) / 14.0f;
		if (t_usm < 0.0f) t_usm = 0.0f;
		if (t_usm > 1.0f) t_usm = 1.0f;
		usm_q8 = (int)(156.0f - t_usm * 56.0f + 0.5f);
	} else {
		cth = (int)(14.0f + eff_gain * 3.0f);
		if (cth < 14) cth = 14;
		if (cth > 64) cth = 64;
		yth = (int)(9.0f + eff_gain * 1.35f);
		if (yth < 10) yth = 10;
		if (yth > 38) yth = 38;
		coring = (int)(3.0f + eff_gain * 0.45f);
		if (coring < 3) coring = 3;
		if (coring > 12) coring = 12;
		float t_usm = (eff_gain - 2.0f) / 14.0f;
		if (t_usm < 0.0f) t_usm = 0.0f;
		if (t_usm > 1.0f) t_usm = 1.0f;
		usm_q8 = (int)(156.0f - t_usm * 104.0f + 0.5f);
		float t_dn = (eff_gain - 1.5f) / 12.5f;
		if (t_dn < 0.0f) t_dn = 0.0f;
		if (t_dn > 1.0f) t_dn = 1.0f;
		dn_q8 = (int)(72.0f + t_dn * 176.0f + 0.5f);
	}

	p->m2[3] = (float)yth;
	p->cth = cth;
	p->coring = coring;
	p->dn_q8 = dn_q8;
	p->usm_q8 = usm_q8;

	if (isp->lsc.on) {
		for (int ly = 0; ly < LSC_H; ly++) {
			for (int lx = 0; lx < LSC_W; lx++) {
				int idx = ly * LSC_W + lx;
				p->lsc[idx][0] = isp->lsc.gain[0][ly][lx];
				p->lsc[idx][1] = isp->lsc.gain[1][ly][lx];
				p->lsc[idx][2] = isp->lsc.gain[2][ly][lx];
				p->lsc[idx][3] = 1.0f;
			}
		}
	}
	return true;
}

#ifndef ISP_GPU_HOST_TEST

#include <sys/sysctl.h>
#include <mach/mach_time.h>
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan_core.h>
#include "camera_isp_spv.h"

#define ISP_GPU_SLOTS          2u   /* 0 = preview/video, 1 = still */
#define ISP_GPU_MAX_BUF_BYTES  (32u * 1024u * 1024u)
#define ISP_GPU_FENCE_NS       2000000000ULL /* 2 s safety timeout */

static void
isp_gpu_log(const char *fmt, ...)
{
	char line[320];
	va_list ap;

	va_start(ap, fmt);
	int n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n > 0) {
		size_t len = (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1u;
		(void)write(STDERR_FILENO, line, len);
	}
}

static uint64_t
isp_gpu_now_us(void)
{
	static mach_timebase_info_data_t tb;
	if (tb.denom == 0) {
		mach_timebase_info(&tb);
	}
	return (mach_absolute_time() * tb.numer) / (tb.denom * 1000ULL);
}

struct isp_vk_buf {
	VkBuffer       buf;
	VkDeviceMemory mem;
	void          *mapped;
	VkDeviceSize   size;
	bool           cached;
	bool           coherent;
};

struct isp_gpu_slot {
	pthread_mutex_t   lock;
	VkCommandPool     cmd_pool;
	VkCommandBuffer   cmd_buf;
	VkFence           fence;
	VkDescriptorPool  desc_pool;
	VkDescriptorSet   ds_main;     /* 4 bindings: UBO + raw + y + uv */
	VkDescriptorSet   ds_enhance;  /* 5 bindings: UBO + tmp_y + tmp_uv + out_y + out_uv */
	struct isp_vk_buf ubo;
	struct isp_vk_buf raw;
	struct isp_vk_buf tmp_y;
	struct isp_vk_buf tmp_uv;
	struct isp_vk_buf out_y;
	struct isp_vk_buf out_uv;
	uint64_t          frames;
	uint64_t          total_us;
	bool              ready;
};

struct isp_gpu_ctx {
	pthread_mutex_t   init_lock;
	pthread_mutex_t   queue_lock;
	bool              init_attempted;
	bool              available;
	bool              stills_only;
	void             *vk_lib;
	VkInstance        instance;
	VkPhysicalDevice  phys;
	VkDevice          device;
	VkQueue           queue;
	uint32_t          queue_family;
	VkPhysicalDeviceMemoryProperties mem_props;

	VkDescriptorSetLayout dsl_main;
	VkDescriptorSetLayout dsl_enhance;
	VkPipelineLayout  pl_main;
	VkPipelineLayout  pl_enhance;
	VkPipeline        pipe_preview;
	VkPipeline        pipe_still_mhc;
	VkPipeline        pipe_still_enh;

	struct isp_gpu_slot slots[ISP_GPU_SLOTS];

	/* Function pointers loaded from Turnip ICD */
	PFN_vkGetInstanceProcAddr        get_inst_proc;
	PFN_vkGetDeviceProcAddr          get_dev_proc;
	PFN_vkCreateInstance             create_instance;
	PFN_vkDestroyInstance            destroy_instance;
	PFN_vkEnumeratePhysicalDevices   enum_phys;
	PFN_vkGetPhysicalDeviceProperties get_phys_props;
	PFN_vkGetPhysicalDeviceMemoryProperties get_phys_mem;
	PFN_vkGetPhysicalDeviceQueueFamilyProperties get_qfam;
	PFN_vkCreateDevice               create_device;
	PFN_vkDestroyDevice              destroy_device;
	PFN_vkGetDeviceQueue             get_queue;
	PFN_vkCreateShaderModule         create_shader;
	PFN_vkDestroyShaderModule        destroy_shader;
	PFN_vkCreateDescriptorSetLayout  create_dsl;
	PFN_vkDestroyDescriptorSetLayout destroy_dsl;
	PFN_vkCreatePipelineLayout       create_pl;
	PFN_vkDestroyPipelineLayout      destroy_pl;
	PFN_vkCreateComputePipelines     create_pipes;
	PFN_vkDestroyPipeline            destroy_pipe;
	PFN_vkCreateDescriptorPool       create_dp;
	PFN_vkDestroyDescriptorPool      destroy_dp;
	PFN_vkAllocateDescriptorSets     alloc_ds;
	PFN_vkUpdateDescriptorSets       update_ds;
	PFN_vkCreateCommandPool          create_cp;
	PFN_vkDestroyCommandPool         destroy_cp;
	PFN_vkAllocateCommandBuffers     alloc_cb;
	PFN_vkResetCommandBuffer         reset_cb;
	PFN_vkBeginCommandBuffer         begin_cb;
	PFN_vkEndCommandBuffer           end_cb;
	PFN_vkCmdBindPipeline            cmd_bind_pipe;
	PFN_vkCmdBindDescriptorSets      cmd_bind_ds;
	PFN_vkCmdDispatch                cmd_dispatch;
	PFN_vkCmdPipelineBarrier         cmd_barrier;
	PFN_vkCreateFence                create_fence;
	PFN_vkDestroyFence               destroy_fence;
	PFN_vkResetFences                reset_fences;
	PFN_vkWaitForFences              wait_fences;
	PFN_vkQueueSubmit                queue_submit;
	PFN_vkDeviceWaitIdle             device_wait_idle;
	PFN_vkCreateBuffer               create_buf;
	PFN_vkDestroyBuffer              destroy_buf;
	PFN_vkGetBufferMemoryRequirements get_buf_req;
	PFN_vkAllocateMemory             alloc_mem;
	PFN_vkFreeMemory                 free_mem;
	PFN_vkBindBufferMemory           bind_buf_mem;
	PFN_vkMapMemory                  map_mem;
	PFN_vkUnmapMemory                unmap_mem;
	PFN_vkFlushMappedMemoryRanges    flush_mem;
	PFN_vkInvalidateMappedMemoryRanges invalidate_mem;
};

static struct isp_gpu_ctx g_gpu = {
	.init_lock = PTHREAD_MUTEX_INITIALIZER,
	.queue_lock = PTHREAD_MUTEX_INITIALIZER,
	.slots = {
		{ .lock = PTHREAD_MUTEX_INITIALIZER },
		{ .lock = PTHREAD_MUTEX_INITIALIZER },
	},
};

static bool
isp_gpu_check_policy(bool *stills_only)
{
	/*
	 * Default to still-only (12.2MP 4032x3024 5x5 MHC + denoise/USM: ~118 ms GPU vs ~420 ms CPU,
	 * 11.6x vs 1-thread CPU), keeping live 60/120 fps preview on zero-copy 8-thread CPU NEON (<3 ms)
	 * with zero GPU ring contention against backboardd. Set gpu_isp=all / REDWOOD_GPU_ISP=all to
	 * also offload preview/video frames to Adreno 830 Vulkan compute.
	 */
	*stills_only = true;
	const char *env = getenv("REDWOOD_GPU_ISP");
	if (env != NULL) {
		if (strcmp(env, "0") == 0) {
			return false;
		}
		if (strcmp(env, "all") == 0 || strcmp(env, "1") == 0) {
			*stills_only = false;
			return true;
		}
		if (strcmp(env, "still") == 0) {
			*stills_only = true;
			return true;
		}
	}
	char args[512];
	size_t len = sizeof(args) - 1u;
	if (sysctlbyname("kern.bootargs", args, &len, NULL, 0) == 0 && len < sizeof(args)) {
		args[len] = '\0';
		if (strstr(args, "gpu_isp=0") != NULL) {
			return false;
		}
		if (strstr(args, "gpu_isp=all") != NULL) {
			*stills_only = false;
		}
	}
	return true;
}

static int32_t
isp_vk_find_mem_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t type_bits,
    VkMemoryPropertyFlags want, VkMemoryPropertyFlags fallback)
{
	for (uint32_t i = 0; i < mp->memoryTypeCount; i++) {
		if ((type_bits & (1u << i)) &&
		    (mp->memoryTypes[i].propertyFlags & want) == want) {
			return (int32_t)i;
		}
	}
	for (uint32_t i = 0; i < mp->memoryTypeCount; i++) {
		if ((type_bits & (1u << i)) &&
		    (mp->memoryTypes[i].propertyFlags & fallback) == fallback) {
			return (int32_t)i;
		}
	}
	return -1;
}

static void
isp_vk_destroy_buf(struct isp_gpu_ctx *c, struct isp_vk_buf *b)
{
	if (b->mapped != NULL && b->mem != VK_NULL_HANDLE) {
		c->unmap_mem(c->device, b->mem);
		b->mapped = NULL;
	}
	if (b->buf != VK_NULL_HANDLE) {
		c->destroy_buf(c->device, b->buf, NULL);
		b->buf = VK_NULL_HANDLE;
	}
	if (b->mem != VK_NULL_HANDLE) {
		c->free_mem(c->device, b->mem, NULL);
		b->mem = VK_NULL_HANDLE;
	}
	b->size = 0;
	b->cached = false;
	b->coherent = false;
}

static bool
isp_vk_ensure_buf(struct isp_gpu_ctx *c, struct isp_vk_buf *b, VkDeviceSize need,
    VkBufferUsageFlags usage, VkMemoryPropertyFlags want, VkMemoryPropertyFlags fallback,
    bool do_map)
{
	if (need == 0 || need > ISP_GPU_MAX_BUF_BYTES) {
		return false;
	}
	if (b->buf != VK_NULL_HANDLE && b->size >= need) {
		return true;
	}
	isp_vk_destroy_buf(c, b);

	/* Round up to 256 KiB granularity to avoid realloc churn across modes */
	VkDeviceSize alloc_sz = (need + 0x3ffffULL) & ~0x3ffffULL;
	if (alloc_sz > ISP_GPU_MAX_BUF_BYTES) {
		alloc_sz = need;
	}
	VkBufferCreateInfo bci = {
		.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
		.size = alloc_sz,
		.usage = usage,
		.sharingMode = VK_SHARING_MODE_EXCLUSIVE,
	};
	if (c->create_buf(c->device, &bci, NULL, &b->buf) != VK_SUCCESS) {
		return false;
	}
	VkMemoryRequirements mr;
	c->get_buf_req(c->device, b->buf, &mr);
	int32_t mt = isp_vk_find_mem_type(&c->mem_props, mr.memoryTypeBits, want, fallback);
	if (mt < 0) {
		isp_vk_destroy_buf(c, b);
		return false;
	}
	VkMemoryAllocateInfo mai = {
		.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
		.allocationSize = mr.size,
		.memoryTypeIndex = (uint32_t)mt,
	};
	if (c->alloc_mem(c->device, &mai, NULL, &b->mem) != VK_SUCCESS) {
		isp_vk_destroy_buf(c, b);
		return false;
	}
	if (c->bind_buf_mem(c->device, b->buf, b->mem, 0) != VK_SUCCESS) {
		isp_vk_destroy_buf(c, b);
		return false;
	}
	VkMemoryPropertyFlags flags = c->mem_props.memoryTypes[mt].propertyFlags;
	b->cached = (flags & VK_MEMORY_PROPERTY_HOST_CACHED_BIT) != 0;
	b->coherent = (flags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) != 0;
	if (do_map) {
		if (c->map_mem(c->device, b->mem, 0, VK_WHOLE_SIZE, 0, &b->mapped) != VK_SUCCESS) {
			isp_vk_destroy_buf(c, b);
			return false;
		}
	}
	b->size = alloc_sz;
	return true;
}

static bool
isp_vk_create_compute_pipe(struct isp_gpu_ctx *c, const uint32_t *spv, size_t spv_bytes,
    VkPipelineLayout layout, VkPipeline *out_pipe)
{
	VkShaderModuleCreateInfo smci = {
		.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
		.codeSize = spv_bytes,
		.pCode = spv,
	};
	VkShaderModule mod = VK_NULL_HANDLE;
	if (c->create_shader(c->device, &smci, NULL, &mod) != VK_SUCCESS) {
		return false;
	}
	VkComputePipelineCreateInfo cpci = {
		.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
		.stage = {
			.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
			.stage = VK_SHADER_STAGE_COMPUTE_BIT,
			.module = mod,
			.pName = "main",
		},
		.layout = layout,
	};
	VkResult r = c->create_pipes(c->device, VK_NULL_HANDLE, 1, &cpci, NULL, out_pipe);
	c->destroy_shader(c->device, mod, NULL);
	return r == VK_SUCCESS;
}

static bool
isp_gpu_init_slot(struct isp_gpu_ctx *c, struct isp_gpu_slot *s, bool is_still)
{
	VkCommandPoolCreateInfo cpci = {
		.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
		.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
		.queueFamilyIndex = c->queue_family,
	};
	if (c->create_cp(c->device, &cpci, NULL, &s->cmd_pool) != VK_SUCCESS) {
		return false;
	}
	VkCommandBufferAllocateInfo cbai = {
		.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
		.commandPool = s->cmd_pool,
		.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
		.commandBufferCount = 1,
	};
	if (c->alloc_cb(c->device, &cbai, &s->cmd_buf) != VK_SUCCESS) {
		return false;
	}
	VkFenceCreateInfo fci = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
	if (c->create_fence(c->device, &fci, NULL, &s->fence) != VK_SUCCESS) {
		return false;
	}
	VkDescriptorPoolSize sizes[2] = {
		{ .type = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, .descriptorCount = 2 },
		{ .type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = 8 },
	};
	VkDescriptorPoolCreateInfo dpci = {
		.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
		.maxSets = 2,
		.poolSizeCount = 2,
		.pPoolSizes = sizes,
	};
	if (c->create_dp(c->device, &dpci, NULL, &s->desc_pool) != VK_SUCCESS) {
		return false;
	}
	VkDescriptorSetAllocateInfo dsai = {
		.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
		.descriptorPool = s->desc_pool,
		.descriptorSetCount = 1,
		.pSetLayouts = &c->dsl_main,
	};
	if (c->alloc_ds(c->device, &dsai, &s->ds_main) != VK_SUCCESS) {
		return false;
	}
	if (is_still) {
		dsai.pSetLayouts = &c->dsl_enhance;
		if (c->alloc_ds(c->device, &dsai, &s->ds_enhance) != VK_SUCCESS) {
			return false;
		}
	}
	if (!isp_vk_ensure_buf(c, &s->ubo, sizeof(struct isp_gpu_params),
	    VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT,
	    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
	    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, true)) {
		return false;
	}
	s->ready = true;
	return true;
}

#define LOAD_INST_PROC(c, field, name) do { \
	(c)->field = (void *)(c)->get_inst_proc((c)->instance, name); \
	if ((c)->field == NULL) return false; \
} while (0)

#define LOAD_DEV_PROC(c, field, name) do { \
	(c)->field = (void *)(c)->get_dev_proc((c)->device, name); \
	if ((c)->field == NULL) return false; \
} while (0)

static bool
isp_gpu_init_locked(struct isp_gpu_ctx *c)
{
	if (!isp_gpu_check_policy(&c->stills_only)) {
		isp_gpu_log("isp_gpu: disabled by gpu_isp=0 / REDWOOD_GPU_ISP=0\n");
		return false;
	}

	const char *paths[] = {
		"/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib",
		"/redwood/lib/libvulkan_freedreno.dylib",
	};
	for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]) && c->vk_lib == NULL; i++) {
		c->vk_lib = dlopen(paths[i], RTLD_LAZY | RTLD_LOCAL);
	}
	if (c->vk_lib == NULL) {
		isp_gpu_log("isp_gpu: Turnip libvulkan_freedreno.dylib not found; using CPU NEON ISP\n");
		return false;
	}
	c->get_inst_proc = (PFN_vkGetInstanceProcAddr)dlsym(c->vk_lib, "vkGetInstanceProcAddr");
	if (c->get_inst_proc == NULL) {
		c->get_inst_proc = (PFN_vkGetInstanceProcAddr)dlsym(c->vk_lib, "vk_icdGetInstanceProcAddr");
	}
	if (c->get_inst_proc == NULL) {
		isp_gpu_log("isp_gpu: vkGetInstanceProcAddr missing\n");
		return false;
	}
	c->create_instance = (PFN_vkCreateInstance)c->get_inst_proc(VK_NULL_HANDLE, "vkCreateInstance");
	if (c->create_instance == NULL) {
		return false;
	}

	VkApplicationInfo app = {
		.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
		.pApplicationName = "redwood-isp-gpu",
		.applicationVersion = 1,
		.apiVersion = VK_API_VERSION_1_0,
	};
	VkInstanceCreateInfo ici = {
		.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
		.pApplicationInfo = &app,
	};
	if (c->create_instance(&ici, NULL, &c->instance) != VK_SUCCESS) {
		isp_gpu_log("isp_gpu: vkCreateInstance failed\n");
		return false;
	}

	LOAD_INST_PROC(c, destroy_instance, "vkDestroyInstance");
	LOAD_INST_PROC(c, enum_phys, "vkEnumeratePhysicalDevices");
	LOAD_INST_PROC(c, get_phys_props, "vkGetPhysicalDeviceProperties");
	LOAD_INST_PROC(c, get_phys_mem, "vkGetPhysicalDeviceMemoryProperties");
	LOAD_INST_PROC(c, get_qfam, "vkGetPhysicalDeviceQueueFamilyProperties");
	LOAD_INST_PROC(c, create_device, "vkCreateDevice");
	LOAD_INST_PROC(c, get_dev_proc, "vkGetDeviceProcAddr");

	uint32_t dev_cnt = 4;
	VkPhysicalDevice devs[4];
	if (c->enum_phys(c->instance, &dev_cnt, devs) != VK_SUCCESS || dev_cnt == 0) {
		isp_gpu_log("isp_gpu: no Vulkan physical device\n");
		return false;
	}
	c->phys = devs[0];
	VkPhysicalDeviceProperties props;
	c->get_phys_props(c->phys, &props);
	c->get_phys_mem(c->phys, &c->mem_props);

	uint32_t qf_cnt = 8;
	VkQueueFamilyProperties qfs[8];
	c->get_qfam(c->phys, &qf_cnt, qfs);
	c->queue_family = UINT32_MAX;
	for (uint32_t i = 0; i < qf_cnt; i++) {
		if ((qfs[i].queueFlags & VK_QUEUE_COMPUTE_BIT) != 0) {
			c->queue_family = i;
			break;
		}
	}
	if (c->queue_family == UINT32_MAX) {
		isp_gpu_log("isp_gpu: no compute queue family\n");
		return false;
	}

	float prio = 1.0f;
	VkDeviceQueueCreateInfo qci = {
		.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
		.queueFamilyIndex = c->queue_family,
		.queueCount = 1,
		.pQueuePriorities = &prio,
	};
	VkDeviceCreateInfo dci = {
		.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
		.queueCreateInfoCount = 1,
		.pQueueCreateInfos = &qci,
	};
	if (c->create_device(c->phys, &dci, NULL, &c->device) != VK_SUCCESS) {
		isp_gpu_log("isp_gpu: vkCreateDevice failed on %s\n", props.deviceName);
		return false;
	}

	LOAD_DEV_PROC(c, destroy_device, "vkDestroyDevice");
	LOAD_DEV_PROC(c, get_queue, "vkGetDeviceQueue");
	LOAD_DEV_PROC(c, create_shader, "vkCreateShaderModule");
	LOAD_DEV_PROC(c, destroy_shader, "vkDestroyShaderModule");
	LOAD_DEV_PROC(c, create_dsl, "vkCreateDescriptorSetLayout");
	LOAD_DEV_PROC(c, destroy_dsl, "vkDestroyDescriptorSetLayout");
	LOAD_DEV_PROC(c, create_pl, "vkCreatePipelineLayout");
	LOAD_DEV_PROC(c, destroy_pl, "vkDestroyPipelineLayout");
	LOAD_DEV_PROC(c, create_pipes, "vkCreateComputePipelines");
	LOAD_DEV_PROC(c, destroy_pipe, "vkDestroyPipeline");
	LOAD_DEV_PROC(c, create_dp, "vkCreateDescriptorPool");
	LOAD_DEV_PROC(c, destroy_dp, "vkDestroyDescriptorPool");
	LOAD_DEV_PROC(c, alloc_ds, "vkAllocateDescriptorSets");
	LOAD_DEV_PROC(c, update_ds, "vkUpdateDescriptorSets");
	LOAD_DEV_PROC(c, create_cp, "vkCreateCommandPool");
	LOAD_DEV_PROC(c, destroy_cp, "vkDestroyCommandPool");
	LOAD_DEV_PROC(c, alloc_cb, "vkAllocateCommandBuffers");
	LOAD_DEV_PROC(c, reset_cb, "vkResetCommandBuffer");
	LOAD_DEV_PROC(c, begin_cb, "vkBeginCommandBuffer");
	LOAD_DEV_PROC(c, end_cb, "vkEndCommandBuffer");
	LOAD_DEV_PROC(c, cmd_bind_pipe, "vkCmdBindPipeline");
	LOAD_DEV_PROC(c, cmd_bind_ds, "vkCmdBindDescriptorSets");
	LOAD_DEV_PROC(c, cmd_dispatch, "vkCmdDispatch");
	LOAD_DEV_PROC(c, cmd_barrier, "vkCmdPipelineBarrier");
	LOAD_DEV_PROC(c, create_fence, "vkCreateFence");
	LOAD_DEV_PROC(c, destroy_fence, "vkDestroyFence");
	LOAD_DEV_PROC(c, reset_fences, "vkResetFences");
	LOAD_DEV_PROC(c, wait_fences, "vkWaitForFences");
	LOAD_DEV_PROC(c, queue_submit, "vkQueueSubmit");
	LOAD_DEV_PROC(c, device_wait_idle, "vkDeviceWaitIdle");
	LOAD_DEV_PROC(c, create_buf, "vkCreateBuffer");
	LOAD_DEV_PROC(c, destroy_buf, "vkDestroyBuffer");
	LOAD_DEV_PROC(c, get_buf_req, "vkGetBufferMemoryRequirements");
	LOAD_DEV_PROC(c, alloc_mem, "vkAllocateMemory");
	LOAD_DEV_PROC(c, free_mem, "vkFreeMemory");
	LOAD_DEV_PROC(c, bind_buf_mem, "vkBindBufferMemory");
	LOAD_DEV_PROC(c, map_mem, "vkMapMemory");
	LOAD_DEV_PROC(c, unmap_mem, "vkUnmapMemory");
	LOAD_DEV_PROC(c, flush_mem, "vkFlushMappedMemoryRanges");
	LOAD_DEV_PROC(c, invalidate_mem, "vkInvalidateMappedMemoryRanges");

	c->get_queue(c->device, c->queue_family, 0, &c->queue);

	VkDescriptorSetLayoutBinding b_main[4] = {
		{ 0, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL },
		{ 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL },
		{ 2, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL },
		{ 3, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL },
	};
	VkDescriptorSetLayoutCreateInfo dsl_ci = {
		.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
		.bindingCount = 4,
		.pBindings = b_main,
	};
	if (c->create_dsl(c->device, &dsl_ci, NULL, &c->dsl_main) != VK_SUCCESS) {
		return false;
	}
	VkDescriptorSetLayoutBinding b_enh[5] = {
		{ 0, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL },
		{ 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL },
		{ 2, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL },
		{ 3, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL },
		{ 4, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL },
	};
	dsl_ci.bindingCount = 5;
	dsl_ci.pBindings = b_enh;
	if (c->create_dsl(c->device, &dsl_ci, NULL, &c->dsl_enhance) != VK_SUCCESS) {
		return false;
	}

	VkPipelineLayoutCreateInfo pl_ci = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
		.setLayoutCount = 1,
		.pSetLayouts = &c->dsl_main,
	};
	if (c->create_pl(c->device, &pl_ci, NULL, &c->pl_main) != VK_SUCCESS) {
		return false;
	}
	pl_ci.pSetLayouts = &c->dsl_enhance;
	if (c->create_pl(c->device, &pl_ci, NULL, &c->pl_enhance) != VK_SUCCESS) {
		return false;
	}

	if (!isp_vk_create_compute_pipe(c, k_isp_preview_nv12_spv, sizeof(k_isp_preview_nv12_spv),
	    c->pl_main, &c->pipe_preview) ||
	    !isp_vk_create_compute_pipe(c, k_isp_still_mhc_nv12_spv, sizeof(k_isp_still_mhc_nv12_spv),
	    c->pl_main, &c->pipe_still_mhc) ||
	    !isp_vk_create_compute_pipe(c, k_isp_still_enhance_nv12_spv, sizeof(k_isp_still_enhance_nv12_spv),
	    c->pl_enhance, &c->pipe_still_enh)) {
		isp_gpu_log("isp_gpu: compute pipeline creation failed\n");
		return false;
	}

	if (!isp_gpu_init_slot(c, &c->slots[0], false) ||
	    !isp_gpu_init_slot(c, &c->slots[1], true)) {
		isp_gpu_log("isp_gpu: slot init failed\n");
		return false;
	}

	isp_gpu_log("isp_gpu: Adreno Vulkan Compute ISP ready on '%s' (mode=%s)\n",
	    props.deviceName, c->stills_only ? "still-only" : "preview+still");
	return true;
}

static bool
isp_gpu_ensure_ready(void)
{
	if (__atomic_load_n(&g_gpu.init_attempted, __ATOMIC_ACQUIRE)) {
		return __atomic_load_n(&g_gpu.available, __ATOMIC_ACQUIRE);
	}
	pthread_mutex_lock(&g_gpu.init_lock);
	if (!g_gpu.init_attempted) {
		bool ok = isp_gpu_init_locked(&g_gpu);
		__atomic_store_n(&g_gpu.available, ok, __ATOMIC_RELEASE);
		__atomic_store_n(&g_gpu.init_attempted, true, __ATOMIC_RELEASE);
	}
	bool avail = g_gpu.available;
	pthread_mutex_unlock(&g_gpu.init_lock);
	return avail;
}

bool
isp_gpu_render_nv12(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *raw, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, bool still, double *gpu_ms_out)
{
	if (raw == NULL || y == NULL || uv == NULL) {
		return false;
	}
	/* Keep tiny thumbnails on CPU NEON where they take < 0.8 ms */
	if (!still && (uint64_t)width * (uint64_t)height < 1280ULL * 720ULL) {
		return false;
	}
	if (!isp_gpu_ensure_ready()) {
		return false;
	}
	if (!still && g_gpu.stills_only) {
		return false;
	}

	struct isp_gpu_params params;
	if (!isp_gpu_fill_params(&params, isp, f, width, height, y_stride, uv_stride, video_range, still)) {
		return false;
	}

	size_t raw_bytes = (size_t)f->height * (size_t)f->stride;
	size_t raw_pad = (raw_bytes + 3u) & ~3u;
	size_t y_bytes = (size_t)height * y_stride;
	size_t uv_bytes = (size_t)(height / 2u) * uv_stride;
	if (raw_pad > ISP_GPU_MAX_BUF_BYTES || y_bytes > ISP_GPU_MAX_BUF_BYTES ||
	    uv_bytes > ISP_GPU_MAX_BUF_BYTES) {
		return false;
	}

	struct isp_gpu_slot *s = &g_gpu.slots[still ? 1u : 0u];
	pthread_mutex_lock(&s->lock);
	if (!s->ready) {
		pthread_mutex_unlock(&s->lock);
		return false;
	}

	uint64_t t0 = isp_gpu_now_us();

	/* Ensure staging buffers are large enough */
	if (!isp_vk_ensure_buf(&g_gpu, &s->raw, raw_pad, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
	        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
	        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, true) ||
	    !isp_vk_ensure_buf(&g_gpu, &s->out_y, y_bytes, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
	        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT,
	        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, true) ||
	    !isp_vk_ensure_buf(&g_gpu, &s->out_uv, uv_bytes, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
	        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT,
	        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, true)) {
		pthread_mutex_unlock(&s->lock);
		return false;
	}
	if (still) {
		if (!isp_vk_ensure_buf(&g_gpu, &s->tmp_y, y_bytes, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
		        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, 0, false) ||
		    !isp_vk_ensure_buf(&g_gpu, &s->tmp_uv, uv_bytes, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
		        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, 0, false)) {
			pthread_mutex_unlock(&s->lock);
			return false;
		}
	}

	/* Upload UBO + RAW10 */
	memcpy(s->ubo.mapped, &params, sizeof(params));
	memcpy(s->raw.mapped, raw, raw_bytes);
	if (!s->ubo.coherent) {
		VkMappedMemoryRange mr = { VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, NULL, s->ubo.mem, 0, VK_WHOLE_SIZE };
		g_gpu.flush_mem(g_gpu.device, 1, &mr);
	}
	if (!s->raw.coherent) {
		VkMappedMemoryRange mr = { VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, NULL, s->raw.mem, 0, VK_WHOLE_SIZE };
		g_gpu.flush_mem(g_gpu.device, 1, &mr);
	}

	/* Update descriptor sets */
	VkDescriptorBufferInfo bi_ubo = { s->ubo.buf, 0, sizeof(params) };
	VkDescriptorBufferInfo bi_raw = { s->raw.buf, 0, raw_pad };
	VkDescriptorBufferInfo bi_dst_y = { still ? s->tmp_y.buf : s->out_y.buf, 0, y_bytes };
	VkDescriptorBufferInfo bi_dst_uv = { still ? s->tmp_uv.buf : s->out_uv.buf, 0, uv_bytes };

	VkWriteDescriptorSet w_main[4] = {
		{ VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, s->ds_main, 0, 0, 1, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, NULL, &bi_ubo, NULL },
		{ VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, s->ds_main, 1, 0, 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, NULL, &bi_raw, NULL },
		{ VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, s->ds_main, 2, 0, 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, NULL, &bi_dst_y, NULL },
		{ VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, s->ds_main, 3, 0, 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, NULL, &bi_dst_uv, NULL },
	};
	g_gpu.update_ds(g_gpu.device, 4, w_main, 0, NULL);

	if (still) {
		VkDescriptorBufferInfo bi_out_y = { s->out_y.buf, 0, y_bytes };
		VkDescriptorBufferInfo bi_out_uv = { s->out_uv.buf, 0, uv_bytes };
		VkWriteDescriptorSet w_enh[5] = {
			{ VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, s->ds_enhance, 0, 0, 1, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, NULL, &bi_ubo, NULL },
			{ VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, s->ds_enhance, 1, 0, 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, NULL, &bi_dst_y, NULL },
			{ VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, s->ds_enhance, 2, 0, 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, NULL, &bi_dst_uv, NULL },
			{ VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, s->ds_enhance, 3, 0, 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, NULL, &bi_out_y, NULL },
			{ VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, s->ds_enhance, 4, 0, 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, NULL, &bi_out_uv, NULL },
		};
		g_gpu.update_ds(g_gpu.device, 5, w_enh, 0, NULL);
	}

	/* Record compute command buffer (1 invocation = 4x2 pixels; workgroup = 16x8 = 64x16 pixels) */
	uint32_t gx = ((width >> 2) + 15u) >> 4;
	uint32_t gy = ((height >> 1) + 7u) >> 3;

	g_gpu.reset_cb(s->cmd_buf, 0);
	VkCommandBufferBeginInfo cbi = {
		.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
		.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
	};
	if (g_gpu.begin_cb(s->cmd_buf, &cbi) != VK_SUCCESS) {
		pthread_mutex_unlock(&s->lock);
		return false;
	}
	g_gpu.cmd_bind_pipe(s->cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE,
	    still ? g_gpu.pipe_still_mhc : g_gpu.pipe_preview);
	g_gpu.cmd_bind_ds(s->cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, g_gpu.pl_main, 0, 1, &s->ds_main, 0, NULL);
	g_gpu.cmd_dispatch(s->cmd_buf, gx, gy, 1);

	if (still) {
		VkMemoryBarrier mb = {
			.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
			.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
			.dstAccessMask = VK_ACCESS_SHADER_READ_BIT,
		};
		g_gpu.cmd_barrier(s->cmd_buf, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
		    VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0, 1, &mb, 0, NULL, 0, NULL);
		g_gpu.cmd_bind_pipe(s->cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, g_gpu.pipe_still_enh);
		g_gpu.cmd_bind_ds(s->cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, g_gpu.pl_enhance, 0, 1, &s->ds_enhance, 0, NULL);
		g_gpu.cmd_dispatch(s->cmd_buf, gx, gy, 1);
	}

	/* Make shader writes visible to host */
	VkMemoryBarrier hb = {
		.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
		.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
		.dstAccessMask = VK_ACCESS_HOST_READ_BIT,
	};
	g_gpu.cmd_barrier(s->cmd_buf, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
	    VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &hb, 0, NULL, 0, NULL);

	if (g_gpu.end_cb(s->cmd_buf) != VK_SUCCESS) {
		pthread_mutex_unlock(&s->lock);
		return false;
	}

	g_gpu.reset_fences(g_gpu.device, 1, &s->fence);
	VkSubmitInfo si = {
		.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
		.commandBufferCount = 1,
		.pCommandBuffers = &s->cmd_buf,
	};
	pthread_mutex_lock(&g_gpu.queue_lock);
	VkResult sr = g_gpu.queue_submit(g_gpu.queue, 1, &si, s->fence);
	pthread_mutex_unlock(&g_gpu.queue_lock);
	if (sr != VK_SUCCESS) {
		isp_gpu_log("isp_gpu: vkQueueSubmit failed (%d); falling back to CPU\n", (int)sr);
		s->ready = false;
		pthread_mutex_unlock(&s->lock);
		return false;
	}

	VkResult wr = g_gpu.wait_fences(g_gpu.device, 1, &s->fence, VK_TRUE, ISP_GPU_FENCE_NS);
	if (wr != VK_SUCCESS) {
		isp_gpu_log("isp_gpu: vkWaitForFences failed/timeout (%d); disabling GPU ISP\n", (int)wr);
		s->ready = false;
		__atomic_store_n(&g_gpu.available, false, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&s->lock);
		return false;
	}

	/* Invalidate cached host mappings before fast CPU readback */
	if (!s->out_y.coherent) {
		VkMappedMemoryRange mr = { VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, NULL, s->out_y.mem, 0, VK_WHOLE_SIZE };
		g_gpu.invalidate_mem(g_gpu.device, 1, &mr);
	}
	if (!s->out_uv.coherent) {
		VkMappedMemoryRange mr = { VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, NULL, s->out_uv.mem, 0, VK_WHOLE_SIZE };
		g_gpu.invalidate_mem(g_gpu.device, 1, &mr);
	}

	memcpy(y, s->out_y.mapped, y_bytes);
	memcpy(uv, s->out_uv.mapped, uv_bytes);

	uint64_t dt_us = isp_gpu_now_us() - t0;
	s->frames++;
	s->total_us += dt_us;
	if (gpu_ms_out != NULL) {
		*gpu_ms_out = (double)dt_us / 1000.0;
	}
	if (!still && (s->frames == 1u || (s->frames % 300u) == 0u)) {
		isp_gpu_log("isp_gpu: preview %ux%u frame#%llu %.2fms (avg %.2fms cached_out=%d)\n",
		    width, height, (unsigned long long)s->frames,
		    (double)dt_us / 1000.0,
		    (double)s->total_us / (double)s->frames / 1000.0,
		    s->out_y.cached ? 1 : 0);
	}
	pthread_mutex_unlock(&s->lock);
	return true;
}

void
isp_gpu_shutdown(void)
{
	pthread_mutex_lock(&g_gpu.init_lock);
	if (!g_gpu.available || g_gpu.device == VK_NULL_HANDLE) {
		pthread_mutex_unlock(&g_gpu.init_lock);
		return;
	}
	__atomic_store_n(&g_gpu.available, false, __ATOMIC_RELEASE);
	g_gpu.device_wait_idle(g_gpu.device);
	for (uint32_t i = 0; i < ISP_GPU_SLOTS; i++) {
		struct isp_gpu_slot *s = &g_gpu.slots[i];
		pthread_mutex_lock(&s->lock);
		s->ready = false;
		isp_vk_destroy_buf(&g_gpu, &s->ubo);
		isp_vk_destroy_buf(&g_gpu, &s->raw);
		isp_vk_destroy_buf(&g_gpu, &s->tmp_y);
		isp_vk_destroy_buf(&g_gpu, &s->tmp_uv);
		isp_vk_destroy_buf(&g_gpu, &s->out_y);
		isp_vk_destroy_buf(&g_gpu, &s->out_uv);
		if (s->fence) g_gpu.destroy_fence(g_gpu.device, s->fence, NULL);
		if (s->desc_pool) g_gpu.destroy_dp(g_gpu.device, s->desc_pool, NULL);
		if (s->cmd_pool) g_gpu.destroy_cp(g_gpu.device, s->cmd_pool, NULL);
		s->fence = VK_NULL_HANDLE;
		s->desc_pool = VK_NULL_HANDLE;
		s->cmd_pool = VK_NULL_HANDLE;
		pthread_mutex_unlock(&s->lock);
	}
	if (g_gpu.pipe_preview) g_gpu.destroy_pipe(g_gpu.device, g_gpu.pipe_preview, NULL);
	if (g_gpu.pipe_still_mhc) g_gpu.destroy_pipe(g_gpu.device, g_gpu.pipe_still_mhc, NULL);
	if (g_gpu.pipe_still_enh) g_gpu.destroy_pipe(g_gpu.device, g_gpu.pipe_still_enh, NULL);
	if (g_gpu.pl_main) g_gpu.destroy_pl(g_gpu.device, g_gpu.pl_main, NULL);
	if (g_gpu.pl_enhance) g_gpu.destroy_pl(g_gpu.device, g_gpu.pl_enhance, NULL);
	if (g_gpu.dsl_main) g_gpu.destroy_dsl(g_gpu.device, g_gpu.dsl_main, NULL);
	if (g_gpu.dsl_enhance) g_gpu.destroy_dsl(g_gpu.device, g_gpu.dsl_enhance, NULL);
	g_gpu.destroy_device(g_gpu.device, NULL);
	g_gpu.destroy_instance(g_gpu.instance, NULL);
	g_gpu.device = VK_NULL_HANDLE;
	g_gpu.instance = VK_NULL_HANDLE;
	pthread_mutex_unlock(&g_gpu.init_lock);
}

#endif /* !ISP_GPU_HOST_TEST */
