/*
 * SPDX-License-Identifier: MIT
 * redwood_vk_bench.c - Direct Turnip/Vulkan high-load 3D PBR + Compute + Submit/Fence benchmark
 * for NX789J (SM8750 / Adreno 830 / iOS 26).
 *
 * Dynamically loads libvulkan_freedreno.dylib via dlopen + vk_icdGetInstanceProcAddr,
 * supporting --turnip <path> for zero-reboot A/B driver comparisons.
 */
#include <dlfcn.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>

#include "gpu_bench_spv.h"

struct stats_summary {
	double min_ms;
	double avg_ms;
	double p50_ms;
	double p95_ms;
	double p99_ms;
	double max_ms;
	double total_ms;
};

static int
cmp_double(const void *a, const void *b)
{
	double da = *(const double *)a;
	double db = *(const double *)b;
	return (da > db) - (da < db);
}

static struct stats_summary
compute_stats(const double *samples, uint32_t n)
{
	struct stats_summary s = {0};
	if (!samples || n == 0)
		return s;
	double *sorted = (double *)malloc(sizeof(double) * n);
	if (!sorted)
		return s;
	double sum = 0.0;
	for (uint32_t i = 0; i < n; i++) {
		sorted[i] = samples[i];
		sum += samples[i];
	}
	qsort(sorted, n, sizeof(double), cmp_double);
	s.min_ms = sorted[0];
	s.max_ms = sorted[n - 1];
	s.total_ms = sum;
	s.avg_ms = sum / (double)n;
	s.p50_ms = sorted[(uint32_t)((double)(n - 1) * 0.50)];
	s.p95_ms = sorted[(uint32_t)((double)(n - 1) * 0.95)];
	s.p99_ms = sorted[(uint32_t)((double)(n - 1) * 0.99)];
	free(sorted);
	return s;
}

static uint64_t
now_ns(void)
{
#ifdef CLOCK_UPTIME_RAW
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
#endif
}

static void
read_sysctl_str(const char *name, char *buf, size_t len)
{
	if (!buf || !len)
		return;
	buf[0] = '\0';
	size_t sz = len - 1;
	if (sysctlbyname(name, buf, &sz, NULL, 0) == 0) {
		buf[sz < len ? sz : len - 1] = '\0';
		/* strip trailing newline */
		size_t n = strlen(buf);
		while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
			buf[--n] = '\0';
	} else {
		snprintf(buf, len, "unavailable");
	}
}

struct vk_ctx {
	void *lib;
	PFN_vkGetInstanceProcAddr get_inst_proc;
	PFN_vkCreateInstance create_instance;
	PFN_vkDestroyInstance destroy_instance;
	PFN_vkEnumeratePhysicalDevices enum_phys;
	PFN_vkGetPhysicalDeviceProperties get_phys_props;
	PFN_vkGetPhysicalDeviceMemoryProperties get_phys_mem;
	PFN_vkGetPhysicalDeviceQueueFamilyProperties get_qfam;
	PFN_vkCreateDevice create_device;
	PFN_vkGetDeviceProcAddr get_dev_proc;

	PFN_vkDestroyDevice destroy_device;
	PFN_vkGetDeviceQueue get_queue;
	PFN_vkQueueSubmit queue_submit;
	PFN_vkQueueWaitIdle queue_wait_idle;
	PFN_vkDeviceWaitIdle device_wait_idle;
	PFN_vkAllocateMemory alloc_mem;
	PFN_vkFreeMemory free_mem;
	PFN_vkMapMemory map_mem;
	PFN_vkUnmapMemory unmap_mem;
	PFN_vkCreateBuffer create_buf;
	PFN_vkDestroyBuffer destroy_buf;
	PFN_vkGetBufferMemoryRequirements get_buf_req;
	PFN_vkBindBufferMemory bind_buf_mem;
	PFN_vkCreateImage create_img;
	PFN_vkDestroyImage destroy_img;
	PFN_vkGetImageMemoryRequirements get_img_req;
	PFN_vkBindImageMemory bind_img_mem;
	PFN_vkCreateImageView create_img_view;
	PFN_vkDestroyImageView destroy_img_view;
	PFN_vkCreateRenderPass create_rp;
	PFN_vkDestroyRenderPass destroy_rp;
	PFN_vkCreateFramebuffer create_fb;
	PFN_vkDestroyFramebuffer destroy_fb;
	PFN_vkCreateShaderModule create_shader;
	PFN_vkDestroyShaderModule destroy_shader;
	PFN_vkCreateDescriptorSetLayout create_dsl;
	PFN_vkDestroyDescriptorSetLayout destroy_dsl;
	PFN_vkCreateDescriptorPool create_dp;
	PFN_vkDestroyDescriptorPool destroy_dp;
	PFN_vkAllocateDescriptorSets alloc_ds;
	PFN_vkUpdateDescriptorSets update_ds;
	PFN_vkCreatePipelineLayout create_pl;
	PFN_vkDestroyPipelineLayout destroy_pl;
	PFN_vkCreateGraphicsPipelines create_gfx_pipes;
	PFN_vkCreateComputePipelines create_comp_pipes;
	PFN_vkDestroyPipeline destroy_pipe;
	PFN_vkCreateCommandPool create_cp;
	PFN_vkDestroyCommandPool destroy_cp;
	PFN_vkAllocateCommandBuffers alloc_cb;
	PFN_vkResetCommandPool reset_cp;
	PFN_vkBeginCommandBuffer begin_cb;
	PFN_vkEndCommandBuffer end_cb;
	PFN_vkCmdBeginRenderPass cmd_begin_rp;
	PFN_vkCmdEndRenderPass cmd_end_rp;
	PFN_vkCmdBindPipeline cmd_bind_pipe;
	PFN_vkCmdBindDescriptorSets cmd_bind_ds;
	PFN_vkCmdPushConstants cmd_push_const;
	PFN_vkCmdDraw cmd_draw;
	PFN_vkCmdDispatch cmd_dispatch;
	PFN_vkCmdPipelineBarrier cmd_barrier;
	PFN_vkCmdCopyImageToBuffer cmd_copy_img_to_buf;
	PFN_vkCreateFence create_fence;
	PFN_vkDestroyFence destroy_fence;
	PFN_vkWaitForFences wait_fences;
	PFN_vkResetFences reset_fences;
	PFN_vkGetFenceStatus get_fence_status;

	VkInstance instance;
	VkPhysicalDevice phys;
	VkPhysicalDeviceProperties props;
	VkPhysicalDeviceMemoryProperties mem_props;
	uint32_t queue_family;
	VkDevice device;
	VkQueue queue;
	VkCommandPool cmd_pool;
};

#define LOAD_I(c, f, n) do { \
	(c)->f = (void *)(c)->get_inst_proc((c)->instance, (n)); \
	if (!(c)->f) { fprintf(stderr, "Missing instance proc: %s\n", (n)); return false; } \
} while (0)

#define LOAD_D(c, f, n) do { \
	(c)->f = (void *)(c)->get_dev_proc((c)->device, (n)); \
	if (!(c)->f) { fprintf(stderr, "Missing device proc: %s\n", (n)); return false; } \
} while (0)

static uint32_t
find_mem_type(const struct vk_ctx *c, uint32_t type_bits, VkMemoryPropertyFlags want, VkMemoryPropertyFlags fallback)
{
	for (uint32_t i = 0; i < c->mem_props.memoryTypeCount; i++) {
		if ((type_bits & (1u << i)) && (c->mem_props.memoryTypes[i].propertyFlags & want) == want)
			return i;
	}
	for (uint32_t i = 0; i < c->mem_props.memoryTypeCount; i++) {
		if ((type_bits & (1u << i)) && (c->mem_props.memoryTypes[i].propertyFlags & fallback) == fallback)
			return i;
	}
	return UINT32_MAX;
}

static bool
vk_init(struct vk_ctx *c, const char *turnip_path)
{
	memset(c, 0, sizeof(*c));
	const char *candidates[3] = {
		turnip_path,
		"/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib",
		"/redwood/lib/libvulkan_freedreno.dylib",
	};
	const char *loaded = NULL;
	for (int i = 0; i < 3 && !c->lib; i++) {
		if (!candidates[i] || !candidates[i][0])
			continue;
		c->lib = dlopen(candidates[i], RTLD_LAZY | RTLD_LOCAL);
		if (c->lib)
			loaded = candidates[i];
	}
	if (!c->lib) {
		fprintf(stderr, "dlopen Turnip failed: %s\n", dlerror());
		return false;
	}
	printf("[vk_bench] loaded ICD: %s\n", loaded);

	c->get_inst_proc = (PFN_vkGetInstanceProcAddr)dlsym(c->lib, "vkGetInstanceProcAddr");
	if (!c->get_inst_proc)
		c->get_inst_proc = (PFN_vkGetInstanceProcAddr)dlsym(c->lib, "vk_icdGetInstanceProcAddr");
	if (!c->get_inst_proc) {
		fprintf(stderr, "vk_icdGetInstanceProcAddr missing\n");
		return false;
	}
	c->create_instance = (PFN_vkCreateInstance)c->get_inst_proc(VK_NULL_HANDLE, "vkCreateInstance");
	if (!c->create_instance) {
		fprintf(stderr, "vkCreateInstance missing\n");
		return false;
	}

	VkApplicationInfo app = {
		.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
		.pApplicationName = "redwood_vk_bench",
		.applicationVersion = 1,
		.apiVersion = VK_API_VERSION_1_1,
	};
	VkInstanceCreateInfo ici = {
		.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
		.pApplicationInfo = &app,
	};
	VkResult vr = c->create_instance(&ici, NULL, &c->instance);
	if (vr != VK_SUCCESS) {
		fprintf(stderr, "vkCreateInstance failed: %d\n", vr);
		return false;
	}

	LOAD_I(c, destroy_instance, "vkDestroyInstance");
	LOAD_I(c, enum_phys, "vkEnumeratePhysicalDevices");
	LOAD_I(c, get_phys_props, "vkGetPhysicalDeviceProperties");
	LOAD_I(c, get_phys_mem, "vkGetPhysicalDeviceMemoryProperties");
	LOAD_I(c, get_qfam, "vkGetPhysicalDeviceQueueFamilyProperties");
	LOAD_I(c, create_device, "vkCreateDevice");
	LOAD_I(c, get_dev_proc, "vkGetDeviceProcAddr");

	uint32_t dev_cnt = 4;
	VkPhysicalDevice devs[4];
	if (c->enum_phys(c->instance, &dev_cnt, devs) != VK_SUCCESS || dev_cnt == 0) {
		fprintf(stderr, "No Vulkan physical devices\n");
		return false;
	}
	c->phys = devs[0];
	c->get_phys_props(c->phys, &c->props);
	c->get_phys_mem(c->phys, &c->mem_props);
	printf("[vk_bench] device: %s (vendor=0x%x device=0x%x api=%u.%u.%u)\n",
	    c->props.deviceName, c->props.vendorID, c->props.deviceID,
	    VK_VERSION_MAJOR(c->props.apiVersion),
	    VK_VERSION_MINOR(c->props.apiVersion),
	    VK_VERSION_PATCH(c->props.apiVersion));

	uint32_t qf_cnt = 8;
	VkQueueFamilyProperties qfs[8];
	c->get_qfam(c->phys, &qf_cnt, qfs);
	c->queue_family = UINT32_MAX;
	for (uint32_t i = 0; i < qf_cnt; i++) {
		if ((qfs[i].queueFlags & (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT)) ==
		    (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT)) {
			c->queue_family = i;
			break;
		}
	}
	if (c->queue_family == UINT32_MAX) {
		fprintf(stderr, "No graphics+compute queue family\n");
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
	vr = c->create_device(c->phys, &dci, NULL, &c->device);
	if (vr != VK_SUCCESS) {
		fprintf(stderr, "vkCreateDevice failed: %d\n", vr);
		return false;
	}

	LOAD_D(c, destroy_device, "vkDestroyDevice");
	LOAD_D(c, get_queue, "vkGetDeviceQueue");
	LOAD_D(c, queue_submit, "vkQueueSubmit");
	LOAD_D(c, queue_wait_idle, "vkQueueWaitIdle");
	LOAD_D(c, device_wait_idle, "vkDeviceWaitIdle");
	LOAD_D(c, alloc_mem, "vkAllocateMemory");
	LOAD_D(c, free_mem, "vkFreeMemory");
	LOAD_D(c, map_mem, "vkMapMemory");
	LOAD_D(c, unmap_mem, "vkUnmapMemory");
	LOAD_D(c, create_buf, "vkCreateBuffer");
	LOAD_D(c, destroy_buf, "vkDestroyBuffer");
	LOAD_D(c, get_buf_req, "vkGetBufferMemoryRequirements");
	LOAD_D(c, bind_buf_mem, "vkBindBufferMemory");
	LOAD_D(c, create_img, "vkCreateImage");
	LOAD_D(c, destroy_img, "vkDestroyImage");
	LOAD_D(c, get_img_req, "vkGetImageMemoryRequirements");
	LOAD_D(c, bind_img_mem, "vkBindImageMemory");
	LOAD_D(c, create_img_view, "vkCreateImageView");
	LOAD_D(c, destroy_img_view, "vkDestroyImageView");
	LOAD_D(c, create_rp, "vkCreateRenderPass");
	LOAD_D(c, destroy_rp, "vkDestroyRenderPass");
	LOAD_D(c, create_fb, "vkCreateFramebuffer");
	LOAD_D(c, destroy_fb, "vkDestroyFramebuffer");
	LOAD_D(c, create_shader, "vkCreateShaderModule");
	LOAD_D(c, destroy_shader, "vkDestroyShaderModule");
	LOAD_D(c, create_dsl, "vkCreateDescriptorSetLayout");
	LOAD_D(c, destroy_dsl, "vkDestroyDescriptorSetLayout");
	LOAD_D(c, create_dp, "vkCreateDescriptorPool");
	LOAD_D(c, destroy_dp, "vkDestroyDescriptorPool");
	LOAD_D(c, alloc_ds, "vkAllocateDescriptorSets");
	LOAD_D(c, update_ds, "vkUpdateDescriptorSets");
	LOAD_D(c, create_pl, "vkCreatePipelineLayout");
	LOAD_D(c, destroy_pl, "vkDestroyPipelineLayout");
	LOAD_D(c, create_gfx_pipes, "vkCreateGraphicsPipelines");
	LOAD_D(c, create_comp_pipes, "vkCreateComputePipelines");
	LOAD_D(c, destroy_pipe, "vkDestroyPipeline");
	LOAD_D(c, create_cp, "vkCreateCommandPool");
	LOAD_D(c, destroy_cp, "vkDestroyCommandPool");
	LOAD_D(c, alloc_cb, "vkAllocateCommandBuffers");
	LOAD_D(c, reset_cp, "vkResetCommandPool");
	LOAD_D(c, begin_cb, "vkBeginCommandBuffer");
	LOAD_D(c, end_cb, "vkEndCommandBuffer");
	LOAD_D(c, cmd_begin_rp, "vkCmdBeginRenderPass");
	LOAD_D(c, cmd_end_rp, "vkCmdEndRenderPass");
	LOAD_D(c, cmd_bind_pipe, "vkCmdBindPipeline");
	LOAD_D(c, cmd_bind_ds, "vkCmdBindDescriptorSets");
	LOAD_D(c, cmd_push_const, "vkCmdPushConstants");
	LOAD_D(c, cmd_draw, "vkCmdDraw");
	LOAD_D(c, cmd_dispatch, "vkCmdDispatch");
	LOAD_D(c, cmd_barrier, "vkCmdPipelineBarrier");
	LOAD_D(c, cmd_copy_img_to_buf, "vkCmdCopyImageToBuffer");
	LOAD_D(c, create_fence, "vkCreateFence");
	LOAD_D(c, destroy_fence, "vkDestroyFence");
	LOAD_D(c, wait_fences, "vkWaitForFences");
	LOAD_D(c, reset_fences, "vkResetFences");
	LOAD_D(c, get_fence_status, "vkGetFenceStatus");

	c->get_queue(c->device, c->queue_family, 0, &c->queue);
	VkCommandPoolCreateInfo cpci = {
		.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
		.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
		.queueFamilyIndex = c->queue_family,
	};
	if (c->create_cp(c->device, &cpci, NULL, &c->cmd_pool) != VK_SUCCESS) {
		fprintf(stderr, "vkCreateCommandPool failed\n");
		return false;
	}
	return true;
}

static void
vk_shutdown(struct vk_ctx *c)
{
	if (c->device) {
		c->device_wait_idle(c->device);
		if (c->cmd_pool)
			c->destroy_cp(c->device, c->cmd_pool, NULL);
		c->destroy_device(c->device, NULL);
	}
	if (c->instance)
		c->destroy_instance(c->instance, NULL);
	if (c->lib)
		dlclose(c->lib);
}

struct pbr_push {
	float u_time;
	float u_aspect;
	uint32_t u_seg_u;
	uint32_t u_seg_v;
	uint32_t u_instances;
	uint32_t u_complexity;
	uint32_t u_pad0;
	uint32_t u_pad1;
};

static bool
create_buf(struct vk_ctx *c, VkDeviceSize size, VkBufferUsageFlags usage,
    VkMemoryPropertyFlags want, VkBuffer *out_buf, VkDeviceMemory *out_mem)
{
	VkBufferCreateInfo bci = {
		.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
		.size = size,
		.usage = usage,
		.sharingMode = VK_SHARING_MODE_EXCLUSIVE,
	};
	if (c->create_buf(c->device, &bci, NULL, out_buf) != VK_SUCCESS)
		return false;
	VkMemoryRequirements req;
	c->get_buf_req(c->device, *out_buf, &req);
	uint32_t mt = find_mem_type(c, req.memoryTypeBits, want, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
	if (mt == UINT32_MAX)
		return false;
	VkMemoryAllocateInfo mai = {
		.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
		.allocationSize = req.size,
		.memoryTypeIndex = mt,
	};
	if (c->alloc_mem(c->device, &mai, NULL, out_mem) != VK_SUCCESS)
		return false;
	return c->bind_buf_mem(c->device, *out_buf, *out_mem, 0) == VK_SUCCESS;
}

static bool
create_img(struct vk_ctx *c, uint32_t w, uint32_t h, VkFormat fmt, VkImageUsageFlags usage,
    VkImageAspectFlags aspect, VkImage *out_img, VkDeviceMemory *out_mem, VkImageView *out_view)
{
	VkImageCreateInfo ici = {
		.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
		.imageType = VK_IMAGE_TYPE_2D,
		.format = fmt,
		.extent = { w, h, 1 },
		.mipLevels = 1,
		.arrayLayers = 1,
		.samples = VK_SAMPLE_COUNT_1_BIT,
		.tiling = VK_IMAGE_TILING_OPTIMAL,
		.usage = usage,
		.sharingMode = VK_SHARING_MODE_EXCLUSIVE,
		.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
	};
	if (c->create_img(c->device, &ici, NULL, out_img) != VK_SUCCESS)
		return false;
	VkMemoryRequirements req;
	c->get_img_req(c->device, *out_img, &req);
	uint32_t mt = find_mem_type(c, req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, 0);
	if (mt == UINT32_MAX)
		return false;
	VkMemoryAllocateInfo mai = {
		.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
		.allocationSize = req.size,
		.memoryTypeIndex = mt,
	};
	if (c->alloc_mem(c->device, &mai, NULL, out_mem) != VK_SUCCESS)
		return false;
	if (c->bind_img_mem(c->device, *out_img, *out_mem, 0) != VK_SUCCESS)
		return false;
	VkImageViewCreateInfo vci = {
		.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
		.image = *out_img,
		.viewType = VK_IMAGE_VIEW_TYPE_2D,
		.format = fmt,
		.subresourceRange = { .aspectMask = aspect, .levelCount = 1, .layerCount = 1 },
	};
	return c->create_img_view(c->device, &vci, NULL, out_view) == VK_SUCCESS;
}

/* Suite 1: Heavy 3D Cook-Torrance GGX PBR + FBM + depth + UBWC OPTIMAL render target */
static bool
run_pbr_suite(struct vk_ctx *c, uint32_t w, uint32_t h, uint32_t frames,
    uint32_t seg_u, uint32_t seg_v, uint32_t instances, uint32_t complexity,
    bool json_out)
{
	VkImage color_img = VK_NULL_HANDLE, depth_img = VK_NULL_HANDLE;
	VkDeviceMemory color_mem = VK_NULL_HANDLE, depth_mem = VK_NULL_HANDLE;
	VkImageView color_view = VK_NULL_HANDLE, depth_view = VK_NULL_HANDLE;
	if (!create_img(c, w, h, VK_FORMAT_R8G8B8A8_UNORM,
	        VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT,
	        VK_IMAGE_ASPECT_COLOR_BIT, &color_img, &color_mem, &color_view)) {
		fprintf(stderr, "pbr: create color image failed\n");
		return false;
	}
	if (!create_img(c, w, h, VK_FORMAT_D32_SFLOAT, VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT,
	        VK_IMAGE_ASPECT_DEPTH_BIT, &depth_img, &depth_mem, &depth_view)) {
		fprintf(stderr, "pbr: create depth image failed\n");
		return false;
	}

	VkAttachmentDescription atts[2] = {
		{
			.format = VK_FORMAT_R8G8B8A8_UNORM,
			.samples = VK_SAMPLE_COUNT_1_BIT,
			.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR,
			.storeOp = VK_ATTACHMENT_STORE_OP_STORE,
			.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE,
			.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
			.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
			.finalLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
		},
		{
			.format = VK_FORMAT_D32_SFLOAT,
			.samples = VK_SAMPLE_COUNT_1_BIT,
			.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR,
			.storeOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
			.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE,
			.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
			.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
			.finalLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
		},
	};
	VkAttachmentReference cref = { .attachment = 0, .layout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL };
	VkAttachmentReference dref = { .attachment = 1, .layout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL };
	VkSubpassDescription subpass = {
		.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS,
		.colorAttachmentCount = 1,
		.pColorAttachments = &cref,
		.pDepthStencilAttachment = &dref,
	};
	VkRenderPassCreateInfo rpci = {
		.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO,
		.attachmentCount = 2,
		.pAttachments = atts,
		.subpassCount = 1,
		.pSubpasses = &subpass,
	};
	VkRenderPass rp = VK_NULL_HANDLE;
	if (c->create_rp(c->device, &rpci, NULL, &rp) != VK_SUCCESS)
		return false;

	VkImageView fb_views[2] = { color_view, depth_view };
	VkFramebufferCreateInfo fbci = {
		.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO,
		.renderPass = rp,
		.attachmentCount = 2,
		.pAttachments = fb_views,
		.width = w,
		.height = h,
		.layers = 1,
	};
	VkFramebuffer fb = VK_NULL_HANDLE;
	if (c->create_fb(c->device, &fbci, NULL, &fb) != VK_SUCCESS)
		return false;

	VkShaderModuleCreateInfo vsci = {
		.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
		.codeSize = sizeof(pbr_heavy_vert_spv),
		.pCode = pbr_heavy_vert_spv,
	};
	VkShaderModuleCreateInfo fsci = {
		.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
		.codeSize = sizeof(pbr_heavy_frag_spv),
		.pCode = pbr_heavy_frag_spv,
	};
	VkShaderModule vs = VK_NULL_HANDLE, fs = VK_NULL_HANDLE;
	if (c->create_shader(c->device, &vsci, NULL, &vs) != VK_SUCCESS ||
	    c->create_shader(c->device, &fsci, NULL, &fs) != VK_SUCCESS)
		return false;

	VkPushConstantRange pcr = {
		.stageFlags = VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT,
		.offset = 0,
		.size = sizeof(struct pbr_push),
	};
	VkPipelineLayoutCreateInfo plci = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
		.pushConstantRangeCount = 1,
		.pPushConstantRanges = &pcr,
	};
	VkPipelineLayout pl = VK_NULL_HANDLE;
	if (c->create_pl(c->device, &plci, NULL, &pl) != VK_SUCCESS)
		return false;

	VkPipelineShaderStageCreateInfo stages[2] = {
		{ .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_VERTEX_BIT, .module = vs, .pName = "main" },
		{ .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_FRAGMENT_BIT, .module = fs, .pName = "main" },
	};
	VkPipelineVertexInputStateCreateInfo vi = { .sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO };
	VkPipelineInputAssemblyStateCreateInfo ia = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO,
		.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST,
	};
	VkViewport vp = { .width = (float)w, .height = (float)h, .maxDepth = 1.0f };
	VkRect2D scissor = { .extent = { w, h } };
	VkPipelineViewportStateCreateInfo vps = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO,
		.viewportCount = 1, .pViewports = &vp,
		.scissorCount = 1, .pScissors = &scissor,
	};
	VkPipelineRasterizationStateCreateInfo rs = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO,
		.polygonMode = VK_POLYGON_MODE_FILL,
		.cullMode = VK_CULL_MODE_BACK_BIT,
		.frontFace = VK_FRONT_FACE_COUNTER_CLOCKWISE,
		.lineWidth = 1.0f,
	};
	VkPipelineMultisampleStateCreateInfo ms = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO,
		.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT,
	};
	VkPipelineDepthStencilStateCreateInfo ds = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO,
		.depthTestEnable = VK_TRUE,
		.depthWriteEnable = VK_TRUE,
		.depthCompareOp = VK_COMPARE_OP_LESS,
	};
	VkPipelineColorBlendAttachmentState cba = {
		.colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
		                  VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT,
	};
	VkPipelineColorBlendStateCreateInfo cb = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO,
		.attachmentCount = 1,
		.pAttachments = &cba,
	};
	VkGraphicsPipelineCreateInfo gpci = {
		.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,
		.stageCount = 2,
		.pStages = stages,
		.pVertexInputState = &vi,
		.pInputAssemblyState = &ia,
		.pViewportState = &vps,
		.pRasterizationState = &rs,
		.pMultisampleState = &ms,
		.pDepthStencilState = &ds,
		.pColorBlendState = &cb,
		.layout = pl,
		.renderPass = rp,
		.subpass = 0,
	};
	uint64_t t_pipe0 = now_ns();
	VkPipeline pipe = VK_NULL_HANDLE;
	if (c->create_gfx_pipes(c->device, VK_NULL_HANDLE, 1, &gpci, NULL, &pipe) != VK_SUCCESS)
		return false;
	double pipe_ms = (double)(now_ns() - t_pipe0) / 1e6;

	/* Double-buffered frames-in-flight (2 slots) like real 3D games */
	VkCommandBuffer cmds[2];
	VkCommandBufferAllocateInfo cbai = {
		.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
		.commandPool = c->cmd_pool,
		.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
		.commandBufferCount = 2,
	};
	c->alloc_cb(c->device, &cbai, cmds);
	VkFence fences[2];
	VkFenceCreateInfo fci = {
		.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO,
		.flags = VK_FENCE_CREATE_SIGNALED_BIT,
	};
	c->create_fence(c->device, &fci, NULL, &fences[0]);
	c->create_fence(c->device, &fci, NULL, &fences[1]);

	/* Tiny readback buffer to verify last frame rendered non-black pixels */
	VkBuffer rb_buf = VK_NULL_HANDLE;
	VkDeviceMemory rb_mem = VK_NULL_HANDLE;
	create_buf(c, 4096, VK_BUFFER_USAGE_TRANSFER_DST_BIT,
	    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
	    &rb_buf, &rb_mem);

	const uint32_t warmup = 6;
	const uint32_t total = warmup + frames;
	const uint32_t verts_per_inst = seg_u * seg_v * 6u;
	const uint64_t tris_per_frame = (uint64_t)seg_u * seg_v * 2ull * instances;
	double *frame_ms = (double *)calloc(frames, sizeof(double));
	uint64_t bench_start = 0;

	for (uint32_t f = 0; f < total; f++) {
		uint32_t slot = f & 1u;
		uint64_t t0 = now_ns();
		if (f == warmup)
			bench_start = t0;
		c->wait_fences(c->device, 1, &fences[slot], VK_TRUE, 10000000000ull);
		c->reset_fences(c->device, 1, &fences[slot]);

		VkCommandBufferBeginInfo bi = {
			.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
			.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
		};
		c->begin_cb(cmds[slot], &bi);
		VkClearValue clears[2] = {
			{ .color = { .float32 = { 0.02f, 0.03f, 0.05f, 1.0f } } },
			{ .depthStencil = { .depth = 1.0f, .stencil = 0 } },
		};
		VkRenderPassBeginInfo rbi = {
			.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO,
			.renderPass = rp,
			.framebuffer = fb,
			.renderArea = { .extent = { w, h } },
			.clearValueCount = 2,
			.pClearValues = clears,
		};
		c->cmd_begin_rp(cmds[slot], &rbi, VK_SUBPASS_CONTENTS_INLINE);
		c->cmd_bind_pipe(cmds[slot], VK_PIPELINE_BIND_POINT_GRAPHICS, pipe);
		struct pbr_push pc = {
			.u_time = (float)f * 0.01667f,
			.u_aspect = (float)w / (float)h,
			.u_seg_u = seg_u,
			.u_seg_v = seg_v,
			.u_instances = instances,
			.u_complexity = complexity,
		};
		c->cmd_push_const(cmds[slot], pl, VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT, 0, sizeof(pc), &pc);
		c->cmd_draw(cmds[slot], verts_per_inst, instances, 0, 0);
		c->cmd_end_rp(cmds[slot]);

		if (f == total - 1 && rb_buf) {
			VkBufferImageCopy bic = {
				.imageSubresource = { .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1 },
				.imageOffset = { (int32_t)(w / 2u - 16u), (int32_t)(h / 2u - 16u), 0 },
				.imageExtent = { 32, 32, 1 },
			};
			c->cmd_copy_img_to_buf(cmds[slot], color_img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, rb_buf, 1, &bic);
		}
		c->end_cb(cmds[slot]);

		VkSubmitInfo si = {
			.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
			.commandBufferCount = 1,
			.pCommandBuffers = &cmds[slot],
		};
		c->queue_submit(c->queue, 1, &si, fences[slot]);
		uint64_t t1 = now_ns();
		if (f >= warmup)
			frame_ms[f - warmup] = (double)(t1 - t0) / 1e6;
	}
	c->wait_fences(c->device, 2, fences, VK_TRUE, 10000000000ull);
	uint64_t bench_end = now_ns();
	double wall_s = (double)(bench_end - bench_start) / 1e9;
	double fps = (double)frames / wall_s;
	double mtri_s = ((double)tris_per_frame * fps) / 1e6;
	double gpix_s = ((double)w * (double)h * fps) / 1e9;

	uint32_t non_bg = 0;
	if (rb_mem) {
		uint32_t *px = NULL;
		if (c->map_mem(c->device, rb_mem, 0, 4096, 0, (void **)&px) == VK_SUCCESS && px) {
			for (int i = 0; i < 1024; i++) {
				if ((px[i] & 0x00ffffffu) != 0x000d0805u && (px[i] & 0x00ffffffu) != 0u)
					non_bg++;
			}
			c->unmap_mem(c->device, rb_mem);
		}
	}

	struct stats_summary st = compute_stats(frame_ms, frames);
	printf("[vk_bench:pbr_heavy_3d] %ux%u tris/f=%llu comp=%u pipe=%.2fms | FPS=%.2f (%.2f MTri/s, %.2f GPix/s) | frame avg=%.2f p50=%.2f p95=%.2f p99=%.2f max=%.2f ms | center_lit_px=%u/1024\n",
	    w, h, (unsigned long long)tris_per_frame, complexity, pipe_ms,
	    fps, mtri_s, gpix_s, st.avg_ms, st.p50_ms, st.p95_ms, st.p99_ms, st.max_ms, non_bg);
	if (json_out) {
		printf("JSON_RESULT:{\"suite\":\"pbr_heavy_3d\",\"w\":%u,\"h\":%u,\"tris_per_frame\":%llu,\"fps\":%.3f,\"avg_ms\":%.3f,\"p50_ms\":%.3f,\"p95_ms\":%.3f,\"p99_ms\":%.3f,\"pipe_ms\":%.3f,\"lit_px\":%u}\n",
		    w, h, (unsigned long long)tris_per_frame, fps, st.avg_ms, st.p50_ms, st.p95_ms, st.p99_ms, pipe_ms, non_bg);
	}

	free(frame_ms);
	c->device_wait_idle(c->device);
	if (rb_buf) c->destroy_buf(c->device, rb_buf, NULL);
	if (rb_mem) c->free_mem(c->device, rb_mem, NULL);
	c->destroy_fence(c->device, fences[0], NULL);
	c->destroy_fence(c->device, fences[1], NULL);
	c->destroy_pipe(c->device, pipe, NULL);
	c->destroy_pl(c->device, pl, NULL);
	c->destroy_shader(c->device, vs, NULL);
	c->destroy_shader(c->device, fs, NULL);
	c->destroy_fb(c->device, fb, NULL);
	c->destroy_rp(c->device, rp, NULL);
	c->destroy_img_view(c->device, color_view, NULL);
	c->destroy_img_view(c->device, depth_view, NULL);
	c->destroy_img(c->device, color_img, NULL);
	c->destroy_img(c->device, depth_img, NULL);
	c->free_mem(c->device, color_mem, NULL);
	c->free_mem(c->device, depth_mem, NULL);
	c->reset_cp(c->device, c->cmd_pool, 0);
	return true;
}

/* Suite 2: 65,536-particle 3D physics compute throughput */
static bool
run_compute_suite(struct vk_ctx *c, uint32_t frames, bool json_out)
{
	const uint32_t count = 65536u;
	const VkDeviceSize bytes = (VkDeviceSize)count * 16u;
	VkBuffer pos_buf = VK_NULL_HANDLE, vel_buf = VK_NULL_HANDLE;
	VkDeviceMemory pos_mem = VK_NULL_HANDLE, vel_mem = VK_NULL_HANDLE;
	if (!create_buf(c, bytes, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
	        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, &pos_buf, &pos_mem) ||
	    !create_buf(c, bytes, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
	        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, &vel_buf, &vel_mem))
		return false;

	float *pinit = NULL, *vinit = NULL;
	if (c->map_mem(c->device, pos_mem, 0, bytes, 0, (void **)&pinit) == VK_SUCCESS && pinit) {
		for (uint32_t i = 0; i < count; i++) {
			float t = (float)i * 0.001f;
			pinit[i * 4 + 0] = sinf(t) * 2.0f;
			pinit[i * 4 + 1] = cosf(t * 1.3f) * 2.0f;
			pinit[i * 4 + 2] = sinf(t * 0.7f) * 2.0f;
			pinit[i * 4 + 3] = 1.0f;
		}
		c->unmap_mem(c->device, pos_mem);
	}
	if (c->map_mem(c->device, vel_mem, 0, bytes, 0, (void **)&vinit) == VK_SUCCESS && vinit) {
		memset(vinit, 0, bytes);
		c->unmap_mem(c->device, vel_mem);
	}

	VkDescriptorSetLayoutBinding binds[2] = {
		{ .binding = 0, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = 1, .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT },
		{ .binding = 1, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = 1, .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT },
	};
	VkDescriptorSetLayoutCreateInfo dslci = {
		.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
		.bindingCount = 2,
		.pBindings = binds,
	};
	VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
	c->create_dsl(c->device, &dslci, NULL, &dsl);

	VkDescriptorPoolSize dps = { .type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = 2 };
	VkDescriptorPoolCreateInfo dpci = {
		.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
		.maxSets = 1,
		.poolSizeCount = 1,
		.pPoolSizes = &dps,
	};
	VkDescriptorPool dp = VK_NULL_HANDLE;
	c->create_dp(c->device, &dpci, NULL, &dp);

	VkDescriptorSet ds = VK_NULL_HANDLE;
	VkDescriptorSetAllocateInfo dsai = {
		.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
		.descriptorPool = dp,
		.descriptorSetCount = 1,
		.pSetLayouts = &dsl,
	};
	c->alloc_ds(c->device, &dsai, &ds);
	VkDescriptorBufferInfo bi0 = { .buffer = pos_buf, .range = bytes };
	VkDescriptorBufferInfo bi1 = { .buffer = vel_buf, .range = bytes };
	VkWriteDescriptorSet writes[2] = {
		{ .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = ds, .dstBinding = 0, .descriptorCount = 1, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &bi0 },
		{ .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = ds, .dstBinding = 1, .descriptorCount = 1, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &bi1 },
	};
	c->update_ds(c->device, 2, writes, 0, NULL);

	struct { float dt; float time; uint32_t count; uint32_t substeps; } push = { 0.016f, 0.0f, count, 8u };
	VkPushConstantRange pcr = { .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT, .size = sizeof(push) };
	VkPipelineLayoutCreateInfo plci = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
		.setLayoutCount = 1, .pSetLayouts = &dsl,
		.pushConstantRangeCount = 1, .pPushConstantRanges = &pcr,
	};
	VkPipelineLayout pl = VK_NULL_HANDLE;
	c->create_pl(c->device, &plci, NULL, &pl);

	VkShaderModuleCreateInfo sci = {
		.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
		.codeSize = sizeof(particles_comp_spv),
		.pCode = particles_comp_spv,
	};
	VkShaderModule sm = VK_NULL_HANDLE;
	c->create_shader(c->device, &sci, NULL, &sm);
	VkComputePipelineCreateInfo cpci = {
		.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
		.stage = { .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_COMPUTE_BIT, .module = sm, .pName = "main" },
		.layout = pl,
	};
	VkPipeline pipe = VK_NULL_HANDLE;
	c->create_comp_pipes(c->device, VK_NULL_HANDLE, 1, &cpci, NULL, &pipe);

	VkCommandBuffer cmd = VK_NULL_HANDLE;
	VkCommandBufferAllocateInfo cbai = {
		.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
		.commandPool = c->cmd_pool,
		.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
		.commandBufferCount = 1,
	};
	c->alloc_cb(c->device, &cbai, &cmd);
	VkFence fence = VK_NULL_HANDLE;
	VkFenceCreateInfo fci = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
	c->create_fence(c->device, &fci, NULL, &fence);

	const uint32_t dispatches_per_frame = 4u;
	double *ms = (double *)calloc(frames, sizeof(double));
	for (uint32_t f = 0; f < frames + 4u; f++) {
		uint64_t t0 = now_ns();
		VkCommandBufferBeginInfo cbi = {
			.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
			.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
		};
		c->begin_cb(cmd, &cbi);
		c->cmd_bind_pipe(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
		c->cmd_bind_ds(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0, 1, &ds, 0, NULL);
		for (uint32_t d = 0; d < dispatches_per_frame; d++) {
			push.time = (float)(f * dispatches_per_frame + d) * 0.004f;
			c->cmd_push_const(cmd, pl, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(push), &push);
			c->cmd_dispatch(cmd, count / 128u, 1, 1);
			if (d + 1u < dispatches_per_frame) {
				VkMemoryBarrier mb = {
					.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
					.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
					.dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT,
				};
				c->cmd_barrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
				    0, 1, &mb, 0, NULL, 0, NULL);
			}
		}
		c->end_cb(cmd);
		VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &cmd };
		c->queue_submit(c->queue, 1, &si, fence);
		c->wait_fences(c->device, 1, &fence, VK_TRUE, 10000000000ull);
		c->reset_fences(c->device, 1, &fence);
		uint64_t t1 = now_ns();
		if (f >= 4u)
			ms[f - 4u] = (double)(t1 - t0) / 1e6;
	}
	struct stats_summary st = compute_stats(ms, frames);
	double mpart_s = ((double)count * dispatches_per_frame * push.substeps) / (st.avg_ms * 1e3);
	printf("[vk_bench:compute_65k] 65536x%ux%u steps | avg=%.3f p50=%.3f p95=%.3f p99=%.3f ms | %.2f Mparticle-steps/s\n",
	    dispatches_per_frame, push.substeps, st.avg_ms, st.p50_ms, st.p95_ms, st.p99_ms, mpart_s);
	if (json_out) {
		printf("JSON_RESULT:{\"suite\":\"compute_65k\",\"avg_ms\":%.3f,\"p50_ms\":%.3f,\"p95_ms\":%.3f,\"p99_ms\":%.3f,\"mpart_steps_s\":%.2f}\n",
		    st.avg_ms, st.p50_ms, st.p95_ms, st.p99_ms, mpart_s);
	}

	free(ms);
	c->device_wait_idle(c->device);
	c->destroy_fence(c->device, fence, NULL);
	c->destroy_pipe(c->device, pipe, NULL);
	c->destroy_shader(c->device, sm, NULL);
	c->destroy_pl(c->device, pl, NULL);
	c->destroy_dp(c->device, dp, NULL);
	c->destroy_dsl(c->device, dsl, NULL);
	c->destroy_buf(c->device, pos_buf, NULL);
	c->destroy_buf(c->device, vel_buf, NULL);
	c->free_mem(c->device, pos_mem, NULL);
	c->free_mem(c->device, vel_mem, NULL);
	c->reset_cp(c->device, c->cmd_pool, 0);
	return true;
}

/* Suite 3 & 4: Submit Storm & Fence Latency (directly measures K1+K2+K3+K4+T5) */
static bool
run_submit_and_fence_suite(struct vk_ctx *c, uint32_t storm_iters, uint32_t fence_iters, bool json_out)
{
	VkBuffer out_buf = VK_NULL_HANDLE;
	VkDeviceMemory out_mem = VK_NULL_HANDLE;
	if (!create_buf(c, 4096, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
	        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, &out_buf, &out_mem))
		return false;

	VkDescriptorSetLayoutBinding bind = {
		.binding = 0, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = 1, .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
	};
	VkDescriptorSetLayoutCreateInfo dslci = { .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, .bindingCount = 1, .pBindings = &bind };
	VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
	c->create_dsl(c->device, &dslci, NULL, &dsl);

	VkDescriptorPoolSize dps = { .type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = 1 };
	VkDescriptorPoolCreateInfo dpci = { .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, .maxSets = 1, .poolSizeCount = 1, .pPoolSizes = &dps };
	VkDescriptorPool dp = VK_NULL_HANDLE;
	c->create_dp(c->device, &dpci, NULL, &dp);

	VkDescriptorSet ds = VK_NULL_HANDLE;
	VkDescriptorSetAllocateInfo dsai = { .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, .descriptorPool = dp, .descriptorSetCount = 1, .pSetLayouts = &dsl };
	c->alloc_ds(c->device, &dsai, &ds);
	VkDescriptorBufferInfo bi = { .buffer = out_buf, .range = 4096 };
	VkWriteDescriptorSet w = {
		.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = ds, .dstBinding = 0,
		.descriptorCount = 1, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &bi,
	};
	c->update_ds(c->device, 1, &w, 0, NULL);

	VkPushConstantRange pcr = { .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT, .size = sizeof(uint32_t) };
	VkPipelineLayoutCreateInfo plci = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
		.setLayoutCount = 1, .pSetLayouts = &dsl,
		.pushConstantRangeCount = 1, .pPushConstantRanges = &pcr,
	};
	VkPipelineLayout pl = VK_NULL_HANDLE;
	c->create_pl(c->device, &plci, NULL, &pl);

	VkShaderModuleCreateInfo sci = { .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, .codeSize = sizeof(noop_fence_comp_spv), .pCode = noop_fence_comp_spv };
	VkShaderModule sm = VK_NULL_HANDLE;
	c->create_shader(c->device, &sci, NULL, &sm);
	VkComputePipelineCreateInfo cpci = {
		.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
		.stage = { .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_COMPUTE_BIT, .module = sm, .pName = "main" },
		.layout = pl,
	};
	VkPipeline pipe = VK_NULL_HANDLE;
	c->create_comp_pipes(c->device, VK_NULL_HANDLE, 1, &cpci, NULL, &pipe);

	const uint32_t batch = 12u;
	VkCommandBuffer cmds[12];
	VkCommandBufferAllocateInfo cbai = {
		.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
		.commandPool = c->cmd_pool,
		.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
		.commandBufferCount = batch,
	};
	c->alloc_cb(c->device, &cbai, cmds);
	for (uint32_t i = 0; i < batch; i++) {
		VkCommandBufferBeginInfo cbi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
		c->begin_cb(cmds[i], &cbi);
		c->cmd_bind_pipe(cmds[i], VK_PIPELINE_BIND_POINT_COMPUTE, pipe);
		c->cmd_bind_ds(cmds[i], VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0, 1, &ds, 0, NULL);
		uint32_t tok = 0x51a00000u + i;
		c->cmd_push_const(cmds[i], pl, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(tok), &tok);
		c->cmd_dispatch(cmds[i], 1, 1, 1);
		c->end_cb(cmds[i]);
	}

	VkFence fences[12];
	VkFenceCreateInfo fci = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
	for (uint32_t i = 0; i < batch; i++)
		c->create_fence(c->device, &fci, NULL, &fences[i]);

	/* Part A: submit_storm (batch independent queue submits per burst) */
	if (storm_iters > 0) {
		double *burst_ms = (double *)calloc(storm_iters, sizeof(double));
		for (uint32_t it = 0; it < storm_iters + 3u; it++) {
			uint64_t t0 = now_ns();
			for (uint32_t j = 0; j < batch; j++) {
				VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &cmds[j] };
				c->queue_submit(c->queue, 1, &si, fences[j]);
			}
			c->wait_fences(c->device, batch, fences, VK_TRUE, 10000000000ull);
			c->reset_fences(c->device, batch, fences);
			uint64_t t1 = now_ns();
			if (it >= 3u)
				burst_ms[it - 3u] = (double)(t1 - t0) / 1e6;
		}
		struct stats_summary st = compute_stats(burst_ms, storm_iters);
		double subs_per_sec = ((double)batch * 1000.0) / st.avg_ms;
		printf("[vk_bench:submit_storm] %u bursts x %u submits | burst avg=%.3f p50=%.3f p95=%.3f p99=%.3f ms | %.1f submits/s\n",
		    storm_iters, batch, st.avg_ms, st.p50_ms, st.p95_ms, st.p99_ms, subs_per_sec);
		if (json_out) {
			printf("JSON_RESULT:{\"suite\":\"submit_storm\",\"avg_ms\":%.3f,\"p50_ms\":%.3f,\"p95_ms\":%.3f,\"p99_ms\":%.3f,\"submits_per_sec\":%.1f}\n",
			    st.avg_ms, st.p50_ms, st.p95_ms, st.p99_ms, subs_per_sec);
		}
		free(burst_ms);
	}

	/* Part B: fence_latency (tight submit + wait round-trip us + cached-fence re-poll ns) */
	if (fence_iters > 0) {
		double *rt_ms = (double *)calloc(fence_iters, sizeof(double));
		for (uint32_t it = 0; it < fence_iters + 10u; it++) {
			uint64_t t0 = now_ns();
			VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &cmds[0] };
			c->queue_submit(c->queue, 1, &si, fences[0]);
			c->wait_fences(c->device, 1, &fences[0], VK_TRUE, 10000000000ull);
			uint64_t t1 = now_ns();
			if (it < fence_iters + 9u)
				c->reset_fences(c->device, 1, &fences[0]);
			if (it >= 10u)
				rt_ms[it - 10u] = (double)(t1 - t0) / 1e6;
		}
		/* Re-poll already signaled fence 500x to measure T5 userspace fence cache */
		uint64_t p0 = now_ns();
		for (int k = 0; k < 500; k++)
			(void)c->get_fence_status(c->device, fences[0]);
		uint64_t p1 = now_ns();
		double poll_ns = (double)(p1 - p0) / 500.0;
		c->reset_fences(c->device, 1, &fences[0]);

		struct stats_summary st = compute_stats(rt_ms, fence_iters);
		printf("[vk_bench:fence_latency] %u round-trips | avg=%.1f p50=%.1f p95=%.1f p99=%.1f min=%.1f us | done-poll=%.1f ns\n",
		    fence_iters, st.avg_ms * 1e3, st.p50_ms * 1e3, st.p95_ms * 1e3, st.p99_ms * 1e3, st.min_ms * 1e3, poll_ns);
		if (json_out) {
			printf("JSON_RESULT:{\"suite\":\"fence_latency\",\"avg_us\":%.2f,\"p50_us\":%.2f,\"p95_us\":%.2f,\"p99_us\":%.2f,\"min_us\":%.2f,\"done_poll_ns\":%.1f}\n",
			    st.avg_ms * 1e3, st.p50_ms * 1e3, st.p95_ms * 1e3, st.p99_ms * 1e3, st.min_ms * 1e3, poll_ns);
		}
		free(rt_ms);
	}

	c->device_wait_idle(c->device);
	for (uint32_t i = 0; i < batch; i++)
		c->destroy_fence(c->device, fences[i], NULL);
	c->destroy_pipe(c->device, pipe, NULL);
	c->destroy_shader(c->device, sm, NULL);
	c->destroy_pl(c->device, pl, NULL);
	c->destroy_dp(c->device, dp, NULL);
	c->destroy_dsl(c->device, dsl, NULL);
	c->destroy_buf(c->device, out_buf, NULL);
	c->free_mem(c->device, out_mem, NULL);
	c->reset_cp(c->device, c->cmd_pool, 0);
	return true;
}

int
main(int argc, char **argv)
{
	const char *turnip_path = NULL;
	const char *suite = "all";
	uint32_t width = 1216, height = 2688;
	uint32_t pbr_frames = 60, compute_frames = 80, storm_iters = 20, fence_iters = 300;
	uint32_t seg_u = 64, seg_v = 64, instances = 16, complexity = 4;
	bool json_out = false;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--turnip") && i + 1 < argc) turnip_path = argv[++i];
		else if (!strcmp(argv[i], "--suite") && i + 1 < argc) suite = argv[++i];
		else if (!strcmp(argv[i], "--width") && i + 1 < argc) width = (uint32_t)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--height") && i + 1 < argc) height = (uint32_t)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--frames") && i + 1 < argc) pbr_frames = (uint32_t)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--compute-frames") && i + 1 < argc) compute_frames = (uint32_t)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--storm-iters") && i + 1 < argc) storm_iters = (uint32_t)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--fence-iters") && i + 1 < argc) fence_iters = (uint32_t)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--seg") && i + 1 < argc) seg_u = seg_v = (uint32_t)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--instances") && i + 1 < argc) instances = (uint32_t)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--complexity") && i + 1 < argc) complexity = (uint32_t)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--json")) json_out = true;
	}

	char gpu_before[256], fan_before[256], gpu_after[256], fan_after[256];
	read_sysctl_str("hw.nx789j_gpu_stats", gpu_before, sizeof(gpu_before));
	read_sysctl_str("hw.nx789j_fan_stats", fan_before, sizeof(fan_before));
	printf("[vk_bench] telemetry_before: gpu=[%s] fan=[%s]\n", gpu_before, fan_before);

	struct vk_ctx ctx;
	if (!vk_init(&ctx, turnip_path))
		return 1;

	bool ok = true;
	if (!strcmp(suite, "all") || !strcmp(suite, "pbr"))
		ok &= run_pbr_suite(&ctx, width, height, pbr_frames, seg_u, seg_v, instances, complexity, json_out);
	if (ok && (!strcmp(suite, "all") || !strcmp(suite, "compute")))
		ok &= run_compute_suite(&ctx, compute_frames, json_out);
	if (ok && (!strcmp(suite, "all") || !strcmp(suite, "submit") || !strcmp(suite, "fence"))) {
		uint32_t s = (!strcmp(suite, "fence")) ? 0 : storm_iters;
		uint32_t f = (!strcmp(suite, "submit")) ? 0 : fence_iters;
		ok &= run_submit_and_fence_suite(&ctx, s, f, json_out);
	}

	read_sysctl_str("hw.nx789j_gpu_stats", gpu_after, sizeof(gpu_after));
	read_sysctl_str("hw.nx789j_fan_stats", fan_after, sizeof(fan_after));
	printf("[vk_bench] telemetry_after:  gpu=[%s] fan=[%s]\n", gpu_after, fan_after);

	vk_shutdown(&ctx);
	return ok ? 0 : 2;
}
