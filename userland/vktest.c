/* SPDX-License-Identifier: MIT */
/* NX789J / SM8750 / Adreno 830 Vulkan/Turnip early-boot smoke verifier (Wave 24 + Wave 25).
 *
 * Replaces the legacy prebuilt `vktest` (which unconditionally called `sleep(5)` at `_main+0x80`
 * and spammed 55 lines including 8 ASCII triangle rows on COM6) with:
 *   1. Event-driven GPU readiness check (`hw.nx789j_gpu_stats` `ready=1` -> 0 ms wait when the
 *      GPU is already up, or 20 ms `usleep` polling up to `VKTEST_BOOT_WAIT_MS` default 5000 ms,
 *      plus `vkEnumeratePhysicalDevices` retry if IOKit publication lags) — saving ~5.0 s on
 *      every cold boot without sacrificing reliability.
 *   2. Quiet-by-default COM6 output (55 lines -> 2 lines, -96.4%):
 *        VKTEST: start (service PandoraAdrenoGpu)
 *        VKTEST: PASS (0 failures, Adreno (TM) 830 ..., parts 1..5 ok, wait=0ms, run=XXms)
 *      preserving exact `com6_forensics.py` markers (`VKTEST: start` + `VKTEST: PASS`), while
 *      automatically dumping full per-part diagnostics on ANY failure or `-v`/`VKTEST_VERBOSE=1`.
 *   3. Full 5-part hardware verification parity (Part 1 instance/device/queue, Part 2 buffer
 *      fill+update, Part 3 64x64 RGBA8 clear+copy, Part 4 compute shader, Part 5 graphics render
 *      pass triangle with explicit `0 -> VK_SUBPASS_EXTERNAL` COLOR_ATTACHMENT_WRITE -> TRANSFER_READ
 *      `VkSubpassDependency` so Adreno 830 Turnip sysmem flushes CCU color cache before
 *      `vkCmdCopyImageToBuffer`, plus optional `/usr/libexec/mtltest` handoff).
 */
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "vktest_spv.h"

#define VKTEST_BUF_SIZE         65536u
#define VKTEST_FILL_BYTES       16384u
#define VKTEST_FILL_WORDS       (VKTEST_FILL_BYTES / 4u)
#define VKTEST_FILL_PATTERN     0x16161616u
#define VKTEST_UPDATE_OFFSET    32768u
#define VKTEST_UPDATE_WORD_IDX  (VKTEST_UPDATE_OFFSET / 4u)
#define VKTEST_IMG_DIM          64u
#define VKTEST_IMG_PIXELS       (VKTEST_IMG_DIM * VKTEST_IMG_DIM)
#define VKTEST_CLEAR_EXPECTED   0xffbf8040u
#define VKTEST_TRI_GREEN        0xff00ff00u
#define VKTEST_TRI_BLACK        0xff000000u
#define VKTEST_DEFAULT_WAIT_MS  5000u
#define VKTEST_POLL_STEP_US     20000u

typedef struct {
    uint32_t wrong_words;
    uint32_t fill_first;
    uint32_t fill_last;
    uint32_t upd[4];
} vktest_part2_result_t;

typedef struct {
    uint32_t wrong_pixels;
    uint32_t p0;
    uint32_t p1;
    uint32_t plast;
} vktest_part3_result_t;

typedef struct {
    uint32_t wrong_words;
    uint32_t first_bad;
    uint32_t w0;
    uint32_t w1;
    uint32_t wlast;
} vktest_part4_result_t;

typedef struct {
    uint32_t green;
    uint32_t black;
    uint32_t other;
    uint32_t clearly_wrong;
    uint32_t p8_8;
    uint32_t p56_56;
} vktest_part5_result_t;

/* Pure-C testable helpers (exercised directly by host ASan+UBSan+TSan suite). */
static bool vktest_parse_gpu_ready(const char *stats) {
    if (!stats || !*stats) return false;
    const char *p = stats;
    while ((p = strstr(p, "ready=")) != NULL) {
        if (p == stats || p[-1] == ' ' || p[-1] == '\t' || p[-1] == ':') {
            if (p[6] == '1' && (p[7] == '\0' || p[7] == ' ' || p[7] == '\t' || p[7] == '\n' || p[7] == '\r'))
                return true;
            if (p[6] == '0')
                return false;
        }
        p += 6;
    }
    return false;
}

static uint32_t vktest_parse_wait_ms(const char *env_val, uint32_t fallback_ms) {
    if (!env_val || env_val[0] < '0' || env_val[0] > '9') return fallback_ms;
    char *end = NULL;
    unsigned long v = strtoul(env_val, &end, 10);
    if (end == env_val || *end != '\0') return fallback_ms;
    if (v > 30000ul) v = 30000ul;
    return (uint32_t)v;
}

static const char *vktest_select_service(const char *bootargs, bool *need_pandora_env) {
    if (bootargs && strstr(bootargs, "pandora_gpu_metal=1") != NULL) {
        if (need_pandora_env) *need_pandora_env = false;
        return "IOAcceleratorES, Turnip's default";
    }
    if (need_pandora_env) *need_pandora_env = true;
    return "PandoraAdrenoGpu";
}

static vktest_part2_result_t vktest_check_part2(const uint32_t *words, size_t n_words) {
    vktest_part2_result_t r;
    memset(&r, 0, sizeof(r));
    if (!words || n_words < VKTEST_UPDATE_WORD_IDX + 4u) {
        r.wrong_words = VKTEST_FILL_WORDS + 4u;
        return r;
    }
    static const uint32_t exp_upd[4] = {0x16161616u, 0x26262626u, 0x36363636u, 0x46464646u};
    r.fill_first = words[0];
    r.fill_last = words[VKTEST_FILL_WORDS - 1u];
    for (uint32_t i = 0; i < VKTEST_FILL_WORDS; ++i) {
        if (words[i] != VKTEST_FILL_PATTERN) r.wrong_words++;
    }
    for (uint32_t i = 0; i < 4u; ++i) {
        r.upd[i] = words[VKTEST_UPDATE_WORD_IDX + i];
        if (r.upd[i] != exp_upd[i]) r.wrong_words++;
    }
    return r;
}

static vktest_part3_result_t vktest_check_part3(const uint32_t *pixels, size_t n_pixels) {
    vktest_part3_result_t r;
    memset(&r, 0, sizeof(r));
    if (!pixels || n_pixels < VKTEST_IMG_PIXELS) {
        r.wrong_pixels = VKTEST_IMG_PIXELS;
        return r;
    }
    r.p0 = pixels[0];
    r.p1 = pixels[1];
    r.plast = pixels[VKTEST_IMG_PIXELS - 1u];
    for (uint32_t i = 0; i < VKTEST_IMG_PIXELS; ++i) {
        if (pixels[i] != VKTEST_CLEAR_EXPECTED) r.wrong_pixels++;
    }
    return r;
}

static vktest_part4_result_t vktest_check_part4(const uint32_t *words, size_t n_words) {
    vktest_part4_result_t r;
    memset(&r, 0, sizeof(r));
    if (!words || n_words < VKTEST_IMG_PIXELS) {
        r.wrong_words = VKTEST_IMG_PIXELS;
        return r;
    }
    r.w0 = words[0];
    r.w1 = words[1];
    r.wlast = words[VKTEST_IMG_PIXELS - 1u];
    for (uint32_t i = 0; i < VKTEST_IMG_PIXELS; ++i) {
        const uint32_t expected = i * 3u + 0x1000u;
        if (words[i] != expected) {
            if (r.wrong_words == 0u) r.first_bad = i;
            r.wrong_words++;
        }
    }
    return r;
}

static vktest_part5_result_t vktest_check_part5(const uint32_t *pixels, size_t n_pixels) {
    vktest_part5_result_t r;
    memset(&r, 0, sizeof(r));
    if (!pixels || n_pixels < VKTEST_IMG_PIXELS) {
        r.clearly_wrong = VKTEST_IMG_PIXELS;
        return r;
    }
    r.p8_8 = pixels[8u * VKTEST_IMG_DIM + 8u];
    r.p56_56 = pixels[56u * VKTEST_IMG_DIM + 56u];
    for (uint32_t y = 0; y < VKTEST_IMG_DIM; ++y) {
        for (uint32_t x = 0; x < VKTEST_IMG_DIM; ++x) {
            const uint32_t px = pixels[y * VKTEST_IMG_DIM + x];
            if (px == VKTEST_TRI_GREEN) {
                r.green++;
                if (x + y > 65u) r.clearly_wrong++;
            } else if (px == VKTEST_TRI_BLACK) {
                r.black++;
                if (x + y < 61u) r.clearly_wrong++;
            } else {
                r.other++;
                r.clearly_wrong++;
            }
        }
    }
    if (r.green < 1800u || r.black < 1800u) r.clearly_wrong++;
    return r;
}

#ifndef VKTEST_HOST_TEST

#include <dlfcn.h>
#include <spawn.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#define VK_NO_PROTOTYPES 1
#include <vulkan/vulkan.h>

extern char **environ;

static int g_con = 1;
static bool g_verbose = false;
static uint32_t g_failures = 0;

/* Ring-buffered verbose log: emitted immediately when verbose=1, or flushed on failure. */
#define VKTEST_DIAG_CAP 16384u
static char g_diag_buf[VKTEST_DIAG_CAP];
static size_t g_diag_len = 0;

static void write_all(int fd, const char *buf, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        buf += (size_t)n;
        len -= (size_t)n;
    }
}

static void say_always(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say_always(const char *fmt, ...) {
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line) - 1u, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    size_t len = (size_t)n;
    if (len >= sizeof(line) - 1u) len = sizeof(line) - 2u;
    line[len++] = '\n';
    write_all(g_con, line, len);
}

static void say_detail(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say_detail(const char *fmt, ...) {
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line) - 1u, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    size_t len = (size_t)n;
    if (len >= sizeof(line) - 1u) len = sizeof(line) - 2u;
    line[len++] = '\n';
    if (g_verbose) {
        write_all(g_con, line, len);
    } else if (g_diag_len + len < VKTEST_DIAG_CAP) {
        memcpy(g_diag_buf + g_diag_len, line, len);
        g_diag_len += len;
    }
}

static void flush_diag_on_failure(void) {
    if (!g_verbose && g_diag_len > 0) {
        write_all(g_con, g_diag_buf, g_diag_len);
        g_diag_len = 0;
    }
}

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

/* Wait for kernel GPU driver (`hw.nx789j_gpu_stats` `ready=1`) without blind `sleep(5)`.
 * Returns elapsed wait time in ms (0 ms when GPU is already ready). */
static uint32_t vktest_wait_gpu_ready(uint32_t max_wait_ms) {
    const uint64_t t0 = monotonic_ms();
    char buf[1024];
    for (;;) {
        size_t sz = sizeof(buf) - 1u;
        memset(buf, 0, sizeof(buf));
        int rc = sysctlbyname("hw.nx789j_gpu_stats", buf, &sz, NULL, 0);
        if (rc == 0) {
            buf[sz < sizeof(buf) ? sz : sizeof(buf) - 1u] = '\0';
            if (vktest_parse_gpu_ready(buf)) {
                return (uint32_t)(monotonic_ms() - t0);
            }
        } else {
            /* Kernel without hw.nx789j_gpu_stats: proceed directly to Vulkan probe/retry. */
            return (uint32_t)(monotonic_ms() - t0);
        }
        const uint64_t elapsed = monotonic_ms() - t0;
        if (elapsed >= (uint64_t)max_wait_ms) {
            return (uint32_t)elapsed;
        }
        usleep(VKTEST_POLL_STEP_US);
    }
}

static uint32_t find_mem_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t type_bits, VkMemoryPropertyFlags req) {
    for (uint32_t i = 0; i < mp->memoryTypeCount; ++i) {
        if ((type_bits & (1u << i)) && ((mp->memoryTypes[i].propertyFlags & req) == req))
            return i;
    }
    return UINT32_MAX;
}

static bool check_vk(const char *what, VkResult r) {
    say_detail("VKTEST: %s -> %d%s", what, (int)r, r == VK_SUCCESS ? "" : " FAIL");
    if (r != VK_SUCCESS) {
        g_failures++;
        return false;
    }
    return true;
}

#define LOAD_IPROC(inst, fn) PFN_##fn fn = (PFN_##fn)gipa((inst), #fn)
#define LOAD_DPROC(dev, fn)  PFN_##fn fn = (PFN_##fn)vkGetDeviceProcAddr((dev), #fn)

int main(int argc, char **argv) {
    int con = open("/dev/console", O_WRONLY);
    if (con >= 0) {
        g_con = con;
        dup2(con, 1);
        dup2(con, 2);
    }

    const char *v_env = getenv("VKTEST_VERBOSE");
    if (v_env && strcmp(v_env, "1") == 0) g_verbose = true;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) g_verbose = true;
    }

    const uint32_t max_wait_ms = vktest_parse_wait_ms(getenv("VKTEST_BOOT_WAIT_MS"), VKTEST_DEFAULT_WAIT_MS);
    const uint32_t wait_ms = vktest_wait_gpu_ready(max_wait_ms);
    const uint64_t run_t0 = monotonic_ms();

    char bootargs[1024];
    memset(bootargs, 0, sizeof(bootargs));
    size_t ba_sz = sizeof(bootargs) - 1u;
    (void)sysctlbyname("kern.bootargs", bootargs, &ba_sz, NULL, 0);

    bool need_pandora = true;
    const char *service_name = vktest_select_service(bootargs, &need_pandora);
    if (need_pandora) {
        setenv("TU_DARWIN_SERVICE", "PandoraAdrenoGpu", 1);
        setenv("TU_DARWIN_OPEN_TYPE", "0x4147", 1);
    }
    setenv("TU_DEBUG", "sysmem,nocb", 0);

    say_always("VKTEST: start (service %s)", service_name);

    const char *drv_path = getenv("VK_DRIVER");
    if (!drv_path || !*drv_path) {
        drv_path = (access("/redwood/share/gpu2/libvulkan_freedreno.dylib", R_OK) == 0)
                       ? "/redwood/share/gpu2/libvulkan_freedreno.dylib"
                       : "/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib";
    }

    void *lib = dlopen(drv_path, RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        say_always("VKTEST: dlopen %s FAIL: %s", drv_path, dlerror() ?: "unknown");
        return 1;
    }

    typedef VkResult (*pfn_neg_t)(uint32_t *);
    pfn_neg_t neg = (pfn_neg_t)dlsym(lib, "vk_icdNegotiateLoaderICDInterfaceVersion");
    if (neg) {
        uint32_t ver = 5u;
        VkResult nr = neg(&ver);
        say_detail("VKTEST: loader interface version %u (%d)", ver, (int)nr);
    }

    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)dlsym(lib, "vk_icdGetInstanceProcAddr");
    if (!gipa) {
        say_always("VKTEST: no vk_icdGetInstanceProcAddr FAIL");
        dlclose(lib);
        return 1;
    }

    /* Part 1: Instance, PhysicalDevice (with short readiness retry), Device, Queue */
    LOAD_IPROC(VK_NULL_HANDLE, vkCreateInstance);
    if (!vkCreateInstance) {
        say_always("VKTEST: missing vkCreateInstance FAIL");
        dlclose(lib);
        return 1;
    }

    VkApplicationInfo app_info;
    memset(&app_info, 0, sizeof(app_info));
    app_info.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app_info.pApplicationName = "vktest";
    app_info.pEngineName = "pandora";
    app_info.apiVersion = VK_API_VERSION_1_1;

    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app_info;

    VkInstance inst = VK_NULL_HANDLE;
    if (!check_vk("part 1: vkCreateInstance", vkCreateInstance(&ici, NULL, &inst))) {
        flush_diag_on_failure();
        dlclose(lib);
        return 1;
    }

    LOAD_IPROC(inst, vkDestroyInstance);
    LOAD_IPROC(inst, vkEnumeratePhysicalDevices);
    LOAD_IPROC(inst, vkGetPhysicalDeviceProperties);
    LOAD_IPROC(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD_IPROC(inst, vkGetPhysicalDeviceMemoryProperties);
    LOAD_IPROC(inst, vkCreateDevice);
    LOAD_IPROC(inst, vkGetDeviceProcAddr);

    VkPhysicalDevice phys = VK_NULL_HANDLE;
    uint32_t phys_count = 1u;
    VkResult enum_res = VK_ERROR_INITIALIZATION_FAILED;
    const uint64_t enum_t0 = monotonic_ms();
    for (;;) {
        phys_count = 1u;
        enum_res = vkEnumeratePhysicalDevices(inst, &phys_count, &phys);
        if ((enum_res == VK_SUCCESS || enum_res == VK_INCOMPLETE) && phys_count >= 1u && phys != VK_NULL_HANDLE) {
            enum_res = VK_SUCCESS;
            break;
        }
        if ((monotonic_ms() - enum_t0) >= (uint64_t)max_wait_ms) break;
        usleep(VKTEST_POLL_STEP_US);
    }
    if (!check_vk("part 1: vkEnumeratePhysicalDevices", enum_res) || phys == VK_NULL_HANDLE) {
        say_always("VKTEST: no physical device FAIL");
        flush_diag_on_failure();
        if (vkDestroyInstance) vkDestroyInstance(inst, NULL);
        dlclose(lib);
        return 1;
    }

    VkPhysicalDeviceProperties props;
    memset(&props, 0, sizeof(props));
    vkGetPhysicalDeviceProperties(phys, &props);
    say_detail("VKTEST: device '%s' vendor %#x device %#x api %u.%u.%u driver %#x",
               props.deviceName, props.vendorID, props.deviceID,
               VK_API_VERSION_MAJOR(props.apiVersion),
               VK_API_VERSION_MINOR(props.apiVersion),
               VK_API_VERSION_PATCH(props.apiVersion),
               props.driverVersion);

    VkPhysicalDeviceMemoryProperties memprops;
    memset(&memprops, 0, sizeof(memprops));
    vkGetPhysicalDeviceMemoryProperties(phys, &memprops);
    for (uint32_t i = 0; i < memprops.memoryTypeCount; ++i) {
        say_detail("VKTEST: memory type %u flags %#x heap %u",
                   i, memprops.memoryTypes[i].propertyFlags, memprops.memoryTypes[i].heapIndex);
    }

    uint32_t qf_count = 0u;
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &qf_count, NULL);
    VkQueueFamilyProperties qf_props[8];
    if (qf_count > 8u) qf_count = 8u;
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &qf_count, qf_props);
    uint32_t qf = 0u;
    for (uint32_t i = 0; i < qf_count; ++i) {
        if ((qf_props[i].queueFlags & (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT)) ==
            (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT)) {
            qf = i;
            break;
        }
    }

    float q_prio = 1.0f;
    VkDeviceQueueCreateInfo qci;
    memset(&qci, 0, sizeof(qci));
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = qf;
    qci.queueCount = 1u;
    qci.pQueuePriorities = &q_prio;

    VkDeviceCreateInfo dci;
    memset(&dci, 0, sizeof(dci));
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1u;
    dci.pQueueCreateInfos = &qci;

    VkDevice dev = VK_NULL_HANDLE;
    if (!check_vk("part 1: vkCreateDevice", vkCreateDevice(phys, &dci, NULL, &dev))) {
        flush_diag_on_failure();
        if (vkDestroyInstance) vkDestroyInstance(inst, NULL);
        dlclose(lib);
        return 1;
    }

    LOAD_DPROC(dev, vkDestroyDevice);
    LOAD_DPROC(dev, vkGetDeviceQueue);
    LOAD_DPROC(dev, vkCreateBuffer);
    LOAD_DPROC(dev, vkDestroyBuffer);
    LOAD_DPROC(dev, vkGetBufferMemoryRequirements);
    LOAD_DPROC(dev, vkAllocateMemory);
    LOAD_DPROC(dev, vkFreeMemory);
    LOAD_DPROC(dev, vkBindBufferMemory);
    LOAD_DPROC(dev, vkMapMemory);
    LOAD_DPROC(dev, vkUnmapMemory);
    LOAD_DPROC(dev, vkInvalidateMappedMemoryRanges);
    LOAD_DPROC(dev, vkCreateCommandPool);
    LOAD_DPROC(dev, vkDestroyCommandPool);
    LOAD_DPROC(dev, vkAllocateCommandBuffers);
    LOAD_DPROC(dev, vkBeginCommandBuffer);
    LOAD_DPROC(dev, vkEndCommandBuffer);
    LOAD_DPROC(dev, vkCmdFillBuffer);
    LOAD_DPROC(dev, vkCmdUpdateBuffer);
    LOAD_DPROC(dev, vkCmdPipelineBarrier);
    LOAD_DPROC(dev, vkCmdClearColorImage);
    LOAD_DPROC(dev, vkCmdCopyImageToBuffer);
    LOAD_DPROC(dev, vkCreateImage);
    LOAD_DPROC(dev, vkDestroyImage);
    LOAD_DPROC(dev, vkGetImageMemoryRequirements);
    LOAD_DPROC(dev, vkBindImageMemory);
    LOAD_DPROC(dev, vkCreateFence);
    LOAD_DPROC(dev, vkDestroyFence);
    LOAD_DPROC(dev, vkQueueSubmit);
    LOAD_DPROC(dev, vkWaitForFences);
    LOAD_DPROC(dev, vkResetFences);
    LOAD_DPROC(dev, vkResetCommandBuffer);
    LOAD_DPROC(dev, vkCreateShaderModule);
    LOAD_DPROC(dev, vkDestroyShaderModule);
    LOAD_DPROC(dev, vkCreateDescriptorSetLayout);
    LOAD_DPROC(dev, vkDestroyDescriptorSetLayout);
    LOAD_DPROC(dev, vkCreatePipelineLayout);
    LOAD_DPROC(dev, vkDestroyPipelineLayout);
    LOAD_DPROC(dev, vkCreateComputePipelines);
    LOAD_DPROC(dev, vkDestroyPipeline);
    LOAD_DPROC(dev, vkCreateDescriptorPool);
    LOAD_DPROC(dev, vkDestroyDescriptorPool);
    LOAD_DPROC(dev, vkAllocateDescriptorSets);
    LOAD_DPROC(dev, vkUpdateDescriptorSets);
    LOAD_DPROC(dev, vkCmdBindPipeline);
    LOAD_DPROC(dev, vkCmdBindDescriptorSets);
    LOAD_DPROC(dev, vkCmdDispatch);
    LOAD_DPROC(dev, vkCreateImageView);
    LOAD_DPROC(dev, vkDestroyImageView);
    LOAD_DPROC(dev, vkCreateRenderPass);
    LOAD_DPROC(dev, vkDestroyRenderPass);
    LOAD_DPROC(dev, vkCreateFramebuffer);
    LOAD_DPROC(dev, vkDestroyFramebuffer);
    LOAD_DPROC(dev, vkCreateGraphicsPipelines);
    LOAD_DPROC(dev, vkCmdBeginRenderPass);
    LOAD_DPROC(dev, vkCmdEndRenderPass);
    LOAD_DPROC(dev, vkCmdDraw);

    VkQueue queue = VK_NULL_HANDLE;
    vkGetDeviceQueue(dev, qf, 0u, &queue);
    say_detail("VKTEST: part 1 done (queue family %u)", qf);

    VkBuffer buf = VK_NULL_HANDLE;
    VkDeviceMemory buf_mem = VK_NULL_HANDLE;
    void *mapped = NULL;
    VkCommandPool pool = VK_NULL_HANDLE;
    VkCommandBuffer cmd = VK_NULL_HANDLE;
    VkFence fence = VK_NULL_HANDLE;

    VkImage img3 = VK_NULL_HANDLE;
    VkDeviceMemory img3_mem = VK_NULL_HANDLE;

    VkShaderModule comp_mod = VK_NULL_HANDLE;
    VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
    VkPipelineLayout comp_pl = VK_NULL_HANDLE;
    VkPipeline comp_pipe = VK_NULL_HANDLE;
    VkDescriptorPool dpool = VK_NULL_HANDLE;

    VkImage img5 = VK_NULL_HANDLE;
    VkDeviceMemory img5_mem = VK_NULL_HANDLE;
    VkImageView img5_view = VK_NULL_HANDLE;
    VkRenderPass rp = VK_NULL_HANDLE;
    VkFramebuffer fb = VK_NULL_HANDLE;
    VkShaderModule vs_mod = VK_NULL_HANDLE;
    VkShaderModule fs_mod = VK_NULL_HANDLE;
    VkPipelineLayout gfx_pl = VK_NULL_HANDLE;
    VkPipeline gfx_pipe = VK_NULL_HANDLE;

    /* Part 2: Buffer fill + update + host readback */
    VkBufferCreateInfo bci;
    memset(&bci, 0, sizeof(bci));
    bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    bci.size = VKTEST_BUF_SIZE;
    bci.usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_STORAGE_BUFFER_BIT;
    bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    if (!check_vk("part 2: vkCreateBuffer", vkCreateBuffer(dev, &bci, NULL, &buf))) goto cleanup;

    VkMemoryRequirements breq;
    vkGetBufferMemoryRequirements(dev, buf, &breq);
    uint32_t host_mt = find_mem_type(&memprops, breq.memoryTypeBits,
                                     VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    if (host_mt == UINT32_MAX)
        host_mt = find_mem_type(&memprops, breq.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
    if (host_mt == UINT32_MAX) {
        say_detail("VKTEST: part 2: no host-visible memory type FAIL");
        g_failures++;
        goto cleanup;
    }

    VkMemoryAllocateInfo bai;
    memset(&bai, 0, sizeof(bai));
    bai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    bai.allocationSize = breq.size;
    bai.memoryTypeIndex = host_mt;
    if (!check_vk("part 2: vkAllocateMemory", vkAllocateMemory(dev, &bai, NULL, &buf_mem))) goto cleanup;
    if (!check_vk("part 2: vkBindBufferMemory", vkBindBufferMemory(dev, buf, buf_mem, 0))) goto cleanup;
    if (!check_vk("part 2: vkMapMemory", vkMapMemory(dev, buf_mem, 0, VKTEST_BUF_SIZE, 0, &mapped))) goto cleanup;
    memset(mapped, 0, VKTEST_BUF_SIZE);

    VkCommandPoolCreateInfo cpci;
    memset(&cpci, 0, sizeof(cpci));
    cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    cpci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    cpci.queueFamilyIndex = qf;
    if (!check_vk("part 2: vkCreateCommandPool", vkCreateCommandPool(dev, &cpci, NULL, &pool))) goto cleanup;

    VkCommandBufferAllocateInfo cbai;
    memset(&cbai, 0, sizeof(cbai));
    cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cbai.commandPool = pool;
    cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cbai.commandBufferCount = 1u;
    if (!check_vk("part 2: vkAllocateCommandBuffers", vkAllocateCommandBuffers(dev, &cbai, &cmd))) goto cleanup;

    VkFenceCreateInfo fci;
    memset(&fci, 0, sizeof(fci));
    fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if (!check_vk("part 2: vkCreateFence", vkCreateFence(dev, &fci, NULL, &fence))) goto cleanup;

    {
        static const uint32_t upd_vals[4] = {0x16161616u, 0x26262626u, 0x36363636u, 0x46464646u};
        VkCommandBufferBeginInfo cbbi;
        memset(&cbbi, 0, sizeof(cbbi));
        cbbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        cbbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        vkBeginCommandBuffer(cmd, &cbbi);
        vkCmdFillBuffer(cmd, buf, 0, VKTEST_FILL_BYTES, VKTEST_FILL_PATTERN);
        vkCmdUpdateBuffer(cmd, buf, VKTEST_UPDATE_OFFSET, sizeof(upd_vals), upd_vals);
        VkMemoryBarrier mb;
        memset(&mb, 0, sizeof(mb));
        mb.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
        mb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                             0, 1u, &mb, 0, NULL, 0, NULL);
        vkEndCommandBuffer(cmd);

        VkSubmitInfo si;
        memset(&si, 0, sizeof(si));
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1u;
        si.pCommandBuffers = &cmd;
        if (!check_vk("part 2: vkQueueSubmit", vkQueueSubmit(queue, 1u, &si, fence))) goto cleanup;
        if (!check_vk("part 2: vkWaitForFences", vkWaitForFences(dev, 1u, &fence, VK_TRUE, 5000000000ull))) goto cleanup;

        VkMappedMemoryRange mmr;
        memset(&mmr, 0, sizeof(mmr));
        mmr.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
        mmr.memory = buf_mem;
        mmr.offset = 0;
        mmr.size = VK_WHOLE_SIZE;
        (void)vkInvalidateMappedMemoryRanges(dev, 1u, &mmr);

        vktest_part2_result_t p2 = vktest_check_part2((const uint32_t *)mapped, VKTEST_BUF_SIZE / 4u);
        say_detail("VKTEST: part 2: fill %08x..%08x update %08x %08x %08x %08x, %u words wrong%s",
                   p2.fill_first, p2.fill_last, p2.upd[0], p2.upd[1], p2.upd[2], p2.upd[3],
                   p2.wrong_words, p2.wrong_words ? " FAIL" : "");
        if (p2.wrong_words != 0u) g_failures++;
    }

    /* Part 3: 64x64 RGBA8 image clear + copy to buffer */
    {
        vkResetFences(dev, 1u, &fence);
        vkResetCommandBuffer(cmd, 0);
        memset(mapped, 0, VKTEST_IMG_PIXELS * 4u);

        VkImageCreateInfo ici3;
        memset(&ici3, 0, sizeof(ici3));
        ici3.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
        ici3.imageType = VK_IMAGE_TYPE_2D;
        ici3.format = VK_FORMAT_R8G8B8A8_UNORM;
        ici3.extent.width = VKTEST_IMG_DIM;
        ici3.extent.height = VKTEST_IMG_DIM;
        ici3.extent.depth = 1u;
        ici3.mipLevels = 1u;
        ici3.arrayLayers = 1u;
        ici3.samples = VK_SAMPLE_COUNT_1_BIT;
        ici3.tiling = VK_IMAGE_TILING_OPTIMAL;
        ici3.usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
        ici3.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        ici3.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
        if (!check_vk("part 3: vkCreateImage", vkCreateImage(dev, &ici3, NULL, &img3))) goto cleanup;

        VkMemoryRequirements ireq;
        vkGetImageMemoryRequirements(dev, img3, &ireq);
        uint32_t dev_mt = find_mem_type(&memprops, ireq.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
        if (dev_mt == UINT32_MAX) dev_mt = find_mem_type(&memprops, ireq.memoryTypeBits, 0);
        VkMemoryAllocateInfo iai;
        memset(&iai, 0, sizeof(iai));
        iai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        iai.allocationSize = ireq.size;
        iai.memoryTypeIndex = dev_mt;
        if (!check_vk("part 3: vkAllocateMemory", vkAllocateMemory(dev, &iai, NULL, &img3_mem))) goto cleanup;
        if (!check_vk("part 3: vkBindImageMemory", vkBindImageMemory(dev, img3, img3_mem, 0))) goto cleanup;

        VkCommandBufferBeginInfo cbbi;
        memset(&cbbi, 0, sizeof(cbbi));
        cbbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        cbbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        vkBeginCommandBuffer(cmd, &cbbi);

        VkImageSubresourceRange srr;
        srr.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
        srr.baseMipLevel = 0;
        srr.levelCount = 1u;
        srr.baseArrayLayer = 0;
        srr.layerCount = 1u;

        VkImageMemoryBarrier imb;
        memset(&imb, 0, sizeof(imb));
        imb.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
        imb.oldLayout = VK_IMAGE_LAYOUT_UNDEFINED;
        imb.newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
        imb.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
        imb.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
        imb.image = img3;
        imb.subresourceRange = srr;
        imb.srcAccessMask = 0;
        imb.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                             0, 0, NULL, 0, NULL, 1u, &imb);

        VkClearColorValue cc;
        cc.float32[0] = 0.25f;
        cc.float32[1] = 0.50f;
        cc.float32[2] = 0.75f;
        cc.float32[3] = 1.00f;
        vkCmdClearColorImage(cmd, img3, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &cc, 1u, &srr);

        imb.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
        imb.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
        imb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        imb.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                             0, 0, NULL, 0, NULL, 1u, &imb);

        VkBufferImageCopy bic;
        memset(&bic, 0, sizeof(bic));
        bic.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
        bic.imageSubresource.layerCount = 1u;
        bic.imageExtent.width = VKTEST_IMG_DIM;
        bic.imageExtent.height = VKTEST_IMG_DIM;
        bic.imageExtent.depth = 1u;
        vkCmdCopyImageToBuffer(cmd, img3, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buf, 1u, &bic);

        VkMemoryBarrier mb;
        memset(&mb, 0, sizeof(mb));
        mb.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
        mb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                             0, 1u, &mb, 0, NULL, 0, NULL);
        vkEndCommandBuffer(cmd);

        VkSubmitInfo si;
        memset(&si, 0, sizeof(si));
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1u;
        si.pCommandBuffers = &cmd;
        if (!check_vk("part 3: vkQueueSubmit", vkQueueSubmit(queue, 1u, &si, fence))) goto cleanup;
        if (!check_vk("part 3: vkWaitForFences", vkWaitForFences(dev, 1u, &fence, VK_TRUE, 5000000000ull))) goto cleanup;

        VkMappedMemoryRange mmr;
        memset(&mmr, 0, sizeof(mmr));
        mmr.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
        mmr.memory = buf_mem;
        mmr.offset = 0;
        mmr.size = VK_WHOLE_SIZE;
        (void)vkInvalidateMappedMemoryRanges(dev, 1u, &mmr);

        vktest_part3_result_t p3 = vktest_check_part3((const uint32_t *)mapped, VKTEST_IMG_PIXELS);
        say_detail("VKTEST: part 3: pixels %08x %08x ... %08x, %u of 4096 wrong%s",
                   p3.p0, p3.p1, p3.plast, p3.wrong_pixels, p3.wrong_pixels ? " FAIL" : "");
        if (p3.wrong_pixels != 0u) g_failures++;
    }

    /* Part 4: Compute shader dispatch (`words[i] = i * 3u + 0x1000u`) */
    {
        vkResetFences(dev, 1u, &fence);
        vkResetCommandBuffer(cmd, 0);
        memset(mapped, 0, VKTEST_IMG_PIXELS * 4u);

        VkShaderModuleCreateInfo smci;
        memset(&smci, 0, sizeof(smci));
        smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
        smci.codeSize = sizeof(vktest_fill_spv);
        smci.pCode = vktest_fill_spv;
        if (!check_vk("part 4: vkCreateShaderModule", vkCreateShaderModule(dev, &smci, NULL, &comp_mod))) goto cleanup;

        VkDescriptorSetLayoutBinding dslb;
        memset(&dslb, 0, sizeof(dslb));
        dslb.binding = 0;
        dslb.descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        dslb.descriptorCount = 1u;
        dslb.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;

        VkDescriptorSetLayoutCreateInfo dslci;
        memset(&dslci, 0, sizeof(dslci));
        dslci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
        dslci.bindingCount = 1u;
        dslci.pBindings = &dslb;
        if (!check_vk("part 4: vkCreateDescriptorSetLayout", vkCreateDescriptorSetLayout(dev, &dslci, NULL, &dsl))) goto cleanup;

        VkPipelineLayoutCreateInfo plci;
        memset(&plci, 0, sizeof(plci));
        plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
        plci.setLayoutCount = 1u;
        plci.pSetLayouts = &dsl;
        if (!check_vk("part 4: vkCreatePipelineLayout", vkCreatePipelineLayout(dev, &plci, NULL, &comp_pl))) goto cleanup;

        VkComputePipelineCreateInfo cp;
        memset(&cp, 0, sizeof(cp));
        cp.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
        cp.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        cp.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        cp.stage.module = comp_mod;
        cp.stage.pName = "main";
        cp.layout = comp_pl;
        if (!check_vk("part 4: vkCreateComputePipelines (Turnip compiles the shader)",
                      vkCreateComputePipelines(dev, VK_NULL_HANDLE, 1u, &cp, NULL, &comp_pipe))) goto cleanup;

        VkDescriptorPoolSize dps;
        dps.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        dps.descriptorCount = 1u;
        VkDescriptorPoolCreateInfo dpci;
        memset(&dpci, 0, sizeof(dpci));
        dpci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
        dpci.maxSets = 1u;
        dpci.poolSizeCount = 1u;
        dpci.pPoolSizes = &dps;
        if (!check_vk("part 4: vkCreateDescriptorPool", vkCreateDescriptorPool(dev, &dpci, NULL, &dpool))) goto cleanup;

        VkDescriptorSet dset = VK_NULL_HANDLE;
        VkDescriptorSetAllocateInfo dsai;
        memset(&dsai, 0, sizeof(dsai));
        dsai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
        dsai.descriptorPool = dpool;
        dsai.descriptorSetCount = 1u;
        dsai.pSetLayouts = &dsl;
        if (!check_vk("part 4: vkAllocateDescriptorSets", vkAllocateDescriptorSets(dev, &dsai, &dset))) goto cleanup;

        VkDescriptorBufferInfo dbi;
        dbi.buffer = buf;
        dbi.offset = 0;
        dbi.range = VKTEST_IMG_PIXELS * 4u;
        VkWriteDescriptorSet wds;
        memset(&wds, 0, sizeof(wds));
        wds.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        wds.dstSet = dset;
        wds.dstBinding = 0;
        wds.descriptorCount = 1u;
        wds.descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        wds.pBufferInfo = &dbi;
        vkUpdateDescriptorSets(dev, 1u, &wds, 0, NULL);

        VkCommandBufferBeginInfo cbbi;
        memset(&cbbi, 0, sizeof(cbbi));
        cbbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        cbbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        vkBeginCommandBuffer(cmd, &cbbi);
        vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, comp_pipe);
        vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, comp_pl, 0, 1u, &dset, 0, NULL);
        vkCmdDispatch(cmd, 64u, 1u, 1u);
        VkMemoryBarrier mb;
        memset(&mb, 0, sizeof(mb));
        mb.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
        mb.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                             0, 1u, &mb, 0, NULL, 0, NULL);
        vkEndCommandBuffer(cmd);

        VkSubmitInfo si;
        memset(&si, 0, sizeof(si));
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1u;
        si.pCommandBuffers = &cmd;
        if (!check_vk("part 4: vkQueueSubmit", vkQueueSubmit(queue, 1u, &si, fence))) goto cleanup;
        if (!check_vk("part 4: vkWaitForFences", vkWaitForFences(dev, 1u, &fence, VK_TRUE, 5000000000ull))) goto cleanup;

        VkMappedMemoryRange mmr;
        memset(&mmr, 0, sizeof(mmr));
        mmr.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
        mmr.memory = buf_mem;
        mmr.offset = 0;
        mmr.size = VK_WHOLE_SIZE;
        (void)vkInvalidateMappedMemoryRanges(dev, 1u, &mmr);

        vktest_part4_result_t p4 = vktest_check_part4((const uint32_t *)mapped, VKTEST_IMG_PIXELS);
        say_detail("VKTEST: part 4: words %08x %08x ... %08x, %u of 4096 wrong (first at %u)%s",
                   p4.w0, p4.w1, p4.wlast, p4.wrong_words, p4.first_bad, p4.wrong_words ? " FAIL" : "");
        if (p4.wrong_words != 0u) g_failures++;
    }

    /* Part 5: Graphics render pass drawing a green upper-left triangle on black */
    {
        vkResetFences(dev, 1u, &fence);
        vkResetCommandBuffer(cmd, 0);
        memset(mapped, 0, VKTEST_IMG_PIXELS * 4u);

        VkImageCreateInfo ici5;
        memset(&ici5, 0, sizeof(ici5));
        ici5.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
        ici5.imageType = VK_IMAGE_TYPE_2D;
        ici5.format = VK_FORMAT_R8G8B8A8_UNORM;
        ici5.extent.width = VKTEST_IMG_DIM;
        ici5.extent.height = VKTEST_IMG_DIM;
        ici5.extent.depth = 1u;
        ici5.mipLevels = 1u;
        ici5.arrayLayers = 1u;
        ici5.samples = VK_SAMPLE_COUNT_1_BIT;
        ici5.tiling = VK_IMAGE_TILING_OPTIMAL;
        ici5.usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
        ici5.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        ici5.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
        if (!check_vk("part 5: vkCreateImage", vkCreateImage(dev, &ici5, NULL, &img5))) goto cleanup;

        VkMemoryRequirements ireq;
        vkGetImageMemoryRequirements(dev, img5, &ireq);
        uint32_t dev_mt = find_mem_type(&memprops, ireq.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
        if (dev_mt == UINT32_MAX) dev_mt = find_mem_type(&memprops, ireq.memoryTypeBits, 0);
        VkMemoryAllocateInfo iai;
        memset(&iai, 0, sizeof(iai));
        iai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        iai.allocationSize = ireq.size;
        iai.memoryTypeIndex = dev_mt;
        if (!check_vk("part 5: vkAllocateMemory", vkAllocateMemory(dev, &iai, NULL, &img5_mem))) goto cleanup;
        if (!check_vk("part 5: vkBindImageMemory", vkBindImageMemory(dev, img5, img5_mem, 0))) goto cleanup;

        VkImageViewCreateInfo ivci;
        memset(&ivci, 0, sizeof(ivci));
        ivci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
        ivci.image = img5;
        ivci.viewType = VK_IMAGE_VIEW_TYPE_2D;
        ivci.format = VK_FORMAT_R8G8B8A8_UNORM;
        ivci.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
        ivci.subresourceRange.levelCount = 1u;
        ivci.subresourceRange.layerCount = 1u;
        if (!check_vk("part 5: vkCreateImageView", vkCreateImageView(dev, &ivci, NULL, &img5_view))) goto cleanup;

        VkAttachmentDescription att;
        memset(&att, 0, sizeof(att));
        att.format = VK_FORMAT_R8G8B8A8_UNORM;
        att.samples = VK_SAMPLE_COUNT_1_BIT;
        att.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
        att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
        att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
        att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
        att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
        att.finalLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;

        VkAttachmentReference aref;
        aref.attachment = 0;
        aref.layout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;

        VkSubpassDescription subp;
        memset(&subp, 0, sizeof(subp));
        subp.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
        subp.colorAttachmentCount = 1u;
        subp.pColorAttachments = &aref;

        VkSubpassDependency dep;
        memset(&dep, 0, sizeof(dep));
        dep.srcSubpass = 0u;
        dep.dstSubpass = VK_SUBPASS_EXTERNAL;
        dep.srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
        dep.dstStageMask = VK_PIPELINE_STAGE_TRANSFER_BIT;
        dep.srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
        dep.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        dep.dependencyFlags = 0u;

        VkRenderPassCreateInfo rpci;
        memset(&rpci, 0, sizeof(rpci));
        rpci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
        rpci.attachmentCount = 1u;
        rpci.pAttachments = &att;
        rpci.subpassCount = 1u;
        rpci.pSubpasses = &subp;
        rpci.dependencyCount = 1u;
        rpci.pDependencies = &dep;
        if (!check_vk("part 5: vkCreateRenderPass", vkCreateRenderPass(dev, &rpci, NULL, &rp))) goto cleanup;

        VkFramebufferCreateInfo fbci;
        memset(&fbci, 0, sizeof(fbci));
        fbci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
        fbci.renderPass = rp;
        fbci.attachmentCount = 1u;
        fbci.pAttachments = &img5_view;
        fbci.width = VKTEST_IMG_DIM;
        fbci.height = VKTEST_IMG_DIM;
        fbci.layers = 1u;
        if (!check_vk("part 5: vkCreateFramebuffer", vkCreateFramebuffer(dev, &fbci, NULL, &fb))) goto cleanup;

        VkShaderModuleCreateInfo vsci;
        memset(&vsci, 0, sizeof(vsci));
        vsci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
        vsci.codeSize = sizeof(vktest_tri_vert_spv);
        vsci.pCode = vktest_tri_vert_spv;
        if (!check_vk("part 5: vkCreateShaderModule (vertex)", vkCreateShaderModule(dev, &vsci, NULL, &vs_mod))) goto cleanup;

        VkShaderModuleCreateInfo fsci;
        memset(&fsci, 0, sizeof(fsci));
        fsci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
        fsci.codeSize = sizeof(vktest_tri_frag_spv);
        fsci.pCode = vktest_tri_frag_spv;
        if (!check_vk("part 5: vkCreateShaderModule (fragment)", vkCreateShaderModule(dev, &fsci, NULL, &fs_mod))) goto cleanup;

        VkPipelineLayoutCreateInfo plci;
        memset(&plci, 0, sizeof(plci));
        plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
        if (!check_vk("part 5: vkCreatePipelineLayout", vkCreatePipelineLayout(dev, &plci, NULL, &gfx_pl))) goto cleanup;

        VkPipelineShaderStageCreateInfo stages[2];
        memset(stages, 0, sizeof(stages));
        stages[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        stages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
        stages[0].module = vs_mod;
        stages[0].pName = "main";
        stages[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        stages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
        stages[1].module = fs_mod;
        stages[1].pName = "main";

        VkPipelineVertexInputStateCreateInfo vis;
        memset(&vis, 0, sizeof(vis));
        vis.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;

        VkPipelineInputAssemblyStateCreateInfo ias;
        memset(&ias, 0, sizeof(ias));
        ias.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
        ias.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;

        VkViewport vp;
        vp.x = 0.0f;
        vp.y = 0.0f;
        vp.width = (float)VKTEST_IMG_DIM;
        vp.height = (float)VKTEST_IMG_DIM;
        vp.minDepth = 0.0f;
        vp.maxDepth = 1.0f;
        VkRect2D sc;
        sc.offset.x = 0;
        sc.offset.y = 0;
        sc.extent.width = VKTEST_IMG_DIM;
        sc.extent.height = VKTEST_IMG_DIM;
        VkPipelineViewportStateCreateInfo vps;
        memset(&vps, 0, sizeof(vps));
        vps.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
        vps.viewportCount = 1u;
        vps.pViewports = &vp;
        vps.scissorCount = 1u;
        vps.pScissors = &sc;

        VkPipelineRasterizationStateCreateInfo rs;
        memset(&rs, 0, sizeof(rs));
        rs.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
        rs.polygonMode = VK_POLYGON_MODE_FILL;
        rs.cullMode = VK_CULL_MODE_NONE;
        rs.frontFace = VK_FRONT_FACE_COUNTER_CLOCKWISE;
        rs.lineWidth = 1.0f;

        VkPipelineMultisampleStateCreateInfo ms;
        memset(&ms, 0, sizeof(ms));
        ms.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
        ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

        VkPipelineColorBlendAttachmentState cba;
        memset(&cba, 0, sizeof(cba));
        cba.colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                             VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT;
        VkPipelineColorBlendStateCreateInfo cb;
        memset(&cb, 0, sizeof(cb));
        cb.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO;
        cb.attachmentCount = 1u;
        cb.pAttachments = &cba;

        VkGraphicsPipelineCreateInfo gpci;
        memset(&gpci, 0, sizeof(gpci));
        gpci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
        gpci.stageCount = 2u;
        gpci.pStages = stages;
        gpci.pVertexInputState = &vis;
        gpci.pInputAssemblyState = &ias;
        gpci.pViewportState = &vps;
        gpci.pRasterizationState = &rs;
        gpci.pMultisampleState = &ms;
        gpci.pColorBlendState = &cb;
        gpci.layout = gfx_pl;
        gpci.renderPass = rp;
        gpci.subpass = 0;
        if (!check_vk("part 5: vkCreateGraphicsPipelines (Turnip compiles both shaders)",
                      vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1u, &gpci, NULL, &gfx_pipe))) goto cleanup;

        VkCommandBufferBeginInfo cbbi;
        memset(&cbbi, 0, sizeof(cbbi));
        cbbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        cbbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        vkBeginCommandBuffer(cmd, &cbbi);

        VkClearValue cv;
        memset(&cv, 0, sizeof(cv));
        cv.color.float32[3] = 1.0f;
        VkRenderPassBeginInfo rpbi;
        memset(&rpbi, 0, sizeof(rpbi));
        rpbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
        rpbi.renderPass = rp;
        rpbi.framebuffer = fb;
        rpbi.renderArea = sc;
        rpbi.clearValueCount = 1u;
        rpbi.pClearValues = &cv;
        vkCmdBeginRenderPass(cmd, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
        vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, gfx_pipe);
        vkCmdDraw(cmd, 3u, 1u, 0u, 0u);
        vkCmdEndRenderPass(cmd);

        VkBufferImageCopy bic;
        memset(&bic, 0, sizeof(bic));
        bic.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
        bic.imageSubresource.layerCount = 1u;
        bic.imageExtent.width = VKTEST_IMG_DIM;
        bic.imageExtent.height = VKTEST_IMG_DIM;
        bic.imageExtent.depth = 1u;
        vkCmdCopyImageToBuffer(cmd, img5, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buf, 1u, &bic);

        VkMemoryBarrier mb;
        memset(&mb, 0, sizeof(mb));
        mb.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
        mb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                             0, 1u, &mb, 0, NULL, 0, NULL);
        vkEndCommandBuffer(cmd);

        VkSubmitInfo si;
        memset(&si, 0, sizeof(si));
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1u;
        si.pCommandBuffers = &cmd;
        if (!check_vk("part 5: vkQueueSubmit", vkQueueSubmit(queue, 1u, &si, fence))) goto cleanup;
        if (!check_vk("part 5: vkWaitForFences", vkWaitForFences(dev, 1u, &fence, VK_TRUE, 5000000000ull))) goto cleanup;

        VkMappedMemoryRange mmr;
        memset(&mmr, 0, sizeof(mmr));
        mmr.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
        mmr.memory = buf_mem;
        mmr.offset = 0;
        mmr.size = VK_WHOLE_SIZE;
        (void)vkInvalidateMappedMemoryRanges(dev, 1u, &mmr);

        const uint32_t *pix = (const uint32_t *)mapped;
        vktest_part5_result_t p5 = vktest_check_part5(pix, VKTEST_IMG_PIXELS);
        say_detail("VKTEST: part 5: pixel (8,8) %08x (56,56) %08x; green %u black %u other %u; %u clearly wrong%s",
                   p5.p8_8, p5.p56_56, p5.green, p5.black, p5.other, p5.clearly_wrong,
                   p5.clearly_wrong ? " FAIL" : "");
        if (g_verbose || p5.clearly_wrong != 0u) {
            for (uint32_t y = 0; y < VKTEST_IMG_DIM; y += 8u) {
                char row[VKTEST_IMG_DIM + 1u];
                for (uint32_t x = 0; x < VKTEST_IMG_DIM; ++x) {
                    const uint32_t px = pix[y * VKTEST_IMG_DIM + x];
                    row[x] = (px == VKTEST_TRI_GREEN) ? '#' : (px == VKTEST_TRI_BLACK ? '.' : '?');
                }
                row[VKTEST_IMG_DIM] = '\0';
                say_detail("VKTEST: part 5: row %2u %s", y, row);
            }
        }
        if (p5.clearly_wrong != 0u) g_failures++;
    }

cleanup:
    if (gfx_pipe && vkDestroyPipeline) vkDestroyPipeline(dev, gfx_pipe, NULL);
    if (gfx_pl && vkDestroyPipelineLayout) vkDestroyPipelineLayout(dev, gfx_pl, NULL);
    if (fs_mod && vkDestroyShaderModule) vkDestroyShaderModule(dev, fs_mod, NULL);
    if (vs_mod && vkDestroyShaderModule) vkDestroyShaderModule(dev, vs_mod, NULL);
    if (fb && vkDestroyFramebuffer) vkDestroyFramebuffer(dev, fb, NULL);
    if (rp && vkDestroyRenderPass) vkDestroyRenderPass(dev, rp, NULL);
    if (img5_view && vkDestroyImageView) vkDestroyImageView(dev, img5_view, NULL);
    if (img5 && vkDestroyImage) vkDestroyImage(dev, img5, NULL);
    if (img5_mem && vkFreeMemory) vkFreeMemory(dev, img5_mem, NULL);
    if (dpool && vkDestroyDescriptorPool) vkDestroyDescriptorPool(dev, dpool, NULL);
    if (comp_pipe && vkDestroyPipeline) vkDestroyPipeline(dev, comp_pipe, NULL);
    if (comp_pl && vkDestroyPipelineLayout) vkDestroyPipelineLayout(dev, comp_pl, NULL);
    if (dsl && vkDestroyDescriptorSetLayout) vkDestroyDescriptorSetLayout(dev, dsl, NULL);
    if (comp_mod && vkDestroyShaderModule) vkDestroyShaderModule(dev, comp_mod, NULL);
    if (img3 && vkDestroyImage) vkDestroyImage(dev, img3, NULL);
    if (img3_mem && vkFreeMemory) vkFreeMemory(dev, img3_mem, NULL);
    if (fence && vkDestroyFence) vkDestroyFence(dev, fence, NULL);
    if (pool && vkDestroyCommandPool) vkDestroyCommandPool(dev, pool, NULL);
    if (mapped && vkUnmapMemory) vkUnmapMemory(dev, buf_mem);
    if (buf && vkDestroyBuffer) vkDestroyBuffer(dev, buf, NULL);
    if (buf_mem && vkFreeMemory) vkFreeMemory(dev, buf_mem, NULL);
    if (dev && vkDestroyDevice) vkDestroyDevice(dev, NULL);
    if (inst && vkDestroyInstance) vkDestroyInstance(inst, NULL);
    if (lib) dlclose(lib);

    const uint32_t run_ms = (uint32_t)(monotonic_ms() - run_t0);
    if (g_failures != 0u) flush_diag_on_failure();
    say_always("VKTEST: %s (%u failures, %s, parts 1..5 %s, wait=%ums, run=%ums)",
               g_failures == 0u ? "PASS" : "FAIL",
               g_failures,
               props.deviceName[0] ? props.deviceName : "unknown",
               g_failures == 0u ? "ok" : "err",
               wait_ms,
               run_ms);

    if (access("/usr/libexec/mtltest", X_OK) == 0) {
        char *margv[] = {"/usr/libexec/mtltest", NULL};
        pid_t pid = 0;
        int sp = posix_spawn(&pid, "/usr/libexec/mtltest", NULL, NULL, margv, environ);
        int st = 0;
        if (sp == 0) (void)waitpid(pid, &st, 0);
        say_always("VKTEST: %s -> spawn %d, exit status %#x", "/usr/libexec/mtltest", sp, st);
    }

    return g_failures != 0u ? 1 : 0;
}

#endif /* !VKTEST_HOST_TEST */
