// SPDX-License-Identifier: MIT
// RedwoodMetal plugin for SM8750 / Adreno 830 / iOS 26
// (RedwoodGPU + Turnip + AdrenoMetal 0b7094bf + metal2vulkan 87a869f7 Runtime v2, trial-117 Milestone G1).
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <fts.h>
#include <pthread.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <atomic>
#include <mutex>
#include <string>

#define CACHEEXPORT_FORMAT_ONLY 1
#include "CacheExport.h"
#include "ExceptionDiag.h"
#include "NativeBridgeMetalFrontend.h"
#include "NativeRenderServer.h"
#include "SharedShaderCache.h"
#include "bridge/NativeMetalObjects.h"

@interface _MTLDevice : NSObject
@end
@interface NativeAdrenoMetalDevice : _MTLDevice
- (id)initWithAcceleratorPort:(unsigned)port;
@end

namespace redwood {

static std::string gCacheDirectory;

static void consoleLog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void consoleLog(const char *fmt, ...) {
    char text[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= sizeof text) n = (int)(sizeof text - 1);
    if (int fd = open("/dev/console", O_WRONLY); fd >= 0) {
        (void)write(fd, text, (size_t)n);
        close(fd);
    }
    NSLog(@"%s", text);
}

static bool turnipLibraryPath(char *path, size_t size) {
    snprintf(path, size, "%s", "/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib");
    if (access(path, R_OK) == 0) return true;
    Dl_info info = {};
    if (dladdr(reinterpret_cast<const void *>(&turnipLibraryPath), &info) && info.dli_fname) {
        snprintf(path, size, "%s", info.dli_fname);
        if (char *slash = strrchr(path, '/')) {
            snprintf(slash + 1, size - size_t(slash + 1 - path), "libvulkan_freedreno.dylib");
            if (access(path, R_OK) == 0) return true;
        }
    }
    return false;
}

static bool requestedPath(const char *name, char *path, size_t size) {
    snprintf(path, size, "/redwood/lib/%s", name);
    if (access(path, R_OK) == 0) return true;
    Dl_info info = {};
    if (dladdr(reinterpret_cast<const void *>(&requestedPath), &info) && info.dli_fname) {
        snprintf(path, size, "%s", info.dli_fname);
        char *bundle = strstr(path, "/RedwoodMetal.bundle/");
        if (!bundle) bundle = strstr(path, "/NativeAdrenoMetal.bundle/");
        if (bundle) {
            snprintf(bundle + 1, size - size_t(bundle + 1 - path), "%s", name);
            if (access(path, R_OK) == 0) return true;
        }
    }
    return false;
}

static bool listedClient() {
    char path[1024];
    if (!requestedPath("NativeAdrenoMetal.clients", path, sizeof path)) return true;
    FILE *f = fopen(path, "r");
    if (!f) return true;
    const char *me = getprogname();
    char line[128];
    bool ok = false;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!line[0] || line[0] == '#') continue;
        if (!strcmp(line, "*") || (me && !strcmp(line, me))) {
            ok = true;
            break;
        }
    }
    fclose(f);
    return ok;
}

// Run native_bridge_metal_open on a dedicated 2 MiB stack thread: dyld's dlopen of libvulkan_freedreno.dylib
// allocates a ~440 KiB stack frame, which overflows iOS's 512 KiB GCD worker thread stacks (SIGBUS in
// CollectionsPoster, chronod, MobileSlideShow).
struct OpenArgs {
    const char *turnip;
    const char *cache;
    uint64_t registryID;
    id device;
    char lastError[512];
};
static void *openDeviceWorker(void *arg) {
    auto *a = static_cast<OpenArgs *>(arg);
    @autoreleasepool {
        @try {
            a->device = native_bridge_metal_open(a->turnip, a->cache, a->registryID, nullptr);
        } @catch (NSException *exception) {
            a->device = nil;
            strlcpy(a->lastError, "exception", sizeof a->lastError);
        }
        if (!a->device && !a->lastError[0]) {
            // Copy thread-local error before worker thread exits so caller never reads freed TLS.
            const char *err = nmb_last_error();
            if (err && err[0]) strlcpy(a->lastError, err, sizeof a->lastError);
        }
    }
    return nullptr;
}
static id openDeviceSafeStack(const char *turnip, const char *cache, uint64_t registryID, char *outError, size_t outErrorSize) {
    OpenArgs args{turnip, cache, registryID, nil, {}};
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) == 0) {
        pthread_attr_setstacksize(&attr, 2u * 1024u * 1024u);
        pthread_t th;
        if (pthread_create(&th, &attr, openDeviceWorker, &args) == 0) {
            pthread_join(th, nullptr);
            pthread_attr_destroy(&attr);
            if (outError && outErrorSize && !outError[0] && args.lastError[0])
                strlcpy(outError, args.lastError, outErrorSize);
            return args.device;
        }
        pthread_attr_destroy(&attr);
    }
    openDeviceWorker(&args);
    if (outError && outErrorSize && !outError[0] && args.lastError[0])
        strlcpy(outError, args.lastError, outErrorSize);
    return args.device;
}

static id clientDevice(unsigned port) {
    if (!listedClient()) return nil;
    static std::mutex gOpenLock;
    static id gDeviceObj;
    std::lock_guard<std::mutex> hold(gOpenLock);
    if (gDeviceObj) return gDeviceObj;

    const char *me = getprogname() ?: "";
    const bool isRenderServer = !strcmp(me, "backboardd");
    const bool big = isRenderServer || !strcmp(me, "SpringBoard");

    setenv("MESA_LOG_FILE", "/dev/console", 0);
    // Runtime v2 zero-copy host-page import via Turnip RW_HOST (paired with RedwoodGPU P6 readonly support).
    setenv("TU_DARWIN_HOST_IMPORT", "1", 0);
    // Turnip compiles pipelines inline on the calling thread; skip redundant relay thread hop.
    setenv("METAL2VULKAN_COMPILE_ON_ASKING_THREAD", "1", 0);
    // 32 MiB pooled blocks in backboardd/SpringBoard so 12.6 MiB screen textures pool cleanly;
    // 8 MiB for small sandboxed clients so RedwoodGPU does not refuse oversized allocations.
    setenv("M2V_BLOCK_MB", big ? "32" : "8", 0);
    if (isRenderServer) {
        setenv("CA_DISABLE_FRAMEBUFFER_COMPRESSION", "1", 1);
        setenv("CA_DISPLAY_EDR_HEADROOM", "1", 1);
        setenv("CA_FP16_MIN_HEADROOM", "1e30", 1);
        setenv("CA_ALLOW_EDR_MIRRORING", "0", 1);
        CFPreferencesSetAppValue(CFSTR("CAEnableFramebufferCompression"), kCFBooleanFalse, kCFPreferencesCurrentApplication);
    }
    CFPreferencesSetAppValue(CFSTR("CAEnableIOSurfaceCompression"), kCFBooleanFalse, kCFPreferencesCurrentApplication);
    if (strstr(me, "Poster")) {
        setenv("NB_MIN_COMMIT_MS", "100", 0);
    }

    static char turnip[1024];
    if (!turnipLibraryPath(turnip, sizeof turnip)) {
        consoleLog("gpu2-metal[%s %d]: no-turnip %s\n", me, getpid(), turnip);
        return nil;
    }

    uint64_t registryID = 0;
    if (void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW | RTLD_LOCAL)) {
        if (auto retain = (int (*)(unsigned))dlsym(iokit, "IOObjectRetain")) retain(port);
        if (auto entryID = (int (*)(unsigned, uint64_t *))dlsym(iokit, "IORegistryEntryGetRegistryEntryID")) entryID(port, &registryID);
    }

    static char candidates[4][512];
    memset(candidates, 0, sizeof candidates);
    const char *rwShared = "/private/var/mobile/Library/Caches/com.redwood.m2v-shared/";
    if (getuid() == 501 && !(getenv("NB_SHARED_CACHE") && !strcmp(getenv("NB_SHARED_CACHE"), "0"))) {
        bool allowed = true;
        if (sandbox_check(getpid(), nullptr, 0) == 1 &&
            sandbox_check(getpid(), "file-write-create", 1 | 0x40000000, "/private/var/mobile/Library/Caches/com.redwood.m2v-shared/.probe") != 0)
            allowed = false;
        if (allowed) {
            mkdir("/private/var/mobile/Library/Caches", 0755);
            mkdir(rwShared, 0700);
            if (access(rwShared, W_OK) == 0) strlcpy(candidates[0], rwShared, sizeof candidates[0] - 16);
        }
    }
    strlcpy(candidates[1], sharedShaderCacheDirectory().c_str(), sizeof candidates[1]);
    if (!confstr(_CS_DARWIN_USER_CACHE_DIR, candidates[2], sizeof candidates[2] - 32)) candidates[2][0] = 0;
    if (!confstr(_CS_DARWIN_USER_TEMP_DIR, candidates[3], sizeof candidates[3] - 16)) candidates[3][0] = 0;

    id device = nil;
    char lastError[512] = {};
    unsigned usable = 0;
    for (unsigned i = 0; i < 4 && !device; ++i) {
        if (!candidates[i][0]) continue;
        if (i == 2) {
            strlcat(candidates[i], "com.apple.metal", sizeof candidates[i]);
            mkdir(candidates[i], 0700);
            strlcat(candidates[i], "/", sizeof candidates[i]);
        }
        if (i != 1) strlcat(candidates[i], "m2v", sizeof candidates[i]);
        mkdir(candidates[i], 0700);
        if (access(candidates[i], W_OK) != 0) continue;
        ++usable;
        {
            std::string mesa = std::string(candidates[i]) + "/mesa";
            mkdir(mesa.c_str(), 0700);
            setenv("MESA_SHADER_CACHE_DIR", mesa.c_str(), 1);
            setenv("MESA_SHADER_CACHE_MAX_SIZE", "256M", 0);
        }
        bool importNow = big;
        if (i == 0) {
            const std::string mark = std::string(candidates[i]) + "/imported";
            const int fd = open(mark.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
            importNow = fd >= 0;
            if (fd >= 0) close(fd);
        }
        if (importNow) {
            static char pack[1024];
            if (requestedPath("NativeAdrenoMetal.m2vpack", pack, sizeof pack)) {
                const int imported = cacheexport::importPack(pack, candidates[i]);
                NSLog(@"gpu2-metal: pipeline pack: %d files into %s", imported, candidates[i]);
            }
        }
        device = openDeviceSafeStack(turnip, candidates[i], registryID, lastError, sizeof lastError);
        if (device) gCacheDirectory = candidates[i];
    }
    if (!device && !usable) {
        setenv("METAL2VULKAN_SHADER_CACHE_OPTIONAL", "1", 1);
        const char *path = candidates[2][0] ? candidates[2] : candidates[3][0] ? candidates[3] : "/var/mobile/tmp/m2v";
        device = openDeviceSafeStack(turnip, path, registryID, lastError, sizeof lastError);
    }
    if (!device) {
        consoleLog("gpu2-metal[%s %d]: %s %s\n", me, getpid(), usable ? "no-device" : "no-cachedir", lastError);
        return nil;
    }

    // Wire Turnip's RedwoodGPU surface-ID registration (into Rust HostMapping::alias) and device-lost reason hooks.
    if (void *library = dlopen(turnip, RTLD_NOW | RTLD_NOLOAD)) {
        if (auto note = (void (*)(uint32_t, const void *, uint64_t))dlsym(library, "tu_darwin_note_surface"))
            native_bridge_metal_set_surface_note(note);
        if (auto touch = (void (*)(const void *, uint64_t))dlsym(library, "tu_darwin_touch_host")) {
            native_bridge_metal_set_host_touch(touch);
            setenv("TU_DARWIN_HOST_SELECTIVE", "1", 0);
        }
        if (auto lost = (const char *(*)(void))dlsym(library, "tu_darwin_lost_reason"))
            native_bridge_metal_set_lost_reason(lost);
    }

    native_bridge_metal_problem_hook = [](const char *problem) {
        if (!problem || !problem[0]) return;
        // QuartzCore probes MTLBinaryArchive with failOnBinaryArchiveMiss=YES before compiling; not an error.
        if (strstr(problem, "BinaryArchiveMiss")) return;
        static std::atomic<unsigned> printed{0};
        if (printed.fetch_add(1, std::memory_order_relaxed) < 6)
            consoleLog("gpu2-metal[%s %d]: problem: %s\n", getprogname(), getpid(), problem);
    };
    char problem[200] = {};
    if (native_bridge_metal_first_problem(problem, sizeof problem) && problem[0] && !strstr(problem, "BinaryArchiveMiss"))
        consoleLog("gpu2-metal[%s %d]: problem: %s\n", me, getpid(), problem);

    if (isRenderServer) {
        consoleLog("redwood-metal: backboardd opened AdrenoMetal 0b7094bf + m2v 87a869f7 (cache=%s TU_DEBUG=%s M2V_BLOCK_MB=%s HOST_IMPORT=%s)\n",
                   gCacheDirectory.c_str(), getenv("TU_DEBUG") ?: "", getenv("M2V_BLOCK_MB") ?: "", getenv("TU_DARWIN_HOST_IMPORT") ?: "");
        pthread_t mon;
        if (pthread_create(&mon, nullptr, [](void *) -> void * {
                pthread_setname_np("redwood-metal-telemetry");
                static char buf[4096];
                for (unsigned round = 0; round < 6; ++round) {
                    sleep(round == 0 ? 8 : 30);
                    buf[0] = 0;
                    native_bridge_metal_telemetry(buf, sizeof buf);
                    unsigned lines = 0;
                    for (char *line = buf, *end; *line && lines < 18; line = end, ++lines) {
                        end = strchr(line, '\n');
                        if (end) *end++ = 0; else end = line + strlen(line);
                        consoleLog("redwood-metal T%u %s\n", round, line);
                    }
                }
                return nullptr;
            }, nullptr) == 0)
            pthread_detach(mon);
    }

    gDeviceObj = device;
    return device;
}

}  // namespace redwood

@implementation NativeAdrenoMetalDevice
- (id)initWithAcceleratorPort:(unsigned)port {
    self = [super init];
    if (!self || !port) return nil;
    {
        static char chosen[128];
        const char *flags = "nocb";
        char args[1024] = {};
        size_t size = sizeof args - 1;
        if (sysctlbyname("kern.bootargs", args, &size, nullptr, 0) == 0) {
            if (const char *at = strstr(args, "pandora_tu_debug=")) {
                snprintf(chosen, sizeof chosen, "%.*s", (int)strcspn(at + 17, " "), at + 17);
                flags = chosen;
            }
        }
        setenv("TU_DEBUG", flags, 0);
    }
    return redwood::clientDevice(port);
}
@end
