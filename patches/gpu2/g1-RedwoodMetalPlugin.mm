// SPDX-License-Identifier: MIT
// RedwoodMetal plugin for SM8750 / Adreno 830 / iOS 26
// (RedwoodGPU + Turnip G1 T1..T5 + AdrenoMetal a4f768f6+PR79+PR84 + metal2vulkan 87a869f7+0001..0014+0096, gpu-opt G1).
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <fts.h>
#include <mach-o/dyld.h>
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

static const char *bootArgsString() {
    static char args[1100] = {};
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        size_t size = sizeof args - 1;
        if (sysctlbyname("kern.bootargs", args, &size, nullptr, 0) != 0) args[0] = 0;
    });
    return args;
}

static const char *bootArgToken(const char *args, const char *prefix) {
    const size_t n = strlen(prefix);
    for (const char *p = args; p && *p;) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        if (!strncmp(p, prefix, n)) return p;
        while (*p && *p != ' ' && *p != '\t') ++p;
    }
    return nullptr;
}

static bool bootArgSet(const char *token) {
    const char *at = bootArgToken(bootArgsString(), token);
    if (!at) return false;
    const char end = at[strlen(token)];
    return end == 0 || end == ' ' || end == '\t';
}

static bool bootArgValue(const char *prefix, char *out, size_t outSize) {
    const char *at = bootArgToken(bootArgsString(), prefix);
    if (!at || !out || !outSize) return false;
    const char *v = at + strlen(prefix);
    size_t len = strcspn(v, " \t");
    if (!len) return false;
    if (len >= outSize) len = outSize - 1;
    memcpy(out, v, len);
    out[len] = 0;
    return true;
}

// G1/M3: Classify foreground 3D games / heavy graphics apps so they receive
// 16 MiB pooled device-local blocks, 15 s / 8 MiB warm reserve, and 128 MiB
// shader cache instead of the 4 MiB / 5 s / 1 MiB background-daemon slab,
// without increasing idle RAM usage of system daemons, widgets, or posters.
static bool isForegroundGameApp(uid_t uid, const char *progname, const char *execPath, const char *gameModeEnv) {
    if (gameModeEnv) {
        if (!strcmp(gameModeEnv, "1")) return true;
        if (!strcmp(gameModeEnv, "0")) return false;
    }
    if (!progname) progname = "";
    if (!execPath) execPath = "";

    // Never classify system compositors, extensions, posters, widgets, or background daemons as games.
    if (!strcmp(progname, "backboardd") || !strcmp(progname, "SpringBoard") ||
        !strcmp(progname, "chronod") || !strcmp(progname, "iconservicesagent") ||
        !strcmp(progname, "mediaserverd") || !strcmp(progname, "cameracaptured"))
        return false;
    if (strstr(progname, "Poster") || strstr(progname, "Widget") ||
        strstr(progname, "Extension") || strstr(progname, "Service") ||
        strstr(execPath, ".appex/"))
        return false;

    // Hot-deployed benchmarks / 3D stress apps under /private/var/redwood-hot/ or /var/redwood-hot/
    // (may run as uid 0 via hotd or uid 501).
    if (strstr(execPath, "/redwood-hot/") != nullptr)
        return true;

    // User-installed / bundled / rootless-jb apps under standard iOS app roots
    // (uicache-registered games in /var/jb/Applications/ run as uid 501 mobile).
    if (!strncmp(execPath, "/var/jb/Applications/", 21) ||
        !strncmp(execPath, "/private/var/jb/Applications/", 29))
        return true;

    if (uid == 501) {
        if (!strncmp(execPath, "/var/containers/Bundle/Application/", 35) ||
            !strncmp(execPath, "/private/var/containers/Bundle/Application/", 43) ||
            !strncmp(execPath, "/Applications/", 14))
            return true;
    }
    return false;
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

static void configureM50RuntimeEnv(bool isRenderServer, bool isGameApp) {
    // M4.6..M5.0 runtime optimizations promoted to default ON with =0 boot-arg kill-switches.
    // Keep OPT-B1 dynamic attachment feedback loop default OFF (opt in via m2v-dyn-fb=1 or per-app env)
    // so desktop preserves 93 us idle GPU time and zero artifacts while A/B testing with Turnip OPT-B1.
    if (bootArgSet("m2v-dyn-fb=1")) unsetenv("METAL2VULKAN_DYN_FEEDBACK_LOOP");
    else setenv("METAL2VULKAN_DYN_FEEDBACK_LOOP", "0", 0);

    if (bootArgSet("m2v-fe-dedup=0")) setenv("METAL2VULKAN_FE_DEDUP", "0", 1);
    else unsetenv("METAL2VULKAN_FE_DEDUP");

    if (bootArgSet("m2v-pass-fusion=0")) unsetenv("METAL2VULKAN_PASS_FUSION");
    else setenv("METAL2VULKAN_PASS_FUSION", "1", 1);

    if (bootArgSet("m2v-fb-inpass=0")) unsetenv("METAL2VULKAN_FB_INPASS");
    else setenv("METAL2VULKAN_FB_INPASS", "1", 1);

    if (bootArgSet("m2v-inline-encode=0") || bootArgSet("m2v-inline=0"))
        unsetenv("METAL2VULKAN_INLINE_ENCODE");
    else setenv("METAL2VULKAN_INLINE_ENCODE", "1", 1);

    if (bootArgSet("m2v-surface-use-cmdbuf=0")) setenv("METAL2VULKAN_SURFACE_USE_CMDBUF", "0", 1);
    else unsetenv("METAL2VULKAN_SURFACE_USE_CMDBUF");

    if (bootArgSet("m2v-dontcare-store=0")) setenv("METAL2VULKAN_DONTCARE_STORE", "0", 1);
    else unsetenv("METAL2VULKAN_DONTCARE_STORE");

    if (bootArgSet("m2v-over-directional=0")) setenv("METAL2VULKAN_OVER_DIRECTIONAL", "0", 1);
    else unsetenv("METAL2VULKAN_OVER_DIRECTIONAL");

    if (bootArgSet("m2v-over-seed-skip=0")) setenv("METAL2VULKAN_OVER_SEED_SKIP", "0", 1);
    else unsetenv("METAL2VULKAN_OVER_SEED_SKIP");

    if (bootArgSet("m2v-mac-family=0")) setenv("METAL2VULKAN_MAC_FAMILY", "0", 1);
    else unsetenv("METAL2VULKAN_MAC_FAMILY");

    if (bootArgSet("m2v-msaa=1")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "0", 1);
    else unsetenv("NATIVE_METAL_SINGLE_SAMPLE");

    if (bootArgSet("m2v-honest-samples=1")) setenv("METAL2VULKAN_HONEST_SAMPLES", "1", 1);
    else unsetenv("METAL2VULKAN_HONEST_SAMPLES");

    if (bootArgSet("m2v-wait-sched-surface=0")) setenv("METAL2VULKAN_WAIT_SCHED_SURFACE", "0", 1);
    else unsetenv("METAL2VULKAN_WAIT_SCHED_SURFACE");

    // M6.2..M6.5 wired GPU memory reclamation + G1/M3 adaptive foreground 3D game tier:
    // - Render server (backboardd): 32 MiB blocks, 30 s / 16 MiB warm reserve
    // - Foreground 3D games / benchmarks: 16 MiB blocks, 15 s / 8 MiB warm reserve, 128 MiB shader cache
    // - Background daemons / widgets / posters: compact 4 MiB blocks, 5 s / 1 MiB reserve
    // Per-process env overrides (overwrite=0) remain honored when boot-arg is not set for A/B testing.
    if (bootArgSet("m2v-lazy-staging=0")) unsetenv("METAL2VULKAN_LAZY_STAGING");
    else setenv("METAL2VULKAN_LAZY_STAGING", "1", 0);

    if (bootArgSet("m2v-trim-reserves=0")) unsetenv("METAL2VULKAN_TRIM_RESERVES");
    else setenv("METAL2VULKAN_TRIM_RESERVES", "1", 0);

    char val[32] = {};
    if (bootArgValue("m2v-reserve-idle-ms=", val, sizeof val)) setenv("METAL2VULKAN_RESERVE_IDLE_MS", val, 1);
    else if (isRenderServer) setenv("METAL2VULKAN_RESERVE_IDLE_MS", "30000", 0);
    else if (isGameApp) setenv("METAL2VULKAN_RESERVE_IDLE_MS", "15000", 0);

    if (bootArgValue("m2v-reserve-low-water-mb=", val, sizeof val)) setenv("METAL2VULKAN_RESERVE_LOW_WATER_MB", val, 1);
    else if (isRenderServer) setenv("METAL2VULKAN_RESERVE_LOW_WATER_MB", "16", 0);
    else if (isGameApp) setenv("METAL2VULKAN_RESERVE_LOW_WATER_MB", "8", 0);

    if (bootArgSet("tu-bo-cache-trim=0")) unsetenv("TU_DARWIN_BO_CACHE_IDLE_TRIM");
    else setenv("TU_DARWIN_BO_CACHE_IDLE_TRIM", "1", 0);

    if (bootArgValue("tu-bo-cache-max-bo-mb=", val, sizeof val)) setenv("TU_DARWIN_BO_CACHE_MAX_BO_MB", val, 1);
    else unsetenv("TU_DARWIN_BO_CACHE_MAX_BO_MB");

    if (bootArgValue("tu-bo-cache-max-mb=", val, sizeof val)) setenv("TU_DARWIN_BO_CACHE_MAX_MB", val, 1);
    else unsetenv("TU_DARWIN_BO_CACHE_MAX_MB");

    // Turnip profiled autotuner (default ON; tu-autotune=0 restores legacy bandwidth mode;
    // honor caller-provided TU_AUTOTUNE_ALGO when no boot-arg override is set).
    if (bootArgSet("tu-autotune=0")) {
        unsetenv("TU_AUTOTUNE_ALGO");
        unsetenv("TU_AUTOTUNE_FLAGS");
    } else if (bootArgSet("tu-autotune=2")) {
        setenv("TU_AUTOTUNE_ALGO", "profiled", 1);
        setenv("TU_AUTOTUNE_FLAGS", "tune_small", 1);
    } else if (bootArgSet("tu-autotune=3")) {
        setenv("TU_AUTOTUNE_ALGO", "bandwidth", 1);
        setenv("TU_AUTOTUNE_FLAGS", "big_gmem", 1);
    } else if (bootArgSet("tu-autotune=4")) {
        setenv("TU_AUTOTUNE_ALGO", "prefer_gmem", 1);
        unsetenv("TU_AUTOTUNE_FLAGS");
    } else {
        setenv("TU_AUTOTUNE_ALGO", "profiled", 0);
    }

    if (bootArgSet("tu-linear-exact-h=0")) setenv("TU_EXPLICIT_LINEAR_EXACT_HEIGHT", "0", 1);
    else unsetenv("TU_EXPLICIT_LINEAR_EXACT_HEIGHT");

    if (bootArgSet("tu-linear-exact-h-rt=0") || bootArgSet("tu-rt-h=0"))
        unsetenv("TU_EXPLICIT_LINEAR_EXACT_HEIGHT_RT");
    else setenv("TU_EXPLICIT_LINEAR_EXACT_HEIGHT_RT", "1", 0);

    if (bootArgValue("m2v-block-mb=", val, sizeof val)) setenv("M2V_BLOCK_MB", val, 1);
    else if (isRenderServer) setenv("M2V_BLOCK_MB", "32", 0);
    else if (isGameApp) setenv("M2V_BLOCK_MB", "16", 0);

    if (bootArgValue("m2v-shader-cache-mb=", val, sizeof val)) setenv("M2V_SHADER_CACHE_MB", val, 1);
    else if (isGameApp) setenv("M2V_SHADER_CACHE_MB", "128", 0);

    // G4/M4a: Elevate metal2vulkan submit/completion/allocator workers to QOS_CLASS_USER_INTERACTIVE
    // for foreground 3D games as well as backboardd so heavy CPU physics/audio threads never preempt
    // GPU frame submission or completion handlers on 120Hz/144Hz displays (kill-switch: m2v-game-qos=0).
    if (bootArgSet("m2v-game-qos=0")) setenv("REDWOOD_INTERACTIVE_WORKERS", "0", 1);
    else if (isGameApp) setenv("REDWOOD_INTERACTIVE_WORKERS", "1", 0);
}

static id clientDevice(unsigned port) {
    if (!listedClient()) return nil;
    static std::mutex gOpenLock;
    static id gDeviceObj;
    std::lock_guard<std::mutex> hold(gOpenLock);
    if (gDeviceObj) return gDeviceObj;

    const char *me = getprogname() ?: "";
    char execPath[1024] = {};
    uint32_t execLen = sizeof execPath;
    if (_NSGetExecutablePath(execPath, &execLen) != 0) execPath[0] = 0;

    const bool isRenderServer = !strcmp(me, "backboardd");
    const bool isGameApp = !isRenderServer && isForegroundGameApp(getuid(), me, execPath, getenv("REDWOOD_GAME_MODE"));
    const bool big = isRenderServer || !strcmp(me, "SpringBoard");

    setenv("MESA_LOG_FILE", "/dev/console", 0);
    // Runtime v2 zero-copy host-page import via Turnip RW_HOST (paired with RedwoodGPU P6 readonly support).
    setenv("TU_DARWIN_HOST_IMPORT", "1", 0);
    // Turnip compiles pipelines inline on the calling thread; skip redundant relay thread hop.
    setenv("METAL2VULKAN_COMPILE_ON_ASKING_THREAD", "1", 0);
    // M5.0 / M6.2..M6.5 + G1/M3 adaptive tiering (32 MiB render-server / 16 MiB 3D games / 4 MiB daemons).
    configureM50RuntimeEnv(isRenderServer, isGameApp);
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
            // G4/M4b: Foreground 3D games get 512 MiB persistent Turnip shader cache (256 MiB for daemons).
            setenv("MESA_SHADER_CACHE_MAX_SIZE", isGameApp ? "512M" : "256M", 0);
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

    // Wire Turnip's RedwoodGPU surface-ID registration (into Rust HostMapping::alias), G2 selective RW_HOST flush, and device-lost reason hooks.
    if (void *library = dlopen(turnip, RTLD_NOW | RTLD_NOLOAD)) {
        if (auto note = (void (*)(uint32_t, const void *, uint64_t))dlsym(library, "tu_darwin_note_surface"))
            native_bridge_metal_set_surface_note(note);
        if (auto touch = (void (*)(const void *, uint64_t))dlsym(library, "tu_darwin_touch_host")) {
            native_bridge_metal_set_host_touch(touch);
            setenv("TU_DARWIN_HOST_SELECTIVE", "1", 0);
        }
        if (auto lost = (const char *(*)(void))dlsym(library, "tu_darwin_lost_reason"))
            native_bridge_metal_set_lost_reason(lost);
        dlclose(library);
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

    if (isGameApp) {
        consoleLog("redwood-metal[%s %d]: game-tier active (BLOCK_MB=%s IDLE_MS=%s LOW_MB=%s SHADER_MB=%s MESA_MAX=%s QOS=%s AUTOTUNE=%s CACHE=%s)\n",
                   me, getpid(), getenv("M2V_BLOCK_MB") ?: "4",
                   getenv("METAL2VULKAN_RESERVE_IDLE_MS") ?: "5000",
                   getenv("METAL2VULKAN_RESERVE_LOW_WATER_MB") ?: "1",
                   getenv("M2V_SHADER_CACHE_MB") ?: "64",
                   getenv("MESA_SHADER_CACHE_MAX_SIZE") ?: "256M",
                   getenv("REDWOOD_INTERACTIVE_WORKERS") ?: "0",
                   getenv("TU_AUTOTUNE_ALGO") ?: "bw",
                   getenv("MESA_SHADER_CACHE_DIR") ?: "");
    }

    if (isRenderServer) {
        consoleLog("redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84 G1 + m2v 87a869f7+0001..0014+0096 (cache=%s TU_DEBUG=%s TU_AUTOTUNE=%s BLOCK_MB=%s DYN_FB=%s INLINE=%s PASS_FUSION=%s FB_INPASS=%s LAZY_STAGING=%s TRIM=%s IDLE_MS=%s LOW_MB=%s HOST_IMPORT=%s)\n",
                   gCacheDirectory.c_str(), getenv("TU_DEBUG") ?: "", getenv("TU_AUTOTUNE_ALGO") ?: "bw",
                   getenv("M2V_BLOCK_MB") ?: "4", getenv("METAL2VULKAN_DYN_FEEDBACK_LOOP") ?: "1",
                   getenv("METAL2VULKAN_INLINE_ENCODE") ?: "0", getenv("METAL2VULKAN_PASS_FUSION") ?: "0",
                   getenv("METAL2VULKAN_FB_INPASS") ?: "0", getenv("METAL2VULKAN_LAZY_STAGING") ?: "0",
                   getenv("METAL2VULKAN_TRIM_RESERVES") ?: "0", getenv("METAL2VULKAN_RESERVE_IDLE_MS") ?: "5000",
                   getenv("METAL2VULKAN_RESERVE_LOW_WATER_MB") ?: "1", getenv("TU_DARWIN_HOST_IMPORT") ?: "");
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
