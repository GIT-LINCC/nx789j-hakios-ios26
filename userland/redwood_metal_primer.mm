// SPDX-License-Identifier: MIT
// redwood_metal_primer.mm — Out-of-process Metal shader cache primer & pre-release sweep tool.
//
// Architecture:
//   - Supervisor mode (default): ~2 MiB pure POSIX watchdog that NEVER loads Metal/Vulkan.
//     Honors kern.bootargs (gpu-prime=0, gpu-prime-inproc=1, gpu-prime-delay=N), waits for the
//     desktop to settle, spawns an isolated `--worker` child via posix_spawn, and reaps it.
//     If the worker crashes on a bad shader (SIGSEGV/SIGBUS/SIGILL/SIGABRT), the supervisor
//     respawns up to --max-restarts times so PrimeShaders.h automatically moves `prime-current`
//     into `prime-bad` and finishes all remaining libraries — ZERO impact on backboardd!
//     If the worker is killed by Jetsam (SIGKILL), the supervisor backs off and creates
//     `prime-resume` so an innocent shader is not falsely blacklisted (unless the exact same
//     `prime-current` triggers SIGKILL twice in a row).
//   - Worker mode (`--worker`): loads RedwoodMetal.bundle via MTLCreateSystemDefaultDevice()
//     with low-RAM daemon settings (M2V_BLOCK_MB=4, METAL2VULKAN_PRECOMPILE_SIZED=0) and invokes
//     redwood_metal_prime_worker_run() synchronously on an 8 MiB stack thread, then exits 0.
//   - Sweep mode (`--sweep [--cache=/tmp/dir] [--list=/path/to/list]`): pre-release / on-device
//     regression gate that runs with --delay=0 --no-yield --fast into an isolated cache directory,
//     returning non-zero if any worker crashes.

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <vector>

extern char **environ;

static volatile sig_atomic_t gStopRequested = 0;
static volatile pid_t gActiveChildPid = 0;

static void handleStopSignal(int sig) {
    (void)sig;
    gStopRequested = 1;
    pid_t child = gActiveChildPid;
    if (child > 0) {
        kill(child, SIGTERM);
    }
}

static uint64_t monotonicMs(void) {
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static void logLine(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void logLine(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    fprintf(stderr, "redwood-metal-primer[%d]: %s\n", (int)getpid(), msg);
    fflush(stderr);
}

static void consoleNote(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void consoleNote(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= sizeof(msg)) n = (int)(sizeof(msg) - 1);
    int fd = open("/dev/console", O_WRONLY);
    if (fd >= 0) {
        (void)write(fd, msg, (size_t)n);
        close(fd);
    }
    fprintf(stderr, "%s", msg);
    fflush(stderr);
}

static std::string readBootArgs(void) {
    char args[1100] = {};
    size_t sz = sizeof(args) - 1;
    if (sysctlbyname("kern.bootargs", args, &sz, nullptr, 0) != 0) {
        return std::string();
    }
    args[sz < sizeof(args) ? sz : sizeof(args) - 1] = 0;
    return std::string(args);
}

static bool bootArgTokenMatch(const std::string &args, const char *token) {
    const size_t n = strlen(token);
    const char *p = args.c_str();
    while (*p) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        const char *end = p;
        while (*end && *end != ' ' && *end != '\t') ++end;
        if ((size_t)(end - p) == n && strncmp(p, token, n) == 0) return true;
        p = end;
    }
    return false;
}

static bool bootArgValue(const std::string &args, const char *prefix, std::string &out) {
    const size_t n = strlen(prefix);
    const char *p = args.c_str();
    while (*p) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        const char *end = p;
        while (*end && *end != ' ' && *end != '\t') ++end;
        if ((size_t)(end - p) > n && strncmp(p, prefix, n) == 0) {
            out.assign(p + n, (size_t)(end - p) - n);
            return true;
        }
        p = end;
    }
    return false;
}

static unsigned parseDelaySec(const char *s, unsigned fallback) {
    if (!s || !s[0]) return fallback;
    char *end = nullptr;
    unsigned long v = strtoul(s, &end, 10);
    if (end == s || *end != '\0') return fallback;
    if (v > 600ul) v = 600ul;
    return (unsigned)v;
}

static bool interruptibleSleepSec(unsigned seconds) {
    for (unsigned i = 0; i < seconds * 4u; ++i) {
        if (gStopRequested) return false;
        usleep(250000);
    }
    return !gStopRequested;
}

static std::string readSmallFile(const std::string &path) {
    FILE *f = fopen(path.c_str(), "rb");
    if (!f) return std::string();
    char buf[512];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = 0;
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
    return std::string(buf);
}

static unsigned countFileLines(const std::string &path) {
    FILE *f = fopen(path.c_str(), "rb");
    if (!f) return 0;
    unsigned lines = 0;
    int c = 0;
    bool nonEmpty = false;
    while ((c = fgetc(f)) != EOF) {
        if (c == '\n') {
            if (nonEmpty) ++lines;
            nonEmpty = false;
        } else if (c != '\r' && c != ' ' && c != '\t') {
            nonEmpty = true;
        }
    }
    if (nonEmpty) ++lines;
    fclose(f);
    return lines;
}

static void mkdirPath(const std::string &path, mode_t mode) {
    std::string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        cur.push_back(path[i]);
        if (path[i] == '/' && cur.size() > 1) {
            (void)mkdir(cur.c_str(), mode);
        }
    }
    if (!cur.empty()) {
        (void)mkdir(cur.c_str(), mode);
    }
}

struct Options {
    bool worker = false;
    bool sweep = false;
    bool noYield = false;
    bool fast = false;
    bool hasExplicitDelay = false;
    bool testCrashOnce = false;
    unsigned delaySec = 90;
    unsigned maxRestarts = 16;
    std::string cacheRoot;
    std::string listPath;
};

static bool parseOptions(int argc, char **argv, Options &opt) {
    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (!strcmp(a, "--worker")) {
            opt.worker = true;
        } else if (!strcmp(a, "--sweep")) {
            opt.sweep = true;
            opt.noYield = true;
            opt.fast = true;
            if (!opt.hasExplicitDelay) opt.delaySec = 0;
        } else if (!strcmp(a, "--no-yield")) {
            opt.noYield = true;
        } else if (!strcmp(a, "--fast")) {
            opt.fast = true;
        } else if (!strcmp(a, "--test-crash-once")) {
            opt.testCrashOnce = true;
        } else if (!strncmp(a, "--delay=", 8)) {
            opt.delaySec = parseDelaySec(a + 8, opt.delaySec);
            opt.hasExplicitDelay = true;
        } else if (!strncmp(a, "--max-restarts=", 15)) {
            unsigned v = parseDelaySec(a + 15, opt.maxRestarts);
            opt.maxRestarts = v > 64u ? 64u : v;
        } else if (!strncmp(a, "--cache=", 8)) {
            opt.cacheRoot = a + 8;
        } else if (!strncmp(a, "--list=", 7)) {
            opt.listPath = a + 7;
        } else if (!strcmp(a, "--help") || !strcmp(a, "-h")) {
            fprintf(stderr,
                    "Usage: redwood-metal-primer [--delay=N] [--sweep] [--cache=DIR] [--list=FILE] [--no-yield] [--fast] [--max-restarts=N]\n");
            return false;
        } else {
            logLine("unknown option: %s", a);
            return false;
        }
    }
    if (opt.sweep && opt.cacheRoot.empty()) {
        opt.cacheRoot = "/tmp/redwood_metal_sweep";
    }
    return true;
}

using PrimeWorkerRunFn = int (*)(id device, unsigned delaySec, const char *cacheOverride, const char *listOverride);

static int runWorker(const Options &opt) {
    const uint64_t t0 = monotonicMs();
    setenv("NATIVE_METAL_PRIMER_WORKER", "1", 1);
    setenv("METAL2VULKAN_PRECOMPILE_SIZED", "0", 1);
    setenv("M2V_BLOCK_MB", "4", 1);
    if (opt.noYield) {
        setenv("NATIVE_METAL_PRIME_YIELD", "0", 1);
        setenv("NATIVE_METAL_PRIME_THERMAL", "0", 1);
    } else {
        setenv("NATIVE_METAL_PRIME_YIELD", "1", 0);
        setenv("NATIVE_METAL_PRIME_THERMAL", "1", 0);
    }
    if (opt.fast) {
        setenv("NATIVE_METAL_PRIME_FAST", "1", 1);
    }

    std::string m2vDir;
    if (!opt.cacheRoot.empty()) {
        std::string root = opt.cacheRoot;
        while (root.size() > 1 && root.back() == '/') root.pop_back();
        m2vDir = root + "/m2v";
        mkdirPath(m2vDir, 0755);
        setenv("NB_SHARED_CACHE", "0", 1);
        setenv("NATIVE_METAL_SHARED_CACHE_DIR", m2vDir.c_str(), 1);
    }

    // Controlled crash-recovery self-test (strictly restricted to isolated --cache directories).
    if (opt.testCrashOnce && !m2vDir.empty()) {
        const std::string sentinel = m2vDir + "/.crash_tested";
        if (access(sentinel.c_str(), F_OK) != 0) {
            if (FILE *sf = fopen(sentinel.c_str(), "wb")) {
                fputs("1\n", sf);
                fclose(sf);
            }
            if (FILE *cf = fopen((m2vDir + "/prime-current").c_str(), "wb")) {
                fputs("/System/Library/Frameworks/SyntheticTest.framework/default.metallib\tsynthetic_crash_fn\ttest-build\n", cf);
                fclose(cf);
            }
            logLine("worker raising controlled SIGSEGV for crash-isolation verification");
            raise(SIGSEGV);
            _exit(139);
        }
    }

    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) {
            logLine("worker failed: MTLCreateSystemDefaultDevice() returned nil");
            return 10;
        }
        NSString *clsName = NSStringFromClass([device class]);
        if (clsName && ![clsName isEqualToString:@"NativeAdrenoMetalDevice"]) {
            logLine("NativeMetal backend active (device=%s); m2v shader primer not needed, exiting 0",
                    clsName.UTF8String);
            return 0;
        }
        void *handle = dlopen("/redwood/lib/RedwoodMetal.bundle/RedwoodMetal", RTLD_NOW | RTLD_NOLOAD);
        if (!handle) {
            handle = dlopen("/redwood/lib/RedwoodMetal.bundle/RedwoodMetal", RTLD_NOW | RTLD_LOCAL);
        }
        auto fn = reinterpret_cast<PrimeWorkerRunFn>(
            dlsym(handle ? handle : RTLD_DEFAULT, "redwood_metal_prime_worker_run"));
        if (!fn) {
            logLine("worker failed: redwood_metal_prime_worker_run symbol not found (%s)", dlerror() ?: "unknown");
            return 11;
        }
        const int rc = fn(device, 0u,
                          m2vDir.empty() ? nullptr : m2vDir.c_str(),
                          opt.listPath.empty() ? nullptr : opt.listPath.c_str());
        if (rc != 0) {
            logLine("worker redwood_metal_prime_worker_run returned %d", rc);
            return 12;
        }
        logLine("worker finished cleanly in %llu ms (cache=%s)",
                (unsigned long long)(monotonicMs() - t0),
                m2vDir.empty() ? "/private/var/mobile/Library/Caches/RedwoodMetal/m2v" : m2vDir.c_str());
    }
    return 0;
}

static bool nativeMetalDefaultActiveForPrimer(const std::string &bargs) {
    const char *envBackend = getenv("NX_GPU_BACKEND");
    if (envBackend && envBackend[0]) {
        if (!strcmp(envBackend, "m2v") || !strcmp(envBackend, "turnip") || !strcmp(envBackend, "0")) {
            return false;
        }
        if (!strcmp(envBackend, "native") || !strcmp(envBackend, "nativemetal") || !strcmp(envBackend, "1")) {
            return true;
        }
    }
    if (bootArgTokenMatch(bargs, "nativemetal=0") || bootArgTokenMatch(bargs, "nativemetal=1")) {
        return false;
    }
    static const char *const kNmLibs[] = {
        "/private/var/redwood-hot/libNativeMetalA830.dylib",
        "/private/var/mobile/Library/Caches/RedwoodMetal/libNativeMetalA830.dylib",
        "/var/jb/usr/lib/libNativeMetalA830.dylib",
        "/redwood/lib/RedwoodMetal.bundle/libNativeMetalA830.dylib",
        nullptr,
    };
    bool hasNmLib = false;
    for (unsigned i = 0; kNmLibs[i]; ++i) {
        if (access(kNmLibs[i], R_OK) == 0) {
            hasNmLib = true;
            break;
        }
    }
    if (!hasNmLib) {
        return false;
    }
    static const char *const kConfs[] = {
        "/private/var/mobile/Library/Caches/RedwoodMetal/nx_nativemetal.conf",
        "/var/jb/usr/lib/nx_nativemetal.conf",
        "/var/jb/etc/nx_nativemetal.conf",
        "/private/var/redwood-hot/nx_nativemetal.conf",
        "/redwood/lib/RedwoodMetal.bundle/nx_nativemetal.conf",
        nullptr,
    };
    for (unsigned i = 0; kConfs[i]; ++i) {
        FILE *f = fopen(kConfs[i], "rb");
        if (!f) continue;
        char buf[4096];
        size_t n = fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
        buf[n] = '\0';
        int verdict = 0;
        const char *p = buf;
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
            if (!*p) break;
            const char *ls = p;
            while (*p && *p != '\r' && *p != '\n') ++p;
            const char *le = p;
            while (le > ls && (le[-1] == ' ' || le[-1] == '\t')) --le;
            if (ls >= le || *ls == '#') continue;
            bool neg = (*ls == '!');
            if (neg) ++ls;
            size_t len = (size_t)(le - ls);
            if (len == 1 && ls[0] == '*') {
                if (verdict == 0) verdict = neg ? -1 : 1;
            } else if (len == strlen("redwood-metal-primer") &&
                       memcmp(ls, "redwood-metal-primer", len) == 0) {
                verdict = neg ? -1 : 1;
                break;
            }
        }
        if (verdict != 0) {
            return verdict > 0;
        }
    }
    return true;
}

static int runSupervisor(Options opt) {
    signal(SIGTERM, handleStopSignal);
    signal(SIGINT, handleStopSignal);
    signal(SIGPIPE, SIG_IGN);

    const std::string bargs = readBootArgs();
    if (!opt.sweep) {
        if (bootArgTokenMatch(bargs, "gpu-prime=0")) {
            logLine("disabled by boot-arg gpu-prime=0; exiting");
            return 0;
        }
        if (bootArgTokenMatch(bargs, "gpu-prime-inproc=1")) {
            logLine("disabled by boot-arg gpu-prime-inproc=1 (legacy in-proc mode); exiting");
            return 0;
        }
        if (nativeMetalDefaultActiveForPrimer(bargs)) {
            logLine("NativeMetal A830 active; m2v shader primer standing down cleanly");
            return 0;
        }
        if (!opt.hasExplicitDelay) {
            std::string val;
            if (bootArgValue(bargs, "gpu-prime-delay=", val)) {
                opt.delaySec = parseDelaySec(val.c_str(), opt.delaySec);
            }
        }
    }

    char selfPath[1024] = {};
    uint32_t selfSize = sizeof(selfPath);
    if (_NSGetExecutablePath(selfPath, &selfSize) != 0) {
        strlcpy(selfPath, "/redwood/bin/redwood-metal-primer", sizeof(selfPath));
    }

    const std::string m2vDir = opt.cacheRoot.empty()
        ? std::string("/private/var/mobile/Library/Caches/RedwoodMetal/m2v")
        : (opt.cacheRoot + "/m2v");

    if (opt.delaySec > 0u) {
        logLine("supervisor waiting %u s before spawning isolated worker (uid=%u)", opt.delaySec, (unsigned)getuid());
        if (!interruptibleSleepSec(opt.delaySec)) {
            logLine("supervisor stopped during initial delay");
            return 0;
        }
    }

    if (opt.cacheRoot.empty()) {
        // Wait up to 60s for backboardd to initialize the shared cache root, then ensure it exists.
        for (unsigned i = 0; i < 60u && !gStopRequested; ++i) {
            if (access(m2vDir.c_str(), W_OK) == 0) break;
            usleep(1000000);
        }
        if (gStopRequested) return 0;
        mkdirPath(m2vDir, 0755);
    } else {
        mkdirPath(m2vDir, 0755);
    }

    std::vector<std::string> childArgs;
    childArgs.push_back(selfPath);
    childArgs.push_back("--worker");
    if (opt.noYield) childArgs.push_back("--no-yield");
    if (opt.fast) childArgs.push_back("--fast");
    if (opt.testCrashOnce) childArgs.push_back("--test-crash-once");
    if (!opt.cacheRoot.empty()) childArgs.push_back("--cache=" + opt.cacheRoot);
    if (!opt.listPath.empty()) childArgs.push_back("--list=" + opt.listPath);

    std::vector<char *> argvVec;
    argvVec.reserve(childArgs.size() + 1);
    for (std::string &s : childArgs) argvVec.push_back(const_cast<char *>(s.c_str()));
    argvVec.push_back(nullptr);

    const uint64_t t0 = monotonicMs();
    unsigned restarts = 0;
    unsigned crashCount = 0;
    unsigned jetsamCount = 0;
    std::string lastSigkillCurrent;

    for (;;) {
        if (gStopRequested) {
            logLine("supervisor exiting on signal");
            return 0;
        }
        pid_t child = 0;
        const int spRc = posix_spawn(&child, selfPath, nullptr, nullptr, argvVec.data(), environ);
        if (spRc != 0) {
            logLine("posix_spawn failed: %d (%s)", spRc, strerror(spRc));
            return 20;
        }
        gActiveChildPid = child;

        int status = 0;
        while (waitpid(child, &status, 0) < 0) {
            if (errno == EINTR) {
                if (gStopRequested) {
                    kill(child, SIGTERM);
                }
                continue;
            }
            gActiveChildPid = 0;
            logLine("waitpid failed: %d (%s)", errno, strerror(errno));
            return 21;
        }
        gActiveChildPid = 0;

        if (WIFEXITED(status)) {
            const int code = WEXITSTATUS(status);
            if (code == 0) {
                const unsigned badLines = countFileLines(m2vDir + "/prime-bad");
                const unsigned doneLines = countFileLines(m2vDir + "/prime-done");
                consoleNote("redwood-metal-primer: done ok ms=%llu restarts=%u crashes=%u jetsam=%u done=%u bad=%u mode=%s\n",
                            (unsigned long long)(monotonicMs() - t0), restarts, crashCount, jetsamCount,
                            doneLines, badLines, opt.sweep ? "sweep" : "boot");
                if (opt.sweep && crashCount > 0u) {
                    return 2;
                }
                return 0;
            }
            logLine("worker exited with non-zero code=%d", code);
            return code;
        }

        if (WIFSIGNALED(status)) {
            const int sig = WTERMSIG(status);
            if (gStopRequested && (sig == SIGTERM || sig == SIGINT)) {
                logLine("worker terminated cleanly during supervisor stop");
                return 0;
            }
            const std::string curEntry = readSmallFile(m2vDir + "/prime-current");
            if (sig == SIGKILL) {
                ++jetsamCount;
                const bool repeatedOom = (!curEntry.empty() && curEntry == lastSigkillCurrent);
                lastSigkillCurrent = curEntry;
                if (!repeatedOom) {
                    // First Jetsam eviction: create prime-resume so innocent shader is retried later.
                    if (FILE *rf = fopen((m2vDir + "/prime-resume").c_str(), "wb")) {
                        fputs("jetsam\n", rf);
                        fclose(rf);
                    }
                    logLine("worker evicted by SIGKILL (Jetsam #%u), will retry after cooldown", jetsamCount);
                } else {
                    ++crashCount;
                    logLine("worker SIGKILL repeated on same shader (%s); quarantining to prime-bad", curEntry.c_str());
                }
            } else {
                ++crashCount;
                lastSigkillCurrent.clear();
                consoleNote("redwood-metal-primer: ISOLATED worker crash sig=%d (#%u, backboardd UNAFFECTED) entry=%s\n",
                            sig, crashCount, curEntry.empty() ? "<none>" : curEntry.c_str());
            }

            if (restarts >= opt.maxRestarts) {
                consoleNote("redwood-metal-primer: reached max-restarts=%u (crashes=%u jetsam=%u); stopping\n",
                            opt.maxRestarts, crashCount, jetsamCount);
                return opt.sweep ? 3 : 0;
            }
            ++restarts;
            const unsigned backoffSec = (sig == SIGKILL) ? (opt.sweep ? 2u : 30u) : (opt.sweep ? 0u : 2u);
            if (backoffSec > 0u && !interruptibleSleepSec(backoffSec)) {
                return 0;
            }
            continue;
        }
        return 0;
    }
}

int main(int argc, char **argv) {
    Options opt;
    if (!parseOptions(argc, argv, opt)) {
        return 64;
    }
    if (opt.worker) {
        return runWorker(opt);
    }
    return runSupervisor(opt);
}
