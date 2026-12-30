// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * /redwood/lib/libredwood26_chrono.dylib:
 * Fixes chronod's 74.3% Special log storm & leaked 0-byte icon files in
 * /var/mobile/Library/chronod/icons/ on SM8750 (which has no AppleAVE HEVC encoder).
 *
 * Root cause:
 *   ChronoServices.IconStore calls ChronoServices.ConcreteImageIOPrimitives's
 *   createImageDestination(url:type:count:) witness with type="public.heic".
 *   ImageIO -> CMPhotoCompressionSessionAddImage(codec:'hvc1') returns -12782
 *   (kCMBaseObjectError_UnsupportedOperation) on every single app icon (~198x),
 *   leaving 0-byte ".heic-XXXX" temp files and burning ~8s boot CPU.
 *
 * Fix:
 *   1. Scoped strictly to chronod; stands down automatically if VTCopyVideoEncoderList
 *      ever exposes an 'hvc1' encoder.
 *   2. Dynamically locates ConcreteImageIOPrimitives's writable __AUTH,__data protocol
 *      witness slot for createImageDestination (verified by BL -> CGImageDestinationCreateWithURL
 *      and exact ASIA address-blended PAC signature) and swaps it to a Swift-ABI-preserving
 *      ARM64e PAC trampoline that redirects borrowed type "public.heic"/"public.heics" to
 *      Swift small-string "public.png" (lossless + full RGBA alpha, natively read back via
 *      CGImageSourceCreateWithURL magic-byte detection).
 *   3. Removes stale 0-byte orphaned ".heic-*" temp files left in /var/mobile/Library/chronod/icons/.
 */

#include <CoreFoundation/CoreFoundation.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef CHRONO26_HOST_TEST
#include <ImageIO/ImageIO.h>
#include <VideoToolbox/VideoToolbox.h>
#include <objc/message.h>
#include <ptrauth.h>
#endif

/* Swift 64-bit ABI small-string constants (<= 15 ASCII bytes, tag 0xE0 | len in top byte of x2). */
#define SWIFT_SMALL_HEIC_W0  0x682e63696c627570ULL /* "public.h" */
#define SWIFT_SMALL_HEIC_W1  0xeb00000000636965ULL /* "eic", len=11 (0xe0|11) */
#define SWIFT_SMALL_HEICS_W0 0x682e63696c627570ULL /* "public.h" */
#define SWIFT_SMALL_HEICS_W1 0xec00000073636965ULL /* "eics", len=12 (0xe0|12) */
#define SWIFT_SMALL_PNG_W0   0x702e63696c627570ULL /* "public.p" */
#define SWIFT_SMALL_PNG_W1   0xea0000000000676eULL /* "ng", len=10 (0xe0|10) */

static inline bool rw_is_swift_small_string(uint64_t w1)
{
    return (w1 & 0xe000000000000000ULL) == 0xe000000000000000ULL;
}

/* Pure logic testable under host ASan+UBSan without arm64e/DSC dependencies. */
typedef CFStringRef (*rw_swift_bridge_fn)(uint64_t w0, uint64_t w1);

static bool rw_rewrite_heic_swift_string_core(uint64_t *pw0, uint64_t *pw1, rw_swift_bridge_fn bridge_fn)
{
    uint64_t w0 = *pw0;
    uint64_t w1 = *pw1;

    if ((w0 == SWIFT_SMALL_HEIC_W0 && w1 == SWIFT_SMALL_HEIC_W1) ||
        (w0 == SWIFT_SMALL_HEICS_W0 && w1 == SWIFT_SMALL_HEICS_W1)) {
        *pw0 = SWIFT_SMALL_PNG_W0;
        *pw1 = SWIFT_SMALL_PNG_W1;
        return true;
    }
    if (rw_is_swift_small_string(w1) || bridge_fn == NULL) {
        return false;
    }

    CFStringRef cf = bridge_fn(w0, w1);
    if (!cf) {
        return false;
    }
    bool match = false;
    if (CFGetTypeID(cf) == CFStringGetTypeID()) {
        match = CFEqual(cf, CFSTR("public.heic")) || CFEqual(cf, CFSTR("public.heics"));
    }
    CFRelease(cf);
    if (match) {
        *pw0 = SWIFT_SMALL_PNG_W0;
        *pw1 = SWIFT_SMALL_PNG_W1;
        return true;
    }
    return false;
}

/*
 * v20 P0-3b + v57 + w77 Watchdog/Timeout-Loop Widget Guard:
 * Suppress deterministic ChronodWidgetExtensionWatchdog (0x3e9) & DescriptorIntentResolver
 * timeout stalls in chronod for background widget extensions whose backing Apple-only
 * cloud/HomeKit/SE/Watch stacks are unavailable on NX789J (verified in live tracev3):
 *   - com.apple.Home.HomeWidget                     (v20: HomeKit/homed offline)
 *   - com.apple.Home.HomeWidget.Interactive         (w77: 2x DescriptorIntentResolver.Errors.timedOut)
 *   - com.apple.Home.HomeEnergyWidgets              (w77: 3x DescriptorIntentResolver.Errors.timedOut -> 3-4 min white widgets)
 *   - com.apple.Health.Sleep.SleepWidgetExtension   (v57: 4x 0x3e9 + 13s/123.9% CPU burst)
 *   - com.apple.Health.HealthBalanceWidgetExtension (v57: 4x 0x3e9 BalanceWidgetTimelineProvider)
 *   - com.apple.Passbook.PassbookWidgets            (v57: 4x 0x3e9 pruned passd.library)
 * Strictly exact-match inside chronod only; leaves Clock.app, mobiletimerd, WorldClockWidget,
 * Health.app, other 4 Health widgets, Home.app, Weather, Calendar, Photos, Maps, AppStore,
 * Control Center, and all other 48+ widgets 100% untouched.
 * Opt-outs:
 *   - REDWOOD_CHRONO_ALLOW_HOME_LOCKSCREEN=1  (restores HomeKit widgets: HomeWidget/Interactive/Energy)
 *   - REDWOOD_CHRONO_ALLOW_WATCHDOG_WIDGETS=1 (restores v57 Sleep/HealthBalance/Passbook widgets)
 */
#define RW_CHRONO_BLOCKED_HOME_LOCKSCREEN_BID "com.apple.Home.HomeWidget"
#define RW_CHRONO_BLOCKED_HOME_INTERACTIVE_BID "com.apple.Home.HomeWidget.Interactive"
#define RW_CHRONO_BLOCKED_HOME_ENERGY_BID "com.apple.Home.HomeEnergyWidgets"
#define RW_CHRONO_BLOCKED_SLEEP_WIDGET_BID "com.apple.Health.Sleep.SleepWidgetExtension"
#define RW_CHRONO_BLOCKED_HEALTH_BAL_WIDGET_BID "com.apple.Health.HealthBalanceWidgetExtension"
#define RW_CHRONO_BLOCKED_PASSBOOK_WIDGET_BID "com.apple.Passbook.PassbookWidgets"

static inline __attribute__((unused)) const char *
rw_chrono_match_blocked_widget_bundle_id_v57(const char *bundle_id, bool allow_home, bool allow_watchdog_widgets)
{
    if (!bundle_id) {
        return NULL;
    }
    if (!allow_home) {
        static const char *const kHomeWidgets[] = {
            RW_CHRONO_BLOCKED_HOME_LOCKSCREEN_BID,
            RW_CHRONO_BLOCKED_HOME_INTERACTIVE_BID,
            RW_CHRONO_BLOCKED_HOME_ENERGY_BID,
        };
        for (size_t i = 0; i < sizeof(kHomeWidgets) / sizeof(kHomeWidgets[0]); i++) {
            if (strcmp(bundle_id, kHomeWidgets[i]) == 0) {
                return kHomeWidgets[i];
            }
        }
    }
    if (!allow_watchdog_widgets) {
        static const char *const kWatchdogWidgets[] = {
            RW_CHRONO_BLOCKED_SLEEP_WIDGET_BID,
            RW_CHRONO_BLOCKED_HEALTH_BAL_WIDGET_BID,
            RW_CHRONO_BLOCKED_PASSBOOK_WIDGET_BID,
        };
        for (size_t i = 0; i < sizeof(kWatchdogWidgets) / sizeof(kWatchdogWidgets[0]); i++) {
            if (strcmp(bundle_id, kWatchdogWidgets[i]) == 0) {
                return kWatchdogWidgets[i];
            }
        }
    }
    return NULL;
}

static inline __attribute__((unused)) bool rw_chrono_should_block_widget_bundle_id(const char *bundle_id, bool allow_override)
{
    return rw_chrono_match_blocked_widget_bundle_id_v57(bundle_id, allow_override, allow_override) != NULL;
}

#define RW_CHRONO_IMG_NONE    0u
#define RW_CHRONO_IMG_HOOK_CS 1u
#define RW_CHRONO_IMG_HOOK_EX 2u

static inline __attribute__((unused)) bool rw_chrono_verbose_enabled(const char *env_val)
{
    if (!env_val || env_val[0] == '\0') {
        return false;
    }
    return strcmp(env_val, "1") == 0 ||
           strcmp(env_val, "on") == 0 ||
           strcmp(env_val, "ON") == 0 ||
           strcmp(env_val, "true") == 0 ||
           strcmp(env_val, "TRUE") == 0 ||
           strcmp(env_val, "yes") == 0 ||
           strcmp(env_val, "YES") == 0;
}

static inline __attribute__((unused)) bool rw_chrono_should_log_init(bool verbose)
{
    return verbose;
}

static inline __attribute__((unused)) bool rw_chrono_should_log_widget_block(uint32_t count, bool verbose)
{
    if (count == 0u) {
        return false;
    }
    if (verbose) {
        return count <= 12u || (count % 25u) == 0u;
    }
    return count <= 2u || count == 100u;
}

static inline __attribute__((unused)) unsigned rw_chrono_image_action(
    bool in_register,
    bool cs_done,
    bool ex_done,
    bool has_dylib_id,
    const char *base_name)
{
    unsigned act = RW_CHRONO_IMG_NONE;

    if (in_register || (cs_done && ex_done) || !has_dylib_id || !base_name || base_name[0] == '\0') {
        return RW_CHRONO_IMG_NONE;
    }
    if (!cs_done && strcmp(base_name, "ChronoServices") == 0) {
        act |= RW_CHRONO_IMG_HOOK_CS;
    }
    if (!ex_done && strcmp(base_name, "ExtensionFoundation") == 0) {
        act |= RW_CHRONO_IMG_HOOK_EX;
    }
    return act;
}

#ifndef CHRONO26_HOST_TEST

static void klog(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= sizeof(buf)) n = (int)(sizeof(buf) - 1);
    int fd;
    do {
        fd = open("/dev/console", O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd >= 0) {
        ssize_t wr;
        do {
            wr = write(fd, buf, (size_t)n);
        } while (wr < 0 && errno == EINTR);
        (void)wr;
        close(fd);
    }
}

void *g_chrono_orig_create_dest = NULL; /* ASIA/0-signed original witness pointer */
static rw_swift_bridge_fn g_swift_str_bridge = NULL;
static _Atomic uint32_t g_heic_rewrites = 0;
static _Atomic bool g_hook_installed = false;
static _Atomic bool g_ex_hooks_installed = false;
static _Atomic bool g_in_add_image_register = false;
static _Atomic uint32_t g_home_widget_blocked = 0;
static bool g_allow_home_lockscreen = false;
static bool g_allow_watchdog_widgets = false;
static bool g_chrono_verbose = false;
static pthread_mutex_t g_hook_lock = PTHREAD_MUTEX_INITIALIZER;

__attribute__((used))
void rw_chrono_rewrite_heic_type(uint64_t *pw0, uint64_t *pw1)
{
    rw_swift_bridge_fn br = __atomic_load_n(&g_swift_str_bridge, __ATOMIC_ACQUIRE);
    if (rw_rewrite_heic_swift_string_core(pw0, pw1, br)) {
        uint32_t n = atomic_fetch_add_explicit(&g_heic_rewrites, 1u, memory_order_relaxed) + 1u;
        if (n == 1u || (n % 100u) == 0u) {
            klog("[redwood26-chrono] redirected public.heic -> public.png (count=%u)\n", n);
        }
    }
}

/*
 * Swift-ABI-preserving ARM64e PAC trampoline for ConcreteImageIOPrimitives.createImageDestination.
 * Preserves x0..x8, x20 (self), x21 (swifterror), sp, lr; rewrites borrowed (x1, x2) in place
 * if "public.heic"/"public.heics", then tail-branches via braaz to g_chrono_orig_create_dest.
 */
extern void rw_chrono_create_dest_trampoline(void);
__asm__(
    ".text\n"
    ".p2align 2\n"
    ".globl _rw_chrono_create_dest_trampoline\n"
    "_rw_chrono_create_dest_trampoline:\n"
    "    pacibsp\n"
    "    stp x29, x30, [sp, #-112]!\n"
    "    mov x29, sp\n"
    "    stp x0,  x1,  [sp, #16]\n"
    "    stp x2,  x3,  [sp, #32]\n"
    "    stp x4,  x5,  [sp, #48]\n"
    "    stp x6,  x7,  [sp, #64]\n"
    "    stp x8,  x20, [sp, #80]\n"
    "    stp x21, xzr, [sp, #96]\n"
    "    add x0, sp, #24\n"   /* &saved_x1 */
    "    add x1, sp, #32\n"   /* &saved_x2 */
    "    bl  _rw_chrono_rewrite_heic_type\n"
    "    ldp x21, xzr, [sp, #96]\n"
    "    ldp x8,  x20, [sp, #80]\n"
    "    ldp x6,  x7,  [sp, #64]\n"
    "    ldp x4,  x5,  [sp, #48]\n"
    "    ldp x2,  x3,  [sp, #32]\n"
    "    ldp x0,  x1,  [sp, #16]\n"
    "    ldp x29, x30, [sp], #112\n"
    "    autibsp\n"
    "    adrp x16, _g_chrono_orig_create_dest@PAGE\n"
    "    ldr  x16, [x16, _g_chrono_orig_create_dest@PAGEOFF]\n"
    "    braaz x16\n"
);

static bool system_has_hevc_encoder(void)
{
    CFArrayRef encs = NULL;
    if (VTCopyVideoEncoderList(NULL, &encs) != 0 || !encs) {
        return false;
    }
    bool found = false;
    CFIndex n = CFArrayGetCount(encs);
    for (CFIndex i = 0; i < n; i++) {
        CFDictionaryRef d = (CFDictionaryRef)CFArrayGetValueAtIndex(encs, i);
        if (!d || CFGetTypeID(d) != CFDictionaryGetTypeID()) continue;
        CFNumberRef ct = (CFNumberRef)CFDictionaryGetValue(d, CFSTR("CodecType"));
        int32_t v = 0;
        if (ct && CFGetTypeID(ct) == CFNumberGetTypeID() &&
            CFNumberGetValue(ct, kCFNumberSInt32Type, &v) && v == 0x68766331) { /* 'hvc1' */
            found = true;
            break;
        }
    }
    CFRelease(encs);
    return found;
}

static uintptr_t resolve_branch_island(uintptr_t stub)
{
    if ((stub & 3u) != 0u) {
        return stub;
    }
    const uint32_t *si = (const uint32_t *)stub;
    if ((si[0] & 0x9f000000u) == 0x90000000u && (si[1] & 0xffc00000u) == 0x91000000u) {
        int64_t pg = (int64_t)((((si[0] >> 5) & 0x7ffffu) << 2) | ((si[0] >> 29) & 3u));
        if (pg & (1 << 20)) pg -= (1 << 21);
        return (stub & ~(uintptr_t)0xfffu) + (uint64_t)(pg << 12) + ((si[1] >> 10) & 0xfffu);
    }
    return stub;
}

static bool fn_is_create_image_dest_witness(uintptr_t fn, uintptr_t text_lo, uintptr_t text_hi,
                                            uintptr_t target_url_fn, uintptr_t target_bridge_fn)
{
    if (fn < text_lo || fn + 48u * 4u > text_hi || (fn & 3u) != 0u) {
        return false;
    }
    const uint32_t *ins = (const uint32_t *)fn;
    if (ins[0] != 0xd503237fu) { /* pacibsp */
        return false;
    }
    bool saw_url = false;
    bool saw_bridge = false;
    for (size_t k = 1; k < 48u; k++) {
        uint32_t w = ins[k];
        if ((w & 0xfc000000u) == 0x94000000u) {
            uintptr_t pc = fn + k * 4u;
            int32_t imm = (int32_t)(w << 6) >> 4;
            uintptr_t stub = (uintptr_t)((intptr_t)pc + imm);
            uintptr_t resolved = resolve_branch_island(stub);
            if (resolved == target_url_fn) saw_url = true;
            if (resolved == target_bridge_fn) saw_bridge = true;
        }
        if (w == 0xd65f0fffu || w == 0xd65f03c0u) break;
    }
    return saw_url && saw_bridge;
}

static bool find_asia_blended_disc(const uint64_t *slot, uintptr_t stripped, uint16_t *disc_out)
{
    uint64_t stored = *slot;
    /* Fast path: known iOS 26 (23G90) discriminator 0x8a4e */
    uint64_t cand = (uint64_t)(uintptr_t)ptrauth_sign_unauthenticated(
        (void *)stripped, ptrauth_key_asia, ptrauth_blend_discriminator((void *)slot, 0x8a4eu));
    if (cand == stored) {
        *disc_out = 0x8a4eu;
        return true;
    }
    for (uint32_t d = 0; d < 65536u; d++) {
        if (d == 0x8a4eu) continue;
        cand = (uint64_t)(uintptr_t)ptrauth_sign_unauthenticated(
            (void *)stripped, ptrauth_key_asia, ptrauth_blend_discriminator((void *)slot, d));
        if (cand == stored) {
            *disc_out = (uint16_t)d;
            return true;
        }
    }
    return false;
}

static void cleanup_zero_byte_heic_temps(void)
{
    const char *dir = "/var/mobile/Library/chronod/icons";
    int dfd;
    do {
        dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    } while (dfd < 0 && errno == EINTR);
    if (dfd < 0) return;
    DIR *d = fdopendir(dfd);
    if (!d) {
        close(dfd);
        return;
    }
    unsigned removed = 0;
    struct dirent *ent;
    int base_fd = dirfd(d);
    while ((ent = readdir(d)) != NULL) {
        if (!strstr(ent->d_name, ".heic-")) continue;
        struct stat st;
        if (fstatat(base_fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISREG(st.st_mode) && st.st_size == 0) {
            if (unlinkat(base_fd, ent->d_name, 0) == 0) removed++;
        }
    }
    closedir(d);
    if (removed > 0) {
        klog("[redwood26-chrono] cleaned %u stale 0-byte .heic-* temp files\n", removed);
    }
}

static const char *rw_chrono_image_dylib_base(const struct mach_header *mh_raw)
{
    if (!mh_raw || mh_raw->magic != MH_MAGIC_64) {
        return NULL;
    }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)mh_raw;
    if (mh->ncmds == 0u || mh->ncmds > 4096u || mh->sizeofcmds > (4u * 1024u * 1024u)) {
        return NULL;
    }
    const uint8_t *p = (const uint8_t *)(mh + 1);
    const uint8_t *end = p + mh->sizeofcmds;
    for (uint32_t c = 0; c < mh->ncmds; c++) {
        if ((size_t)(end - p) < sizeof(struct load_command)) {
            return NULL;
        }
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmdsize < sizeof(struct load_command) || (size_t)(end - p) < (size_t)lc->cmdsize) {
            return NULL;
        }
        if (lc->cmd == LC_ID_DYLIB && lc->cmdsize >= sizeof(struct dylib_command)) {
            const struct dylib_command *dc = (const struct dylib_command *)p;
            uint32_t off = dc->dylib.name.offset;
            if (off >= sizeof(struct dylib_command) && off < lc->cmdsize) {
                const char *nm = (const char *)(p + off);
                if (memchr(nm, '\0', (size_t)(lc->cmdsize - off)) != NULL) {
                    const char *slash = strrchr(nm, '/');
                    return (slash && slash[1] != '\0') ? (slash + 1) : nm;
                }
            }
            return NULL;
        }
        p += lc->cmdsize;
    }
    return NULL;
}

static void try_hook_chronoservices_mh(const struct mach_header *mh_raw, intptr_t slide)
{
    if (atomic_load_explicit(&g_hook_installed, memory_order_acquire)) {
        return;
    }
    if (!mh_raw || mh_raw->magic != MH_MAGIC_64) {
        return;
    }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)mh_raw;
    if (mh->ncmds == 0u || mh->ncmds > 4096u || mh->sizeofcmds > (4u * 1024u * 1024u)) {
        return;
    }

    pthread_mutex_lock(&g_hook_lock);
    if (atomic_load_explicit(&g_hook_installed, memory_order_relaxed)) {
        pthread_mutex_unlock(&g_hook_lock);
        return;
    }

    if (system_has_hevc_encoder()) {
        if (rw_chrono_should_log_init(g_chrono_verbose)) {
            klog("[redwood26-chrono] native hvc1 encoder detected; standing down\n");
        }
        atomic_store_explicit(&g_hook_installed, true, memory_order_release);
        pthread_mutex_unlock(&g_hook_lock);
        return;
    }

    void *br = dlsym(RTLD_DEFAULT, "$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF");
    if (!br) {
        pthread_mutex_unlock(&g_hook_lock);
        return;
    }
    __atomic_store_n(&g_swift_str_bridge, (rw_swift_bridge_fn)br, __ATOMIC_RELEASE);
    uintptr_t target_url = (uintptr_t)ptrauth_strip((void *)CGImageDestinationCreateWithURL, ptrauth_key_asia);
    uintptr_t target_br = (uintptr_t)ptrauth_strip(br, ptrauth_key_asia);

    uintptr_t text_lo = 0, text_hi = 0;
    uintptr_t auth_lo = 0, auth_hi = 0;
    const uint8_t *p = (const uint8_t *)(mh + 1);
    const uint8_t *end = p + mh->sizeofcmds;
    for (uint32_t c = 0; c < mh->ncmds; c++) {
        if ((size_t)(end - p) < sizeof(struct load_command)) {
            break;
        }
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmdsize < sizeof(struct load_command) || (size_t)(end - p) < (size_t)lc->cmdsize) {
            break;
        }
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *s = (const struct segment_command_64 *)lc;
            if (strncmp(s->segname, "__TEXT", 16) == 0 && s->vmsize >= 48u * 4u) {
                text_lo = (uintptr_t)s->vmaddr + (uintptr_t)slide;
                text_hi = text_lo + (uintptr_t)s->vmsize;
            } else if (strncmp(s->segname, "__AUTH", 16) == 0 && s->vmsize >= sizeof(uint64_t)) {
                auth_lo = (uintptr_t)s->vmaddr + (uintptr_t)slide;
                auth_hi = auth_lo + (uintptr_t)s->vmsize;
            }
        }
        p += lc->cmdsize;
    }

    if (!text_lo || !auth_lo) {
        pthread_mutex_unlock(&g_hook_lock);
        return;
    }

    uint64_t *slots = (uint64_t *)auth_lo;
    size_t n_slots = (auth_hi - auth_lo) / sizeof(uint64_t);
    for (size_t z = 0; z < n_slots; z++) {
        uint64_t raw = slots[z];
        if (raw < 0x100000000ULL) continue;
        uintptr_t stripped = (uintptr_t)ptrauth_strip((void *)(uintptr_t)raw, ptrauth_key_asia);
        if (!fn_is_create_image_dest_witness(stripped, text_lo, text_hi, target_url, target_br)) {
            continue;
        }
        uint16_t disc = 0;
        if (!find_asia_blended_disc(&slots[z], stripped, &disc)) {
            klog("[redwood26-chrono] matched witness at %p (%#lx) but PAC disc unknown\n",
                 (void *)&slots[z], (unsigned long)stripped);
            continue;
        }
        g_chrono_orig_create_dest = ptrauth_sign_unauthenticated((void *)stripped, ptrauth_key_asia, 0);
        void *tramp_raw = ptrauth_strip((void *)rw_chrono_create_dest_trampoline, ptrauth_key_asia);
        uint64_t signed_tramp = (uint64_t)(uintptr_t)ptrauth_sign_unauthenticated(
            tramp_raw, ptrauth_key_asia, ptrauth_blend_discriminator((void *)&slots[z], disc));
        slots[z] = signed_tramp;
        atomic_store_explicit(&g_hook_installed, true, memory_order_release);
        klog("[redwood26-chrono] hooked ConcreteImageIOPrimitives PWT slot=%p orig=%#lx disc=0x%04x -> public.heic=>public.png\n",
             (void *)&slots[z], (unsigned long)stripped, (unsigned)disc);
        break;
    }

    pthread_mutex_unlock(&g_hook_lock);
}

static void scan_loaded_chronoservices_once(void)
{
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm) continue;
        const char *slash = strrchr(nm, '/');
        const char *base = (slash && slash[1] != '\0') ? (slash + 1) : nm;
        if (strcmp(base, "ChronoServices") == 0) {
            try_hook_chronoservices_mh(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i));
            break;
        }
    }
}

/* ---- v20 P0-3b: ExtensionFoundation ObjC filter & launch guard for HomeWidgetLockScreen ---- */

typedef BOOL (*rw_ex_query_matches_fn)(id self, SEL _cmd, id identity);
typedef id (*rw_ex_collection_getter_fn)(id self, SEL _cmd);
typedef id (*rw_ex_proc_sync_fn)(id self, SEL _cmd, id config, id *out_err);
typedef void (*rw_ex_proc_async_fn)(id self, SEL _cmd, id config, void (^completion)(id, id));

static IMP g_orig_ex_query_matches = NULL;
static IMP g_orig_ex_result_identities = NULL;
static IMP g_orig_ex_update_added = NULL;
static IMP g_orig_ex_qc_identities = NULL;
static IMP g_orig_ex_swift_qc_identities = NULL;
static IMP g_orig_ex_proc_sync = NULL;
static IMP g_orig_ex_proc_async = NULL;

static bool rw_chrono_responds(id obj, SEL sel)
{
    if (!obj || !sel) return false;
    return ((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, sel_registerName("respondsToSelector:"), sel) != NO;
}

static const char *rw_chrono_nsstring_utf8(id str)
{
    if (!str) return NULL;
    SEL sel_utf8 = sel_registerName("UTF8String");
    if (!rw_chrono_responds(str, sel_utf8)) return NULL;
    return ((const char *(*)(id, SEL))objc_msgSend)(str, sel_utf8);
}

static const char *rw_chrono_match_blocked_obj(id obj, int depth)
{
    if (!obj || depth > 2 || (g_allow_home_lockscreen && g_allow_watchdog_widgets)) return NULL;
    const char *direct = rw_chrono_nsstring_utf8(obj);
    if (direct) {
        return rw_chrono_match_blocked_widget_bundle_id_v57(
            direct, g_allow_home_lockscreen, g_allow_watchdog_widgets);
    }
    SEL sel_bid = sel_registerName("bundleIdentifier");
    if (rw_chrono_responds(obj, sel_bid)) {
        id bid = ((id (*)(id, SEL))objc_msgSend)(obj, sel_bid);
        const char *u = rw_chrono_nsstring_utf8(bid);
        if (u) {
            return rw_chrono_match_blocked_widget_bundle_id_v57(
                u, g_allow_home_lockscreen, g_allow_watchdog_widgets);
        }
    }
    SEL sel_eid = sel_registerName("extensionIdentity");
    if (rw_chrono_responds(obj, sel_eid)) {
        id eid = ((id (*)(id, SEL))objc_msgSend)(obj, sel_eid);
        if (eid && eid != obj) {
            const char *m = rw_chrono_match_blocked_obj(eid, depth + 1);
            if (m) return m;
        }
    }
    SEL sel_ueid = sel_registerName("_extensionIdentity");
    if (rw_chrono_responds(obj, sel_ueid)) {
        id eid = ((id (*)(id, SEL))objc_msgSend)(obj, sel_ueid);
        if (eid && eid != obj) {
            const char *m = rw_chrono_match_blocked_obj(eid, depth + 1);
            if (m) return m;
        }
    }
    return NULL;
}

static void rw_chrono_note_widget_blocked(const char *site, const char *bid)
{
    uint32_t n = atomic_fetch_add_explicit(&g_home_widget_blocked, 1u, memory_order_relaxed) + 1u;
    if (rw_chrono_should_log_widget_block(n, g_chrono_verbose)) {
        klog("[redwood26-chrono] suppressed %s at %s (count=%u)\n",
             bid ? bid : RW_CHRONO_BLOCKED_HOME_LOCKSCREEN_BID, site ? site : "?", n);
    }
}

static id rw_chrono_make_cancel_error(void)
{
    Class err_cls = objc_getClass("NSError");
    if (err_cls == Nil) return nil;
    return ((id (*)(id, SEL, id, long, id))objc_msgSend)(
        (id)err_cls,
        sel_registerName("errorWithDomain:code:userInfo:"),
        (id)CFSTR("NSCocoaErrorDomain"),
        3328L, /* NSUserCancelledError */
        nil);
}

static id rw_chrono_filter_collection(id col, const char *site)
{
    if (!col || (g_allow_home_lockscreen && g_allow_watchdog_widgets)) return col;
    Class set_cls = objc_getClass("NSSet");
    Class arr_cls = objc_getClass("NSArray");
    SEL sel_kind = sel_registerName("isKindOfClass:");
    bool is_set = (set_cls != Nil) &&
                  (((BOOL (*)(id, SEL, Class))objc_msgSend)(col, sel_kind, set_cls) != NO);
    bool is_arr = !is_set && (arr_cls != Nil) &&
                  (((BOOL (*)(id, SEL, Class))objc_msgSend)(col, sel_kind, arr_cls) != NO);
    if (!is_set && !is_arr) {
        return col;
    }

    id items = is_set ? ((id (*)(id, SEL))objc_msgSend)(col, sel_registerName("allObjects")) : col;
    if (!items) return col;

    SEL sel_count = sel_registerName("count");
    SEL sel_at = sel_registerName("objectAtIndex:");
    unsigned long n = ((unsigned long (*)(id, SEL))objc_msgSend)(items, sel_count);
    if (n == 0u) return col;

    /* Fast path: 0 allocations whenever no blocked widget is present. */
    unsigned long blocked = 0u;
    for (unsigned long i = 0u; i < n; i++) {
        id item = ((id (*)(id, SEL, unsigned long))objc_msgSend)(items, sel_at, i);
        if (rw_chrono_match_blocked_obj(item, 0) != NULL) {
            blocked++;
        }
    }
    if (blocked == 0u) {
        return col;
    }

    Class marr_cls = objc_getClass("NSMutableArray");
    if (marr_cls == Nil) return col;
    id mut = ((id (*)(id, SEL, unsigned long))objc_msgSend)(
        (id)marr_cls, sel_registerName("arrayWithCapacity:"), n - blocked);
    if (!mut) return col;

    SEL sel_add = sel_registerName("addObject:");
    for (unsigned long i = 0u; i < n; i++) {
        id item = ((id (*)(id, SEL, unsigned long))objc_msgSend)(items, sel_at, i);
        const char *mbid = item ? rw_chrono_match_blocked_obj(item, 0) : NULL;
        if (mbid != NULL) {
            rw_chrono_note_widget_blocked(site, mbid);
        } else if (item) {
            ((void (*)(id, SEL, id))objc_msgSend)(mut, sel_add, item);
        }
    }
    if (is_set) {
        Class mset_cls = objc_getClass("NSMutableSet");
        if (mset_cls != Nil) {
            return ((id (*)(id, SEL, id))objc_msgSend)(
                (id)mset_cls, sel_registerName("setWithArray:"), mut);
        }
        return ((id (*)(id, SEL, id))objc_msgSend)(
            (id)set_cls, sel_registerName("setWithArray:"), mut);
    }
    return mut;
}

static BOOL rw_hook_ex_query_matches(id self, SEL _cmd, id identity)
{
    const char *mbid = rw_chrono_match_blocked_obj(identity, 0);
    if (mbid != NULL) {
        rw_chrono_note_widget_blocked("_EXQuery.matches:", mbid);
        return NO;
    }
    rw_ex_query_matches_fn orig = (rw_ex_query_matches_fn)__atomic_load_n(&g_orig_ex_query_matches, __ATOMIC_ACQUIRE);
    return orig ? orig(self, _cmd, identity) : NO;
}

static id rw_hook_ex_result_identities(id self, SEL _cmd)
{
    rw_ex_collection_getter_fn orig = (rw_ex_collection_getter_fn)__atomic_load_n(&g_orig_ex_result_identities, __ATOMIC_ACQUIRE);
    id res = orig ? orig(self, _cmd) : nil;
    return rw_chrono_filter_collection(res, "_EXQueryResult.identities");
}

static id rw_hook_ex_update_added(id self, SEL _cmd)
{
    rw_ex_collection_getter_fn orig = (rw_ex_collection_getter_fn)__atomic_load_n(&g_orig_ex_update_added, __ATOMIC_ACQUIRE);
    id res = orig ? orig(self, _cmd) : nil;
    return rw_chrono_filter_collection(res, "_EXQueryResultUpdate.addedExtensions");
}

static id rw_hook_ex_qc_identities(id self, SEL _cmd)
{
    rw_ex_collection_getter_fn orig = (rw_ex_collection_getter_fn)__atomic_load_n(&g_orig_ex_qc_identities, __ATOMIC_ACQUIRE);
    id res = orig ? orig(self, _cmd) : nil;
    return rw_chrono_filter_collection(res, "_EXQueryController.extensionIdentities");
}

static id rw_hook_ex_swift_qc_identities(id self, SEL _cmd)
{
    rw_ex_collection_getter_fn orig = (rw_ex_collection_getter_fn)__atomic_load_n(&g_orig_ex_swift_qc_identities, __ATOMIC_ACQUIRE);
    id res = orig ? orig(self, _cmd) : nil;
    return rw_chrono_filter_collection(res, "SwiftQueryController.extensionIdentities");
}

static id rw_hook_ex_proc_sync(id self, SEL _cmd, id config, id *out_err)
{
    const char *mbid = rw_chrono_match_blocked_obj(config, 0);
    if (mbid != NULL) {
        rw_chrono_note_widget_blocked("_EXExtensionProcess.sync", mbid);
        if (out_err) {
            *out_err = rw_chrono_make_cancel_error();
        }
        return nil;
    }
    rw_ex_proc_sync_fn orig = (rw_ex_proc_sync_fn)__atomic_load_n(&g_orig_ex_proc_sync, __ATOMIC_ACQUIRE);
    return orig ? orig(self, _cmd, config, out_err) : nil;
}

static void rw_hook_ex_proc_async(id self, SEL _cmd, id config, void (^completion)(id, id))
{
    const char *mbid = rw_chrono_match_blocked_obj(config, 0);
    if (mbid != NULL) {
        rw_chrono_note_widget_blocked("_EXExtensionProcess.async", mbid);
        if (completion) {
            completion(nil, rw_chrono_make_cancel_error());
        }
        return;
    }
    rw_ex_proc_async_fn orig = (rw_ex_proc_async_fn)__atomic_load_n(&g_orig_ex_proc_async, __ATOMIC_ACQUIRE);
    if (orig) {
        orig(self, _cmd, config, completion);
    } else if (completion) {
        completion(nil, rw_chrono_make_cancel_error());
    }
}

static bool rw_swizzle_instance_direct(const char *cls_name, const char *sel_name, IMP replacement, IMP *orig_slot)
{
    Class cls = objc_getClass(cls_name);
    if (cls == Nil) return false;
    SEL sel = sel_registerName(sel_name);
    Method m = class_getInstanceMethod(cls, sel);
    if (m == NULL) return false;
    Class sup = class_getSuperclass(cls);
    if (sup != Nil && class_getInstanceMethod(sup, sel) == m) {
        return false; /* Inherited from superclass; do not double-swizzle superclass method */
    }
    IMP prev = method_getImplementation(m);
    if (prev == NULL || prev == replacement) return false;
    __atomic_store_n(orig_slot, prev, __ATOMIC_RELEASE);
    (void)method_setImplementation(m, replacement);
    return true;
}

static bool rw_swizzle_class_direct(const char *cls_name, const char *sel_name, IMP replacement, IMP *orig_slot)
{
    Class cls = objc_getClass(cls_name);
    if (cls == Nil) return false;
    SEL sel = sel_registerName(sel_name);
    Method m = class_getClassMethod(cls, sel);
    if (m == NULL) return false;
    Class sup = class_getSuperclass(cls);
    if (sup != Nil && class_getClassMethod(sup, sel) == m) {
        return false;
    }
    IMP prev = method_getImplementation(m);
    if (prev == NULL || prev == replacement) return false;
    __atomic_store_n(orig_slot, prev, __ATOMIC_RELEASE);
    (void)method_setImplementation(m, replacement);
    return true;
}

static void try_hook_extensionfoundation_now(void)
{
    if ((g_allow_home_lockscreen && g_allow_watchdog_widgets) ||
        atomic_load_explicit(&g_ex_hooks_installed, memory_order_acquire)) {
        return;
    }
    if (objc_getClass("_EXExtensionProcess") == Nil &&
        objc_getClass("_EXQueryResult") == Nil &&
        objc_getClass("_EXQuery") == Nil) {
        return;
    }

    pthread_mutex_lock(&g_hook_lock);
    if (atomic_load_explicit(&g_ex_hooks_installed, memory_order_relaxed)) {
        pthread_mutex_unlock(&g_hook_lock);
        return;
    }

    unsigned hooked = 0u;
    if (rw_swizzle_instance_direct("_EXQuery", "matches:",
                                   (IMP)rw_hook_ex_query_matches, &g_orig_ex_query_matches)) {
        hooked++;
    }
    if (rw_swizzle_instance_direct("_EXQueryResult", "identities",
                                   (IMP)rw_hook_ex_result_identities, &g_orig_ex_result_identities)) {
        hooked++;
    }
    if (rw_swizzle_instance_direct("_EXQueryResultUpdate", "addedExtensions",
                                   (IMP)rw_hook_ex_update_added, &g_orig_ex_update_added)) {
        hooked++;
    }
    if (rw_swizzle_instance_direct("_EXQueryController", "extensionIdentities",
                                   (IMP)rw_hook_ex_qc_identities, &g_orig_ex_qc_identities)) {
        hooked++;
    }
    if (rw_swizzle_instance_direct("_TtC19ExtensionFoundation15QueryController", "extensionIdentities",
                                   (IMP)rw_hook_ex_swift_qc_identities, &g_orig_ex_swift_qc_identities)) {
        hooked++;
    }
    if (rw_swizzle_class_direct("_EXExtensionProcess", "extensionProcessWithConfiguration:error:",
                                (IMP)rw_hook_ex_proc_sync, &g_orig_ex_proc_sync)) {
        hooked++;
    }
    if (rw_swizzle_class_direct("_EXExtensionProcess", "extensionProcessWithConfiguration:completionHandler:",
                                (IMP)rw_hook_ex_proc_async, &g_orig_ex_proc_async)) {
        hooked++;
    }

    if (hooked > 0u) {
        atomic_store_explicit(&g_ex_hooks_installed, true, memory_order_release);
        if (rw_chrono_should_log_init(g_chrono_verbose)) {
            klog("[redwood26-chrono] installed %u ExtensionFoundation guard hooks (home=%s watchdog=%s)\n",
                 hooked,
                 g_allow_home_lockscreen ? "off" : "on",
                 g_allow_watchdog_widgets ? "off" : "on");
        }
    }
    pthread_mutex_unlock(&g_hook_lock);
}

static void rw_chrono_on_image_added(const struct mach_header *mh_raw, intptr_t slide)
{
    bool in_reg = atomic_load_explicit(&g_in_add_image_register, memory_order_acquire);
    bool cs_done = atomic_load_explicit(&g_hook_installed, memory_order_acquire);
    bool ex_done = (g_allow_home_lockscreen && g_allow_watchdog_widgets) ||
                   atomic_load_explicit(&g_ex_hooks_installed, memory_order_acquire);
    if (in_reg || (cs_done && ex_done)) {
        return;
    }
    const char *base = rw_chrono_image_dylib_base(mh_raw);
    unsigned act = rw_chrono_image_action(false, cs_done, ex_done, base != NULL, base);
    if ((act & RW_CHRONO_IMG_HOOK_CS) != 0u) {
        try_hook_chronoservices_mh(mh_raw, slide);
    }
    if ((act & RW_CHRONO_IMG_HOOK_EX) != 0u) {
        try_hook_extensionfoundation_now();
    }
}

__attribute__((constructor))
static void redwood26_chrono_init(void)
{
    const char *prog = getprogname();
    if (!prog || strcmp(prog, "chronod") != 0) {
        return;
    }
    const char *allow_env = getenv("REDWOOD_CHRONO_ALLOW_HOME_LOCKSCREEN");
    g_allow_home_lockscreen = (allow_env != NULL && strcmp(allow_env, "1") == 0);
    const char *allow_wd_env = getenv("REDWOOD_CHRONO_ALLOW_WATCHDOG_WIDGETS");
    g_allow_watchdog_widgets = (allow_wd_env != NULL && strcmp(allow_wd_env, "1") == 0);
    g_chrono_verbose = rw_chrono_verbose_enabled(getenv("RW_CHRONO_VERBOSE"));
    cleanup_zero_byte_heic_temps();

    /* Direct O(N) initial pass avoids dual 500x synchronous dyld replay & O(N^2) table scans. */
    scan_loaded_chronoservices_once();
    if (!g_allow_home_lockscreen || !g_allow_watchdog_widgets) {
        try_hook_extensionfoundation_now();
    } else {
        klog("[redwood26-chrono] both REDWOOD_CHRONO_ALLOW_HOME_LOCKSCREEN=1 and REDWOOD_CHRONO_ALLOW_WATCHDOG_WIDGETS=1; widget guards disabled\n");
    }

    bool cs_done = atomic_load_explicit(&g_hook_installed, memory_order_acquire);
    bool ex_done = (g_allow_home_lockscreen && g_allow_watchdog_widgets) ||
                   atomic_load_explicit(&g_ex_hooks_installed, memory_order_acquire);
    if (!cs_done || !ex_done) {
        atomic_store_explicit(&g_in_add_image_register, true, memory_order_release);
        _dyld_register_func_for_add_image(rw_chrono_on_image_added);
        atomic_store_explicit(&g_in_add_image_register, false, memory_order_release);
        if (!atomic_load_explicit(&g_hook_installed, memory_order_acquire)) {
            scan_loaded_chronoservices_once();
        }
        if (!ex_done && !atomic_load_explicit(&g_ex_hooks_installed, memory_order_acquire)) {
            try_hook_extensionfoundation_now();
        }
    }
}

#endif /* !CHRONO26_HOST_TEST */
