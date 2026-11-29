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
    int fd = open("/dev/console", O_WRONLY | O_NOCTTY);
    if (fd >= 0) {
        (void)write(fd, buf, (size_t)n);
        close(fd);
    }
}

void *g_chrono_orig_create_dest = NULL; /* ASIA/0-signed original witness pointer */
static rw_swift_bridge_fn g_swift_str_bridge = NULL;
static _Atomic uint32_t g_heic_rewrites = 0;
static _Atomic bool g_hook_installed = false;
static pthread_mutex_t g_hook_lock = PTHREAD_MUTEX_INITIALIZER;

__attribute__((used))
void rw_chrono_rewrite_heic_type(uint64_t *pw0, uint64_t *pw1)
{
    if (rw_rewrite_heic_swift_string_core(pw0, pw1, g_swift_str_bridge)) {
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
    DIR *d = opendir(dir);
    if (!d) return;
    unsigned removed = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (!strstr(ent->d_name, ".heic-")) continue;
        char path[512];
        int n = snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(path)) continue;
        struct stat st;
        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 0) {
            if (unlink(path) == 0) removed++;
        }
    }
    closedir(d);
    if (removed > 0) {
        klog("[redwood26-chrono] cleaned %u stale 0-byte .heic-* temp files\n", removed);
    }
}

static void try_hook_chronoservices(const struct mach_header *mh_raw, intptr_t slide)
{
    if (atomic_load_explicit(&g_hook_installed, memory_order_acquire)) {
        return;
    }
    if (!mh_raw || mh_raw->magic != MH_MAGIC_64) {
        return;
    }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)mh_raw;

    /* Quickly confirm this image is ChronoServices by checking dyld image name */
    bool is_cs = false;
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        if (_dyld_get_image_header(i) == mh_raw) {
            const char *nm = _dyld_get_image_name(i);
            if (nm && strstr(nm, "/ChronoServices")) {
                is_cs = true;
            }
            break;
        }
    }
    if (!is_cs) {
        return;
    }

    pthread_mutex_lock(&g_hook_lock);
    if (atomic_load_explicit(&g_hook_installed, memory_order_relaxed)) {
        pthread_mutex_unlock(&g_hook_lock);
        return;
    }

    if (system_has_hevc_encoder()) {
        klog("[redwood26-chrono] native hvc1 encoder detected; standing down\n");
        atomic_store_explicit(&g_hook_installed, true, memory_order_release);
        pthread_mutex_unlock(&g_hook_lock);
        return;
    }

    void *br = dlsym(RTLD_DEFAULT, "$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF");
    if (!br) {
        pthread_mutex_unlock(&g_hook_lock);
        return;
    }
    g_swift_str_bridge = (rw_swift_bridge_fn)br;
    uintptr_t target_url = (uintptr_t)ptrauth_strip((void *)CGImageDestinationCreateWithURL, ptrauth_key_asia);
    uintptr_t target_br = (uintptr_t)ptrauth_strip(br, ptrauth_key_asia);

    uintptr_t text_lo = 0, text_hi = 0;
    uintptr_t auth_lo = 0, auth_hi = 0;
    const uint8_t *p = (const uint8_t *)(mh + 1);
    for (uint32_t c = 0; c < mh->ncmds; c++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *s = (const struct segment_command_64 *)lc;
            if (strcmp(s->segname, "__TEXT") == 0) {
                text_lo = (uintptr_t)s->vmaddr + (uintptr_t)slide;
                text_hi = text_lo + (uintptr_t)s->vmsize;
            } else if (strcmp(s->segname, "__AUTH") == 0) {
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

__attribute__((constructor))
static void redwood26_chrono_init(void)
{
    const char *prog = getprogname();
    if (!prog || strcmp(prog, "chronod") != 0) {
        return;
    }
    cleanup_zero_byte_heic_temps();
    _dyld_register_func_for_add_image(try_hook_chronoservices);
}

#endif /* !CHRONO26_HOST_TEST */
