// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * libredwood26_poster.dylib (Trial-116 Step 2 + v29 Track 3A-1 & 3A-2 companion):
 *   1. PosterUIFoundation ATX -> PNG snapshot redirect (all processes in group):
 *      Redirects +[PUIImageOnDiskFormat defaultATX] and +atxWithBlockSize:twiddling:
 *      to +[PUIImageOnDiskFormat png] so Adreno/Turnip never emits 0-byte ASTC entries.
 *   2. Track 3A-1 (PosterBoard-only, fail-closed):
 *      When com.apple.proactive.FaceSuggestions.xpc is absent, substitutes PosterBoard's
 *      built-in offline PBFBasicPosterGalleryLayoutProvider in
 *      -[PBFGalleryController initWithGalleryCacheURL:galleryLayoutProvider:runtimeAssertionProvider:]
 *      so "Add New Wallpaper" renders all installed poster extensions instead of spinning/blank.
 *   3. Track 3A-2 (PosterBoard-only, 0 MB added):
 *      Redirects default LockScreen wallpaper away from broken HEIC CollectionsPoster:7565
 *      to native pure Metal/CA procedural posters (GradientPosterExtension:hero, fallback
 *      MercuryPoster:fluidity.one) on both fresh boot (+[PBFInitialPosterHelper ...]) and
 *      existing persisted 1-poster CollectionsPoster:7565 stores (one-shot resetRole).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define RW_POSTER_FACE_SUGGESTIONS_SVC "com.apple.proactive.FaceSuggestions.xpc"
#define RW_POSTER_BROKEN_HEIC_PROVIDER "com.apple.WallpaperKit.CollectionsPoster"
#define RW_POSTER_BROKEN_HEIC_DESC     "7565"
#define RW_POSTER_DEFAULT_PROVIDER_1   "com.apple.GradientPoster.GradientPosterExtension"
#define RW_POSTER_DEFAULT_DESC_1       "hero"
#define RW_POSTER_DEFAULT_PROVIDER_2   "com.apple.MercuryPoster"
#define RW_POSTER_DEFAULT_DESC_2       "fluidity.one"
#define RW_POSTER_ROLE_LOCKSCREEN      "PRPosterRoleLockScreen"
#define RW_POSTER_GALLERY_MAX_ITEMS_PER_EXT 4u
#define RW_POSTER_GALLERY_PURGE_MARKER ".rw_v30_safe_gallery"
#define RW_POSTER_MH_EXECUTE           2u
#define RW_POSTER_MH_BUNDLE            8u
#define RW_POSTER_SVC_PROBE_TTL_MS     15000LL

/* Verified 23G90 lightweight, fast-rendering, zero-crash gallery poster extensions */
static const char *const k_rw_safe_gallery_exts[] = {
	"com.apple.GradientPoster.GradientPosterExtension",
	"com.apple.PhotosUIPrivate.PhotosPosterProvider",
	"com.apple.EmojiPoster.EmojiPosterExtension",
	"com.apple.Posters.KaleidoscopePosterApp.KaleidoscopePoster",
	"com.apple.PridePoster.PridePosterExtension",
};

/* ---- Pure decision helpers (shared verbatim with host ASan+UBSan unit tests) ---- */

static inline bool
rw_poster_is_posterboard_process(const char *progname)
{
	return progname != NULL && strcmp(progname, "PosterBoard") == 0;
}

static inline bool
rw_poster_fix_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return true;
	}
	if (strcmp(env_val, "0") == 0 ||
	    strcmp(env_val, "off") == 0 || strcmp(env_val, "OFF") == 0 ||
	    strcmp(env_val, "false") == 0 || strcmp(env_val, "FALSE") == 0) {
		return false;
	}
	return true;
}

static inline bool
rw_poster_should_use_basic_gallery(bool fix_enabled, bool is_posterboard, bool face_suggestions_up)
{
	return fix_enabled && is_posterboard && !face_suggestions_up;
}

static inline bool
rw_poster_is_lockscreen_role(const char *role)
{
	return role != NULL && strcmp(role, RW_POSTER_ROLE_LOCKSCREEN) == 0;
}

static inline bool
rw_poster_is_broken_heic_poster(const char *provider_id, const char *descriptor_id)
{
	if (provider_id == NULL || strcmp(provider_id, RW_POSTER_BROKEN_HEIC_PROVIDER) != 0) {
		return false;
	}
	if (descriptor_id == NULL || descriptor_id[0] == '\0') {
		return true;
	}
	return strcmp(descriptor_id, RW_POSTER_BROKEN_HEIC_DESC) == 0;
}

static inline bool
rw_poster_should_upgrade_persisted_7565(
    bool fix_enabled,
    bool is_posterboard,
    size_t lockscreen_count,
    const char *active_provider,
    const char *active_descriptor)
{
	if (!fix_enabled || !is_posterboard || lockscreen_count != 1u) {
		return false;
	}
	return rw_poster_is_broken_heic_poster(active_provider, active_descriptor);
}

static inline bool
rw_poster_is_safe_gallery_extension(const char *ext_bundle_id)
{
	size_t i;

	if (ext_bundle_id == NULL || ext_bundle_id[0] == '\0') {
		return false;
	}
	for (i = 0; i < sizeof(k_rw_safe_gallery_exts) / sizeof(k_rw_safe_gallery_exts[0]); i++) {
		if (strcmp(ext_bundle_id, k_rw_safe_gallery_exts[i]) == 0) {
			return true;
		}
	}
	return false;
}

/*
 * 23G90 -[PBFBasicPosterGalleryLayoutProvider fetchGalleryLayoutWithCompletion:] (+0xa3e20..+0xa3e58)
 * calls [[NSBundle alloc] _initUniqueWithURL:[[LSApplicationExtensionRecord alloc] initWithBundleIdentifier:bid error:nil].URL]
 * without a nil check, raising NSInvalidArgumentException in a tight crash loop if any extension
 * has no resolvable LSApplicationExtensionRecord or nil URL. Require BOTH whitelist & non-nil URL.
 */
static inline bool
rw_poster_should_keep_gallery_ext(const char *ext_bundle_id, bool has_record_url)
{
	return rw_poster_is_safe_gallery_extension(ext_bundle_id) && has_record_url;
}

static inline size_t
rw_poster_gallery_cap_count(size_t count)
{
	return count > RW_POSTER_GALLERY_MAX_ITEMS_PER_EXT ? RW_POSTER_GALLERY_MAX_ITEMS_PER_EXT : count;
}

static inline bool
rw_poster_is_gallery_cache_plist_name(const char *name)
{
	size_t len;

	if (name == NULL || name[0] == '\0' || name[0] == '.') {
		return false;
	}
	len = strlen(name);
	return len > 6u && strcmp(name + len - 6u, ".plist") == 0;
}

/* ---- Wave 17: verbosity, dyld add_image replay/image filter, and Mach service probe cache ---- */

static inline bool
rw_poster_truthy_env(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return false;
	}
	return strcmp(env_val, "1") == 0 ||
	       strcmp(env_val, "true") == 0 || strcmp(env_val, "TRUE") == 0 ||
	       strcmp(env_val, "yes") == 0 || strcmp(env_val, "YES") == 0 ||
	       strcmp(env_val, "on") == 0 || strcmp(env_val, "ON") == 0;
}

static inline bool
rw_poster_verbose_enabled(const char *env_val)
{
	return rw_poster_truthy_env(env_val);
}

static inline bool
rw_poster_face_force_probe_enabled(const char *env_val)
{
	return rw_poster_truthy_env(env_val);
}

static inline bool
rw_poster_should_probe_face_mach(bool daemon_files_present, bool force_probe)
{
	return daemon_files_present || force_probe;
}

static inline bool
rw_poster_is_blocked_face_xpc_service(
    bool fix_enabled,
    bool is_posterboard,
    bool face_suggestions_up,
    const char *service_name)
{
	if (!fix_enabled || !is_posterboard || face_suggestions_up || service_name == NULL) {
		return false;
	}
	return strcmp(service_name, RW_POSTER_FACE_SUGGESTIONS_SVC) == 0;
}

static inline bool
rw_poster_all_hooks_done(
    bool is_posterboard,
    bool fix_enabled,
    bool pui_patched,
    bool gal_patched,
    bool basic_patched,
    bool init_patched,
    bool store_patched)
{
	if (!pui_patched) {
		return false;
	}
	if (!is_posterboard || !fix_enabled) {
		return true;
	}
	return gal_patched && basic_patched && init_patched && store_patched;
}

static inline bool
rw_poster_all_hooks_done_w21(
    bool is_posterboard,
    bool fix_enabled,
    bool pui_patched,
    bool gal_patched,
    bool basic_patched,
    bool init_patched,
    bool store_patched,
    bool xpc_patched)
{
	if (!rw_poster_all_hooks_done(is_posterboard, fix_enabled, pui_patched,
	    gal_patched, basic_patched, init_patched, store_patched)) {
		return false;
	}
	if (!is_posterboard || !fix_enabled) {
		return true;
	}
	return xpc_patched;
}

static inline bool
rw_poster_image_wants_probe(
    bool in_register,
    bool all_done,
    uint32_t filetype,
    bool has_dylib_id,
    const char *base_name)
{
	if (in_register || all_done) {
		return false;
	}
	if (!has_dylib_id) {
		return filetype == RW_POSTER_MH_BUNDLE || filetype == RW_POSTER_MH_EXECUTE;
	}
	if (base_name == NULL || base_name[0] == '\0') {
		return false;
	}
	return strstr(base_name, "Poster") != NULL || strstr(base_name, "poster") != NULL;
}

typedef struct {
	bool initialized;
	bool available;
	int64_t next_probe_ms;
} rw_poster_svc_probe_cache_t;

static inline bool
rw_poster_svc_probe_should_query(const rw_poster_svc_probe_cache_t *c, int64_t now_ms)
{
	if (c == NULL || !c->initialized) {
		return true;
	}
	return now_ms >= c->next_probe_ms;
}

static inline void
rw_poster_svc_probe_record(
    rw_poster_svc_probe_cache_t *c,
    bool available,
    int64_t now_ms,
    int64_t ttl_ms)
{
	if (c == NULL) {
		return;
	}
	if (ttl_ms < 0LL) {
		ttl_ms = 0LL;
	}
	c->initialized = true;
	c->available = available;
	c->next_probe_ms = (now_ms <= INT64_MAX - ttl_ms) ? (now_ms + ttl_ms) : INT64_MAX;
}

static inline bool
rw_poster_should_log_routine(uint32_t prior_count, bool verbose)
{
	return verbose && prior_count == 0u;
}

/* ---- Wave 20: Mach-O header/LC_ID_DYLIB bounds guards (zero heap, pure C) ---- */
#define RW_POSTER_MH_MAGIC_64         0xfeedfacfu
#define RW_POSTER_MAX_NCMDS           4096u
#define RW_POSTER_MAX_SIZEOFCMDS      (4u * 1024u * 1024u)
#define RW_POSTER_MIN_DYLIB_NAME_OFF  24u

static inline bool
rw_poster_macho_header_valid(uint32_t magic, uint32_t ncmds, uint32_t sizeofcmds)
{
	if (magic != RW_POSTER_MH_MAGIC_64) {
		return false;
	}
	if (ncmds == 0u || ncmds > RW_POSTER_MAX_NCMDS) {
		return false;
	}
	if (sizeofcmds < 8u || sizeofcmds > RW_POSTER_MAX_SIZEOFCMDS) {
		return false;
	}
	return true;
}

static inline bool
rw_poster_dylib_name_offset_valid(uint32_t name_off, uint32_t cmdsize)
{
	return name_off >= RW_POSTER_MIN_DYLIB_NAME_OFF && name_off < cmdsize;
}

#if !defined(RW_POSTER_HOST_TEST) || defined(RW_POSTER_POSIX_TEST)
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Directory-FD-anchored gallery cache purge (zero raw opendir / path-based TOCTOU).
 * Returns >= 0 count of removed regular stale .plist files, or -1 if dir cannot be opened
 * safely (e.g. missing, symlink, or non-directory). Sets *done_out = true once marker exists.
 */
static inline int
rw_poster_purge_cache_dir_fd(const char *dir_buf, bool *done_out)
{
	DIR *dir;
	struct dirent *de;
	struct stat st;
	int dfd, base_fd, mfd;
	int removed = 0;

	if (done_out != NULL) {
		*done_out = false;
	}
	if (dir_buf == NULL || dir_buf[0] != '/') {
		return -1;
	}
	do {
		dfd = open(dir_buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	} while (dfd < 0 && errno == EINTR);
	if (dfd < 0) {
		return -1;
	}
	if (faccessat(dfd, RW_POSTER_GALLERY_PURGE_MARKER, F_OK, AT_SYMLINK_NOFOLLOW) == 0) {
		(void)close(dfd);
		if (done_out != NULL) {
			*done_out = true;
		}
		return 0;
	}
	dir = fdopendir(dfd);
	if (dir == NULL) {
		(void)close(dfd);
		return -1;
	}
	base_fd = dirfd(dir);
	while (base_fd >= 0 && (de = readdir(dir)) != NULL) {
		if (!rw_poster_is_gallery_cache_plist_name(de->d_name)) {
			continue;
		}
		if (fstatat(base_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
		    S_ISREG(st.st_mode)) {
			if (unlinkat(base_fd, de->d_name, 0) == 0) {
				removed++;
			}
		}
	}
	if (base_fd >= 0) {
		do {
			mfd = openat(base_fd, RW_POSTER_GALLERY_PURGE_MARKER,
			    O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
		} while (mfd < 0 && errno == EINTR);
		if (mfd >= 0) {
			(void)close(mfd);
			if (done_out != NULL) {
				*done_out = true;
			}
		}
	}
	closedir(dir);
	return removed;
}
#endif /* !RW_POSTER_HOST_TEST || RW_POSTER_POSIX_TEST */

#ifndef RW_POSTER_HOST_TEST

#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

_Static_assert(RW_POSTER_MH_EXECUTE == MH_EXECUTE && RW_POSTER_MH_BUNDLE == MH_BUNDLE,
    "Mach-O filetype constants mismatch");
_Static_assert(RW_POSTER_MH_MAGIC_64 == MH_MAGIC_64 &&
    RW_POSTER_MIN_DYLIB_NAME_OFF == sizeof(struct dylib_command),
    "Mach-O 64/dylib_command constants mismatch");

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);

static os_unfair_lock g_poster_lock = OS_UNFAIR_LOCK_INIT;
static os_unfair_lock g_svc_probe_lock = OS_UNFAIR_LOCK_INIT;
static rw_poster_svc_probe_cache_t g_face_svc_cache = { false, false, 0LL };
static bool g_pui_patched = false;
static bool g_pbf_gallery_patched = false;
static bool g_pbf_basic_patched = false;
static bool g_pbf_initial_patched = false;
static bool g_pbf_store_patched = false;
static bool g_xpc_face_patched = false;
static volatile int g_all_hooks_done = 0;
static volatile int g_in_add_image_register = 0;
static volatile int g_gallery_cache_checked = 0;
static bool g_is_posterboard = false;
static bool g_v29_poster_fix = true;
static bool g_poster_verbose = false;
static bool g_face_force_probe = false;
static volatile int g_log_gallery = 0;
static volatile uint32_t g_log_gallery_filter = 0;
static volatile int g_log_initial = 0;
static volatile int g_persisted_checked = 0;
static volatile uint32_t g_face_xpc_blocked = 0;

static IMP g_orig_gallery_init = NULL;
static IMP g_orig_basic_handle_desc = NULL;
static IMP g_orig_basic_set_desc = NULL;
static IMP g_orig_basic_fetch_layout = NULL;
static IMP g_orig_initial_posters = NULL;
static IMP g_orig_switcher_cfg = NULL;
static IMP g_orig_xpc_init_mach = NULL;

static void rw_poster_say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void
rw_poster_say(const char *fmt, ...)
{
	char line[320];
	va_list ap;
	int n, fd;
	ssize_t wr;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n >= (int)sizeof(line)) {
		n = (int)sizeof(line) - 1;
	}
	do {
		wr = write(2, line, (size_t)n);
	} while (wr < 0 && errno == EINTR);
	do {
		fd = open("/dev/console", O_WRONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC | O_APPEND);
	} while (fd < 0 && errno == EINTR);
	if (fd >= 0) {
		do {
			wr = write(fd, line, (size_t)n);
		} while (wr < 0 && errno == EINTR);
		(void)wr;
		(void)close(fd);
	}
}

static bool
rw_poster_responds(id obj, SEL sel)
{
	if (obj == nil) {
		return false;
	}
	return ((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, sel_registerName("respondsToSelector:"), sel) != NO;
}

static bool
rw_poster_nsstr_cstr(id obj, char *buf, size_t sz)
{
	if (obj == nil || buf == NULL || sz == 0) {
		return false;
	}
	if (CFGetTypeID((CFTypeRef)obj) != CFStringGetTypeID()) {
		return false;
	}
	return CFStringGetCString((CFStringRef)obj, buf, (CFIndex)sz, kCFStringEncodingUTF8) != false;
}

typedef kern_return_t (*rw_poster_bs_lookup_fn)(mach_port_t, const char *, mach_port_t *);
static rw_poster_bs_lookup_fn g_poster_bs_lookup = NULL;
static dispatch_once_t g_poster_bs_once;

static void
rw_poster_resolve_bs_lookup(void *ctx)
{
	(void)ctx;
	g_poster_bs_lookup = (rw_poster_bs_lookup_fn)dlsym(RTLD_DEFAULT, "bootstrap_look_up");
}

static int64_t
rw_poster_monotonic_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_UPTIME_RAW, &ts) == 0) {
		return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
	}
	return 0LL;
}

static bool
rw_poster_face_daemon_files_present(void)
{
	/*
	 * Check LaunchDaemon plists ONLY (never /usr/libexec/duetexpertd, which still
	 * sits on the stock read-only APFS system volume even when pruned from LaunchDaemons
	 * and cannot register com.apple.proactive.FaceSuggestions.xpc without a plist).
	 */
	static const char *const k_paths[] = {
		"/System/Library/LaunchDaemons/com.apple.duetexpertd.plist",
		"/System/Library/LaunchDaemons/com.apple.proactive.FaceSuggestions.plist",
		"/System/Library/LaunchDaemons/com.apple.proactived.plist",
	};
	for (size_t i = 0u; i < sizeof(k_paths) / sizeof(k_paths[0]); i++) {
		if (access(k_paths[i], F_OK) == 0) {
			return true;
		}
	}
	return false;
}

static bool
rw_poster_mach_service_available(const char *svc_name)
{
	mach_port_t bp = MACH_PORT_NULL;
	mach_port_t sp = MACH_PORT_NULL;
	kern_return_t kr;
	bool ok = false;
	bool is_face_svc;
	int64_t now_ms = 0LL;

	if (svc_name == NULL || svc_name[0] == '\0') {
		return false;
	}
	is_face_svc = (strcmp(svc_name, RW_POSTER_FACE_SUGGESTIONS_SVC) == 0);
	if (is_face_svc) {
		now_ms = rw_poster_monotonic_ms();
		os_unfair_lock_lock(&g_svc_probe_lock);
		if (!rw_poster_svc_probe_should_query(&g_face_svc_cache, now_ms)) {
			ok = g_face_svc_cache.available;
			os_unfair_lock_unlock(&g_svc_probe_lock);
			return ok;
		}
		os_unfair_lock_unlock(&g_svc_probe_lock);
		if (!rw_poster_should_probe_face_mach(
		    rw_poster_face_daemon_files_present(), g_face_force_probe)) {
			os_unfair_lock_lock(&g_svc_probe_lock);
			rw_poster_svc_probe_record(&g_face_svc_cache, false, now_ms, RW_POSTER_SVC_PROBE_TTL_MS);
			os_unfair_lock_unlock(&g_svc_probe_lock);
			return false;
		}
	}
	dispatch_once_f(&g_poster_bs_once, NULL, rw_poster_resolve_bs_lookup);
	if (g_poster_bs_lookup == NULL) {
		return false;
	}
	kr = task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &bp);
	if (kr != KERN_SUCCESS || bp == MACH_PORT_NULL) {
		return false;
	}
	kr = g_poster_bs_lookup(bp, svc_name, &sp);
	if (kr == KERN_SUCCESS && sp != MACH_PORT_NULL) {
		ok = true;
		(void)mach_port_deallocate(mach_task_self(), sp);
	}
	(void)mach_port_deallocate(mach_task_self(), bp);
	if (is_face_svc) {
		os_unfair_lock_lock(&g_svc_probe_lock);
		rw_poster_svc_probe_record(&g_face_svc_cache, ok, now_ms, RW_POSTER_SVC_PROBE_TTL_MS);
		os_unfair_lock_unlock(&g_svc_probe_lock);
	}
	return ok;
}

/* ---- 1. Existing PUIImageOnDiskFormat ATX -> PNG redirect ---- */

static id
rw_poster_png_format(id self, SEL cmd)
{
	(void)cmd;
	return ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("png"));
}

static id
rw_poster_png_format_sized(id self, SEL cmd, long block_size, BOOL twiddling)
{
	(void)block_size;
	(void)twiddling;
	return rw_poster_png_format(self, cmd);
}

/* ---- 2. Track 3A-1: PBFGalleryController offline basic layout provider + strict safe whitelist ---- */

typedef struct {
	unsigned long location;
	unsigned long length;
} rw_nsrange_t;

static void
rw_poster_purge_stale_gallery_cache_once(id cache_url)
{
	char dir_buf[384];
	bool done = false;
	int removed;

	if (__atomic_load_n(&g_gallery_cache_checked, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (cache_url == nil || !rw_poster_responds(cache_url, sel_registerName("path"))) {
		return;
	}
	if (!rw_poster_nsstr_cstr(((id (*)(id, SEL))objc_msgSend)(cache_url, sel_registerName("path")),
	    dir_buf, sizeof(dir_buf)) || dir_buf[0] != '/') {
		return;
	}
	removed = rw_poster_purge_cache_dir_fd(dir_buf, &done);
	if (done) {
		__atomic_store_n(&g_gallery_cache_checked, 1, __ATOMIC_RELEASE);
	}
	if (removed > 0) {
		rw_poster_say("[redwood-poster26] 3A-1: purged %d stale GalleryCache plists for safe whitelist\n", removed);
	}
}

static bool
rw_poster_ext_has_bundle_url(id bundle_id_nsstr)
{
	Class ls_cls;
	id allocd, rec, url, err = nil;
	bool ok = false;
	void *pool;

	if (bundle_id_nsstr == nil) {
		return false;
	}
	ls_cls = objc_getClass("LSApplicationExtensionRecord");
	if (ls_cls == Nil) {
		return true;
	}
	pool = objc_autoreleasePoolPush();
	allocd = ((id (*)(id, SEL))objc_msgSend)((id)ls_cls, sel_registerName("alloc"));
	if (allocd != nil) {
		SEL s_init = sel_registerName("initWithBundleIdentifier:error:");
		if (rw_poster_responds(allocd, s_init)) {
			rec = ((id (*)(id, SEL, id, id *))objc_msgSend)(allocd, s_init, bundle_id_nsstr, &err);
			if (rec != nil) {
				SEL s_url = sel_registerName("URL");
				if (rw_poster_responds(rec, s_url)) {
					url = ((id (*)(id, SEL))objc_msgSend)(rec, s_url);
					ok = (url != nil);
				}
				((void (*)(id, SEL))objc_msgSend)(rec, sel_registerName("release"));
			}
		} else {
			((void (*)(id, SEL))objc_msgSend)(allocd, sel_registerName("release"));
			ok = true;
		}
	}
	objc_autoreleasePoolPop(pool);
	return ok;
}

static id
rw_poster_filter_descriptors_dict(id desc_dict)
{
	Class mdict_cls;
	id out_dict, keys;
	unsigned long total_keys, kept_keys = 0, i;

	if (desc_dict == nil || !rw_poster_responds(desc_dict, sel_registerName("allKeys"))) {
		return desc_dict;
	}
	mdict_cls = objc_getClass("NSMutableDictionary");
	if (mdict_cls == Nil) {
		return desc_dict;
	}
	keys = ((id (*)(id, SEL))objc_msgSend)(desc_dict, sel_registerName("allKeys"));
	if (keys == nil || !rw_poster_responds(keys, sel_registerName("count"))) {
		out_dict = ((id (*)(id, SEL))objc_msgSend)((id)mdict_cls, sel_registerName("dictionary"));
		return out_dict != nil ? out_dict : desc_dict;
	}
	total_keys = ((unsigned long (*)(id, SEL))objc_msgSend)(keys, sel_registerName("count"));
	{
		unsigned long init_cap = total_keys < 8ul ? total_keys : 8ul;
		out_dict = ((id (*)(id, SEL, unsigned long))objc_msgSend)(
		    (id)mdict_cls, sel_registerName("dictionaryWithCapacity:"), init_cap);
	}
	if (out_dict == nil) {
		return desc_dict;
	}
	for (i = 0; i < total_keys; i++) {
		char key_buf[160];
		id key = ((id (*)(id, SEL, unsigned long))objc_msgSend)(keys, sel_registerName("objectAtIndex:"), i);
		id val;
		if (!rw_poster_nsstr_cstr(key, key_buf, sizeof(key_buf)) ||
		    !rw_poster_should_keep_gallery_ext(key_buf, rw_poster_ext_has_bundle_url(key))) {
			continue;
		}
		val = ((id (*)(id, SEL, id))objc_msgSend)(desc_dict, sel_registerName("objectForKey:"), key);
		if (val == nil) {
			continue;
		}
		if (rw_poster_responds(val, sel_registerName("count")) &&
		    rw_poster_responds(val, sel_registerName("subarrayWithRange:"))) {
			size_t cnt = (size_t)((unsigned long (*)(id, SEL))objc_msgSend)(val, sel_registerName("count"));
			size_t cap = rw_poster_gallery_cap_count(cnt);
			if (cnt == 0u) {
				continue;
			}
			if (cap < cnt) {
				rw_nsrange_t r = { 0u, (unsigned long)cap };
				id sub = ((id (*)(id, SEL, rw_nsrange_t))objc_msgSend)(val, sel_registerName("subarrayWithRange:"), r);
				if (sub != nil) {
					val = sub;
				}
			}
		}
		((void (*)(id, SEL, id, id))objc_msgSend)(out_dict, sel_registerName("setObject:forKey:"), val, key);
		kept_keys++;
	}
	if (total_keys > 0) {
		uint32_t prior = __atomic_fetch_add(&g_log_gallery_filter, 1u, __ATOMIC_RELAXED);
		if (rw_poster_should_log_routine(prior, g_poster_verbose)) {
			rw_poster_say("[redwood-poster26] 3A-1: gallery whitelist %lu -> %lu safe exts (cap=%u/ext)\n",
			    total_keys, kept_keys, (unsigned)RW_POSTER_GALLERY_MAX_ITEMS_PER_EXT);
		}
	}
	return out_dict;
}

static void
rw_pbf_basic_handle_desc(id self, SEL _cmd, id desc_dict, id completion)
{
	typedef void (*fn_t)(id, SEL, id, id);
	IMP orig_fn = __atomic_load_n(&g_orig_basic_handle_desc, __ATOMIC_ACQUIRE);
	id filtered = (g_v29_poster_fix && g_is_posterboard) ? rw_poster_filter_descriptors_dict(desc_dict) : desc_dict;

	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, filtered, completion);
	}
}

static void
rw_pbf_basic_set_desc(id self, SEL _cmd, id desc_dict)
{
	typedef void (*fn_t)(id, SEL, id);
	IMP orig_fn = __atomic_load_n(&g_orig_basic_set_desc, __ATOMIC_ACQUIRE);
	id filtered = (g_v29_poster_fix && g_is_posterboard) ? rw_poster_filter_descriptors_dict(desc_dict) : desc_dict;

	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, filtered);
	}
}

static void
rw_pbf_basic_fetch_layout(id self, SEL _cmd, id completion)
{
	typedef void (*fn_t)(id, SEL, id);
	typedef void (*set_fn_t)(id, SEL, id);
	IMP orig_fn = __atomic_load_n(&g_orig_basic_fetch_layout, __ATOMIC_ACQUIRE);
	IMP orig_set = __atomic_load_n(&g_orig_basic_set_desc, __ATOMIC_ACQUIRE);

	if (g_v29_poster_fix && g_is_posterboard && self != nil && orig_set != NULL) {
		SEL s_get = sel_registerName("posterDescriptorsByExtensionBundleIdentifier");
		if (rw_poster_responds(self, s_get)) {
			void *pool = objc_autoreleasePoolPush();
			id cur = ((id (*)(id, SEL))objc_msgSend)(self, s_get);
			if (cur != nil) {
				id filtered = rw_poster_filter_descriptors_dict(cur);
				if (filtered != nil && filtered != cur) {
					((set_fn_t)orig_set)(self,
					    sel_registerName("setPosterDescriptorsByExtensionBundleIdentifier:"),
					    filtered);
				}
			}
			objc_autoreleasePoolPop(pool);
		}
	}
	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, completion);
	}
}

static id
rw_pbf_gallery_init(id self, SEL _cmd, id cache_url, id layout_provider, id assertion_provider)
{
	typedef id (*fn_t)(id, SEL, id, id, id);
	IMP orig_fn = __atomic_load_n(&g_orig_gallery_init, __ATOMIC_ACQUIRE);
	id chosen = layout_provider;
	id created_basic = nil;
	id res;

	if (orig_fn == NULL) {
		return nil;
	}
	if (rw_poster_should_use_basic_gallery(
	    g_v29_poster_fix, g_is_posterboard,
	    rw_poster_mach_service_available(RW_POSTER_FACE_SUGGESTIONS_SVC))) {
		Class proactive_cls = objc_getClass("PBFProactivePosterGalleryLayoutProvider");
		Class basic_cls = objc_getClass("PBFBasicPosterGalleryLayoutProvider");
		bool is_proactive = (layout_provider == nil) ||
		    (proactive_cls != Nil &&
		     ((BOOL (*)(id, SEL, Class))objc_msgSend)(layout_provider, sel_registerName("isKindOfClass:"), proactive_cls) != NO);
		rw_poster_purge_stale_gallery_cache_once(cache_url);
		if (is_proactive && basic_cls != Nil) {
			id allocd = ((id (*)(id, SEL))objc_msgSend)((id)basic_cls, sel_registerName("alloc"));
			created_basic = allocd != nil
			    ? ((id (*)(id, SEL))objc_msgSend)(allocd, sel_registerName("init"))
			    : nil;
			if (created_basic != nil) {
				chosen = created_basic;
				if (g_poster_verbose && __sync_bool_compare_and_swap(&g_log_gallery, 0, 1)) {
					rw_poster_say("[redwood-poster26] 3A-1: PBFBasicPosterGalleryLayoutProvider active (%s absent)\n",
					    RW_POSTER_FACE_SUGGESTIONS_SVC);
				}
			}
		}
	}
	res = ((fn_t)orig_fn)(self, _cmd, cache_url, chosen, assertion_provider);
	if (created_basic != nil) {
		((void (*)(id, SEL))objc_msgSend)(created_basic, sel_registerName("release"));
	}
	return res;
}

/* ---- 3. Track 3A-2: Pure Metal/CA procedural default LockScreen wallpaper ---- */

static id
rw_poster_lookup_template_path(id coord_provider, CFStringRef provider_id, CFStringRef desc_id)
{
	id err = nil;
	id ext_coord, desc_coord;

	if (coord_provider == nil || provider_id == NULL || desc_id == NULL) {
		return nil;
	}
	if (!rw_poster_responds(coord_provider,
	    sel_registerName("pbf_posterExtensionStoreCoordinatorForProviderIdentifier:error:"))) {
		return nil;
	}
	ext_coord = ((id (*)(id, SEL, id, id *))objc_msgSend)(
	    coord_provider,
	    sel_registerName("pbf_posterExtensionStoreCoordinatorForProviderIdentifier:error:"),
	    (id)provider_id, &err);
	if (ext_coord == nil) {
		return nil;
	}
	if (rw_poster_responds(ext_coord, sel_registerName("staticDescriptorStoreCoordinatorForIdentifier:"))) {
		desc_coord = ((id (*)(id, SEL, id))objc_msgSend)(
		    ext_coord, sel_registerName("staticDescriptorStoreCoordinatorForIdentifier:"), (id)desc_id);
		if (desc_coord != nil &&
		    rw_poster_responds(desc_coord, sel_registerName("hasKnownVersions")) &&
		    ((BOOL (*)(id, SEL))objc_msgSend)(desc_coord, sel_registerName("hasKnownVersions")) != NO &&
		    rw_poster_responds(desc_coord, sel_registerName("pathOfLatestVersion"))) {
			id p = ((id (*)(id, SEL))objc_msgSend)(desc_coord, sel_registerName("pathOfLatestVersion"));
			if (p != nil) {
				return p;
			}
		}
	}
	if (rw_poster_responds(ext_coord, sel_registerName("dynamicDescriptorStoreCoordinatorForIdentifier:"))) {
		desc_coord = ((id (*)(id, SEL, id))objc_msgSend)(
		    ext_coord, sel_registerName("dynamicDescriptorStoreCoordinatorForIdentifier:"), (id)desc_id);
		if (desc_coord != nil &&
		    rw_poster_responds(desc_coord, sel_registerName("hasKnownVersions")) &&
		    ((BOOL (*)(id, SEL))objc_msgSend)(desc_coord, sel_registerName("hasKnownVersions")) != NO &&
		    rw_poster_responds(desc_coord, sel_registerName("pathOfLatestVersion"))) {
			return ((id (*)(id, SEL))objc_msgSend)(desc_coord, sel_registerName("pathOfLatestVersion"));
		}
	}
	return nil;
}

static id
rw_pbf_initial_posters(id self, SEL _cmd, id coord_provider, id role)
{
	typedef id (*fn_t)(id, SEL, id, id);
	IMP orig_fn = __atomic_load_n(&g_orig_initial_posters, __ATOMIC_ACQUIRE);
	char role_buf[64];

	if (g_v29_poster_fix && g_is_posterboard &&
	    rw_poster_nsstr_cstr(role, role_buf, sizeof(role_buf)) &&
	    rw_poster_is_lockscreen_role(role_buf)) {
		static const char *const k_providers[2] = {
			RW_POSTER_DEFAULT_PROVIDER_1,
			RW_POSTER_DEFAULT_PROVIDER_2,
		};
		static const char *const k_descs[2] = {
			RW_POSTER_DEFAULT_DESC_1,
			RW_POSTER_DEFAULT_DESC_2,
		};
		for (int i = 0; i < 2; i++) {
			CFStringRef pid_cf = CFStringCreateWithCString(kCFAllocatorDefault, k_providers[i], kCFStringEncodingUTF8);
			CFStringRef did_cf = CFStringCreateWithCString(kCFAllocatorDefault, k_descs[i], kCFStringEncodingUTF8);
			id tpath = (pid_cf != NULL && did_cf != NULL)
			    ? rw_poster_lookup_template_path(coord_provider, pid_cf, did_cf)
			    : nil;
			if (pid_cf != NULL) {
				CFRelease(pid_cf);
			}
			if (did_cf != NULL) {
				CFRelease(did_cf);
			}
			if (tpath != nil) {
				Class dict_cls = objc_getClass("NSDictionary");
				Class arr_cls = objc_getClass("NSArray");
				id uinfo = dict_cls != Nil ? ((id (*)(id, SEL))objc_msgSend)((id)dict_cls, sel_registerName("dictionary")) : nil;
				id cfg = ((id (*)(id, SEL, id, id, id))objc_msgSend)(
				    self,
				    sel_registerName("incomingPosterConfigurationForRole:templatePath:userInfo:"),
				    role, tpath, uinfo);
				if (cfg != nil && arr_cls != Nil) {
					id arr = ((id (*)(id, SEL, id))objc_msgSend)((id)arr_cls, sel_registerName("arrayWithObject:"), cfg);
					if (arr != nil) {
						if (__sync_bool_compare_and_swap(&g_log_initial, 0, 1)) {
							rw_poster_say("[redwood-poster26] 3A-2: default LockScreen -> %s:%s\n",
							    k_providers[i], k_descs[i]);
						}
						return arr;
					}
				}
			}
		}
	}
	return orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd, coord_provider, role) : nil;
}

static bool
rw_poster_switcher_is_single_7565(id sw)
{
	id configs = nil;
	id active = nil;
	size_t cnt = 0;
	char prov_buf[128];
	char desc_buf[64];

	if (sw == nil) {
		return false;
	}
	if (rw_poster_responds(sw, sel_registerName("configurations"))) {
		configs = ((id (*)(id, SEL))objc_msgSend)(sw, sel_registerName("configurations"));
	}
	if (configs != nil && rw_poster_responds(configs, sel_registerName("count"))) {
		cnt = (size_t)((unsigned long (*)(id, SEL))objc_msgSend)(configs, sel_registerName("count"));
	}
	if (cnt != 1u) {
		return false;
	}
	if (rw_poster_responds(sw, sel_registerName("activeConfiguration"))) {
		active = ((id (*)(id, SEL))objc_msgSend)(sw, sel_registerName("activeConfiguration"));
	}
	if (active == nil && rw_poster_responds(sw, sel_registerName("selectedConfiguration"))) {
		active = ((id (*)(id, SEL))objc_msgSend)(sw, sel_registerName("selectedConfiguration"));
	}
	if (active == nil) {
		return false;
	}
	prov_buf[0] = '\0';
	desc_buf[0] = '\0';
	if (rw_poster_responds(active, sel_registerName("_path"))) {
		id path = ((id (*)(id, SEL))objc_msgSend)(active, sel_registerName("_path"));
		if (path != nil && rw_poster_responds(path, sel_registerName("serverIdentity"))) {
			id ident = ((id (*)(id, SEL))objc_msgSend)(path, sel_registerName("serverIdentity"));
			if (ident != nil) {
				if (rw_poster_responds(ident, sel_registerName("provider"))) {
					(void)rw_poster_nsstr_cstr(
					    ((id (*)(id, SEL))objc_msgSend)(ident, sel_registerName("provider")),
					    prov_buf, sizeof(prov_buf));
				}
				if (rw_poster_responds(ident, sel_registerName("descriptorIdentifier"))) {
					(void)rw_poster_nsstr_cstr(
					    ((id (*)(id, SEL))objc_msgSend)(ident, sel_registerName("descriptorIdentifier")),
					    desc_buf, sizeof(desc_buf));
				}
			}
		}
	}
	if (desc_buf[0] == '\0' && rw_poster_responds(active, sel_registerName("descriptorIdentifier"))) {
		(void)rw_poster_nsstr_cstr(
		    ((id (*)(id, SEL))objc_msgSend)(active, sel_registerName("descriptorIdentifier")),
		    desc_buf, sizeof(desc_buf));
	}
	return rw_poster_should_upgrade_persisted_7565(
	    g_v29_poster_fix, g_is_posterboard, cnt,
	    prov_buf[0] ? prov_buf : NULL, desc_buf[0] ? desc_buf : NULL);
}

static id
rw_pbf_switcher_cfg(id self, SEL _cmd)
{
	typedef id (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_switcher_cfg, __ATOMIC_ACQUIRE);
	id sw = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : nil;

	if (g_v29_poster_fix && g_is_posterboard && sw != nil &&
	    !__atomic_load_n(&g_persisted_checked, __ATOMIC_ACQUIRE)) {
		if (!rw_poster_switcher_is_single_7565(sw)) {
			__atomic_store_n(&g_persisted_checked, 1, __ATOMIC_RELEASE);
		} else if (__sync_bool_compare_and_swap(&g_persisted_checked, 0, 1)) {
			id ds_ref = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("retain"));
			if (ds_ref != nil && orig_fn != NULL) {
				dispatch_after(
				    dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3ULL * NSEC_PER_SEC)),
				    dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
					void *pool = objc_autoreleasePoolPush();
					id cur_sw = ((fn_t)orig_fn)(ds_ref, sel_registerName("switcherConfiguration"));
					if (rw_poster_switcher_is_single_7565(cur_sw)) {
						bool ready =
						    (rw_poster_lookup_template_path(ds_ref, CFSTR(RW_POSTER_DEFAULT_PROVIDER_1), CFSTR(RW_POSTER_DEFAULT_DESC_1)) != nil) ||
						    (rw_poster_lookup_template_path(ds_ref, CFSTR(RW_POSTER_DEFAULT_PROVIDER_2), CFSTR(RW_POSTER_DEFAULT_DESC_2)) != nil);
						if (ready && rw_poster_responds(ds_ref, sel_registerName("resetRole:error:"))) {
							id err = nil;
							BOOL ok = ((BOOL (*)(id, SEL, id, id *))objc_msgSend)(
							    ds_ref, sel_registerName("resetRole:error:"),
							    (id)CFSTR(RW_POSTER_ROLE_LOCKSCREEN), &err);
							rw_poster_say("[redwood-poster26] 3A-2: upgraded persisted CollectionsPoster:7565 via resetRole ok=%d\n",
							    ok ? 1 : 0);
						}
					}
					((void (*)(id, SEL))objc_msgSend)(ds_ref, sel_registerName("release"));
					objc_autoreleasePoolPop(pool);
				});
			}
		}
	}
	return sw;
}

static id
rw_poster_xpc_init_mach(id self, SEL _cmd, id service_name, unsigned long options)
{
	typedef id (*fn_t)(id, SEL, id, unsigned long);
	IMP orig_fn = __atomic_load_n(&g_orig_xpc_init_mach, __ATOMIC_ACQUIRE);
	char svc_buf[128];

	if (g_v29_poster_fix && g_is_posterboard &&
	    rw_poster_nsstr_cstr(service_name, svc_buf, sizeof(svc_buf)) &&
	    rw_poster_is_blocked_face_xpc_service(
	        g_v29_poster_fix, g_is_posterboard,
	        rw_poster_mach_service_available(RW_POSTER_FACE_SUGGESTIONS_SVC),
	        svc_buf)) {
		Class listener_cls = objc_getClass("NSXPCListener");
		SEL s_anon = sel_registerName("anonymousListener");
		SEL s_ep = sel_registerName("endpoint");
		SEL s_init_ep = sel_registerName("initWithListenerEndpoint:");
		SEL s_inv = sel_registerName("invalidate");

		if (listener_cls != Nil &&
		    rw_poster_responds((id)listener_cls, s_anon) &&
		    rw_poster_responds(self, s_init_ep)) {
			void *pool = objc_autoreleasePoolPush();
			id listener = ((id (*)(id, SEL))objc_msgSend)((id)listener_cls, s_anon);
			id ep = (listener != nil && rw_poster_responds(listener, s_ep))
			    ? ((id (*)(id, SEL))objc_msgSend)(listener, s_ep)
			    : nil;
			if (ep != nil) {
				id conn = ((id (*)(id, SEL, id))objc_msgSend)(self, s_init_ep, ep);
				if (rw_poster_responds(listener, s_inv)) {
					((void (*)(id, SEL))objc_msgSend)(listener, s_inv);
				}
				if (conn != nil && rw_poster_responds(conn, s_inv)) {
					((void (*)(id, SEL))objc_msgSend)(conn, s_inv);
				}
				uint32_t prior = __atomic_fetch_add(&g_face_xpc_blocked, 1u, __ATOMIC_RELAXED);
				if (rw_poster_should_log_routine(prior, g_poster_verbose)) {
					rw_poster_say("[redwood-poster26] 3A-1: short-circuited %s XPC lookup (daemon absent)\n",
					    svc_buf);
				}
				objc_autoreleasePoolPop(pool);
				return conn;
			}
			if (listener != nil && rw_poster_responds(listener, s_inv)) {
				((void (*)(id, SEL))objc_msgSend)(listener, s_inv);
			}
			objc_autoreleasePoolPop(pool);
		}
	}
	return orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd, service_name, options) : nil;
}

static void
rw_try_patch_all(void)
{
	int pui_hooked = 0;
	int pbf_hooked = 0;

	os_unfair_lock_lock(&g_poster_lock);
	if (!g_pui_patched) {
		Class fmt = objc_getClass("PUIImageOnDiskFormat");
		if (fmt != Nil) {
			Method m_png = class_getClassMethod(fmt, sel_registerName("png"));
			Method m_def = class_getClassMethod(fmt, sel_registerName("defaultATX"));
			Method m_atx = class_getClassMethod(fmt, sel_registerName("atxWithBlockSize:twiddling:"));
			if (m_png != NULL) {
				if (m_def != NULL) {
					method_setImplementation(m_def, (IMP)rw_poster_png_format);
					pui_hooked++;
				}
				if (m_atx != NULL) {
					method_setImplementation(m_atx, (IMP)rw_poster_png_format_sized);
					pui_hooked++;
				}
				g_pui_patched = true;
			}
		}
	}
	if (g_is_posterboard && g_v29_poster_fix) {
		if (!g_pbf_gallery_patched) {
			Class c = objc_getClass("PBFGalleryController");
			Method m = c != Nil ? class_getInstanceMethod(c,
			    sel_registerName("initWithGalleryCacheURL:galleryLayoutProvider:runtimeAssertionProvider:")) : NULL;
			if (m != NULL) {
				IMP cur = method_getImplementation(m);
				if (cur != (IMP)rw_pbf_gallery_init) {
					__atomic_store_n(&g_orig_gallery_init, cur, __ATOMIC_RELEASE);
					method_setImplementation(m, (IMP)rw_pbf_gallery_init);
				}
				g_pbf_gallery_patched = true;
				pbf_hooked++;
			}
		}
		if (!g_pbf_basic_patched) {
			Class c = objc_getClass("PBFBasicPosterGalleryLayoutProvider");
			if (c != Nil) {
				Method m1 = class_getInstanceMethod(c, sel_registerName("handlePosterDescriptorsDidChange:withCompletion:"));
				Method m2 = class_getInstanceMethod(c, sel_registerName("setPosterDescriptorsByExtensionBundleIdentifier:"));
				Method m3 = class_getInstanceMethod(c, sel_registerName("fetchGalleryLayoutWithCompletion:"));
				int ok = 0;
				if (m1 != NULL) {
					IMP cur = method_getImplementation(m1);
					if (cur != (IMP)rw_pbf_basic_handle_desc) {
						__atomic_store_n(&g_orig_basic_handle_desc, cur, __ATOMIC_RELEASE);
						method_setImplementation(m1, (IMP)rw_pbf_basic_handle_desc);
					}
					ok++;
				}
				if (m2 != NULL) {
					IMP cur = method_getImplementation(m2);
					if (cur != (IMP)rw_pbf_basic_set_desc) {
						__atomic_store_n(&g_orig_basic_set_desc, cur, __ATOMIC_RELEASE);
						method_setImplementation(m2, (IMP)rw_pbf_basic_set_desc);
					}
					ok++;
				}
				if (m3 != NULL) {
					IMP cur = method_getImplementation(m3);
					if (cur != (IMP)rw_pbf_basic_fetch_layout) {
						__atomic_store_n(&g_orig_basic_fetch_layout, cur, __ATOMIC_RELEASE);
						method_setImplementation(m3, (IMP)rw_pbf_basic_fetch_layout);
					}
					ok++;
				}
				if (ok > 0) {
					g_pbf_basic_patched = true;
					pbf_hooked++;
				}
			}
		}
		if (!g_pbf_initial_patched) {
			Class c = objc_getClass("PBFInitialPosterHelper");
			Method m = c != Nil ? class_getClassMethod(c,
			    sel_registerName("initialPosterConfigurationsWithModelCoordinatorProvider:role:")) : NULL;
			if (m != NULL) {
				IMP cur = method_getImplementation(m);
				if (cur != (IMP)rw_pbf_initial_posters) {
					__atomic_store_n(&g_orig_initial_posters, cur, __ATOMIC_RELEASE);
					method_setImplementation(m, (IMP)rw_pbf_initial_posters);
				}
				g_pbf_initial_patched = true;
				pbf_hooked++;
			}
		}
		if (!g_pbf_store_patched) {
			Class c = objc_getClass("PBFPosterExtensionDataStore");
			Method m = c != Nil ? class_getInstanceMethod(c, sel_registerName("switcherConfiguration")) : NULL;
			if (m != NULL) {
				IMP cur = method_getImplementation(m);
				if (cur != (IMP)rw_pbf_switcher_cfg) {
					__atomic_store_n(&g_orig_switcher_cfg, cur, __ATOMIC_RELEASE);
					method_setImplementation(m, (IMP)rw_pbf_switcher_cfg);
				}
				g_pbf_store_patched = true;
				pbf_hooked++;
			}
		}
		if (!g_xpc_face_patched) {
			Class c = objc_getClass("NSXPCConnection");
			Method m = c != Nil ? class_getInstanceMethod(c, sel_registerName("initWithMachServiceName:options:")) : NULL;
			if (m != NULL) {
				IMP cur = method_getImplementation(m);
				if (cur != (IMP)rw_poster_xpc_init_mach) {
					__atomic_store_n(&g_orig_xpc_init_mach, cur, __ATOMIC_RELEASE);
					method_setImplementation(m, (IMP)rw_poster_xpc_init_mach);
				}
				g_xpc_face_patched = true;
			}
		}
	}
	if (rw_poster_all_hooks_done_w21(g_is_posterboard, g_v29_poster_fix,
	    g_pui_patched, g_pbf_gallery_patched, g_pbf_basic_patched,
	    g_pbf_initial_patched, g_pbf_store_patched, g_xpc_face_patched)) {
		__atomic_store_n(&g_all_hooks_done, 1, __ATOMIC_RELEASE);
	}
	os_unfair_lock_unlock(&g_poster_lock);

	if (pui_hooked > 0 && g_poster_verbose) {
		const char *prog = getprogname();
		fprintf(stderr, "redwood-poster26: %s redirected PUIImageOnDiskFormat ATX -> PNG (%d hooks)\n",
		    prog ? prog : "?", pui_hooked);
	}
	if (pbf_hooked > 0) {
		rw_poster_say("[redwood-poster26] PosterBoard v30 hooks installed (%d/4: gallery+whitelist+initial+persisted)\n",
		    pbf_hooked);
	}
}

static void
rw_poster_add_image_cb(const struct mach_header *header, intptr_t slide)
{
	const struct mach_header_64 *hdr64;
	const uint8_t *cmds_base;
	uint32_t cmds_size, off = 0u, i;
	const char *name = NULL;
	const char *base = NULL;

	(void)slide;
	if (__atomic_load_n(&g_in_add_image_register, __ATOMIC_ACQUIRE) != 0 ||
	    __atomic_load_n(&g_all_hooks_done, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	if (header == NULL || header->magic != MH_MAGIC_64) {
		return;
	}
	hdr64 = (const struct mach_header_64 *)header;
	if (!rw_poster_macho_header_valid(hdr64->magic, hdr64->ncmds, hdr64->sizeofcmds)) {
		return;
	}
	cmds_base = (const uint8_t *)(hdr64 + 1);
	cmds_size = hdr64->sizeofcmds;
	for (i = 0u; i < hdr64->ncmds && off <= cmds_size; i++) {
		const struct load_command *cmd;
		if (cmds_size - off < sizeof(struct load_command)) {
			break;
		}
		cmd = (const struct load_command *)(cmds_base + off);
		if (cmd->cmdsize < sizeof(struct load_command) || cmd->cmdsize > cmds_size - off) {
			break;
		}
		if (cmd->cmd == LC_ID_DYLIB && cmd->cmdsize >= sizeof(struct dylib_command)) {
			uint32_t noff = ((const struct dylib_command *)cmd)->dylib.name.offset;
			if (rw_poster_dylib_name_offset_valid(noff, cmd->cmdsize)) {
				const char *cand = (const char *)cmd + noff;
				size_t avail = (size_t)(cmd->cmdsize - noff);
				if (memchr(cand, '\0', avail) != NULL) {
					name = cand;
				}
			}
			break;
		}
		off += cmd->cmdsize;
	}
	if (name != NULL) {
		base = strrchr(name, '/');
		base = base != NULL ? base + 1 : name;
	}
	if (rw_poster_image_wants_probe(false, false, hdr64->filetype, base != NULL, base)) {
		rw_try_patch_all();
	}
}

__attribute__((constructor)) static void
rw_poster26_init(void)
{
	const char *prog = getprogname();

	g_is_posterboard = rw_poster_is_posterboard_process(prog);
	g_v29_poster_fix = rw_poster_fix_enabled(getenv("RW_V29_POSTER_FIX"));
	g_poster_verbose = rw_poster_verbose_enabled(getenv("RW_POSTER_VERBOSE"));
	g_face_force_probe = rw_poster_face_force_probe_enabled(getenv("RW_POSTER_FACE_FORCE_PROBE"));
	rw_try_patch_all();
	if (__atomic_load_n(&g_all_hooks_done, __ATOMIC_ACQUIRE) == 0) {
		__atomic_store_n(&g_in_add_image_register, 1, __ATOMIC_RELEASE);
		_dyld_register_func_for_add_image(rw_poster_add_image_cb);
		__atomic_store_n(&g_in_add_image_register, 0, __ATOMIC_RELEASE);
		if (__atomic_load_n(&g_all_hooks_done, __ATOMIC_ACQUIRE) == 0) {
			rw_try_patch_all();
		}
	}
}

#endif /* !RW_POSTER_HOST_TEST */
