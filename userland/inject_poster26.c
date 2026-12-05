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

#ifndef RW_POSTER_HOST_TEST

#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);

static os_unfair_lock g_poster_lock = OS_UNFAIR_LOCK_INIT;
static bool g_pui_patched = false;
static bool g_pbf_gallery_patched = false;
static bool g_pbf_initial_patched = false;
static bool g_pbf_store_patched = false;
static bool g_is_posterboard = false;
static bool g_v29_poster_fix = true;
static volatile int g_log_gallery = 0;
static volatile int g_log_initial = 0;
static volatile int g_persisted_checked = 0;

static IMP g_orig_gallery_init = NULL;
static IMP g_orig_initial_posters = NULL;
static IMP g_orig_switcher_cfg = NULL;

static void rw_poster_say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void
rw_poster_say(const char *fmt, ...)
{
	char line[320];
	va_list ap;
	int n, fd;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n >= (int)sizeof(line)) {
		n = (int)sizeof(line) - 1;
	}
	(void)write(2, line, (size_t)n);
	fd = open("/dev/console", O_WRONLY | O_NOCTTY);
	if (fd >= 0) {
		(void)write(fd, line, (size_t)n);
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

static bool
rw_poster_mach_service_available(const char *svc_name)
{
	typedef kern_return_t (*bs_lookup_fn)(mach_port_t, const char *, mach_port_t *);
	static bs_lookup_fn fn_lookup = NULL;
	static volatile int resolved = 0;
	mach_port_t bp = MACH_PORT_NULL;
	mach_port_t sp = MACH_PORT_NULL;
	kern_return_t kr;
	bool ok = false;

	if (svc_name == NULL || svc_name[0] == '\0') {
		return false;
	}
	if (!__atomic_load_n(&resolved, __ATOMIC_ACQUIRE)) {
		__atomic_store_n(&fn_lookup, (bs_lookup_fn)dlsym(RTLD_DEFAULT, "bootstrap_look_up"), __ATOMIC_RELEASE);
		__atomic_store_n(&resolved, 1, __ATOMIC_RELEASE);
	}
	if (fn_lookup == NULL) {
		return false;
	}
	kr = task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &bp);
	if (kr != KERN_SUCCESS || bp == MACH_PORT_NULL) {
		return false;
	}
	kr = fn_lookup(bp, svc_name, &sp);
	if (kr == KERN_SUCCESS && sp != MACH_PORT_NULL) {
		ok = true;
		(void)mach_port_deallocate(mach_task_self(), sp);
	}
	(void)mach_port_deallocate(mach_task_self(), bp);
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

/* ---- 2. Track 3A-1: PBFGalleryController offline basic layout provider ---- */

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
		if (is_proactive && basic_cls != Nil) {
			id allocd = ((id (*)(id, SEL))objc_msgSend)((id)basic_cls, sel_registerName("alloc"));
			created_basic = ((id (*)(id, SEL))objc_msgSend)(allocd, sel_registerName("init"));
			if (created_basic != nil) {
				chosen = created_basic;
				if (__sync_bool_compare_and_swap(&g_log_gallery, 0, 1)) {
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
	return sw;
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
	}
	os_unfair_lock_unlock(&g_poster_lock);

	if (pui_hooked > 0) {
		const char *prog = getprogname();
		fprintf(stderr, "redwood-poster26: %s redirected PUIImageOnDiskFormat ATX -> PNG (%d hooks)\n",
		    prog ? prog : "?", pui_hooked);
	}
	if (pbf_hooked > 0) {
		rw_poster_say("[redwood-poster26] PosterBoard v29 hooks installed (%d/3: gallery+initial+persisted)\n",
		    pbf_hooked);
	}
}

static void
rw_poster_add_image_cb(const struct mach_header *header, intptr_t slide)
{
	(void)header;
	(void)slide;
	if (!g_pui_patched || (g_is_posterboard && g_v29_poster_fix &&
	    (!g_pbf_gallery_patched || !g_pbf_initial_patched || !g_pbf_store_patched))) {
		rw_try_patch_all();
	}
}

__attribute__((constructor)) static void
rw_poster26_init(void)
{
	const char *prog = getprogname();

	g_is_posterboard = rw_poster_is_posterboard_process(prog);
	g_v29_poster_fix = rw_poster_fix_enabled(getenv("RW_V29_POSTER_FIX"));
	rw_try_patch_all();
	if (!g_pui_patched || (g_is_posterboard && g_v29_poster_fix &&
	    (!g_pbf_gallery_patched || !g_pbf_initial_patched || !g_pbf_store_patched))) {
		_dyld_register_func_for_add_image(rw_poster_add_image_cb);
	}
}

#endif /* !RW_POSTER_HOST_TEST */
