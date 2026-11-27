/*
 * libredwood26_poster.dylib (Trial-116 Step 2 companion):
 *   PosterUIFoundation writes dynamic lock-screen poster snapshots as ATX (Apple GPU
 *   ASTC block-compressed format via +[PUIImageOnDiskFormat defaultATX] and
 *   +atxWithBlockSize:twiddling:). On non-Apple Adreno/Turnip GPUs, QuartzCore's
 *   block-compressed snapshot fails with 0-byte memory entry ("CompressedImage port
 *   is MACH_PORT_NULL!"), causing backboardd to drop the entire wallpaper commit
 *   (black screen when switching/previewing dynamic lock-screen posters).
 *
 *   Adopted from upstream iola1999/hackios-xnu-userland (inject_posterboard.c):
 *   redirect both ATX class factories to +[PUIImageOnDiskFormat png]; readers detect
 *   format by magic bytes rather than filename. Installed lazily via dyld add-image
 *   callback so it works whether PosterUIFoundation is linked eagerly or dlopen'd.
 */
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static os_unfair_lock g_poster_lock = OS_UNFAIR_LOCK_INIT;
static bool g_pui_patched = false;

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

static void
rw_try_patch_pui(void)
{
	os_unfair_lock_lock(&g_poster_lock);
	if (g_pui_patched) {
		os_unfair_lock_unlock(&g_poster_lock);
		return;
	}
	Class fmt = objc_getClass("PUIImageOnDiskFormat");
	if (fmt == Nil) {
		os_unfair_lock_unlock(&g_poster_lock);
		return;
	}
	Method m_png = class_getClassMethod(fmt, sel_registerName("png"));
	Method m_def = class_getClassMethod(fmt, sel_registerName("defaultATX"));
	Method m_atx = class_getClassMethod(fmt, sel_registerName("atxWithBlockSize:twiddling:"));
	if (m_png == NULL) {
		os_unfair_lock_unlock(&g_poster_lock);
		return;
	}
	int hooked = 0;
	if (m_def != NULL) {
		method_setImplementation(m_def, (IMP)rw_poster_png_format);
		hooked++;
	}
	if (m_atx != NULL) {
		method_setImplementation(m_atx, (IMP)rw_poster_png_format_sized);
		hooked++;
	}
	g_pui_patched = true;
	os_unfair_lock_unlock(&g_poster_lock);

	if (hooked > 0) {
		const char *prog = getprogname();
		fprintf(stderr, "redwood-poster26: %s redirected PUIImageOnDiskFormat ATX -> PNG (%d hooks)\n",
		    prog ? prog : "?", hooked);
	}
}

static void
rw_poster_add_image_cb(const struct mach_header *header, intptr_t slide)
{
	(void)header;
	(void)slide;
	if (!g_pui_patched) {
		rw_try_patch_pui();
	}
}

__attribute__((constructor)) static void
rw_poster26_init(void)
{
	rw_try_patch_pui();
	if (!g_pui_patched) {
		_dyld_register_func_for_add_image(rw_poster_add_image_cb);
	}
}
