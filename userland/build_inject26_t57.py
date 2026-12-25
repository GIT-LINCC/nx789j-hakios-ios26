#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
# Notice: Keep this header and license intact; if porting or re-implementing
# this module's design, please credit the upstream repository in your README.

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

SRC_C = Path("/mnt/l/hakios-artifacts/nx789j/stage2/trial-24-staging/inject26_t24.c")
OUT_C = Path("/tmp/inject26_t57.c")
OUT_DYLIB = Path("/tmp/libredwood26_t57.dylib")
STAGE_DIR = Path("/mnt/l/hakios-artifacts/nx789j/stage2/trial-57-staging")
IOMFB_DYLIB = Path("/root/hakios-nx789j/repo/userland/userland/obj/IOMobileFramebuffer.dylib")
SRC_INC = Path("/root/hakios-nx789j/repo/userland/userland/src")
IOS_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")


CAL_SECTION = r'''
/* ---- Flat Home Screen icons + Calendar transparency fix + in-memory cache (trial-46) ---- */

static struct {
	size_t (*img_w)(CGImageRef);
	size_t (*img_h)(CGImageRef);
	void *(*bmp_data)(CGContextRef);
	void (*ctx_draw_img)(CGContextRef, CGRect, CGImageRef);
	void (*ctx_set_rgb_fill)(CGContextRef, CGFloat, CGFloat, CGFloat, CGFloat);
	void (*ctx_fill_rect)(CGContextRef, CGRect);
	void (*ctx_clear_rect)(CGContextRef, CGRect);
	void (*ctx_add_path)(CGContextRef, CGPathRef);
	void (*ctx_clip)(CGContextRef);
	void (*ctx_save)(CGContextRef);
	void (*ctx_restore)(CGContextRef);
	CGPathRef (*path_rrect)(CGRect, CGFloat, CGFloat, const CGAffineTransform *);
	void (*path_rel)(CGPathRef);
} g_cal_cg;
static dispatch_once_t g_cal_cg_once;

static void
rw_init_cal_cg_api(void *ctx)
{
	(void)ctx;
	dispatch_once_f(&g_rw_cg_once, NULL, rw_init_cg_api);
	g_cal_cg.img_w = (size_t (*)(CGImageRef))dlsym(RTLD_DEFAULT, "CGImageGetWidth");
	g_cal_cg.img_h = (size_t (*)(CGImageRef))dlsym(RTLD_DEFAULT, "CGImageGetHeight");
	g_cal_cg.bmp_data = (void *(*)(CGContextRef))dlsym(RTLD_DEFAULT, "CGBitmapContextGetData");
	g_cal_cg.ctx_draw_img = (void (*)(CGContextRef, CGRect, CGImageRef))dlsym(RTLD_DEFAULT, "CGContextDrawImage");
	g_cal_cg.ctx_set_rgb_fill = (void (*)(CGContextRef, CGFloat, CGFloat, CGFloat, CGFloat))
	    dlsym(RTLD_DEFAULT, "CGContextSetRGBFillColor");
	g_cal_cg.ctx_fill_rect = (void (*)(CGContextRef, CGRect))dlsym(RTLD_DEFAULT, "CGContextFillRect");
	g_cal_cg.ctx_clear_rect = (void (*)(CGContextRef, CGRect))dlsym(RTLD_DEFAULT, "CGContextClearRect");
	g_cal_cg.ctx_add_path = (void (*)(CGContextRef, CGPathRef))dlsym(RTLD_DEFAULT, "CGContextAddPath");
	g_cal_cg.ctx_clip = (void (*)(CGContextRef))dlsym(RTLD_DEFAULT, "CGContextClip");
	g_cal_cg.ctx_save = (void (*)(CGContextRef))dlsym(RTLD_DEFAULT, "CGContextSaveGState");
	g_cal_cg.ctx_restore = (void (*)(CGContextRef))dlsym(RTLD_DEFAULT, "CGContextRestoreGState");
	g_cal_cg.path_rrect = (CGPathRef (*)(CGRect, CGFloat, CGFloat, const CGAffineTransform *))
	    dlsym(RTLD_DEFAULT, "CGPathCreateWithRoundedRect");
	g_cal_cg.path_rel = (void (*)(CGPathRef))dlsym(RTLD_DEFAULT, "CGPathRelease");
}

static uint64_t
rw_now_us(void)
{
	static mach_timebase_info_data_t tb;

	if (tb.denom == 0) {
		mach_timebase_info(&tb);
	}
	return (mach_absolute_time() * tb.numer) / (tb.denom * 1000ULL);
}

static os_unfair_lock g_cal_opaque_lock = OS_UNFAIR_LOCK_INIT;
static void *g_cal_opaque_ok[16];
static int g_cal_opaque_idx;

static bool
rw_cal_opaque_has(const void *p)
{
	bool found = false;

	if (p == NULL) {
		return false;
	}
	os_unfair_lock_lock(&g_cal_opaque_lock);
	for (int i = 0; i < 16; i++) {
		if (g_cal_opaque_ok[i] == p) {
			found = true;
			break;
		}
	}
	os_unfair_lock_unlock(&g_cal_opaque_lock);
	return found;
}

static void
rw_cal_opaque_add(void *p)
{
	if (p == NULL) {
		return;
	}
	os_unfair_lock_lock(&g_cal_opaque_lock);
	for (int i = 0; i < 16; i++) {
		if (g_cal_opaque_ok[i] == p) {
			os_unfair_lock_unlock(&g_cal_opaque_lock);
			return;
		}
	}
	g_cal_opaque_ok[g_cal_opaque_idx] = p;
	g_cal_opaque_idx = (g_cal_opaque_idx + 1) & 15;
	os_unfair_lock_unlock(&g_cal_opaque_lock);
}

static void
rw_cal_opaque_clear(void)
{
	os_unfair_lock_lock(&g_cal_opaque_lock);
	memset(g_cal_opaque_ok, 0, sizeof(g_cal_opaque_ok));
	g_cal_opaque_idx = 0;
	os_unfair_lock_unlock(&g_cal_opaque_lock);
}

static bool
rw_is_calendar_icon_view(id view)
{
	SEL s_resp = sel_registerName("respondsToSelector:");
	SEL s_icon = sel_registerName("icon");
	id icon;
	Class cal_cls;
	SEL s_bid, s_lid, s_utf8;

	if (view == nil || !((BOOL (*)(id, SEL, SEL))objc_msgSend)(view, s_resp, s_icon)) {
		return false;
	}
	icon = ((id (*)(id, SEL))objc_msgSend)(view, s_icon);
	if (icon == nil) {
		return false;
	}
	cal_cls = objc_getClass("SBHCalendarApplicationIcon");
	if (cal_cls != Nil && ((BOOL (*)(id, SEL, Class))objc_msgSend)(icon, sel_registerName("isKindOfClass:"), cal_cls)) {
		return true;
	}
	s_utf8 = sel_registerName("UTF8String");
	s_bid = sel_registerName("applicationBundleID");
	if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(icon, s_resp, s_bid)) {
		id bid = ((id (*)(id, SEL))objc_msgSend)(icon, s_bid);
		const char *s = bid != nil ? ((const char *(*)(id, SEL))objc_msgSend)(bid, s_utf8) : NULL;
		if (s != NULL && strcmp(s, "com.apple.mobilecal") == 0) {
			return true;
		}
	}
	s_lid = sel_registerName("leafIdentifier");
	if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(icon, s_resp, s_lid)) {
		id lid = ((id (*)(id, SEL))objc_msgSend)(icon, s_lid);
		const char *s = lid != nil ? ((const char *(*)(id, SEL))objc_msgSend)(lid, s_utf8) : NULL;
		if (s != NULL && strcmp(s, "com.apple.mobilecal") == 0) {
			return true;
		}
	}
	return false;
}

static id
rw_cal_make_opaque_if_transparent(id img, id view)
{
	SEL s_resp = sel_registerName("respondsToSelector:");
	SEL s_cg = sel_registerName("CGImage");
	CGImageRef cg;
	size_t w, h;
	CGColorSpaceRef cs = NULL;
	CGContextRef ctx;
	CGRect rect;
	const uint32_t *px;
	uint32_t a0, a1, a2, a3, a4;
	int trans_cnt, do_fix;
	static volatile int cal_log_cnt;
	static volatile int cal_null_cg_logged;
	static volatile int cal_null_api_logged;
	bool dark = false;
	SEL s_tc, s_uis, s_sc, s_or;
	CGFloat r;
	CGPathRef path;
	CGImageRef new_cg;
	double scale = 3.0;
	long orient = 0;
	Class uiimg_cls;
	id fixed;

	if (img == nil || view == nil ||
	    !((BOOL (*)(id, SEL, SEL))objc_msgSend)(img, s_resp, s_cg)) {
		return img;
	}
	if (rw_cal_opaque_has((const void *)img)) {
		return img;
	}
	cg = ((CGImageRef (*)(id, SEL))objc_msgSend)(img, s_cg);
	if (cg == NULL) {
		if (__sync_lock_test_and_set(&cal_null_cg_logged, 1) == 0) {
			say("redwood: cal icon img=%p has cg=NULL\n", img);
		}
		return img;
	}
	dispatch_once_f(&g_cal_cg_once, NULL, rw_init_cal_cg_api);
	if (g_rw_cg.bmp_create == NULL || g_rw_cg.bmp_image == NULL || g_rw_cg.ctx_release == NULL ||
	    g_rw_cg.img_release == NULL || g_cal_cg.img_w == NULL || g_cal_cg.img_h == NULL ||
	    g_cal_cg.bmp_data == NULL || g_cal_cg.ctx_draw_img == NULL ||
	    g_cal_cg.ctx_set_rgb_fill == NULL || g_cal_cg.ctx_fill_rect == NULL ||
	    g_cal_cg.ctx_clear_rect == NULL || g_cal_cg.ctx_add_path == NULL ||
	    g_cal_cg.ctx_clip == NULL || g_cal_cg.ctx_save == NULL || g_cal_cg.ctx_restore == NULL ||
	    g_cal_cg.path_rrect == NULL || g_cal_cg.path_rel == NULL) {
		if (__sync_lock_test_and_set(&cal_null_api_logged, 1) == 0) {
			say("redwood: cal cg api NULL! rw=(%p,%p,%p,%p) cal=(%p,%p,%p,%p,%p,%p,%p,%p,%p,%p,%p,%p,%p)\n",
			    g_rw_cg.bmp_create, g_rw_cg.bmp_image, g_rw_cg.ctx_release, g_rw_cg.img_release,
			    g_cal_cg.img_w, g_cal_cg.img_h, g_cal_cg.bmp_data, g_cal_cg.ctx_draw_img,
			    g_cal_cg.ctx_set_rgb_fill, g_cal_cg.ctx_fill_rect, g_cal_cg.ctx_clear_rect,
			    g_cal_cg.ctx_add_path, g_cal_cg.ctx_clip, g_cal_cg.ctx_save, g_cal_cg.ctx_restore,
			    g_cal_cg.path_rrect, g_cal_cg.path_rel);
		}
		return img;
	}
	w = g_cal_cg.img_w(cg);
	h = g_cal_cg.img_h(cg);
	if (w < 60 || h < 60 || w > 1024 || h > 1024) {
		return img;
	}
	if (g_rw_cg.cs_with_name != NULL && g_rw_cg.k_srgb != NULL && *g_rw_cg.k_srgb != NULL) {
		cs = g_rw_cg.cs_with_name(*g_rw_cg.k_srgb);
	}
	if (cs == NULL && g_rw_cg.cs_dev_rgb != NULL) {
		cs = g_rw_cg.cs_dev_rgb();
	}
	if (cs == NULL) {
		return img;
	}
	ctx = g_rw_cg.bmp_create(NULL, w, h, 8, w * 4, cs,
	    (uint32_t)kCGBitmapByteOrder32Host | (uint32_t)kCGImageAlphaPremultipliedFirst);
	if (g_rw_cg.cs_release != NULL) {
		g_rw_cg.cs_release(cs);
	}
	if (ctx == NULL) {
		return img;
	}
	rect = CGRectMake(0.0, 0.0, (CGFloat)w, (CGFloat)h);
	g_cal_cg.ctx_clear_rect(ctx, rect);
	g_cal_cg.ctx_draw_img(ctx, rect, cg);
	px = (const uint32_t *)g_cal_cg.bmp_data(ctx);
	if (px == NULL) {
		g_rw_cg.ctx_release(ctx);
		return img;
	}
	a0 = (px[(h / 8) * w + (w / 2)] >> 24) & 0xffu;
	a1 = (px[(h / 2) * w + (w / 6)] >> 24) & 0xffu;
	a2 = (px[(h / 2) * w + ((5 * w) / 6)] >> 24) & 0xffu;
	a3 = (px[((7 * h) / 8) * w + (w / 2)] >> 24) & 0xffu;
	a4 = (px[(h / 2) * w + (w / 2)] >> 24) & 0xffu;
	trans_cnt = (a0 < 200u) + (a1 < 200u) + (a2 < 200u) + (a3 < 200u);
	do_fix = (trans_cnt >= 2);
	if (__sync_fetch_and_add(&cal_log_cnt, 1) < 16) {
		say("redwood: cal icon %zux%zu a=(%u,%u,%u,%u,%u) fix=%d\n",
		    w, h, a0, a1, a2, a3, a4, do_fix);
	}
	if (!do_fix) {
		rw_cal_opaque_add((void *)img);
		g_rw_cg.ctx_release(ctx);
		return img;
	}

	s_tc = sel_registerName("traitCollection");
	if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(view, s_resp, s_tc)) {
		id tc = ((id (*)(id, SEL))objc_msgSend)(view, s_tc);
		s_uis = sel_registerName("userInterfaceStyle");
		if (tc != nil && ((BOOL (*)(id, SEL, SEL))objc_msgSend)(tc, s_resp, s_uis)) {
			long style = ((long (*)(id, SEL))objc_msgSend)(tc, s_uis);
			dark = (style == 2);
		}
	}

	g_cal_cg.ctx_clear_rect(ctx, rect);
	g_cal_cg.ctx_save(ctx);
	r = (CGFloat)w * 0.2237;
	path = g_cal_cg.path_rrect(rect, r, r, NULL);
	if (path != NULL) {
		g_cal_cg.ctx_add_path(ctx, path);
		g_cal_cg.ctx_clip(ctx);
		g_cal_cg.path_rel(path);
	}
	if (dark) {
		g_cal_cg.ctx_set_rgb_fill(ctx, 0.11, 0.11, 0.12, 1.0);
	} else {
		g_cal_cg.ctx_set_rgb_fill(ctx, 0.985, 0.985, 0.992, 1.0);
	}
	g_cal_cg.ctx_fill_rect(ctx, rect);
	g_cal_cg.ctx_draw_img(ctx, rect, cg);
	g_cal_cg.ctx_restore(ctx);

	new_cg = g_rw_cg.bmp_image(ctx);
	g_rw_cg.ctx_release(ctx);
	if (new_cg == NULL) {
		return img;
	}
	s_sc = sel_registerName("scale");
	if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(img, s_resp, s_sc)) {
		double sc = ((double (*)(id, SEL))objc_msgSend)(img, s_sc);
		if (sc > 0.0 && sc <= 8.0) {
			scale = sc;
		}
	}
	s_or = sel_registerName("imageOrientation");
	if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(img, s_resp, s_or)) {
		orient = ((long (*)(id, SEL))objc_msgSend)(img, s_or);
	}
	uiimg_cls = objc_getClass("UIImage");
	fixed = uiimg_cls != Nil ? ((id (*)(Class, SEL, CGImageRef, double, long))objc_msgSend)(
	    uiimg_cls, sel_registerName("imageWithCGImage:scale:orientation:"), new_cg, scale, orient) : nil;
	g_rw_cg.img_release(new_cg);
	if (fixed != nil) {
		rw_cal_opaque_add((void *)fixed);
		return fixed;
	}
	return img;
}

/* ---- 512-entry in-memory flat UIImage* cache in SpringBoard (trial-46) ---- */

#define RW_ICON_CACHE_CAP 512

typedef struct {
	CGSize size;
	CGFloat scale;
	CGFloat continuousCornerRadius;
} rw_icon_image_info_t;

struct rw_icon_cache_key {
	char ident[128];
	int32_t w10;
	int32_t h10;
	int32_t scale10;
	int32_t radius10;
	uint64_t options;
	int64_t ui_style;
	uint64_t app_hash;
	int64_t app_type;
	int32_t cal_day;
	int32_t reserved;
};

struct rw_icon_cache_ent {
	int used;
	uint64_t hash;
	uint64_t stamp;
	struct rw_icon_cache_key key;
	id img;
};

static os_unfair_lock g_icon_cache_lock = OS_UNFAIR_LOCK_INIT;
static struct rw_icon_cache_ent g_icon_cache[RW_ICON_CACHE_CAP];
static uint64_t g_icon_cache_clock;
static int g_icon_cache_count;
static volatile int g_ic_hits;
static volatile int g_ic_misses;
static volatile int g_ic_cal_hits;
static volatile int g_ic_clock_hits;
static volatile int g_ic_stats_logs;

static uint64_t
rw_fnv1a64(const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	uint64_t h = 14695981039346656037ULL;

	for (size_t i = 0; i < len; i++) {
		h ^= (uint64_t)p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static const char *
rw_icon_extract_ident(id icon)
{
	SEL s_resp = sel_registerName("respondsToSelector:");
	SEL s_utf8 = sel_registerName("UTF8String");
	SEL s_lid = sel_registerName("leafIdentifier");
	SEL s_bid = sel_registerName("applicationBundleID");

	if (icon == nil) {
		return NULL;
	}
	if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(icon, s_resp, s_lid)) {
		id lid = ((id (*)(id, SEL))objc_msgSend)(icon, s_lid);
		if (lid != nil && ((BOOL (*)(id, SEL, SEL))objc_msgSend)(lid, s_resp, s_utf8)) {
			const char *s = ((const char *(*)(id, SEL))objc_msgSend)(lid, s_utf8);
			if (s != NULL && s[0] != '\0') {
				return s;
			}
		}
	}
	if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(icon, s_resp, s_bid)) {
		id bid = ((id (*)(id, SEL))objc_msgSend)(icon, s_bid);
		if (bid != nil && ((BOOL (*)(id, SEL, SEL))objc_msgSend)(bid, s_resp, s_utf8)) {
			const char *s = ((const char *(*)(id, SEL))objc_msgSend)(bid, s_utf8);
			if (s != NULL && s[0] != '\0') {
				return s;
			}
		}
	}
	return NULL;
}

static bool
rw_icon_bool_prop(id obj, const char *sel_name)
{
	SEL s_resp = sel_registerName("respondsToSelector:");
	SEL s = sel_registerName(sel_name);

	if (obj != nil && ((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, s_resp, s)) {
		return ((BOOL (*)(id, SEL))objc_msgSend)(obj, s) != NO;
	}
	return false;
}

static int
rw_icon_cache_build_key(id view, struct rw_icon_cache_key *out, id *out_appearance)
{
	SEL s_resp = sel_registerName("respondsToSelector:");
	SEL s_icon_for_img = sel_registerName("iconForImage");
	SEL s_icon = sel_registerName("icon");
	SEL s_info = sel_registerName("iconImageInfo");
	SEL s_opts = sel_registerName("iconImageOptions");
	SEL s_eff_tc = sel_registerName("effectiveTraitCollection");
	SEL s_sbh_app = sel_registerName("sbh_iconImageAppearance");
	SEL s_eff_app = sel_registerName("effectiveIconImageAppearance");
	SEL s_uis = sel_registerName("userInterfaceStyle");
	SEL s_hash = sel_registerName("hash");
	SEL s_atype = sel_registerName("appearanceType");
	Class folder_view_cls;
	id icon = nil;
	const char *ident;
	size_t ident_len;
	rw_icon_image_info_t info;
	id tc = nil;
	id appearance = nil;

	if (out_appearance != NULL) {
		*out_appearance = nil;
	}
	if (view == nil || out == NULL) {
		return 0;
	}
	folder_view_cls = objc_getClass("SBFolderIconImageView");
	if (folder_view_cls != Nil &&
	    ((BOOL (*)(id, SEL, Class))objc_msgSend)(view, sel_registerName("isKindOfClass:"), folder_view_cls)) {
		return 0;
	}
	if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(view, s_resp, s_icon_for_img)) {
		icon = ((id (*)(id, SEL))objc_msgSend)(view, s_icon_for_img);
	}
	if (icon == nil && ((BOOL (*)(id, SEL, SEL))objc_msgSend)(view, s_resp, s_icon)) {
		icon = ((id (*)(id, SEL))objc_msgSend)(view, s_icon);
	}
	if (icon == nil) {
		return 0;
	}
	if (rw_icon_bool_prop(icon, "isFolderIcon") ||
	    rw_icon_bool_prop(icon, "isWidgetIcon") ||
	    rw_icon_bool_prop(icon, "isPlaceholder") ||
	    rw_icon_bool_prop(icon, "isDownloadingIcon") ||
	    rw_icon_bool_prop(icon, "isWebApplicationIcon")) {
		return 0;
	}
	ident = rw_icon_extract_ident(icon);
	if (ident == NULL) {
		return 0;
	}
	ident_len = strlen(ident);
	if (ident_len == 0 || ident_len >= sizeof(out->ident) - 1) {
		return 0;
	}
	if (!((BOOL (*)(id, SEL, SEL))objc_msgSend)(view, s_resp, s_info)) {
		return 0;
	}
	info = ((rw_icon_image_info_t (*)(id, SEL))objc_msgSend)(view, s_info);
	if (!(info.size.width > 0.0 && info.size.height > 0.0 && info.scale > 0.0)) {
		return 0;
	}

	memset(out, 0, sizeof(*out));
	memcpy(out->ident, ident, ident_len + 1);
	out->w10 = (int32_t)llround(info.size.width * 10.0);
	out->h10 = (int32_t)llround(info.size.height * 10.0);
	out->scale10 = (int32_t)llround(info.scale * 10.0);
	out->radius10 = (int32_t)llround(info.continuousCornerRadius * 10.0);
	if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(view, s_resp, s_opts)) {
		out->options = ((uint64_t (*)(id, SEL))objc_msgSend)(view, s_opts);
	}
	if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(view, s_resp, s_eff_tc)) {
		tc = ((id (*)(id, SEL))objc_msgSend)(view, s_eff_tc);
	}
	if (tc != nil) {
		if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(tc, s_resp, s_uis)) {
			out->ui_style = ((long (*)(id, SEL))objc_msgSend)(tc, s_uis);
		}
		if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(tc, s_resp, s_sbh_app)) {
			appearance = ((id (*)(id, SEL))objc_msgSend)(tc, s_sbh_app);
		}
	}
	if (appearance == nil && ((BOOL (*)(id, SEL, SEL))objc_msgSend)(view, s_resp, s_eff_app)) {
		appearance = ((id (*)(id, SEL))objc_msgSend)(view, s_eff_app);
	}
	if (out_appearance != NULL) {
		*out_appearance = appearance;
	}
	if (appearance != nil) {
		if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(appearance, s_resp, s_hash)) {
			out->app_hash = ((unsigned long (*)(id, SEL))objc_msgSend)(appearance, s_hash);
		}
		if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(appearance, s_resp, s_atype)) {
			out->app_type = ((long (*)(id, SEL))objc_msgSend)(appearance, s_atype);
		}
	}
	if (strcmp(out->ident, "com.apple.mobilecal") == 0 || rw_is_calendar_icon_view(view)) {
		time_t now = time(NULL);
		struct tm tmv;

		if (localtime_r(&now, &tmv) != NULL) {
			out->cal_day = (tmv.tm_year + 1900) * 1000 + tmv.tm_yday;
		}
	}
	return 1;
}

static id
rw_icon_cache_get(const struct rw_icon_cache_key *key)
{
	uint64_t h = rw_fnv1a64(key, sizeof(*key));
	id ret = nil;
	static volatile int size_reuse_logs;

	os_unfair_lock_lock(&g_icon_cache_lock);
	for (int i = 0; i < RW_ICON_CACHE_CAP; i++) {
		if (g_icon_cache[i].used && g_icon_cache[i].hash == h &&
		    memcmp(&g_icon_cache[i].key, key, sizeof(*key)) == 0) {
			g_icon_cache[i].stamp = ++g_icon_cache_clock;
			ret = g_icon_cache[i].img;
			if (ret != nil) {
				((id (*)(id, SEL))objc_msgSend)(ret, sel_registerName("retain"));
			}
			break;
		}
	}
	if (ret == nil && key->ident[0] != '\0') {
		int best = -1;
		int32_t best_w10 = -1;
		for (int i = 0; i < RW_ICON_CACHE_CAP; i++) {
			const struct rw_icon_cache_key *ck;
			if (!g_icon_cache[i].used || g_icon_cache[i].img == nil) {
				continue;
			}
			ck = &g_icon_cache[i].key;
			if (ck->options == key->options &&
			    ck->ui_style == key->ui_style &&
			    ck->app_hash == key->app_hash &&
			    ck->app_type == key->app_type &&
			    ck->cal_day == key->cal_day &&
			    strcmp(ck->ident, key->ident) == 0 &&
			    ck->w10 > best_w10) {
				best = i;
				best_w10 = ck->w10;
			}
		}
		if (best >= 0) {
			g_icon_cache[best].stamp = ++g_icon_cache_clock;
			ret = g_icon_cache[best].img;
			((id (*)(id, SEL))objc_msgSend)(ret, sel_registerName("retain"));
			if (__sync_fetch_and_add(&size_reuse_logs, 1) < 24) {
				say("[redwood26] icon cache HIT(size-reuse) %s %.0fx%.0f -> %.0fx%.0f\n",
				    key->ident,
				    (double)g_icon_cache[best].key.w10 / 10.0,
				    (double)g_icon_cache[best].key.h10 / 10.0,
				    (double)key->w10 / 10.0,
				    (double)key->h10 / 10.0);
			}
		}
	}
	os_unfair_lock_unlock(&g_icon_cache_lock);
	return ret;
}

static void
rw_icon_cache_put(const struct rw_icon_cache_key *key, id img)
{
	SEL s_resp = sel_registerName("respondsToSelector:");
	SEL s_cg = sel_registerName("CGImage");
	CGImageRef cg;
	size_t w, h_px;
	uint64_t hash;
	int free_idx = -1;
	int oldest_idx = -1;
	int target = -1;
	int cur_cnt = 0;
	uint64_t oldest_stamp = UINT64_MAX;
	id evicted = nil;

	if (key == NULL || img == nil ||
	    !((BOOL (*)(id, SEL, SEL))objc_msgSend)(img, s_resp, s_cg)) {
		return;
	}
	cg = ((CGImageRef (*)(id, SEL))objc_msgSend)(img, s_cg);
	if (cg == NULL) {
		return;
	}
	dispatch_once_f(&g_cal_cg_once, NULL, rw_init_cal_cg_api);
	if (g_cal_cg.img_w == NULL || g_cal_cg.img_h == NULL) {
		return;
	}
	w = g_cal_cg.img_w(cg);
	h_px = g_cal_cg.img_h(cg);
	if (w < 32 || h_px < 32) {
		return;
	}

	hash = rw_fnv1a64(key, sizeof(*key));
	((id (*)(id, SEL))objc_msgSend)(img, sel_registerName("retain"));

	os_unfair_lock_lock(&g_icon_cache_lock);
	for (int i = 0; i < RW_ICON_CACHE_CAP; i++) {
		if (g_icon_cache[i].used) {
			if (g_icon_cache[i].hash == hash &&
			    memcmp(&g_icon_cache[i].key, key, sizeof(*key)) == 0) {
				evicted = g_icon_cache[i].img;
				g_icon_cache[i].img = img;
				g_icon_cache[i].stamp = ++g_icon_cache_clock;
				os_unfair_lock_unlock(&g_icon_cache_lock);
				if (evicted != nil) {
					((void (*)(id, SEL))objc_msgSend)(evicted, sel_registerName("release"));
				}
				return;
			}
			if (g_icon_cache[i].stamp < oldest_stamp) {
				oldest_stamp = g_icon_cache[i].stamp;
				oldest_idx = i;
			}
		} else if (free_idx < 0) {
			free_idx = i;
		}
	}
	target = (free_idx >= 0) ? free_idx : oldest_idx;
	if (target >= 0) {
		if (g_icon_cache[target].used) {
			evicted = g_icon_cache[target].img;
		} else {
			g_icon_cache_count++;
		}
		g_icon_cache[target].used = 1;
		g_icon_cache[target].hash = hash;
		g_icon_cache[target].stamp = ++g_icon_cache_clock;
		g_icon_cache[target].key = *key;
		g_icon_cache[target].img = img;
		cur_cnt = g_icon_cache_count;
	} else {
		evicted = img;
	}
	os_unfair_lock_unlock(&g_icon_cache_lock);

	if (target >= 0) {
		static volatile int put_log_cnt;
		int pl = __sync_fetch_and_add(&put_log_cnt, 1);
		if (pl < 10 || cur_cnt == 16 || cur_cnt == 32 || cur_cnt == 48) {
			say("redwood: icon cache PUT %s entries=%d (%zux%zu opts=0x%llx style=%ld app=%ld)\n",
			    key->ident, cur_cnt, w, h_px,
			    (unsigned long long)key->options, (long)key->ui_style, (long)key->app_type);
		}
	}
	if (evicted != nil) {
		((void (*)(id, SEL))objc_msgSend)(evicted, sel_registerName("release"));
	}
}

static void
rw_icon_cache_evict_ident(const char *ident)
{
	id to_rel[64];
	int n_rel = 0;

	if (ident == NULL || ident[0] == '\0') {
		return;
	}
	if (strcmp(ident, "com.apple.mobilecal") == 0) {
		rw_cal_opaque_clear();
	}
	for (;;) {
		n_rel = 0;
		os_unfair_lock_lock(&g_icon_cache_lock);
		for (int i = 0; i < RW_ICON_CACHE_CAP; i++) {
			if (g_icon_cache[i].used && strcmp(g_icon_cache[i].key.ident, ident) == 0) {
				if (n_rel < 64) {
					to_rel[n_rel++] = g_icon_cache[i].img;
					g_icon_cache[i].img = nil;
					g_icon_cache[i].used = 0;
					g_icon_cache_count--;
				} else {
					break;
				}
			}
		}
		os_unfair_lock_unlock(&g_icon_cache_lock);
		for (int i = 0; i < n_rel; i++) {
			if (to_rel[i] != nil) {
				((void (*)(id, SEL))objc_msgSend)(to_rel[i], sel_registerName("release"));
			}
		}
		if (n_rel < 64) {
			break;
		}
	}
}

static void
rw_icon_cache_record_hit(const char *ident)
{
	int h = __sync_add_and_fetch(&g_ic_hits, 1);

	if (ident != NULL) {
		if (strcmp(ident, "com.apple.mobilecal") == 0) {
			__sync_fetch_and_add(&g_ic_cal_hits, 1);
		} else if (strstr(ident, "clock") != NULL) {
			__sync_fetch_and_add(&g_ic_clock_hits, 1);
		}
	}
	if ((h == 1 || h == 8 || h == 16 || h == 32 || (h % 64) == 0) && __sync_fetch_and_add(&g_ic_stats_logs, 1) < 32) {
		int ent = g_icon_cache_count;
		say("redwood: icon cache stats hits=%d misses=%d cal_hits=%d clock_hits=%d entries=%d\n",
		    h, g_ic_misses, g_ic_cal_hits, g_ic_clock_hits, ent);
	}
}

static void (*orig_sb_set_displayed_image)(id, SEL, id);
static void (*orig_sb_apply_image_layer)(id, SEL, id, BOOL, BOOL);
static void (*orig_sb_update_image)(id, SEL, BOOL);
static void (*orig_sb_update_img_contents4)(id, SEL, id, id, BOOL, BOOL);
static void (*orig_sb_update_img_contents3)(id, SEL, id, id, BOOL);
static BOOL (*orig_sb_should_display_image_layer)(id, SEL);
static BOOL (*orig_sb_prefers_flat_image_layers)(id, SEL);
static BOOL (*orig_sb_should_force_bitmap_images)(id, SEL);
static BOOL (*orig_sb_update_img_from_cache)(id, SEL, BOOL);
static void (*orig_sb_load_contents_from_icon)(id, SEL, BOOL);
static void (*orig_sb_icon_image_did_update)(id, SEL, id);
static void (*orig_cal_provider_changed)(id, SEL, id);
static void (*orig_clock_clear_cached_images)(id, SEL);

static void
rw_sb_set_displayed_image(id self, SEL sel, id img)
{
	if (img != nil && rw_is_calendar_icon_view(self)) {
		img = rw_cal_make_opaque_if_transparent(img, self);
	}
	if (orig_sb_set_displayed_image != NULL) {
		orig_sb_set_displayed_image(self, sel, img);
	}
}

static void
rw_sb_update_img_contents4(id self, SEL sel, id img, id appearance, BOOL animated, BOOL should_clear)
{
	static volatile int u4_log_cnt;

	if (rw_is_calendar_icon_view(self)) {
		if (__sync_fetch_and_add(&u4_log_cnt, 1) < 12) {
			say("redwood: cal updateImageContents4 img=%p anim=%d clear=%d\n",
			    img, (int)animated, (int)should_clear);
		}
		if (img != nil) {
			img = rw_cal_make_opaque_if_transparent(img, self);
		}
	}
	if (orig_sb_update_img_contents4 != NULL) {
		orig_sb_update_img_contents4(self, sel, img, appearance, animated, should_clear);
	}
}

static void
rw_sb_update_img_contents3(id self, SEL sel, id img, id appearance, BOOL animated)
{
	static volatile int u3_log_cnt;

	if (rw_is_calendar_icon_view(self)) {
		if (__sync_fetch_and_add(&u3_log_cnt, 1) < 12) {
			say("redwood: cal updateImageContents3 img=%p anim=%d\n",
			    img, (int)animated);
		}
		if (img != nil) {
			img = rw_cal_make_opaque_if_transparent(img, self);
		}
	}
	if (orig_sb_update_img_contents3 != NULL) {
		orig_sb_update_img_contents3(self, sel, img, appearance, animated);
	}
}

static void
rw_sb_apply_image_layer(id self, SEL sel, id layer_view, BOOL animated, BOOL should_clear)
{
	static volatile int apply_log_cnt;
	bool is_cal = rw_is_calendar_icon_view(self);

	if (is_cal) {
		if (__sync_fetch_and_add(&apply_log_cnt, 1) < 8) {
			const char *lv_cls = layer_view != nil ? class_getName(object_getClass(layer_view)) : "nil";
			say("redwood: cal applyImageLayerView lv=%s animated=%d clear=%d -> clear=0\n",
			    lv_cls != NULL ? lv_cls : "?", (int)animated, (int)should_clear);
		}
		should_clear = NO;
	}
	if (orig_sb_apply_image_layer != NULL) {
		orig_sb_apply_image_layer(self, sel, layer_view, animated, should_clear);
	}
	if (is_cal && orig_sb_set_displayed_image != NULL) {
		SEL s_disp = sel_registerName("displayedImage");
		if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(self, sel_registerName("respondsToSelector:"), s_disp)) {
			id cur = ((id (*)(id, SEL))objc_msgSend)(self, s_disp);
			if (cur != nil) {
				id fixed = rw_cal_make_opaque_if_transparent(cur, self);
				if (fixed != cur && fixed != nil) {
					orig_sb_set_displayed_image(self, sel_registerName("setDisplayedImage:"), fixed);
				}
			}
		}
	}
}

static void
rw_sb_update_image(id self, SEL sel, BOOL animated)
{
	if (orig_sb_update_image != NULL) {
		orig_sb_update_image(self, sel, animated);
	}
	if (orig_sb_set_displayed_image != NULL && rw_is_calendar_icon_view(self)) {
		SEL s_disp = sel_registerName("displayedImage");
		if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(self, sel_registerName("respondsToSelector:"), s_disp)) {
			id cur = ((id (*)(id, SEL))objc_msgSend)(self, s_disp);
			if (cur != nil) {
				id fixed = rw_cal_make_opaque_if_transparent(cur, self);
				if (fixed != cur && fixed != nil) {
					orig_sb_set_displayed_image(self, sel_registerName("setDisplayedImage:"), fixed);
				}
			}
		}
	}
}

static BOOL
rw_sb_update_img_from_cache(id self, SEL sel, BOOL animated)
{
	struct rw_icon_cache_key key;
	id appearance = nil;
	int key_ok = rw_icon_cache_build_key(self, &key, &appearance);
	id cached;
	uint64_t t0, dt_us;
	BOOL ok;
	static volatile int miss_log_cnt;

	if (key_ok) {
		cached = rw_icon_cache_get(&key);
		if (cached != nil) {
			rw_icon_cache_record_hit(key.ident);
			((void (*)(id, SEL, id, id, BOOL))objc_msgSend)(
			    self, sel_registerName("updateImageContentsWithImage:imageAppearance:animated:"),
			    cached, appearance, animated);
			((void (*)(id, SEL))objc_msgSend)(cached, sel_registerName("release"));
			return YES;
		}
	}

	t0 = rw_now_us();
	ok = orig_sb_update_img_from_cache != NULL ? orig_sb_update_img_from_cache(self, sel, animated) : NO;
	dt_us = rw_now_us() - t0;

	if (ok && key_ok) {
		SEL s_disp = sel_registerName("displayedImage");
		id img = ((BOOL (*)(id, SEL, SEL))objc_msgSend)(self, sel_registerName("respondsToSelector:"), s_disp) ?
		    ((id (*)(id, SEL))objc_msgSend)(self, s_disp) : nil;
		if (img != nil) {
			rw_icon_cache_put(&key, img);
		}
		__sync_fetch_and_add(&g_ic_misses, 1);
		if (dt_us >= 10000ULL && __sync_fetch_and_add(&miss_log_cnt, 1) < 40) {
			say("redwood: icon cache MISS(cache) %s %.1fms (%.0fx%.0f opts=0x%llx entries=%d)\n",
			    key.ident, (double)dt_us / 1000.0,
			    (double)key.w10 / 10.0, (double)key.h10 / 10.0,
			    (unsigned long long)key.options, g_icon_cache_count);
		}
	}
	return ok;
}

static void
rw_sb_load_contents_from_icon(id self, SEL sel, BOOL animated)
{
	struct rw_icon_cache_key key;
	id appearance = nil;
	int key_ok = rw_icon_cache_build_key(self, &key, &appearance);
	id cached;
	uint64_t t0, dt_us;
	static volatile int miss_log_cnt;

	if (key_ok) {
		cached = rw_icon_cache_get(&key);
		if (cached != nil) {
			rw_icon_cache_record_hit(key.ident);
			((void (*)(id, SEL, id, id, BOOL))objc_msgSend)(
			    self, sel_registerName("updateImageContentsWithImage:imageAppearance:animated:"),
			    cached, appearance, animated);
			((void (*)(id, SEL))objc_msgSend)(cached, sel_registerName("release"));
			return;
		}
	}

	t0 = rw_now_us();
	if (orig_sb_load_contents_from_icon != NULL) {
		orig_sb_load_contents_from_icon(self, sel, animated);
	}
	dt_us = rw_now_us() - t0;

	if (key_ok) {
		SEL s_disp = sel_registerName("displayedImage");
		id img = ((BOOL (*)(id, SEL, SEL))objc_msgSend)(self, sel_registerName("respondsToSelector:"), s_disp) ?
		    ((id (*)(id, SEL))objc_msgSend)(self, s_disp) : nil;
		if (img != nil) {
			rw_icon_cache_put(&key, img);
		}
		__sync_fetch_and_add(&g_ic_misses, 1);
		if (dt_us >= 10000ULL && __sync_fetch_and_add(&miss_log_cnt, 1) < 40) {
			say("redwood: icon cache MISS(load) %s %.1fms (%.0fx%.0f opts=0x%llx entries=%d)\n",
			    key.ident, (double)dt_us / 1000.0,
			    (double)key.w10 / 10.0, (double)key.h10 / 10.0,
			    (unsigned long long)key.options, g_icon_cache_count);
		}
	}
}

static void
rw_sb_icon_image_did_update(id self, SEL sel, id icon)
{
	const char *ident = rw_icon_extract_ident(icon);

	if (ident == NULL && self != nil) {
		SEL s_resp = sel_registerName("respondsToSelector:");
		SEL s_ifi = sel_registerName("iconForImage");
		SEL s_ic = sel_registerName("icon");
		id cur = nil;

		if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(self, s_resp, s_ifi)) {
			cur = ((id (*)(id, SEL))objc_msgSend)(self, s_ifi);
		}
		if (cur == nil && ((BOOL (*)(id, SEL, SEL))objc_msgSend)(self, s_resp, s_ic)) {
			cur = ((id (*)(id, SEL))objc_msgSend)(self, s_ic);
		}
		ident = rw_icon_extract_ident(cur);
	}
	if (ident != NULL) {
		static volatile int ev_du_cnt;
		rw_icon_cache_evict_ident(ident);
		if (__sync_fetch_and_add(&ev_du_cnt, 1) < 12) {
			say("redwood: icon cache EVICT(didUpdate) %s entries=%d\n", ident, g_icon_cache_count);
		}
	}
	if (orig_sb_icon_image_did_update != NULL) {
		orig_sb_icon_image_did_update(self, sel, icon);
	}
}

static void
rw_cal_provider_changed(id self, SEL sel, id provider)
{
	{
		static volatile int ev_cal_cnt;
		rw_icon_cache_evict_ident("com.apple.mobilecal");
		if (__sync_fetch_and_add(&ev_cal_cnt, 1) < 12) {
			say("redwood: icon cache EVICT(calProvider) com.apple.mobilecal entries=%d\n", g_icon_cache_count);
		}
	}
	if (orig_cal_provider_changed != NULL) {
		orig_cal_provider_changed(self, sel, provider);
	}
}

static void
rw_clock_clear_cached_images(id self, SEL sel)
{
	{
		static volatile int clk_clr_cnt;
		if (__sync_fetch_and_add(&clk_clr_cnt, 1) < 12) {
			say("redwood: clock clearCachedImages kept cache entries=%d\n", g_icon_cache_count);
		}
	}
	if (orig_clock_clear_cached_images != NULL) {
		orig_clock_clear_cached_images(self, sel);
	}
}

static BOOL
rw_sb_allows_image_layer(id self, SEL sel)
{
	(void)self;
	(void)sel;
	return NO;
}

static BOOL
rw_sb_should_display_image_layer(id self, SEL sel)
{
	static volatile int s_log_cnt;

	(void)self;
	(void)sel;
	(void)orig_sb_should_display_image_layer;
	if (__sync_lock_test_and_set(&s_log_cnt, 1) == 0) {
		say("redwood: all icons shouldDisplayImageLayer -> NO\n");
	}
	return NO;
}

static BOOL
rw_sb_prefers_flat_image_layers(id self, SEL sel)
{
	(void)self;
	(void)sel;
	(void)orig_sb_prefers_flat_image_layers;
	return YES;
}

static BOOL
rw_sb_should_force_bitmap_images(id self, SEL sel)
{
	(void)self;
	(void)sel;
	(void)orig_sb_should_force_bitmap_images;
	return YES;
}

static void
rw_cal_icon_fixes(void)
{
	int cnt = 0;

	if (objc_getClass("SBIconImageView") == Nil) {
		(void)dlopen("/System/Library/PrivateFrameworks/SpringBoardHome.framework/SpringBoardHome", RTLD_LAZY);
	}
	if (objc_getClass("SBIconImageView") != Nil) {
		cnt += swizzle("SBIconImageView", "setDisplayedImage:",
		    (IMP)rw_sb_set_displayed_image, (IMP *)&orig_sb_set_displayed_image);
		cnt += swizzle("SBIconImageView", "applyImageLayerView:animated:shouldClearDisplayedImage:",
		    (IMP)rw_sb_apply_image_layer, (IMP *)&orig_sb_apply_image_layer);
		cnt += swizzle("SBIconImageView", "updateImageAnimated:",
		    (IMP)rw_sb_update_image, (IMP *)&orig_sb_update_image);
		cnt += swizzle("SBIconImageView",
		    "updateImageContentsWithImage:imageAppearance:animated:shouldClearDisplayedLayer:",
		    (IMP)rw_sb_update_img_contents4, (IMP *)&orig_sb_update_img_contents4);
		cnt += swizzle("SBIconImageView",
		    "updateImageContentsWithImage:imageAppearance:animated:",
		    (IMP)rw_sb_update_img_contents3, (IMP *)&orig_sb_update_img_contents3);
		cnt += swizzle("SBIconImageView", "shouldDisplayImageLayer",
		    (IMP)rw_sb_should_display_image_layer, (IMP *)&orig_sb_should_display_image_layer);
		cnt += swizzle("SBIconImageView", "prefersFlatImageLayers",
		    (IMP)rw_sb_prefers_flat_image_layers, (IMP *)&orig_sb_prefers_flat_image_layers);
		cnt += swizzle("SBIconImageView", "shouldForceBitmapImages",
		    (IMP)rw_sb_should_force_bitmap_images, (IMP *)&orig_sb_should_force_bitmap_images);
		cnt += swizzle_class("SBIconImageView", "allowsImageLayer",
		    (IMP)rw_sb_allows_image_layer, NULL);
		cnt += swizzle("SBIconImageView", "updateImageContentsFromCacheAnimated:",
		    (IMP)rw_sb_update_img_from_cache, (IMP *)&orig_sb_update_img_from_cache);
		cnt += swizzle("SBIconImageView", "loadContentsImageFromIconAnimated:",
		    (IMP)rw_sb_load_contents_from_icon, (IMP *)&orig_sb_load_contents_from_icon);
		cnt += swizzle("SBIconImageView", "iconImageDidUpdate:",
		    (IMP)rw_sb_icon_image_did_update, (IMP *)&orig_sb_icon_image_did_update);
	}
	if (objc_getClass("SBHCalendarApplicationIcon") != Nil) {
		cnt += swizzle("SBHCalendarApplicationIcon", "calendarIconImageProviderHasChanged:",
		    (IMP)rw_cal_provider_changed, (IMP *)&orig_cal_provider_changed);
	}
	if (objc_getClass("SBHClockApplicationIconImageView") != Nil) {
		cnt += swizzle("SBHClockApplicationIconImageView", "clearCachedImages",
		    (IMP)rw_clock_clear_cached_images, (IMP *)&orig_clock_clear_cached_images);
	}
	say("redwood: flat+cal+cache icon hooks in SpringBoard: %d/14\n", cnt);
}
'''


METAL_SECTION = r'''
/* ---- Metal heap helper (25M->128M w/ size spoof in backboardd) + IconRendering SW (t46) ---- */

static os_unfair_lock rw_metal_lock = OS_UNFAIR_LOCK_INIT;
static int rw_metal_nb_hooked;
static int rw_metal_dev_hooked;
static int rw_metal_is_backboardd;
static int rw_heap_cls_hooked;

static id (*orig_nb_new_heap)(id, SEL, id);

struct rw_heap_spoof_ent {
	void *heap;
	unsigned long orig_size;
};
static os_unfair_lock rw_heap_spoof_lock = OS_UNFAIR_LOCK_INIT;
static struct rw_heap_spoof_ent rw_heap_spoof[64];

static unsigned long (*orig_nb_heap_size)(id, SEL);
static unsigned long (*orig_nb_heap_alloc_size)(id, SEL);
static void (*orig_nb_heap_dealloc)(id, SEL);

static void
rw_heap_spoof_put(void *h, unsigned long sz)
{
	int free_idx = -1;

	if (h == NULL) {
		return;
	}
	os_unfair_lock_lock(&rw_heap_spoof_lock);
	for (int i = 0; i < 64; i++) {
		if (rw_heap_spoof[i].heap == h) {
			rw_heap_spoof[i].orig_size = sz;
			os_unfair_lock_unlock(&rw_heap_spoof_lock);
			return;
		}
		if (free_idx < 0 && rw_heap_spoof[i].heap == NULL) {
			free_idx = i;
		}
	}
	if (free_idx >= 0) {
		rw_heap_spoof[free_idx].heap = h;
		rw_heap_spoof[free_idx].orig_size = sz;
	}
	os_unfair_lock_unlock(&rw_heap_spoof_lock);
}

static int
rw_heap_spoof_get(void *h, unsigned long *out)
{
	int found = 0;

	if (h == NULL) {
		return 0;
	}
	os_unfair_lock_lock(&rw_heap_spoof_lock);
	for (int i = 0; i < 64; i++) {
		if (rw_heap_spoof[i].heap == h) {
			if (out != NULL) {
				*out = rw_heap_spoof[i].orig_size;
			}
			found = 1;
			break;
		}
	}
	os_unfair_lock_unlock(&rw_heap_spoof_lock);
	return found;
}

static void
rw_heap_spoof_del(void *h)
{
	if (h == NULL) {
		return;
	}
	os_unfair_lock_lock(&rw_heap_spoof_lock);
	for (int i = 0; i < 64; i++) {
		if (rw_heap_spoof[i].heap == h) {
			rw_heap_spoof[i].heap = NULL;
			rw_heap_spoof[i].orig_size = 0;
		}
	}
	os_unfair_lock_unlock(&rw_heap_spoof_lock);
}

static unsigned long
rw_nb_heap_size(id self, SEL sel)
{
	unsigned long orig_sz = 0;

	if (rw_heap_spoof_get((void *)self, &orig_sz)) {
		return orig_sz;
	}
	return orig_nb_heap_size != NULL ? orig_nb_heap_size(self, sel) : 0;
}

static unsigned long
rw_nb_heap_alloc_size(id self, SEL sel)
{
	unsigned long orig_sz = 0;

	if (rw_heap_spoof_get((void *)self, &orig_sz)) {
		return orig_sz;
	}
	return orig_nb_heap_alloc_size != NULL ? orig_nb_heap_alloc_size(self, sel) : 0;
}

static void
rw_nb_heap_dealloc(id self, SEL sel)
{
	rw_heap_spoof_del((void *)self);
	if (orig_nb_heap_dealloc != NULL) {
		orig_nb_heap_dealloc(self, sel);
	}
}

static int
rw_hook_class_method_inst(Class cls, const char *sel_name, IMP repl, IMP *orig)
{
	Method m = cls != Nil ? class_getInstanceMethod(cls, sel_registerName(sel_name)) : NULL;
	IMP cur;

	if (m == NULL) {
		return 0;
	}
	cur = method_getImplementation(m);
	if (cur != repl) {
		if (orig != NULL && *orig == NULL) {
			*orig = cur;
		}
		method_setImplementation(m, repl);
	}
	return 1;
}

static int
rw_hook_own_method(Class cls, const char *sel_name, IMP repl, IMP *orig)
{
	SEL s = sel_registerName(sel_name);
	Method m = cls != Nil ? class_getInstanceMethod(cls, s) : NULL;
	Class sup;
	Method sm;
	IMP cur;

	if (m == NULL) {
		return 0;
	}
	cur = method_getImplementation(m);
	if (cur == repl) {
		return 1;
	}
	if (orig != NULL && *orig == NULL) {
		*orig = cur;
	}
	sup = class_getSuperclass(cls);
	sm = sup != Nil ? class_getInstanceMethod(sup, s) : NULL;
	if (sm != NULL && cur == method_getImplementation(sm)) {
		if (class_addMethod(cls, s, repl, method_getTypeEncoding(m))) {
			return 1;
		}
	}
	method_setImplementation(m, repl);
	return 1;
}

static id
rw_nb_new_heap(id self, SEL sel, id desc)
{
	if (desc != nil && orig_nb_new_heap != NULL) {
		long htype = ((long (*)(id, SEL))objc_msgSend)(desc, sel_registerName("type"));
		unsigned long sz = ((unsigned long (*)(id, SEL))objc_msgSend)(desc, sel_registerName("size"));

		if (rw_metal_is_backboardd) {
			if (htype == 0 && sz >= (16UL << 20) && sz < (128UL << 20)) {
				unsigned long nsz = (128UL << 20);
				id copy = ((id (*)(id, SEL))objc_msgSend)(desc, sel_registerName("copy"));

				if (copy != nil) {
					id heap;

					((void (*)(id, SEL, unsigned long))objc_msgSend)(copy, sel_registerName("setSize:"), nsz);
					heap = orig_nb_new_heap(self, sel, copy);
					((void (*)(id, SEL))objc_msgSend)(copy, sel_registerName("release"));
					if (heap != nil) {
						Class hcls = object_getClass(heap);
						int hcnt = 0;
						static volatile int bb_log_cnt;

						rw_heap_spoof_put((void *)heap, sz);
						os_unfair_lock_lock(&rw_metal_lock);
						if (!rw_heap_cls_hooked && hcls != Nil) {
							hcnt += rw_hook_own_method(hcls, "size",
							    (IMP)rw_nb_heap_size, (IMP *)&orig_nb_heap_size);
							hcnt += rw_hook_own_method(hcls, "currentAllocatedSize",
							    (IMP)rw_nb_heap_alloc_size, (IMP *)&orig_nb_heap_alloc_size);
							hcnt += rw_hook_own_method(hcls, "dealloc",
							    (IMP)rw_nb_heap_dealloc, (IMP *)&orig_nb_heap_dealloc);
							rw_heap_cls_hooked = 1;
						}
						os_unfair_lock_unlock(&rw_metal_lock);
						if (__sync_fetch_and_add(&bb_log_cnt, 1) < 8) {
							say("redwood: metal heap backboardd: %lu -> %lu (spoof=%lu cls=%s hooks=%d/3)\n",
							    sz, nsz, sz, hcls != Nil ? class_getName(hcls) : "?", hcnt);
						}
						return heap;
					}
				}
			}
			return orig_nb_new_heap(self, sel, desc);
		}

		if (htype == 0 && sz > 0 && sz <= (2UL << 20)) {
			unsigned long nsz = sz * 4UL;

			if (nsz < (4UL << 20)) {
				nsz = (4UL << 20);
			}
			if (nsz > (8UL << 20)) {
				nsz = (8UL << 20);
			}
			if (nsz > sz) {
				id copy = ((id (*)(id, SEL))objc_msgSend)(desc, sel_registerName("copy"));

				if (copy != nil) {
					static volatile int heap_log_cnt;
					id heap;

					((void (*)(id, SEL, unsigned long))objc_msgSend)(copy, sel_registerName("setSize:"), nsz);
					if (__sync_fetch_and_add(&heap_log_cnt, 1) < 8) {
						say("redwood: metal heap %s: %lu -> %lu\n",
						    getprogname() != NULL ? getprogname() : "?", sz, nsz);
					}
					heap = orig_nb_new_heap(self, sel, copy);
					((void (*)(id, SEL))objc_msgSend)(copy, sel_registerName("release"));
					if (heap != nil) {
						return heap;
					}
				}
			}
		}
	}
	return orig_nb_new_heap(self, sel, desc);
}

static int
rw_metal_install_on(Class cls)
{
	return rw_hook_class_method_inst(cls, "newHeapWithDescriptor:",
	    (IMP)rw_nb_new_heap, (IMP *)&orig_nb_new_heap);
}

/* ---- Region-safe mirror sync + pre-texture sync + stale surface eviction (trial-49) ---- */

struct rw_mirror_ent {
	void *obj;
	void *mirror;
	void *gpu;
	size_t length;
	int had_partial;
};

struct rw_nsrange {
	unsigned long location;
	unsigned long length;
};

typedef void (*rw_tu_note_surface_fn)(uint32_t, const void *, uint64_t);

static pthread_mutex_t rw_mirror_lock = PTHREAD_MUTEX_INITIALIZER;
static struct rw_mirror_ent *rw_mirror_tab;
static int rw_mirror_cap;
static int rw_metal_mirror_hooked;
static int rw_metal_nb_nocopy_hooked;
static int rw_metal_dev_nocopy_hooked;

static void (*orig_nb_buf_set_mirror_len)(id, SEL, unsigned long);
static void (*orig_nb_buf_dealloc)(id, SEL);
static void (*orig_nb_cb_commit)(id, SEL);
static id (*orig_nb_buf_new_tex)(id, SEL, id, unsigned long, unsigned long);
static id (*orig_nb_buf_new_ltex)(id, SEL, id, unsigned long, unsigned long, unsigned long);
static void (*orig_nb_buf_did_mod)(id, SEL, struct rw_nsrange);
static id (*orig_nb_new_buf_nocopy)(id, SEL, const void *, unsigned long, unsigned long, id);
static id (*orig_dev_new_buf_nocopy)(id, SEL, const void *, unsigned long, unsigned long, id);

static rw_tu_note_surface_fn
rw_get_tu_note_surface(void)
{
	static rw_tu_note_surface_fn fn;
	rw_tu_note_surface_fn cached = __atomic_load_n(&fn, __ATOMIC_ACQUIRE);

	if (cached == NULL) {
		void *sym = dlsym(RTLD_DEFAULT, "tu_darwin_note_surface");

		if (sym == NULL) {
			void *h = dlopen("/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib",
			    RTLD_LAZY | RTLD_NOLOAD);
			if (h == NULL) {
				h = dlopen("/System/Library/Extensions/RedwoodMetal.bundle/libvulkan_freedreno.dylib",
				    RTLD_LAZY | RTLD_NOLOAD);
			}
			if (h != NULL) {
				sym = dlsym(h, "tu_darwin_note_surface");
			}
		}
		if (sym != NULL) {
			cached = (rw_tu_note_surface_fn)sym;
			__atomic_store_n(&fn, cached, __ATOMIC_RELEASE);
		}
	}
	return cached;
}

static void
rw_mirror_evict_range(const void *mirror, size_t length)
{
	uintptr_t start, end;

	if (mirror == NULL || length == 0) {
		return;
	}
	start = (uintptr_t)mirror;
	end = length <= UINTPTR_MAX - start ? start + length : UINTPTR_MAX;
	pthread_mutex_lock(&rw_mirror_lock);
	for (int i = 0; i < rw_mirror_cap; i++) {
		struct rw_mirror_ent *e = &rw_mirror_tab[i];

		if (e->obj != NULL && e->mirror != NULL && e->length > 0) {
			uintptr_t es = (uintptr_t)e->mirror;
			uintptr_t ee = e->length <= UINTPTR_MAX - es ? es + e->length : UINTPTR_MAX;

			if (es < end && start < ee) {
				memset(e, 0, sizeof(*e));
			}
		}
	}
	pthread_mutex_unlock(&rw_mirror_lock);
}

static void
rw_mirror_put(void *obj, void *mirror, void *gpu, size_t length)
{
	int free_idx = -1;
	static volatile int track_log_cnt;
	const char *pname = getprogname() != NULL ? getprogname() : "?";

	if (obj == NULL || mirror == NULL || gpu == NULL || length == 0) {
		return;
	}
	pthread_mutex_lock(&rw_mirror_lock);
	for (int i = 0; i < rw_mirror_cap; i++) {
		if (rw_mirror_tab[i].obj == obj) {
			rw_mirror_tab[i].mirror = mirror;
			rw_mirror_tab[i].gpu = gpu;
			rw_mirror_tab[i].length = length;
			rw_mirror_tab[i].had_partial = 0;
			pthread_mutex_unlock(&rw_mirror_lock);
			return;
		}
		if (free_idx < 0 && rw_mirror_tab[i].obj == NULL) {
			free_idx = i;
		}
	}
	if (free_idx < 0) {
		int new_cap = rw_mirror_cap == 0 ? 64 : rw_mirror_cap * 2;
		struct rw_mirror_ent *n = (struct rw_mirror_ent *)realloc(rw_mirror_tab,
		    (size_t)new_cap * sizeof(*n));
		if (n == NULL) {
			pthread_mutex_unlock(&rw_mirror_lock);
			return;
		}
		memset(n + rw_mirror_cap, 0, (size_t)(new_cap - rw_mirror_cap) * sizeof(*n));
		free_idx = rw_mirror_cap;
		rw_mirror_tab = n;
		rw_mirror_cap = new_cap;
	}
	rw_mirror_tab[free_idx].obj = obj;
	rw_mirror_tab[free_idx].mirror = mirror;
	rw_mirror_tab[free_idx].gpu = gpu;
	rw_mirror_tab[free_idx].length = length;
	rw_mirror_tab[free_idx].had_partial = 0;
	pthread_mutex_unlock(&rw_mirror_lock);

	if (__sync_fetch_and_add(&track_log_cnt, 1) < 8) {
		say("redwood: mirror-fix: track buf=%p len=%zu (%s)\n", obj, length, pname);
	}
}

static void
rw_mirror_del(void *obj)
{
	if (obj == NULL) {
		return;
	}
	pthread_mutex_lock(&rw_mirror_lock);
	for (int i = 0; i < rw_mirror_cap; i++) {
		if (rw_mirror_tab[i].obj == obj) {
			memset(&rw_mirror_tab[i], 0, sizeof(rw_mirror_tab[i]));
		}
	}
	pthread_mutex_unlock(&rw_mirror_lock);
}

static void
rw_sync_entry_locked(struct rw_mirror_ent *e, const char *pname)
{
	static volatile int rec_log_cnt;
	static volatile int part_log_cnt;
	static volatile int evict_log_cnt;
	vm_size_t copied = 0;
	kern_return_t kr;
	uintptr_t start, end, cur;
	size_t synced = 0;
	unsigned regions = 0, fail_pages = 0;

	if (e == NULL || e->obj == NULL || e->mirror == NULL || e->gpu == NULL || e->length == 0) {
		return;
	}
	kr = vm_read_overwrite(mach_task_self(), (vm_address_t)e->mirror, (vm_size_t)e->length,
	    (vm_address_t)e->gpu, &copied);
	if (kr == KERN_SUCCESS) {
		if (e->had_partial) {
			e->had_partial = 0;
			if (__sync_fetch_and_add(&rec_log_cnt, 1) < 5) {
				say("redwood: mirror-fix: recovered full sync len=%zu (%s)\n",
				    e->length, pname);
			}
		}
		return;
	}
	e->had_partial = 1;
	start = (uintptr_t)e->mirror;
	end = e->length <= SIZE_MAX - start ? start + e->length : SIZE_MAX;
	cur = start;
	while (cur < end) {
		vm_address_t r_addr = (vm_address_t)cur;
		vm_size_t r_size = 0;
		vm_region_basic_info_data_64_t info;
		mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
		mach_port_t obj = MACH_PORT_NULL;
		kern_return_t rkr = vm_region_64(mach_task_self(), &r_addr, &r_size,
		    VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj);
		uintptr_t seg_start, seg_end;

		if (obj != MACH_PORT_NULL) {
			mach_port_deallocate(mach_task_self(), obj);
		}
		if (rkr != KERN_SUCCESS || r_size == 0 || (uintptr_t)r_addr >= end) {
			break;
		}
		seg_start = (uintptr_t)r_addr > cur ? (uintptr_t)r_addr : cur;
		seg_end = (uintptr_t)r_addr + (uintptr_t)r_size;
		if (seg_end < (uintptr_t)r_addr || seg_end > end) {
			seg_end = end;
		}
		if (seg_end <= cur) {
			break;
		}
		regions++;
		if (info.protection & VM_PROT_READ) {
			vm_size_t seg_len = (vm_size_t)(seg_end - seg_start);
			vm_address_t dst = (vm_address_t)((uint8_t *)e->gpu + (seg_start - start));
			vm_size_t seg_copied = 0;

			if (vm_read_overwrite(mach_task_self(), (vm_address_t)seg_start, seg_len,
			    dst, &seg_copied) == KERN_SUCCESS) {
				synced += (size_t)seg_len;
			} else {
				uintptr_t p = seg_start;

				while (p < seg_end) {
					uintptr_t p_next = (p & ~(uintptr_t)0x3fffUL) + (uintptr_t)0x4000UL;
					vm_size_t plen, pcopied = 0;
					vm_address_t pdst;

					if (p_next > seg_end) {
						p_next = seg_end;
					}
					plen = (vm_size_t)(p_next - p);
					pdst = (vm_address_t)((uint8_t *)e->gpu + (p - start));
					if (vm_read_overwrite(mach_task_self(), (vm_address_t)p, plen,
					    pdst, &pcopied) == KERN_SUCCESS) {
						synced += (size_t)plen;
					} else {
						fail_pages++;
					}
					p = p_next;
				}
			}
		}
		cur = seg_end;
	}
	if (regions == 0 && synced == 0) {
		if (__sync_fetch_and_add(&evict_log_cnt, 1) < 15) {
			say("redwood: mirror-fix: evict unmapped buf=%p len=%zu (%s)\n",
			    e->obj, e->length, pname);
		}
		memset(e, 0, sizeof(*e));
		return;
	}
	if (__sync_fetch_and_add(&part_log_cnt, 1) < 15) {
		say("redwood: mirror-fix: partial sync buf=%p len=%zu copied=%zu/%zu regions=%u fail_pages=%u (%s)\n",
		    e->obj, e->length, synced, e->length, regions, fail_pages, pname);
	}
}

static void
rw_sync_mirrors(void)
{
	const char *pname = getprogname() != NULL ? getprogname() : "?";

	pthread_mutex_lock(&rw_mirror_lock);
	for (int i = 0; i < rw_mirror_cap; i++) {
		rw_sync_entry_locked(&rw_mirror_tab[i], pname);
	}
	pthread_mutex_unlock(&rw_mirror_lock);
}

static void
rw_sync_one_mirror(void *obj)
{
	const char *pname = getprogname() != NULL ? getprogname() : "?";
	int found = 0;

	if (obj == NULL) {
		return;
	}
	pthread_mutex_lock(&rw_mirror_lock);
	for (int i = 0; i < rw_mirror_cap; i++) {
		if (rw_mirror_tab[i].obj == obj) {
			rw_sync_entry_locked(&rw_mirror_tab[i], pname);
			found = 1;
			break;
		}
	}
	pthread_mutex_unlock(&rw_mirror_lock);
	if (found) {
		return;
	}

	id b = (id)obj;
	void *mirror = ((void *(*)(id, SEL))objc_msgSend)(b, sel_registerName("mirror"));
	if (mirror == NULL) {
		return;
	}
	void *gpu = ((void *(*)(id, SEL))objc_msgSend)(b, sel_registerName("virtualAddress"));
	unsigned long len = ((unsigned long (*)(id, SEL))objc_msgSend)(b, sel_registerName("mirrorLength"));
	if (gpu == NULL || len == 0) {
		return;
	}
	rw_mirror_put(obj, mirror, gpu, (size_t)len);
	pthread_mutex_lock(&rw_mirror_lock);
	for (int i = 0; i < rw_mirror_cap; i++) {
		if (rw_mirror_tab[i].obj == obj) {
			rw_sync_entry_locked(&rw_mirror_tab[i], pname);
			break;
		}
	}
	pthread_mutex_unlock(&rw_mirror_lock);
}

static void
rw_nb_buf_set_mirror_len(id self, SEL sel, unsigned long len)
{
	if (orig_nb_buf_set_mirror_len != NULL) {
		orig_nb_buf_set_mirror_len(self, sel, len);
	}
	if (self != nil && len > 0) {
		void *mirror = ((void *(*)(id, SEL))objc_msgSend)(self, sel_registerName("mirror"));
		void *gpu = ((void *(*)(id, SEL))objc_msgSend)(self, sel_registerName("virtualAddress"));

		rw_mirror_put((void *)self, mirror, gpu, (size_t)len);
	}
}

static void
rw_nb_buf_dealloc(id self, SEL sel)
{
	rw_mirror_del((void *)self);
	if (orig_nb_buf_dealloc != NULL) {
		orig_nb_buf_dealloc(self, sel);
	}
}

static id
rw_nb_buf_new_tex(id self, SEL sel, id desc, unsigned long offset, unsigned long bpr)
{
	rw_sync_one_mirror((void *)self);
	return orig_nb_buf_new_tex != NULL ? orig_nb_buf_new_tex(self, sel, desc, offset, bpr) : nil;
}

static id
rw_nb_buf_new_ltex(id self, SEL sel, id desc, unsigned long offset, unsigned long bpr, unsigned long bpi)
{
	rw_sync_one_mirror((void *)self);
	return orig_nb_buf_new_ltex != NULL ? orig_nb_buf_new_ltex(self, sel, desc, offset, bpr, bpi) : nil;
}

static void
rw_nb_buf_did_mod(id self, SEL sel, struct rw_nsrange range)
{
	if (self != nil) {
		void *mirror = ((void *(*)(id, SEL))objc_msgSend)(self, sel_registerName("mirror"));

		if (mirror != NULL) {
			unsigned long mlen = ((unsigned long (*)(id, SEL))objc_msgSend)(
			    self, sel_registerName("mirrorLength"));
			void *gpu = ((void *(*)(id, SEL))objc_msgSend)(
			    self, sel_registerName("virtualAddress"));

			if (gpu != NULL && range.location < mlen) {
				unsigned long n = mlen - range.location;
				vm_size_t copied = 0;

				if (range.length < n) {
					n = range.length;
				}
				if (n == 0 || vm_read_overwrite(mach_task_self(),
				    (vm_address_t)((const uint8_t *)mirror + range.location),
				    (vm_size_t)n,
				    (vm_address_t)((uint8_t *)gpu + range.location),
				    &copied) == KERN_SUCCESS) {
					return;
				}
			}
			rw_sync_one_mirror((void *)self);
			return;
		}
	}
	if (orig_nb_buf_did_mod != NULL) {
		orig_nb_buf_did_mod(self, sel, range);
	}
}

static id
rw_new_buf_nocopy_impl(id self, SEL sel, const void *pointer, unsigned long length,
    unsigned long options, id deallocator,
    id (*orig_fn)(id, SEL, const void *, unsigned long, unsigned long, id))
{
	const char *pname = getprogname() != NULL ? getprogname() : "?";
	__block int cancelled = 0;
	id guard_dealloc = nil;
	id buf;

	if (orig_fn == NULL) {
		return nil;
	}
	if (pointer != NULL && length > 0) {
		rw_mirror_evict_range(pointer, (size_t)length);
	}
	if (deallocator != nil) {
		void (^blk)(void *, unsigned long) = (void (^)(void *, unsigned long))deallocator;
		void (^wrap)(void *, unsigned long) = ^(void *p, unsigned long len) {
			if (!__atomic_load_n(&cancelled, __ATOMIC_ACQUIRE)) {
				blk(p, len);
			}
		};
		guard_dealloc = (id)wrap;
	}
	buf = orig_fn(self, sel, pointer, length, options, guard_dealloc);
	if (buf != nil && pointer != NULL && length > 0) {
		void *mir = ((void *(*)(id, SEL))objc_msgSend)(buf, sel_registerName("mirror"));

		if (mir == NULL) {
			rw_tu_note_surface_fn fn_note = rw_get_tu_note_surface();

			if (fn_note != NULL) {
				static volatile int stale_log_cnt;

				if (__sync_fetch_and_add(&stale_log_cnt, 1) < 16) {
					say("redwood: mirror-fix: evicted stale surface false-positive ptr=%p len=%lu (%s)\n",
					    pointer, length, pname);
				}
				__atomic_store_n(&cancelled, 1, __ATOMIC_RELEASE);
				fn_note(0xffffffffu, pointer, 0);
				((void (*)(id, SEL))objc_msgSend)(buf, sel_registerName("release"));
				buf = orig_fn(self, sel, pointer, length, options, deallocator);
				if (buf != nil) {
					mir = ((void *(*)(id, SEL))objc_msgSend)(buf, sel_registerName("mirror"));
				}
			}
		}
		if (buf != nil && mir != NULL) {
			rw_sync_one_mirror((void *)buf);
		}
	}
	return buf;
}

static id
rw_nb_new_buf_nocopy(id self, SEL sel, const void *pointer, unsigned long length,
    unsigned long options, id deallocator)
{
	return rw_new_buf_nocopy_impl(self, sel, pointer, length, options, deallocator,
	    orig_nb_new_buf_nocopy);
}

static id
rw_dev_new_buf_nocopy(id self, SEL sel, const void *pointer, unsigned long length,
    unsigned long options, id deallocator)
{
	return rw_new_buf_nocopy_impl(self, sel, pointer, length, options, deallocator,
	    orig_dev_new_buf_nocopy);
}

static void
rw_nb_cb_commit(id self, SEL sel)
{
	rw_sync_mirrors();
	if (orig_nb_cb_commit != NULL) {
		orig_nb_cb_commit(self, sel);
	}
}

static void
rw_metal_apply_hooks(void)
{
	int nb_cnt = 0;
	int dev_cnt = 0;
	int nb_nocopy = 0;
	int dev_nocopy = 0;
	int mir_set = 0;
	int mir_dealloc = 0;
	int mir_commit = 0;
	int mir_tex = 0;
	int mir_ltex = 0;
	int mir_mod = 0;
	const char *pname = getprogname() != NULL ? getprogname() : "?";

	os_unfair_lock_lock(&rw_metal_lock);
	if (!rw_metal_nb_hooked) {
		Class nb = objc_getClass("NBDeviceMethods");
		if (nb != Nil) {
			nb_cnt = rw_metal_install_on(nb);
			rw_metal_nb_hooked = 1;
		}
	}
	if (!rw_metal_dev_hooked) {
		Class dev = objc_getClass("NativeBridgeMetalDevice");
		if (dev != Nil) {
			dev_cnt = rw_metal_install_on(dev);
			rw_metal_dev_hooked = 1;
		}
	}
	if (rw_metal_is_backboardd) {
		Class buf_probe = objc_getClass("NBBuffer");
		int has_legacy_mirror = (buf_probe != Nil &&
		    class_getInstanceMethod(buf_probe, sel_registerName("setMirrorLength:")) != NULL);
		if (buf_probe != Nil && !has_legacy_mirror && !rw_metal_mirror_hooked) {
			rw_metal_nb_nocopy_hooked = 1;
			rw_metal_dev_nocopy_hooked = 1;
			rw_metal_mirror_hooked = 1;
			say("redwood: metal mirror hooks skipped (%s): native m2v CopiedBuffers+0064\n", pname);
		}
		if (has_legacy_mirror && !rw_metal_nb_nocopy_hooked) {
			Class nb = objc_getClass("NBDeviceMethods");
			if (nb != Nil) {
				nb_nocopy = rw_hook_own_method(nb,
				    "newBufferWithBytesNoCopy:length:options:deallocator:",
				    (IMP)rw_nb_new_buf_nocopy, (IMP *)&orig_nb_new_buf_nocopy);
				rw_metal_nb_nocopy_hooked = 1;
			}
		}
		if (has_legacy_mirror && !rw_metal_dev_nocopy_hooked) {
			Class dev = objc_getClass("NativeBridgeMetalDevice");
			if (dev != Nil) {
				dev_nocopy = rw_hook_own_method(dev,
				    "newBufferWithBytesNoCopy:length:options:deallocator:",
				    (IMP)rw_dev_new_buf_nocopy, (IMP *)&orig_dev_new_buf_nocopy);
				rw_metal_dev_nocopy_hooked = 1;
			}
		}
		if (has_legacy_mirror && !rw_metal_mirror_hooked) {
			Class buf_cls = objc_getClass("NBBuffer");
			Class cb_cls = objc_getClass("NBCommandBuffer");
			if (buf_cls != Nil && cb_cls != Nil) {
				mir_set = rw_hook_class_method_inst(buf_cls, "setMirrorLength:",
				    (IMP)rw_nb_buf_set_mirror_len, (IMP *)&orig_nb_buf_set_mirror_len);
				mir_dealloc = rw_hook_own_method(buf_cls, "dealloc",
				    (IMP)rw_nb_buf_dealloc, (IMP *)&orig_nb_buf_dealloc);
				mir_tex = rw_hook_own_method(buf_cls,
				    "newTextureWithDescriptor:offset:bytesPerRow:",
				    (IMP)rw_nb_buf_new_tex, (IMP *)&orig_nb_buf_new_tex);
				mir_ltex = rw_hook_own_method(buf_cls,
				    "newLinearTextureWithDescriptor:offset:bytesPerRow:bytesPerImage:",
				    (IMP)rw_nb_buf_new_ltex, (IMP *)&orig_nb_buf_new_ltex);
				mir_mod = rw_hook_own_method(buf_cls, "didModifyRange:",
				    (IMP)rw_nb_buf_did_mod, (IMP *)&orig_nb_buf_did_mod);
				mir_commit = rw_hook_class_method_inst(cb_cls, "commit",
				    (IMP)rw_nb_cb_commit, (IMP *)&orig_nb_cb_commit);
				rw_metal_mirror_hooked = 1;
			}
		}
	}
	os_unfair_lock_unlock(&rw_metal_lock);

	if (nb_cnt > 0) {
		say("redwood: metal hooks on NBDeviceMethods (%s): %d/1\n", pname, nb_cnt);
	}
	if (dev_cnt > 0) {
		say("redwood: metal hooks on NativeBridgeMetalDevice (%s): %d/1\n", pname, dev_cnt);
	}
	if (mir_set > 0 || mir_dealloc > 0 || mir_commit > 0 ||
	    mir_tex > 0 || mir_ltex > 0 || mir_mod > 0 || nb_nocopy > 0 || dev_nocopy > 0) {
		say("redwood: metal mirror hooks (%s): set=%d dealloc=%d commit=%d tex=%d ltex=%d mod=%d nb_nc=%d dev_nc=%d\n",
		    pname, mir_set, mir_dealloc, mir_commit, mir_tex, mir_ltex, mir_mod, nb_nocopy, dev_nocopy);
	}
}

static void
rw_metal_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	rw_metal_apply_hooks();
}

static void
rw_metal_fixes(const char *name)
{
	if (name != NULL && (strncmp(name, "WidgetRenderer", 14) == 0 || strstr(name, "Widget") != NULL)) {
		setenv("NB_SINGLE_SAMPLE", "1", 0);
	}
	if (name != NULL && (strcmp(name, "SpringBoard") == 0 || strcmp(name, "iconservicesagent") == 0)) {
		setenv("FORCE_SOFTWARE_RENDERER", "1", 1);
		say("redwood: IconRendering FORCE_SOFTWARE_RENDERER=1 in %s\n", name);
	}
	rw_metal_is_backboardd = (name != NULL && strcmp(name, "backboardd") == 0);
	_dyld_register_func_for_add_image(rw_metal_image_added);
}
'''


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


TOUCH_HB_SECTION = r"""
static pthread_cond_t touch_hb_cond = PTHREAD_COND_INITIALIZER;
static IOHIDServiceClientRef touch_hb_screen;
static unsigned touch_hb_mask;
static uint32_t touch_hb_x[MAX_FINGERS], touch_hb_y[MAX_FINGERS];
static uint32_t touch_hb_down_x[MAX_FINGERS], touch_hb_down_y[MAX_FINGERS];
static uint64_t touch_hb_last_us;
static bool touch_hb_first;

static void *
touch_hb_thread(__unused void *arg)
{
	unsigned long hb_count = 0;

	pthread_setname_np("redwood touch hb");
	for (;;) {
		struct timespec rel;

		pthread_mutex_lock(&touch_lock);
		while (touch_hb_mask == 0) {
			pthread_cond_wait(&touch_hb_cond, &touch_lock);
		}
		rel.tv_sec = 0;
		rel.tv_nsec = touch_hb_first ? 4000000L : 32000000L;
		pthread_cond_timedwait_relative_np(&touch_hb_cond, &touch_lock, &rel);
		if (touch_hb_mask != 0 && touch_hb_screen != NULL) {
			uint64_t now_us = micros(mach_absolute_time());
			uint64_t min_gap = touch_hb_first ? 3500ULL : 30000ULL;

			if (now_us >= touch_hb_last_us + min_gap) {
				unsigned f = (unsigned)__builtin_ctz(touch_hb_mask);
				struct redwood_touch hb = {
					.time = mach_absolute_time(),
					.type = REDWOOD_TOUCH_MOVE,
					.finger = f,
					.x = touch_hb_x[f],
					.y = touch_hb_y[f],
				};

				send_touch_locked(touch_hb_screen, &hb);
				touch_hb_last_us = now_us;
				touch_hb_first = false;
				hb_count++;
				if (hb_count == 1 || hb_count == 20 || hb_count == 200) {
					say("redwood: input: stationary heartbeat #%lu (finger %u)\n", hb_count, f);
				}
			}
		}
		pthread_mutex_unlock(&touch_lock);
	}
	return NULL;
}
"""

SPOTLIGHT_SECTION = r"""
/* ---- SpotlightServices missing CoreML canned-model guard (trial-46) ---- */

static os_unfair_lock rw_sp_lock = OS_UNFAIR_LOCK_INIT;
static int rw_sp_enabled;
static int rw_sp_prs_hooked;
static int rw_sp_ml_hooked;
static const char *rw_sp_proc;

static void (*orig_prs_load_canned)(id, SEL, unsigned long long, id *);
static id (*orig_ss_init_specific_model)(id, SEL, id, id *);

static int
rw_spotlight_has_canned_model(void)
{
	return access("/System/Library/PrivateFrameworks/SpotlightServices.framework/spotlight_l2.mlmodelc", F_OK) == 0;
}

static void
rw_prs_load_canned(id self, SEL sel, unsigned long long mtype, id *err_out)
{
	static volatile int skip_log;

	if (!rw_spotlight_has_canned_model()) {
		if (err_out != NULL) {
			*err_out = nil;
		}
		if (__sync_fetch_and_add(&skip_log, 1) < 8) {
			say("redwood: SpotlightServices loadCannedModelWithType:%llu skipped (no mlmodelc)\n", mtype);
		}
		return;
	}
	if (orig_prs_load_canned != NULL) {
		orig_prs_load_canned(self, sel, mtype, err_out);
	}
}

static id
rw_ss_init_specific_model(id self, SEL sel, id model_name, id *err_out)
{
	static volatile int ml_skip_log;

	if (model_name == nil || !rw_spotlight_has_canned_model()) {
		if (err_out != NULL) {
			*err_out = nil;
		}
		if (__sync_fetch_and_add(&ml_skip_log, 1) < 8) {
			say("redwood: SpotlightServices initSpecificModel skipped (no mlmodelc)\n");
		}
		if (self != nil) {
			((void (*)(id, SEL))objc_msgSend)(self, sel_registerName("release"));
		}
		return nil;
	}
	return orig_ss_init_specific_model != NULL ? orig_ss_init_specific_model(self, sel, model_name, err_out) : nil;
}

static void
rw_spotlight_apply_hooks(void)
{
	int p_cnt = 0;
	int m_cnt = 0;

	if (!rw_sp_enabled) {
		return;
	}
	os_unfair_lock_lock(&rw_sp_lock);
	if (!rw_sp_prs_hooked) {
		Class prs = objc_getClass("PRSModelManager");
		if (prs != Nil) {
			p_cnt = rw_hook_class_method_inst(prs, "loadCannedModelWithType:error:",
			    (IMP)rw_prs_load_canned, (IMP *)&orig_prs_load_canned);
			rw_sp_prs_hooked = 1;
		}
	}
	if (!rw_sp_ml_hooked) {
		Class ml = objc_getClass("SSCoreMLInterface");
		if (ml != Nil) {
			m_cnt = rw_hook_class_method_inst(ml, "initSpecificModel:error:",
			    (IMP)rw_ss_init_specific_model, (IMP *)&orig_ss_init_specific_model);
			rw_sp_ml_hooked = 1;
		}
	}
	os_unfair_lock_unlock(&rw_sp_lock);

	if (p_cnt > 0 || m_cnt > 0) {
		say("redwood: SpotlightServices hooks (%s): prs=%d ml=%d\n",
		    rw_sp_proc != NULL ? rw_sp_proc : "?", p_cnt, m_cnt);
	}
}

static void
rw_spotlight_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	rw_spotlight_apply_hooks();
}

static void
rw_spotlight_fixes(const char *name)
{
	if (name != NULL && (strcmp(name, "SpringBoard") == 0 ||
	    strcmp(name, "Spotlight") == 0 || strcmp(name, "searchd") == 0)) {
		rw_sp_proc = name;
		rw_sp_enabled = 1;
		say("redwood: SpotlightServices guard armed in %s\n", name);
		rw_spotlight_apply_hooks();
		_dyld_register_func_for_add_image(rw_spotlight_image_added);
	}
}
"""

SB_XPC_NOISE_SECTION = r'''
/* ---- SpringBoard XPC noise / haptic / CTServerConnection storm suppression (trial-48) ---- */

struct rw_ct_error {
	int32_t domain;
	int32_t error;
};

static volatile int g_sb_xpc_enabled;
static volatile int g_avh_hooked;
static volatile int g_uikb_hooked;
static volatile int g_tel_hooked;

static IMP orig_avh_setup_conn;
static IMP orig_uikb_activate;
static IMP orig_uikb_action;
static void (*orig_sb_tel_conn_err)(id, SEL, struct rw_ct_error);
static void (*orig_sb_tel_restart)(id, SEL);

static volatile int g_avh_suppressed;
static volatile int g_uikb_act_suppressed;
static volatile int g_tel_err_calls;
static volatile int g_tel_restart_calls;

static BOOL
rw_avh_setup_conn(id self, SEL sel, id options, id *error)
{
	(void)self;
	(void)sel;
	(void)options;
	if (error != NULL) {
		Class nsErrorCls = objc_getClass("NSError");
		if (nsErrorCls != Nil) {
			*error = ((id (*)(id, SEL, id, long, id))objc_msgSend)(
			    (id)nsErrorCls,
			    sel_registerName("errorWithDomain:code:userInfo:"),
			    (id)CFSTR("NSOSStatusErrorDomain"), (long)-4804, nil);
		} else {
			*error = nil;
		}
	}
	int n = __sync_add_and_fetch(&g_avh_suppressed, 1);
	if (n <= 8) {
		say("[redwood26] AVHapticClient setupConnectionWithOptions:error: -> NO (%d)\n", n);
	}
	return NO;
}

static void
rw_uikb_activate(id self, SEL sel, void (^block)(BOOL))
{
	(void)self;
	(void)sel;
	if (block != NULL) {
		block(NO);
	}
	int n = __sync_add_and_fetch(&g_uikb_act_suppressed, 1);
	if (n <= 4) {
		say("[redwood26] _UIKBFeedbackGenerator activateWithCompletionBlock: -> NO (%d)\n", n);
	}
}

static void
rw_uikb_action(id self, SEL sel, long type, long len, CGPoint loc)
{
	(void)self;
	(void)sel;
	(void)type;
	(void)len;
	(void)loc;
}

static void
rw_sb_tel_conn_err(id self, SEL sel, struct rw_ct_error err)
{
	int n = __sync_add_and_fetch(&g_tel_err_calls, 1);
	if (n == 1) {
		say("[redwood26] SBTelephonyManager _serverConnectionDidError:(%d,%d) pass #1\n",
		    err.domain, err.error);
		if (orig_sb_tel_conn_err != NULL) {
			orig_sb_tel_conn_err(self, sel, err);
		}
		return;
	}
	if (n == 2 || n == 20) {
		say("[redwood26] SBTelephonyManager _serverConnectionDidError:(%d,%d) suppressed (#%d)\n",
		    err.domain, err.error, n);
	}
}

static void
rw_sb_tel_restart(id self, SEL sel)
{
	int n = __sync_add_and_fetch(&g_tel_restart_calls, 1);
	if (n == 1) {
		say("[redwood26] SBTelephonyManager _handleTelephonyDaemonRestart pass #1\n");
		if (orig_sb_tel_restart != NULL) {
			orig_sb_tel_restart(self, sel);
		}
		return;
	}
	if (n == 2 || n == 20) {
		say("[redwood26] SBTelephonyManager _handleTelephonyDaemonRestart suppressed (#%d)\n", n);
	}
}

static void
rw_sb_xpc_apply_hooks(void)
{
	if (!g_sb_xpc_enabled) {
		return;
	}
	if (!g_avh_hooked) {
		Class avh = objc_getClass("AVHapticClient");
		if (avh != Nil && __sync_bool_compare_and_swap(&g_avh_hooked, 0, 1)) {
			int ok = rw_hook_class_method_inst(avh, "setupConnectionWithOptions:error:",
			    (IMP)rw_avh_setup_conn, &orig_avh_setup_conn);
			say("[redwood26] hook AVHapticClient setupConnectionWithOptions:error: -> %d\n", ok);
		}
	}
	if (!g_uikb_hooked) {
		Class uikb = objc_getClass("_UIKBFeedbackGenerator");
		if (uikb != Nil && __sync_bool_compare_and_swap(&g_uikb_hooked, 0, 1)) {
			int a1 = rw_hook_class_method_inst(uikb, "activateWithCompletionBlock:",
			    (IMP)rw_uikb_activate, &orig_uikb_activate);
			int a2 = rw_hook_class_method_inst(uikb, "actionOccurred:textLength:atLocation:",
			    (IMP)rw_uikb_action, &orig_uikb_action);
			say("[redwood26] hook _UIKBFeedbackGenerator activate=%d action=%d\n", a1, a2);
		}
	}
	if (!g_tel_hooked) {
		Class tel = objc_getClass("SBTelephonyManager");
		if (tel != Nil && __sync_bool_compare_and_swap(&g_tel_hooked, 0, 1)) {
			int t1 = rw_hook_class_method_inst(tel, "_serverConnectionDidError:",
			    (IMP)rw_sb_tel_conn_err, (IMP *)&orig_sb_tel_conn_err);
			int t2 = rw_hook_class_method_inst(tel, "_handleTelephonyDaemonRestart",
			    (IMP)rw_sb_tel_restart, (IMP *)&orig_sb_tel_restart);
			say("[redwood26] hook SBTelephonyManager err=%d restart=%d\n", t1, t2);
		}
	}
}

static void
rw_sb_xpc_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	rw_sb_xpc_apply_hooks();
}

static void
rw_sb_xpc_noise_fixes(const char *name)
{
	if (name != NULL && strcmp(name, "SpringBoard") == 0) {
		g_sb_xpc_enabled = 1;
		say("[redwood26] SpringBoard XPC noise suppression armed\n");
		rw_sb_xpc_apply_hooks();
		_dyld_register_func_for_add_image(rw_sb_xpc_image_added);
	}
}
'''


CRASH_RECORDER_SECTION = r'''
/* ---- Zero-overhead NSException & fatal signal flight recorder for apps/extensions/daemons (trial-57) ---- */

extern const void *_dyld_get_shared_cache_range(size_t *length);
#define RW_CACHE_BASE 0x180000000UL

typedef void (*rw_uncaught_exc_fn)(id exception);
static volatile int g_rw_crash_busy;
static volatile int g_rw_exc_hooked;
static rw_uncaught_exc_fn g_prev_exc_handler;
static const char *g_crash_proc_name = "?";

static uintptr_t
rw_crash_slide(void)
{
	size_t len = 0;
	const void *cache = _dyld_get_shared_cache_range(&len);

	if (cache != NULL && (uintptr_t)cache >= RW_CACHE_BASE) {
		return (uintptr_t)cache - RW_CACHE_BASE;
	}
	return 0;
}

static void
rw_crash_write_log(const char *msg, size_t len)
{
	int fd;

	if (msg == NULL || len == 0) {
		return;
	}
	if ((fd = open("/dev/console", O_WRONLY | O_NOCTTY)) >= 0) {
		(void)write(fd, msg, len);
		close(fd);
	}
	if ((fd = open("/private/var/tmp/crash.log", O_WRONLY | O_CREAT | O_APPEND | O_NOCTTY, 0644)) >= 0) {
		(void)write(fd, msg, len);
		close(fd);
	}
}

static void
rw_fatal_sig(int sig, siginfo_t *info, void *uap)
{
	void *frames[28];
	char msg[1400];
	uintptr_t slide;
	int n, k;

	(void)uap;
	if (__atomic_exchange_n(&g_rw_crash_busy, 1, __ATOMIC_ACQ_REL)) {
		signal(sig, SIG_DFL);
		raise(sig);
		return;
	}
	slide = rw_crash_slide();
	n = backtrace(frames, 28);
	k = snprintf(msg, sizeof(msg), "[redwood26-crash] %s[%d] SIG %d addr=%p slide=%#lx bt:",
	    g_crash_proc_name, (int)getpid(), sig, info != NULL ? info->si_addr : NULL, (unsigned long)slide);
	if (k < 0) {
		k = 0;
	}
	for (int i = 0; i < n && k < (int)sizeof(msg) - 24; i++) {
		uintptr_t addr = (uintptr_t)frames[i];
		uintptr_t unslid = (slide != 0 && addr >= slide) ? (addr - slide) : addr;
		int added = snprintf(msg + k, sizeof(msg) - (size_t)k, " %#lx", (unsigned long)unslid);
		if (added > 0) {
			k += added;
		}
	}
	if (k < (int)sizeof(msg) - 1) {
		msg[k++] = '\n';
	} else {
		msg[sizeof(msg) - 1] = '\n';
		k = (int)sizeof(msg);
	}
	rw_crash_write_log(msg, (size_t)k);
	signal(sig, SIG_DFL);
	raise(sig);
}

static const char *
rw_exc_cstr(id obj, const char *sel_name, const char *fallback)
{
	SEL s_resp = sel_registerName("respondsToSelector:");
	SEL s_utf8 = sel_registerName("UTF8String");
	SEL s = sel_registerName(sel_name);
	id str;

	if (obj == nil || !((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, s_resp, s)) {
		return fallback;
	}
	str = ((id (*)(id, SEL))objc_msgSend)(obj, s);
	if (str == nil || !((BOOL (*)(id, SEL, SEL))objc_msgSend)(str, s_resp, s_utf8)) {
		return fallback;
	}
	const char *res = ((const char *(*)(id, SEL))objc_msgSend)(str, s_utf8);
	return res != NULL ? res : fallback;
}

static void
rw_uncaught_exception_handler(id exc)
{
	char msg[1536];
	uintptr_t slide = rw_crash_slide();
	const char *ename = rw_exc_cstr(exc, "name", "?");
	const char *ereason = rw_exc_cstr(exc, "reason", "(nil)");
	int k = snprintf(msg, sizeof(msg), "[redwood26-exc] %s[%d] %s: %s | slide=%#lx bt:",
	    g_crash_proc_name, (int)getpid(), ename, ereason, (unsigned long)slide);

	if (k < 0) {
		k = 0;
	}
	if (exc != nil && ((BOOL (*)(id, SEL, SEL))objc_msgSend)(exc, sel_registerName("respondsToSelector:"),
	    sel_registerName("callStackReturnAddresses"))) {
		id addrs = ((id (*)(id, SEL))objc_msgSend)(exc, sel_registerName("callStackReturnAddresses"));
		if (addrs != nil) {
			unsigned long cnt = ((unsigned long (*)(id, SEL))objc_msgSend)(addrs, sel_registerName("count"));
			if (cnt > 28) {
				cnt = 28;
			}
			for (unsigned long i = 0; i < cnt && k < (int)sizeof(msg) - 24; i++) {
				id num = ((id (*)(id, SEL, unsigned long))objc_msgSend)(
				    addrs, sel_registerName("objectAtIndex:"), i);
				if (num != nil) {
					unsigned long addr = ((unsigned long (*)(id, SEL))objc_msgSend)(
					    num, sel_registerName("unsignedLongValue"));
					unsigned long unslid = (slide != 0 && addr >= slide) ? (addr - slide) : addr;
					int added = snprintf(msg + k, sizeof(msg) - (size_t)k, " %#lx", unslid);
					if (added > 0) {
						k += added;
					}
				}
			}
		}
	}
	if (k < (int)sizeof(msg) - 1) {
		msg[k++] = '\n';
	} else {
		msg[sizeof(msg) - 1] = '\n';
		k = (int)sizeof(msg);
	}
	rw_crash_write_log(msg, (size_t)k);
	if (g_prev_exc_handler != NULL) {
		g_prev_exc_handler(exc);
	}
}

static void
rw_try_arm_exc_handler(void)
{
	void (*set_fn)(rw_uncaught_exc_fn);
	rw_uncaught_exc_fn (*get_fn)(void);

	if (__atomic_load_n(&g_rw_exc_hooked, __ATOMIC_ACQUIRE)) {
		return;
	}
	set_fn = (void (*)(rw_uncaught_exc_fn))dlsym(RTLD_DEFAULT, "NSSetUncaughtExceptionHandler");
	if (set_fn != NULL && __sync_bool_compare_and_swap(&g_rw_exc_hooked, 0, 1)) {
		get_fn = (rw_uncaught_exc_fn (*)(void))dlsym(RTLD_DEFAULT, "NSGetUncaughtExceptionHandler");
		g_prev_exc_handler = get_fn != NULL ? get_fn() : NULL;
		set_fn(rw_uncaught_exception_handler);
	}
}

static void
rw_crash_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	rw_try_arm_exc_handler();
}

static void
rw_crash_recorder_init(const char *name)
{
	static const int fatal_sigs[] = { SIGABRT, SIGTRAP, SIGILL, SIGSEGV, SIGBUS, SIGSYS };
	struct sigaction sa;

	if (name == NULL || strcmp(name, "launchd") == 0 ||
	    strcmp(name, "launchd.ios") == 0 || strcmp(name, "backboardd") == 0) {
		return;
	}
	g_crash_proc_name = name;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = rw_fatal_sig;
	sa.sa_flags = SA_SIGINFO | SA_NODEFER | SA_RESETHAND;
	sigemptyset(&sa.sa_mask);
	for (size_t i = 0; i < sizeof(fatal_sigs) / sizeof(fatal_sigs[0]); i++) {
		struct sigaction old;
		if (sigaction(fatal_sigs[i], NULL, &old) == 0 && old.sa_handler == SIG_IGN) {
			continue;
		}
		sigaction(fatal_sigs[i], &sa, NULL);
	}
	rw_try_arm_exc_handler();
	_dyld_register_func_for_add_image(rw_crash_image_added);
}
'''


def main() -> None:
    src = SRC_C.read_text(encoding="utf-8")

    inc_anchor = "#include <dlfcn.h>\n"
    assert src.count(inc_anchor) == 1, "inc_anchor mismatch"
    src = src.replace(
        inc_anchor,
        inc_anchor + "#include <Block.h>\n#include <execinfo.h>\n#include <mach/mach.h>\n#include <mach-o/dyld.h>\n#include <time.h>\n",
        1,
    )

    stack_old = "if (stack == 0 || stack >= BIG_STACK_MIN) {"
    assert src.count(stack_old) == 1, "stack_old mismatch"
    src = src.replace(stack_old, "if (stack < BIG_STACK_MIN) {", 1)

    ui_anchor = '\t\t"iconservicesagent",\n\t};'
    assert src.count(ui_anchor) == 1, "ui_anchor mismatch"
    src = src.replace(
        ui_anchor,
        '\t\t"iconservicesagent",\n'
        '\t\t"Preferences",\n'
        '\t\t"Photos",\n'
        '\t\t"PhotosUIService",\n'
        '\t\t"MobileSlideShow",\n'
        '\t\t"Spotlight",\n'
        '\t\t"MobileCal",\n'
        '\t\t"MobileSafari",\n'
        '\t\t"com.apple.WebKit.WebContent",\n'
        '\t\t"com.apple.WebKit.GPU",\n'
        '\t\t"com.apple.WebKit.Networking",\n'
        '\t\t"Maps",\n'
        '\t\t"MobileNotes",\n'
        '\t\t"Weather",\n'
        '\t\t"Calculator",\n'
        '\t\t"Reminders",\n'
        '\t\t"Contacts",\n'
        '\t\t"Files",\n'
        '\t\t"MobileTimer",\n'
        '\t\t"Passbook",\n'
        '\t\t"Passwords",\n'
        '\t\t"Compass",\n'
        '\t\t"Measure",\n'
        '\t\t"VoiceMemos",\n'
        '\t\t"assetsd",\n'
        '\t\t"remindd",\n'
        '\t};',
        1,
    )

    sb_anchor = '\tspringboard_fixes();\n\t\tnu_software_renderer_fix(name);'
    assert src.count(sb_anchor) == 1, "sb_anchor mismatch"
    src = src.replace(sb_anchor, '\tspringboard_fixes();\n\t\trw_cal_icon_fixes();\n\t\tnu_software_renderer_fix(name);', 1)

    ctor_anchor = "__attribute__((constructor))\nstatic void\nredwood26_init(void)"
    assert src.count(ctor_anchor) == 1, "ctor_anchor mismatch"
    src = src.replace(
        ctor_anchor,
        CAL_SECTION + "\n" + METAL_SECTION + "\n" + SPOTLIGHT_SECTION + "\n" + SB_XPC_NOISE_SECTION + "\n" + CRASH_RECORDER_SECTION + "\n" + ctor_anchor,
        1,
    )

    persona_anchor = "\tif (name != NULL) {\n\t\tpersona_fixes(name);\n\t}\n"
    assert src.count(persona_anchor) == 1, "persona_anchor mismatch"
    src = src.replace(
        persona_anchor,
        persona_anchor + "\trw_crash_recorder_init(name);\n\trw_metal_fixes(name);\n\trw_spotlight_fixes(name);\n\trw_sb_xpc_noise_fixes(name);\n",
        1,
    )

    touch_change_old = "\tuint32_t change = t->type == REDWOOD_TOUCH_MOVE ? DIGITIZER_POSITION : DIGITIZER_RANGE | DIGITIZER_TOUCH;"
    touch_change_new = (
        "\tuint32_t change = t->type == REDWOOD_TOUCH_MOVE ? DIGITIZER_POSITION\n"
        "\t    : t->type == REDWOOD_TOUCH_DOWN ? (DIGITIZER_RANGE | DIGITIZER_TOUCH | DIGITIZER_POSITION)\n"
        "\t    : (DIGITIZER_RANGE | DIGITIZER_TOUCH);"
    )
    assert src.count(touch_change_old) == 1, "touch_change_old mismatch"
    src = src.replace(touch_change_old, touch_change_new, 1)

    hb_decl_anchor = "static void script_start(IOHIDServiceClientRef screen, IOHIDServiceClientRef buttons);"
    assert src.count(hb_decl_anchor) == 1, "hb_decl_anchor mismatch"
    src = src.replace(hb_decl_anchor, TOUCH_HB_SECTION + "\n" + hb_decl_anchor, 1)

    hb_start_old = "\tscript_start(screen, buttons);\n"
    hb_start_new = (
        "\tscript_start(screen, buttons);\n"
        "\ttouch_hb_screen = screen;\n"
        "\t{\n"
        "\t\tpthread_t hb_thr;\n"
        "\t\tif (pthread_create(&hb_thr, NULL, touch_hb_thread, NULL) == 0) {\n"
        "\t\t\tpthread_detach(hb_thr);\n"
        "\t\t\tsay(\"redwood: input: touch heartbeat thread ready\\n\");\n"
        "\t\t}\n"
        "\t}\n"
    )
    assert src.count(hb_start_old) == 1, "hb_start_old mismatch"
    src = src.replace(hb_start_old, hb_start_new, 1)

    send_touch_old = (
        "\t\t} else {\n"
        "\t\t\tsend_touch(screen, &t);\n"
        "\t\t\tif (touch_latency) {"
    )
    send_touch_new = (
        "\t\t} else {\n"
        "\t\t\tpthread_mutex_lock(&touch_lock);\n"
        "\t\t\tsend_touch_locked(screen, &t);\n"
        "\t\t\tif (t.finger < MAX_FINGERS && t.finger != 9) {\n"
        "\t\t\t\ttouch_hb_last_us = micros(mach_absolute_time());\n"
        "\t\t\t\tif (t.type == REDWOOD_TOUCH_DOWN) {\n"
        "\t\t\t\t\tbool was_idle = (touch_hb_mask == 0);\n"
        "\t\t\t\t\ttouch_hb_mask |= (1u << t.finger);\n"
        "\t\t\t\t\ttouch_hb_x[t.finger] = t.x;\n"
        "\t\t\t\t\ttouch_hb_y[t.finger] = t.y;\n"
        "\t\t\t\t\ttouch_hb_down_x[t.finger] = t.x;\n"
        "\t\t\t\t\ttouch_hb_down_y[t.finger] = t.y;\n"
        "\t\t\t\t\ttouch_hb_first = true;\n"
        "\t\t\t\t\tif (was_idle) {\n"
        "\t\t\t\t\t\tpthread_cond_signal(&touch_hb_cond);\n"
        "\t\t\t\t\t}\n"
        "\t\t\t\t} else if (t.type == REDWOOD_TOUCH_MOVE) {\n"
        "\t\t\t\t\tif (touch_hb_mask & (1u << t.finger)) {\n"
        "\t\t\t\t\t\tuint32_t dx = t.x > touch_hb_down_x[t.finger] ? t.x - touch_hb_down_x[t.finger] : touch_hb_down_x[t.finger] - t.x;\n"
        "\t\t\t\t\t\tuint32_t dy = t.y > touch_hb_down_y[t.finger] ? t.y - touch_hb_down_y[t.finger] : touch_hb_down_y[t.finger] - t.y;\n"
        "\t\t\t\t\t\tif (dx > 600 || dy > 600) {\n"
        "\t\t\t\t\t\t\ttouch_hb_mask &= ~(1u << t.finger);\n"
        "\t\t\t\t\t\t\tif (touch_hb_mask == 0) {\n"
        "\t\t\t\t\t\t\t\ttouch_hb_first = false;\n"
        "\t\t\t\t\t\t\t}\n"
        "\t\t\t\t\t\t} else {\n"
        "\t\t\t\t\t\t\ttouch_hb_x[t.finger] = t.x;\n"
        "\t\t\t\t\t\t\ttouch_hb_y[t.finger] = t.y;\n"
        "\t\t\t\t\t\t\ttouch_hb_first = false;\n"
        "\t\t\t\t\t\t}\n"
        "\t\t\t\t\t}\n"
        "\t\t\t\t} else if (t.type == REDWOOD_TOUCH_UP) {\n"
        "\t\t\t\t\ttouch_hb_mask &= ~(1u << t.finger);\n"
        "\t\t\t\t\tif (touch_hb_mask == 0) {\n"
        "\t\t\t\t\t\ttouch_hb_first = false;\n"
        "\t\t\t\t\t}\n"
        "\t\t\t\t}\n"
        "\t\t\t}\n"
        "\t\t\tpthread_mutex_unlock(&touch_lock);\n"
        "\t\t\tif (touch_latency) {"
    )
    assert src.count(send_touch_old) == 1, "send_touch_old mismatch"
    src = src.replace(send_touch_old, send_touch_new, 1)

    OUT_C.write_text(src, encoding="utf-8")

    env = os.environ.copy()
    env["PATH"] = (
        "/root/hakios-nx789j/host-bin:"
        "/opt/unixnu-linux/CommandLineTools/usr/bin:"
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    )
    subprocess.run([
        "xnu-clang", "-arch", "arm64e",
        "-isysroot", str(IOS_SDK),
        "-O1", "-fblocks", "-dynamiclib",
        "-install_name", "/redwood/lib/libredwood26.dylib",
        f"-I{SRC_INC}",
        "-framework", "CoreFoundation",
        "-framework", "IOKit",
        "-framework", "IOSurface",
        "-lobjc",
        "-o", str(OUT_DYLIB),
        str(OUT_C),
        str(IOMFB_DYLIB),
    ], env=env, check=True)
    subprocess.run(["codesign", "-f", "-s", "-", str(OUT_DYLIB)], env=env, check=True)
    subprocess.run(["codesign", "-v", str(OUT_DYLIB)], env=env, check=True)

    STAGE_DIR.mkdir(parents=True, exist_ok=True)
    dst_c = STAGE_DIR / "inject26_t57.c"
    dst_dylib = STAGE_DIR / "libredwood26.dylib"
    shutil.copy2(OUT_C, dst_c)
    shutil.copy2(OUT_DYLIB, dst_dylib)
    os.chmod(dst_c, 0o644)
    os.chmod(dst_dylib, 0o755)
    print(f"BUILT {dst_dylib}: {dst_dylib.stat().st_size} B (sha256={sha256_file(dst_dylib)})")


if __name__ == "__main__":
    main()
