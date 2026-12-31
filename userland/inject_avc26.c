// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * inject_avc26.c -- NX789J iOS 26.6.2 (23G90) AVConference / FaceTime video compatibility dylib.
 *
 * Strictly scoped to /usr/sbin/avconferenced via /redwood/etc/inject.conf:
 *   ; /redwood/lib/libredwood26_avc.dylib avconferenced
 *
 * Root causes fixed (all silicon-verified against live 23G90 AVConference & VideoProcessing):
 *   1. Outbound video dropped 100% (Tx_fps=0.00, VCPCompressionSession DPB error -12902):
 *      avconferenced defaults to VCEncoderUsage=2 (FaceTime 1:1 -> VCP EncoderUsage=1),
 *      which forces VideoProcessing's Apple-AVE-proprietary 'ftvc' (VCP_H264) encoder mode.
 *      On SM8750 Qualcomm Iris VPU v3.5 (standard ITU-T H.264 via libredwood-vt.dylib),
 *      VCEncoderUsage=0 maps cleanly via AVConference's 7-entry lookup table (table[0]==0)
 *      to VCP EncoderUsage=0 (Apple's native PassthroughEncoder -> standard 'avc1' HW encode).
 *   2. Inbound video datamoshing/smearing + CH1 checksum mismatch:
 *      Stock V53AP advertises RVRA1 and CH1 in FLS2, causing the remote iPhone to resize
 *      mid-GOP (e.g. 659x380 -> 1920x1080) without IDR. Qualcomm Iris VPU v3.5 lacks Apple
 *      AVD's proprietary RVRA1 reference resampling. Stripping TX tokens (matching Apple's
 *      native usage=0 FLS2 so the remote iPhone's VCPDecompressionSession negotiates empty RX
 *      and decodes our standard ITU-T H.264 cleanly without control-byte -12909 errors) and
 *      stripping only RVRA1/VRAE/CH1 from RX preserves CR;FA;POS;HTS;EOD;RR;QP;SW; for
 *      symmetric bidirectional compatibility with stock iPhones and Screen Share.
 *   3. HEVC VCP encode -12908:
 *      VCPCompressionSessionCreate('hvc1', ...) fails with kVTCouldNotFindVideoEncoderErr (-12908)
 *      even at usage=0, so VCModeSpecificHardwareSettings reports HEVC unsupported to negotiate
 *      standard H.264 ('avc1') cleanly on Iris HW.
 *
 * Safety & hygiene invariants:
 *   - Strictly gated to progname == "avconferenced" (no-op in all other processes).
 *   - Opt-out via REDWOOD_AVC_FIX=0 (or off/false/no) for instant A/B verification.
 *   - Links ONLY public CoreFoundation and libobjc (no private framework links or text patching).
 *   - Interned immutable CFStringRef returns (zero autorelease pool dependency, zero leaks/UAF).
 */
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

#define RW_AVC_CANONICAL_FLS1 "FLS;"
#define RW_AVC_CANONICAL_FLS2 "FLS2;|CR;FA;POS;HTS;EOD;RR;QP;SW;"
#define RW_AVC_FALLBACK_FLS2  "FLS2;|FA;"
#define RW_AVC_FLS_BUF_CAP    512u
#define RW_AVC_INTERN_CAP     16u

/* ---- Pure-C decision & sanitization helpers (shared verbatim with host ASan+UBSan tests) ---- */

static inline bool
rw_avc_is_target_process(const char *progname)
{
	return progname != NULL && strcmp(progname, "avconferenced") == 0;
}

static inline bool
rw_avc_env_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return true;
	}
	if (strcmp(env_val, "0") == 0 ||
	    strcmp(env_val, "off") == 0 ||
	    strcmp(env_val, "OFF") == 0 ||
	    strcmp(env_val, "false") == 0 ||
	    strcmp(env_val, "FALSE") == 0 ||
	    strcmp(env_val, "no") == 0 ||
	    strcmp(env_val, "NO") == 0) {
		return false;
	}
	return true;
}

static inline bool
rw_avc_image_wants_probe(bool in_register, bool hook_installed, bool has_dylib_id, const char *base_name)
{
	if (in_register || hook_installed || !has_dylib_id || base_name == NULL || base_name[0] == '\0') {
		return false;
	}
	return strcmp(base_name, "AVConference") == 0;
}

static inline uint32_t
rw_avc_map_encoder_usage(uint32_t orig_usage)
{
	(void)orig_usage;
	/* AVConference _VideoTransmitter_CreateHandle table[0] == 0 -> VCP EncoderUsage=0. */
	return 0u;
}

static inline bool
rw_avc_rx_token_blocked(const char *tok, size_t len)
{
	if (len == 5u && memcmp(tok, "RVRA1", 5u) == 0) {
		return true;
	}
	if (len == 4u && memcmp(tok, "VRAE", 4u) == 0) {
		return true;
	}
	if (len == 3u && memcmp(tok, "CH1", 3u) == 0) {
		return true;
	}
	return false;
}

static inline bool
rw_avc_copy_literal(const char *lit, char *out, size_t cap)
{
	size_t n;

	if (out == NULL || cap == 0u) {
		return false;
	}
	n = strlen(lit);
	if (n + 1u > cap) {
		out[0] = '\0';
		return false;
	}
	memcpy(out, lit, n + 1u);
	return true;
}

/*
 * Sanitize an FLS2 string for symmetric non-RVRA/non-CH1 standard ITU-T H.264 operation:
 *   - Always empties the TX side (before '|') so remote iPhones negotiate empty RX and
 *     decode our EncoderUsage=0 Iris HW H.264 frames without VCP control-byte -12909 errors.
 *   - Strips RVRA1, VRAE, and CH1 tokens from the RX side (after '|'), preserving all other
 *     non-empty tokens (CR, FA, POS, HTS, EOD, RR, QP, SW, AR:..., XR:..., etc.).
 *   - Never emits an empty RX ("FLS2;|"), which would crash VCP NegotiationBitField_Create;
 *     falls back to RW_AVC_FALLBACK_FLS2 ("FLS2;|FA;") if all RX tokens were stripped, or
 *     RW_AVC_CANONICAL_FLS2 if input is NULL/malformed.
 */
static inline bool
rw_avc_sanitize_fls2(const char *in, char *out, size_t cap)
{
	const char *bar;
	const char *p;
	size_t pos;
	size_t kept_tokens = 0u;

	if (out == NULL || cap == 0u) {
		return false;
	}
	if (in == NULL || strncmp(in, "FLS2;", 5u) != 0) {
		return rw_avc_copy_literal(RW_AVC_CANONICAL_FLS2, out, cap);
	}
	bar = strchr(in + 5, '|');
	if (bar == NULL) {
		return rw_avc_copy_literal(RW_AVC_CANONICAL_FLS2, out, cap);
	}
	if (cap < 7u) {
		out[0] = '\0';
		return false;
	}
	memcpy(out, "FLS2;|", 6u);
	pos = 6u;

	p = bar + 1;
	while (*p != '\0') {
		const char *semi = strchr(p, ';');
		size_t tok_len = (semi != NULL) ? (size_t)(semi - p) : strlen(p);
		if (tok_len > 0u && !rw_avc_rx_token_blocked(p, tok_len)) {
			if (pos + tok_len + 2u > cap) {
				return rw_avc_copy_literal(RW_AVC_FALLBACK_FLS2, out, cap);
			}
			memcpy(out + pos, p, tok_len);
			pos += tok_len;
			out[pos++] = ';';
			kept_tokens++;
		}
		if (semi == NULL) {
			break;
		}
		p = semi + 1;
	}

	if (kept_tokens == 0u) {
		return rw_avc_copy_literal(RW_AVC_FALLBACK_FLS2, out, cap);
	}
	out[pos] = '\0';
	return true;
}

static inline bool
rw_avc_sanitize_fls1(const char *in, char *out, size_t cap)
{
	(void)in;
	return rw_avc_copy_literal(RW_AVC_CANONICAL_FLS1, out, cap);
}

#if !defined(RW_AVC_HOST_TEST) || defined(RW_AVC_MOCK_OBJC_TEST)

#ifndef RW_AVC_MOCK_OBJC_TEST
#include <CoreFoundation/CoreFoundation.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <objc/message.h>
#include <objc/runtime.h>
#endif
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint32_t (*rw_avc_usage_mode_fn_t)(id, SEL, unsigned char);
typedef id (*rw_avc_fls_getter_fn_t)(id, SEL);
typedef uint32_t (*rw_avc_u32_getter_fn_t)(id, SEL);
typedef void (*rw_avc_u32_setter_fn_t)(id, SEL, uint32_t);

static IMP g_orig_usage_for_mode = NULL;
static IMP g_orig_fls2_h264 = NULL;
static IMP g_orig_fls2_hevc = NULL;
static IMP g_orig_fls1_h264 = NULL;
static IMP g_orig_fls1_hevc = NULL;
static IMP g_orig_vcp_hevc_enc = NULL;
static IMP g_orig_vcp_hevc_dec = NULL;
static IMP g_orig_sup_hevc_enc = NULL;
static IMP g_orig_sup_hevc_dec = NULL;
static IMP g_orig_tx_cfg_get_usage = NULL;
static IMP g_orig_tx_cfg_set_usage = NULL;
static IMP g_orig_stream_cfg_get_usage = NULL;
static IMP g_orig_stream_cfg_set_usage = NULL;

static volatile int g_avc_inited = 0;
static volatile int g_avc_enabled = 1;
static pthread_mutex_t g_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_avc_hooks_installed = 0;
#ifndef RW_AVC_MOCK_OBJC_TEST
static int g_in_add_image_register = 0;
#endif

static pthread_mutex_t g_intern_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
	char text[RW_AVC_FLS_BUF_CAP];
	CFStringRef cf;
} g_fls_intern[RW_AVC_INTERN_CAP];
static size_t g_fls_intern_count = 0u;

static void
rw_avc_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void
rw_avc_log(const char *fmt, ...)
{
	char line[320];
	va_list ap;
	int n;
	int fd;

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
		fd = open("/dev/console", O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	} while (fd < 0 && errno == EINTR);
	if (fd >= 0) {
		ssize_t wr;
		do {
			wr = write(fd, line, (size_t)n);
		} while (wr < 0 && errno == EINTR);
		(void)wr;
		close(fd);
	}
}

static bool
rw_avc_cfstr_to_cstr(id obj, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (obj == nil || out == NULL || cap < 2u) {
		return false;
	}
	if (CFGetTypeID((CFTypeRef)obj) != CFStringGetTypeID()) {
		return false;
	}
	if (!CFStringGetCString((CFStringRef)obj, out, (CFIndex)cap, kCFStringEncodingUTF8)) {
		out[0] = '\0';
		return false;
	}
	return true;
}

static id
rw_avc_intern_fls2(const char *sanitized)
{
	CFStringRef result = NULL;

	if (sanitized == NULL || strcmp(sanitized, RW_AVC_CANONICAL_FLS2) == 0) {
		return (id)CFSTR(RW_AVC_CANONICAL_FLS2);
	}
	if (strcmp(sanitized, RW_AVC_FALLBACK_FLS2) == 0) {
		return (id)CFSTR(RW_AVC_FALLBACK_FLS2);
	}
	pthread_mutex_lock(&g_intern_lock);
	for (size_t i = 0u; i < g_fls_intern_count; i++) {
		if (strcmp(g_fls_intern[i].text, sanitized) == 0) {
			result = g_fls_intern[i].cf;
			break;
		}
	}
	if (result == NULL && g_fls_intern_count < RW_AVC_INTERN_CAP &&
	    strlen(sanitized) < sizeof(g_fls_intern[0].text)) {
		CFStringRef created = CFStringCreateWithCString(
		    kCFAllocatorDefault, sanitized, kCFStringEncodingUTF8);
		if (created != NULL) {
			size_t idx = g_fls_intern_count++;
			size_t n = strlen(sanitized);
			memcpy(g_fls_intern[idx].text, sanitized, n + 1u);
			g_fls_intern[idx].cf = created;
			result = created;
		}
	}
	pthread_mutex_unlock(&g_intern_lock);
	return result != NULL ? (id)result : (id)CFSTR(RW_AVC_CANONICAL_FLS2);
}

static id
rw_avc_run_fls2_hook(id self, SEL _cmd, IMP *orig_slot)
{
	IMP orig_imp = __atomic_load_n(orig_slot, __ATOMIC_ACQUIRE);
	id orig_val = orig_imp != NULL ? ((rw_avc_fls_getter_fn_t)orig_imp)(self, _cmd) : nil;
	char raw_buf[RW_AVC_FLS_BUF_CAP];
	char clean_buf[RW_AVC_FLS_BUF_CAP];
	const char *in_str = NULL;

	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) == 0) {
		return orig_val;
	}
	if (rw_avc_cfstr_to_cstr(orig_val, raw_buf, sizeof(raw_buf))) {
		in_str = raw_buf;
	}
	if (!rw_avc_sanitize_fls2(in_str, clean_buf, sizeof(clean_buf))) {
		return (id)CFSTR(RW_AVC_CANONICAL_FLS2);
	}
	return rw_avc_intern_fls2(clean_buf);
}

static uint32_t
hook_encoder_usage_for_mode(id self, SEL _cmd, unsigned char mode)
{
	IMP orig_imp = __atomic_load_n(&g_orig_usage_for_mode, __ATOMIC_ACQUIRE);
	uint32_t orig = orig_imp != NULL ? ((rw_avc_usage_mode_fn_t)orig_imp)(self, _cmd, mode) : 0u;

	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) == 0) {
		return orig;
	}
	return rw_avc_map_encoder_usage(orig);
}

static id
hook_fls2_h264(id self, SEL _cmd)
{
	return rw_avc_run_fls2_hook(self, _cmd, &g_orig_fls2_h264);
}

static id
hook_fls2_hevc(id self, SEL _cmd)
{
	return rw_avc_run_fls2_hook(self, _cmd, &g_orig_fls2_hevc);
}

static id
hook_fls1_h264(id self, SEL _cmd)
{
	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) == 0) {
		IMP orig_imp = __atomic_load_n(&g_orig_fls1_h264, __ATOMIC_ACQUIRE);
		return orig_imp != NULL ? ((rw_avc_fls_getter_fn_t)orig_imp)(self, _cmd) : nil;
	}
	return (id)CFSTR(RW_AVC_CANONICAL_FLS1);
}

static id
hook_fls1_hevc(id self, SEL _cmd)
{
	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) == 0) {
		IMP orig_imp = __atomic_load_n(&g_orig_fls1_hevc, __ATOMIC_ACQUIRE);
		return orig_imp != NULL ? ((rw_avc_fls_getter_fn_t)orig_imp)(self, _cmd) : nil;
	}
	return (id)CFSTR(RW_AVC_CANONICAL_FLS1);
}

static BOOL
hook_hevc_enc_no(id self, SEL _cmd)
{
	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) == 0) {
		IMP orig_imp = __atomic_load_n(&g_orig_vcp_hevc_enc, __ATOMIC_ACQUIRE);
		return orig_imp != NULL ? ((BOOL (*)(id, SEL))orig_imp)(self, _cmd) : NO;
	}
	return NO;
}

static BOOL
hook_hevc_dec_no(id self, SEL _cmd)
{
	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) == 0) {
		IMP orig_imp = __atomic_load_n(&g_orig_vcp_hevc_dec, __ATOMIC_ACQUIRE);
		return orig_imp != NULL ? ((BOOL (*)(id, SEL))orig_imp)(self, _cmd) : NO;
	}
	return NO;
}

static BOOL
hook_sup_hevc_enc_no(id self, SEL _cmd)
{
	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) == 0) {
		IMP orig_imp = __atomic_load_n(&g_orig_sup_hevc_enc, __ATOMIC_ACQUIRE);
		return orig_imp != NULL ? ((BOOL (*)(id, SEL))orig_imp)(self, _cmd) : NO;
	}
	return NO;
}

static BOOL
hook_sup_hevc_dec_no(id self, SEL _cmd)
{
	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) == 0) {
		IMP orig_imp = __atomic_load_n(&g_orig_sup_hevc_dec, __ATOMIC_ACQUIRE);
		return orig_imp != NULL ? ((BOOL (*)(id, SEL))orig_imp)(self, _cmd) : NO;
	}
	return NO;
}

static uint32_t
hook_tx_cfg_get_usage(id self, SEL _cmd)
{
	IMP orig_imp = __atomic_load_n(&g_orig_tx_cfg_get_usage, __ATOMIC_ACQUIRE);
	uint32_t orig = orig_imp != NULL ? ((rw_avc_u32_getter_fn_t)orig_imp)(self, _cmd) : 0u;

	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) == 0) {
		return orig;
	}
	return rw_avc_map_encoder_usage(orig);
}

static void
hook_tx_cfg_set_usage(id self, SEL _cmd, uint32_t usage)
{
	IMP orig_imp = __atomic_load_n(&g_orig_tx_cfg_set_usage, __ATOMIC_ACQUIRE);

	if (orig_imp == NULL) {
		return;
	}
	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) != 0) {
		usage = rw_avc_map_encoder_usage(usage);
	}
	((rw_avc_u32_setter_fn_t)orig_imp)(self, _cmd, usage);
}

static uint32_t
hook_stream_cfg_get_usage(id self, SEL _cmd)
{
	IMP orig_imp = __atomic_load_n(&g_orig_stream_cfg_get_usage, __ATOMIC_ACQUIRE);
	uint32_t orig = orig_imp != NULL ? ((rw_avc_u32_getter_fn_t)orig_imp)(self, _cmd) : 0u;

	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) == 0) {
		return orig;
	}
	return rw_avc_map_encoder_usage(orig);
}

static void
hook_stream_cfg_set_usage(id self, SEL _cmd, uint32_t usage)
{
	IMP orig_imp = __atomic_load_n(&g_orig_stream_cfg_set_usage, __ATOMIC_ACQUIRE);

	if (orig_imp == NULL) {
		return;
	}
	if (__atomic_load_n(&g_avc_enabled, __ATOMIC_ACQUIRE) != 0) {
		usage = rw_avc_map_encoder_usage(usage);
	}
	((rw_avc_u32_setter_fn_t)orig_imp)(self, _cmd, usage);
}

static bool
rw_avc_hook_class_method(const char *cls_name, const char *sel_name, IMP replacement, IMP *orig_out)
{
	Class cls;
	SEL sel;
	Method m;
	Class meta;
	Class super_meta;
	IMP cur_imp;

	if (cls_name == NULL || sel_name == NULL || replacement == NULL) {
		return false;
	}
	cls = objc_getClass(cls_name);
	sel = sel_registerName(sel_name);
	if (cls == Nil) {
		return false;
	}
	m = class_getClassMethod(cls, sel);
	if (m == NULL) {
		return false;
	}
	cur_imp = method_getImplementation(m);
	if (cur_imp == replacement) {
		return true;
	}
	meta = object_getClass((id)cls);
	if (meta == Nil) {
		return false;
	}
	super_meta = class_getSuperclass(meta);
	if (super_meta != Nil && class_getInstanceMethod(super_meta, sel) == m) {
		if (orig_out != NULL) {
			__atomic_store_n(orig_out, cur_imp, __ATOMIC_RELEASE);
		}
		return class_addMethod(meta, sel, replacement, method_getTypeEncoding(m)) != NO;
	}
	if (orig_out != NULL) {
		__atomic_store_n(orig_out, cur_imp, __ATOMIC_RELEASE);
	}
	method_setImplementation(m, replacement);
	return true;
}

static bool
rw_avc_hook_instance_method(const char *cls_name, const char *sel_name, IMP replacement, IMP *orig_out)
{
	Class cls;
	SEL sel;
	Method m;
	Class super_cls;
	IMP cur_imp;

	if (cls_name == NULL || sel_name == NULL || replacement == NULL) {
		return false;
	}
	cls = objc_getClass(cls_name);
	sel = sel_registerName(sel_name);
	if (cls == Nil) {
		return false;
	}
	m = class_getInstanceMethod(cls, sel);
	if (m == NULL) {
		return false;
	}
	cur_imp = method_getImplementation(m);
	if (cur_imp == replacement) {
		return true;
	}
	super_cls = class_getSuperclass(cls);
	if (super_cls != Nil && class_getInstanceMethod(super_cls, sel) == m) {
		if (orig_out != NULL) {
			__atomic_store_n(orig_out, cur_imp, __ATOMIC_RELEASE);
		}
		return class_addMethod(cls, sel, replacement, method_getTypeEncoding(m)) != NO;
	}
	if (orig_out != NULL) {
		__atomic_store_n(orig_out, cur_imp, __ATOMIC_RELEASE);
	}
	method_setImplementation(m, replacement);
	return true;
}

static int
rw_avc_try_arm_hooks(bool deferred)
{
	int count = 0;

	pthread_mutex_lock(&g_hook_lock);
	if (__atomic_load_n(&g_avc_hooks_installed, __ATOMIC_RELAXED) != 0) {
		pthread_mutex_unlock(&g_hook_lock);
		return 13;
	}
	if (objc_getClass("VCModeSpecificHardwareSettings") == Nil) {
		pthread_mutex_unlock(&g_hook_lock);
		return 0;
	}
	if (rw_avc_hook_class_method("VCModeSpecificHardwareSettings",
	        "encoderUsageTypeWithHardwareSettingsMode:",
	        (IMP)hook_encoder_usage_for_mode, &g_orig_usage_for_mode)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCModeSpecificHardwareSettings",
	        "featureListStringFixedPositionH264",
	        (IMP)hook_fls2_h264, &g_orig_fls2_h264)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCModeSpecificHardwareSettings",
	        "featureListStringFixedPositionHEVC",
	        (IMP)hook_fls2_hevc, &g_orig_fls2_hevc)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCModeSpecificHardwareSettings",
	        "featureListStringH264",
	        (IMP)hook_fls1_h264, &g_orig_fls1_h264)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCModeSpecificHardwareSettings",
	        "featureListStringHEVC",
	        (IMP)hook_fls1_hevc, &g_orig_fls1_hevc)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCModeSpecificHardwareSettings",
	        "vcpSupportsHEVCEncoder",
	        (IMP)hook_hevc_enc_no, &g_orig_vcp_hevc_enc)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCModeSpecificHardwareSettings",
	        "vcpSupportsHEVCDecoder",
	        (IMP)hook_hevc_dec_no, &g_orig_vcp_hevc_dec)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCModeSpecificHardwareSettings",
	        "supportVCPEncoderHEVC",
	        (IMP)hook_sup_hevc_enc_no, &g_orig_sup_hevc_enc)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCModeSpecificHardwareSettings",
	        "supportVCPDecoderHEVC",
	        (IMP)hook_sup_hevc_dec_no, &g_orig_sup_hevc_dec)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCVideoTransmitterConfig",
	        "encoderUsage",
	        (IMP)hook_tx_cfg_get_usage, &g_orig_tx_cfg_get_usage)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCVideoTransmitterConfig",
	        "setEncoderUsage:",
	        (IMP)hook_tx_cfg_set_usage, &g_orig_tx_cfg_set_usage)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCVideoStreamConfig",
	        "encoderUsage",
	        (IMP)hook_stream_cfg_get_usage, &g_orig_stream_cfg_get_usage)) {
		count++;
	}
	if (rw_avc_hook_instance_method("VCVideoStreamConfig",
	        "setEncoderUsage:",
	        (IMP)hook_stream_cfg_set_usage, &g_orig_stream_cfg_set_usage)) {
		count++;
	}
	if (count > 0) {
		__atomic_store_n(&g_avc_hooks_installed, 1, __ATOMIC_RELEASE);
	}
	pthread_mutex_unlock(&g_hook_lock);
	if (count > 0) {
		rw_avc_log("redwood_avc[avconferenced]: armed %d/13 AVConference hooks "
		    "(usage=0, non-RVRA/non-CH1 FLS2, HEVC=NO%s)\n",
		    count, deferred ? ", deferred=1" : "");
	}
	return count;
}

#ifndef RW_AVC_MOCK_OBJC_TEST
static const char *
rw_avc_image_dylib_base(const struct mach_header *mh)
{
	if (mh == NULL || mh->magic != MH_MAGIC_64) {
		return NULL;
	}
	const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
	if (mh64->ncmds == 0u || mh64->ncmds > 4096u || mh64->sizeofcmds > (4u * 1024u * 1024u)) {
		return NULL;
	}
	const uint8_t *cmd_base = (const uint8_t *)(mh64 + 1);
	const uint8_t *cmd_end = cmd_base + mh64->sizeofcmds;
	const uint8_t *cur = cmd_base;
	for (uint32_t i = 0u; i < mh64->ncmds; i++) {
		if ((size_t)(cmd_end - cur) < sizeof(struct load_command)) {
			return NULL;
		}
		const struct load_command *lc = (const struct load_command *)cur;
		if (lc->cmdsize < sizeof(struct load_command) ||
		    (size_t)(cmd_end - cur) < (size_t)lc->cmdsize) {
			return NULL;
		}
		if (lc->cmd == LC_ID_DYLIB && lc->cmdsize >= sizeof(struct dylib_command)) {
			const struct dylib_command *dc = (const struct dylib_command *)cur;
			uint32_t off = dc->dylib.name.offset;
			if (off >= sizeof(struct dylib_command) && off < lc->cmdsize) {
				const char *name = (const char *)(cur + off);
				size_t max_len = (size_t)(lc->cmdsize - off);
				if (memchr(name, '\0', max_len) != NULL) {
					const char *slash = strrchr(name, '/');
					return (slash != NULL && slash[1] != '\0') ? (slash + 1) : name;
				}
			}
			return NULL;
		}
		cur += lc->cmdsize;
	}
	return NULL;
}

static void
rw_avc_image_added(const struct mach_header *mh, intptr_t vmaddr_slide)
{
	(void)vmaddr_slide;
	bool in_reg = __atomic_load_n(&g_in_add_image_register, __ATOMIC_ACQUIRE) != 0;
	bool installed = __atomic_load_n(&g_avc_hooks_installed, __ATOMIC_ACQUIRE) != 0;
	if (in_reg || installed) {
		return;
	}
	const char *base = rw_avc_image_dylib_base(mh);
	if (!rw_avc_image_wants_probe(false, false, base != NULL, base)) {
		return;
	}
	(void)rw_avc_try_arm_hooks(true);
}

__attribute__((constructor))
static void
redwood_avc26_init(void)
{
	const char *pn = getprogname();

	if (!rw_avc_is_target_process(pn)) {
		return;
	}
	if (!__sync_bool_compare_and_swap(&g_avc_inited, 0, 1)) {
		return;
	}
	if (!rw_avc_env_enabled(getenv("REDWOOD_AVC_FIX"))) {
		__atomic_store_n(&g_avc_enabled, 0, __ATOMIC_RELEASE);
		rw_avc_log("redwood_avc[avconferenced]: disabled via REDWOOD_AVC_FIX=0\n");
		return;
	}
	if (rw_avc_try_arm_hooks(false) > 0) {
		return;
	}
	__atomic_store_n(&g_in_add_image_register, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_avc_image_added);
	__atomic_store_n(&g_in_add_image_register, 0, __ATOMIC_RELEASE);
	if (rw_avc_try_arm_hooks(true) == 0) {
		rw_avc_log("redwood_avc[avconferenced]: deferred pending AVConference load\n");
	}
}
#endif /* !RW_AVC_MOCK_OBJC_TEST */
#endif /* !RW_AVC_HOST_TEST || RW_AVC_MOCK_OBJC_TEST */
