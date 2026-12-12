#!/usr/bin/env python3
"""Wave 17 Host Verification Suite for SM8750 Iris VPU v3.5 Video Encoder/Decoder & E2E Tooling.

Gates:
  1. Static hygiene (pure LF, UTF-8, 0 legacy forbidden token, 0 PrivateFrameworks in Iris VT sources,
     Wave 17 core markers & wiring across iris_vt_encoder.c / iris_vt_decoder.c / iris_vt_plugin.c / iris_dec_test.c).
  2. Dual-compiler (clang + gcc, -Wall -Wextra -Werror) ASan + LSan + UBSan harness exercising:
     - REAL iris_vt_encoder.c (IRIS_VT_ENC_W17_HOST_TEST):
       * overflow-safe mach timebase ticks->us
       * BT.2020 / HLG / ARIB_STD_B67 / PQ / P3 colorimetry classification
       * HDR10 mdcv (24B) & clli (4B) validation, paramErr rejection on malformed lengths,
         copy_property readback, CVPixelBuffer attachment adoption
       * Format description creation with ChromaLocation=Left, FullRangeVideo, and HEVC fallback
         preservation when VTEncoderSessionCreateVideoFormatDescription fails
       * 50,000-step PTS/DTS monotonicity & B-frame reorder fuzz + live encoder PTS clamp
       * Terminal ioctl fault (EBADF/ENODEV/ENXIO/EPIPE/ESHUTDOWN) immediate dma_live=0/rpmh_active=0 teardown
       * start_session SetPixelBufferAttributes failure cleanup
     - REAL iris_vt_decoder.c + iris_vt_plugin.c (IRIS_VT_DEC_W17_HOST_TEST):
       * Colorimetry signature (primaries, transfer incl. ARIB_STD_B67, YCbCr matrix, mdcv/clli) &
         can_accept_format ABR transition rejection
       * Decoded CVPixelBufferRef HDR10/HLG/PQ/BT.2020/ChromaLocation attachment propagation,
         malformed mdcv/clli filtering, default HLG/PQ fallback, 0 CF refcount leaks
       * 50,000-step B-frame reorder guard fuzz + live I0/P3/B1/B2 -> I0/B1/B2/P3 decode reorder
       * Terminal ioctl fault immediate CLOSE_SESSION + close(fd) (dma_live=0, rpmh_active=0, 0 double-emit),
         while transient EIO remains recoverable
       * Plugin 2-symbol registration (H8Register / HEVCH9EncoderRegister)
  3. Dual-compiler (clang + gcc) 4-thread TSan stress (setarch -R) on encoder + decoder -> 0 races, 0 leaks.
  4. verify_iris_video_e2e.py offline positive + 6 negative fault fixtures, HTML/MD static hygiene
     (0 <script>, 0 http(s)://, pure LF), and C-harness -> Python --series-stdin E2E round-trip.
  5. Real iOS arm64e PAC00 (-Wall -Wextra -Werror) cross-compile of libredwood-vt.dylib,
     iris_dec_test, and libredwood-torch26.dylib + codesign -v + otool -L + nm/strings gates.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
USERLAND_DIR = REPO_ROOT / "userland"
KERNEL_HDR_DIR = REPO_ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "sys"
VERIFY_SCRIPT = REPO_ROOT / "scripts" / "kernel" / "verify_iris_video_e2e.py"

FORBIDDEN_LEGACY = "anni" + "bale"

ENC_HARNESS_C = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---- Minimal CoreFoundation / CoreMedia / CoreVideo / VideoToolbox Mock ABI ---- */
typedef int32_t OSStatus;
typedef int32_t CVReturn;
typedef uint32_t OSType;
typedef uint32_t FourCharCode;
typedef uint32_t CMVideoCodecType;
typedef uint8_t Boolean;
typedef long CFIndex;
typedef unsigned long CFTypeID;
typedef unsigned long CFHashCode;
typedef uint32_t CFStringEncoding;
typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
typedef const struct mock_obj *CFStringRef;
typedef const struct mock_obj *CFNumberRef;
typedef const struct mock_obj *CFBooleanRef;
typedef const struct mock_obj *CFDataRef;
typedef const struct mock_obj *CFArrayRef;
typedef const struct mock_obj *CFDictionaryRef;
typedef struct mock_obj *CFMutableDictionaryRef;
typedef const struct mock_obj *CMFormatDescriptionRef;
typedef const struct mock_obj *CMVideoFormatDescriptionRef;
typedef struct mock_obj *CMBlockBufferRef;
typedef struct mock_obj *CMSampleBufferRef;
typedef struct mock_obj *CVImageBufferRef;
typedef struct mock_obj *CVPixelBufferRef;
typedef uint32_t VTEncodeInfoFlags;
typedef uint32_t CVAttachmentMode;
typedef struct OpaqueVTEncoderSession *VTEncoderSessionRef;
typedef void *VTEncodeFrameRef;

enum {
	noErr = 0,
	paramErr = -50,
	memFullErr = -108,
	kCVReturnSuccess = 0,
	kCMBlockBufferNoErr = 0,
	kCFNotFound = -1,
	kVTCouldNotFindVideoEncoderErr = -12908,
	kVTVideoEncoderMalfunctionErr = -12911,
	kVTVideoEncoderNotAvailableNowErr = -12912,
	kVTEncodeInfo_Asynchronous = 1,
	kVTEncodeInfo_FrameDropped = 2,
	kCFStringEncodingUTF8 = 0x08000100,
	kCFNumberSInt32Type = 3,
	kCFNumberSInt64Type = 4,
	kCFNumberFloat64Type = 6,
	kCFNumberDoubleType = 13,
	kCVPixelBufferLock_ReadOnly = 1,
	kCMVideoCodecType_H264 = 0x61766331u,
	kCMVideoCodecType_HEVC = 0x68766331u,
	kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange = 0x34323076u,
	kCVPixelFormatType_420YpCbCr8BiPlanarFullRange  = 0x34323066u,
	kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange = 0x78343230u,
	kCVPixelFormatType_420YpCbCr10BiPlanarFullRange  = 0x78663230u,
};

typedef struct { int32_t width; int32_t height; } CMVideoDimensions;
typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } CMTime;
typedef struct { CMTime duration; CMTime presentationTimeStamp; CMTime decodeTimeStamp; } CMSampleTimingInfo;

#define kCMTimeFlags_Valid 1u
#define CMTIME_IS_VALID(t) (((t).flags & kCMTimeFlags_Valid) != 0u)
#define CMTIME_IS_NUMERIC(t) (CMTIME_IS_VALID(t) && (t).timescale > 0)
static const CMTime kCMTimeInvalid = { 0, 0, 0, 0 };

static inline CMTime CMTimeMake(int64_t v, int32_t s) {
	CMTime t = { v, s, kCMTimeFlags_Valid, 0 };
	return t;
}

enum mock_kind {
	MK_STR = 1, MK_BOOL = 2, MK_NUM = 3, MK_DATA = 4, MK_ARR = 5,
	MK_DICT = 6, MK_FMT = 7, MK_BLK = 8, MK_SMP = 9, MK_PB = 10, MK_ENC = 11
};
#define MK_MAGIC 0x57313745u
#define MK_DICT_CAP 32

struct mock_obj {
	uint32_t magic;
	uint32_t kind;
	int32_t refcnt;
	bool heap;
	const char *str;
	bool bval;
	double nval;
	uint8_t *bytes;
	size_t blen;
	CFTypeRef arr[16];
	CFIndex arr_len;
	CFTypeRef keys[MK_DICT_CAP];
	CFTypeRef vals[MK_DICT_CAP];
	CFIndex dlen;
	/* FMT / SMP / PB / ENC extras */
	CMVideoCodecType codec;
	CMVideoDimensions dims;
	struct mock_obj *ext_dict;
	CMFormatDescriptionRef fmt;
	CMSampleTimingInfo timing;
	OSType pixfmt;
	uint8_t *y_buf;
	uint8_t *uv_buf;
	size_t y_stride;
	size_t uv_stride;
	void *derived;
	void (*finalize_fn)(CFTypeRef);
};

static pthread_mutex_t g_cf_mtx = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_cf_live = 0;

static struct mock_obj *mk_alloc(enum mock_kind k) {
	struct mock_obj *o = (struct mock_obj *)calloc(1, sizeof(*o));
	assert(o != NULL);
	o->magic = MK_MAGIC;
	o->kind = (uint32_t)k;
	o->refcnt = 1;
	o->heap = true;
	pthread_mutex_lock(&g_cf_mtx);
	g_cf_live++;
	pthread_mutex_unlock(&g_cf_mtx);
	return o;
}

static struct mock_obj g_true_obj  = { MK_MAGIC, MK_BOOL, 1000, false, "true",  true,  0, NULL, 0, {0}, 0, {0}, {0}, 0, 0, {0,0}, NULL, NULL, {{0,0,0,0},{0,0,0,0},{0,0,0,0}}, 0, NULL, NULL, 0, 0, NULL, NULL };
static struct mock_obj g_false_obj = { MK_MAGIC, MK_BOOL, 1000, false, "false", false, 0, NULL, 0, {0}, 0, {0}, {0}, 0, 0, {0,0}, NULL, NULL, {{0,0,0,0},{0,0,0,0},{0,0,0,0}}, 0, NULL, NULL, 0, 0, NULL, NULL };
#define kCFAllocatorDefault NULL
#define kCFBooleanTrue  (&g_true_obj)
#define kCFBooleanFalse (&g_false_obj)

/* Interned CFSTR pool (thread-safe) */
static struct mock_obj g_str_pool[256];
static size_t g_str_pool_n = 0;
static CFStringRef mk_cfstr(const char *s) {
	pthread_mutex_lock(&g_cf_mtx);
	for (size_t i = 0; i < g_str_pool_n; i++) {
		if (strcmp(g_str_pool[i].str, s) == 0) {
			CFStringRef r = &g_str_pool[i];
			pthread_mutex_unlock(&g_cf_mtx);
			return r;
		}
	}
	assert(g_str_pool_n < 256);
	struct mock_obj *o = &g_str_pool[g_str_pool_n++];
	memset(o, 0, sizeof(*o));
	o->magic = MK_MAGIC;
	o->kind = MK_STR;
	o->refcnt = 1000;
	o->heap = false;
	o->str = s;
	pthread_mutex_unlock(&g_cf_mtx);
	return o;
}
#define CFSTR(s) mk_cfstr(s)

static CFTypeID CFStringGetTypeID(void) { return MK_STR; }
static CFTypeID CFBooleanGetTypeID(void) { return MK_BOOL; }
static CFTypeID CFNumberGetTypeID(void) { return MK_NUM; }
static CFTypeID CFDataGetTypeID(void) { return MK_DATA; }
static CFTypeID CFArrayGetTypeID(void) { return MK_ARR; }
static CFTypeID CFDictionaryGetTypeID(void) { return MK_DICT; }
static CFTypeID CFGetTypeID(CFTypeRef p) {
	const struct mock_obj *o = (const struct mock_obj *)p;
	assert(o != NULL && o->magic == MK_MAGIC);
	return o->kind;
}

static CFTypeRef CFRetain(CFTypeRef p) {
	struct mock_obj *o = (struct mock_obj *)p;
	assert(o != NULL && o->magic == MK_MAGIC);
	if (o->heap) {
		pthread_mutex_lock(&g_cf_mtx);
		assert(o->refcnt > 0);
		o->refcnt++;
		pthread_mutex_unlock(&g_cf_mtx);
	}
	return p;
}

static void CFRelease(CFTypeRef p) {
	struct mock_obj *o = (struct mock_obj *)p;
	if (!o) return;
	assert(o->magic == MK_MAGIC);
	if (!o->heap) return;
	bool dead = false;
	pthread_mutex_lock(&g_cf_mtx);
	assert(o->refcnt > 0);
	o->refcnt--;
	if (o->refcnt == 0) {
		g_cf_live--;
		dead = true;
	}
	pthread_mutex_unlock(&g_cf_mtx);
	if (!dead) return;
	if (o->kind == MK_ENC && o->finalize_fn) {
		o->finalize_fn(o);
	}
	if (o->kind == MK_ARR) {
		for (CFIndex i = 0; i < o->arr_len; i++) CFRelease(o->arr[i]);
	} else if (o->kind == MK_DICT) {
		for (CFIndex i = 0; i < o->dlen; i++) {
			CFRelease(o->keys[i]);
			CFRelease(o->vals[i]);
		}
	} else if (o->kind == MK_FMT && o->ext_dict) {
		CFRelease(o->ext_dict);
	} else if (o->kind == MK_SMP) {
		if (o->fmt) CFRelease(o->fmt);
		if (o->ext_dict) CFRelease(o->ext_dict);
	} else if (o->kind == MK_PB) {
		if (o->ext_dict) CFRelease(o->ext_dict);
		free(o->y_buf);
		free(o->uv_buf);
	}
	free(o->bytes);
	free(o->derived);
	o->magic = 0;
	free(o);
}

static Boolean CFEqual(CFTypeRef a, CFTypeRef b) {
	if (a == b) return 1;
	if (!a || !b) return 0;
	const struct mock_obj *oa = (const struct mock_obj *)a;
	const struct mock_obj *ob = (const struct mock_obj *)b;
	if (oa->kind != ob->kind) return 0;
	if (oa->kind == MK_STR) return strcmp(oa->str, ob->str) == 0;
	if (oa->kind == MK_BOOL) return oa->bval == ob->bval;
	if (oa->kind == MK_DATA) return oa->blen == ob->blen && (oa->blen == 0 || memcmp(oa->bytes, ob->bytes, oa->blen) == 0);
	return 0;
}

static Boolean CFBooleanGetValue(CFBooleanRef b) { return b->bval ? 1 : 0; }
static Boolean CFStringGetCString(CFStringRef s, char *buf, CFIndex cap, CFStringEncoding enc) {
	(void)enc;
	if (!s || !buf || cap <= 0) return 0;
	size_t n = strlen(s->str);
	if ((CFIndex)n >= cap) return 0;
	memcpy(buf, s->str, n + 1);
	return 1;
}
typedef struct { CFIndex location; CFIndex length; } CFRange;
static CFRange CFStringFind(CFStringRef hay, CFStringRef needle, uint32_t opts) {
	(void)opts;
	const char *p = (hay && needle) ? strstr(hay->str, needle->str) : NULL;
	if (!p) return (CFRange){ kCFNotFound, 0 };
	return (CFRange){ (CFIndex)(p - hay->str), (CFIndex)strlen(needle->str) };
}

static CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *vp) {
	(void)a;
	struct mock_obj *o = mk_alloc(MK_NUM);
	if (t == kCFNumberSInt32Type) o->nval = (double)(*(const int32_t *)vp);
	else if (t == kCFNumberSInt64Type) o->nval = (double)(*(const int64_t *)vp);
	else o->nval = *(const double *)vp;
	return o;
}
static Boolean CFNumberGetValue(CFNumberRef n, int t, void *out) {
	if (!n || !out) return 0;
	if (t == kCFNumberSInt32Type) *(int32_t *)out = (int32_t)n->nval;
	else if (t == kCFNumberSInt64Type) *(int64_t *)out = (int64_t)n->nval;
	else *(double *)out = n->nval;
	return 1;
}

static CFDataRef CFDataCreate(CFAllocatorRef a, const uint8_t *buf, CFIndex len) {
	(void)a;
	struct mock_obj *o = mk_alloc(MK_DATA);
	o->blen = (size_t)(len > 0 ? len : 0);
	if (o->blen > 0) {
		o->bytes = (uint8_t *)malloc(o->blen);
		memcpy(o->bytes, buf, o->blen);
	}
	return o;
}
static CFIndex CFDataGetLength(CFDataRef d) { return d ? (CFIndex)d->blen : 0; }
static const uint8_t *CFDataGetBytePtr(CFDataRef d) { return d ? d->bytes : NULL; }

static int kCFTypeArrayCallBacks = 0;
static int kCFTypeDictionaryKeyCallBacks = 0;
static int kCFTypeDictionaryValueCallBacks = 0;

static CFArrayRef CFArrayCreate(CFAllocatorRef a, const void **vals, CFIndex n, const void *cb) {
	(void)a; (void)cb;
	struct mock_obj *o = mk_alloc(MK_ARR);
	assert(n <= 16);
	for (CFIndex i = 0; i < n; i++) o->arr[i] = CFRetain(vals[i]);
	o->arr_len = n;
	return o;
}
static CFIndex CFArrayGetCount(CFArrayRef a) { return a ? a->arr_len : 0; }
static const void *CFArrayGetValueAtIndex(CFArrayRef a, CFIndex idx) { return a->arr[idx]; }

static CFMutableDictionaryRef CFDictionaryCreateMutable(CFAllocatorRef a, CFIndex cap, const void *kcb, const void *vcb) {
	(void)a; (void)cap; (void)kcb; (void)vcb;
	return mk_alloc(MK_DICT);
}
static void CFDictionarySetValue(CFMutableDictionaryRef d, const void *k, const void *v) {
	for (CFIndex i = 0; i < d->dlen; i++) {
		if (CFEqual(d->keys[i], k)) {
			CFTypeRef old = d->vals[i];
			d->vals[i] = CFRetain(v);
			CFRelease(old);
			return;
		}
	}
	assert(d->dlen < MK_DICT_CAP);
	d->keys[d->dlen] = CFRetain(k);
	d->vals[d->dlen] = CFRetain(v);
	d->dlen++;
}
static CFDictionaryRef CFDictionaryCreate(CFAllocatorRef a, const void **ks, const void **vs, CFIndex n, const void *kcb, const void *vcb) {
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(a, n, kcb, vcb);
	for (CFIndex i = 0; i < n; i++) CFDictionarySetValue(d, ks[i], vs[i]);
	return d;
}
static CFMutableDictionaryRef CFDictionaryCreateMutableCopy(CFAllocatorRef a, CFIndex cap, CFDictionaryRef src) {
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(a, cap, NULL, NULL);
	if (src) {
		for (CFIndex i = 0; i < src->dlen; i++) CFDictionarySetValue(d, src->keys[i], src->vals[i]);
	}
	return d;
}
static const void *CFDictionaryGetValue(CFDictionaryRef d, const void *k) {
	if (!d) return NULL;
	for (CFIndex i = 0; i < d->dlen; i++) {
		if (CFEqual(d->keys[i], k)) return d->vals[i];
	}
	return NULL;
}
static void CFDictionaryApplyFunction(CFDictionaryRef d, void (*fn)(const void *, const void *, void *), void *ctx) {
	if (!d) return;
	for (CFIndex i = 0; i < d->dlen; i++) fn(d->keys[i], d->vals[i], ctx);
}

static CFStringRef CFStringCreateWithFormat(CFAllocatorRef a, CFDictionaryRef opt, CFStringRef fmt, ...) {
	(void)a; (void)opt; (void)fmt;
	struct mock_obj *o = mk_alloc(MK_STR);
	o->str = "<RedwoodIrisEncoder>";
	return o;
}

/* Well-known string constants */
#define kVTPropertyReadWriteStatusKey CFSTR("ReadWriteStatus")
#define kVTPropertyReadWriteStatus_ReadWrite CFSTR("ReadWrite")
#define kVTPropertyReadWriteStatus_ReadOnly CFSTR("ReadOnly")
#define kVTCompressionPropertyKey_AverageBitRate CFSTR("AverageBitRate")
#define kVTCompressionPropertyKey_DataRateLimits CFSTR("DataRateLimits")
#define kVTCompressionPropertyKey_ExpectedFrameRate CFSTR("ExpectedFrameRate")
#define kVTCompressionPropertyKey_MaxKeyFrameInterval CFSTR("MaxKeyFrameInterval")
#define kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration CFSTR("MaxKeyFrameIntervalDuration")
#define kVTCompressionPropertyKey_RealTime CFSTR("RealTime")
#define kVTCompressionPropertyKey_AllowFrameReordering CFSTR("AllowFrameReordering")
#define kVTCompressionPropertyKey_ProfileLevel CFSTR("ProfileLevel")
#define kVTCompressionPropertyKey_H264EntropyMode CFSTR("H264EntropyMode")
#define kVTCompressionPropertyKey_ColorPrimaries CFSTR("ColorPrimaries")
#define kVTCompressionPropertyKey_TransferFunction CFSTR("TransferFunction")
#define kVTCompressionPropertyKey_YCbCrMatrix CFSTR("YCbCrMatrix")
#define kVTCompressionPropertyKey_Quality CFSTR("Quality")
#define kVTCompressionPropertyKey_CleanAperture CFSTR("CleanAperture")
#define kVTCompressionPropertyKey_PixelAspectRatio CFSTR("PixelAspectRatio")
#define kVTCompressionPropertyKey_BaseLayerFrameRate CFSTR("BaseLayerFrameRate")
#define kVTCompressionPropertyKey_MoreFramesBeforeStart CFSTR("MoreFramesBeforeStart")
#define kVTCompressionPropertyKey_MoreFramesAfterEnd CFSTR("MoreFramesAfterEnd")
#define kVTCompressionPropertyKey_MaximizePowerEfficiency CFSTR("MaximizePowerEfficiency")
#define kVTCompressionPropertyKey_NumberOfPendingFrames CFSTR("NumberOfPendingFrames")
#define kVTCompressionPropertyKey_MaxFrameDelayCount CFSTR("MaxFrameDelayCount")
#define kVTCompressionPropertyKey_AllowTemporalCompression CFSTR("AllowTemporalCompression")
#define kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality CFSTR("PrioritizeEncodingSpeedOverQuality")
#define kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder CFSTR("UsingHardwareAcceleratedVideoEncoder")
#define kVTEncodeFrameOptionKey_ForceKeyFrame CFSTR("ForceKeyFrame")
#define kCMSampleAttachmentKey_NotSync CFSTR("NotSync")
#define kCMSampleAttachmentKey_DependsOnOthers CFSTR("DependsOnOthers")
#define kCMFormatDescriptionExtension_ColorPrimaries CFSTR("CVImageBufferColorPrimaries")
#define kCMFormatDescriptionExtension_TransferFunction CFSTR("CVImageBufferTransferFunction")
#define kCMFormatDescriptionExtension_YCbCrMatrix CFSTR("CVImageBufferYCbCrMatrix")
#define kCMFormatDescriptionExtension_FullRangeVideo CFSTR("FullRangeVideo")
#define kCMFormatDescriptionColorPrimaries_ITU_R_2020 CFSTR("ITU_R_2020")
#define kCMFormatDescriptionTransferFunction_ITU_R_2100_HLG CFSTR("ITU_R_2100_HLG")
#define kCMFormatDescriptionTransferFunction_SMPTE_ST_2084_PQ CFSTR("SMPTE_ST_2084_PQ")
#define kCMFormatDescriptionYCbCrMatrix_ITU_R_2020 CFSTR("ITU_R_2020")
#define kCVPixelBufferPixelFormatTypeKey CFSTR("PixelFormatType")
#define kCVPixelBufferWidthKey CFSTR("Width")
#define kCVPixelBufferHeightKey CFSTR("Height")
#define kCVPixelBufferIOSurfacePropertiesKey CFSTR("IOSurfaceProperties")
#define kCVPixelBufferBytesPerRowAlignmentKey CFSTR("BytesPerRowAlignment")
#define kVTVideoEncoder_IsHardwareAccelerated CFSTR("IsHardwareAccelerated")
#define kVTVideoEncoderInfo_Rating CFSTR("Rating")

/* Mock CoreMedia / CoreVideo / VideoToolbox functions */
static bool g_fail_vt_fmt_desc = false;
static bool g_fail_set_pb_attrs = false;
static pthread_mutex_t g_emit_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_emitted_cnt = 0;
static OSStatus g_last_emit_st = noErr;
static CMFormatDescriptionRef g_last_emit_fmt = NULL;
static CMTime g_last_emit_pts = {0, 0, 0, 0};
static int g_emit_pts_regressions = 0;
static bool g_have_emit_pts = false;

static OSStatus CMVideoFormatDescriptionCreateFromHEVCParameterSets(
    CFAllocatorRef a, size_t cnt, const uint8_t * const *ptrs, const size_t *lens,
    int nlen, CFDictionaryRef ext, CMFormatDescriptionRef *out) {
	(void)a; (void)cnt; (void)ptrs; (void)lens; (void)nlen;
	struct mock_obj *f = mk_alloc(MK_FMT);
	f->codec = kCMVideoCodecType_HEVC;
	if (ext) f->ext_dict = CFDictionaryCreateMutableCopy(NULL, 0, ext);
	*out = f;
	return noErr;
}
static OSStatus CMVideoFormatDescriptionCreateFromH264ParameterSets(
    CFAllocatorRef a, size_t cnt, const uint8_t * const *ptrs, const size_t *lens,
    int nlen, CMFormatDescriptionRef *out) {
	(void)a; (void)cnt; (void)ptrs; (void)lens; (void)nlen;
	struct mock_obj *f = mk_alloc(MK_FMT);
	f->codec = kCMVideoCodecType_H264;
	*out = f;
	return noErr;
}
static CFDictionaryRef CMFormatDescriptionGetExtensions(CMFormatDescriptionRef f) {
	return f ? f->ext_dict : NULL;
}
static OSStatus VTEncoderSessionCreateVideoFormatDescription(
    VTEncoderSessionRef s, CMVideoCodecType c, int32_t w, int32_t h,
    CFDictionaryRef ext, CMFormatDescriptionRef *out) {
	(void)s;
	if (g_fail_vt_fmt_desc) {
		*out = NULL;
		return -12905;
	}
	struct mock_obj *f = mk_alloc(MK_FMT);
	f->codec = c;
	f->dims.width = w;
	f->dims.height = h;
	if (ext) f->ext_dict = CFDictionaryCreateMutableCopy(NULL, 0, ext);
	*out = f;
	return noErr;
}
static OSStatus VTEncoderSessionSetPixelBufferAttributes(VTEncoderSessionRef s, CFDictionaryRef attrs) {
	(void)s; (void)attrs;
	return g_fail_set_pb_attrs ? paramErr : noErr;
}
static OSStatus VTEncoderSessionEmitEncodedFrame(VTEncoderSessionRef s, VTEncodeFrameRef fr,
    OSStatus st, VTEncodeInfoFlags flags, CMSampleBufferRef sb) {
	(void)s; (void)fr; (void)flags;
	pthread_mutex_lock(&g_emit_mtx);
	g_emitted_cnt++;
	g_last_emit_st = st;
	if (sb) {
		if (g_last_emit_fmt) CFRelease(g_last_emit_fmt);
		g_last_emit_fmt = sb->fmt ? (CMFormatDescriptionRef)CFRetain(sb->fmt) : NULL;
		CMTime p = sb->timing.presentationTimeStamp;
		if (CMTIME_IS_NUMERIC(p)) {
			if (g_have_emit_pts && (double)p.value / (double)p.timescale <= (double)g_last_emit_pts.value / (double)g_last_emit_pts.timescale) {
				g_emit_pts_regressions++;
			}
			g_last_emit_pts = p;
			g_have_emit_pts = true;
		}
	}
	pthread_mutex_unlock(&g_emit_mtx);
	return noErr;
}

static OSStatus CMBlockBufferCreateWithMemoryBlock(CFAllocatorRef a, void *mem, size_t len,
    CFAllocatorRef ba, void *cs, size_t off, size_t dlen, uint32_t fl, CMBlockBufferRef *out) {
	(void)a; (void)mem; (void)ba; (void)cs; (void)off; (void)dlen; (void)fl;
	struct mock_obj *b = mk_alloc(MK_BLK);
	b->bytes = (uint8_t *)calloc(1, len > 0 ? len : 1);
	b->blen = len;
	*out = b;
	return noErr;
}
static OSStatus CMBlockBufferReplaceDataBytes(const void *src, CMBlockBufferRef b, size_t off, size_t len) {
	memcpy(b->bytes + off, src, len);
	return noErr;
}
static OSStatus CMSampleBufferCreateReady(CFAllocatorRef a, CMBlockBufferRef b, CMFormatDescriptionRef fmt,
    CFIndex n, CFIndex nt, const CMSampleTimingInfo *ti, CFIndex ns, const size_t *sz, CMSampleBufferRef *out) {
	(void)a; (void)b; (void)n; (void)ns; (void)sz;
	struct mock_obj *s = mk_alloc(MK_SMP);
	s->fmt = fmt ? (CMFormatDescriptionRef)CFRetain(fmt) : NULL;
	if (nt > 0 && ti) s->timing = ti[0];
	s->ext_dict = CFDictionaryCreateMutable(NULL, 4, NULL, NULL);
	*out = s;
	return noErr;
}
static CFArrayRef CMSampleBufferGetSampleAttachmentsArray(CMSampleBufferRef s, Boolean create) {
	(void)create;
	/* Return static wrapper array pointing to s->ext_dict without leaking */
	static __thread struct mock_obj tls_arr;
	tls_arr.magic = MK_MAGIC;
	tls_arr.kind = MK_ARR;
	tls_arr.refcnt = 1000;
	tls_arr.heap = false;
	tls_arr.arr[0] = s->ext_dict;
	tls_arr.arr_len = 1;
	return &tls_arr;
}

static OSType CVPixelBufferGetPixelFormatType(CVPixelBufferRef pb) { return pb->pixfmt; }
static size_t CVPixelBufferGetWidth(CVPixelBufferRef pb) { return (size_t)pb->dims.width; }
static size_t CVPixelBufferGetHeight(CVPixelBufferRef pb) { return (size_t)pb->dims.height; }
static CVReturn CVPixelBufferLockBaseAddress(CVPixelBufferRef pb, uint32_t fl) { (void)pb; (void)fl; return kCVReturnSuccess; }
static CVReturn CVPixelBufferUnlockBaseAddress(CVPixelBufferRef pb, uint32_t fl) { (void)pb; (void)fl; return kCVReturnSuccess; }
static void *CVPixelBufferGetBaseAddressOfPlane(CVPixelBufferRef pb, size_t idx) { return idx == 0 ? pb->y_buf : pb->uv_buf; }
static size_t CVPixelBufferGetBytesPerRowOfPlane(CVPixelBufferRef pb, size_t idx) { return idx == 0 ? pb->y_stride : pb->uv_stride; }
static CFTypeRef CVBufferCopyAttachment(CVImageBufferRef pb, CFStringRef k, CVAttachmentMode *m) {
	if (m) *m = 0;
	const void *v = CFDictionaryGetValue(pb->ext_dict, k);
	return v ? CFRetain(v) : NULL;
}

static CFTypeID VTVideoEncoderGetClassID(void) { return MK_ENC; }
static OSStatus CMDerivedObjectCreate(CFAllocatorRef a, const void *vt, CFTypeID cid, CFTypeRef *out) {
	(void)a; (void)cid;
	struct mock_vtable_hdr { uintptr_t r; const struct { size_t v; size_t sz; void *init; void *inv; void (*fin)(CFTypeRef); } *base; };
	const struct mock_vtable_hdr *vh = (const struct mock_vtable_hdr *)vt;
	struct mock_obj *o = mk_alloc(MK_ENC);
	o->derived = calloc(1, vh->base->sz);
	o->finalize_fn = vh->base->fin;
	*out = o;
	return noErr;
}
static void *CMBaseObjectGetDerivedStorage(CFTypeRef obj) { return ((const struct mock_obj *)obj)->derived; }
static OSStatus VTRegisterVideoEncoderWithInfo(CMVideoCodecType c, CFDictionaryRef d,
    OSStatus (*fn)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *)) {
	(void)c; (void)d; (void)fn;
	return noErr;
}

/* ---- Mock /dev/redwood-iris Kernel Driver State (tracks dma_live, rpmh_active, fd_live) ---- */
#include "nx789j_iris.h"

static pthread_mutex_t g_drv_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_open_fds = 0;
static int g_active_sessions = 0;
static int g_dma_live = 0;
static int g_rpmh_active = 0;
static uint32_t g_next_sid = 100;
static int g_inject_enc_errno = 0;
static uint32_t g_last_open_color_packed = 0;
static uint32_t g_last_open_profile = 0;
static uint64_t g_enc_frames_total = 0;

static uint64_t iris_enc_now_us(void) { return 1000000ULL; }

static int iris_enc_sys_open(const char *path, int flags) {
	(void)path; (void)flags;
	pthread_mutex_lock(&g_drv_mtx);
	g_open_fds++;
	int fd = 40 + g_open_fds;
	pthread_mutex_unlock(&g_drv_mtx);
	return fd;
}
static int iris_enc_sys_close(int fd) {
	(void)fd;
	pthread_mutex_lock(&g_drv_mtx);
	assert(g_open_fds > 0);
	g_open_fds--;
	pthread_mutex_unlock(&g_drv_mtx);
	return 0;
}
static int iris_enc_sys_ioctl(int fd, unsigned long cmd, void *arg) {
	(void)fd;
	pthread_mutex_lock(&g_drv_mtx);
	if (cmd == IRIS_IOC_GET_INFO) {
		struct iris_device_info *in = (struct iris_device_info *)arg;
		in->version = 2;
		in->flags = IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT;
		in->codecs_mask = IRIS_CODEC_MASK_H264 | IRIS_CODEC_MASK_HEVC;
		in->max_width = 4096;
		in->max_height = 2160;
		in->fw_size = 3524608;
		pthread_mutex_unlock(&g_drv_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_OPEN_SESSION) {
		struct iris_session_params *sp = (struct iris_session_params *)arg;
		sp->session_id = ++g_next_sid;
		g_last_open_color_packed = sp->color_full_range;
		g_last_open_profile = sp->profile;
		g_active_sessions++;
		g_dma_live += 4;
		g_rpmh_active = 1;
		pthread_mutex_unlock(&g_drv_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_CLOSE_SESSION) {
		if (g_active_sessions > 0) g_active_sessions--;
		if (g_dma_live >= 4) g_dma_live -= 4;
		if (g_active_sessions == 0) g_rpmh_active = 0;
		pthread_mutex_unlock(&g_drv_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_ENCODE_FRAME) {
		if (g_inject_enc_errno != 0) {
			int e = g_inject_enc_errno;
			pthread_mutex_unlock(&g_drv_mtx);
			errno = e;
			return -1;
		}
		struct iris_encode_frame *req = (struct iris_encode_frame *)arg;
		if ((req->flags & IRIS_ENC_FLAG_DRAIN) != 0u) {
			req->flags = 0u;
			req->out_len = 0u;
			pthread_mutex_unlock(&g_drv_mtx);
			return 0;
		}
		/* Valid HEVC Annex-B: VPS(32) + SPS(33) + PPS(34) + IDR(19) */
		static const uint8_t hevc_bs[] = {
			0,0,0,1, 0x40,0x01,0x0c,0x01,
			0,0,0,1, 0x42,0x01,0x01,0x02,
			0,0,0,1, 0x44,0x01,0xc0,0x73,
			0,0,0,1, 0x26,0x01,0xaf,0x88,0x11,0x22
		};
		memcpy((void *)(uintptr_t)req->out_user_addr, hevc_bs, sizeof(hevc_bs));
		req->out_len = (uint32_t)sizeof(hevc_bs);
		req->out_tag = req->in_tag;
		req->flags = IRIS_ENC_OUT_ENCODED | IRIS_ENC_OUT_KEYFRAME;
		g_enc_frames_total++;
		pthread_mutex_unlock(&g_drv_mtx);
		return 0;
	}
	pthread_mutex_unlock(&g_drv_mtx);
	errno = ENOTTY;
	return -1;
}

#define IRIS_VT_HOST_TEST 1
#define IRIS_VT_ENC_LIFECYCLE_HOST_TEST 1
#define IRIS_VT_ENC_W17_HOST_TEST 1
#define IRIS_VT_PLUGIN_BUILD 1
#include "iris_vt_encoder.c"

static CVPixelBufferRef make_mock_pb(OSType fmt, uint32_t w, uint32_t h, bool attach_hdr) {
	struct mock_obj *pb = mk_alloc(MK_PB);
	pb->pixfmt = fmt;
	pb->dims.width = (int32_t)w;
	pb->dims.height = (int32_t)h;
	size_t bpp = (fmt == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange ||
	              fmt == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange) ? 2u : 1u;
	pb->y_stride = ((w * bpp) + 63u) & ~63u;
	pb->uv_stride = pb->y_stride;
	pb->y_buf = (uint8_t *)calloc(pb->y_stride * h, 1);
	pb->uv_buf = (uint8_t *)calloc(pb->uv_stride * (h / 2u), 1);
	pb->ext_dict = CFDictionaryCreateMutable(NULL, 8, NULL, NULL);
	if (attach_hdr) {
		uint8_t mdcv[24] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24 };
		uint8_t clli[4]  = { 0x03, 0xE8, 0x01, 0x90 };
		CFDataRef dm = CFDataCreate(NULL, mdcv, 24);
		CFDataRef dc = CFDataCreate(NULL, clli, 4);
		CFDictionarySetValue(pb->ext_dict, CFSTR("CVImageBufferColorPrimaries"), CFSTR("ITU_R_2020"));
		CFDictionarySetValue(pb->ext_dict, CFSTR("CVImageBufferTransferFunction"), CFSTR("SMPTE_ST_2084_PQ"));
		CFDictionarySetValue(pb->ext_dict, CFSTR("CVImageBufferYCbCrMatrix"), CFSTR("ITU_R_2020"));
		CFDictionarySetValue(pb->ext_dict, CFSTR("MasteringDisplayColorVolume"), dm);
		CFDictionarySetValue(pb->ext_dict, CFSTR("ContentLightLevelInfo"), dc);
		CFRelease(dm);
		CFRelease(dc);
	}
	return pb;
}

static void test_w17_enc_core_and_fuzz(void) {
	/* 1. Overflow-safe ticks -> us */
	assert(iris_enc_ticks_to_us_safe(24000000ULL, 125u, 3u) == 1000000ULL);
	assert(iris_enc_ticks_to_us_safe(UINT64_MAX - 10ULL, 125u, 3u) == UINT64_MAX / 1000ULL);
	assert(iris_enc_ticks_to_us_safe(10000ULL, 1u, 0u) == 10ULL);

	/* 2. Color space classifier incl. ARIB_STD_B67 / STD_B67 / B67 aliases */
	assert(iris_enc_color_space_from_names("ITU_R_2020", "SMPTE_ST_2084_PQ", "ITU_R_2020") == IRIS_COLOR_SPACE_BT2020_PQ);
	assert(iris_enc_color_space_from_names("ITU_R_2020", "ITU_R_2100_HLG", "ITU_R_2020") == IRIS_COLOR_SPACE_BT2020_HLG);
	assert(iris_enc_color_space_from_names("ITU_R_2020", "ARIB_STD_B67", "ITU_R_2020") == IRIS_COLOR_SPACE_BT2020_HLG);
	assert(iris_enc_color_space_from_names("P3_D65", "ITU_R_709_2", "ITU_R_709_2") == IRIS_COLOR_SPACE_P3_D65);
	assert(iris_enc_color_space_from_names("ITU_R_709_2", "ITU_R_709_2", "ITU_R_709_2") == IRIS_COLOR_SPACE_BT709);

	/* 3. MDCV/CLLI length checks & terminal errno classification */
	assert(iris_enc_hdr_mdcv_len_valid(24u) && !iris_enc_hdr_mdcv_len_valid(23u) && !iris_enc_hdr_mdcv_len_valid(0u));
	assert(iris_enc_hdr_clli_len_valid(4u) && !iris_enc_hdr_clli_len_valid(2u) && !iris_enc_hdr_clli_len_valid(8u));
	assert(iris_enc_errno_is_terminal(EBADF) && iris_enc_errno_is_terminal(ENODEV));
	assert(iris_enc_errno_is_terminal(ENXIO) && iris_enc_errno_is_terminal(EPIPE) && iris_enc_errno_is_terminal(ESHUTDOWN));
	assert(!iris_enc_errno_is_terminal(EIO) && !iris_enc_errno_is_terminal(EAGAIN));

	/* 4. 50,000-step PTS/DTS guard fuzz: IPPP clamp + B-frame reorder */
	struct iris_enc_pts_guard g;
	iris_enc_pts_guard_init(&g);
	uint32_t rng = 0x13572468u;
	int64_t prev_ns = -1;
	for (int i = 0; i < 50000; i++) {
		rng = rng * 1664525u + 1013904223u;
		int32_t scale = (rng & 1u) ? 600 : 90000;
		int64_t pv = (int64_t)((i / 2) * (scale / 30)) - (int64_t)((rng >> 4) % 5u);
		if (pv < 0) pv = 0;
		bool clamped = false, dts_bad = false;
		assert(iris_enc_pts_guard_step(&g, false, true, &pv, &scale, false, 0, 0, &clamped, &dts_bad));
		assert(!dts_bad);
		int64_t ns = 0;
		assert(iris_enc_time_to_ns_i64(pv, scale, &ns));
		if (i > 0) assert(ns > prev_ns);
		prev_ns = ns;
	}
	assert(g.frames_checked == 50000u && g.pts_clamps > 0u);

	/* B-frame allow_reordering=true: valid pyramid (I0 P3 B1 B2) vs DTS > PTS & DTS regression */
	iris_enc_pts_guard_init(&g);
	int64_t pts_seq[4] = { 0, 3000, 1000, 2000 };
	int64_t dts_seq[4] = { -1000, 0, 1000, 2000 };
	for (int i = 0; i < 4; i++) {
		int64_t pv = pts_seq[i];
		int32_t sc = 30000;
		bool cl = false, db = false;
		assert(iris_enc_pts_guard_step(&g, true, true, &pv, &sc, true, dts_seq[i], 30000, &cl, &db));
		assert(!cl && !db && pv == pts_seq[i]);
	}
	int64_t bad_p = 1500; int32_t sc = 30000; bool cl = false, db = false;
	assert(iris_enc_pts_guard_step(&g, true, true, &bad_p, &sc, true, 2500, 30000, &cl, &db));
	assert(db && g.dts_violations == 1u);
}

static void test_w17_enc_hdr_fallback_pts_and_teardown(void) {
	CFTypeRef obj = NULL;
	assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, NULL, &obj) == noErr && obj != NULL);
	uintptr_t fake_sess_buf[2] = { 0x1111, 0x2222 };
	VTEncoderSessionRef sess = (VTEncoderSessionRef)fake_sess_buf;
	CMVideoDimensions dims = { 1920, 1080 };

	/* 1. start_session rollback clears enc->session when SetPixelBufferAttributes fails */
	g_fail_set_pb_attrs = true;
	assert(iris_vt_enc_start_session(obj, sess, dims, NULL) == paramErr);
	struct iris_vt_encoder *enc = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(obj);
	assert(enc->session == NULL);
	g_fail_set_pb_attrs = false;

	assert(iris_vt_enc_start_session(obj, sess, dims, NULL) == noErr);

	/* 2. Malformed mdcv (16B) & clli (2B) rejected with paramErr; valid 24B/4B accepted & readable */
	uint8_t bad16[16] = {0};
	uint8_t bad2[2] = {0};
	CFDataRef d_bad16 = CFDataCreate(NULL, bad16, 16);
	CFDataRef d_bad2 = CFDataCreate(NULL, bad2, 2);
	assert(iris_vt_enc_set_property(obj, CFSTR("MasteringDisplayColorVolume"), d_bad16) == paramErr);
	assert(iris_vt_enc_set_property(obj, CFSTR("ContentLightLevelInfo"), d_bad2) == paramErr);
	CFRelease(d_bad16);
	CFRelease(d_bad2);

	/* 3. Adopt HDR10 24B mdcv + 4B clli from CVPixelBuffer & verify fallback format desc preserves them! */
	g_fail_vt_fmt_desc = true; /* Force HEVC fallback CMVideoFormatDescriptionCreateFromHEVCParameterSets */
	g_emitted_cnt = 0;
	g_emit_pts_regressions = 0;
	g_have_emit_pts = false;

	CVPixelBufferRef pb10 = make_mock_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange, 1920, 1080, true);
	VTEncodeInfoFlags ifl = 0;
	CMTime dur1 = CMTimeMake(1, 30);
	CMTime p1 = CMTimeMake(10, 30), p2 = CMTimeMake(10, 30), p3 = CMTimeMake(5, 30), p4 = CMTimeMake(20, 30);
	assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)(uintptr_t)1, pb10, &p1, &dur1, NULL, &ifl) == noErr);
	/* Duplicate & backwards PTS must be clamped forward so AVAssetWriter never sees regression */
	assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)(uintptr_t)2, pb10, &p2, &dur1, NULL, &ifl) == noErr);
	assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)(uintptr_t)3, pb10, &p3, &dur1, NULL, &ifl) == noErr);
	assert(g_emitted_cnt == 3 && g_emit_pts_regressions == 0);
	assert(enc->pts_guard.pts_clamps == 2u);
	assert(g_last_open_profile == IRIS_HEVC_PROFILE_MAIN10);
	assert(((g_last_open_color_packed & IRIS_COLOR_SPACE_MASK) >> IRIS_COLOR_SPACE_SHIFT) == IRIS_COLOR_SPACE_BT2020_PQ);
	assert((g_last_open_color_packed & IRIS_COLOR_FLAG_10BIT_P010) != 0u);

	/* Fallback format description MUST carry BT.2020 + PQ + 24B mdcv + 4B clli + ChromaLocation=Left */
	assert(g_last_emit_fmt != NULL && g_last_emit_fmt->ext_dict != NULL);
	assert(CFEqual(CFDictionaryGetValue(g_last_emit_fmt->ext_dict, CFSTR("CVImageBufferColorPrimaries")), CFSTR("ITU_R_2020")));
	assert(CFEqual(CFDictionaryGetValue(g_last_emit_fmt->ext_dict, CFSTR("CVImageBufferTransferFunction")), CFSTR("SMPTE_ST_2084_PQ")));
	assert(CFEqual(CFDictionaryGetValue(g_last_emit_fmt->ext_dict, CFSTR("CVImageBufferYCbCrMatrix")), CFSTR("ITU_R_2020")));
	assert(CFEqual(CFDictionaryGetValue(g_last_emit_fmt->ext_dict, CFSTR("CVImageBufferChromaLocationTopField")), CFSTR("Left")));
	assert(CFEqual(CFDictionaryGetValue(g_last_emit_fmt->ext_dict, CFSTR("CVImageBufferChromaLocationBottomField")), CFSTR("Left")));
	CFDataRef out_mdcv = (CFDataRef)CFDictionaryGetValue(g_last_emit_fmt->ext_dict, CFSTR("MasteringDisplayColorVolume"));
	CFDataRef out_clli = (CFDataRef)CFDictionaryGetValue(g_last_emit_fmt->ext_dict, CFSTR("ContentLightLevelInfo"));
	assert(out_mdcv != NULL && CFDataGetLength(out_mdcv) == 24);
	assert(out_clli != NULL && CFDataGetLength(out_clli) == 4);

	/* copy_property readback for colorimetry & HDR10 */
	CFTypeRef cp_out = NULL, md_out = NULL;
	assert(iris_vt_enc_copy_property(obj, CFSTR("ColorPrimaries"), NULL, &cp_out) == noErr && CFEqual(cp_out, CFSTR("ITU_R_2020")));
	assert(iris_vt_enc_copy_property(obj, CFSTR("MasteringDisplayColorVolume"), NULL, &md_out) == noErr && CFDataGetLength((CFDataRef)md_out) == 24);
	CFRelease(cp_out);
	CFRelease(md_out);
	g_fail_vt_fmt_desc = false;

	/* 4. Terminal fault (ENODEV) during encode_frame -> immediate close so dma_live=0 & rpmh_active=0 */
	g_inject_enc_errno = ENODEV;
	assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)(uintptr_t)4, pb10, &p4, &dur1, NULL, &ifl) == kVTVideoEncoderMalfunctionErr);
	assert(g_active_sessions == 0 && g_dma_live == 0 && g_rpmh_active == 0 && g_open_fds == 0);
	g_inject_enc_errno = 0;

	CFRelease(pb10);
	assert(iris_vt_enc_invalidate(obj) == noErr);
	CFRelease(obj);
	if (g_last_emit_fmt) { CFRelease(g_last_emit_fmt); g_last_emit_fmt = NULL; }
	assert(g_open_fds == 0 && g_active_sessions == 0 && g_dma_live == 0 && g_rpmh_active == 0);
}

#ifdef W17_TSAN_STRESS
struct enc_worker_arg { CFTypeRef obj; CVPixelBufferRef pb; int tid; };
static void *enc_tsan_worker(void *p) {
	struct enc_worker_arg *a = (struct enc_worker_arg *)p;
	for (int i = 0; i < 60; i++) {
		if (a->tid == 0) {
			VTEncodeInfoFlags fl = 0;
			CMTime pt = CMTimeMake(i + 1, 60);
			CMTime dt = CMTimeMake(1, 60);
			(void)iris_vt_enc_encode_frame(a->obj, (VTEncodeFrameRef)(uintptr_t)(i + 1),
			    a->pb, &pt, &dt, NULL, &fl);
		} else if (a->tid == 1) {
			CFTypeRef v = NULL;
			if (iris_vt_enc_copy_property(a->obj, CFSTR("ColorPrimaries"), NULL, &v) == noErr && v) CFRelease(v);
			CFStringRef dbg = iris_vt_enc_copy_debug_desc(a->obj);
			if (dbg) CFRelease(dbg);
		} else if (a->tid == 2) {
			(void)iris_vt_enc_complete_frames(a->obj, &kCMTimeInvalid);
		} else {
			if (i == 45) (void)iris_vt_enc_invalidate(a->obj);
			usleep(50);
		}
	}
	return NULL;
}

static void test_w17_enc_tsan_4t(void) {
	CFTypeRef obj = NULL;
	assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, NULL, &obj) == noErr);
	uintptr_t fake_sess[2] = { 1, 2 };
	CMVideoDimensions dims = { 1920, 1080 };
	assert(iris_vt_enc_start_session(obj, (VTEncoderSessionRef)fake_sess, dims, NULL) == noErr);
	CVPixelBufferRef pb = make_mock_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange, 1920, 1080, true);
	pthread_t th[4];
	struct enc_worker_arg args[4];
	for (int i = 0; i < 4; i++) {
		args[i].obj = obj; args[i].pb = pb; args[i].tid = i;
		assert(pthread_create(&th[i], NULL, enc_tsan_worker, &args[i]) == 0);
	}
	for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
	assert(iris_vt_enc_invalidate(obj) == noErr);
	CFRelease(pb);
	CFRelease(obj);
	if (g_last_emit_fmt) { CFRelease(g_last_emit_fmt); g_last_emit_fmt = NULL; }
	assert(g_open_fds == 0 && g_active_sessions == 0 && g_dma_live == 0 && g_rpmh_active == 0);
}
#endif

int main(void) {
	test_w17_enc_core_and_fuzz();
	test_w17_enc_hdr_fallback_pts_and_teardown();
#ifdef W17_TSAN_STRESS
	test_w17_enc_tsan_4t();
#endif
	assert(g_cf_live == 0);
	printf("ENC_W17_OK frames=%llu dma_live=%d rpmh_active=%d cf_live=%lld\n",
	    (unsigned long long)g_enc_frames_total, g_dma_live, g_rpmh_active, (long long)g_cf_live);
	return 0;
}
'''

DEC_HARNESS_C = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef int32_t OSStatus;
typedef int32_t CVReturn;
typedef uint32_t OSType;
typedef uint32_t CMVideoCodecType;
typedef uint8_t Boolean;
typedef long CFIndex;
typedef unsigned long CFTypeID;
typedef unsigned long CFHashCode;
typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
typedef const struct mock_obj *CFStringRef;
typedef const struct mock_obj *CFNumberRef;
typedef const struct mock_obj *CFBooleanRef;
typedef const struct mock_obj *CFDataRef;
typedef const struct mock_obj *CFArrayRef;
typedef const struct mock_obj *CFDictionaryRef;
typedef struct mock_obj *CFMutableDictionaryRef;
typedef const struct mock_obj *CMFormatDescriptionRef;
typedef const struct mock_obj *CMVideoFormatDescriptionRef;
typedef struct mock_obj *CMBlockBufferRef;
typedef struct mock_obj *CMSampleBufferRef;
typedef struct mock_obj *CVImageBufferRef;
typedef struct mock_obj *CVPixelBufferRef;
typedef uint32_t VTDecodeFrameFlags;
typedef uint32_t VTDecodeInfoFlags;
typedef uint32_t CVAttachmentMode;
typedef struct OpaqueVTDecoderSession *VTDecoderSessionRef;
typedef void *VTDecodeFrameRef;

enum {
	noErr = 0,
	paramErr = -50,
	memFullErr = -108,
	kCVReturnSuccess = 0,
	kCMBlockBufferNoErr = 0,
	kVTCouldNotFindVideoDecoderErr = -12906,
	kVTVideoDecoderUnsupportedDataFormatErr = -12910,
	kVTVideoDecoderMalfunctionErr = -12911,
	kVTVideoDecoderBadDataErr = -12909,
	kVTDecodeInfo_FrameDropped = 2,
	kCVAttachmentMode_ShouldPropagate = 1,
	kCFNumberSInt32Type = 3,
	kCMVideoCodecType_H264 = 0x61766331u,
	kCMVideoCodecType_HEVC = 0x68766331u,
	kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange = 0x34323076u,
	kCVPixelFormatType_420YpCbCr8BiPlanarFullRange  = 0x34323066u,
	kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange = 0x78343230u,
	kCVPixelFormatType_420YpCbCr10BiPlanarFullRange  = 0x78663230u,
};

typedef struct { int32_t width; int32_t height; } CMVideoDimensions;
typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } CMTime;
#define kCMTimeFlags_Valid 1u
#define CMTIME_IS_VALID(t) (((t).flags & kCMTimeFlags_Valid) != 0u)
#define CMTIME_IS_NUMERIC(t) (CMTIME_IS_VALID(t) && (t).timescale > 0)
static inline CMTime CMTimeMake(int64_t v, int32_t s) { CMTime t = { v, s, kCMTimeFlags_Valid, 0 }; return t; }

enum mock_kind {
	MK_STR = 1, MK_BOOL = 2, MK_NUM = 3, MK_DATA = 4, MK_ARR = 5,
	MK_DICT = 6, MK_FMT = 7, MK_BLK = 8, MK_SMP = 9, MK_PB = 10, MK_DEC = 11
};
#define MK_MAGIC 0x57313744u
#define MK_DICT_CAP 32

struct mock_obj {
	uint32_t magic;
	uint32_t kind;
	int32_t refcnt;
	bool heap;
	const char *str;
	bool bval;
	int32_t nval;
	uint8_t *bytes;
	size_t blen;
	CFTypeRef keys[MK_DICT_CAP];
	CFTypeRef vals[MK_DICT_CAP];
	CFIndex dlen;
	CMVideoCodecType codec;
	CMVideoDimensions dims;
	struct mock_obj *ext_dict;
	struct mock_obj *blk;
	CMTime pts;
	CMTime dts;
	uint8_t *y_buf;
	uint8_t *uv_buf;
	size_t y_stride;
	size_t uv_stride;
	void *derived;
	void (*finalize_fn)(CFTypeRef);
};

static pthread_mutex_t g_cf_mtx = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_cf_live = 0;

static struct mock_obj *mk_alloc(enum mock_kind k) {
	struct mock_obj *o = (struct mock_obj *)calloc(1, sizeof(*o));
	assert(o != NULL);
	o->magic = MK_MAGIC;
	o->kind = (uint32_t)k;
	o->refcnt = 1;
	o->heap = true;
	pthread_mutex_lock(&g_cf_mtx);
	g_cf_live++;
	pthread_mutex_unlock(&g_cf_mtx);
	return o;
}

static struct mock_obj g_true_obj  = { MK_MAGIC, MK_BOOL, 1000, false, "true",  true,  0, NULL, 0, {0}, {0}, 0, 0, {0,0}, NULL, NULL, {0,0,0,0}, {0,0,0,0}, NULL, NULL, 0, 0, NULL, NULL };
static __attribute__((unused)) struct mock_obj g_false_obj = { MK_MAGIC, MK_BOOL, 1000, false, "false", false, 0, NULL, 0, {0}, {0}, 0, 0, {0,0}, NULL, NULL, {0,0,0,0}, {0,0,0,0}, NULL, NULL, 0, 0, NULL, NULL };
#define kCFAllocatorDefault NULL
#define kCFBooleanTrue  (&g_true_obj)
#define kCFBooleanFalse (&g_false_obj)

static struct mock_obj g_str_pool[256];
static size_t g_str_pool_n = 0;
static CFStringRef mk_cfstr(const char *s) {
	pthread_mutex_lock(&g_cf_mtx);
	for (size_t i = 0; i < g_str_pool_n; i++) {
		if (strcmp(g_str_pool[i].str, s) == 0) {
			CFStringRef r = &g_str_pool[i];
			pthread_mutex_unlock(&g_cf_mtx);
			return r;
		}
	}
	assert(g_str_pool_n < 256);
	struct mock_obj *o = &g_str_pool[g_str_pool_n++];
	memset(o, 0, sizeof(*o));
	o->magic = MK_MAGIC;
	o->kind = MK_STR;
	o->refcnt = 1000;
	o->heap = false;
	o->str = s;
	pthread_mutex_unlock(&g_cf_mtx);
	return o;
}
#define CFSTR(s) mk_cfstr(s)

static CFTypeID CFStringGetTypeID(void) { return MK_STR; }
static CFTypeID CFBooleanGetTypeID(void) { return MK_BOOL; }
static CFTypeID CFDataGetTypeID(void) { return MK_DATA; }
static CFTypeID CFGetTypeID(CFTypeRef p) {
	const struct mock_obj *o = (const struct mock_obj *)p;
	assert(o != NULL && o->magic == MK_MAGIC);
	return o->kind;
}

static CFTypeRef CFRetain(CFTypeRef p) {
	struct mock_obj *o = (struct mock_obj *)p;
	assert(o != NULL && o->magic == MK_MAGIC);
	if (o->heap) {
		pthread_mutex_lock(&g_cf_mtx);
		assert(o->refcnt > 0);
		o->refcnt++;
		pthread_mutex_unlock(&g_cf_mtx);
	}
	return p;
}
static void CFRelease(CFTypeRef p) {
	struct mock_obj *o = (struct mock_obj *)p;
	if (!o) return;
	assert(o->magic == MK_MAGIC);
	if (!o->heap) return;
	bool dead = false;
	pthread_mutex_lock(&g_cf_mtx);
	assert(o->refcnt > 0);
	o->refcnt--;
	if (o->refcnt == 0) {
		g_cf_live--;
		dead = true;
	}
	pthread_mutex_unlock(&g_cf_mtx);
	if (!dead) return;
	if (o->kind == MK_DEC && o->finalize_fn) o->finalize_fn(o);
	if (o->kind == MK_DICT) {
		for (CFIndex i = 0; i < o->dlen; i++) { CFRelease(o->keys[i]); CFRelease(o->vals[i]); }
	} else if ((o->kind == MK_FMT || o->kind == MK_PB) && o->ext_dict) {
		CFRelease(o->ext_dict);
	}
	if (o->kind == MK_PB) { free(o->y_buf); free(o->uv_buf); }
	free(o->bytes);
	free(o->derived);
	o->magic = 0;
	free(o);
}
static Boolean CFEqual(CFTypeRef a, CFTypeRef b) {
	if (a == b) return 1;
	if (!a || !b) return 0;
	const struct mock_obj *oa = (const struct mock_obj *)a;
	const struct mock_obj *ob = (const struct mock_obj *)b;
	if (oa->kind != ob->kind) return 0;
	if (oa->kind == MK_STR) return strcmp(oa->str, ob->str) == 0;
	if (oa->kind == MK_BOOL) return oa->bval == ob->bval;
	if (oa->kind == MK_DATA) return oa->blen == ob->blen && (oa->blen == 0 || memcmp(oa->bytes, ob->bytes, oa->blen) == 0);
	return 0;
}
static Boolean CFBooleanGetValue(CFBooleanRef b) { return b->bval ? 1 : 0; }
static CFNumberRef CFNumberCreate(CFAllocatorRef a, int t, const void *vp) {
	(void)a; (void)t;
	struct mock_obj *o = mk_alloc(MK_NUM);
	o->nval = *(const int32_t *)vp;
	return o;
}
static CFDataRef CFDataCreate(CFAllocatorRef a, const uint8_t *buf, CFIndex len) {
	(void)a;
	struct mock_obj *o = mk_alloc(MK_DATA);
	o->blen = (size_t)(len > 0 ? len : 0);
	if (o->blen > 0) { o->bytes = (uint8_t *)malloc(o->blen); memcpy(o->bytes, buf, o->blen); }
	return o;
}
static CFIndex CFDataGetLength(CFDataRef d) { return d ? (CFIndex)d->blen : 0; }
static const uint8_t *CFDataGetBytePtr(CFDataRef d) { return d ? d->bytes : NULL; }

static int kCFTypeDictionaryKeyCallBacks = 0;
static int kCFTypeDictionaryValueCallBacks = 0;
static CFMutableDictionaryRef CFDictionaryCreateMutable(CFAllocatorRef a, CFIndex cap, const void *kcb, const void *vcb) {
	(void)a; (void)cap; (void)kcb; (void)vcb;
	return mk_alloc(MK_DICT);
}
static void CFDictionarySetValue(CFMutableDictionaryRef d, const void *k, const void *v) {
	for (CFIndex i = 0; i < d->dlen; i++) {
		if (CFEqual(d->keys[i], k)) {
			CFTypeRef old = d->vals[i];
			d->vals[i] = CFRetain(v);
			CFRelease(old);
			return;
		}
	}
	assert(d->dlen < MK_DICT_CAP);
	d->keys[d->dlen] = CFRetain(k);
	d->vals[d->dlen] = CFRetain(v);
	d->dlen++;
}
static CFDictionaryRef CFDictionaryCreate(CFAllocatorRef a, const void **ks, const void **vs, CFIndex n, const void *kcb, const void *vcb) {
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(a, n, kcb, vcb);
	for (CFIndex i = 0; i < n; i++) CFDictionarySetValue(d, ks[i], vs[i]);
	return d;
}
static const void *CFDictionaryGetValue(CFDictionaryRef d, const void *k) {
	if (!d) return NULL;
	for (CFIndex i = 0; i < d->dlen; i++) if (CFEqual(d->keys[i], k)) return d->vals[i];
	return NULL;
}
static CFStringRef CFStringCreateWithFormat(CFAllocatorRef a, CFDictionaryRef opt, CFStringRef fmt, ...) {
	(void)a; (void)opt; (void)fmt;
	struct mock_obj *o = mk_alloc(MK_STR);
	o->str = "<RedwoodIrisDecoder>";
	return o;
}

#define kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms CFSTR("SampleDescAtoms")
#define kCMFormatDescriptionExtension_FullRangeVideo CFSTR("FullRangeVideo")
#define kCMSampleAttachmentKey_NotSync CFSTR("NotSync")
#define kCVPixelBufferPixelFormatTypeKey CFSTR("PixelFormatType")
#define kCVPixelBufferWidthKey CFSTR("Width")
#define kCVPixelBufferHeightKey CFSTR("Height")
#define kCVPixelBufferIOSurfacePropertiesKey CFSTR("IOSurfaceProperties")
#define kVTVideoDecoder_IsHardwareAccelerated CFSTR("IsHardwareAccelerated")
#define kVTVideoDecoderInfo_Rating CFSTR("Rating")

static CMVideoCodecType CMFormatDescriptionGetMediaSubType(CMFormatDescriptionRef f) { return f->codec; }
static CMVideoDimensions CMVideoFormatDescriptionGetDimensions(CMVideoFormatDescriptionRef f) { return f->dims; }
static CFTypeRef CMFormatDescriptionGetExtension(CMFormatDescriptionRef f, CFStringRef k) {
	return (f && f->ext_dict) ? CFDictionaryGetValue(f->ext_dict, k) : NULL;
}
static CMBlockBufferRef CMSampleBufferGetDataBuffer(CMSampleBufferRef s) { return s->blk; }
static size_t CMBlockBufferGetDataLength(CMBlockBufferRef b) { return b->blen; }
static OSStatus CMBlockBufferGetDataPointer(CMBlockBufferRef b, size_t off, size_t *lat, size_t *tot, char **ptr) {
	(void)off; *lat = b->blen; *tot = b->blen; *ptr = (char *)b->bytes; return kCMBlockBufferNoErr;
}
static OSStatus CMBlockBufferCopyDataBytes(CMBlockBufferRef b, size_t off, size_t len, void *dst) {
	memcpy(dst, b->bytes + off, len); return kCMBlockBufferNoErr;
}
static CFArrayRef CMSampleBufferGetSampleAttachmentsArray(CMSampleBufferRef s, Boolean c) { (void)s; (void)c; return NULL; }
static CFIndex CFArrayGetCount(CFArrayRef a) { (void)a; return 0; }
static const void *CFArrayGetValueAtIndex(CFArrayRef a, CFIndex i) { (void)a; (void)i; return NULL; }
static CMTime CMSampleBufferGetPresentationTimeStamp(CMSampleBufferRef s) { return s->pts; }
static CMTime CMSampleBufferGetDecodeTimeStamp(CMSampleBufferRef s) { return s->dts; }

static void CVBufferSetAttachment(CVImageBufferRef pb, CFStringRef k, CFTypeRef v, CVAttachmentMode m) {
	(void)m;
	if (!pb->ext_dict) pb->ext_dict = CFDictionaryCreateMutable(NULL, 12, NULL, NULL);
	CFDictionarySetValue(pb->ext_dict, k, v);
}
static CVReturn CVPixelBufferLockBaseAddress(CVPixelBufferRef pb, uint32_t fl) { (void)pb; (void)fl; return kCVReturnSuccess; }
static CVReturn CVPixelBufferUnlockBaseAddress(CVPixelBufferRef pb, uint32_t fl) { (void)pb; (void)fl; return kCVReturnSuccess; }
static void *CVPixelBufferGetBaseAddressOfPlane(CVPixelBufferRef pb, size_t i) { return i == 0 ? pb->y_buf : pb->uv_buf; }
static size_t CVPixelBufferGetBytesPerRowOfPlane(CVPixelBufferRef pb, size_t i) { return i == 0 ? pb->y_stride : pb->uv_stride; }

static CFTypeID VTVideoDecoderGetClassID(void) { return MK_DEC; }
static OSStatus CMDerivedObjectCreate(CFAllocatorRef a, const void *vt, CFTypeID cid, CFTypeRef *out) {
	(void)a; (void)cid;
	struct mock_vtable_hdr { uintptr_t r; const struct { size_t v; size_t sz; void *init; void *inv; void (*fin)(CFTypeRef); } *base; };
	const struct mock_vtable_hdr *vh = (const struct mock_vtable_hdr *)vt;
	struct mock_obj *o = mk_alloc(MK_DEC);
	o->derived = calloc(1, vh->base->sz);
	o->finalize_fn = vh->base->fin;
	*out = o;
	return noErr;
}
static void *CMBaseObjectGetDerivedStorage(CFTypeRef obj) { return ((const struct mock_obj *)obj)->derived; }

static uint32_t g_reg_dec_cnt = 0;
static OSStatus VTRegisterVideoDecoderWithInfo(CMVideoCodecType c, CFDictionaryRef d,
    OSStatus (*fn)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *)) {
	(void)c; (void)d; (void)fn;
	g_reg_dec_cnt++;
	return noErr;
}
static OSStatus VTDecoderSessionSetPixelBufferAttributes(VTDecoderSessionRef s, CFDictionaryRef attrs) {
	(void)s; (void)attrs;
	return noErr;
}
static OSStatus VTDecoderSessionCreatePixelBuffer(VTDecoderSessionRef s, VTDecodeFrameRef fr, CVPixelBufferRef *out) {
	(void)s; (void)fr;
	struct mock_obj *pb = mk_alloc(MK_PB);
	pb->y_stride = 4096;
	pb->uv_stride = 4096;
	pb->y_buf = (uint8_t *)calloc(4096 * 1080, 1);
	pb->uv_buf = (uint8_t *)calloc(4096 * 540, 1);
	pb->ext_dict = CFDictionaryCreateMutable(NULL, 12, NULL, NULL);
	*out = pb;
	return noErr;
}

static pthread_mutex_t g_emit_mtx = PTHREAD_MUTEX_INITIALIZER;
struct emit_rec { VTDecodeFrameRef ref; OSStatus st; VTDecodeInfoFlags fl; CVPixelBufferRef pb; };
static struct emit_rec g_emits[256];
static int g_emit_cnt = 0;

static void clear_emits(void) {
	pthread_mutex_lock(&g_emit_mtx);
	for (int i = 0; i < g_emit_cnt; i++) {
		if (g_emits[i].pb) CFRelease(g_emits[i].pb);
	}
	g_emit_cnt = 0;
	pthread_mutex_unlock(&g_emit_mtx);
}

static OSStatus VTDecoderSessionEmitDecodedFrame(VTDecoderSessionRef s, VTDecodeFrameRef fr,
    OSStatus st, VTDecodeInfoFlags fl, CVImageBufferRef img) {
	(void)s;
	pthread_mutex_lock(&g_emit_mtx);
	if (g_emit_cnt < 256) {
		g_emits[g_emit_cnt].ref = fr;
		g_emits[g_emit_cnt].st = st;
		g_emits[g_emit_cnt].fl = fl;
		g_emits[g_emit_cnt].pb = img ? (CVPixelBufferRef)CFRetain(img) : NULL;
		g_emit_cnt++;
	}
	pthread_mutex_unlock(&g_emit_mtx);
	return noErr;
}

/* ---- Mock /dev/redwood-iris Decoder Driver (supports B-frame reorder & fault injection) ---- */
#include "nx789j_iris.h"

static pthread_mutex_t g_drv_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_open_fds = 0;
static int g_active_sessions = 0;
static int g_dma_live = 0;
static int g_rpmh_active = 0;
static uint32_t g_next_sid = 200;
static int g_dec_mode = 0; /* 0=1:1, 1=B-frame reorder (hold P, emit B first), 2=inject errno */
static int g_inject_errno = 0;
static uint64_t g_hold_tag = 0;
static uint64_t g_dec_frames_total = 0;

static int iris_dec_sys_open(const char *path, int flags) {
	(void)path; (void)flags;
	pthread_mutex_lock(&g_drv_mtx);
	g_open_fds++;
	int fd = 80 + g_open_fds;
	pthread_mutex_unlock(&g_drv_mtx);
	return fd;
}
static int iris_dec_sys_close(int fd) {
	(void)fd;
	pthread_mutex_lock(&g_drv_mtx);
	assert(g_open_fds > 0);
	g_open_fds--;
	pthread_mutex_unlock(&g_drv_mtx);
	return 0;
}
static int iris_dec_sys_ioctl(int fd, unsigned long cmd, void *arg) {
	(void)fd;
	pthread_mutex_lock(&g_drv_mtx);
	if (cmd == IRIS_IOC_GET_INFO) {
		struct iris_device_info *in = (struct iris_device_info *)arg;
		in->version = 2;
		in->flags = IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT;
		in->codecs_mask = IRIS_CODEC_MASK_H264 | IRIS_CODEC_MASK_HEVC;
		in->max_width = 4096;
		in->max_height = 2160;
		in->fw_size = 3524608;
		pthread_mutex_unlock(&g_drv_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_OPEN_SESSION) {
		struct iris_session_params *sp = (struct iris_session_params *)arg;
		sp->session_id = ++g_next_sid;
		g_active_sessions++;
		g_dma_live += 6;
		g_rpmh_active = 1;
		g_hold_tag = 0;
		pthread_mutex_unlock(&g_drv_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_CLOSE_SESSION) {
		if (g_active_sessions > 0) g_active_sessions--;
		if (g_dma_live >= 6) g_dma_live -= 6;
		if (g_active_sessions == 0) g_rpmh_active = 0;
		g_hold_tag = 0;
		pthread_mutex_unlock(&g_drv_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_FLUSH_SESSION) {
		if (g_dec_mode == 2 && g_inject_errno != 0) {
			int e = g_inject_errno;
			pthread_mutex_unlock(&g_drv_mtx);
			errno = e;
			return -1;
		}
		g_hold_tag = 0;
		pthread_mutex_unlock(&g_drv_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_DECODE_FRAME) {
		struct iris_decode_frame *req = (struct iris_decode_frame *)arg;
		if (g_dec_mode == 2 && g_inject_errno != 0) {
			int e = g_inject_errno;
			pthread_mutex_unlock(&g_drv_mtx);
			errno = e;
			return -1;
		}
		if ((req->flags & IRIS_FRAME_POLL) != 0u) {
			req->flags = 0u;
			req->out_tag = 0;
			pthread_mutex_unlock(&g_drv_mtx);
			return 0;
		}
		if ((req->flags & IRIS_FRAME_DRAIN) != 0u) {
			if (g_hold_tag != 0u) {
				req->flags = IRIS_FRAME_DECODED;
				req->out_tag = g_hold_tag;
				g_hold_tag = 0;
				g_dec_frames_total++;
			} else {
				req->flags = 0u;
			}
			pthread_mutex_unlock(&g_drv_mtx);
			return 0;
		}
		if (g_dec_mode == 1) {
			/* Reorder: hold tag==2 (P3), emit tag==1 (I0), tag==3 (B1), tag==4 (B2), then drain P3! */
			if (req->in_tag == 2u) {
				g_hold_tag = 2u;
				req->flags = IRIS_FRAME_NEED_MORE;
				req->out_tag = 0;
				pthread_mutex_unlock(&g_drv_mtx);
				return 0;
			}
		}
		req->flags = IRIS_FRAME_DECODED;
		req->out_tag = req->in_tag;
		g_dec_frames_total++;
		pthread_mutex_unlock(&g_drv_mtx);
		return 0;
	}
	pthread_mutex_unlock(&g_drv_mtx);
	errno = ENOTTY;
	return -1;
}

#define IRIS_VT_HOST_TEST 1
#define IRIS_VT_DEC_W17_HOST_TEST 1
#define IRIS_VT_PLUGIN_BUILD 1
#include "iris_vt_decoder.c"

static uint32_t g_enc_reg_cnt = 0;
void nx789j_vt_register_encoders(void) { g_enc_reg_cnt++; }
#include "iris_vt_plugin.c"

static struct mock_obj *make_hevc_fmt(bool p010, CFStringRef cp, CFStringRef tf, CFStringRef ym,
    size_t mdcv_len, size_t clli_len) {
	struct mock_obj *f = mk_alloc(MK_FMT);
	f->codec = kCMVideoCodecType_HEVC;
	f->dims.width = 1920;
	f->dims.height = 1080;
	f->ext_dict = CFDictionaryCreateMutable(NULL, 12, NULL, NULL);
	uint8_t hvcc[32];
	memset(hvcc, 0, sizeof(hvcc));
	hvcc[0] = 1; hvcc[16] = 1; /* 4:2:0 */
	hvcc[17] = p010 ? 2 : 0; hvcc[18] = p010 ? 2 : 0;
	hvcc[21] = 0xff; hvcc[22] = 1;
	hvcc[23] = 0x20; hvcc[24] = 0; hvcc[25] = 1; hvcc[26] = 0; hvcc[27] = 4;
	hvcc[28] = 0x40; hvcc[29] = 0x01; hvcc[30] = 0x0c; hvcc[31] = 0x01;
	CFDataRef d_hvcc = CFDataCreate(NULL, hvcc, sizeof(hvcc));
	const void *ak[1] = { CFSTR("hvcC") };
	const void *av[1] = { d_hvcc };
	CFDictionaryRef atoms = CFDictionaryCreate(NULL, ak, av, 1, NULL, NULL);
	CFDictionarySetValue(f->ext_dict, kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms, atoms);
	CFRelease(atoms);
	CFRelease(d_hvcc);
	if (cp) CFDictionarySetValue(f->ext_dict, CFSTR("CVImageBufferColorPrimaries"), cp);
	if (tf) CFDictionarySetValue(f->ext_dict, CFSTR("CVImageBufferTransferFunction"), tf);
	if (ym) CFDictionarySetValue(f->ext_dict, CFSTR("CVImageBufferYCbCrMatrix"), ym);
	if (mdcv_len > 0) {
		uint8_t *m = (uint8_t *)calloc(mdcv_len, 1);
		m[0] = 0x33;
		CFDataRef dm = CFDataCreate(NULL, m, (CFIndex)mdcv_len);
		CFDictionarySetValue(f->ext_dict, CFSTR("MasteringDisplayColorVolume"), dm);
		CFRelease(dm);
		free(m);
	}
	if (clli_len > 0) {
		uint8_t *c = (uint8_t *)calloc(clli_len, 1);
		c[0] = 0x03;
		CFDataRef dc = CFDataCreate(NULL, c, (CFIndex)clli_len);
		CFDictionarySetValue(f->ext_dict, CFSTR("ContentLightLevelInfo"), dc);
		CFRelease(dc);
		free(c);
	}
	return f;
}

static void test_w17_dec_core_and_fuzz(void) {
	/* 1. Color space classification & terminal errno */
	assert(iris_dec_classify_color_space(IRIS_DEC_CSIG_PRIM_2020 | IRIS_DEC_CSIG_TF_PQ, 10u) == IRIS_COLOR_SPACE_BT2020_PQ);
	assert(iris_dec_classify_color_space(IRIS_DEC_CSIG_PRIM_2020 | IRIS_DEC_CSIG_TF_HLG, 10u) == IRIS_COLOR_SPACE_BT2020_HLG);
	assert(iris_dec_classify_color_space(IRIS_DEC_CSIG_PRIM_2020 | IRIS_DEC_CSIG_HAS_MDCV, 10u) == IRIS_COLOR_SPACE_BT2020_PQ);
	assert(iris_dec_classify_color_space(IRIS_DEC_CSIG_PRIM_2020, 10u) == IRIS_COLOR_SPACE_BT2020_HLG);
	assert(iris_dec_classify_color_space(IRIS_DEC_CSIG_PRIM_P3, 8u) == IRIS_COLOR_SPACE_P3_D65);
	assert(iris_dec_classify_color_space(IRIS_DEC_CSIG_PRIM_709, 8u) == IRIS_COLOR_SPACE_BT709);
	assert(iris_dec_errno_is_terminal(EBADF) && iris_dec_errno_is_terminal(ENODEV) && iris_dec_errno_is_terminal(ESHUTDOWN));
	assert(!iris_dec_errno_is_terminal(EIO) && !iris_dec_errno_is_terminal(EAGAIN));

	/* 2. 50,000-step B-frame guard fuzz: pyramid groups [I0, P3, B1, B2] -> display [I0, B1, B2, P3] */
	struct iris_dec_bframe_guard g;
	iris_dec_bframe_guard_init(&g);
	const int64_t step_ns = 16666667LL; /* 60fps */
	for (int grp = 0; grp < 12500; grp++) {
		int64_t base = (int64_t)grp * 4LL * step_ns;
		int64_t in_pts[4] = { base, base + 3 * step_ns, base + step_ns, base + 2 * step_ns };
		int64_t in_dts[4] = { base - step_ns, base, base + step_ns, base + 2 * step_ns };
		for (int k = 0; k < 4; k++) {
			iris_dec_bframe_guard_on_submit(&g, true, in_pts[k], true, in_dts[k]);
		}
		for (int k = 0; k < 4; k++) {
			iris_dec_bframe_guard_on_emit(&g, true, base + (int64_t)k * step_ns, false);
		}
	}
	assert(g.submitted == 50000u && g.emitted == 50000u);
	assert(g.bframe_inputs == 12500u && g.dts_regressions == 0u && g.out_pts_regressions == 0u);
	assert(g.pending_depth == 0u && g.max_pending_depth == 4u);

	/* Regression detection check */
	iris_dec_bframe_guard_on_submit(&g, true, 1000, true, 2000); /* DTS > PTS */
	assert(g.dts_regressions == 1u);
	iris_dec_bframe_guard_on_emit(&g, true, 100, false); /* output PTS < last_out_pts_ns */
	assert(g.out_pts_regressions == 1u);
}

static void test_w17_dec_hdr_bframe_and_teardown(void) {
	/* 0. Plugin 2-symbol registration */
	g_reg_dec_cnt = 0;
	g_enc_reg_cnt = 0;
	H8Register();
	HEVCH9EncoderRegister();
	assert(g_reg_dec_cnt == 3u && g_enc_reg_cnt == 1u);

	/* 1. HDR10 PQ format -> decoded CVPixelBufferRef inherits BT.2020 + PQ + 24B mdcv + 4B clli + Chroma=Left */
	CFTypeRef obj = NULL;
	assert(iris_dec_create_instance(kCMVideoCodecType_HEVC, NULL, &obj) == noErr);
	uintptr_t fake_sess[2] = { 0xdead, 0xbeef };
	VTDecoderSessionRef sess = (VTDecoderSessionRef)fake_sess;

	struct mock_obj *fmt_pq = make_hevc_fmt(true, CFSTR("ITU_R_2020"), CFSTR("SMPTE_ST_2084_PQ"), CFSTR("ITU_R_2020"), 24, 4);
	struct mock_obj *fmt_hlg = make_hevc_fmt(true, CFSTR("ITU_R_2020"), CFSTR("ARIB_STD_B67"), CFSTR("ITU_R_2020"), 0, 0);
	struct mock_obj *fmt_bad_hdr = make_hevc_fmt(true, CFSTR("ITU_R_2020"), NULL, NULL, 20, 2); /* malformed mdcv/clli, missing tf -> HLG default */

	assert(iris_dec_vt_start_session(obj, sess, fmt_pq) == noErr);
	/* Same-resolution PQ -> HLG ABR transition MUST be rejected by can_accept_format() */
	assert(iris_dec_vt_can_accept_format(obj, fmt_pq) == true);
	assert(iris_dec_vt_can_accept_format(obj, fmt_hlg) == false);

	/* 2. B-frame reorder decode: submit I0(pts=0), P3(pts=3), B1(pts=1), B2(pts=2) -> display I0, B1, B2, P3 */
	uint8_t idr_bytes[] = { 0, 0, 0, 4, 0x26, 0x01, 0xaa, 0xbb };
	struct mock_obj blk = { MK_MAGIC, MK_BLK, 1000, false, NULL, false, 0, idr_bytes, sizeof(idr_bytes), {0}, {0}, 0, 0, {0,0}, NULL, NULL, {0,0,0,0}, {0,0,0,0}, NULL, NULL, 0, 0, NULL, NULL };
	struct mock_obj smp = { MK_MAGIC, MK_SMP, 1000, false, NULL, false, 0, NULL, 0, {0}, {0}, 0, 0, {0,0}, NULL, &blk, {0,0,0,0}, {0,0,0,0}, NULL, NULL, 0, 0, NULL, NULL };

	g_dec_mode = 1;
	clear_emits();
	int64_t pts_v[4] = { 0, 3, 1, 2 };
	int64_t dts_v[4] = { -1, 0, 1, 2 };
	for (int i = 0; i < 4; i++) {
		smp.pts = CMTimeMake(pts_v[i], 30);
		smp.dts = CMTimeMake(dts_v[i], 30);
		VTDecodeInfoFlags ifl = 0;
		assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)(i + 1), &smp, IRIS_DEC_FLAG_ASYNC, &ifl) == noErr);
	}
	assert(iris_dec_vt_finish_delayed_frames(obj) == noErr);
	assert(g_emit_cnt == 4);
	/* Verify display order: frame 1(I0), frame 3(B1), frame 4(B2), frame 2(P3) */
	assert(g_emits[0].ref == (VTDecodeFrameRef)(uintptr_t)1);
	assert(g_emits[1].ref == (VTDecodeFrameRef)(uintptr_t)3);
	assert(g_emits[2].ref == (VTDecodeFrameRef)(uintptr_t)4);
	assert(g_emits[3].ref == (VTDecodeFrameRef)(uintptr_t)2);

	struct iris_vt_decoder *dec = (struct iris_vt_decoder *)CMBaseObjectGetDerivedStorage(obj);
	assert(dec->bframe_guard.submitted == 4u && dec->bframe_guard.emitted == 4u);
	assert(dec->bframe_guard.bframe_inputs == 1u && dec->bframe_guard.dts_regressions == 0u);
	assert(dec->bframe_guard.out_pts_regressions == 0u && dec->bframe_guard.pending_depth == 0u);

	/* Verify HDR10 attachments on every decoded CVPixelBufferRef */
	for (int i = 0; i < 4; i++) {
		CVPixelBufferRef pb = g_emits[i].pb;
		assert(pb != NULL && pb->ext_dict != NULL);
		assert(CFEqual(CFDictionaryGetValue(pb->ext_dict, CFSTR("CVImageBufferColorPrimaries")), CFSTR("ITU_R_2020")));
		assert(CFEqual(CFDictionaryGetValue(pb->ext_dict, CFSTR("CVImageBufferTransferFunction")), CFSTR("SMPTE_ST_2084_PQ")));
		assert(CFEqual(CFDictionaryGetValue(pb->ext_dict, CFSTR("CVImageBufferYCbCrMatrix")), CFSTR("ITU_R_2020")));
		assert(CFEqual(CFDictionaryGetValue(pb->ext_dict, CFSTR("CVImageBufferChromaLocationTopField")), CFSTR("Left")));
		assert(CFEqual(CFDictionaryGetValue(pb->ext_dict, CFSTR("CVImageBufferChromaLocationBottomField")), CFSTR("Left")));
		CFDataRef m = (CFDataRef)CFDictionaryGetValue(pb->ext_dict, CFSTR("MasteringDisplayColorVolume"));
		CFDataRef c = (CFDataRef)CFDictionaryGetValue(pb->ext_dict, CFSTR("ContentLightLevelInfo"));
		assert(m != NULL && CFDataGetLength(m) == 24);
		assert(c != NULL && CFDataGetLength(c) == 4);
	}
	clear_emits();

	/* 3. reset_format with malformed mdcv(20B)/clli(2B) & BT.2020 without explicit tf -> filters bad data, defaults HLG! */
	g_dec_mode = 0;
	assert(iris_dec_vt_reset_format(obj, sess, fmt_bad_hdr) == noErr);
	smp.pts = CMTimeMake(10, 30);
	smp.dts = CMTimeMake(10, 30);
	VTDecodeInfoFlags ifl = 0;
	assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)10, &smp, 0, &ifl) == noErr);
	assert(g_emit_cnt == 1 && g_emits[0].pb != NULL);
	assert(CFEqual(CFDictionaryGetValue(g_emits[0].pb->ext_dict, CFSTR("CVImageBufferTransferFunction")), CFSTR("ITU_R_2100_HLG")));
	assert(CFDictionaryGetValue(g_emits[0].pb->ext_dict, CFSTR("MasteringDisplayColorVolume")) == NULL);
	assert(CFDictionaryGetValue(g_emits[0].pb->ext_dict, CFSTR("ContentLightLevelInfo")) == NULL);
	clear_emits();

	/* 4. Transient EIO stays recoverable; terminal ENODEV immediately tears down HW session (0 double-emit) */
	g_dec_mode = 2;
	g_inject_errno = EIO;
	assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)11, &smp, 0, &ifl) == kVTVideoDecoderBadDataErr);
	assert(g_active_sessions == 1 && g_dma_live == 6 && g_open_fds == 1 && g_emit_cnt == 1);
	clear_emits();

	g_inject_errno = ENODEV;
	assert(iris_dec_vt_decode_frame(obj, (VTDecodeFrameRef)(uintptr_t)12, &smp, 0, &ifl) == kVTVideoDecoderMalfunctionErr);
	assert(g_active_sessions == 0 && g_dma_live == 0 && g_rpmh_active == 0 && g_open_fds == 0);
	assert(g_emit_cnt == 1); /* Exactly 1 abort emit, ZERO double-emit! */
	clear_emits();
	g_dec_mode = 0;
	g_inject_errno = 0;

	assert(iris_dec_vt_invalidate(obj) == noErr);
	CFRelease(fmt_pq);
	CFRelease(fmt_hlg);
	CFRelease(fmt_bad_hdr);
	CFRelease(obj);
	assert(g_open_fds == 0 && g_active_sessions == 0 && g_dma_live == 0 && g_rpmh_active == 0);
}

#ifdef W17_TSAN_STRESS
struct dec_worker_arg { CFTypeRef obj; struct mock_obj *fmt; int tid; };
static void *dec_tsan_worker(void *p) {
	struct dec_worker_arg *a = (struct dec_worker_arg *)p;
	uint8_t idr_bytes[] = { 0, 0, 0, 4, 0x26, 0x01, 0xaa, 0xbb };
	struct mock_obj blk = { MK_MAGIC, MK_BLK, 1000, false, NULL, false, 0, idr_bytes, sizeof(idr_bytes), {0}, {0}, 0, 0, {0,0}, NULL, NULL, {0,0,0,0}, {0,0,0,0}, NULL, NULL, 0, 0, NULL, NULL };
	struct mock_obj smp = { MK_MAGIC, MK_SMP, 1000, false, NULL, false, 0, NULL, 0, {0}, {0}, 0, 0, {0,0}, NULL, &blk, CMTimeMake(1, 30), CMTimeMake(1, 30), NULL, NULL, 0, 0, NULL, NULL };
	for (int i = 0; i < 60; i++) {
		if (a->tid == 0) {
			smp.pts = CMTimeMake(i + 1, 30);
			smp.dts = CMTimeMake(i + 1, 30);
			VTDecodeInfoFlags fl = 0;
			(void)iris_dec_vt_decode_frame(a->obj, (VTDecodeFrameRef)(uintptr_t)(i + 1), &smp, 0, &fl);
		} else if (a->tid == 1) {
			(void)iris_dec_vt_can_accept_format(a->obj, a->fmt);
			CFStringRef dbg = iris_dec_vt_copy_debug_description(a->obj);
			if (dbg) CFRelease(dbg);
		} else if (a->tid == 2) {
			(void)iris_dec_vt_finish_delayed_frames(a->obj);
		} else {
			if (i == 45) (void)iris_dec_vt_invalidate(a->obj);
			usleep(50);
		}
	}
	return NULL;
}

static void test_w17_dec_tsan_4t(void) {
	CFTypeRef obj = NULL;
	assert(iris_dec_create_instance(kCMVideoCodecType_HEVC, NULL, &obj) == noErr);
	uintptr_t fake_sess[2] = { 1, 2 };
	struct mock_obj *fmt = make_hevc_fmt(true, CFSTR("ITU_R_2020"), CFSTR("SMPTE_ST_2084_PQ"), CFSTR("ITU_R_2020"), 24, 4);
	assert(iris_dec_vt_start_session(obj, (VTDecoderSessionRef)fake_sess, fmt) == noErr);
	clear_emits();
	pthread_t th[4];
	struct dec_worker_arg args[4];
	for (int i = 0; i < 4; i++) {
		args[i].obj = obj; args[i].fmt = fmt; args[i].tid = i;
		assert(pthread_create(&th[i], NULL, dec_tsan_worker, &args[i]) == 0);
	}
	for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
	assert(iris_dec_vt_invalidate(obj) == noErr);
	clear_emits();
	CFRelease(fmt);
	CFRelease(obj);
	assert(g_open_fds == 0 && g_active_sessions == 0 && g_dma_live == 0 && g_rpmh_active == 0);
}
#endif

int main(void) {
	test_w17_dec_core_and_fuzz();
	test_w17_dec_hdr_bframe_and_teardown();
#ifdef W17_TSAN_STRESS
	test_w17_dec_tsan_4t();
#endif
	clear_emits();
	assert(g_cf_live == 0);
	printf("DEC_W17_OK frames=%llu dma_live=%d rpmh_active=%d cf_live=%lld\n",
	    (unsigned long long)g_dec_frames_total, g_dma_live, g_rpmh_active, (long long)g_cf_live);
	return 0;
}
'''


def run_cmd(cmd: List[str], *, env: Optional[dict] = None, stdin_text: Optional[str] = None,
            timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
    )


def gate_1_static_hygiene() -> None:
    print("[Gate 1] Static hygiene & Wave 17 wiring checks ...")
    files = [
        USERLAND_DIR / "iris_vt_encoder.c",
        USERLAND_DIR / "iris_vt_decoder.c",
        USERLAND_DIR / "iris_vt_plugin.c",
        USERLAND_DIR / "iris_dec_test.c",
        VERIFY_SCRIPT,
        Path(__file__).resolve(),
    ]
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        txt = raw.decode("utf-8")
        if p.name != Path(__file__).name:
            assert FORBIDDEN_LEGACY not in txt.lower(), f"forbidden legacy token in {p}"

    for cname in ("iris_vt_encoder.c", "iris_vt_decoder.c", "iris_vt_plugin.c", "iris_dec_test.c"):
        txt = (USERLAND_DIR / cname).read_text(encoding="utf-8")
        assert "PrivateFrameworks" not in txt, f"PrivateFrameworks referenced in {cname}"

    enc_txt = (USERLAND_DIR / "iris_vt_encoder.c").read_text(encoding="utf-8")
    for tok in (
        "REDWOOD_IRIS_W17_ENC_CORE_BEGIN",
        "iris_enc_ticks_to_us_safe",
        "iris_enc_hdr_mdcv_len_valid",
        "iris_enc_hdr_clli_len_valid",
        "iris_enc_errno_is_terminal",
        "iris_enc_pts_guard_step",
        "CVImageBufferChromaLocationTopField",
        "STD_B67",
    ):
        assert tok in enc_txt, f"missing {tok} in iris_vt_encoder.c"

    dec_txt = (USERLAND_DIR / "iris_vt_decoder.c").read_text(encoding="utf-8")
    for tok in (
        "REDWOOD_IRIS_W17_DEC_CORE_BEGIN",
        "iris_dec_classify_color_space",
        "iris_dec_errno_is_terminal",
        "iris_dec_bframe_guard_on_submit",
        "iris_dec_bframe_guard_on_emit",
        "iris_dec_attach_color_meta_locked",
        "ARIB_STD_B67",
        "CVImageBufferChromaLocationTopField",
    ):
        assert tok in dec_txt, f"missing {tok} in iris_vt_decoder.c"

    tst_txt = (USERLAND_DIR / "iris_dec_test.c").read_text(encoding="utf-8")
    for tok in ("--hlg", "--reclaim", "run_abnormal_reclaim_check", "hdr_ok=", "pts_err=", "CVBufferCopyAttachment"):
        assert tok in tst_txt, f"missing {tok} in iris_dec_test.c"
    assert "CVBufferGetAttachment" not in tst_txt, "deprecated CVBufferGetAttachment must not be used"

    print("  [PASS] Gate 1: pure LF, 0 forbidden tokens, 0 PrivateFrameworks, Wave 17 wiring verified")


def gate_2_dual_compiler_sanitizers(tmp: Path) -> Tuple[int, int]:
    print("[Gate 2] Dual-compiler (clang + gcc) ASan+LSan+UBSan & 4T TSan ...")
    stub_sys = tmp / "sys"
    stub_sys.mkdir(parents=True, exist_ok=True)
    (stub_sys / "ioccom.h").write_text(
        "#ifndef _MOCK_SYS_IOCCOM_H_\n"
        "#define _MOCK_SYS_IOCCOM_H_\n"
        "#include <sys/ioctl.h>\n"
        "#endif\n",
        encoding="utf-8",
    )
    enc_src = tmp / "w17_enc_harness.c"
    dec_src = tmp / "w17_dec_harness.c"
    enc_src.write_text(ENC_HARNESS_C, encoding="utf-8")
    dec_src.write_text(DEC_HARNESS_C, encoding="utf-8")

    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert len(compilers) == 2, f"both clang and gcc required, found {compilers}"

    enc_frames = 0
    dec_frames = 0
    arch = os.uname().machine if hasattr(os, "uname") else "x86_64"
    has_setarch = shutil.which("setarch") is not None

    for cc in compilers:
        # 2A. ASan + LSan + UBSan
        for name, src in (("enc", enc_src), ("dec", dec_src)):
            out_bin = tmp / f"w17_{name}_{cc}_asan"
            cmd = [
                cc, "-std=c11", "-O1", "-g",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                f"-I{tmp}", f"-I{USERLAND_DIR}", f"-I{KERNEL_HDR_DIR}",
                str(src), "-o", str(out_bin), "-lpthread", "-lm",
            ]
            cp = run_cmd(cmd)
            assert cp.returncode == 0, f"{cc} ASan compile {name} failed:\n{cp.stdout}\n{cp.stderr}"
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            rp = run_cmd([str(out_bin)], env=env)
            assert rp.returncode == 0, f"{cc} ASan run {name} failed:\n{rp.stdout}\n{rp.stderr}"
            assert f"{name.upper()}_W17_OK" in rp.stdout, f"unexpected output: {rp.stdout}"
            m = re.search(r"frames=(\d+)", rp.stdout)
            if m:
                if name == "enc":
                    enc_frames = max(enc_frames, int(m.group(1)))
                else:
                    dec_frames = max(dec_frames, int(m.group(1)))
            print(f"  [PASS] {cc} ASan+LSan+UBSan ({name}): {rp.stdout.strip()}")

        # 2B. 4-thread TSan (wrapped with setarch -R to avoid ASLR mapping issues)
        for name, src in (("enc", enc_src), ("dec", dec_src)):
            out_bin = tmp / f"w17_{name}_{cc}_tsan"
            cmd = [
                cc, "-std=c11", "-O1", "-g", "-DW17_TSAN_STRESS=1",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                f"-I{tmp}", f"-I{USERLAND_DIR}", f"-I{KERNEL_HDR_DIR}",
                str(src), "-o", str(out_bin), "-lpthread", "-lm",
            ]
            cp = run_cmd(cmd)
            assert cp.returncode == 0, f"{cc} TSan compile {name} failed:\n{cp.stdout}\n{cp.stderr}"
            run_argv = (["setarch", arch, "-R", str(out_bin)] if has_setarch else [str(out_bin)])
            env = os.environ.copy()
            env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            rp = run_cmd(run_argv, env=env)
            assert rp.returncode == 0, f"{cc} TSan run {name} failed:\n{rp.stdout}\n{rp.stderr}"
            assert f"{name.upper()}_W17_OK" in rp.stdout, f"unexpected TSan output: {rp.stdout}"
            print(f"  [PASS] {cc} TSan 4T ({name}): {rp.stdout.strip()}")

    return enc_frames, dec_frames


def gate_3_verify_e2e_script(tmp: Path, enc_frames: int, dec_frames: int) -> None:
    print("[Gate 3] verify_iris_video_e2e.py offline fixtures + HTML/MD hygiene + C->Python E2E ...")
    md_out = tmp / "iris_e2e.md"
    html_out = tmp / "iris_e2e.html"
    json_out = tmp / "iris_e2e.json"

    cp = run_cmd([
        sys.executable, str(VERIFY_SCRIPT),
        "--offline-fixture", "all",
        "--report-md", str(md_out),
        "--report-html", str(html_out),
        "--json", str(json_out),
        "--fail-on-regression",
    ])
    assert cp.returncode == 0, f"verify_iris_video_e2e.py offline-fixture all failed:\n{cp.stdout}\n{cp.stderr}"

    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["schema_version"] == "nx789j.iris.video_e2e.v1"
    assert data["passed"] is True
    assert data["fixtures_total"] == 9 and data["fixtures_matched"] == 9

    for p in (md_out, html_out, json_out):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in generated {p.name}"
    html_txt = html_out.read_text(encoding="utf-8")
    assert "<script" not in html_txt.lower(), "HTML report must contain zero <script> tags"
    assert "http://" not in html_txt.lower() and "https://" not in html_txt.lower(), "HTML report must contain zero external URLs"

    # C-harness metrics -> Python --series-stdin E2E check
    synthetic_log = "\n".join([
        "  [before] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=0 enc_avg_us=0 enc_max_us=0 dec_sess=0 dec_frames=0 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0",
        "PASS [autoload]: VTIsHardwareDecodeSupported(avc1=1 hvc1=1) union(H8=1 AV1SW_stat=1/1024B AV1SW_dir=1)",
        f"PASS [vt HEVC-1080p-P010]: 1920x1080 fmt=0x78343230 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in={max(1, enc_frames)} out={max(1, enc_frames)} err=0 drop=0 flat=0 avg=1.80 ms/f (555.6 fps) hash=aabbccddeeff0011",
        "PASS [reclaim crash-exit]: child_rc=0 active=0 rpmh_active=0 dma_live=0 last_err=0",
        f"  [after] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames={max(1, enc_frames)} enc_avg_us=1800 enc_max_us=3100 dec_sess=0 dec_frames={max(1, dec_frames)} last_err=0 dec_avg_us=1500 dec_max_us=2900 rpmh_active=0 dma_live=0",
        "=== RESULT: ALL_PASS (fails=0) ===",
    ])
    ndjson_in = json.dumps({"name": "c-harness-e2e", "log": synthetic_log}) + "\n"
    cp2 = run_cmd([
        sys.executable, str(VERIFY_SCRIPT),
        "--series-stdin", "--require-vt", "--require-hdr", "--require-reclaim",
        "--json", "--fail-on-regression",
    ], stdin_text=ndjson_in)
    assert cp2.returncode == 0, f"series-stdin E2E failed:\n{cp2.stdout}\n{cp2.stderr}"
    d2 = json.loads(cp2.stdout)
    assert d2["passed"] is True and d2["runs"][0]["verdict"] == "PASS"
    print(f"  [PASS] Gate 3: 9/9 offline fixtures (3 pos + 6 neg), 0 <script>/0 URLs, C->Python series-stdin PASS")


def _pick_tool(candidates: List[str]) -> Optional[str]:
    for c in candidates:
        if c and Path(c).is_file():
            return c
    return None


def gate_4_ios_arm64e_cross_compile(tmp: Path) -> None:
    print("[Gate 4] iOS arm64e PAC00 cross-compile & ABI/codesign/otool gates ...")
    ro_base = Path(os.environ.get("RO_BASE", "/root/hakios-nx789j"))
    xnu_clang = _pick_tool([
        os.environ.get("XNU_CLANG", ""),
        str(ro_base / "host-bin/xnu-clang"),
        "/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-clang",
    ])
    ios_sdk = Path(os.environ.get("IOS_SDK", str(ro_base / "sdk/iPhoneOS.sdk")))
    vk_inc = Path(os.environ.get("VK_INC", str(ro_base / "mesa-t135/include")))
    codesign = _pick_tool([
        os.environ.get("CODESIGN", ""),
        str(ro_base / "host-bin/codesign"),
        "/opt/unixnu-linux/CommandLineTools/usr/bin/codesign",
    ])
    otool = _pick_tool([
        os.environ.get("OTOOL", ""),
        str(ro_base / "host-bin/otool"),
        "/opt/unixnu-linux/CommandLineTools/usr/bin/otool",
        "/usr/bin/llvm-objdump-18",
        "/usr/bin/llvm-objdump",
        shutil.which("llvm-objdump") or "",
    ])
    nm_bin = _pick_tool([
        str(ro_base / "host-bin/nm"),
        shutil.which("llvm-nm-18") or "",
        shutil.which("llvm-nm") or "",
        shutil.which("nm") or "",
    ])

    if not xnu_clang or not ios_sdk.is_dir():
        print("  [SKIP] Gate 4: xnu-clang or iPhoneOS.sdk not present on this host")
        return

    dev_inc = REPO_ROOT / "patches/xnu-12377/added/bsd/dev"
    env = os.environ.copy()
    env["PATH"] = f"{ro_base / 'host-bin'}:/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")

    common_flags = [
        xnu_clang,
        "-arch", "arm64e",
        "-isysroot", str(ios_sdk),
        "-miphoneos-version-min=17.0",
        "-Os", "-fblocks", "-Wall", "-Wextra", "-Werror",
    ]

    # 4A. libredwood-vt.dylib
    vt_dylib = tmp / "libredwood-vt.dylib"
    cmd_vt = common_flags + [
        "-dynamiclib", "-DIRIS_VT_PLUGIN_BUILD=1",
        "-install_name", "/redwood/lib/libredwood-vt.dylib",
        f"-I{KERNEL_HDR_DIR}", f"-I{USERLAND_DIR}",
        str(USERLAND_DIR / "iris_vt_decoder.c"),
        str(USERLAND_DIR / "iris_vt_encoder.c"),
        str(USERLAND_DIR / "iris_vt_plugin.c"),
        "-framework", "CoreFoundation",
        "-framework", "CoreMedia",
        "-framework", "CoreVideo",
        "-framework", "VideoToolbox", "-lm",
        "-o", str(vt_dylib),
    ]
    cp = run_cmd(cmd_vt, env=env)
    assert cp.returncode == 0, f"libredwood-vt.dylib arm64e build failed:\n{cp.stdout}\n{cp.stderr}"

    # 4B. iris_dec_test standalone (ONLY public frameworks, NO iris_vt_*.c)
    dec_test_bin = tmp / "iris_dec_test"
    cmd_tst = common_flags + [
        f"-I{KERNEL_HDR_DIR}", f"-I{USERLAND_DIR}",
        str(USERLAND_DIR / "iris_dec_test.c"),
        "-framework", "CoreFoundation",
        "-framework", "CoreMedia",
        "-framework", "CoreVideo",
        "-framework", "VideoToolbox", "-lm",
        "-o", str(dec_test_bin),
    ]
    cp = run_cmd(cmd_tst, env=env)
    assert cp.returncode == 0, f"iris_dec_test arm64e build failed:\n{cp.stdout}\n{cp.stderr}"

    # 4C. Regression check: libredwood-torch26.dylib links against new libredwood-vt.dylib cleanly
    cm_stub = tmp / "cmcapture_stub.c"
    cm_dylib = tmp / "CMCapture.dylib"
    cm_stub.write_text("int FigCapturePreloadShaders(void) { return 0; }\n", encoding="utf-8")
    cp = run_cmd([
        xnu_clang, "-arch", "arm64e",
        "-isysroot", str(ios_sdk), "-miphoneos-version-min=17.0",
        "-dynamiclib", "-install_name",
        "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture",
        "-o", str(cm_dylib), str(cm_stub),
    ], env=env)
    assert cp.returncode == 0, f"CMCapture stub build failed:\n{cp.stderr}"

    torch_dylib = tmp / "libredwood-torch26.dylib"
    cmd_torch = common_flags + [
        "-dynamiclib",
        "-install_name", "/redwood/lib/libredwood-torch26.dylib",
        f"-I{KERNEL_HDR_DIR}", f"-I{dev_inc}", f"-I{USERLAND_DIR}",
    ]
    if vk_inc.is_dir():
        cmd_torch.append(f"-I{vk_inc}")
    cmd_torch += [
        "-framework", "CoreFoundation",
        "-framework", "CoreMedia",
        "-framework", "CoreVideo",
        "-framework", "IOSurface",
        "-framework", "Metal",
        "-framework", "VideoToolbox",
        "-lobjc", "-lz", "-lm", "-lMobileGestalt",
        str(USERLAND_DIR / "inject_torch26.c"),
        str(USERLAND_DIR / "camera_device.c"),
        str(USERLAND_DIR / "camera_m3.c"),
        str(USERLAND_DIR / "camera_isp.c"),
        str(USERLAND_DIR / "camera_isp_gpu.c"),
        str(USERLAND_DIR / "camera_isp_spectra.c"),
        str(USERLAND_DIR / "camera_pdaf.c"),
        str(USERLAND_DIR / "cam3ad_client.c"),
        str(vt_dylib),
        str(cm_dylib),
        "-o", str(torch_dylib),
    ]
    cp = run_cmd(cmd_torch, env=env)
    assert cp.returncode == 0, f"libredwood-torch26.dylib arm64e build failed:\n{cp.stdout}\n{cp.stderr}"

    # Codesign & verify + arm64e PAC00 arch check
    if codesign:
        for b in (vt_dylib, dec_test_bin, torch_dylib):
            cs = run_cmd([codesign, "-f", "-s", "-", str(b)], env=env)
            assert cs.returncode == 0, f"codesign failed for {b.name}: {cs.stderr}"
            cv = run_cmd([codesign, "-v", str(b)], env=env)
            assert cv.returncode == 0, f"codesign -v failed for {b.name}: {cv.stderr}"

    if shutil.which("file"):
        for b in (vt_dylib, dec_test_bin, torch_dylib):
            ft = run_cmd(["file", str(b)], env=env)
            assert "arm64e" in ft.stdout and "PAC00" in ft.stdout, f"unexpected arch for {b.name}: {ft.stdout}"

    # otool -L hygiene: ZERO PrivateFrameworks and ZERO CoreGraphics in libredwood-vt.dylib & iris_dec_test
    if otool:
        for b in (vt_dylib, dec_test_bin):
            ot_cmd = [otool, "-L", str(b)] if Path(otool).name == "otool" else [otool, "--macho", "--dylibs-used", str(b)]
            ot = run_cmd(ot_cmd, env=env)
            assert ot.returncode == 0, f"otool/objdump failed for {b.name}: {ot.stderr}"
            assert "PrivateFrameworks" not in ot.stdout, f"PrivateFrameworks leaked into {b.name}:\n{ot.stdout}"
            assert "CoreGraphics" not in ot.stdout, f"CoreGraphics leaked into {b.name}:\n{ot.stdout}"

    # Exported symbol check on libredwood-vt.dylib
    if nm_bin:
        nm = run_cmd([nm_bin, "-gU", str(vt_dylib)], env=env)
        assert nm.returncode == 0, f"nm failed: {nm.stderr}"
        assert "_H8Register" in nm.stdout and "_HEVCH9EncoderRegister" in nm.stdout, \
            f"missing required plugin exports:\n{nm.stdout}"

    # Runtime strings check
    vt_bytes = vt_dylib.read_bytes()
    assert b"CVImageBufferChromaLocationTopField" in vt_bytes
    assert b"ARIB_STD_B67" in vt_bytes
    tst_bytes = dec_test_bin.read_bytes()
    assert b"reclaim crash-exit" in tst_bytes and b"hdr_ok=" in tst_bytes

    print(
        f"  [PASS] Gate 4: arm64e PAC00 built & verified "
        f"(libredwood-vt.dylib={vt_dylib.stat().st_size}B, "
        f"iris_dec_test={dec_test_bin.stat().st_size}B, "
        f"libredwood-torch26.dylib={torch_dylib.stat().st_size}B)"
    )


def main() -> int:
    print("=== Wave 17 Iris Video HDR10/HLG/P010 & E2E Host Test Suite ===")
    gate_1_static_hygiene()
    with tempfile.TemporaryDirectory(prefix="w17_iris_") as td:
        tmp = Path(td)
        enc_f, dec_f = gate_2_dual_compiler_sanitizers(tmp)
        gate_3_verify_e2e_script(tmp, enc_f, dec_f)
        gate_4_ios_arm64e_cross_compile(tmp)
    print("=== WAVE 17 IRIS VIDEO HOST SUITE: ALL_PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
