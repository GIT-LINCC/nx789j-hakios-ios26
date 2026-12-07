#!/usr/bin/env python3
"""
Host ASan+UBSan+LSan test suite for NX789J VideoToolbox encoder fixes (Gap b)
and XNU getdirentries_common MNT_UNION eofflag fix (Gap a).

Verifies:
  1. Hygiene (pure LF, zero stale tokens) & static patch / pack invariants.
  2. Exact mirror of XNU bsd/vfs/vfs_syscalls.c getdirentries_common() MNT_UNION
     eofflag clearing so ls/readdir lists both H8.videodecoder and AV1SW.metallib.
  3. Real userland/iris_vt_encoder.c lifecycle under IRIS_VT_ENC_LIFECYCLE_HOST_TEST
     with BOTH clang and gcc (-Wall -Wextra -Werror -fsanitize=address,undefined):
       - Landscape + portrait 4K/replayd dimensions (3840x2160, 2160x3840, 1216x2688)
         vs 12.2MP still rejection (4032x3024, 3024x4032).
       - Explicit kVTCompressionPropertyKey_ProfileLevel (HEVC_Main10_*, Main42210
         rejection, switch back to HEVC_Main_AutoLevel, copy_property readback,
         10-bit AverageBitRate default uplift).
       - 10-bit P010 default BT.2020 HLG persistence into CMFormatDescription.
       - CVPixelBuffer-attached HDR metadata (BT.2020 PQ + mdcv + clli) adoption
         into IRIS_IOC_OPEN_SESSION and output CMFormatDescription.
       - P010 2*width minimum stride enforcement (prevents out-of-bounds copy).
       - Mid-session complete_frames() waiting for IRIS_ENC_OUT_EOS before returning,
         allowing subsequent encode + ForceKeyFrame without EBUSY wedge.
"""

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

C_TEST = r'''
#define IRIS_VT_HOST_TEST 1
#define IRIS_VT_ENC_LIFECYCLE_HOST_TEST 1

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---- Minimal CoreFoundation / CoreVideo / CoreMedia / VideoToolbox shims -------------------- */
typedef int32_t OSStatus;
typedef int32_t CVReturn;
typedef uint32_t OSType;
typedef uint32_t CMVideoCodecType;
typedef uint32_t VTEncodeInfoFlags;
typedef long CFIndex;
typedef uint64_t CFTypeID;
typedef uint64_t CFHashCode;
typedef uint8_t Boolean;

#define noErr 0
#define kCMBlockBufferNoErr 0
#define kCVReturnSuccess 0
#define kCFNotFound (-1)
#define kCVPixelBufferLock_ReadOnly 1
#define kVTEncodeInfo_Asynchronous 1u
#define kVTEncodeInfo_FrameDropped 2u
#define kCFStringEncodingUTF8 0x08000100u

#define kCMVideoCodecType_H264 0x61766331u /* 'avc1' */
#define kCMVideoCodecType_HEVC 0x68766331u /* 'hvc1' */
#define kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange  0x34323076u /* '420v' */
#define kCVPixelFormatType_420YpCbCr8BiPlanarFullRange   0x34323066u /* '420f' */
#define kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange 0x78343230u /* 'x420' */
#define kCVPixelFormatType_420YpCbCr10BiPlanarFullRange  0x78663230u /* 'xf20' */

enum {
	MOCK_CF_STRING = 1,
	MOCK_CF_BOOLEAN = 2,
	MOCK_CF_NUMBER = 3,
	MOCK_CF_DATA = 4,
	MOCK_CF_DICT = 5,
	MOCK_CF_ARRAY = 6,
	MOCK_CF_FMTDESC = 7,
	MOCK_CF_BLOCKBUF = 8,
	MOCK_CF_SAMPLEBUF = 9,
	MOCK_CF_ENCODER = 10,
	MOCK_CF_PIXELBUF = 11,
};

struct mock_cf_hdr {
	CFTypeID tid;
	int refcnt;
	bool immortal;
};

typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
#define kCFAllocatorDefault ((CFAllocatorRef)0)

struct mock_cf_string {
	struct mock_cf_hdr hdr;
	char *s;
};
typedef const struct mock_cf_string *CFStringRef;

struct mock_cf_bool {
	struct mock_cf_hdr hdr;
	bool v;
};
typedef const struct mock_cf_bool *CFBooleanRef;

struct mock_cf_num {
	struct mock_cf_hdr hdr;
	double d;
	int64_t i64;
};
typedef const struct mock_cf_num *CFNumberRef;
enum { kCFNumberSInt32Type = 3, kCFNumberDoubleType = 13 };

struct mock_cf_data {
	struct mock_cf_hdr hdr;
	uint8_t *bytes;
	size_t len;
};
typedef const struct mock_cf_data *CFDataRef;

struct mock_dict_kv {
	CFTypeRef k;
	CFTypeRef v;
};
struct mock_cf_dict {
	struct mock_cf_hdr hdr;
	struct mock_dict_kv kv[64];
	size_t n;
};
typedef const struct mock_cf_dict *CFDictionaryRef;
typedef struct mock_cf_dict *CFMutableDictionaryRef;

typedef struct {
	int32_t width;
	int32_t height;
} CMVideoDimensions;

struct mock_cf_array {
	struct mock_cf_hdr hdr;
	CFTypeRef items[32];
	size_t n;
};
typedef const struct mock_cf_array *CFArrayRef;

typedef struct {
	int64_t value;
	int32_t timescale;
	uint32_t flags;
	int64_t epoch;
} CMTime;
static const CMTime kCMTimeInvalid = { 0, 0, 0, 0 };

typedef struct {
	CMTime duration;
	CMTime presentationTimeStamp;
	CMTime decodeTimeStamp;
} CMSampleTimingInfo;

struct mock_cf_fmtdesc {
	struct mock_cf_hdr hdr;
	CMVideoCodecType codec;
	int32_t w;
	int32_t h;
	CFDictionaryRef ext;
};
typedef const struct mock_cf_fmtdesc *CMFormatDescriptionRef;
typedef CMFormatDescriptionRef CMVideoFormatDescriptionRef;

struct mock_cf_blockbuf {
	struct mock_cf_hdr hdr;
	uint8_t *buf;
	size_t len;
};
typedef struct mock_cf_blockbuf *CMBlockBufferRef;

struct mock_cf_samplebuf {
	struct mock_cf_hdr hdr;
	CMBlockBufferRef bb;
	CMFormatDescriptionRef fd;
	CFMutableDictionaryRef att;
	struct mock_cf_array att_arr;
};
typedef struct mock_cf_samplebuf *CMSampleBufferRef;

struct mock_cf_pixelbuf {
	struct mock_cf_hdr hdr;
	OSType pf;
	uint32_t w, h;
	void *y_ptr;
	void *uv_ptr;
	size_t y_stride;
	size_t uv_stride;
	CFMutableDictionaryRef attachments;
};
typedef struct mock_cf_pixelbuf *CVImageBufferRef;
typedef CVImageBufferRef CVPixelBufferRef;
typedef uint32_t CVAttachmentMode;

typedef struct OpaqueVTEncoderSession *VTEncoderSessionRef;
typedef void *VTEncodeFrameRef;

static struct mock_cf_bool g_cf_true = { { MOCK_CF_BOOLEAN, 1, true }, true };
static struct mock_cf_bool g_cf_false = { { MOCK_CF_BOOLEAN, 1, true }, false };
#define kCFBooleanTrue  (&g_cf_true)
#define kCFBooleanFalse (&g_cf_false)

static int g_cf_alloc_live = 0;
static pthread_mutex_t g_cf_mock_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_enc_mock_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_enc_fd_live = 0;
static CFTypeRef g_enc_reenter_obj = NULL;
static uint32_t g_enc_reenter_calls = 0;

static CFTypeID CFGetTypeID(CFTypeRef cf) { return ((const struct mock_cf_hdr *)cf)->tid; }
static CFTypeID CFStringGetTypeID(void) { return MOCK_CF_STRING; }
static CFTypeID CFBooleanGetTypeID(void) { return MOCK_CF_BOOLEAN; }
static CFTypeID CFNumberGetTypeID(void) { return MOCK_CF_NUMBER; }
static CFTypeID CFDataGetTypeID(void) { return MOCK_CF_DATA; }
static CFTypeID CFArrayGetTypeID(void) { return MOCK_CF_ARRAY; }

static CFTypeRef
CFRetain(CFTypeRef cf)
{
	if (!cf) return NULL;
	struct mock_cf_hdr *h = (struct mock_cf_hdr *)(uintptr_t)cf;
	if (!h->immortal) __atomic_add_fetch(&h->refcnt, 1, __ATOMIC_RELAXED);
	return cf;
}

static void
CFRelease(CFTypeRef cf)
{
	if (!cf) return;
	struct mock_cf_hdr *h = (struct mock_cf_hdr *)(uintptr_t)cf;
	if (h->immortal) return;
	int rem = __atomic_sub_fetch(&h->refcnt, 1, __ATOMIC_ACQ_REL);
	assert(rem >= 0);
	if (rem > 0) return;
	__atomic_sub_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	switch (h->tid) {
	case MOCK_CF_STRING: {
		struct mock_cf_string *o = (struct mock_cf_string *)h;
		free(o->s);
		free(o);
		break;
	}
	case MOCK_CF_DATA: {
		struct mock_cf_data *o = (struct mock_cf_data *)h;
		free(o->bytes);
		free(o);
		break;
	}
	case MOCK_CF_DICT: {
		struct mock_cf_dict *o = (struct mock_cf_dict *)h;
		for (size_t i = 0; i < o->n; i++) {
			CFRelease(o->kv[i].k);
			CFRelease(o->kv[i].v);
		}
		free(o);
		break;
	}
	case MOCK_CF_ARRAY: {
		struct mock_cf_array *o = (struct mock_cf_array *)h;
		for (size_t i = 0; i < o->n; i++) CFRelease(o->items[i]);
		free(o);
		break;
	}
	case MOCK_CF_FMTDESC: {
		struct mock_cf_fmtdesc *o = (struct mock_cf_fmtdesc *)h;
		CFRelease(o->ext);
		free(o);
		break;
	}
	case MOCK_CF_BLOCKBUF: {
		struct mock_cf_blockbuf *o = (struct mock_cf_blockbuf *)h;
		free(o->buf);
		free(o);
		break;
	}
	case MOCK_CF_SAMPLEBUF: {
		struct mock_cf_samplebuf *o = (struct mock_cf_samplebuf *)h;
		CFRelease(o->bb);
		CFRelease(o->fd);
		CFRelease(o->att);
		free(o);
		break;
	}
	case MOCK_CF_PIXELBUF: {
		struct mock_cf_pixelbuf *o = (struct mock_cf_pixelbuf *)h;
		CFRelease(o->attachments);
		free(o);
		break;
	}
	default:
		free(h);
		break;
	}
}

static CFStringRef
mock_cfstr(const char *lit)
{
	static struct mock_cf_string pool[256];
	static size_t used = 0;
	pthread_mutex_lock(&g_cf_mock_mtx);
	for (size_t i = 0; i < used; i++) {
		if (strcmp(pool[i].s, lit) == 0) {
			CFStringRef ret = &pool[i];
			pthread_mutex_unlock(&g_cf_mock_mtx);
			return ret;
		}
	}
	assert(used < 256);
	pool[used].hdr.tid = MOCK_CF_STRING;
	pool[used].hdr.refcnt = 1;
	pool[used].hdr.immortal = true;
	pool[used].s = (char *)(uintptr_t)lit;
	CFStringRef ret = &pool[used++];
	pthread_mutex_unlock(&g_cf_mock_mtx);
	return ret;
}
#define CFSTR(s) mock_cfstr(s)

static Boolean
CFEqual(CFTypeRef a, CFTypeRef b)
{
	if (a == b) return 1;
	if (!a || !b || CFGetTypeID(a) != CFGetTypeID(b)) return 0;
	if (CFGetTypeID(a) == MOCK_CF_STRING) {
		return strcmp(((CFStringRef)a)->s, ((CFStringRef)b)->s) == 0;
	}
	return 0;
}

typedef struct { CFIndex location; CFIndex length; } CFRange;
static CFRange
CFStringFind(CFStringRef hay, CFStringRef needle, uint32_t opts)
{
	(void)opts;
	const char *p = (hay && needle) ? strstr(hay->s, needle->s) : NULL;
	if (!p) return (CFRange){ kCFNotFound, 0 };
	return (CFRange){ (CFIndex)(p - hay->s), (CFIndex)strlen(needle->s) };
}

static Boolean
CFStringGetCString(CFStringRef s, char *buf, CFIndex cap, uint32_t enc)
{
	(void)enc;
	if (!s || !buf || cap <= 0) return 0;
	snprintf(buf, (size_t)cap, "%s", s->s);
	return 1;
}

static CFStringRef
CFStringCreateWithFormat(CFAllocatorRef alloc, CFDictionaryRef opts, CFStringRef fmt, ...)
{
	(void)alloc; (void)opts; (void)fmt;
	struct mock_cf_string *o = calloc(1, sizeof(*o));
	o->hdr.tid = MOCK_CF_STRING;
	o->hdr.refcnt = 1;
	o->s = strdup("IrisVTEncoder");
	__atomic_add_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	return o;
}

static Boolean CFBooleanGetValue(CFBooleanRef b) { return b && b->v ? 1 : 0; }

static CFNumberRef
CFNumberCreate(CFAllocatorRef alloc, int type, const void *val)
{
	(void)alloc;
	struct mock_cf_num *n = calloc(1, sizeof(*n));
	n->hdr.tid = MOCK_CF_NUMBER;
	n->hdr.refcnt = 1;
	if (type == kCFNumberSInt32Type) {
		int32_t v = *(const int32_t *)val;
		n->d = (double)v;
		n->i64 = v;
	} else {
		n->d = *(const double *)val;
		n->i64 = (int64_t)n->d;
	}
	__atomic_add_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	return n;
}

static Boolean
CFNumberGetValue(CFNumberRef n, int type, void *out)
{
	if (!n || !out) return 0;
	if (type == kCFNumberDoubleType) { *(double *)out = n->d; return 1; }
	if (type == kCFNumberSInt32Type) { *(int32_t *)out = (int32_t)n->i64; return 1; }
	return 0;
}

static CFDataRef
CFDataCreate(CFAllocatorRef alloc, const uint8_t *bytes, CFIndex len)
{
	(void)alloc;
	struct mock_cf_data *d = calloc(1, sizeof(*d));
	d->hdr.tid = MOCK_CF_DATA;
	d->hdr.refcnt = 1;
	d->len = (size_t)len;
	d->bytes = malloc(d->len ? d->len : 1);
	if (len > 0) memcpy(d->bytes, bytes, d->len);
	__atomic_add_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	return d;
}

static int kCFTypeDictionaryKeyCallBacks;
static int kCFTypeDictionaryValueCallBacks;
static int kCFTypeArrayCallBacks;

static CFMutableDictionaryRef
CFDictionaryCreateMutable(CFAllocatorRef alloc, CFIndex cap, const void *kcb, const void *vcb)
{
	(void)alloc; (void)cap; (void)kcb; (void)vcb;
	struct mock_cf_dict *d = calloc(1, sizeof(*d));
	d->hdr.tid = MOCK_CF_DICT;
	d->hdr.refcnt = 1;
	__atomic_add_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	return d;
}

static void
CFDictionarySetValue(CFMutableDictionaryRef d, CFTypeRef k, CFTypeRef v)
{
	for (size_t i = 0; i < d->n; i++) {
		if (CFEqual(d->kv[i].k, k)) {
			CFRelease(d->kv[i].v);
			d->kv[i].v = CFRetain(v);
			return;
		}
	}
	assert(d->n < 64);
	d->kv[d->n].k = CFRetain(k);
	d->kv[d->n].v = CFRetain(v);
	d->n++;
}

static CFMutableDictionaryRef
CFDictionaryCreateMutableCopy(CFAllocatorRef alloc, CFIndex cap, CFDictionaryRef src)
{
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(alloc, cap, NULL, NULL);
	if (src) {
		for (size_t i = 0; i < src->n; i++) {
			CFDictionarySetValue(d, src->kv[i].k, src->kv[i].v);
		}
	}
	return d;
}

static CFDictionaryRef
CFDictionaryCreate(CFAllocatorRef alloc, const void **keys, const void **vals, CFIndex cnt,
    const void *kcb, const void *vcb)
{
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(alloc, cnt, kcb, vcb);
	for (CFIndex i = 0; i < cnt; i++) {
		CFDictionarySetValue(d, keys[i], vals[i]);
	}
	return d;
}

static void
CFDictionaryApplyFunction(CFDictionaryRef d, void (*fn)(const void *, const void *, void *), void *ctx)
{
	if (!d || !fn) return;
	for (size_t i = 0; i < d->n; i++) {
		fn(d->kv[i].k, d->kv[i].v, ctx);
	}
}

static CFTypeRef
CFDictionaryGetValue(CFDictionaryRef d, CFTypeRef k)
{
	if (!d) return NULL;
	for (size_t i = 0; i < d->n; i++) {
		if (CFEqual(d->kv[i].k, k)) return d->kv[i].v;
	}
	return NULL;
}

static CFArrayRef
CFArrayCreate(CFAllocatorRef alloc, const void **vals, CFIndex cnt, const void *cb)
{
	(void)alloc; (void)cb;
	struct mock_cf_array *a = calloc(1, sizeof(*a));
	a->hdr.tid = MOCK_CF_ARRAY;
	a->hdr.refcnt = 1;
	assert(cnt >= 0 && cnt <= 32);
	for (CFIndex i = 0; i < cnt; i++) a->items[i] = CFRetain(vals[i]);
	a->n = (size_t)cnt;
	__atomic_add_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	return a;
}
static CFIndex CFArrayGetCount(CFArrayRef a) { return a ? (CFIndex)a->n : 0; }
static CFTypeRef CFArrayGetValueAtIndex(CFArrayRef a, CFIndex i) { return a->items[i]; }

/* Keys */
#define kVTCompressionPropertyKey_AverageBitRate               CFSTR("AverageBitRate")
#define kVTCompressionPropertyKey_ExpectedFrameRate            CFSTR("ExpectedFrameRate")
#define kVTCompressionPropertyKey_MaxKeyFrameInterval          CFSTR("MaxKeyFrameInterval")
#define kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration  CFSTR("MaxKeyFrameIntervalDuration")
#define kVTCompressionPropertyKey_ProfileLevel                 CFSTR("ProfileLevel")
#define kVTCompressionPropertyKey_RealTime                     CFSTR("RealTime")
#define kVTCompressionPropertyKey_AllowFrameReordering         CFSTR("AllowFrameReordering")
#define kVTCompressionPropertyKey_ColorPrimaries               CFSTR("ColorPrimaries")
#define kVTCompressionPropertyKey_TransferFunction             CFSTR("TransferFunction")
#define kVTCompressionPropertyKey_YCbCrMatrix                  CFSTR("YCbCrMatrix")
#define kVTCompressionPropertyKey_DataRateLimits               CFSTR("DataRateLimits")
#define kVTCompressionPropertyKey_AllowTemporalCompression     CFSTR("AllowTemporalCompression")
#define kVTCompressionPropertyKey_Quality                      CFSTR("Quality")
#define kVTCompressionPropertyKey_CleanAperture                CFSTR("CleanAperture")
#define kVTCompressionPropertyKey_PixelAspectRatio             CFSTR("PixelAspectRatio")
#define kVTCompressionPropertyKey_H264EntropyMode              CFSTR("H264EntropyMode")
#define kVTCompressionPropertyKey_BaseLayerFrameRate           CFSTR("BaseLayerFrameRate")
#define kVTCompressionPropertyKey_MaxFrameDelayCount           CFSTR("MaxFrameDelayCount")
#define kVTCompressionPropertyKey_MoreFramesBeforeStart        CFSTR("MoreFramesBeforeStart")
#define kVTCompressionPropertyKey_MoreFramesAfterEnd           CFSTR("MoreFramesAfterEnd")
#define kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality CFSTR("PrioritizeEncodingSpeedOverQuality")
#define kVTCompressionPropertyKey_MaximizePowerEfficiency      CFSTR("MaximizePowerEfficiency")
#define kVTCompressionPropertyKey_NumberOfPendingFrames        CFSTR("NumberOfPendingFrames")
#define kVTEncodeFrameOptionKey_ForceKeyFrame                  CFSTR("ForceKeyFrame")
#define kCMSampleAttachmentKey_NotSync                         CFSTR("NotSync")
#define kCMSampleAttachmentKey_DependsOnOthers                 CFSTR("DependsOnOthers")
#define kCVPixelBufferPixelFormatTypeKey                       CFSTR("PixelFormatType")
#define kCVPixelBufferWidthKey                                 CFSTR("Width")
#define kCVPixelBufferHeightKey                                CFSTR("Height")
#define kCVPixelBufferIOSurfacePropertiesKey                   CFSTR("IOSurfaceProperties")
#define kCVPixelBufferBytesPerRowAlignmentKey                  CFSTR("BytesPerRowAlignment")
#define kCMFormatDescriptionExtension_ColorPrimaries           CFSTR("CVImageBufferColorPrimaries")
#define kCMFormatDescriptionExtension_TransferFunction         CFSTR("CVImageBufferTransferFunction")
#define kCMFormatDescriptionExtension_YCbCrMatrix              CFSTR("CVImageBufferYCbCrMatrix")
#define kCMFormatDescriptionExtension_FullRangeVideo           CFSTR("FullRangeVideo")
#define kCMFormatDescriptionColorPrimaries_ITU_R_2020          CFSTR("ITU_R_2020")
#define kCMFormatDescriptionTransferFunction_SMPTE_ST_2084_PQ  CFSTR("SMPTE_ST_2084_PQ")
#define kCMFormatDescriptionTransferFunction_ITU_R_2100_HLG    CFSTR("ITU_R_2100_HLG")
#define kCMFormatDescriptionYCbCrMatrix_ITU_R_2020             CFSTR("ITU_R_2020")
#define kVTPropertyReadWriteStatusKey                          CFSTR("ReadWriteStatus")
#define kVTPropertyReadWriteStatus_ReadWrite                   CFSTR("ReadWrite")
#define kVTPropertyReadWriteStatus_ReadOnly                    CFSTR("ReadOnly")

/* CoreVideo shims */
static OSType CVPixelBufferGetPixelFormatType(CVImageBufferRef pb) { return pb->pf; }
static size_t CVPixelBufferGetWidth(CVImageBufferRef pb) { return pb->w; }
static size_t CVPixelBufferGetHeight(CVImageBufferRef pb) { return pb->h; }
static CVReturn CVPixelBufferLockBaseAddress(CVImageBufferRef pb, uint64_t fl) { (void)pb; (void)fl; return kCVReturnSuccess; }
static CVReturn CVPixelBufferUnlockBaseAddress(CVImageBufferRef pb, uint64_t fl) { (void)pb; (void)fl; return kCVReturnSuccess; }
static void *CVPixelBufferGetBaseAddressOfPlane(CVImageBufferRef pb, size_t idx) { return idx == 0 ? pb->y_ptr : pb->uv_ptr; }
static size_t CVPixelBufferGetBytesPerRowOfPlane(CVImageBufferRef pb, size_t idx) { return idx == 0 ? pb->y_stride : pb->uv_stride; }
static CFTypeRef
CVBufferCopyAttachment(CVImageBufferRef pb, CFStringRef key, CVAttachmentMode *mode)
{
	(void)mode;
	CFTypeRef v = CFDictionaryGetValue(pb->attachments, key);
	return v ? CFRetain(v) : NULL;
}

/* CoreMedia shims */
static OSStatus
CMBlockBufferCreateWithMemoryBlock(CFAllocatorRef a, void *mem, size_t len, CFAllocatorRef ba,
    const void *src, size_t off, size_t dlen, uint32_t fl, CMBlockBufferRef *out)
{
	(void)a; (void)ba; (void)src; (void)off; (void)fl;
	struct mock_cf_blockbuf *b = calloc(1, sizeof(*b));
	b->hdr.tid = MOCK_CF_BLOCKBUF;
	b->hdr.refcnt = 1;
	b->buf = mem ? mem : calloc(1, len ? len : 1);
	b->len = dlen;
	__atomic_add_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	*out = b;
	return noErr;
}

static OSStatus
CMBlockBufferReplaceDataBytes(const void *src, CMBlockBufferRef bb, size_t off, size_t len)
{
	memcpy(bb->buf + off, src, len);
	return noErr;
}

static OSStatus
CMVideoFormatDescriptionCreateFromH264ParameterSets(CFAllocatorRef a, size_t cnt,
    const uint8_t *const *ps, const size_t *sz, int nlen, CMFormatDescriptionRef *out)
{
	(void)a; (void)cnt; (void)ps; (void)sz; (void)nlen;
	struct mock_cf_fmtdesc *fd = calloc(1, sizeof(*fd));
	fd->hdr.tid = MOCK_CF_FMTDESC;
	fd->hdr.refcnt = 1;
	fd->codec = kCMVideoCodecType_H264;
	__atomic_add_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	*out = fd;
	return noErr;
}

static OSStatus
CMVideoFormatDescriptionCreateFromHEVCParameterSets(CFAllocatorRef a, size_t cnt,
    const uint8_t *const *ps, const size_t *sz, int nlen, CFDictionaryRef ext,
    CMFormatDescriptionRef *out)
{
	(void)a; (void)cnt; (void)ps; (void)sz; (void)nlen;
	struct mock_cf_fmtdesc *fd = calloc(1, sizeof(*fd));
	fd->hdr.tid = MOCK_CF_FMTDESC;
	fd->hdr.refcnt = 1;
	fd->codec = kCMVideoCodecType_HEVC;
	if (ext) fd->ext = (CFDictionaryRef)CFRetain(ext);
	__atomic_add_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	*out = fd;
	return noErr;
}

static CFDictionaryRef
CMFormatDescriptionGetExtensions(CMFormatDescriptionRef fd)
{
	return fd ? fd->ext : NULL;
}

static OSStatus
CMSampleBufferCreateReady(CFAllocatorRef a, CMBlockBufferRef bb, CMFormatDescriptionRef fd,
    CFIndex n, CFIndex nt, const CMSampleTimingInfo *t, CFIndex ns, const size_t *sz,
    CMSampleBufferRef *out)
{
	(void)a; (void)n; (void)nt; (void)t; (void)ns; (void)sz;
	struct mock_cf_samplebuf *sb = calloc(1, sizeof(*sb));
	sb->hdr.tid = MOCK_CF_SAMPLEBUF;
	sb->hdr.refcnt = 1;
	sb->bb = (CMBlockBufferRef)CFRetain(bb);
	sb->fd = (CMFormatDescriptionRef)CFRetain(fd);
	sb->att = CFDictionaryCreateMutable(kCFAllocatorDefault, 4, NULL, NULL);
	sb->att_arr.hdr.tid = MOCK_CF_ARRAY;
	sb->att_arr.hdr.refcnt = 1;
	sb->att_arr.hdr.immortal = true;
	sb->att_arr.items[0] = sb->att;
	sb->att_arr.n = 1;
	__atomic_add_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	*out = sb;
	return noErr;
}

static CFArrayRef
CMSampleBufferGetSampleAttachmentsArray(CMSampleBufferRef sb, Boolean create)
{
	(void)create;
	return &sb->att_arr;
}

/* Include UAPI header */
#include "sys/nx789j_iris.h"

/* Mock CMBase / VideoToolbox encoder host hooks */
struct mock_vt_encoder_obj {
	struct mock_cf_hdr hdr;
	const void *vtable;
	uint8_t storage[8192];
};

static CFTypeID VTVideoEncoderGetClassID(void) { return MOCK_CF_ENCODER; }

static OSStatus
CMDerivedObjectCreate(CFAllocatorRef alloc, const void *vtable, CFTypeID cls, CFTypeRef *out)
{
	(void)alloc; (void)cls;
	struct mock_vt_encoder_obj *o = calloc(1, sizeof(*o));
	o->hdr.tid = MOCK_CF_ENCODER;
	o->hdr.refcnt = 1;
	o->vtable = vtable;
	__atomic_add_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	*out = o;
	return noErr;
}

static void *
CMBaseObjectGetDerivedStorage(CFTypeRef obj)
{
	return ((struct mock_vt_encoder_obj *)(uintptr_t)obj)->storage;
}

static bool g_pb_attrs_saw_iosurface = false;

static OSStatus
VTEncoderSessionSetPixelBufferAttributes(VTEncoderSessionRef s, CFDictionaryRef a)
{
	(void)s;
	if (a != NULL && CFDictionaryGetValue(a, kCVPixelBufferIOSurfacePropertiesKey) != NULL) {
		__atomic_store_n(&g_pb_attrs_saw_iosurface, true, __ATOMIC_RELEASE);
	}
	return noErr;
}

static OSStatus
VTEncoderSessionCreateVideoFormatDescription(VTEncoderSessionRef s, CMVideoCodecType c,
    int32_t w, int32_t h, CFDictionaryRef ext, CMFormatDescriptionRef *out)
{
	(void)s;
	struct mock_cf_fmtdesc *fd = calloc(1, sizeof(*fd));
	fd->hdr.tid = MOCK_CF_FMTDESC;
	fd->hdr.refcnt = 1;
	fd->codec = c;
	fd->w = w;
	fd->h = h;
	if (ext) fd->ext = (CFDictionaryRef)CFRetain(ext);
	__atomic_add_fetch(&g_cf_alloc_live, 1, __ATOMIC_RELAXED);
	*out = fd;
	return noErr;
}

/* Capture emitted frames and fake kernel ioctl state */
static struct {
	uint32_t open_calls;
	struct iris_session_params last_open;
	uint32_t rt_param_calls;
	struct iris_enc_runtime_params last_rt_param;
	uint32_t encode_calls;
	uint32_t session_encode_calls;
	uint32_t drain_calls;
	bool     draining;
	uint64_t queued_tag;
	bool     queued_kf;
	bool     has_queued;
	uint32_t emitted_count;
	uint32_t emitted_kf;
	OSStatus last_emit_status;
	CMFormatDescriptionRef last_fmt;
} g_mock;

static OSStatus iris_vt_enc_copy_property(CFTypeRef obj, CFStringRef key, CFAllocatorRef allocator, void *out_val);

static OSStatus
VTEncoderSessionEmitEncodedFrame(VTEncoderSessionRef s, VTEncodeFrameRef fref,
    OSStatus st, VTEncodeInfoFlags flags, CMSampleBufferRef sb)
{
	(void)s; (void)fref; (void)flags;
	CFTypeRef re_obj = __atomic_load_n(&g_enc_reenter_obj, __ATOMIC_ACQUIRE);
	if (re_obj != NULL) {
		CFTypeRef pv = NULL;
		OSStatus pst = iris_vt_enc_copy_property(re_obj, kVTCompressionPropertyKey_AverageBitRate,
		    kCFAllocatorDefault, &pv);
		assert(pst == noErr && pv != NULL);
		CFRelease(pv);
		__atomic_add_fetch(&g_enc_reenter_calls, 1u, __ATOMIC_RELAXED);
	}
	pthread_mutex_lock(&g_enc_mock_mtx);
	g_mock.last_emit_status = st;
	if (st == noErr && sb != NULL) {
		g_mock.emitted_count++;
		CFTypeRef ns = CFDictionaryGetValue(sb->att, kCMSampleAttachmentKey_NotSync);
		if (ns == NULL || !CFBooleanGetValue((CFBooleanRef)ns)) {
			g_mock.emitted_kf++;
		}
		if (g_mock.last_fmt) CFRelease(g_mock.last_fmt);
		g_mock.last_fmt = (CMFormatDescriptionRef)CFRetain(sb->fd);
	}
	pthread_mutex_unlock(&g_enc_mock_mtx);
	return noErr;
}

static OSStatus
VTRegisterVideoEncoderWithInfo(CMVideoCodecType c, CFDictionaryRef info,
    OSStatus (*create_fn)(CMVideoCodecType, CFAllocatorRef, CFTypeRef *))
{
	(void)c; (void)info; (void)create_fn;
	return noErr;
}

/* Fake Annex-B HEVC IDR (VPS=32, SPS=33, PPS=34, IDR=19) and P-slice (TRAIL_R=1) */
static const uint8_t FAKE_HEVC_IDR[] = {
	0,0,0,1, 0x40,0x01, 0x0c,0x01,
	0,0,0,1, 0x42,0x01, 0x01,0x02,
	0,0,0,1, 0x44,0x01, 0xc0,0xf3,
	0,0,0,1, 0x26,0x01, 0xaf,0x88,0x11,0x22
};
static const uint8_t FAKE_HEVC_P[] = {
	0,0,0,1, 0x02,0x01, 0xd0,0x55,0x66
};
/* Fake Annex-B H.264 IDR (SPS=7, PPS=8, IDR=5) and P-slice (1) */
static const uint8_t FAKE_H264_IDR[] = {
	0,0,0,1, 0x67,0x64,0x00,0x29,
	0,0,0,1, 0x68,0xee,0x3c,0x80,
	0,0,0,1, 0x65,0x88,0x84,0x21,0x11
};
static const uint8_t FAKE_H264_P[] = {
	0,0,0,1, 0x41,0x9a,0x22,0x33
};

static void
mock_pick_bs(bool is_kf, const uint8_t **bs_out, size_t *len_out)
{
	if (g_mock.last_open.codec_type == IRIS_CODEC_H264) {
		*bs_out = is_kf ? FAKE_H264_IDR : FAKE_H264_P;
		*len_out = is_kf ? sizeof(FAKE_H264_IDR) : sizeof(FAKE_H264_P);
	} else {
		*bs_out = is_kf ? FAKE_HEVC_IDR : FAKE_HEVC_P;
		*len_out = is_kf ? sizeof(FAKE_HEVC_IDR) : sizeof(FAKE_HEVC_P);
	}
}

static int iris_enc_sys_open(const char *p, int fl) {
	(void)p; (void)fl;
	__atomic_add_fetch(&g_enc_fd_live, 1, __ATOMIC_RELAXED);
	return 77;
}
static int iris_enc_sys_close(int fd) {
	(void)fd;
	int rem = __atomic_sub_fetch(&g_enc_fd_live, 1, __ATOMIC_RELAXED);
	assert(rem >= 0);
	return 0;
}
static uint64_t iris_enc_now_us(void) { return 1000000ULL; }

static int
iris_enc_sys_ioctl(int fd, unsigned long cmd, void *arg)
{
	(void)fd;
	pthread_mutex_lock(&g_enc_mock_mtx);
	if (cmd == IRIS_IOC_GET_INFO) {
		struct iris_device_info *in = (struct iris_device_info *)arg;
		in->version = 1;
		in->flags = IRIS_INFO_DEV_PRESENT | IRIS_INFO_FW_PRESENT |
		    IRIS_INFO_ENCODER | IRIS_INFO_HEVC_MAIN10;
		in->codecs_mask = IRIS_CODEC_MASK_HEVC | IRIS_CODEC_MASK_H264;
		in->fw_size = 1024;
		pthread_mutex_unlock(&g_enc_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_OPEN_SESSION) {
		struct iris_session_params *sp = (struct iris_session_params *)arg;
		g_mock.open_calls++;
		g_mock.last_open = *sp;
		sp->session_id = g_mock.open_calls;
		g_mock.draining = false;
		g_mock.has_queued = false;
		g_mock.session_encode_calls = 0;
		pthread_mutex_unlock(&g_enc_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_CLOSE_SESSION) {
		g_mock.draining = false;
		g_mock.has_queued = false;
		g_mock.session_encode_calls = 0;
		pthread_mutex_unlock(&g_enc_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_SET_ENC_PARAM) {
		const struct iris_enc_runtime_params *rp = (const struct iris_enc_runtime_params *)arg;
		g_mock.rt_param_calls++;
		g_mock.last_rt_param = *rp;
		pthread_mutex_unlock(&g_enc_mock_mtx);
		return 0;
	}
	if (cmd == IRIS_IOC_ENCODE_FRAME) {
		struct iris_encode_frame *ef = (struct iris_encode_frame *)arg;
		if ((ef->flags & IRIS_ENC_FLAG_DRAIN) != 0) {
			g_mock.drain_calls++;
			g_mock.draining = true;
			if (g_mock.has_queued) {
				/* Call 1 of drain: emit last queued frame WITHOUT EOS yet */
				const uint8_t *bs = NULL;
				size_t blen = 0;
				mock_pick_bs(g_mock.queued_kf, &bs, &blen);
				memcpy((void *)(uintptr_t)ef->out_user_addr, bs, blen);
				ef->out_len = (uint32_t)blen;
				ef->out_tag = g_mock.queued_tag;
				ef->flags = IRIS_ENC_OUT_ENCODED | (g_mock.queued_kf ? IRIS_ENC_OUT_KEYFRAME : 0u);
				g_mock.has_queued = false;
				pthread_mutex_unlock(&g_enc_mock_mtx);
				return 0;
			}
			/* Call 2 of drain: deliver EOS and clear s->draining (mirrors iris_enc_finish_drain) */
			g_mock.draining = false;
			ef->flags = IRIS_ENC_OUT_EOS;
			ef->out_len = 0;
			pthread_mutex_unlock(&g_enc_mock_mtx);
			return 0;
		}
		if ((ef->flags & IRIS_ENC_FLAG_POLL) != 0) {
			ef->flags = 0;
			ef->out_len = 0;
			pthread_mutex_unlock(&g_enc_mock_mtx);
			return 0;
		}
		/* Normal encode frame: fail with EBUSY if previous drain never completed EOS! */
		if (g_mock.draining) {
			pthread_mutex_unlock(&g_enc_mock_mtx);
			errno = EBUSY;
			return -1;
		}
		g_mock.encode_calls++;
		g_mock.session_encode_calls++;
		bool kf = ((ef->flags & IRIS_ENC_FLAG_FORCE_KEYFRAME) != 0) || (g_mock.session_encode_calls == 1u);
		if (g_mock.has_queued) {
			/* 1-frame pipeline delay: emit previous frame now, queue current frame */
			const uint8_t *bs = NULL;
			size_t blen = 0;
			mock_pick_bs(g_mock.queued_kf, &bs, &blen);
			memcpy((void *)(uintptr_t)ef->out_user_addr, bs, blen);
			ef->out_len = (uint32_t)blen;
			ef->out_tag = g_mock.queued_tag;
			ef->flags = IRIS_ENC_OUT_ENCODED | (g_mock.queued_kf ? IRIS_ENC_OUT_KEYFRAME : 0u);
		} else {
			ef->flags = IRIS_ENC_OUT_NEED_MORE;
			ef->out_len = 0;
		}
		g_mock.queued_tag = ef->in_tag;
		g_mock.queued_kf = kf;
		g_mock.has_queued = true;
		pthread_mutex_unlock(&g_enc_mock_mtx);
		return 0;
	}
	pthread_mutex_unlock(&g_enc_mock_mtx);
	errno = EINVAL;
	return -1;
}

/* Pull in the real production VideoToolbox encoder implementation */
#include "userland/iris_vt_encoder.c"

/* ---- Part 1: Mirror of XNU getdirentries_common() MNT_UNION eofflag fix --------------------- */
struct sim_dir_layer {
	const char *entries[4];
	int count;
	bool is_union;
	struct sim_dir_layer *under;
};

struct sim_dir_fd {
	struct sim_dir_layer *vp;
	int offset;
};

static int
sim_getdirentries64(struct sim_dir_fd *fp, const char **out_names, int max_out, bool *eof_flag_out)
{
unionread:;
	struct sim_dir_layer *vp = fp->vp;
	int produced = 0;
	int eofflag = 0;

	while (fp->offset < vp->count && produced < max_out) {
		out_names[produced++] = vp->entries[fp->offset++];
	}
	if (fp->offset >= vp->count) {
		eofflag = 1;
	}

	/* Exact mirror of our bsd/vfs/vfs_syscalls.c getdirentries_common() fix */
	if (vp->is_union && produced > 0) {
		eofflag = 0;
	} else if (produced == 0 && vp->is_union) {
		if (vp->under != NULL) {
			fp->vp = vp->under;
			fp->offset = 0;
			goto unionread;
		}
	}
	*eof_flag_out = (eofflag != 0);
	return produced;
}

static void
test_gap_a_union_getdirentries(void)
{
	/* Case 1: /System/Library/VideoDecoders (top=H8.videodecoder, under=AV1SW.metallib) */
	struct sim_dir_layer lower = { .entries = { ".", "..", "AV1SW.metallib" }, .count = 3, .is_union = false, .under = NULL };
	struct sim_dir_layer upper = { .entries = { ".", "..", "H8.videodecoder" }, .count = 3, .is_union = true, .under = &lower };
	struct sim_dir_fd fd = { .vp = &upper, .offset = 0 };

	const char *out[8];
	bool eof = false;
	bool saw_h8 = false, saw_av1 = false;
	int calls = 0;
	while (!eof && calls < 10) {
		int n = sim_getdirentries64(&fd, out, 8, &eof);
		calls++;
		for (int i = 0; i < n; i++) {
			if (strcmp(out[i], "H8.videodecoder") == 0) saw_h8 = true;
			if (strcmp(out[i], "AV1SW.metallib") == 0) saw_av1 = true;
		}
	}
	assert(calls == 2);
	assert(eof);
	assert(saw_h8 && saw_av1);

	/* Case 2: union mount with NO underlying directory terminates cleanly on call 2 */
	struct sim_dir_layer solo_union = { .entries = { ".", "..", "HEVCH9.videoencoder" }, .count = 3, .is_union = true, .under = NULL };
	fd = (struct sim_dir_fd){ .vp = &solo_union, .offset = 0 };
	eof = false; calls = 0;
	while (!eof && calls < 10) {
		int n = sim_getdirentries64(&fd, out, 8, &eof);
		calls++;
		if (calls == 1) { assert(n == 3 && !eof); }
		if (calls == 2) { assert(n == 0 && eof); }
	}
	assert(calls == 2);

	/* Case 3: empty union top layer traverses immediately on call 1 */
	struct sim_dir_layer empty_top = { .entries = { NULL }, .count = 0, .is_union = true, .under = &lower };
	fd = (struct sim_dir_fd){ .vp = &empty_top, .offset = 0 };
	eof = false;
	int n3 = sim_getdirentries64(&fd, out, 8, &eof);
	assert(n3 == 3 && eof);

	printf("  [PASS] Gap (a) getdirentries_common MNT_UNION eofflag state machine (3/3 cases)\n");
}

/* ---- Part 2: Real iris_vt_encoder.c lifecycle tests ----------------------------------------- */
static struct mock_cf_pixelbuf *
make_pb(OSType pf, uint32_t w, uint32_t h, size_t stride, void *y, void *uv)
{
	struct mock_cf_pixelbuf *pb = calloc(1, sizeof(*pb));
	pb->hdr.tid = MOCK_CF_PIXELBUF;
	pb->hdr.refcnt = 1;
	pb->pf = pf;
	pb->w = w;
	pb->h = h;
	pb->y_stride = stride;
	pb->uv_stride = stride;
	pb->y_ptr = y;
	pb->uv_ptr = uv;
	pb->attachments = CFDictionaryCreateMutable(kCFAllocatorDefault, 8, NULL, NULL);
	g_cf_alloc_live++;
	return pb;
}

static void
destroy_encoder(CFTypeRef obj)
{
	iris_vt_enc_invalidate(obj);
	iris_vt_enc_finalize(obj);
	CFRelease(obj);
}

static void
test_gap_b_encoder_lifecycle(void)
{
	/* 2a: Dimensions (landscape/portrait 4K & replayd vs 12.2MP stills) */
	assert(iris_enc_dims_supported(3840, 2160));
	assert(iris_enc_dims_supported(2160, 3840));
	assert(iris_enc_dims_supported(1216, 2688));
	assert(!iris_enc_dims_supported(4032, 3024));
	assert(!iris_enc_dims_supported(3024, 4032));

	/* 2b: Explicit ProfileLevel handling, copy_property readback & 23G90 supported-property hygiene */
	memset(&g_mock, 0, sizeof(g_mock));
	g_pb_attrs_saw_iosurface = false;
	CFTypeRef enc_obj = NULL;
	assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &enc_obj) == noErr);
	assert(iris_vt_enc_start_session(enc_obj, (VTEncoderSessionRef)0x1, (CMVideoDimensions){ 3840, 2160 }, NULL) == noErr);
	assert(g_pb_attrs_saw_iosurface);
	CFDictionaryRef sup_props = NULL;
	assert(iris_vt_enc_copy_supported_properties(enc_obj, &sup_props) == noErr && sup_props != NULL);
	/* HDRMetadataInsertionMode & PreserveDynamicHDRMetadata belong to VideoToolbox, not codec plugin */
	assert(CFDictionaryGetValue(sup_props, CFSTR("HDRMetadataInsertionMode")) == NULL);
	assert(CFDictionaryGetValue(sup_props, CFSTR("PreserveDynamicHDRMetadata")) == NULL);
	assert(CFDictionaryGetValue(sup_props, kVTCompressionPropertyKey_TransferFunction) != NULL);
	CFRelease(sup_props);

	/* Reject Main42210 */
	assert(iris_vt_enc_set_property(enc_obj, kVTCompressionPropertyKey_ProfileLevel,
	    CFSTR("HEVC_Main42210_AutoLevel")) == kVTPropertyNotSupportedErr);
	/* Accept explicit HEVC_Main10_5_1 and read back */
	assert(iris_vt_enc_set_property(enc_obj, kVTCompressionPropertyKey_ProfileLevel,
	    CFSTR("HEVC_Main10_5_1")) == noErr);
	CFTypeRef pl_out = NULL;
	assert(iris_vt_enc_copy_property(enc_obj, kVTCompressionPropertyKey_ProfileLevel,
	    kCFAllocatorDefault, &pl_out) == noErr);
	assert(pl_out != NULL && CFEqual(pl_out, CFSTR("HEVC_Main10_5_1")));
	CFRelease(pl_out);
	/* 10-bit AverageBitRate default reflects +25% Main10 uplift */
	CFTypeRef br10 = NULL;
	assert(iris_vt_enc_copy_property(enc_obj, kVTCompressionPropertyKey_AverageBitRate,
	    kCFAllocatorDefault, &br10) == noErr);
	int32_t br10_val = 0;
	assert(CFNumberGetValue((CFNumberRef)br10, kCFNumberSInt32Type, &br10_val));
	CFRelease(br10);
	assert(br10_val > (int32_t)iris_enc_default_bitrate(3840, 2160, 30, IRIS_CODEC_HEVC));
	/* Switch back to 8-bit HEVC_Main_AutoLevel clears is_10bit */
	assert(iris_vt_enc_set_property(enc_obj, kVTCompressionPropertyKey_ProfileLevel,
	    CFSTR("HEVC_Main_AutoLevel")) == noErr);
	struct iris_vt_encoder *st = (struct iris_vt_encoder *)CMBaseObjectGetDerivedStorage(enc_obj);
	assert(!st->is_10bit);
	assert(iris_vt_enc_copy_property(enc_obj, kVTCompressionPropertyKey_ProfileLevel,
	    kCFAllocatorDefault, &pl_out) == noErr);
	assert(CFEqual(pl_out, CFSTR("HEVC_Main_AutoLevel")));
	CFRelease(pl_out);
	destroy_encoder(enc_obj);

	/* H.264 rejects Main10 */
	CFTypeRef avc_obj = NULL;
	assert(iris_encoder_create_instance(kCMVideoCodecType_H264, kCFAllocatorDefault, &avc_obj) == noErr);
	assert(iris_vt_enc_start_session(avc_obj, (VTEncoderSessionRef)0x1, (CMVideoDimensions){ 1920, 1080 }, NULL) == noErr);
	assert(iris_vt_enc_set_property(avc_obj, kVTCompressionPropertyKey_ProfileLevel,
	    CFSTR("HEVC_Main10_AutoLevel")) == kVTPropertyNotSupportedErr);
	destroy_encoder(avc_obj);

	/* 2c: 10-bit P010 default BT.2020 HLG persistence into CMFormatDescription */
	memset(&g_mock, 0, sizeof(g_mock));
	uint8_t dummy_y[4096] = { 0 }, dummy_uv[4096] = { 0 };
	assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &enc_obj) == noErr);
	assert(iris_vt_enc_start_session(enc_obj, (VTEncoderSessionRef)0x1, (CMVideoDimensions){ 1920, 1080 }, NULL) == noErr);
	assert(iris_vt_enc_set_property(enc_obj, kVTCompressionPropertyKey_ProfileLevel,
	    CFSTR("HEVC_Main10_AutoLevel")) == noErr);
	/* 2e: P010 stride < width*2 MUST fail with paramErr without hitting kernel */
	struct mock_cf_pixelbuf *bad_pb = make_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
	    1920, 1080, 1920, dummy_y, dummy_uv);
	CMTime pts0 = { 0, 60, 1, 0 }, dur = { 1, 60, 1, 0 };
	VTEncodeInfoFlags ifl = 0;
	assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x11, bad_pb, &pts0, &dur, NULL, &ifl) == paramErr);
	assert(g_mock.encode_calls == 0);
	CFRelease(bad_pb);

	struct mock_cf_pixelbuf *p010_pb = make_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
	    1920, 1080, 3840, dummy_y, dummy_uv);
	assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x12, p010_pb, &pts0, &dur, NULL, &ifl) == noErr);
	assert(iris_vt_enc_complete_frames(enc_obj, NULL) == noErr);
	assert(g_mock.emitted_count == 1 && g_mock.last_fmt != NULL && g_mock.last_fmt->ext != NULL);
	assert(CFEqual(CFDictionaryGetValue(g_mock.last_fmt->ext, CFSTR("CVImageBufferColorPrimaries")), CFSTR("ITU_R_2020")));
	assert(CFEqual(CFDictionaryGetValue(g_mock.last_fmt->ext, CFSTR("CVImageBufferTransferFunction")), CFSTR("ITU_R_2100_HLG")));
	assert(((g_mock.last_open.color_full_range & IRIS_COLOR_SPACE_MASK) >> IRIS_COLOR_SPACE_SHIFT) == IRIS_COLOR_SPACE_BT2020_HLG);
	assert((g_mock.last_open.color_full_range & IRIS_COLOR_FLAG_10BIT_P010) != 0u);
	CFRelease(p010_pb);
	if (g_mock.last_fmt) { CFRelease(g_mock.last_fmt); g_mock.last_fmt = NULL; }
	destroy_encoder(enc_obj);

	/* 2d + 2f: CVPixelBuffer PQ + mdcv + clli adoption + mid-session CompleteFrames EOS + ForceKeyFrame */
	memset(&g_mock, 0, sizeof(g_mock));
	assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &enc_obj) == noErr);
	assert(iris_vt_enc_start_session(enc_obj, (VTEncoderSessionRef)0x1, (CMVideoDimensions){ 3840, 2160 }, NULL) == noErr);

	struct mock_cf_pixelbuf *pq_pb = make_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
	    3840, 2160, 7680, dummy_y, dummy_uv);
	uint8_t mdcv[24] = { 1, 2, 3, 4 };
	uint8_t clli[4] = { 0x03, 0xe8, 0x01, 0x90 };
	CFDataRef d_md = CFDataCreate(kCFAllocatorDefault, mdcv, sizeof(mdcv));
	CFDataRef d_cl = CFDataCreate(kCFAllocatorDefault, clli, sizeof(clli));
	CFDictionarySetValue(pq_pb->attachments, CFSTR("CVImageBufferColorPrimaries"), CFSTR("ITU_R_2020"));
	CFDictionarySetValue(pq_pb->attachments, CFSTR("CVImageBufferYCbCrMatrix"), CFSTR("ITU_R_2020"));
	CFDictionarySetValue(pq_pb->attachments, CFSTR("CVImageBufferTransferFunction"), CFSTR("SMPTE_ST_2084_PQ"));
	CFDictionarySetValue(pq_pb->attachments, CFSTR("MasteringDisplayColorVolume"), d_md);
	CFDictionarySetValue(pq_pb->attachments, CFSTR("ContentLightLevelInfo"), d_cl);
	CFRelease(d_md);
	CFRelease(d_cl);

	/* Encode frame 0 + frame 1, then mid-session complete_frames (must consume BOTH frame 1 AND EOS!) */
	CMTime pts1 = { 1, 60, 1, 0 }, pts2 = { 2, 60, 1, 0 };
	assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x21, pq_pb, &pts0, &dur, NULL, &ifl) == noErr);
	assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x22, pq_pb, &pts1, &dur, NULL, &ifl) == noErr);
	assert(iris_vt_enc_complete_frames(enc_obj, NULL) == noErr);
	assert(!g_mock.draining);       /* EOS received -> s->draining cleared! */
	assert(g_mock.drain_calls == 2); /* Call 1 emitted last frame, Call 2 collected EOS */
	assert(g_mock.emitted_count == 2);

	/* Continue encoding frame 2 with ForceKeyFrame AFTER mid-session flush -> must NOT wedge EBUSY */
	CFMutableDictionaryRef fkf = CFDictionaryCreateMutable(kCFAllocatorDefault, 2, NULL, NULL);
	CFDictionarySetValue(fkf, kVTEncodeFrameOptionKey_ForceKeyFrame, kCFBooleanTrue);
	assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x23, pq_pb, &pts2, &dur, fkf, &ifl) == noErr);
	assert(iris_vt_enc_complete_frames(enc_obj, NULL) == noErr);
	assert(g_mock.emitted_count == 3);
	assert(g_mock.emitted_kf == 2);
	assert(((g_mock.last_open.color_full_range & IRIS_COLOR_SPACE_MASK) >> IRIS_COLOR_SPACE_SHIFT) == IRIS_COLOR_SPACE_BT2020_PQ);
	assert(g_mock.last_fmt != NULL && g_mock.last_fmt->ext != NULL);
	assert(CFEqual(CFDictionaryGetValue(g_mock.last_fmt->ext, CFSTR("CVImageBufferTransferFunction")), CFSTR("SMPTE_ST_2084_PQ")));
	assert(CFDictionaryGetValue(g_mock.last_fmt->ext, CFSTR("MasteringDisplayColorVolume")) != NULL);
	assert(CFDictionaryGetValue(g_mock.last_fmt->ext, CFSTR("ContentLightLevelInfo")) != NULL);

	CFRelease(fkf);
	CFRelease(pq_pb);
	if (g_mock.last_fmt) { CFRelease(g_mock.last_fmt); g_mock.last_fmt = NULL; }
	destroy_encoder(enc_obj);

	/* 2g: Wave-6 IRIS-2 + IRIS-3: ConstantBitRate (CBR/STAGE_1), mid-stream runtime bitrate/GOP ioctl,
	 *     mid-stream 8-bit->10-bit mismatch guard, and undersized CVPixelBuffer rejection! */
	memset(&g_mock, 0, sizeof(g_mock));
	assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &enc_obj) == noErr);
	assert(iris_vt_enc_start_session(enc_obj, (VTEncoderSessionRef)0x1, (CMVideoDimensions){ 1920, 1080 }, NULL) == noErr);
	{
		int32_t cbr8m = 8000000;
		CFNumberRef cf_cbr = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &cbr8m);
		assert(iris_vt_enc_set_property(enc_obj, CFSTR("ConstantBitRate"), cf_cbr) == noErr);
		CFRelease(cf_cbr);

		CFTypeRef cbr_rd = NULL;
		int32_t cbr_val = 0;
		assert(iris_vt_enc_copy_property(enc_obj, CFSTR("ConstantBitRate"), kCFAllocatorDefault, &cbr_rd) == noErr);
		assert(CFNumberGetValue((CFNumberRef)cbr_rd, kCFNumberSInt32Type, &cbr_val) && cbr_val == 8000000);
		CFRelease(cbr_rd);

		/* Undersized CVPixelBuffer (640x360 < 1920x1080) MUST fail with paramErr before touching kernel */
		struct mock_cf_pixelbuf *small_pb = make_pb(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
		    640, 360, 1920, dummy_y, dummy_uv);
		assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x30, small_pb, &pts0, &dur, NULL, &ifl) == paramErr);
		assert(g_mock.open_calls == 0 && g_mock.encode_calls == 0);
		CFRelease(small_pb);

		/* First valid 8-bit frame opens HW in IRIS_RC_MODE_CBR with 8 Mbps */
		struct mock_cf_pixelbuf *nv12_pb = make_pb(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
		    1920, 1080, 1920, dummy_y, dummy_uv);
		assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x31, nv12_pb, &pts0, &dur, NULL, &ifl) == noErr);
		assert(g_mock.open_calls == 1 && g_mock.last_open.rc_mode == IRIS_RC_MODE_CBR &&
		    g_mock.last_open.bitrate_bps == 8000000u);

		/* Mid-stream ConstantBitRate -> 4 Mbps and MaxKeyFrameInterval -> 60 push IRIS_IOC_SET_ENC_PARAM live! */
		int32_t cbr4m = 4000000, gop60 = 60;
		CFNumberRef cf_cbr4 = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &cbr4m);
		CFNumberRef cf_gop60 = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &gop60);
		assert(iris_vt_enc_set_property(enc_obj, CFSTR("ConstantBitRate"), cf_cbr4) == noErr);
		assert(g_mock.rt_param_calls == 1 && g_mock.last_rt_param.bitrate_bps == 4000000u &&
		    g_mock.last_rt_param.gop_frames == 0u);
		assert(iris_vt_enc_set_property(enc_obj, kVTCompressionPropertyKey_MaxKeyFrameInterval, cf_gop60) == noErr);
		assert(g_mock.rt_param_calls == 2 && g_mock.last_rt_param.gop_frames == 60u);
		CFRelease(cf_cbr4);
		CFRelease(cf_gop60);

		/* Mid-stream 8-bit -> 10-bit pixel buffer mismatch MUST reject cleanly with paramErr (0 kernel DMA corruption) */
		struct mock_cf_pixelbuf *p010_mid = make_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
		    1920, 1080, 3840, dummy_y, dummy_uv);
		uint32_t ec_before = g_mock.encode_calls;
		assert(iris_vt_enc_encode_frame(enc_obj, (VTEncodeFrameRef)0x32, p010_mid, &pts1, &dur, NULL, &ifl) == paramErr);
		assert(g_mock.encode_calls == ec_before);
		assert((ifl & kVTEncodeInfo_FrameDropped) != 0u);
		CFRelease(p010_mid);

		assert(iris_vt_enc_complete_frames(enc_obj, NULL) == noErr);
		CFRelease(nv12_pb);
		if (g_mock.last_fmt) { CFRelease(g_mock.last_fmt); g_mock.last_fmt = NULL; }
	}
	destroy_encoder(enc_obj);
	assert(g_cf_alloc_live == 0);

	printf("  [PASS] Gap (b) iris_vt_encoder.c lifecycle + Wave-6 CBR/runtime-param/10bit-guard/dims (0 CF leaks)\n");
}

/* ---- Part 3: Wave-10 50,000-step deterministic Iris Encoder ASan+LSan+UBSan Fuzz ------------ */
static void
test_wave10_encoder_fuzz_50k(void)
{
	uint32_t rng = 0x56454E43u;
	uint32_t dims_ok = 0u, annex_ok = 0u, enc_sess = 0u, enc_frames = 0u, rt_updates = 0u;
	uint8_t src_buf[96], dst_buf[128], dummy_y[4096] = { 0 }, dummy_uv[4096] = { 0 };
	struct iris_nal_parse_result nres;
	static const int32_t sess_w[5] = { 640, 1280, 1920, 2160, 3840 };
	static const int32_t sess_h[5] = { 360, 720, 1080, 3840, 2160 };

	for (uint32_t step = 0u; step < 50000u; step++) {
		rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;

		/* 1. Dimension & bitrate gate fuzz (50,000x) */
		int32_t rw = (int32_t)(rng % 4608u);
		int32_t rh = (int32_t)((rng >> 13) % 4608u);
		bool exp_dim = (rw >= 64 && rh >= 64 && (rw & 1) == 0 && (rh & 1) == 0 &&
		    rw <= 4096 && rh <= 4096 && (uint64_t)rw * (uint64_t)rh <= 4096ULL * 2160ULL);
		assert(iris_enc_dims_supported(rw, rh) == exp_dim);
		if (exp_dim) {
			uint32_t fps = 15u + ((rng >> 4) % 106u);
			uint32_t br = iris_enc_default_bitrate((uint32_t)rw, (uint32_t)rh, fps,
			    (rng & 1u) ? IRIS_CODEC_HEVC : IRIS_CODEC_H264);
			assert(br >= 500000u && br <= 200000000u);
			dims_ok++;
		}

		/* 2. Annex-B -> HVCC/AVCC splitter & PS extractor fuzz (50,000x) */
		uint32_t fcodec = ((rng >> 2) & 1u) ? IRIS_CODEC_HEVC : IRIS_CODEC_H264;
		if ((step & 1u) == 0u) {
			bool is_idr = ((rng >> 3) & 1u) != 0u;
			const uint8_t *src = (fcodec == IRIS_CODEC_HEVC)
			    ? (is_idr ? FAKE_HEVC_IDR : FAKE_HEVC_P)
			    : (is_idr ? FAKE_H264_IDR : FAKE_H264_P);
			size_t slen = (fcodec == IRIS_CODEC_HEVC)
			    ? (is_idr ? sizeof(FAKE_HEVC_IDR) : sizeof(FAKE_HEVC_P))
			    : (is_idr ? sizeof(FAKE_H264_IDR) : sizeof(FAKE_H264_P));
			size_t dcap = ((rng >> 6) % 16u == 0u) ? 4u : sizeof(dst_buf);
			bool ok = iris_annexb_to_avcc_hvcc(src, slen, fcodec, dst_buf, dcap, &nres);
			if (dcap == sizeof(dst_buf)) {
				assert(ok);
				assert(nres.is_keyframe == is_idr && nres.vcl_nal_count == 1u);
				assert(nres.payload_len > 4u && nres.payload_len <= dcap);
				if (is_idr) {
					assert(nres.has_sps && nres.has_pps);
					if (fcodec == IRIS_CODEC_HEVC) assert(nres.has_vps);
				}
				annex_ok++;
			} else {
				assert(!ok); /* Undersized dst_cap cleanly rejected */
			}
		} else {
			size_t rlen = (size_t)((rng >> 5) % sizeof(src_buf));
			for (size_t i = 0; i < rlen; i++) {
				rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
				/* Bias some 0x00/0x01 bytes to hit 3-byte & 4-byte start code edge cases */
				uint8_t b = (uint8_t)(rng & 0xffu);
				src_buf[i] = (b < 48u) ? 0x00u : (b < 64u ? 0x01u : b);
			}
			size_t dcap = 4u + (size_t)((rng >> 11) % (sizeof(dst_buf) - 4u));
			if (iris_annexb_to_avcc_hvcc(src_buf, rlen, fcodec, dst_buf, dcap, &nres)) {
				assert(nres.ps_count <= IRIS_VT_ENC_PS_MAX);
				assert(nres.ps_used <= IRIS_VT_ENC_PS_BUF_CAP);
				assert(nres.payload_len <= dcap);
				annex_ok++;
			}
		}

		/* 3. Periodic full VTEncoder session lifecycle (250 cycles: H.264 8b + HEVC 8b/10b, CBR/VBR,
		 *    live IRIS_IOC_SET_ENC_PARAM bitrate/GOP, mid-stream mismatch guard, mid-session drain EOS) */
		if ((step % 200u) == 0u) {
			memset(&g_mock, 0, sizeof(g_mock));
			bool is_hevc = ((enc_sess % 3u) != 0u);
			bool is_10bit = is_hevc && ((enc_sess % 3u) == 2u);
			bool use_cbr = ((enc_sess & 1u) != 0u);
			uint32_t di = enc_sess % 5u;
			int32_t sw = sess_w[di], sh = sess_h[di];
			CFTypeRef obj = NULL;
			assert(iris_encoder_create_instance(is_hevc ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264,
			    kCFAllocatorDefault, &obj) == noErr && obj != NULL);
			assert(iris_vt_enc_start_session(obj, (VTEncoderSessionRef)0x1, (CMVideoDimensions){ sw, sh }, NULL) == noErr);

			if (is_hevc) {
				assert(iris_vt_enc_set_property(obj, kVTCompressionPropertyKey_ProfileLevel,
				    CFSTR("HEVC_Main42210_AutoLevel")) == kVTPropertyNotSupportedErr);
				assert(iris_vt_enc_set_property(obj, kVTCompressionPropertyKey_ProfileLevel,
				    is_10bit ? CFSTR("HEVC_Main10_AutoLevel") : CFSTR("HEVC_Main_AutoLevel")) == noErr);
			} else {
				assert(iris_vt_enc_set_property(obj, kVTCompressionPropertyKey_ProfileLevel,
				    CFSTR("HEVC_Main10_AutoLevel")) == kVTPropertyNotSupportedErr);
			}

			int32_t init_br = 4000000 + (int32_t)((rng >> 4) % 16000000u);
			CFNumberRef cf_br = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &init_br);
			assert(iris_vt_enc_set_property(obj,
			    use_cbr ? CFSTR("ConstantBitRate") : kVTCompressionPropertyKey_AverageBitRate, cf_br) == noErr);
			CFRelease(cf_br);

			/* Undersized dims rejected before HW open; undersized stride rejected before any encode ioctl */
			OSType good_pf = is_10bit ? kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
			                          : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
			size_t good_stride = (size_t)sw * (is_10bit ? 2u : 1u);
			CMTime pts = { 0, 60, 1, 0 }, dur = { 1, 60, 1, 0 };
			VTEncodeInfoFlags fl = 0u;
			struct mock_cf_pixelbuf *small_pb = make_pb(good_pf, (uint32_t)(sw - 16), (uint32_t)sh,
			    good_stride, dummy_y, dummy_uv);
			assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)(uintptr_t)(step + 1u), small_pb, &pts, &dur, NULL, &fl) == paramErr);
			assert(g_mock.open_calls == 0u && g_mock.encode_calls == 0u);
			CFRelease(small_pb);

			struct mock_cf_pixelbuf *bad_pb = make_pb(good_pf, (uint32_t)sw, (uint32_t)sh,
			    good_stride - 2u, dummy_y, dummy_uv);
			assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)(uintptr_t)(step + 1u), bad_pb, &pts, &dur, NULL, &fl) == paramErr);
			assert(g_mock.open_calls == 1u && g_mock.encode_calls == 0u);
			CFRelease(bad_pb);

			struct mock_cf_pixelbuf *pb = make_pb(good_pf, (uint32_t)sw, (uint32_t)sh, good_stride, dummy_y, dummy_uv);
			if (is_10bit && (enc_sess & 2u)) {
				CFDictionarySetValue(pb->attachments, CFSTR("CVImageBufferColorPrimaries"), CFSTR("ITU_R_2020"));
				CFDictionarySetValue(pb->attachments, CFSTR("CVImageBufferYCbCrMatrix"), CFSTR("ITU_R_2020"));
				CFDictionarySetValue(pb->attachments, CFSTR("CVImageBufferTransferFunction"), CFSTR("SMPTE_ST_2084_PQ"));
			}

			/* Encode 2 frames, then live runtime bitrate + GOP update via IRIS_IOC_SET_ENC_PARAM */
			assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)(uintptr_t)(step + 2u), pb, &pts, &dur, NULL, &fl) == noErr);
			pts.value = 1;
			assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)(uintptr_t)(step + 3u), pb, &pts, &dur, NULL, &fl) == noErr);
			uint32_t expect_opens = (is_10bit && (enc_sess & 2u)) ? 2u : 1u;
			assert(g_mock.open_calls == expect_opens);
			if (is_10bit && (enc_sess & 2u)) {
				assert(((g_mock.last_open.color_full_range & IRIS_COLOR_SPACE_MASK) >>
				    IRIS_COLOR_SPACE_SHIFT) == IRIS_COLOR_SPACE_BT2020_PQ);
				assert((g_mock.last_open.color_full_range & IRIS_COLOR_FLAG_10BIT_P010) != 0u);
			}
			assert(g_mock.last_open.rc_mode == (use_cbr ? IRIS_RC_MODE_CBR : IRIS_RC_MODE_VBR));

			int32_t new_br = 2000000 + (int32_t)((rng >> 8) % 24000000u);
			if (new_br == init_br) new_br += 100000;
			int32_t new_gop = 15 + (int32_t)((rng >> 12) % 105u);
			if (new_gop == 30) new_gop = 45;
			CFNumberRef cf_nbr = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &new_br);
			CFNumberRef cf_ngop = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &new_gop);
			assert(iris_vt_enc_set_property(obj,
			    use_cbr ? CFSTR("ConstantBitRate") : kVTCompressionPropertyKey_AverageBitRate, cf_nbr) == noErr);
			assert(iris_vt_enc_set_property(obj, kVTCompressionPropertyKey_MaxKeyFrameInterval, cf_ngop) == noErr);
			assert(g_mock.rt_param_calls == 2u && g_mock.last_rt_param.gop_frames == (uint32_t)new_gop);
			CFRelease(cf_nbr);
			CFRelease(cf_ngop);
			rt_updates += 2u;

			/* Mid-stream 8b <-> 10b mismatch guard */
			OSType wrong_pf = is_10bit ? kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
			                           : kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange;
			struct mock_cf_pixelbuf *mis_pb = make_pb(wrong_pf, (uint32_t)sw, (uint32_t)sh,
			    (size_t)sw * (is_10bit ? 1u : 2u), dummy_y, dummy_uv);
			pts.value = 2;
			assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)(uintptr_t)(step + 4u), mis_pb, &pts, &dur, NULL, &fl) == paramErr);
			assert((fl & kVTEncodeInfo_FrameDropped) != 0u);
			CFRelease(mis_pb);

			/* Mid-session complete_frames (must drain to EOS) + post-drain continuation with ForceKeyFrame */
			assert(iris_vt_enc_complete_frames(obj, NULL) == noErr);
			assert(!g_mock.draining && g_mock.emitted_count == 2u);
			CFMutableDictionaryRef fkf = CFDictionaryCreateMutable(kCFAllocatorDefault, 2, NULL, NULL);
			CFDictionarySetValue(fkf, kVTEncodeFrameOptionKey_ForceKeyFrame, kCFBooleanTrue);
			pts.value = 3;
			assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)(uintptr_t)(step + 5u), pb, &pts, &dur, fkf, &fl) == noErr);
			assert(iris_vt_enc_complete_frames(obj, NULL) == noErr);
			assert(!g_mock.draining && g_mock.emitted_count == 3u && g_mock.emitted_kf >= 2u);
			CFRelease(fkf);
			CFRelease(pb);
			if (g_mock.last_fmt) { CFRelease(g_mock.last_fmt); g_mock.last_fmt = NULL; }
			destroy_encoder(obj);
			assert(g_cf_alloc_live == 0);
			enc_sess++;
			enc_frames += 3u;
		}
	}
	assert(dims_ok >= 5000u && annex_ok >= 23000u && enc_sess == 250u && rt_updates == 500u);
	assert(g_cf_alloc_live == 0);
	printf("  [PASS] Wave-10 50,000-step Iris VEnc fuzz "
	    "(dims_ok=%u, annexb_ok=%u, enc_sess=%u, frames=%u, rt_param=%u, cf_leaks=0)\n",
	    dims_ok, annex_ok, enc_sess, enc_frames, rt_updates);
}

struct w16_enc_tsan_ctx {
	CFTypeRef obj;
	struct mock_cf_pixelbuf *pb;
	volatile int stop;
};

static void *w16_enc_t_encode(void *arg) {
	struct w16_enc_tsan_ctx *c = (struct w16_enc_tsan_ctx *)arg;
	for (uint32_t i = 0; i < 48u && !__atomic_load_n(&c->stop, __ATOMIC_ACQUIRE); i++) {
		CMTime pts = { (int64_t)i, 60, 1, 0 }, dur = { 1, 60, 1, 0 };
		VTEncodeInfoFlags fl = 0u;
		(void)iris_vt_enc_encode_frame(c->obj, (VTEncodeFrameRef)(uintptr_t)(i + 1u),
		    c->pb, &pts, &dur, NULL, &fl);
		if ((i & 7u) == 0u) sched_yield();
	}
	return NULL;
}

static void *w16_enc_t_props(void *arg) {
	struct w16_enc_tsan_ctx *c = (struct w16_enc_tsan_ctx *)arg;
	for (uint32_t i = 0; i < 48u && !__atomic_load_n(&c->stop, __ATOMIC_ACQUIRE); i++) {
		int32_t br = 12000000 + (int32_t)(i * 100000u);
		CFNumberRef n = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &br);
		(void)iris_vt_enc_set_property(c->obj, kVTCompressionPropertyKey_AverageBitRate, n);
		CFRelease(n);
		CFTypeRef pv = NULL;
		if (iris_vt_enc_copy_property(c->obj, kVTCompressionPropertyKey_ProfileLevel,
		    kCFAllocatorDefault, &pv) == noErr && pv != NULL) {
			CFRelease(pv);
		}
		if ((i & 15u) == 7u) {
			(void)iris_vt_enc_complete_frames(c->obj, NULL);
		}
	}
	return NULL;
}

static void *w16_enc_t_invalidate(void *arg) {
	struct w16_enc_tsan_ctx *c = (struct w16_enc_tsan_ctx *)arg;
	sched_yield();
	assert(iris_vt_enc_invalidate(c->obj) == noErr);
	__atomic_store_n(&c->stop, 1, __ATOMIC_RELEASE);
	return NULL;
}

static void
test_wave16_encoder_4k60_hlg_rebuild_and_tsan(void)
{
	/* Static 4K60 P010 scratch planes (7680 * 2160 = ~16.6 MB, zero heap churn) */
	uint8_t *p_y = calloc(7680u, 2160u);
	uint8_t *p_uv = calloc(7680u, 1080u);
	assert(p_y != NULL && p_uv != NULL);

	/* 1. 4K60 10-bit P010 HLG session followed by clean in-place start_session() rebuild to 1080p 8-bit SDR */
	memset(&g_mock, 0, sizeof(g_mock));
	CFTypeRef obj = NULL;
	assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &obj) == noErr && obj != NULL);
	assert(iris_vt_enc_start_session(obj, (VTEncoderSessionRef)0x1, (CMVideoDimensions){ 3840, 2160 }, NULL) == noErr);
	int32_t fps60 = 60;
	CFNumberRef cf_fps = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &fps60);
	assert(iris_vt_enc_set_property(obj, kVTCompressionPropertyKey_ExpectedFrameRate, cf_fps) == noErr);
	CFRelease(cf_fps);
	assert(iris_vt_enc_set_property(obj, kVTCompressionPropertyKey_ProfileLevel, CFSTR("HEVC_Main10_AutoLevel")) == noErr);

	struct mock_cf_pixelbuf *pb_hlg = make_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
	    3840u, 2160u, 7680u, p_y, p_uv);
	CFDictionarySetValue(pb_hlg->attachments, CFSTR("CVImageBufferColorPrimaries"), CFSTR("ITU_R_2020"));
	CFDictionarySetValue(pb_hlg->attachments, CFSTR("CVImageBufferYCbCrMatrix"), CFSTR("ITU_R_2020"));
	CFDictionarySetValue(pb_hlg->attachments, CFSTR("CVImageBufferTransferFunction"), CFSTR("ITU_R_2100_HLG"));
	CMTime pts = { 0, 60, 1, 0 }, dur = { 1, 60, 1, 0 };
	VTEncodeInfoFlags fl = 0u;
	assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)0x11, pb_hlg, &pts, &dur, NULL, &fl) == noErr);
	pts.value = 1;
	assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)0x12, pb_hlg, &pts, &dur, NULL, &fl) == noErr);
	assert(iris_vt_enc_complete_frames(obj, NULL) == noErr);
	assert(((g_mock.last_open.color_full_range & IRIS_COLOR_SPACE_MASK) >> IRIS_COLOR_SPACE_SHIFT) == IRIS_COLOR_SPACE_BT2020_HLG);
	assert((g_mock.last_open.color_full_range & IRIS_COLOR_FLAG_10BIT_P010) != 0u);
	assert(g_mock.last_open.fps == 60u && g_mock.last_open.bitrate_bps >= 50000000u);
	CFRelease(pb_hlg);

	/* Rebuild SAME object for 1080p 8-bit SDR -> old 10-bit HLG state/CF props/hw session MUST be wiped cleanly! */
	uint32_t opens_before = g_mock.open_calls;
	assert(iris_vt_enc_start_session(obj, (VTEncoderSessionRef)0x2, (CMVideoDimensions){ 1920, 1080 }, NULL) == noErr);
	struct mock_cf_pixelbuf *pb_sdr = make_pb(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
	    1920u, 1080u, 1920u, p_y, p_uv);
	pts.value = 0;
	assert(iris_vt_enc_encode_frame(obj, (VTEncodeFrameRef)0x21, pb_sdr, &pts, &dur, NULL, &fl) == noErr);
	assert(iris_vt_enc_complete_frames(obj, NULL) == noErr);
	assert(g_mock.open_calls == opens_before + 1u);
	assert((g_mock.last_open.color_full_range & IRIS_COLOR_FLAG_10BIT_P010) == 0u);
	assert(g_mock.last_open.width == 1920u && g_mock.last_open.height == 1080u);
	CFRelease(pb_sdr);

	/* Post-invalidate guards refuse all ops & never reopen FD */
	assert(iris_vt_enc_invalidate(obj) == noErr);
	assert(__atomic_load_n(&g_enc_fd_live, __ATOMIC_ACQUIRE) == 0);
	assert(iris_vt_enc_start_session(obj, (VTEncoderSessionRef)0x3, (CMVideoDimensions){ 1920, 1080 }, NULL) == kVTVideoEncoderMalfunctionErr);
	assert(iris_vt_enc_set_property(obj, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue) == kVTVideoEncoderMalfunctionErr);
	assert(iris_vt_enc_complete_frames(obj, NULL) == kVTVideoEncoderMalfunctionErr);
	assert(iris_vt_enc_prepare_to_encode_frames(obj) == kVTVideoEncoderMalfunctionErr);
	assert(__atomic_load_n(&g_enc_fd_live, __ATOMIC_ACQUIRE) == 0);
	if (g_mock.last_fmt) { CFRelease(g_mock.last_fmt); g_mock.last_fmt = NULL; }
	iris_vt_enc_finalize(obj);
	CFRelease(obj);
	assert(__atomic_load_n(&g_cf_alloc_live, __ATOMIC_ACQUIRE) == 0);

	/* 2. 4-thread concurrent encode + reentrant EmitEncodedFrame + props/drain + invalidate/finalize stress
	 *    Proves ZERO deadlock, ZERO UAF, ZERO FD leak, ZERO race under ASan+UBSan+LSan & TSan! */
	struct mock_cf_pixelbuf *pb_tsan = make_pb(kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange,
	    640u, 360u, 1280u, p_y, p_uv);
	CFDictionarySetValue(pb_tsan->attachments, CFSTR("CVImageBufferColorPrimaries"), CFSTR("ITU_R_2020"));
	CFDictionarySetValue(pb_tsan->attachments, CFSTR("CVImageBufferYCbCrMatrix"), CFSTR("ITU_R_2020"));
	CFDictionarySetValue(pb_tsan->attachments, CFSTR("CVImageBufferTransferFunction"), CFSTR("ITU_R_2100_HLG"));
	__atomic_store_n(&g_enc_reenter_calls, 0u, __ATOMIC_RELEASE);

	for (uint32_t round = 0; round < 20u; round++) {
		pthread_mutex_lock(&g_enc_mock_mtx);
		if (g_mock.last_fmt) { CFRelease(g_mock.last_fmt); g_mock.last_fmt = NULL; }
		memset(&g_mock, 0, sizeof(g_mock));
		pthread_mutex_unlock(&g_enc_mock_mtx);

		CFTypeRef tobj = NULL;
		assert(iris_encoder_create_instance(kCMVideoCodecType_HEVC, kCFAllocatorDefault, &tobj) == noErr && tobj != NULL);
		assert(iris_vt_enc_start_session(tobj, (VTEncoderSessionRef)0x1, (CMVideoDimensions){ 640, 360 }, NULL) == noErr);
		__atomic_store_n(&g_enc_reenter_obj, tobj, __ATOMIC_RELEASE);

		struct w16_enc_tsan_ctx ctx = { tobj, pb_tsan, 0 };
		pthread_t th[4];
		assert(pthread_create(&th[0], NULL, w16_enc_t_encode, &ctx) == 0);
		assert(pthread_create(&th[1], NULL, w16_enc_t_encode, &ctx) == 0);
		assert(pthread_create(&th[2], NULL, w16_enc_t_props, &ctx) == 0);
		assert(pthread_create(&th[3], NULL, w16_enc_t_invalidate, &ctx) == 0);
		for (int k = 0; k < 4; k++) assert(pthread_join(th[k], NULL) == 0);
		__atomic_store_n(&g_enc_reenter_obj, NULL, __ATOMIC_RELEASE);

		assert(iris_vt_enc_encode_frame(tobj, (VTEncodeFrameRef)0x999, pb_tsan, &pts, &dur, NULL, &fl) == kVTVideoEncoderMalfunctionErr);
		assert(__atomic_load_n(&g_enc_fd_live, __ATOMIC_ACQUIRE) == 0);

		pthread_mutex_lock(&g_enc_mock_mtx);
		if (g_mock.last_fmt) { CFRelease(g_mock.last_fmt); g_mock.last_fmt = NULL; }
		pthread_mutex_unlock(&g_enc_mock_mtx);
		iris_vt_enc_finalize(tobj);
		CFRelease(tobj);
	}
	CFRelease(pb_tsan);
	free(p_y);
	free(p_uv);
	assert(__atomic_load_n(&g_enc_reenter_calls, __ATOMIC_ACQUIRE) > 0u);
	assert(__atomic_load_n(&g_enc_fd_live, __ATOMIC_ACQUIRE) == 0);
	assert(__atomic_load_n(&g_cf_alloc_live, __ATOMIC_ACQUIRE) == 0);
	printf("  [PASS] Wave-16 4K60 10-bit HLG->1080p rebuild + 4-thread reentrant/invalidate TSan stress (reenter=%u, fd_live=0, cf_leaks=0)\n",
	    __atomic_load_n(&g_enc_reenter_calls, __ATOMIC_ACQUIRE));
}

int
main(void)
{
	test_gap_a_union_getdirentries();
	test_gap_b_encoder_lifecycle();
	test_wave10_encoder_fuzz_50k();
	test_wave16_encoder_4k60_hlg_rebuild_and_tsan();
	printf("ALL GAP (a)+(b) HOST TESTS PASSED!\n");
	return 0;
}
'''


def main() -> int:
    repo = pathlib.Path(__file__).resolve().parents[2]

    # 1. Hygiene & static invariants
    checked = [
        repo / "patches/xnu-12377/xnu-12377-nx789j.patch",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris_private.h",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris_enc.inc",
        repo / "userland/inject_torch26.c",
        repo / "userland/iris_vt_encoder.c",
        repo / "userland/iris_enc_test.c",
        repo / "userland/iris_dec_test.c",
        repo / "scripts/pack/pack_t155_full_platform.py",
    ]
    for p in checked:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"
        if p.suffix != ".py":
            assert b"annibale" not in raw.lower(), f"Stale forbidden token in {p}"

    patch_txt = (repo / "patches/xnu-12377/xnu-12377-nx789j.patch").read_text(encoding="utf-8")
    assert "Mirror getdirentriesattr(): clear eofflag" in patch_txt
    assert "*eofflag = 0;" in patch_txt

    enc_inc = (repo / "patches/xnu-12377/added/bsd/dev/nx789j_iris_enc.inc").read_text(encoding="utf-8")
    assert "HFI_PROP_TIER" in enc_inc and "HFI_TIER_HIGH" in enc_inc

    torch_txt = (repo / "userland/inject_torch26.c").read_text(encoding="utf-8")
    assert torch_txt.count("in_cameracaptured() && !hdr10_video_enabled()") >= 2

    pack_txt = (repo / "scripts/pack/pack_t155_full_platform.py").read_text(encoding="utf-8")
    m = re.search(r"# 2\.4 .*?iris_enc_test.*?-o \"\$BIN_OUT/iris_enc_test\"", pack_txt, re.S)
    assert m is not None, "Missing iris_enc_test build block in pack_t155_full_platform.py"
    assert "iris_vt_encoder.c" not in m.group(0), "iris_enc_test must not statically link iris_vt_encoder.c"

    # Wave-15 repo-wide static-link & PrivateFrameworks gate:
    # ONLY libredwood-vt.dylib (with -DIRIS_VT_PLUGIN_BUILD) may compile iris_vt_encoder.c;
    # no other build target across scripts/pack/*.py or scripts/userland/*.py may statically link it.
    for build_dir in (repo / "scripts/pack", repo / "scripts/userland"):
        for pyf in sorted(build_dir.glob("*.py")):
            txt = pyf.read_text(encoding="utf-8", errors="replace")
            if "iris_vt_encoder.c" not in txt:
                continue
            for m_cc in re.finditer(r"xnu-clang\b.*?-o\s+\S+", txt, re.S):
                blk = m_cc.group(0)
                if "iris_vt_encoder.c" in blk:
                    assert "libredwood-vt.dylib" in blk, f"Non-plugin target statically links iris_vt_encoder.c in {pyf}"
                    assert "-DIRIS_VT_PLUGIN_BUILD" in blk, f"libredwood-vt.dylib missing -DIRIS_VT_PLUGIN_BUILD in {pyf}"

    # Zero PrivateFrameworks in all Wave-15 owned userland sources + safe dlsym deref in iris_vt_encoder.c
    for up in (
        repo / "userland/iris_vt_encoder.c",
        repo / "userland/iris_vt_decoder.c",
        repo / "userland/audio_plugin.c",
        repo / "userland/bluetool_nx789j.c",
    ):
        utxt = up.read_text(encoding="utf-8")
        assert "PrivateFrameworks" not in utxt, f"Forbidden PrivateFrameworks reference in {up}"
        assert "annibale" not in utxt.lower(), f"Forbidden stale token in {up}"
    enc_src = (repo / "userland/iris_vt_encoder.c").read_text(encoding="utf-8")
    assert "if (k_id && *k_id)" in enc_src and "if (k_profs && *k_profs && cf_hevc_profs)" in enc_src

    enc_test_txt = (repo / "userland/iris_enc_test.c").read_text(encoding="utf-8")
    assert "kCVPixelBufferIOSurfacePropertiesKey" in enc_test_txt
    assert 'CFSTR("HDRMetadataInsertionMode"), CFSTR("None")' in enc_test_txt
    assert 'CFSTR("CVImageBufferTransferFunction")' in enc_test_txt

    print(f"  [PASS] Hygiene & static invariants ({len(checked)} files, CR=0, 0 forbidden tokens)")

    # 2. Compile & run under host Linux compilers (clang + gcc) with ASan+UBSan
    compilers = []
    seen_real = set()
    for cand in ("/usr/bin/clang-18", "/usr/bin/clang", "/usr/bin/gcc", "clang-18", "gcc"):
        path = cand if cand.startswith("/") and os.path.isfile(cand) else shutil.which(cand)
        if not path or "unixnu-linux" in path or "clang-bin" in path:
            continue
        rp = os.path.realpath(path)
        if rp not in seen_real:
            seen_real.add(rp)
            compilers.append(path)
    assert compilers, "No host C compiler found"

    with tempfile.TemporaryDirectory() as td:
        td_p = pathlib.Path(td)
        inc_sys = td_p / "sys"
        inc_sys.mkdir()
        (inc_sys / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")
        (inc_sys / "nx789j_iris.h").write_text(
            (repo / "patches/xnu-12377/added/bsd/sys/nx789j_iris.h").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        src = td_p / "test_iris_venc_host.c"
        src.write_text(C_TEST, encoding="utf-8")

        for idx, cc in enumerate(compilers):
            out = td_p / f"test_iris_venc_{idx}"
            cmd = [
                cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                f"-I{td_p}", f"-I{inc_sys}", f"-I{repo}",
                str(src), "-lpthread", "-lm", "-o", str(out),
            ]
            subprocess.run(cmd, check=True)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            res = subprocess.run([str(out)], env=env, capture_output=True, text=True)
            if res.returncode != 0:
                print(f"  [FAIL] Compiler {pathlib.Path(cc).name} rc={res.returncode}:")
                if res.stdout:
                    print(res.stdout)
                if res.stderr:
                    print(res.stderr, file=sys.stderr)
                return 1
            print(f"  [PASS] Compiler {pathlib.Path(cc).name} ASan+UBSan+LSan:")
            for line in res.stdout.strip().splitlines():
                print(f"    {line}")

        # Wave-16 ThreadSanitizer (-fsanitize=thread) 4-thread encoder + reentrant emit + invalidate proof
        tsan_cc = next((c for c in compilers if "clang" in pathlib.Path(c).name), compilers[0])
        out_tsan = td_p / "test_iris_venc_tsan"
        cmd_tsan = [
            tsan_cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            f"-I{td_p}", f"-I{inc_sys}", f"-I{repo}",
            str(src), "-lpthread", "-lm", "-o", str(out_tsan),
        ]
        subprocess.run(cmd_tsan, check=True)
        tsan_env = dict(os.environ)
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        setarch_bin = shutil.which("setarch")
        prefix = [setarch_bin, os.uname().machine, "-R"] if (setarch_bin and hasattr(os, "uname")) else []
        res_t = subprocess.run(prefix + [str(out_tsan)], env=tsan_env, capture_output=True, text=True)
        if res_t.returncode != 0 or "WARNING: ThreadSanitizer" in res_t.stderr:
            print(f"  [FAIL] TSan ({pathlib.Path(tsan_cc).name}) rc={res_t.returncode}:")
            if res_t.stdout:
                print(res_t.stdout)
            if res_t.stderr:
                print(res_t.stderr, file=sys.stderr)
            return 1
        print(f"  [PASS] ThreadSanitizer ({pathlib.Path(tsan_cc).name} -fsanitize=thread) 4-thread zero-race PASS")

        # 3. Wave-10: verify_bt_audio_iris_live.py --export-bundle / --verify-bundle (7-pt + 1-byte tamper) & --com7-retries
        verifier = repo / "scripts/kernel/verify_bt_audio_iris_live.py"
        assert verifier.is_file()
        bdir = td_p / "w10_signed_bundle"
        r_exp = subprocess.run(
            [sys.executable, str(verifier), "--offline-fixture", "diff-all", "--json", "--export-bundle", str(bdir)],
            capture_output=True, text=True, check=True,
        )
        assert '"nx789j.btaudio_iris.diff.v1"' in r_exp.stdout
        r_ver = subprocess.run(
            [sys.executable, str(verifier), "--verify-bundle", str(bdir), "--require-pass", "--json"],
            capture_output=True, text=True, check=True,
        )
        assert '"checks_passed": 7' in r_ver.stdout and '"verdict": "PASS"' in r_ver.stdout
        rep_html = bdir / "report.html"
        orig_h = rep_html.read_bytes()
        rep_html.write_bytes(orig_h + b"X")
        r_tamper = subprocess.run(
            [sys.executable, str(verifier), "--verify-bundle", str(bdir), "--require-pass", "--json"],
            capture_output=True, text=True, check=False,
        )
        rep_html.write_bytes(orig_h)
        assert r_tamper.returncode == 1 and "sha256sums_and_manifest_verified" in r_tamper.stdout
        r_bad_retry = subprocess.run(
            [sys.executable, str(verifier), "--com7", "COM7", "--com7-retries", "4", "--json"],
            capture_output=True, text=True, check=False,
        )
        assert r_bad_retry.returncode == 2
        r_ball = subprocess.run(
            [sys.executable, str(verifier), "--offline-fixture", "bundle-all", "--json"],
            capture_output=True, text=True, check=True,
        )
        assert '"nx789j.btaudio_iris.bundle_verify.v1"' in r_ball.stdout and '"checks_passed": 41' in r_ball.stdout
        print("  [PASS] Wave-10/12 signed bundle (--export-bundle + 7/7 --verify-bundle + bundle-all 41/0 [5x7 + 6/6 tamper CAUGHT] + --com7-retries guard)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
