// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * FigCaptureDevice and FigCaptureStream objects for iOS 26 (23G90 / V53 / iPhone18,1)
 * cameracaptured's BWFigCaptureDeviceVendor (part of libredwood-torch26.dylib; inject_torch26.c
 * supplies redwood_camera_device_create when /dev/redwood-camera is present).
 *
 * Both are CoreMedia derived objects (CMDerivedObjectCreate), signed with the exact arm64e PAC
 * discriminators verified on iOS 26 (23G90__iPhone18,1):
 *   vtable=0x2d32, baseClass=0xb911, invalidate=0x3af8, finalize=0x5680,
 *   copyDebugDescription=0xf18e, copyProperty=0x9725, setProperty=0x2724,
 *   notificationBarrier=0xd563, deviceClass=0xe0cc (request=0x0d64, relinquish=0x8abf),
 *   streamClass=0x49c6 (start=0x0d9f, stop=0x82f5, addAttachments=0xd980).
 *
 * Device creation performs a zero-power CAMIOC_G_INFO probe (active=0, dma_held=0); hardware
 * powers up lazily on stream Start and powers down unconditionally on stream Stop (CAMIOC_STOP
 * + close). Back Wide sensor (OV50E40 @ CSIPHY2 3-trio C-PHY 1280x720@30fps RAW10 BGGR) exposes
 * V53 sensorID 0x0903 plus TorchLevel routed to /dev/redwood-torch.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <IOSurface/IOSurfaceRef.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#define CM_PTRAUTH_DATA(disc) __ptrauth(ptrauth_key_process_independent_data, 1, disc)
#define CM_PTRAUTH_FUNC(disc) __ptrauth(ptrauth_key_function_pointer, 1, disc)
#else
#define CM_PTRAUTH_DATA(disc)
#define CM_PTRAUTH_FUNC(disc)
#endif
#include "camera_isp.h"
#include "camera_isp_spectra.h"
#include "camera_m3.h"
#include "../patches/xnu-12377/added/bsd/dev/redwood_sensors.h"
#include "camera_device_native.inc"

extern void redwood_media_log_line(const char *buf, size_t len);
void redwood_camera_say(const char *format, ...) __attribute__((format(printf, 1, 2)));

void
redwood_camera_say(const char *format, ...)
{
	char line[400];
	va_list ap;
	int n = snprintf(line, sizeof(line), "redwood: camera: %.3f ", clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1e9);

	va_start(ap, format);
	n += vsnprintf(line + n, sizeof(line) - (size_t)n, format, ap);
	va_end(ap);
	if (n > (int)sizeof(line) - 2) {
		n = sizeof(line) - 2;
	}
	line[n++] = '\n';
	redwood_media_log_line(line, (size_t)n);
}
#define say redwood_camera_say

/* ---- CoreMedia's derived objects, with arm64e PAC discriminators for iOS 26 (23G90) --------------- */

typedef struct OpaqueCMBaseObject *CMBaseObjectRef;
typedef const void *CMBaseClassID;

struct base_class {
	uint64_t        version;
	uint64_t        storage_size;
	Boolean         (* CM_PTRAUTH_FUNC(0x0000) equal)(CMBaseObjectRef, CMBaseObjectRef);
	OSStatus        (* CM_PTRAUTH_FUNC(0x3af8) invalidate)(CMBaseObjectRef);
	void            (* CM_PTRAUTH_FUNC(0x5680) finalize)(CMBaseObjectRef);
	CFStringRef     (* CM_PTRAUTH_FUNC(0xf18e) copy_debug_description)(CMBaseObjectRef);
	OSStatus        (* CM_PTRAUTH_FUNC(0x9725) copy_property)(CMBaseObjectRef, CFStringRef, CFAllocatorRef, void *);
	OSStatus        (* CM_PTRAUTH_FUNC(0x2724) set_property)(CMBaseObjectRef, CFStringRef, CFTypeRef);
	OSStatus        (* CM_PTRAUTH_FUNC(0xd563) notification_barrier)(CMBaseObjectRef);
	const void *    protocols;
	const void *    reserved;
};
struct device_class {
	uint64_t        version;                /* 3 */
	void *          processing_session_create;
	OSStatus        (* CM_PTRAUTH_FUNC(0x0d64) request_streams)(CMBaseObjectRef, CFArrayRef, CFDictionaryRef);
	OSStatus        (* CM_PTRAUTH_FUNC(0x8abf) relinquish_streams)(CMBaseObjectRef, CFArrayRef, CFDictionaryRef);
	void *          pearl_calibration;
};
struct stream_class {
	uint64_t        version;                /* 2 */
	OSStatus        (* CM_PTRAUTH_FUNC(0x0d9f) start)(CMBaseObjectRef);
	OSStatus        (* CM_PTRAUTH_FUNC(0x82f5) stop)(CMBaseObjectRef);
	OSStatus        (* CM_PTRAUTH_FUNC(0xd980) add_attachments)(CMBaseObjectRef, CMSampleBufferRef, CFDictionaryRef);
};
struct device_vtable {
	const void *    reserved;
	const struct base_class * CM_PTRAUTH_DATA(0xb911) base;
	const struct device_class * CM_PTRAUTH_DATA(0xe0cc) derived;
};
struct stream_vtable {
	const void *    reserved;
	const struct base_class * CM_PTRAUTH_DATA(0xb911) base;
	const struct stream_class * CM_PTRAUTH_DATA(0x49c6) derived;
};

#define ERR_PARAM               (-12780)
#define ERR_NOT_AVAILABLE       (-12783)
#define ERR_UNSUPPORTED         (-12782)

static OSStatus (*derived_create)(CFAllocatorRef, const void *, CMBaseClassID, CMBaseObjectRef *);
static void *(*derived_storage)(CMBaseObjectRef);
static CMBaseClassID (*device_class_id)(void);
static CMBaseClassID (*stream_class_id)(void);
static CFStringRef port_back;           /* kFigCapturePortType_BackFacingCamera */
static CFStringRef port_front;          /* kFigCapturePortType_FrontFacingSuperWideCamera / FrontFacingCamera */
static CFStringRef port_back_sw;        /* kFigCapturePortType_BackFacingSuperWideCamera */

enum { MD_PORT, MD_PTS, MD_EXPOSURE, MD_AGC, MD_ISP_DGAIN, MD_FRAME_RATE, MD_ZOOM, MD_AFSTATUS, MD_AFLOCKED,
    MD_FOCUSPOS, MD_FOCUSCMDID, MD_AFSTABLE, MD_FOCUSPEAKS, MD_KEYS };
static const char *const md_names[MD_KEYS] = {
	"kFigCaptureStreamMetadata_PortType", "kFigCaptureSampleBufferAttachmentKey_OriginalPresentationTimeStamp",
	"kFigCaptureStreamMetadata_ExposureTime", "kFigCaptureStreamMetadata_AGC", "kFigCaptureStreamMetadata_ispDGain",
	"kFigCaptureStreamMetadata_CurrentFrameRate", "kFigCaptureStreamMetadata_ZoomFactor",
	"kFigCaptureStreamMetadata_AFStatus", "kFigCaptureStreamMetadata_AFLocked",
	"kFigCaptureStreamMetadata_CurrentFocusPosition", "kFigCaptureStreamMetadata_FocusNowCommandID",
	"kFigCaptureStreamMetadata_AFStable", "kFigCaptureStreamMetadata_FocusPeakSumArray",
};
static CFStringRef md_key[MD_KEYS];
enum {
	MD_OPT_OIS_MODE = 0,
	MD_OPT_OIS_ACTIVE,
	MD_OPT_FOCAL_LENGTH,
	MD_OPT_FOCAL_LEN_35MM,
	MD_OPT_FNUMBER,
	MD_OPT_ISO_SPEED,
	MD_OPT_ISO_BASE,
	MD_OPT_BRIGHTNESS,
	MD_OPT_DIGITAL_ZOOM,
	MD_OPT_NDS_ZOOM,
	MD_OPT_KEYS
};
static const char *const md_opt_names[MD_OPT_KEYS] = {
	"kFigCaptureStreamMetadata_OISMode",
	"kFigCaptureStreamMetadata_OpticalImageStabilizationActive",
	"kFigCaptureStreamMetadata_FocalLength",
	"kFigCaptureStreamMetadata_FocalLenIn35mmFilm",
	"kFigCaptureStreamMetadata_Fnumber",
	"kFigCaptureStreamMetadata_ISOSpeedRating",
	"kFigCaptureStreamMetadata_ISOBase",
	"kFigCaptureStreamMetadata_BrightnessValue",
	"kFigCaptureStreamMetadata_DigitalZoomRatio",
	"kFigCaptureStreamMetadata_NondisruptiveSwitchingFormatZoomFactor",
};
static CFStringRef md_opt_key[MD_OPT_KEYS];
static CFStringRef md_attachment;       /* kFigCaptureSampleBufferAttachmentKey_MetadataDictionary */
static CFArrayRef md_focus_peaks;       /* 16x SInt64(0) for FocusNow confirmation & still reference choice */

static bool
find_functions(void)
{
	CFStringRef *port;

	(void)dlopen("/System/Library/PrivateFrameworks/CMCaptureCore.framework/CMCaptureCore", RTLD_LAZY | RTLD_GLOBAL);
	(void)dlopen("/System/Library/PrivateFrameworks/CMCaptureDevice.framework/CMCaptureDevice", RTLD_LAZY | RTLD_GLOBAL);

	derived_create = dlsym(RTLD_DEFAULT, "CMDerivedObjectCreate");
	derived_storage = dlsym(RTLD_DEFAULT, "CMBaseObjectGetDerivedStorage");
	device_class_id = dlsym(RTLD_DEFAULT, "FigCaptureDeviceGetClassID");
	stream_class_id = dlsym(RTLD_DEFAULT, "FigCaptureStreamGetClassID");
	port = dlsym(RTLD_DEFAULT, "kFigCapturePortType_BackFacingCamera");
	port_back = port != NULL ? *port : NULL;
	/* On iPhone18,1 (V53), Front Ultra Wide and Front Virtual bind PortTypeFrontSuperWide. */
	port = dlsym(RTLD_DEFAULT, "kFigCapturePortType_FrontFacingSuperWideCamera");
	if (port == NULL || *port == NULL) {
		port = dlsym(RTLD_DEFAULT, "kFigCapturePortType_FrontFacingCamera");
	}
	port_front = port != NULL ? *port : NULL;
	port = dlsym(RTLD_DEFAULT, "kFigCapturePortType_BackFacingSuperWideCamera");
	port_back_sw = port != NULL ? *port : NULL;
	port = dlsym(RTLD_DEFAULT, "kFigCaptureSampleBufferAttachmentKey_MetadataDictionary");
	md_attachment = port != NULL ? *port : NULL;
	for (int i = 0; i < MD_KEYS; i++) {
		port = dlsym(RTLD_DEFAULT, md_names[i]);
		md_key[i] = port != NULL ? *port : NULL;
		if (md_key[i] == NULL) {
			say("%s is not there: the frames' metadata go without it", md_names[i]);
		}
	}
	for (int i = 0; i < MD_OPT_KEYS; i++) {
		port = dlsym(RTLD_DEFAULT, md_opt_names[i]);
		md_opt_key[i] = port != NULL ? *port : NULL;
	}
	if (md_opt_key[MD_OPT_NDS_ZOOM] == NULL) {
		say("%s is not there: still EXIF falls back to pre-crop compensation", md_opt_names[MD_OPT_NDS_ZOOM]);
	}
	if (md_focus_peaks == NULL) {
		int64_t zero = 0;
		CFNumberRef z = CFNumberCreate(NULL, kCFNumberSInt64Type, &zero);

		if (z != NULL) {
			const void *peaks[16];

			for (size_t i = 0; i < sizeof(peaks) / sizeof(peaks[0]); i++) {
				peaks[i] = z;
			}
			md_focus_peaks = CFArrayCreate(NULL, peaks, (CFIndex)(sizeof(peaks) / sizeof(peaks[0])),
			    &kCFTypeArrayCallBacks);
			CFRelease(z);
		}
	}
	if (md_attachment == NULL || md_key[MD_PORT] == NULL) {
		say("kFigCaptureSampleBufferAttachmentKey_MetadataDictionary or the port's key is not there");
		md_attachment = NULL;
	}
	if (derived_create == NULL || derived_storage == NULL || device_class_id == NULL ||
	    stream_class_id == NULL || port_back == NULL) {
		say("CoreMedia's or CMCapture's functions are not there: no camera");
		return false;
	}
	return true;
}

/* ---- what is asked and not answered: said once per name ------------------------------------------- */

static CFMutableSetRef said_names;
static pthread_mutex_t said_lock = PTHREAD_MUTEX_INITIALIZER;

static void
say_value(const char *what, CFStringRef key, CFTypeRef value)
{
	char name[160] = "?", text[320] = "";

	CFStringGetCString(key, name, sizeof(name), kCFStringEncodingUTF8);
	if (value != NULL) {
		CFStringRef d = CFCopyDescription(value);
		CFIndex used = 0;

		if (d != NULL) {
			CFStringGetBytes(d, CFRangeMake(0, CFStringGetLength(d)), kCFStringEncodingUTF8,
			    '?', false, (UInt8 *)text, sizeof(text) - 1, &used);
			text[used] = '\0';
			CFRelease(d);
		}
		for (char *c = text; *c; c++) {
			*c = (*c == '\n' || *c == '\t') ? ' ' : *c;
		}
	}
	say("%s %s%s%s", what, name, value ? " = " : "", text);
}

static bool
say_once(const char *what, CFStringRef key, CFTypeRef value)
{
	CFStringRef tag = CFStringCreateWithFormat(NULL, NULL, CFSTR("%s %@"), what, key);

	pthread_mutex_lock(&said_lock);
	if (said_names == NULL) {
		said_names = CFSetCreateMutable(NULL, 0, &kCFTypeSetCallBacks);
	}
	bool first = !CFSetContainsValue(said_names, tag);

	CFSetAddValue(said_names, tag);
	pthread_mutex_unlock(&said_lock);
	CFRelease(tag);
	if (first) {
		say_value(what, key, value);
	}
	return first;
}

/* ---- numbers and dictionaries ---------------------------------------------------------------------- */

static CFNumberRef
number_i(int64_t v)
{
	return CFNumberCreate(NULL, kCFNumberSInt64Type, &v);
}

static CFNumberRef
number_i32(int32_t v)
{
	return CFNumberCreate(NULL, kCFNumberSInt32Type, &v);
}

static CFNumberRef
number_f(double v)
{
	return CFNumberCreate(NULL, kCFNumberDoubleType, &v);
}

static void
put(CFMutableDictionaryRef d, const char *key, CFTypeRef value)
{
	CFStringRef k = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);

	CFDictionarySetValue(d, k, value);
	CFRelease(k);
	CFRelease(value);
}

static CFDictionaryRef
new_dict(void)
{
	return CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

static bool
key_is(CFStringRef key, const char *name)
{
	char buffer[128];

	return CFStringGetCString(key, buffer, sizeof(buffer), kCFStringEncodingUTF8) && strcmp(buffer, name) == 0;
}

/* REDWOOD_CAM_PROP_POLICY_BEGIN */
/*
 * Pure-C startup & runtime property classification policy for cameracaptured
 * (host-testable under ASan+LSan+UBSan+TSan without CoreFoundation dependencies).
 * Distinguishes advertised standard FigCaptureStream/Device ReadWrite properties
 * (stored cleanly with 0 "(not used)" log chatter) from genuinely unknown Apple
 * keys (still reported once via say_once() for future iOS bring-up diagnostics).
 */
enum cam_prop_class {
	CAM_PROP_UNKNOWN = 0,
	CAM_PROP_STREAM_BOOL_STATE = 1,
	CAM_PROP_STREAM_NUM_STATE  = 2,
	CAM_PROP_STREAM_OBJ_STATE  = 3,
	CAM_PROP_STREAM_TM_CTRL    = 4,
	CAM_PROP_DEVICE_STATE      = 5,
};

static inline enum cam_prop_class
cam_classify_stream_state_prop(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return CAM_PROP_UNKNOWN;
	}
	if (strcmp(name, "MultipleOutputSupportEnabled") == 0 ||
	    strcmp(name, "DeferAdditionOfAttachments") == 0 ||
	    strcmp(name, "FaceDetectionEnabled") == 0 ||
	    strcmp(name, "ChromaNoiseReductionEnabled") == 0 ||
	    strcmp(name, "TemporalNoiseReductionEnabled") == 0 ||
	    strcmp(name, "LimitAERange") == 0) {
		return CAM_PROP_STREAM_BOOL_STATE;
	}
	if (strcmp(name, "MemoryPoolID") == 0 ||
	    strcmp(name, "AEMaxGain") == 0 ||
	    strcmp(name, "AEMinGain") == 0 ||
	    strcmp(name, "MaxIntegrationTime") == 0 ||
	    strcmp(name, "MaxFrameCoalescingDuration") == 0) {
		return CAM_PROP_STREAM_NUM_STATE;
	}
	if (strcmp(name, "RegionOfInterestForCameraControls") == 0 ||
	    strcmp(name, "AEMeteringMode") == 0) {
		return CAM_PROP_STREAM_OBJ_STATE;
	}
	if (strcmp(name, "TimeMachineSuspendNow") == 0 ||
	    strcmp(name, "TimeMachineResumeNow") == 0) {
		return CAM_PROP_STREAM_TM_CTRL;
	}
	return CAM_PROP_UNKNOWN;
}

static inline enum cam_prop_class
cam_classify_device_state_prop(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return CAM_PROP_UNKNOWN;
	}
	if (strcmp(name, "ClientIsActive") == 0 ||
	    strcmp(name, "MemoryPoolID") == 0) {
		return CAM_PROP_DEVICE_STATE;
	}
	return CAM_PROP_UNKNOWN;
}

static inline bool
cam_should_log_format_change(int stream_state, int prev_fmt, int next_fmt)
{
	/* Suppress cold-boot BWFigCaptureDeviceVendor format enumeration spam while stream is stopped;
	 * still log genuine runtime format changes while streaming (CAM_STREAM_ACTIVE == 2). */
	return (stream_state == 2) && (prev_fmt != next_fmt);
}
/* REDWOOD_CAM_PROP_POLICY_END */

/* ---- what the device and the stream say they have ---------------------------------------------------- */

struct prop {
	const char *name, *type, *access;
};

static const struct prop stream_props[] = {
	{ "PortType", "String", "ReadOnly" }, { "UniqueID", "String", "ReadOnly" }, { "NonLocalizedName", "String", "ReadOnly" },
	{ "ModuleInfo", "Collection", "ReadOnly" }, { "SensorRawOutputBufferPoolRequirements", "Collection", "ReadOnly" },
	{ "SupportedFormatsArray", "Collection", "ReadOnly" },
	{ "MaxZoomFactor", "Number", "ReadOnly" }, { "SupportedColorSpaces", "Collection", "ReadOnly" },
	{ "HasAutoFocusPositionSensor", "Boolean", "ReadOnly" }, { "Clock", "Clock", "ReadOnly" },
	{ "PixelSize", "Number", "ReadOnly" }, { "FocalLength", "Number", "ReadOnly" },
	{ "LensFNumber", "Number", "ReadOnly" }, { "FormatIndex", "Number", "ReadWrite" }, { "MinimumFrameRate", "Number", "ReadWrite" }, { "MaximumFrameRate", "Number", "ReadWrite" },
	{ "MaximumAllowedFrameRate", "Number", "ReadWrite" }, { "VideoOutputConfigurations", "Collection", "ReadWrite" },
	{ "VideoOutputsEnabled", "Collection", "ReadWrite" }, { "VideoOutputHandlers", "Collection", "WriteOnly" },
	{ "DeferAdditionOfAttachments", "Boolean", "ReadWrite" },
	{ "ColorSpace", "Number", "ReadWrite" }, { "ZoomFactor", "Number", "ReadWrite" },
	{ "ExposureBias", "Number", "ReadWrite" }, { "DeviceOrientation", "Number", "ReadWrite" }, { "FlashMode", "String", "ReadWrite" },
	{ "StillImageCaptureNow", "Collection", "WriteOnly" }, { "LockAENow", "Boolean", "WriteOnly" }, { "UnlockAENow", "Boolean", "WriteOnly" },
	{ "LockAWBNow", "Boolean", "WriteOnly" }, { "UnlockAWBNow", "Boolean", "WriteOnly" }, { "MaxIntegrationTime", "Number", "ReadWrite" },
	{ "AEMaxGain", "Number", "ReadWrite" }, { "AEMinGain", "Number", "ReadWrite" }, { "FaceDetectionEnabled", "Boolean", "ReadWrite" },
	{ "FaceDetectionConfiguration", "Collection", "ReadWrite" },
	{ "VideoRecordingInProgress", "Boolean", "ReadWrite" }, { "MemoryPoolID", "Number", "ReadWrite" },
	{ "VideoStabilizationMode", "Number", "ReadWrite" }, { "PreferredVideoStabilizationMode", "Number", "ReadWrite" },
	{ "TimeLapseCapture", "Boolean", "ReadWrite" },
	{ "ChromaNoiseReductionEnabled", "Boolean", "ReadWrite" }, { "TemporalNoiseReductionEnabled", "Boolean", "ReadWrite" },
	{ "MultipleOutputSupportEnabled", "Boolean", "ReadWrite" }, { "VideoOutputsColorInfo", "Collection", "ReadOnly" },
	{ "GeometricDistortionCorrectedRects", "Collection", "ReadOnly" },
	{ "RegionOfInterestForCameraControls", "Collection", "ReadWrite" }, { "AEMeteringMode", "Number", "ReadWrite" },
	{ "MaxFrameCoalescingDuration", "Number", "ReadWrite" }, { "LimitAERange", "Boolean", "ReadWrite" },
	{ "TimeMachineSuspendNow", "Boolean", "WriteOnly" }, { "TimeMachineResumeNow", "Boolean", "WriteOnly" },
	/* focus properties */
	{ "AutoFocusNow", "Collection", "WriteOnly" }, { "ContinuousAutoFocusNow", "Collection", "WriteOnly" },
	{ "FocusNow", "Collection", "WriteOnly" }, { "PeakTrackingFocusNow", "Collection", "WriteOnly" },
	{ "LockAFNow", "Boolean", "WriteOnly" }, { "ManualFocusNow", "Collection", "WriteOnly" },
	{ "AFWindowParams", "Collection", "ReadWrite" }, { "AutoFocusMode", "Number", "ReadWrite" },
	{ "AFPeakPredictionEnabled", "Boolean", "ReadWrite" }, { "AFSearchPositions", "Collection", "ReadWrite" },
	{ "AFEarlyOutParams", "Collection", "ReadWrite" },
}, device_props[] = {
	{ "StreamArray", "Collection", "ReadOnly" }, { "Clock", "Clock", "ReadOnly" }, { "ClientIsActive", "Boolean", "ReadWrite" },
	{ "SupportedSynchronizedStreamsGroups", "Collection", "ReadOnly" }, { "MemoryPoolID", "Number", "ReadWrite" },
	{ "MultiCamConfiguration", "Collection", "ReadWrite" },
}, torch_props[] = {
	{ "PortType", "String", "ReadOnly" }, { "UniqueID", "String", "ReadOnly" }, { "NonLocalizedName", "String", "ReadOnly" },
	{ "ModuleInfo", "Collection", "ReadOnly" }, { "SupportedFormatsArray", "Collection", "ReadOnly" },
	{ "Clock", "Clock", "ReadOnly" }, { "TorchLevel", "Number", "ReadWrite" },
};

static CFDictionaryRef
supported(const struct prop *p, size_t n)
{
	CFMutableDictionaryRef all = (CFMutableDictionaryRef)new_dict();

	for (size_t i = 0; i < n; i++) {
		CFMutableDictionaryRef one = (CFMutableDictionaryRef)new_dict();

		put(one, "PropertyType", CFStringCreateWithCString(NULL, p[i].type, kCFStringEncodingUTF8));
		put(one, "ReadWriteStatus", CFStringCreateWithCString(NULL, p[i].access, kCFStringEncodingUTF8));
		CFDictionaryRef one_imm = CFDictionaryCreateCopy(NULL, one);
		CFRelease(one);
		put(all, p[i].name, one_imm);
	}
	CFDictionaryRef imm = CFDictionaryCreateCopy(NULL, all);
	CFRelease(all);
	return imm;
}

static CFDictionaryRef
device_supported_cached(void)
{
	static CFDictionaryRef cached;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		cached = supported(device_props, sizeof(device_props) / sizeof(device_props[0]));
	});
	return (CFDictionaryRef)CFRetain(cached);
}

static CFDictionaryRef
stream_supported_cached(bool has_profile, bool torch_capable)
{
	static CFDictionaryRef cached_torch_only;
	static CFDictionaryRef cached_stream_no_torch;
	static CFDictionaryRef cached_stream_with_torch;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		cached_torch_only = supported(torch_props, sizeof(torch_props) / sizeof(torch_props[0]));
		cached_stream_no_torch = supported(stream_props, sizeof(stream_props) / sizeof(stream_props[0]));
		CFMutableDictionaryRef sup = CFDictionaryCreateMutableCopy(NULL, 0, cached_stream_no_torch);
		CFMutableDictionaryRef tprop = (CFMutableDictionaryRef)new_dict();

		put(tprop, "PropertyType", CFRetain(CFSTR("Number")));
		put(tprop, "ReadWriteStatus", CFRetain(CFSTR("ReadWrite")));
		CFDictionaryRef tprop_imm = CFDictionaryCreateCopy(NULL, tprop);
		CFRelease(tprop);
		put(sup, "TorchLevel", tprop_imm);
		cached_stream_with_torch = CFDictionaryCreateCopy(NULL, sup);
		CFRelease(sup);
	});
	if (!has_profile) {
		return (CFDictionaryRef)CFRetain(cached_torch_only);
	}
	return (CFDictionaryRef)CFRetain(torch_capable ? cached_stream_with_torch : cached_stream_no_torch);
}

static CFArrayRef
empty_formats_cached(void)
{
	static CFArrayRef cached;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		cached = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
	});
	return (CFArrayRef)CFRetain(cached);
}

/* ---- V53 (iPhone18,1) stream formats --------------------------------------------------------------- */

#include "camera_formats_v53.inc"

/* ---- the stream ------------------------------------------------------------------------------------- */

#define HELD    3

struct output {
	const char *    name;
	CFDictionaryRef config;
	bool            enabled;
	void *          handler;                /* a block: ^(CVPixelBufferRef, CMTime) */
	bool            said_shape;
	uint64_t        delivered, refused;
	CVPixelBufferRef held[HELD];
	unsigned        held_next;
	bool            said_pool;
	uint64_t        config_reuses;          /* Wave 16: VideoOutputConfigurations updates keeping pool/TNR */
	struct isp_tnr  tnr;                    /* worker-owned 3DNR/spatial-NR scratch & history */
	bool            tnr_reset;              /* set atomically by let_go(); consumed by worker */
};

static void let_go(struct output *out);

#define OUTPUTS 7
static const char *const output_names[OUTPUTS] = {
	"PrimaryScaler", "SecondaryScaler", "StillImage",
	"StillImageQuadra", "StillImageRaw", "Depth", "IntermediateTap"
};
#define PICTURE_OUTPUTS 4

/* sRGB full-range stills ('420f'): BT.709 primaries and transfer, BT.601 matrix (matches JPEG/HEIC) */
static CFDictionaryRef
colour_attachments(void)
{
	static CFDictionaryRef attachments;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		const void *keys[] = { kCVImageBufferColorPrimariesKey, kCVImageBufferYCbCrMatrixKey,
		    kCVImageBufferTransferFunctionKey };
		const void *values[] = { kCVImageBufferColorPrimaries_ITU_R_709_2, kCVImageBufferYCbCrMatrix_ITU_R_601_4,
		    kCVImageBufferTransferFunction_ITU_R_709_2 };

		attachments = CFDictionaryCreate(NULL, keys, values, 3, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks);
	});
	return attachments;
}

/* HD video & preview ('420v' TV-range): BT.709 primaries, matrix, transfer + MPEG-2/H.264/HEVC Left chroma siting */
static CFDictionaryRef
colour_attachments_video(void)
{
	static CFDictionaryRef attachments;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		const void *keys[] = {
			kCVImageBufferColorPrimariesKey,
			kCVImageBufferYCbCrMatrixKey,
			kCVImageBufferTransferFunctionKey,
			kCVImageBufferChromaLocationTopFieldKey,
			kCVImageBufferChromaLocationBottomFieldKey,
		};
		const void *values[] = {
			kCVImageBufferColorPrimaries_ITU_R_709_2,
			kCVImageBufferYCbCrMatrix_ITU_R_709_2,
			kCVImageBufferTransferFunction_ITU_R_709_2,
			kCVImageBufferChromaLocation_Left,
			kCVImageBufferChromaLocation_Left,
		};

		attachments = CFDictionaryCreate(NULL, keys, values, 5, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks);
	});
	return attachments;
}

/* VideoOutputsColorInfo 3-key dict for sRGB '420v' matching +[BWVideoFormat pixelBufferAttachmentsForColorSpaceProperties:2] */
static CFDictionaryRef
colour_attachments_video_info(void)
{
	static CFDictionaryRef attachments;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		const void *keys[] = { kCVImageBufferColorPrimariesKey, kCVImageBufferYCbCrMatrixKey,
		    kCVImageBufferTransferFunctionKey };
		const void *values[] = { kCVImageBufferColorPrimaries_ITU_R_709_2, kCVImageBufferYCbCrMatrix_ITU_R_709_2,
		    kCVImageBufferTransferFunction_ITU_R_709_2 };

		attachments = CFDictionaryCreate(NULL, keys, values, 3, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks);
	});
	return attachments;
}

/* Display P3 full-range stills ('420f'): P3_D65 primaries, BT.601 full-range matrix, ITU_R_709_2 transfer
 * (matches iOS 26 +[BWVideoFormat pixelBufferAttachmentsForColorSpaceProperties:3] exact 3-key dictionary) */
static CFDictionaryRef
colour_attachments_p3(void)
{
	static CFDictionaryRef attachments;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		const void *keys[] = { kCVImageBufferColorPrimariesKey, kCVImageBufferYCbCrMatrixKey,
		    kCVImageBufferTransferFunctionKey };
		const void *values[] = { kCVImageBufferColorPrimaries_P3_D65, kCVImageBufferYCbCrMatrix_ITU_R_601_4,
		    kCVImageBufferTransferFunction_ITU_R_709_2 };

		attachments = CFDictionaryCreate(NULL, keys, values, 3, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks);
	});
	return attachments;
}

/* VideoOutputsColorInfo 3-key dict for Display P3 '420v' matching +[BWVideoFormat pixelBufferAttachmentsForColorSpaceProperties:4] */
static CFDictionaryRef
colour_attachments_p3_video_info(void)
{
	static CFDictionaryRef attachments;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		const void *keys[] = { kCVImageBufferColorPrimariesKey, kCVImageBufferYCbCrMatrixKey,
		    kCVImageBufferTransferFunctionKey };
		const void *values[] = { kCVImageBufferColorPrimaries_P3_D65, kCVImageBufferYCbCrMatrix_ITU_R_709_2,
		    kCVImageBufferTransferFunction_ITU_R_709_2 };

		attachments = CFDictionaryCreate(NULL, keys, values, 3, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks);
	});
	return attachments;
}

/* Display P3 video/preview ('420v' TV-range): P3_D65 primaries, BT.709 matrix & transfer + Left chroma siting */
static CFDictionaryRef
colour_attachments_p3_video(void)
{
	static CFDictionaryRef attachments;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		const void *keys[] = {
			kCVImageBufferColorPrimariesKey,
			kCVImageBufferYCbCrMatrixKey,
			kCVImageBufferTransferFunctionKey,
			kCVImageBufferChromaLocationTopFieldKey,
			kCVImageBufferChromaLocationBottomFieldKey,
		};
		const void *values[] = {
			kCVImageBufferColorPrimaries_P3_D65,
			kCVImageBufferYCbCrMatrix_ITU_R_709_2,
			kCVImageBufferTransferFunction_ITU_R_709_2,
			kCVImageBufferChromaLocation_Left,
			kCVImageBufferChromaLocation_Left,
		};

		attachments = CFDictionaryCreate(NULL, keys, values, 5, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks);
	});
	return attachments;
}

/* 10-bit HDR HLG ('x420'/'xf20' / ColorSpace=2): canonical ITU-R BT.2020 primaries & matrix, ITU-R BT.2100 HLG transfer + Left chroma siting */
static CFDictionaryRef
colour_attachments_hlg(void)
{
	static CFDictionaryRef attachments;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		const void *keys[] = {
			kCVImageBufferColorPrimariesKey,
			kCVImageBufferYCbCrMatrixKey,
			kCVImageBufferTransferFunctionKey,
			kCVImageBufferChromaLocationTopFieldKey,
			kCVImageBufferChromaLocationBottomFieldKey,
		};
		const void *values[] = {
			kCVImageBufferColorPrimaries_ITU_R_2020,
			kCVImageBufferYCbCrMatrix_ITU_R_2020,
			kCVImageBufferTransferFunction_ITU_R_2100_HLG,
			kCVImageBufferChromaLocation_Left,
			kCVImageBufferChromaLocation_Left,
		};

		attachments = CFDictionaryCreate(NULL, keys, values, 5, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks);
	});
	return attachments;
}

/* 10-bit HDR10 PQ ('x420'/'xf20' / ColorSpace=3): canonical ITU-R BT.2020 primaries & matrix, SMPTE ST 2084 PQ transfer + Left chroma siting */
static CFDictionaryRef
colour_attachments_pq(void)
{
	static CFDictionaryRef attachments;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		const void *keys[] = {
			kCVImageBufferColorPrimariesKey,
			kCVImageBufferYCbCrMatrixKey,
			kCVImageBufferTransferFunctionKey,
			kCVImageBufferChromaLocationTopFieldKey,
			kCVImageBufferChromaLocationBottomFieldKey,
		};
		const void *values[] = {
			kCVImageBufferColorPrimaries_ITU_R_2020,
			kCVImageBufferYCbCrMatrix_ITU_R_2020,
			kCVImageBufferTransferFunction_SMPTE_ST_2084_PQ,
			kCVImageBufferChromaLocation_Left,
			kCVImageBufferChromaLocation_Left,
		};

		attachments = CFDictionaryCreate(NULL, keys, values, 5, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks);
	});
	return attachments;
}

/* BGRA / RGB output (no YCbCr matrix or chroma siting): BT.709 primaries & transfer */
static CFDictionaryRef
colour_attachments_bgra(void)
{
	static CFDictionaryRef attachments;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		const void *keys[] = {
			kCVImageBufferColorPrimariesKey,
			kCVImageBufferTransferFunctionKey,
		};
		const void *values[] = {
			kCVImageBufferColorPrimaries_ITU_R_709_2,
			kCVImageBufferTransferFunction_ITU_R_709_2,
		};

		attachments = CFDictionaryCreate(NULL, keys, values, 2, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks);
	});
	return attachments;
}

static bool
camera_hdr10_enabled(void)
{
	const char *v = getenv("REDWOOD_HDR10_VIDEO");
	if (v != NULL && v[0] != '\0') {
		return strcmp(v, "0") != 0;
	}
	/* Cache file-flag access() for 500 ms so 60-240 fps hot paths do zero per-frame VFS syscalls. */
	static uint64_t g_hdr10_checked_ns;
	static int g_hdr10_cached_val;
	uint64_t now_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
	uint64_t last_ns = __atomic_load_n(&g_hdr10_checked_ns, __ATOMIC_ACQUIRE);
	if (last_ns != 0ULL && now_ns >= last_ns && (now_ns - last_ns) < 500000000ULL) {
		return __atomic_load_n(&g_hdr10_cached_val, __ATOMIC_RELAXED) != 0;
	}
	int val = (access("/private/var/tmp/redwood_hdr10_video", F_OK) == 0) ? 1 : 0;
	__atomic_store_n(&g_hdr10_cached_val, val, __ATOMIC_RELAXED);
	__atomic_store_n(&g_hdr10_checked_ns, now_ns != 0ULL ? now_ns : 1ULL, __ATOMIC_RELEASE);
	return val != 0;
}

#define MAX_ZOOM                16

static const struct camera {
	uint32_t        sensor;
	const char      *name, *unique_id;
	bool            turned;
	double          field_of_view, pixel_size;
} cameras[3] = {
	/* NX789J Rear Wide OV50E40 (1.008 um pixel pitch, ~69.4 deg FOV) + DW9784 VCM AF */
	{ 1, "Back Camera", "com.apple.avfoundation.avcapturedevice.built-in_video:0", false, 69.4, 1.008 },
	/* NX789J Front UDC OV16A1Q (1.0 um pixel pitch, ~77.3 deg FOV) */
	{ 2, "Front Camera", "com.apple.avfoundation.avcapturedevice.built-in_video:1", false, 77.3, 1.000 },
	/* NX789J Rear Ultra-Wide OV50D40 (0.612 um pixel pitch, ~115.0 deg FOV) */
	{ 3, "Back Ultra Wide Camera", "com.apple.avfoundation.avcapturedevice.built-in_video:5", false, 115.0, 0.612 },
};

enum camera_stream_state {
	CAM_STREAM_STOPPED = 0,
	CAM_STREAM_ACTIVE  = 2,
	CAM_STREAM_FAULTED = 3,
};

#define AF_POSITIONS    16
struct af_search {
	unsigned        count;
	uint8_t         position[AF_POSITIONS];
	bool            early_out;
	unsigned        early_out_count;
	float           early_out_drop;
	bool            early_out_at_start;
	bool            peak_prediction;
};

#define STILL_POOL_SLOTS 3
struct still_slot {
	uint8_t *buf;
	uint32_t cap;
	bool     busy;
};

struct stream {
	CFArrayRef      formats;
	CFDictionaryRef supported;
	CFDictionaryRef face_config;
	CFDictionaryRef meta_config;
	CFDictionaryRef metadata;
	pthread_mutex_t metadata_lock;
	unsigned        stills_wanted;
	unsigned        still_wait_frames;
	bool            still_af_retried;
	int             format_index;
	double          min_fps, max_fps, max_allowed_fps;
	bool            video_recording;
	int             color_space;    /* 0=sRGB/BT709, 1=P3_D65, 2=HLG_BT2020, 3=PQ_BT2020 */
	bool            color_space_explicit; /* true after explicit ColorSpace property write */
	bool            ae_locked;      /* LockAENow / UnlockAENow */
	bool            awb_locked;     /* LockAWBNow / UnlockAWBNow */
	bool            timelapse_capture; /* TimeLapseCapture property */
	int             video_stab_mode;   /* 0=Off, 1=Standard, 2=Cinematic, 3=CinematicExt, 4=ActionMode */
	/* Advertised ReadWrite / WriteOnly FigCaptureStream properties (Wave 19: zero "(not used)" chatter) */
	bool            multiple_output_support;
	bool            defer_attachments;
	bool            face_detection_enabled;
	bool            chroma_nr_enabled;
	bool            temporal_nr_enabled;
	bool            limit_ae_range;
	bool            time_machine_suspended;
	int64_t         memory_pool_id;
	double          ae_max_gain;
	double          ae_min_gain;
	double          max_integration_time;
	double          max_frame_coalescing_dur;
	CFTypeRef       roi_camera_controls;
	CFTypeRef       ae_metering_mode;
	float           zoom;
	uint32_t        zoom_bits;        /* atomic IEEE-754 float bits for lock-free 60-120Hz zoom slider */
	uint32_t        zoom_anchor_bits; /* atomic cumulative micro-step anchor for 120Hz smooth drags */
	uint64_t        zoom_update_mach; /* atomic mach_absolute_time() of latest ZoomFactor change */
	uint64_t        zoom_log_mach;    /* rate-limit zoom say() to <= 2 Hz during rapid slider drags */
	float           zoom_logged;
	uint32_t        exposure_bias, said_bias;
	int64_t         device_orientation;
	int             exif_mode;
	struct af_search af_search;
	const struct camera *camera;
	struct redwood_camera_profile profile;
	CFStringRef     port;
	bool            af_now;
	bool            af_window_changed;
	bool            af_lock_after;
	bool            af_locked;
	bool            portrait_mode;
	int64_t         af_mode;
	int64_t         focus_cmdid;
	float           af_window[4];
	struct output   out[OUTPUTS];
	pthread_mutex_t lock;
	pthread_cond_t  worker_done_cond;
	pthread_t       worker;
	dispatch_queue_t still_queue;
	dispatch_queue_t still_deliver_queue;
	struct still_slot still_pool[STILL_POOL_SLOTS];
	volatile int    state;
	bool            worker_started;
	bool            worker_joining;
	bool            torch_capable;
	int             torch;
	float           torch_level;
	int             flash_mode;     /* 0 ForceFlashOff, 1 ForceFlashOn, 2 Auto */
	bool            still_flash_wanted;
	bool            still_redeye_wanted;
	bool            still_night_wanted;
	bool            still_dng_wanted;
	bool            still_zsl_wanted;
	bool            pano_active;
	bool            flash_lit;
	float           last_lux, last_cct;
	float           last_af_sharpness;
	uint32_t        last_af_pos;
	bool            last_af_settled;
	uint64_t        frames, stills_given;
	uint64_t        idle_teardowns, active_stops;
	uint32_t        ois_live_state;         /* Wave 16: 0=off/center, 1=STILL, 2=MOVIE (atomic) */
	bool            ois_settled;            /* Wave 16: true after DW9784 OIS settle window (atomic) */
	/* Phase M3: ZSL 8-frame ring, hybrid gyro tracker, seamless zoom & gyro Panorama */
	struct cam_gyro_tracker gyro_tracker;
	struct cam_zsl_ring     zsl_ring;
	struct cam_zoom_ctrl    zoom_ctrl;
	bool                    isz_active;
	struct cam_pano_ctx     pano_ctx;
	/* Opt-in Live Photo circular timeline ring (REDWOOD_LIVE_PHOTO=1; 90 frames = 3s @ 30fps) */
	struct {
		uint64_t pts_mach;
		uint64_t sequence;
		uint32_t width;
		uint32_t height;
	} live_ring[90];
	uint32_t        live_ring_head;
	uint32_t        live_ring_count;
};

static struct stream *
stream_of(CMBaseObjectRef o)
{
	return derived_storage(o);
}

static int
output_index(CFStringRef name)
{
	for (int i = 0; i < OUTPUTS; i++) {
		if (key_is(name, output_names[i])) {
			return i;
		}
	}
	return -1;
}

static CFDictionaryRef stream_module_info(const struct stream *s);
static CFDictionaryRef stream_raw_pool_requirements(const struct stream *s);
static CFDictionaryRef stream_gdc_rects(const struct stream *s);
static int stream_ensure_torch_fd(struct stream *s);
static bool cam_zoom_prop_step(double raw_zoom, float max_zoom, float *clamped_out, float *anchor_io);
static bool cam_sanitize_fps_prop(double raw_fps, double *clamped_out);
static uint64_t cam_ticks_to_ns_safe(uint64_t ticks, uint32_t numer, uint32_t denom);
static bool stream_torch_backoff_allow(bool want_on);
static void stream_torch_backoff_record_ok(bool was_on);
static uint64_t stream_torch_backoff_record_fault(void);
static void cam_stream_lens_specs(uint32_t sensor, double *focal_mm_out, double *f_number_out);

static OSStatus
stream_copy_property(CMBaseObjectRef o, CFStringRef key, CFAllocatorRef allocator, void *out)
{
	struct stream *s = stream_of(o);
	CFTypeRef value = NULL;

	(void)allocator;
	if (!s->profile.valid && !key_is(key, "SupportedPropertiesDictionary") &&
	    !CFDictionaryContainsKey(s->supported, key)) {
		return ERR_NOT_AVAILABLE;
	}
	if (key_is(key, "PortType")) {
		value = CFRetain(s->port);
	} else if (key_is(key, "ModuleInfo")) {
		value = stream_module_info(s);
	} else if (key_is(key, "SensorRawOutputBufferPoolRequirements")) {
		pthread_mutex_lock(&s->lock);
		value = stream_raw_pool_requirements(s);
		pthread_mutex_unlock(&s->lock);
	} else if (key_is(key, "FaceDetectionConfiguration")) {
		pthread_mutex_lock(&s->lock);
		value = s->face_config != NULL ? CFRetain(s->face_config) : new_dict();
		pthread_mutex_unlock(&s->lock);
	} else if (key_is(key, "UniqueID") || key_is(key, "ModelID")) {
		value = CFStringCreateWithCString(NULL, s->camera->unique_id, kCFStringEncodingUTF8);
	} else if (key_is(key, "NonLocalizedName") || key_is(key, "LocalizedName")) {
		value = CFStringCreateWithCString(NULL, s->camera->name, kCFStringEncodingUTF8);
	} else if (key_is(key, "Manufacturer")) {
		value = CFRetain(CFSTR("Apple Inc."));
	} else if (key_is(key, "SupportedFormatsArray")) {
		value = CFRetain(s->formats);
	} else if (key_is(key, "PixelSize")) {
		value = number_f(s->camera->pixel_size);
	} else if (key_is(key, "FocalLength")) {
		double fl_mm = 5.43, f_num = 1.88;
		cam_stream_lens_specs(s->camera != NULL ? s->camera->sensor : 1u, &fl_mm, &f_num);
		value = number_f(fl_mm);
	} else if (key_is(key, "LensFNumber")) {
		double fl_mm = 5.43, f_num = 1.88;
		cam_stream_lens_specs(s->camera != NULL ? s->camera->sensor : 1u, &fl_mm, &f_num);
		value = number_f(f_num);
	} else if (key_is(key, "FormatIndex")) {
		pthread_mutex_lock(&s->lock);
		int fi = s->format_index;
		pthread_mutex_unlock(&s->lock);
		value = number_i(fi);
	} else if (key_is(key, "MinimumFrameRate")) {
		pthread_mutex_lock(&s->lock);
		double mn = s->min_fps;
		pthread_mutex_unlock(&s->lock);
		value = number_f(mn);
	} else if (key_is(key, "MaximumFrameRate")) {
		pthread_mutex_lock(&s->lock);
		double mx = s->max_fps;
		pthread_mutex_unlock(&s->lock);
		value = number_f(mx);
	} else if (key_is(key, "MaximumAllowedFrameRate")) {
		pthread_mutex_lock(&s->lock);
		double maf = s->max_allowed_fps > 0.0 ? s->max_allowed_fps : s->max_fps;
		pthread_mutex_unlock(&s->lock);
		value = number_f(maf);
	} else if (key_is(key, "VideoRecordingInProgress")) {
		pthread_mutex_lock(&s->lock);
		bool rec = s->video_recording;
		pthread_mutex_unlock(&s->lock);
		value = CFRetain(rec ? kCFBooleanTrue : kCFBooleanFalse);
	} else if (key_is(key, "Clock")) {
		value = CFRetain(CMClockGetHostTimeClock());
	} else if (key_is(key, "TorchLevel")) {
		uint32_t level = 0;
		int tfd = stream_ensure_torch_fd(s);

		if (tfd < 0 || read(tfd, &level, sizeof(level)) != (ssize_t)sizeof(level)) {
			return ERR_NOT_AVAILABLE;
		}
		value = number_f(level / 1000.0);
	} else if (key_is(key, "ExposureBias")) {
		pthread_mutex_lock(&s->lock);
		value = number_i32((int32_t)s->exposure_bias);
		pthread_mutex_unlock(&s->lock);
	} else if (key_is(key, "VideoOutputConfigurations") || key_is(key, "VideoOutputsEnabled")) {
		bool configs = key_is(key, "VideoOutputConfigurations");
		CFMutableDictionaryRef d = (CFMutableDictionaryRef)new_dict();

		pthread_mutex_lock(&s->lock);
		for (int i = 0; i < OUTPUTS; i++) {
			CFStringRef name = CFStringCreateWithCString(NULL, output_names[i], kCFStringEncodingUTF8);

			if (configs) {
				CFMutableDictionaryRef oc = s->out[i].config != NULL ?
				    CFDictionaryCreateMutableCopy(NULL, 0, s->out[i].config) :
				    (CFMutableDictionaryRef)new_dict();

				if (!CFDictionaryContainsKey(oc, CFSTR("BufferPoolBytesPerRowAlignmentRequirement"))) {
					/* 128-byte row alignment satisfies CoreVideo/Metal AND enables single-copyin
					 * contiguous NV12 DMA into Qualcomm Iris VPU v3.5 (eliminates row-by-row copyin). */
					put(oc, "BufferPoolBytesPerRowAlignmentRequirement", number_i(128));
				}
				if (!CFDictionaryContainsKey(oc, CFSTR("BufferPoolPlaneAlignmentRequirement"))) {
					put(oc, "BufferPoolPlaneAlignmentRequirement", number_i(64));
				}
				if (!CFDictionaryContainsKey(oc, CFSTR("BufferPoolCountForCaptureStream"))) {
					put(oc, "BufferPoolCountForCaptureStream", number_i(6));
				}
				CFDictionarySetValue(d, name, oc);
				CFRelease(oc);
			} else {
				CFDictionarySetValue(d, name, s->out[i].enabled ? kCFBooleanTrue : kCFBooleanFalse);
			}
			CFRelease(name);
		}
		if (configs) {
			static const char *const mask_keys[10] = {
				"LightSourceMaskConfiguration", "KeypointDescriptorDataConfiguration",
				"HumanFullBodiesMaskConfiguration", "HumanHairMaskConfiguration",
				"HumanSkinsMaskConfiguration", "SkyMaskConfiguration",
				"WeightSegmentMapConfiguration", "PreLTMThumbnailConfiguration",
				"LTMThumbnailConfiguration", "PostColorProcessingThumbnailConfiguration"
			};
			CFMutableDictionaryRef meta = (CFMutableDictionaryRef)new_dict();

			for (int k = 0; k < 10; k++) {
				CFMutableDictionaryRef mc = (CFMutableDictionaryRef)new_dict();

				put(mc, "Width", number_i(320));
				put(mc, "Height", number_i(240));
				put(mc, "PixelFormat", number_i(PF_L008));
				put(mc, "DataBufferSize", number_i(4096));
				put(mc, "BufferPoolBytesPerRowAlignmentRequirement", number_i(64));
				put(mc, "BufferPoolPlaneAlignmentRequirement", number_i(64));
				put(mc, "BufferPoolCountForCaptureStream", number_i(4));
				if (s->meta_config != NULL) {
					CFStringRef mk = CFStringCreateWithCString(NULL, mask_keys[k], kCFStringEncodingUTF8);
					CFTypeRef sub = CFDictionaryGetValue(s->meta_config, mk);

					if (sub != NULL && CFGetTypeID(sub) == CFDictionaryGetTypeID()) {
						CFIndex sn = CFDictionaryGetCount(sub);
						const void **skeys = calloc((size_t)sn + 1, sizeof(void *));
						const void **svals = calloc((size_t)sn + 1, sizeof(void *));

						CFDictionaryGetKeysAndValues(sub, skeys, svals);
						for (CFIndex si = 0; si < sn; si++) {
							CFDictionarySetValue(mc, skeys[si], svals[si]);
						}
						free(skeys);
						free(svals);
					}
					CFRelease(mk);
				}
				put(meta, mask_keys[k], mc);
			}
			put(d, "Metadata", meta);
		}
		pthread_mutex_unlock(&s->lock);
		value = d;
	} else if (key_is(key, "VideoOutputsColorInfo")) {
		CFMutableDictionaryRef d = (CFMutableDictionaryRef)new_dict();
		uint32_t out_pf[PICTURE_OUTPUTS] = { 0u, 0u, 0u, 0u };
		pthread_mutex_lock(&s->lock);
		int cs = s->color_space;
		for (int i = 0; i < PICTURE_OUTPUTS; i++) {
			CFDictionaryRef oc = s->out[i].config;
			if (oc != NULL) {
				CFTypeRef pf_v = CFDictionaryGetValue(oc, CFSTR("PixelFormat"));
				if (pf_v == NULL) {
					pf_v = CFDictionaryGetValue(oc, CFSTR("PixelFormatType"));
				}
				int64_t pf_i = 0;
				if (pf_v != NULL && CFGetTypeID(pf_v) == CFNumberGetTypeID() &&
				    CFNumberGetValue((CFNumberRef)pf_v, kCFNumberSInt64Type, &pf_i)) {
					out_pf[i] = (uint32_t)pf_i;
				}
			}
		}
		pthread_mutex_unlock(&s->lock);

		for (int i = 0; i < PICTURE_OUTPUTS; i++) {
			bool vr = (out_pf[i] == PF_420V || out_pf[i] == PF_X420 || out_pf[i] == PF_X422);
			CFDictionaryRef ca;
			if (cs == 2) {
				ca = colour_attachments_hlg();
			} else if (cs == 3) {
				ca = colour_attachments_pq();
			} else if (cs == 1) {
				ca = vr ? colour_attachments_p3_video_info() : colour_attachments_p3();
			} else {
				ca = vr ? colour_attachments_video_info() : colour_attachments();
			}
			put(d, output_names[i], CFRetain(ca));
		}
		value = d;
	} else if (key_is(key, "SupportedPropertiesDictionary")) {
		value = CFRetain(s->supported);
	} else if (key_is(key, "MaxZoomFactor")) {
		value = number_f(MAX_ZOOM);
	} else if (key_is(key, "ZoomFactor")) {
		uint32_t zb = __atomic_load_n(&s->zoom_bits, __ATOMIC_ACQUIRE);
		float zf = 1.0f;
		memcpy(&zf, &zb, sizeof(zf));
		if (!isfinite(zf) || zf < 1.0f) {
			zf = 1.0f;
		} else if (zf > (float)MAX_ZOOM) {
			zf = (float)MAX_ZOOM;
		}
		value = number_f(zf);
	} else if (key_is(key, "SupportedColorSpaces")) {
		static CFArrayRef cs_hdr_cached;
		static CFArrayRef cs_sdr_cached;
		static dispatch_once_t cs_once;
		dispatch_once(&cs_once, ^{
			CFNumberRef cs_arr[3] = { number_i(0), number_i(1), number_i(2) };
			cs_hdr_cached = CFArrayCreate(NULL, (const void **)cs_arr, 3, &kCFTypeArrayCallBacks);
			cs_sdr_cached = CFArrayCreate(NULL, (const void **)cs_arr, 2, &kCFTypeArrayCallBacks);
			CFRelease(cs_arr[0]);
			CFRelease(cs_arr[1]);
			CFRelease(cs_arr[2]);
		});
		value = CFRetain(camera_hdr10_enabled() ? cs_hdr_cached : cs_sdr_cached);
	} else if (key_is(key, "DeviceOrientation")) {
		pthread_mutex_lock(&s->lock);
		value = number_i(s->device_orientation);
		pthread_mutex_unlock(&s->lock);
	} else if (key_is(key, "ColorSpace")) {
		pthread_mutex_lock(&s->lock);
		int cs = s->color_space;
		pthread_mutex_unlock(&s->lock);
		value = number_i(cs);
	} else if (key_is(key, "VideoStabilizationMode") || key_is(key, "PreferredVideoStabilizationMode")) {
		pthread_mutex_lock(&s->lock);
		int vm = s->video_stab_mode;
		pthread_mutex_unlock(&s->lock);
		value = number_i(vm);
	} else if (key_is(key, "TimeLapseCapture")) {
		pthread_mutex_lock(&s->lock);
		bool tl = s->timelapse_capture;
		pthread_mutex_unlock(&s->lock);
		value = CFRetain(tl ? kCFBooleanTrue : kCFBooleanFalse);
	} else if (key_is(key, "FlashMode")) {
		pthread_mutex_lock(&s->lock);
		int fm = s->flash_mode;
		pthread_mutex_unlock(&s->lock);
		value = CFRetain(fm == 1 ? CFSTR("ForceFlashOn") : (fm == 2 ? CFSTR("Auto") : CFSTR("ForceFlashOff")));
	} else if (key_is(key, "HasAutoFocusPositionSensor")) {
		value = CFRetain(kCFBooleanFalse);
	} else if (key_is(key, "DeferAdditionOfAttachments")) {
		pthread_mutex_lock(&s->lock);
		bool da = s->defer_attachments;
		pthread_mutex_unlock(&s->lock);
		value = CFRetain(da ? kCFBooleanTrue : kCFBooleanFalse);
	} else if (key_is(key, "MultipleOutputSupportEnabled")) {
		pthread_mutex_lock(&s->lock);
		bool mo = s->multiple_output_support;
		pthread_mutex_unlock(&s->lock);
		value = CFRetain(mo ? kCFBooleanTrue : kCFBooleanFalse);
	} else if (key_is(key, "FaceDetectionEnabled")) {
		pthread_mutex_lock(&s->lock);
		bool fd_en = s->face_detection_enabled;
		pthread_mutex_unlock(&s->lock);
		value = CFRetain(fd_en ? kCFBooleanTrue : kCFBooleanFalse);
	} else if (key_is(key, "ChromaNoiseReductionEnabled")) {
		pthread_mutex_lock(&s->lock);
		bool cnr = s->chroma_nr_enabled;
		pthread_mutex_unlock(&s->lock);
		value = CFRetain(cnr ? kCFBooleanTrue : kCFBooleanFalse);
	} else if (key_is(key, "TemporalNoiseReductionEnabled")) {
		pthread_mutex_lock(&s->lock);
		bool tnr = s->temporal_nr_enabled;
		pthread_mutex_unlock(&s->lock);
		value = CFRetain(tnr ? kCFBooleanTrue : kCFBooleanFalse);
	} else if (key_is(key, "LimitAERange")) {
		pthread_mutex_lock(&s->lock);
		bool lar = s->limit_ae_range;
		pthread_mutex_unlock(&s->lock);
		value = CFRetain(lar ? kCFBooleanTrue : kCFBooleanFalse);
	} else if (key_is(key, "MemoryPoolID")) {
		pthread_mutex_lock(&s->lock);
		int64_t mpid = s->memory_pool_id;
		pthread_mutex_unlock(&s->lock);
		value = number_i(mpid);
	} else if (key_is(key, "AEMaxGain") || key_is(key, "AEMinGain") ||
	    key_is(key, "MaxIntegrationTime") || key_is(key, "MaxFrameCoalescingDuration")) {
		pthread_mutex_lock(&s->lock);
		double nv = key_is(key, "AEMaxGain") ? s->ae_max_gain :
		    (key_is(key, "AEMinGain") ? s->ae_min_gain :
		    (key_is(key, "MaxIntegrationTime") ? s->max_integration_time : s->max_frame_coalescing_dur));
		pthread_mutex_unlock(&s->lock);
		value = number_f(nv);
	} else if (key_is(key, "RegionOfInterestForCameraControls")) {
		pthread_mutex_lock(&s->lock);
		value = s->roi_camera_controls != NULL ? CFRetain(s->roi_camera_controls) : new_dict();
		pthread_mutex_unlock(&s->lock);
	} else if (key_is(key, "AEMeteringMode")) {
		pthread_mutex_lock(&s->lock);
		value = s->ae_metering_mode != NULL ? CFRetain(s->ae_metering_mode) : number_i(0);
		pthread_mutex_unlock(&s->lock);
	} else if (key_is(key, "AutoFocusMode")) {
		pthread_mutex_lock(&s->lock);
		int64_t afm = s->af_mode;
		pthread_mutex_unlock(&s->lock);
		value = number_i(afm);
	} else if (key_is(key, "AFPeakPredictionEnabled")) {
		pthread_mutex_lock(&s->lock);
		bool pp = s->af_search.peak_prediction;
		pthread_mutex_unlock(&s->lock);
		value = CFRetain(pp ? kCFBooleanTrue : kCFBooleanFalse);
	} else if (key_is(key, "AFWindowParams")) {
		float w[4];
		pthread_mutex_lock(&s->lock);
		memcpy(w, s->af_window, sizeof(w));
		pthread_mutex_unlock(&s->lock);
		CFMutableDictionaryRef wd = (CFMutableDictionaryRef)new_dict();
		put(wd, "X", number_f((double)w[0]));
		put(wd, "Y", number_f((double)w[1]));
		put(wd, "Width", number_f((double)w[2]));
		put(wd, "Height", number_f((double)w[3]));
		value = wd;
	} else if (key_is(key, "AFSearchPositions")) {
		unsigned cnt = 0u;
		uint8_t pos[AF_POSITIONS];
		pthread_mutex_lock(&s->lock);
		cnt = s->af_search.count <= AF_POSITIONS ? s->af_search.count : AF_POSITIONS;
		if (cnt > 0u) {
			memcpy(pos, s->af_search.position, cnt);
		}
		pthread_mutex_unlock(&s->lock);
		CFMutableArrayRef arr = CFArrayCreateMutable(NULL, (CFIndex)cnt, &kCFTypeArrayCallBacks);
		for (unsigned k = 0u; k < cnt; k++) {
			CFNumberRef n = number_i((int64_t)pos[k]);
			CFArrayAppendValue(arr, n);
			CFRelease(n);
		}
		value = arr;
	} else if (key_is(key, "AFEarlyOutParams")) {
		bool eo = false, eo_start = false;
		unsigned eo_cnt = 0u;
		float eo_drop = 0.0f;
		pthread_mutex_lock(&s->lock);
		eo = s->af_search.early_out;
		eo_cnt = s->af_search.early_out_count;
		eo_drop = s->af_search.early_out_drop;
		eo_start = s->af_search.early_out_at_start;
		pthread_mutex_unlock(&s->lock);
		CFMutableDictionaryRef ed = (CFMutableDictionaryRef)new_dict();
		put(ed, "Enabled", CFRetain(eo ? kCFBooleanTrue : kCFBooleanFalse));
		put(ed, "Count", number_i((int64_t)eo_cnt));
		put(ed, "Drop", number_f((double)eo_drop));
		put(ed, "AtStart", CFRetain(eo_start ? kCFBooleanTrue : kCFBooleanFalse));
		value = ed;
	} else if (key_is(key, "GeometricDistortionCorrectedRects")) {
		pthread_mutex_lock(&s->lock);
		value = stream_gdc_rects(s);
		pthread_mutex_unlock(&s->lock);
	} else {
		say_once("stream: no answer for", key, NULL);
		return ERR_NOT_AVAILABLE;
	}
	*(CFTypeRef *)out = value;
	return 0;
}

static OSStatus torch_set(struct stream *s, CFTypeRef value);

static bool
dict_bool(CFDictionaryRef d, CFStringRef k)
{
	CFTypeRef v = d != NULL ? CFDictionaryGetValue(d, k) : NULL;

	if (v == NULL) {
		return false;
	}
	if (CFGetTypeID(v) == CFBooleanGetTypeID()) {
		return CFBooleanGetValue(v);
	}
	if (CFGetTypeID(v) == CFNumberGetTypeID()) {
		int64_t n = 0;

		return CFNumberGetValue(v, kCFNumberSInt64Type, &n) && n != 0;
	}
	return false;
}

static int
parse_flash_mode(CFTypeRef value, int fallback)
{
	if (value == NULL) {
		return fallback;
	}
	if (CFGetTypeID(value) == CFStringGetTypeID()) {
		if (key_is(value, "ForceFlashOn") || key_is(value, "On")) {
			return 1;
		}
		if (key_is(value, "Auto")) {
			return 2;
		}
		if (key_is(value, "ForceFlashOff") || key_is(value, "Off")) {
			return 0;
		}
		return fallback;
	}
	if (CFGetTypeID(value) == CFNumberGetTypeID()) {
		int64_t n = fallback;
		if (CFNumberGetValue(value, kCFNumberSInt64Type, &n)) {
			return n == 1 ? 1 : (n == 2 ? 2 : 0);
		}
	}
	return fallback;
}

static double
dict_number(CFDictionaryRef d, const char *name, double otherwise)
{
	CFStringRef k = CFStringCreateWithCString(NULL, name, kCFStringEncodingUTF8);
	CFTypeRef v = CFDictionaryGetValue(d, k);
	double n = otherwise;

	CFRelease(k);
	if (v != NULL && CFGetTypeID(v) == CFNumberGetTypeID()) {
		CFNumberGetValue(v, kCFNumberDoubleType, &n);
	}
	return n;
}

#include "camera_device_focus.inc"
#include "camera_device_orient.inc"

static bool
output_config_key_equal(CFDictionaryRef a, CFDictionaryRef b, CFStringRef key)
{
	CFTypeRef va = CFDictionaryGetValue(a, key);
	CFTypeRef vb = CFDictionaryGetValue(b, key);
	if (va == vb) {
		return true;
	}
	if (va == NULL || vb == NULL) {
		return false;
	}
	return CFEqual(va, vb);
}

/* Wave 16: avoid unnecessary pool drain & TNR history reset when repeated VideoOutputConfigurations
 * keep the exact same BufferPool, Width, Height, and PixelFormat (e.g. zoom/crop/metadata updates). */
static bool
output_config_pool_geom_same(CFDictionaryRef old_cfg, CFDictionaryRef new_cfg)
{
	if (old_cfg == NULL || new_cfg == NULL) {
		return false;
	}
	return output_config_key_equal(old_cfg, new_cfg, CFSTR("BufferPool")) &&
	    output_config_key_equal(old_cfg, new_cfg, CFSTR("Width")) &&
	    output_config_key_equal(old_cfg, new_cfg, CFSTR("Height")) &&
	    output_config_key_equal(old_cfg, new_cfg, CFSTR("PixelFormat")) &&
	    output_config_key_equal(old_cfg, new_cfg, CFSTR("PixelFormatType"));
}

static bool
cf_val_to_bool(CFTypeRef value, bool fallback)
{
	if (value == NULL || value == kCFNull) {
		return fallback;
	}
	if (CFGetTypeID(value) == CFBooleanGetTypeID()) {
		return CFBooleanGetValue((CFBooleanRef)value);
	}
	if (CFGetTypeID(value) == CFNumberGetTypeID()) {
		int64_t iv = 0;
		if (CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type, &iv)) {
			return iv != 0;
		}
	}
	return fallback;
}

static OSStatus
stream_set_property(CMBaseObjectRef o, CFStringRef key, CFTypeRef value)
{
	struct stream *s = stream_of(o);

	if (key_is(key, "TorchLevel")) {
		return torch_set(s, value);
	}
	if (!s->profile.valid) {
		return ERR_NOT_AVAILABLE;
	}
	if (key_is(key, "FormatIndex")) {
		int64_t i = 0;

		if (value == NULL || CFGetTypeID(value) != CFNumberGetTypeID() ||
		    !CFNumberGetValue(value, kCFNumberSInt64Type, &i)) {
			return ERR_PARAM;
		}
		if (i < 0 || i >= CFArrayGetCount(s->formats)) {
			return ERR_PARAM;
		}
		pthread_mutex_lock(&s->lock);
		int prev = s->format_index;
		s->format_index = (int)i;
		int st = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
		pthread_mutex_unlock(&s->lock);
		if (cam_should_log_format_change(st, prev, (int)i)) {
			say("stream: format %lld", (long long)i);
		}
		return 0;
	}
	if (key_is(key, "ZoomFactor")) {
		double zoom = 1.0;

		if (value != NULL && CFGetTypeID(value) == CFNumberGetTypeID()) {
			CFNumberGetValue(value, kCFNumberDoubleType, &zoom);
		}
		uint32_t anchor_bits = __atomic_load_n(&s->zoom_anchor_bits, __ATOMIC_RELAXED);
		float anchor_z = 1.0f;
		memcpy(&anchor_z, &anchor_bits, sizeof(anchor_z));
		float zf = 1.0f;
		bool moved = cam_zoom_prop_step(zoom, (float)MAX_ZOOM, &zf, &anchor_z);
		uint32_t zbits = 0u;
		memcpy(&zbits, &zf, sizeof(zbits));
		uint64_t now_m = mach_absolute_time();
		__atomic_store_n(&s->zoom_bits, zbits, __ATOMIC_RELEASE);
		if (moved) {
			uint32_t new_anchor_bits = 0u;
			memcpy(&new_anchor_bits, &anchor_z, sizeof(new_anchor_bits));
			__atomic_store_n(&s->zoom_anchor_bits, new_anchor_bits, __ATOMIC_RELAXED);
			__atomic_store_n(&s->zoom_update_mach, now_m, __ATOMIC_RELEASE);
		}
		/* Rate-limit zoom log I/O during rapid Magnifier/Camera slider drags (>= 500 ms or return to 1x)
		 * so zoomQueue never stalls on file writes or say() mutexes. */
		static mach_timebase_info_data_t ztb;
		static dispatch_once_t ztb_once;
		dispatch_once(&ztb_once, ^{
			mach_timebase_info(&ztb);
			if (ztb.denom == 0u) {
				ztb.numer = 1u;
				ztb.denom = 1u;
			}
		});
		bool should_log = false;
		pthread_mutex_lock(&s->lock);
		s->zoom = zf;
		uint64_t dt_ns = (s->zoom_log_mach != 0ULL && now_m >= s->zoom_log_mach)
		    ? cam_ticks_to_ns_safe(now_m - s->zoom_log_mach, ztb.numer, ztb.denom)
		    : 1000000000ULL;
		bool back_to_one = (zf <= 1.001f) && (s->zoom_logged > 1.001f);
		if (back_to_one || (fabsf(zf - s->zoom_logged) >= 0.25f && dt_ns >= 500000000ULL)) {
			s->zoom_log_mach = now_m;
			s->zoom_logged = zf;
			should_log = true;
		}
		pthread_mutex_unlock(&s->lock);
		if (should_log) {
			say("stream: zoom %.2fx", (double)zf);
		}
		return 0;
	}
	if (key_is(key, "MinimumFrameRate") || key_is(key, "MaximumFrameRate") ||
	    key_is(key, "MaximumAllowedFrameRate")) {
		double raw_fps = 0.0, fps = 0.0;
		bool is_min = key_is(key, "MinimumFrameRate");
		bool is_allowed = key_is(key, "MaximumAllowedFrameRate");

		if (value == NULL || CFGetTypeID(value) != CFNumberGetTypeID() ||
		    !CFNumberGetValue(value, kCFNumberDoubleType, &raw_fps) ||
		    !cam_sanitize_fps_prop(raw_fps, &fps)) {
			return ERR_PARAM;
		}
		pthread_mutex_lock(&s->lock);
		double prev = is_min ? s->min_fps : (is_allowed ? s->max_allowed_fps : s->max_fps);
		if (is_min) {
			s->min_fps = fps;
		} else if (is_allowed) {
			s->max_allowed_fps = fps;
		} else {
			s->max_fps = fps;
		}
		pthread_mutex_unlock(&s->lock);
		if (!is_min && fabs(fps - prev) >= 1.0) {
			say("stream: %s %.1f -> %.1f",
			    is_allowed ? "MaximumAllowedFrameRate" : "MaximumFrameRate", prev, fps);
		}
		return 0;
	}
	if (key_is(key, "VideoRecordingInProgress")) {
		bool rec = false;
		if (value != NULL) {
			if (CFGetTypeID(value) == CFBooleanGetTypeID()) {
				rec = CFBooleanGetValue((CFBooleanRef)value);
			} else if (CFGetTypeID(value) == CFNumberGetTypeID()) {
				int iv = 0;
				if (CFNumberGetValue(value, kCFNumberIntType, &iv)) {
					rec = iv != 0;
				}
			}
		}
		pthread_mutex_lock(&s->lock);
		bool prev = s->video_recording;
		s->video_recording = rec;
		pthread_mutex_unlock(&s->lock);
		if (rec != prev) {
			say("stream: VideoRecordingInProgress %d -> %d", prev ? 1 : 0, rec ? 1 : 0);
		}
		return 0;
	}
	if (key_is(key, "ColorSpace")) {
		int64_t cs = 0;
		if (value != NULL && CFGetTypeID(value) == CFNumberGetTypeID()) {
			CFNumberGetValue(value, kCFNumberSInt64Type, &cs);
		}
		if (cs < 0 || cs > 3) {
			return ERR_PARAM;
		}
		pthread_mutex_lock(&s->lock);
		int prev = s->color_space;
		s->color_space = (int)cs;
		s->color_space_explicit = true;
		pthread_mutex_unlock(&s->lock);
		if (prev != (int)cs) {
			say("stream: ColorSpace %d -> %d", prev, (int)cs);
		}
		return 0;
	}
	if (key_is(key, "LockAENow") || key_is(key, "UnlockAENow")) {
		bool lock_ae = key_is(key, "LockAENow");
		pthread_mutex_lock(&s->lock);
		bool prev = s->ae_locked;
		s->ae_locked = lock_ae;
		pthread_mutex_unlock(&s->lock);
		if (prev != lock_ae) {
			say("stream: AE %s", lock_ae ? "LOCKED" : "UNLOCKED");
		}
		return 0;
	}
	if (key_is(key, "LockAWBNow") || key_is(key, "UnlockAWBNow")) {
		bool lock_awb = key_is(key, "LockAWBNow");
		pthread_mutex_lock(&s->lock);
		bool prev = s->awb_locked;
		s->awb_locked = lock_awb;
		pthread_mutex_unlock(&s->lock);
		if (prev != lock_awb) {
			say("stream: AWB %s", lock_awb ? "LOCKED" : "UNLOCKED");
		}
		return 0;
	}
	if (key_is(key, "VideoStabilizationMode") || key_is(key, "PreferredVideoStabilizationMode")) {
		int64_t vm = 0;
		if (value != NULL && CFGetTypeID(value) == CFNumberGetTypeID()) {
			CFNumberGetValue(value, kCFNumberSInt64Type, &vm);
		}
		if (vm < 0) vm = 0;
		if (vm > 5) vm = 5;
		pthread_mutex_lock(&s->lock);
		int prev = s->video_stab_mode;
		s->video_stab_mode = (int)vm;
		pthread_mutex_unlock(&s->lock);
		if (prev != (int)vm) {
			say("stream: VideoStabilizationMode %d -> %d", prev, (int)vm);
		}
		return 0;
	}
	if (key_is(key, "TimeLapseCapture")) {
		bool tl = false;
		if (value != NULL) {
			if (CFGetTypeID(value) == CFBooleanGetTypeID()) {
				tl = CFBooleanGetValue((CFBooleanRef)value);
			} else if (CFGetTypeID(value) == CFNumberGetTypeID()) {
				int iv = 0;
				if (CFNumberGetValue(value, kCFNumberIntType, &iv)) {
					tl = iv != 0;
				}
			}
		}
		pthread_mutex_lock(&s->lock);
		bool prev = s->timelapse_capture;
		s->timelapse_capture = tl;
		pthread_mutex_unlock(&s->lock);
		if (prev != tl) {
			say("stream: TimeLapseCapture %d -> %d", prev ? 1 : 0, tl ? 1 : 0);
		}
		return 0;
	}
	if (key_is(key, "VideoOutputConfigurations") || key_is(key, "VideoOutputsEnabled") || key_is(key, "VideoOutputHandlers")) {
		bool configs = key_is(key, "VideoOutputConfigurations"), enabled = key_is(key, "VideoOutputsEnabled");

		if (value == NULL || CFGetTypeID(value) != CFDictionaryGetTypeID()) {
			return 0;
		}
		pthread_mutex_lock(&s->lock);
		CFIndex n = CFDictionaryGetCount(value);
		const void **keys = calloc((size_t)n + 1, sizeof(void *)), **values = calloc((size_t)n + 1, sizeof(void *));

		CFDictionaryGetKeysAndValues(value, keys, values);
		for (CFIndex i = 0; i < n; i++) {
			int k = CFGetTypeID(keys[i]) == CFStringGetTypeID() ? output_index(keys[i]) : -1;
			struct output *out;

			if (k < 0) {
				if (configs && CFGetTypeID(keys[i]) == CFStringGetTypeID() &&
				    key_is(keys[i], "Metadata") && CFGetTypeID(values[i]) == CFDictionaryGetTypeID()) {
					CFMutableDictionaryRef mc = s->meta_config != NULL ?
					    CFDictionaryCreateMutableCopy(NULL, 0, s->meta_config) :
					    (CFMutableDictionaryRef)new_dict();
					CFIndex mn = CFDictionaryGetCount(values[i]);
					const void **mkeys = calloc((size_t)mn + 1, sizeof(void *));
					const void **mvals = calloc((size_t)mn + 1, sizeof(void *));

					CFDictionaryGetKeysAndValues(values[i], mkeys, mvals);
					for (CFIndex mi = 0; mi < mn; mi++) {
						CFDictionarySetValue(mc, mkeys[mi], mvals[mi]);
					}
					free(mkeys);
					free(mvals);
					if (s->meta_config != NULL) {
						CFRelease(s->meta_config);
					}
					s->meta_config = mc;
					continue;
				}
				if (CFGetTypeID(keys[i]) != CFStringGetTypeID() || !key_is(keys[i], "Metadata")) {
					say_once("stream: an output not here:", keys[i], NULL);
				}
				continue;
			}
			out = &s->out[k];
			if (configs) {
				if (CFGetTypeID(values[i]) == CFDictionaryGetTypeID()) {
					CFMutableDictionaryRef merged = out->config != NULL ?
					    CFDictionaryCreateMutableCopy(NULL, 0, out->config) :
					    (CFMutableDictionaryRef)new_dict();
					CFIndex cn = CFDictionaryGetCount(values[i]);
					const void **ckeys = calloc((size_t)cn + 1, sizeof(void *));
					const void **cvals = calloc((size_t)cn + 1, sizeof(void *));

					CFDictionaryGetKeysAndValues(values[i], ckeys, cvals);
					for (CFIndex ci = 0; ci < cn; ci++) {
						CFDictionarySetValue(merged, ckeys[ci], cvals[ci]);
					}
					free(ckeys);
					free(cvals);
					if (output_config_pool_geom_same(out->config, merged)) {
						out->config_reuses++;
					} else {
						let_go(out);
					}
					if (out->config != NULL) {
						CFRelease(out->config);
					}
					out->config = merged;
				} else {
					let_go(out);
					if (out->config != NULL) {
						CFRelease(out->config);
						out->config = NULL;
					}
				}
			} else if (enabled) {
				int64_t on = 1;

				if (values[i] == NULL || values[i] == kCFNull || CFGetTypeID(values[i]) == CFNullGetTypeID()) {
					on = 0;
				} else if (CFGetTypeID(values[i]) == CFBooleanGetTypeID()) {
					on = CFBooleanGetValue(values[i]);
				} else if (CFGetTypeID(values[i]) == CFNumberGetTypeID()) {
					CFNumberGetValue(values[i], kCFNumberSInt64Type, &on);
				}
				out->enabled = on != 0;
				if (strcmp(out->name, "Depth") == 0) {
					s->portrait_mode = (on != 0);
				}
			} else {
				CFTypeRef h = values[i] != NULL && CFGetTypeID(values[i]) == CFDictionaryGetTypeID() ?
				    CFDictionaryGetValue(values[i], CFSTR("PixelBufferHandler")) : NULL;
				if (h != NULL && (h == kCFNull || CFGetTypeID(h) == CFNullGetTypeID())) {
					h = NULL;
				}

				if (out->handler != NULL) {
					CFRelease(out->handler);
				}
				out->handler = h != NULL ? (void *)CFRetain(h) : NULL;
			}
		}
		free(keys);
		free(values);
		pthread_mutex_unlock(&s->lock);
		return 0;
	}
	if (key_is(key, "AFSearchPositions") || key_is(key, "AFEarlyOutParams") || key_is(key, "AFPeakPredictionEnabled")) {
		af_search_set(s, key, value);
		return 0;
	}
	if (key_is(key, "ExposureBias")) {
		CFTypeRef v = value != NULL && CFGetTypeID(value) == CFDictionaryGetTypeID() ?
		    CFDictionaryGetValue(value, CFSTR("ExposureBias")) : value;
		int32_t bias;

		if (v == NULL || CFGetTypeID(v) != CFNumberGetTypeID() || !CFNumberGetValue(v, kCFNumberSInt32Type, &bias)) {
			return ERR_PARAM;
		}
		bias = bias < 1 ? 1 : bias > 65535 ? 65535 : bias;
		pthread_mutex_lock(&s->lock);
		s->exposure_bias = (uint32_t)bias;
		pthread_mutex_unlock(&s->lock);
		if (fabs(log2((double)bias / s->said_bias)) >= 0.5 || bias == 256) {
			say("stream: exposure bias %+.2f EV", log2(bias / 256.0));
			s->said_bias = (uint32_t)bias;
		}
		return 0;
	}
	if (key_is(key, "FlashMode")) {
		int fm = parse_flash_mode(value, -1);

		if (fm < 0) {
			return ERR_PARAM;
		}
		pthread_mutex_lock(&s->lock);
		s->flash_mode = fm;
		pthread_mutex_unlock(&s->lock);
		say("stream: flash mode %s", fm == 1 ? "ForceFlashOn" : (fm == 2 ? "Auto" : "ForceFlashOff"));
		return 0;
	}
	if (key_is(key, "DeviceOrientation")) {
		device_orientation_set(s, value);
		return 0;
	}
	if (key_is(key, "PanoramaMode") || key_is(key, "StartPanorama") || key_is(key, "StopPanorama")) {
		bool start = key_is(key, "StartPanorama");
		if (key_is(key, "PanoramaMode")) {
			start = (value == kCFBooleanTrue);
			if (value != NULL && CFGetTypeID(value) == CFNumberGetTypeID()) {
				int32_t pv = 0;
				if (CFNumberGetValue(value, kCFNumberSInt32Type, &pv)) start = (pv != 0);
			}
		}
		pthread_mutex_lock(&s->lock);
		s->pano_active = start;
		s->ae_locked = start;
		s->awb_locked = start;
		pthread_mutex_unlock(&s->lock);
		say("stream: panorama %s (ae/awb locked=%d)", start ? "START" : "STOP", start ? 1 : 0);
		return 0;
	}
	if (key_is(key, "StillImageCaptureNow")) {
		pthread_mutex_lock(&s->lock);
		int fm = s->flash_mode;
		bool redeye = false;
		bool night_req = false;
		bool dng_req = false;
		bool zsl_req = false;

		if (value != NULL && CFGetTypeID(value) == CFDictionaryGetTypeID()) {
			fm = parse_flash_mode(CFDictionaryGetValue(value, CFSTR("FlashMode")), fm);
			redeye = dict_bool(value, CFSTR("GenerateRedEyeAuxiliaryImage"));
			night_req = dict_bool(value, CFSTR("DigitalFlashCapture")) ||
			    dict_bool(value, CFSTR("NightModeCapture"));
			dng_req = dict_bool(value, CFSTR("RawImage")) ||
			    dict_bool(value, CFSTR("ProRAW")) ||
			    dict_bool(value, CFSTR("CaptureRaw"));
			zsl_req = dict_bool(value, CFSTR("ZeroShutterLag")) ||
			    dict_bool(value, CFSTR("Burst"));
			CFTypeRef ov = CFDictionaryGetValue(value, CFSTR("BracketedCaptureOverrides"));

			if (ov != NULL && CFGetTypeID(ov) == CFDictionaryGetTypeID()) {
				fm = parse_flash_mode(CFDictionaryGetValue(ov, CFSTR("FlashMode")), fm);
			}
		}
		s->still_dng_wanted = dng_req ||
		    rigging_switch_on("REDWOOD_CAPTURE_DNG", "/private/var/tmp/redwood_capture_dng");
		s->still_zsl_wanted = zsl_req ||
		    rigging_switch_on("REDWOOD_ZSL_RING", "/private/var/tmp/redwood_zsl_ring");
		/* Wave 37: Align Auto-Flash threshold with Stock RedMagic 10 Pro (>= 400.0 lux index = true dark).
		 * Normal indoor room lighting (Lux 315..345) must use 5F-MFSR / AI MFNR without misfiring LED flash. */
		if ((s->torch >= 0 || s->torch_capable) && (redeye || fm == 1 || (fm == 2 && s->last_lux >= 400.0f))) {
			s->still_flash_wanted = true;
			s->still_night_wanted = false;
		} else {
			s->still_night_wanted = night_req || (fm == 0 && s->last_lux >= 370.0f);
		}
		if (redeye) {
			s->still_redeye_wanted = true;
			s->stills_wanted += 2;
		} else {
			s->stills_wanted++;
		}
		pthread_mutex_unlock(&s->lock);
		say_value("stream: a photograph asked for", key, value);
		return 0;
	}
	if (key_is(key, "FaceDetectionConfiguration")) {
		pthread_mutex_lock(&s->lock);
		if (s->face_config != NULL) {
			CFRelease(s->face_config);
		}
		s->face_config = value != NULL && CFGetTypeID(value) == CFDictionaryGetTypeID() ? CFRetain(value) : NULL;
		pthread_mutex_unlock(&s->lock);
		return 0;
	}
	if (key_is(key, "AutoFocusNow") || key_is(key, "ContinuousAutoFocusNow") || key_is(key, "FocusNow") ||
	    key_is(key, "PeakTrackingFocusNow") || key_is(key, "LockAFNow") || key_is(key, "ManualFocusNow") ||
	    key_is(key, "AFWindowParams") || key_is(key, "AutoFocusMode")) {
		/* BWFigVideoCaptureDevice updates AFWindowParams on every 60-120 Hz zoom slider tick;
		 * avoid synchronous CFCopyDescription + file write inside say_value() during zoom drags. */
		if (!key_is(key, "AFWindowParams")) {
			say_value("stream: focus:", key, value);
		}
		pthread_mutex_lock(&s->lock);
		if (key_is(key, "AFWindowParams")) {
			af_window(s, value);
		} else if (key_is(key, "AutoFocusMode")) {
			int64_t afm = 0;
			if (value != NULL && CFGetTypeID(value) == CFNumberGetTypeID() &&
			    CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type, &afm)) {
				s->af_mode = afm;
			}
		} else if (key_is(key, "LockAFNow")) {
			s->af_locked = true;
		} else if (key_is(key, "AutoFocusNow") || key_is(key, "ContinuousAutoFocusNow") || key_is(key, "FocusNow") ||
		    key_is(key, "PeakTrackingFocusNow")) {
			s->af_locked = false;
			s->af_lock_after = false;
			s->af_now = true;
			if (value != NULL && CFGetTypeID(value) == CFDictionaryGetTypeID()) {
				CFTypeRef id = CFDictionaryGetValue((CFDictionaryRef)value, CFSTR("CommandID"));
				int64_t n = 0;
				if (id != NULL && CFGetTypeID(id) == CFNumberGetTypeID() &&
				    CFNumberGetValue(id, kCFNumberSInt64Type, &n)) {
					s->focus_cmdid = n;
				}
				s->af_lock_after = dict_bool((CFDictionaryRef)value, CFSTR("LockAfterFocus"));
			}
		}
		pthread_mutex_unlock(&s->lock);
		return 0;
	}
	{
		char prop_buf[128];
		if (key != NULL && CFStringGetCString(key, prop_buf, sizeof(prop_buf), kCFStringEncodingUTF8)) {
			enum cam_prop_class pcls = cam_classify_stream_state_prop(prop_buf);
			if (pcls == CAM_PROP_STREAM_BOOL_STATE) {
				bool bv = cf_val_to_bool(value, false);
				pthread_mutex_lock(&s->lock);
				if (strcmp(prop_buf, "MultipleOutputSupportEnabled") == 0) {
					s->multiple_output_support = bv;
				} else if (strcmp(prop_buf, "DeferAdditionOfAttachments") == 0) {
					s->defer_attachments = bv;
				} else if (strcmp(prop_buf, "FaceDetectionEnabled") == 0) {
					s->face_detection_enabled = bv;
				} else if (strcmp(prop_buf, "ChromaNoiseReductionEnabled") == 0) {
					s->chroma_nr_enabled = bv;
				} else if (strcmp(prop_buf, "TemporalNoiseReductionEnabled") == 0) {
					s->temporal_nr_enabled = bv;
				} else if (strcmp(prop_buf, "LimitAERange") == 0) {
					s->limit_ae_range = bv;
				}
				pthread_mutex_unlock(&s->lock);
				return 0;
			}
			if (pcls == CAM_PROP_STREAM_NUM_STATE) {
				int64_t iv = 0;
				double dv = 0.0;
				bool has_num = (value != NULL && CFGetTypeID(value) == CFNumberGetTypeID());
				if (has_num) {
					(void)CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type, &iv);
					(void)CFNumberGetValue((CFNumberRef)value, kCFNumberDoubleType, &dv);
					if (!isfinite(dv)) {
						dv = 0.0;
					}
				}
				pthread_mutex_lock(&s->lock);
				if (strcmp(prop_buf, "MemoryPoolID") == 0) {
					s->memory_pool_id = iv;
				} else if (strcmp(prop_buf, "AEMaxGain") == 0) {
					s->ae_max_gain = dv;
				} else if (strcmp(prop_buf, "AEMinGain") == 0) {
					s->ae_min_gain = dv;
				} else if (strcmp(prop_buf, "MaxIntegrationTime") == 0) {
					s->max_integration_time = dv;
				} else if (strcmp(prop_buf, "MaxFrameCoalescingDuration") == 0) {
					s->max_frame_coalescing_dur = dv;
				}
				pthread_mutex_unlock(&s->lock);
				return 0;
			}
			if (pcls == CAM_PROP_STREAM_OBJ_STATE) {
				CFTypeRef retained = (value != NULL && value != kCFNull) ? CFRetain(value) : NULL;
				CFTypeRef old_ref = NULL;
				pthread_mutex_lock(&s->lock);
				if (strcmp(prop_buf, "RegionOfInterestForCameraControls") == 0) {
					old_ref = s->roi_camera_controls;
					s->roi_camera_controls = retained;
				} else {
					old_ref = s->ae_metering_mode;
					s->ae_metering_mode = retained;
				}
				pthread_mutex_unlock(&s->lock);
				if (old_ref != NULL) {
					CFRelease(old_ref);
				}
				return 0;
			}
			if (pcls == CAM_PROP_STREAM_TM_CTRL) {
				bool susp = (strcmp(prop_buf, "TimeMachineSuspendNow") == 0);
				pthread_mutex_lock(&s->lock);
				s->time_machine_suspended = susp;
				pthread_mutex_unlock(&s->lock);
				return 0;
			}
		}
	}
	(void)say_once("stream: set (not used)", key, value);
	return 0;
}

/* Lazy /dev/redwood-torch opener: avoids opening 2 fds on every background 5s probe cycle. */
static int
stream_ensure_torch_fd(struct stream *s)
{
	if (s == NULL) {
		return -1;
	}
	pthread_mutex_lock(&s->lock);
	int fd = s->torch;
	bool cap = s->torch_capable;
	pthread_mutex_unlock(&s->lock);
	if (fd >= 0 || !cap) {
		return fd;
	}
	int nfd = open("/dev/redwood-torch", O_RDWR | O_CLOEXEC);
	if (nfd < 0) {
		return -1;
	}
	pthread_mutex_lock(&s->lock);
	if (s->torch >= 0) {
		fd = s->torch;
		pthread_mutex_unlock(&s->lock);
		close(nfd);
		return fd;
	}
	s->torch = nfd;
	pthread_mutex_unlock(&s->lock);
	return nfd;
}

/* TorchLevel uses 0..1; /dev/redwood-torch accepts uint32_t thousandths. */
static OSStatus
torch_set(struct stream *s, CFTypeRef value)
{
	double level = 0;
	uint32_t thousandths;

	if (value == NULL || CFGetTypeID(value) != CFNumberGetTypeID() ||
	    !CFNumberGetValue(value, kCFNumberDoubleType, &level) || !isfinite(level)) {
		return ERR_PARAM;
	}
	level = level < 0 ? 0 : level > 1 ? 1 : level;
	thousandths = (uint32_t)(level * 1000 + 0.5);
	bool want_on = (thousandths > 0u);
	/* Thermal/hardware fault backoff: ON calls cool off exponentially (2s->5s->15s->30s),
	 * while OFF (thousandths == 0) ALWAYS bypasses backoff immediately. */
	if (want_on && !stream_torch_backoff_allow(true)) {
		return ERR_NOT_AVAILABLE;
	}
	int tfd = stream_ensure_torch_fd(s);
	if (tfd < 0) {
		if (want_on) {
			(void)stream_torch_backoff_record_fault();
		}
		return ERR_NOT_AVAILABLE;
	}
	if (write(tfd, &thousandths, sizeof(thousandths)) != (ssize_t)sizeof(thousandths)) {
		if (want_on) {
			uint64_t cool_ns = stream_torch_backoff_record_fault();
			say("the flashlight write failed at %u of 1000 (thermal backoff %llus)",
			    thousandths, (unsigned long long)(cool_ns / 1000000000ULL));
		} else {
			say("the flashlight write failed at %u of 1000", thousandths);
		}
		return ERR_NOT_AVAILABLE;
	}
	stream_torch_backoff_record_ok(want_on);
	pthread_mutex_lock(&s->lock);
	s->torch_level = (float)level;
	pthread_mutex_unlock(&s->lock);
	say("the flashlight requested at %u of 1000", thousandths);
	return 0;
}

#include "camera_device_stream.inc"

/* ---- the device ------------------------------------------------------------------------------------- */

struct device {
	CFArrayRef      streams;
	CFDictionaryRef supported;
	pthread_mutex_t lock;
	CFDictionaryRef multicam_config;
	bool            client_is_active;
	int64_t         memory_pool_id;
};

static OSStatus
device_copy_property(CMBaseObjectRef o, CFStringRef key, CFAllocatorRef allocator, void *out)
{
	struct device *d = derived_storage(o);
	CFTypeRef value = NULL;

	(void)allocator;
	if (key_is(key, "StreamArray")) {
		value = CFRetain(d->streams);
	} else if (key_is(key, "Clock")) {
		value = CFRetain(CMClockGetHostTimeClock());
	} else if (key_is(key, "SupportedPropertiesDictionary")) {
		value = CFRetain(d->supported);
	} else if (key_is(key, "SupportedSynchronizedStreamsGroups")) {
		value = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
	} else if (key_is(key, "MultiCamConfiguration")) {
		pthread_mutex_lock(&d->lock);
		value = d->multicam_config != NULL ? CFRetain(d->multicam_config) : new_dict();
		pthread_mutex_unlock(&d->lock);
	} else if (key_is(key, "ClientIsActive")) {
		pthread_mutex_lock(&d->lock);
		bool act = d->client_is_active;
		pthread_mutex_unlock(&d->lock);
		value = CFRetain(act ? kCFBooleanTrue : kCFBooleanFalse);
	} else if (key_is(key, "MemoryPoolID")) {
		pthread_mutex_lock(&d->lock);
		int64_t mpid = d->memory_pool_id;
		pthread_mutex_unlock(&d->lock);
		value = number_i(mpid);
	} else {
		say_once("device: no answer for", key, NULL);
		return ERR_NOT_AVAILABLE;
	}
	*(CFTypeRef *)out = value;
	return 0;
}

static OSStatus
device_set_property(CMBaseObjectRef o, CFStringRef key, CFTypeRef value)
{
	struct device *d = derived_storage(o);

	if (key_is(key, "MultiCamConfiguration")) {
		pthread_mutex_lock(&d->lock);
		if (d->multicam_config != NULL) {
			CFRelease(d->multicam_config);
			d->multicam_config = NULL;
		}
		if (value != NULL && CFGetTypeID(value) == CFDictionaryGetTypeID()) {
			d->multicam_config = (CFDictionaryRef)CFRetain(value);
		}
		pthread_mutex_unlock(&d->lock);
		say_once("device: MultiCamConfiguration updated", key, value);
		return 0;
	}
	{
		char prop_buf[128];
		if (key != NULL && CFStringGetCString(key, prop_buf, sizeof(prop_buf), kCFStringEncodingUTF8) &&
		    cam_classify_device_state_prop(prop_buf) == CAM_PROP_DEVICE_STATE) {
			if (strcmp(prop_buf, "ClientIsActive") == 0) {
				bool act = cf_val_to_bool(value, false);
				pthread_mutex_lock(&d->lock);
				d->client_is_active = act;
				pthread_mutex_unlock(&d->lock);
			} else {
				int64_t mpid = 0;
				if (value != NULL && CFGetTypeID(value) == CFNumberGetTypeID()) {
					(void)CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type, &mpid);
				}
				pthread_mutex_lock(&d->lock);
				d->memory_pool_id = mpid;
				pthread_mutex_unlock(&d->lock);
			}
			return 0;
		}
	}
	say_once("device: set (not used)", key, value);
	return 0;
}

static unsigned requests, relinquishes;

static OSStatus
device_request_streams(CMBaseObjectRef o, CFArrayRef streams, CFDictionaryRef options)
{
	(void)o;
	unsigned r = __atomic_fetch_add(&requests, 1u, __ATOMIC_RELAXED);
	if (r < 3u) {
		say("device: streams asked for (%ld)%s", streams ? (long)CFArrayGetCount(streams) : 0L, options ? ", with options" : "");
		if (options != NULL) {
			say_once("device: the request's options", CFSTR("RequestStreams"), options);
		}
	}
	return 0;
}

static OSStatus
device_relinquish_streams(CMBaseObjectRef o, CFArrayRef streams, CFDictionaryRef options)
{
	(void)o;
	(void)options;
	unsigned r = __atomic_fetch_add(&relinquishes, 1u, __ATOMIC_RELAXED);
	if (r < 3u) {
		say("device: streams given back (%ld)", streams ? (long)CFArrayGetCount(streams) : 0L);
	} else if ((r + 1u) % 1000u == 0u) {
		say("device: streams given back %u times", r + 1u);
	}
	if (streams != NULL) {
		CFIndex n = CFArrayGetCount(streams);

		for (CFIndex i = 0; i < n; i++) {
			CMBaseObjectRef st = (CMBaseObjectRef)CFArrayGetValueAtIndex(streams, i);

			if (st != NULL) {
				(void)stream_stop(st);
			}
		}
	}
	return 0;
}

static OSStatus
device_invalidate(CMBaseObjectRef o)
{
	(void)o;
	return 0;
}

static void
device_finalize(CMBaseObjectRef o)
{
	struct device *d = derived_storage(o);

	if (d->multicam_config) {
		CFRelease(d->multicam_config);
		d->multicam_config = NULL;
	}
	pthread_mutex_destroy(&d->lock);
	if (d->streams) {
		CFRelease(d->streams);
	}
	if (d->supported) {
		CFRelease(d->supported);
	}
}

static CFStringRef
device_description(CMBaseObjectRef o)
{
	(void)o;
	return CFRetain(CFSTR("<RedwoodCaptureDevice>"));
}

static const struct base_class device_base = {
	1, sizeof(struct device), NULL, device_invalidate, device_finalize, device_description, device_copy_property, device_set_property,
	NULL, NULL, NULL
};
static const struct device_class device_derived = { 3, NULL, device_request_streams, device_relinquish_streams, NULL };
static const struct device_vtable device_vtable = { NULL, &device_base, &device_derived };

static int
camera_probe_on_fd(int fd, uint32_t sensor, struct redwood_camera_profile *profile)
{
	struct redwood_camera_info info;

	memset(profile, 0, sizeof(*profile));
	if (sensor > 3u) {
		errno = ENOTSUP;
		return -1;
	}
	if (fd < 0) {
		return camera_native_probe(sensor, profile);
	}
	if (camera_native_select_sensor(fd, sensor) != 0) {
		return -1;
	}
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, CAMIOC_G_INFO, &info) != 0) {
		return -1;
	}
	if (!camera_native_fill_profile(sensor, &info, profile)) {
		errno = ENOTSUP;
		return -1;
	}
	return 0;
}

static void
profile_to_probe_meta(const struct redwood_camera_profile *p, struct cam_probe_meta *m)
{
	memset(m, 0, sizeof(*m));
	if (p == NULL || !p->valid) {
		return;
	}
	m->valid      = p->valid;
	m->sensor     = p->sensor;
	m->width      = p->width;
	m->height     = p->height;
	m->stride     = p->stride;
	m->bayer      = p->bayer;
	m->black      = p->black;
	m->fps_milli  = p->fps_milli;
	m->info_flags = p->info_flags;
	m->chip_id    = p->chip_id;
}

static void
probe_meta_to_profile(const struct cam_probe_meta *m, struct redwood_camera_profile *p)
{
	memset(p, 0, sizeof(*p));
	if (m == NULL || !m->valid) {
		return;
	}
	p->valid      = m->valid;
	p->sensor     = m->sensor;
	p->width      = m->width;
	p->height     = m->height;
	p->stride     = m->stride;
	p->bayer      = m->bayer;
	p->black      = m->black;
	p->fps_milli  = m->fps_milli;
	p->info_flags = m->info_flags;
	p->chip_id    = m->chip_id;
}

/* The vendor's device create function (as H16ISPCaptureDeviceCreate is called). */
OSStatus redwood_camera_device_create(CFAllocatorRef allocator, CFDictionaryRef options, CMBaseObjectRef *out);

OSStatus
redwood_camera_device_create(CFAllocatorRef allocator, CFDictionaryRef options, CMBaseObjectRef *out)
{
	static dispatch_once_t find_once;
	static bool usable;
	CMBaseObjectRef device = NULL, stream[MAX_STREAMS] = { NULL };
	CFIndex nstreams = 0;
	struct device *d;

	(void)options;
	if (out != NULL) {
		*out = NULL;
	}
	dispatch_once(&find_once, ^{
		usable = find_functions();
	});
	if (!usable || out == NULL) {
		return ERR_UNSUPPORTED;
	}

	const size_t ncam = sizeof(cameras) / sizeof(cameras[0]);
	struct redwood_camera_profile profiles[MAX_STREAMS];
	bool probed_ok[MAX_STREAMS];
	bool need_cold[MAX_STREAMS];
	bool any_miss = false;
	bool any_cold = false;
	bool torch_avail = false;

	memset(profiles, 0, sizeof(profiles));
	memset(probed_ok, 0, sizeof(probed_ok));
	memset(need_cold, 0, sizeof(need_cold));

	pthread_mutex_lock(&g_probe_cache_lock);
	if (!g_probe_cache_inited) {
		cam_probe_cache_init(&g_probe_cache);
		g_probe_cache_inited = true;
	}
	torch_avail = g_probe_cache.torch_probed && g_probe_cache.torch_avail;
	for (size_t i = 0; i < ncam && i < MAX_STREAMS; i++) {
		struct cam_probe_meta meta;
		if (cam_probe_cache_lookup(&g_probe_cache, cameras[i].sensor, &meta)) {
			if (meta.valid) {
				probe_meta_to_profile(&meta, &profiles[i]);
				probed_ok[i] = true;
			}
		} else {
			need_cold[i] = true;
			any_miss = true;
		}
	}
	pthread_mutex_unlock(&g_probe_cache_lock);

	if (!torch_avail) {
		torch_avail = (access("/dev/redwood-torch", R_OK | W_OK) == 0);
		pthread_mutex_lock(&g_probe_cache_lock);
		g_probe_cache.torch_probed = true;
		g_probe_cache.torch_avail = torch_avail;
		pthread_mutex_unlock(&g_probe_cache_lock);
	}

	/* Cold probe batches all uncached sensors onto a single /dev/redwood-camera fd (1 open vs 3).
	 * Subsequent background 5s BWFigCaptureDeviceVendor wakeups do 0 kernel opens/ioctls. */
	if (any_miss) {
		int batch_fd = camera_native_open_fd();
		for (size_t i = 0; i < ncam && i < MAX_STREAMS; i++) {
			if (!need_cold[i]) {
				continue;
			}
			int rc = (batch_fd >= 0) ? camera_probe_on_fd(batch_fd, cameras[i].sensor, &profiles[i]) : -1;
			if (rc == 0) {
				probed_ok[i] = true;
				struct cam_probe_meta meta;
				profile_to_probe_meta(&profiles[i], &meta);
				pthread_mutex_lock(&g_probe_cache_lock);
				(void)cam_probe_cache_store(&g_probe_cache, cameras[i].sensor, &meta);
				pthread_mutex_unlock(&g_probe_cache_lock);
				any_cold = true;
			} else if (batch_fd >= 0) {
				/* Device opened cleanly but sensor not present: cache negative probe. */
				pthread_mutex_lock(&g_probe_cache_lock);
				(void)cam_probe_cache_store(&g_probe_cache, cameras[i].sensor, NULL);
				pthread_mutex_unlock(&g_probe_cache_lock);
				any_cold = true;
			}
		}
		if (batch_fd >= 0) {
			close(batch_fd);
		}
	}

	for (size_t i = 0; i < ncam && i < MAX_STREAMS; i++) {
		CFStringRef port = cameras[i].sensor == 1 ? port_back :
		    (cameras[i].sensor == 3 ? port_back_sw : port_front);

		if (port == NULL) {
			continue;
		}
		/* Stock DTS: both Rear Wide (camera-flash1) and Rear Ultra-Wide (camera-flash3) bind PM8550 flash LED.
		 * Wave 14: open /dev/redwood-torch lazily on first TorchLevel/flash use (0 fds held during idle probes). */
		bool torch_cap = torch_avail && (cameras[i].sensor == 1u || cameras[i].sensor == 3u);
		if (!probed_ok[i] && !torch_cap) {
			continue;
		}
		if (probed_ok[i] && need_cold[i]) {
			say("probe sensor %u (%s): %ux%u stride=%u bayer=%u fps=%.2f chip=%#04x flags=%#x torch=%d",
			    cameras[i].sensor, cameras[i].name, profiles[i].width, profiles[i].height,
			    profiles[i].stride, profiles[i].bayer, profiles[i].fps_milli / 1000.0,
			    profiles[i].chip_id, profiles[i].info_flags, torch_cap ? 1 : 0);
		}
		/* FigFlashlight requests the back port without stream control on iOS 26. */
		CMBaseObjectRef one = stream_create(allocator, &cameras[i], port,
		    probed_ok[i] ? &profiles[i] : NULL, torch_cap);
		if (one != NULL) {
			stream[nstreams++] = one;
		}
	}
	if (nstreams == 0) {
		return ERR_NOT_AVAILABLE;
	}
	if (derived_create(allocator, &device_vtable, device_class_id(), &device) != 0 || device == NULL) {
		for (CFIndex i = 0; i < nstreams; i++) {
			CFRelease(stream[i]);
		}
		say("the device cannot be made");
		return ERR_UNSUPPORTED;
	}
	d = derived_storage(device);
	memset(d, 0, sizeof(*d));
	pthread_mutex_init(&d->lock, NULL);
	d->streams = CFArrayCreate(NULL, (const void **)stream, nstreams, &kCFTypeArrayCallBacks);
	pthread_mutex_lock(&g_all_streams_lock);
	for (CFIndex i = 0; i < MAX_STREAMS; i++) {
		all_streams[i] = (i < nstreams) ? stream[i] : NULL;
	}
	pthread_mutex_unlock(&g_all_streams_lock);
	for (CFIndex i = 0; i < nstreams; i++) {
		CFRelease(stream[i]);
	}
	d->supported = device_supported_cached();
	*out = device;

	uint64_t suppressed = 0ULL, warm_hits = 0ULL;
	uint64_t now_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
	pthread_mutex_lock(&g_probe_cache_lock);
	enum cam_create_log_action log_act = cam_probe_cache_record_create(&g_probe_cache,
	    any_cold, now_ns, &suppressed);
	warm_hits = g_probe_cache.warm_hits;
	pthread_mutex_unlock(&g_probe_cache_lock);
	if (log_act == CAM_CREATE_LOG_FULL) {
		say("the device made: %ld streams", (long)nstreams);
	} else if (log_act == CAM_CREATE_LOG_WARM_SUMMARY) {
		say("the device reused cached metadata: %ld streams (warm=%llu, suppressed=%llu)",
		    (long)nstreams, (unsigned long long)warm_hits, (unsigned long long)suppressed);
	}
	return 0;
}
