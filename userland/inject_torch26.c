/*
 * libredwood-torch26.dylib: iOS 26 (23G90 / V53 / iPhone18,1) cameracaptured & deferredmediad bridge
 * for NX789J (SM8750):
 *
 *   1. Camera (/dev/redwood-camera): supplies redwood_camera_device_create (camera_device.c) to
 *      BWFigCaptureDeviceVendor so AVFoundation / Camera.app discover the Back Wide OV50E40 camera,
 *      stream live NV12 preview frames, and capture still photos (HEIC via VCPHEVC software encoder
 *      or JPEG) with Path B1 CPU-only GNR passthrough (stillImageNoiseReductionAndFusionScheme=1).
 *   2. Flashlight (/dev/redwood-torch):
 *      - When /dev/redwood-camera is present: BWFigCaptureDeviceVendor serves the Back Camera stream
 *        whose ReadWrite "TorchLevel" property directly controls /dev/redwood-torch without powering
 *        on the camera sensor.
 *      - When /dev/redwood-camera is absent (e.g. cam=0): 100% preserves the verified 23G90
 *        RedwoodFlashlightVendor26 (6 iOS 26 selectors) + RedwoodFlashlightStream26 (4 selectors)
 *        fallback matched against FigFlashlight's exact 3 unslid code regions.
 *   3. Stability, Metal & compression alignment (Path B1):
 *      - Leaves Metal enabled inside cameracaptured by default (matching upstream iola1999@ed1b53d6,
 *        opt-out via boot-arg mediamtl=0) because 23G90 FigCapturePreviewSinkPipeline unconditionally
 *        requires +[FigMetalContext metalDevice] + newCommandQueue before connecting _previewOutput
 *        (returning 0 with an unwired pipeline when nil, which leaves [_previewOutput videoFormat]==nil
 *        and triggers NSInternalInconsistencyException in allocateOrReuseBufferPoolsFromSourceNode:).
 *      - Still skips FigCapturePreloadShaders() at cameracaptured startup (unless campreload=1) so
 *        idle boot and flashlight use zero GPU buffers/shaders.
 *      - Aligns CMCapture's 4 hardcoded V53 compression capability flags to 0 when CoreVideo has
 *        no compressed pixel format descriptions ('&xf2').
 *      - Registers Apple's software HEVC encoder (VCPHEVC.videocodec) with VideoToolbox for 'hvc1'.
 *      - Neutralizes VIS stabilization, mic-absent 'nope' errors, portrait shader prewarm, >1 still
 *        quality prioritization (no multi-frame SIS bracket), and BWGNRNode Metal dependency.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <IOSurface/IOSurfaceRef.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach_time.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <pthread.h>
#include <ptrauth.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#define STRIP_FN(p) ((uintptr_t)ptrauth_strip((void *)(p), ptrauth_key_function_pointer))
#define REDWOOD_LOG_CAP_BYTES (256u * 1024u)

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t g_log_bytes;
static int g_log_file_fd = -2; /* -2 uninitialized, -1 unavailable/unused, >=0 fallback file */

void redwood_media_log_line(const char *buf, size_t len);

void
redwood_media_log_line(const char *buf, size_t len)
{
	if (buf == NULL || len == 0) {
		return;
	}
	pthread_mutex_lock(&g_log_lock);
	if (g_log_bytes >= REDWOOD_LOG_CAP_BYTES) {
		pthread_mutex_unlock(&g_log_lock);
		return;
	}
	if (g_log_file_fd == -2) {
		struct stat st;
		const char *prog = getprogname();
		if (prog != NULL && strcmp(prog, "Camera") == 0) {
			const char *td = getenv("TMPDIR");
			if (td != NULL && td[0] != '\0') {
				char p[256];
				snprintf(p, sizeof(p), "%s/redwood_camui.log", td);
				g_log_file_fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
			} else {
				g_log_file_fd = -1;
			}
		} else if (fstat(2, &st) == 0 && S_ISREG(st.st_mode)) {
			/* launchd StandardErrorPath already points fd 2 at /tmp/cameracaptured.log */
			g_log_file_fd = -1;
		} else {
			g_log_file_fd = open("/tmp/cameracaptured.log", O_WRONLY | O_CREAT | O_APPEND, 0666);
		}
	}
	(void)write(2, buf, len);
	if (g_log_file_fd >= 0) {
		(void)write(g_log_file_fd, buf, len);
	}
	g_log_bytes += len;
	pthread_mutex_unlock(&g_log_lock);
}

static void
say(const char *format, ...)
{
	char line[320];
	va_list ap;
	int n;

	va_start(ap, format);
	n = vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (n > (int)sizeof(line) - 1) {
		n = (int)sizeof(line) - 1;
	}
	if (n > 0) {
		redwood_media_log_line(line, (size_t)n);
	}
}

#define DYLD_INTERPOSE(_replacement, _replacee) \
	__attribute__((used)) static struct { const void *replacement; const void *replacee; } \
	_interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
		(const void *)(unsigned long)&_replacement, \
		(const void *)(unsigned long)&_replacee \
	};

#include "inject_media_mg.inc"

#define REDWOOD_VCP_HEVC_CFG_PATH "/redwood/lib/vcp_hevc.cfg"

/*
 * VCPHEVC.videocodec reads com.apple.VideoProcessing preferences via CFStringGetCStringPtr(),
 * which returns NULL on arm64e NSTaggedPointerString (including XPC-deserialized short keys like
 * "config", "threading", "max-threads"). Interpose com.apple.VideoProcessing reads in-process
 * and return a single static compile-time CFSTR("config") -> CFSTR("/redwood/lib/vcp_hevc.cfg")
 * pair (both non-tagged, world-readable inside cameracaptured's sandbox -> 3.7x faster, ~31 fps).
 */
static CFDictionaryRef
redwood_vcp_prefs_dict(void)
{
	static CFDictionaryRef cached;
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

	pthread_mutex_lock(&lock);
	if (cached == NULL && access(REDWOOD_VCP_HEVC_CFG_PATH, R_OK) == 0) {
		const void *k = CFSTR("config");
		const void *v = CFSTR(REDWOOD_VCP_HEVC_CFG_PATH);

		cached = CFDictionaryCreate(kCFAllocatorDefault, &k, &v, 1,
		    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		say("redwood: media: VCPHEVC config active (%s)\n", REDWOOD_VCP_HEVC_CFG_PATH);
	}
	CFDictionaryRef out = cached != NULL ? (CFDictionaryRef)CFRetain(cached) : NULL;
	pthread_mutex_unlock(&lock);
	return out;
}

static bool
is_vcp_domain(CFStringRef applicationID)
{
	return applicationID != NULL && CFEqual(applicationID, CFSTR("com.apple.VideoProcessing"));
}

static CFDictionaryRef
redwood_CFPreferencesCopyMultiple(CFArrayRef keysToFetch, CFStringRef applicationID,
    CFStringRef userName, CFStringRef hostName)
{
	if (is_vcp_domain(applicationID)) {
		CFDictionaryRef d = redwood_vcp_prefs_dict();
		if (d != NULL) {
			return d;
		}
	}
	return CFPreferencesCopyMultiple(keysToFetch, applicationID, userName, hostName);
}

static CFArrayRef
redwood_CFPreferencesCopyKeyList(CFStringRef applicationID, CFStringRef userName, CFStringRef hostName)
{
	if (is_vcp_domain(applicationID)) {
		CFDictionaryRef d = redwood_vcp_prefs_dict();
		if (d != NULL) {
			const void *k = CFSTR("config");
			CFRelease(d);
			return CFArrayCreate(kCFAllocatorDefault, &k, 1, &kCFTypeArrayCallBacks);
		}
	}
	return CFPreferencesCopyKeyList(applicationID, userName, hostName);
}

static CFPropertyListRef
redwood_CFPreferencesCopyAppValue(CFStringRef key, CFStringRef applicationID)
{
	if (is_vcp_domain(applicationID) && key != NULL && CFEqual(key, CFSTR("config")) &&
	    access(REDWOOD_VCP_HEVC_CFG_PATH, R_OK) == 0) {
		return CFRetain(CFSTR(REDWOOD_VCP_HEVC_CFG_PATH));
	}
	return CFPreferencesCopyAppValue(key, applicationID);
}

static CFPropertyListRef
redwood_CFPreferencesCopyValue(CFStringRef key, CFStringRef applicationID,
    CFStringRef userName, CFStringRef hostName)
{
	if (is_vcp_domain(applicationID) && key != NULL && CFEqual(key, CFSTR("config")) &&
	    access(REDWOOD_VCP_HEVC_CFG_PATH, R_OK) == 0) {
		return CFRetain(CFSTR(REDWOOD_VCP_HEVC_CFG_PATH));
	}
	return CFPreferencesCopyValue(key, applicationID, userName, hostName);
}

DYLD_INTERPOSE(redwood_CFPreferencesCopyMultiple, CFPreferencesCopyMultiple)
DYLD_INTERPOSE(redwood_CFPreferencesCopyKeyList, CFPreferencesCopyKeyList)
DYLD_INTERPOSE(redwood_CFPreferencesCopyAppValue, CFPreferencesCopyAppValue)
DYLD_INTERPOSE(redwood_CFPreferencesCopyValue, CFPreferencesCopyValue)

extern bool _os_feature_enabled_impl(const char *domain, const char *feature);
extern id MTLCreateSystemDefaultDevice(void);
extern int FigCapturePreloadShaders(void);
extern OSStatus redwood_camera_device_create(CFAllocatorRef allocator, CFDictionaryRef options, void **out);
extern OSStatus VTSessionSetProperty(CFTypeRef session, CFStringRef propertyKey, CFTypeRef propertyValue);
extern OSStatus VTSessionSetProperties(CFTypeRef session, CFDictionaryRef propertyDictionary);
extern void nx789j_vt_register_decoders(void);
extern void nx789j_vt_register_encoders(void);

__attribute__((visibility("default")))
void
nx789j_register_iris_video_decoders(void)
{
	nx789j_vt_register_decoders();
}

__attribute__((visibility("default")))
void
nx789j_register_iris_video_encoders(void)
{
	nx789j_vt_register_encoders();
}

static bool metal_left_alone;
static bool preload_shaders_allowed;

static bool
in_cameracaptured(void)
{
	const char *name = getprogname();

	return name != NULL && strcmp(name, "cameracaptured") == 0;
}

/*
 * Camera input is already coerced to 8-bit SDR ('420v', sRGB/BT.709), yet V53 movie
 * settings still pass HEVC_Main10_AutoLevel to VideoToolbox. Downgrading Main10 -> Main
 * inside cameracaptured keeps SDR recordings 8-bit ('420v'), accelerating software
 * VCPHEVC encoding and cutting Photos playback/thumbnail IOSurface memory in half.
 */
static bool hdr10_video_enabled(void);

static bool
is_hevc_main10_value(CFTypeRef val)
{
	return val != NULL && CFGetTypeID(val) == CFStringGetTypeID() &&
	    CFStringHasPrefix((CFStringRef)val, CFSTR("HEVC_Main10"));
}

static OSStatus
redwood_VTSessionSetProperty(CFTypeRef session, CFStringRef propertyKey, CFTypeRef propertyValue)
{
	if (in_cameracaptured() && !hdr10_video_enabled() && propertyKey != NULL &&
	    CFEqual(propertyKey, CFSTR("ProfileLevel")) && is_hevc_main10_value(propertyValue)) {
		static unsigned log_cnt;
		if (log_cnt++ < 8) {
			say("redwood: media: coerced VT ProfileLevel HEVC_Main10 -> HEVC_Main_AutoLevel (8-bit SDR)\n");
		}
		propertyValue = CFSTR("HEVC_Main_AutoLevel");
	}
	return VTSessionSetProperty(session, propertyKey, propertyValue);
}

static OSStatus
redwood_VTSessionSetProperties(CFTypeRef session, CFDictionaryRef propertyDictionary)
{
	if (in_cameracaptured() && !hdr10_video_enabled() && propertyDictionary != NULL) {
		CFTypeRef pv = CFDictionaryGetValue(propertyDictionary, CFSTR("ProfileLevel"));
		if (is_hevc_main10_value(pv)) {
			CFMutableDictionaryRef m = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, propertyDictionary);
			if (m != NULL) {
				static unsigned log_cnt;
				if (log_cnt++ < 8) {
					say("redwood: media: coerced VT Properties ProfileLevel HEVC_Main10 -> HEVC_Main_AutoLevel (8-bit SDR)\n");
				}
				CFDictionarySetValue(m, CFSTR("ProfileLevel"), CFSTR("HEVC_Main_AutoLevel"));
				OSStatus st = VTSessionSetProperties(session, m);
				CFRelease(m);
				return st;
			}
		}
	}
	return VTSessionSetProperties(session, propertyDictionary);
}
DYLD_INTERPOSE(redwood_VTSessionSetProperty, VTSessionSetProperty)
DYLD_INTERPOSE(redwood_VTSessionSetProperties, VTSessionSetProperties)

static int
my_FigCapturePreloadShaders(void)
{
	if (!preload_shaders_allowed && in_cameracaptured()) {
		say("torch26: skipped FigCapturePreloadShaders()\n");
		return 0;
	}
	return FigCapturePreloadShaders();
}
DYLD_INTERPOSE(my_FigCapturePreloadShaders, FigCapturePreloadShaders)

static bool
my_os_feature_enabled_impl(const char *domain, const char *feature)
{
	if (domain != NULL && feature != NULL &&
	    strcmp(domain, "CameraCapture") == 0 && strcmp(feature, "cameracaptured") == 0) {
		return true;
	}
	return _os_feature_enabled_impl(domain, feature);
}
DYLD_INTERPOSE(my_os_feature_enabled_impl, _os_feature_enabled_impl)

static id
my_MTLCreateSystemDefaultDevice(void)
{
	if (!metal_left_alone && in_cameracaptured()) {
		return NULL;
	}
	return MTLCreateSystemDefaultDevice();
}
DYLD_INTERPOSE(my_MTLCreateSystemDefaultDevice, MTLCreateSystemDefaultDevice)

static void *
my_dlopen(const char *path, int mode)
{
	if (!metal_left_alone && in_cameracaptured() && path != NULL && strstr(path, "RedwoodMetal") != NULL) {
		static bool said;
		if (!said) {
			said = true;
			say("redwood: media: blocked dlopen(%s) in cameracaptured (Path B1; mediamtl=1 to allow)\n", path);
		}
		return NULL;
	}
	return dlopen(path, mode);
}
DYLD_INTERPOSE(my_dlopen, dlopen)

static bool
boot_arg(const char *needle)
{
	char args[1024] = { 0 };
	size_t len = sizeof(args) - 1;

	if (sysctlbyname("kern.bootargs", args, &len, NULL, 0) != 0) {
		return false;
	}
	return strstr(args, needle) != NULL;
}

/* ---- Flashlight fallback (exact verified 23G90 CMCapture.framework addresses & selectors) ---------- */

#define FIG_FLASHLIGHT_CREATE_UNSLID 0x1aead35e4UL

static const struct { uintptr_t from, to; } flashlight_code[] = {
	{ 0x1ae9849e0UL, 0x1ae984c00UL }, /* flashlight_videoDeviceAvailabilityListener_block_invoke */
	{ 0x1ae986080UL, 0x1ae986240UL }, /* flashlight_teardownDevice */
	{ 0x1aead3c00UL, 0x1aead4650UL }, /* flashlight_IsAvailable / _setupDevice / _createDeviceAndStream */
};

static int torch_fd = -1;
static bool camera_present;
static uintptr_t cm_slide;
static bool cm_slide_known;
static Class vendor_class, device_class, stream_class;
static IMP original_shared_vendor;
static IMP original_shared_vendor_with_func;
static unsigned torch_said;

static void
resolve_cm_slide(void)
{
	if (cm_slide_known) {
		return;
	}
	void *sym = dlsym(RTLD_DEFAULT, "FigFlashlightCreate");
	if (sym != NULL) {
		uintptr_t addr = STRIP_FN(sym);
		cm_slide = addr - FIG_FLASHLIGHT_CREATE_UNSLID;
		cm_slide_known = true;
		say("torch26: CMCapture slide=%#lx (FigFlashlightCreate=%#lx)\n",
		    (unsigned long)cm_slide, (unsigned long)addr);
	}
}

static void
flashlight_set(uint32_t level)
{
	if (torch_fd < 0) {
		torch_fd = open("/dev/redwood-torch", O_WRONLY);
	}
	if (torch_fd < 0) {
		return;
	}
	ssize_t written = write(torch_fd, &level, sizeof(level));
	if (written != (ssize_t)sizeof(level) || torch_said < 60) {
		torch_said++;
		say("torch26: flashlight level %u/1000%s\n", level,
		    written == (ssize_t)sizeof(level) ? "" : " (write FAILED)");
	}
}

/* +[BWFigCaptureDeviceVendor sharedCaptureDeviceVendorWithDefaultDeviceCreateFunction:] */
static id
shared_vendor_with_func(id self, SEL selector, void *func)
{
	if (!camera_present && access("/dev/redwood-camera", F_OK) == 0) {
		camera_present = true;
		say("redwood: media: camera device node appeared (/dev/redwood-camera)\n");
	}
	if (func == NULL && camera_present) {
		func = (void *)redwood_camera_device_create;
		say("redwood: media: supplying redwood_camera_device_create to sharedCaptureDeviceVendor\n");
	}
	return ((id (*)(id, SEL, void *))original_shared_vendor_with_func)(self, selector, func);
}

/* +[BWFigCaptureDeviceVendor sharedCaptureDeviceVendor] */
static id
shared_vendor(id self, SEL selector)
{
	void *ra = ptrauth_strip(__builtin_return_address(0), ptrauth_key_return_address);
	static id ours, camera_vendor;
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

	if (!camera_present && access("/dev/redwood-camera", F_OK) == 0) {
		camera_present = true;
		say("redwood: media: camera device node appeared (/dev/redwood-camera)\n");
	}
	if (camera_present && original_shared_vendor_with_func != NULL) {
		return shared_vendor_with_func(self,
		    sel_registerName("sharedCaptureDeviceVendorWithDefaultDeviceCreateFunction:"),
		    (void *)redwood_camera_device_create);
	}

	id vendor = original_shared_vendor ? ((id (*)(id, SEL))original_shared_vendor)(self, selector) : NULL;
	if (vendor != NULL) {
		return vendor;
	}
	if (camera_present) {
		pthread_mutex_lock(&lock);
		if (camera_vendor == NULL) {
			Class vcls = objc_getClass("BWFigCaptureDeviceVendor");
			id made = ((id (*)(Class, SEL))objc_msgSend)(vcls, sel_registerName("alloc"));

			if (class_getInstanceMethod(vcls, sel_registerName("initWithDeviceCreateFunction:")) != NULL) {
				camera_vendor = ((id (*)(id, SEL, void *))objc_msgSend)(made,
				    sel_registerName("initWithDeviceCreateFunction:"),
				    (void *)redwood_camera_device_create);
			} else if (class_getInstanceMethod(vcls,
			    sel_registerName("initWithDefaultDeviceCreateFunction:cmioExtensionDeviceCreateFunction:")) != NULL) {
				camera_vendor = ((id (*)(id, SEL, void *, void *))objc_msgSend)(made,
				    sel_registerName("initWithDefaultDeviceCreateFunction:cmioExtensionDeviceCreateFunction:"),
				    (void *)redwood_camera_device_create, NULL);
			}
			say("redwood: media: camera device vendor %s\n",
			    camera_vendor != NULL ? "created (camera_device.c)" : "FAILED");
		}
		pthread_mutex_unlock(&lock);
		return camera_vendor;
	}

	/* Camera absent: exact 23G90 FigFlashlight fallback */
	if (torch_fd < 0) {
		torch_fd = open("/dev/redwood-torch", O_WRONLY);
	}
	if (torch_fd < 0 || vendor_class == NULL) {
		return NULL;
	}
	resolve_cm_slide();
	if (!cm_slide_known) {
		return NULL;
	}
	uintptr_t caller = (uintptr_t)ra - cm_slide;
	for (size_t i = 0; i < sizeof(flashlight_code) / sizeof(flashlight_code[0]); i++) {
		if (caller >= flashlight_code[i].from && caller < flashlight_code[i].to) {
			if (ours == NULL) {
				ours = class_createInstance(vendor_class, 0);
				say("torch26: FigFlashlight caller %#lx -> returning RedwoodFlashlightVendor26\n",
				    (unsigned long)caller);
			}
			return ours;
		}
	}
	return NULL;
}

static BOOL
fl_is_avail(__unused id self, __unused SEL selector, id device)
{
	return device == NULL || object_getClass(device) == device_class;
}

static int
fl_register_client(__unused id self, __unused SEL selector, __unused int pid, __unused id desc,
    __unused int priority, __unused BOOL steal, __unused BOOL share, __unused int client_type, __unused id handler)
{
	return 1;
}

static void
fl_unregister_client(__unused id self, __unused SEL selector, __unused int client)
{
}

static id
fl_copy_device(__unused id self, __unused SEL selector, __unused int client, __unused BOOL inform, int *error)
{
	if (error != NULL) {
		*error = 0;
	}
	return class_createInstance(device_class, 0);
}

static id
fl_copy_stream_noctrl(__unused id self, __unused SEL selector, id device, __unused int position,
    __unused int dev_type, int *error)
{
	if (error != NULL) {
		*error = 0;
	}
	return (device != NULL && object_getClass(device) == device_class) ? class_createInstance(stream_class, 0) : NULL;
}

static void
fl_take_back(__unused id self, __unused SEL selector, __unused id device, __unused int client,
    __unused BOOL inform, __unused BOOL immediate)
{
	flashlight_set(0);
}

static id
fl_stream_props(__unused id self, __unused SEL selector)
{
	static CFDictionaryRef empty;

	if (empty == NULL) {
		empty = CFDictionaryCreate(NULL, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	}
	return (id)empty;
}

static id
fl_stream_get_prop(__unused id self, __unused SEL selector, __unused id key, int *error)
{
	if (error != NULL) {
		*error = 0;
	}
	return NULL;
}

static int
fl_stream_set_prop(__unused id self, __unused SEL selector, id key, id value)
{
	float level = 0.0f;

	if (key != NULL && CFEqual((CFTypeRef)key, CFSTR("TorchLevel"))) {
		if (value != NULL && CFGetTypeID((CFTypeRef)value) == CFNumberGetTypeID()) {
			CFNumberGetValue((CFNumberRef)value, kCFNumberFloatType, &level);
		}
		if (level < 0.0f) {
			level = 0.0f;
		} else if (level > 1.0f) {
			level = 1.0f;
		}
		flashlight_set((uint32_t)(level * 1000.0f + 0.5f));
	}
	return 0;
}

/* ---- CMCapture pipeline hooks (FigPulseGenerator, Metal Path B1, VIS, audio, GNR, diagnostics) ----- */

/*
 * On 23G90 (V53), cameracaptured carries com.apple.private.master-sync-generator.user-access, so
 * +[FigPulseGenerator isSupported] returns YES and -[FigPulseGenerator init] calls AppleMSG
 * _MSGCreate(1, 0) -> MSGController::MSGController(), which throws an uncaught C++ exception
 * ("Failed to Instantiate MSGController") and aborts when AppleMSGKext is absent.
 */
static BOOL
pulse_gen_is_supported(__unused id self, __unused SEL selector)
{
	return NO;
}

static id
pulse_gen_shared_instance(__unused id self, __unused SEL selector)
{
	return nil;
}

static id
pulse_gen_init(id self, __unused SEL selector)
{
	if (self != nil) {
		((void (*)(id, SEL))objc_msgSend)(self, sel_registerName("release"));
	}
	return nil;
}

/*
 * Block RedwoodMetal.bundle before Metal.framework ever dlopens it inside cameracaptured (Path B1).
 * Because dyld add_image fires before libobjc registers classes from a dynamically loaded bundle,
 * intercepting NSBundle (+bundleWithPath:, -loadAndReturnError:, -principalClass) plus dlopen
 * stops RedwoodMetal / Turnip / metal2vulkan-room from loading at all (unless mediamtl=1).
 */
static IMP original_bundle_with_path;
static IMP original_bundle_load_err;
static IMP original_bundle_principal;

static bool
nsstr_has_redwood_metal(id obj)
{
	char buf[256];

	if (obj == nil || CFGetTypeID((CFTypeRef)obj) != CFStringGetTypeID()) {
		return false;
	}
	return CFStringGetCString((CFStringRef)obj, buf, sizeof(buf), kCFStringEncodingUTF8) &&
	    strstr(buf, "RedwoodMetal") != NULL;
}

static bool
bundle_is_redwood_metal(id bundle)
{
	if (bundle == nil) {
		return false;
	}
	id path = ((id (*)(id, SEL))objc_msgSend)(bundle, sel_registerName("bundlePath"));
	return nsstr_has_redwood_metal(path);
}

static id
hook_bundle_with_path(id self, SEL selector, id path)
{
	if (!metal_left_alone && in_cameracaptured() && nsstr_has_redwood_metal(path)) {
		static bool said;
		if (!said) {
			said = true;
			say("redwood: media: blocked +[NSBundle bundleWithPath:RedwoodMetal] in cameracaptured (Path B1)\n");
		}
		return nil;
	}
	return ((id (*)(id, SEL, id))original_bundle_with_path)(self, selector, path);
}

static BOOL
hook_bundle_load_err(id self, SEL selector, id *error)
{
	if (!metal_left_alone && in_cameracaptured() && bundle_is_redwood_metal(self)) {
		static bool said;
		if (!said) {
			said = true;
			say("redwood: media: blocked -[NSBundle loadAndReturnError:] for RedwoodMetal in cameracaptured (Path B1)\n");
		}
		if (error != NULL) {
			*error = nil;
		}
		return NO;
	}
	return ((BOOL (*)(id, SEL, id *))original_bundle_load_err)(self, selector, error);
}

static Class
hook_bundle_principal(id self, SEL selector)
{
	if (!metal_left_alone && in_cameracaptured() && bundle_is_redwood_metal(self)) {
		static bool said;
		if (!said) {
			said = true;
			say("redwood: media: blocked -[NSBundle principalClass] for RedwoodMetal in cameracaptured (Path B1)\n");
		}
		return Nil;
	}
	return ((Class (*)(id, SEL))original_bundle_principal)(self, selector);
}

static id
deny_metal_device_init(id self, __unused SEL selector, __unused uint32_t port)
{
	static bool said;

	if (!said) {
		said = true;
		say("redwood: media: suppressed NativeAdrenoMetalDevice in cameracaptured (Path B1; mediamtl=1 to allow)\n");
	}
	if (self != nil) {
		((void (*)(id, SEL))objc_msgSend)(self, sel_registerName("release"));
	}
	return nil;
}

static void
noop_prewarm(__unused id self, __unused SEL selector, __unused int version, __unused BOOL styles)
{
}

static int
video_stabilization_method(__unused id self, __unused SEL selector)
{
	return 0;
}

static int
video_stabilization_type(__unused id self, __unused SEL selector)
{
	return 0;
}

#define ERROR_NO_SUCH_THING 1852797029 /* 'nope' */

static IMP original_audio_source_start;

static BOOL
audio_source_start(id self, SEL selector, id *error)
{
	BOOL started = ((BOOL (*)(id, SEL, id *))original_audio_source_start)(self, selector, error);
	id made = error != NULL ? *error : NULL;
	static bool said;

	if (started || made == NULL || ((long (*)(id, SEL))objc_msgSend)(made, sel_registerName("code")) != ERROR_NO_SUCH_THING) {
		return started;
	}
	*error = NULL;
	if (!said) {
		said = true;
		say("redwood: media: no capture audio HAL ('nope'): continuing camera graph without mic\n");
	}
	return YES;
}

/*
 * Clamp FigAudioCaptureConnectionConfiguration audioCaptureMode away from Cinematic (>=2),
 * which requests 6-channel Spatial Audio Mix + E5RT/ANE AudioRemixSessionManager.
 * Mode 1 (Stereo) / 0 (Mono) records clean synced AAC from RedwoodAudio's 4-ch Codec input.
 */
static IMP original_audio_cfg_set_mode;
static IMP original_audio_cfg_get_mode;

static void
audio_cfg_set_mode(id self, SEL selector, int mode)
{
	static unsigned log_cnt;

	if (mode >= 2) {
		if (log_cnt < 8) {
			log_cnt++;
			say("redwood: media: clamping audioCaptureMode %d -> 1 (Stereo; no ANE Cinematic Audio Mix)\n", mode);
		}
		mode = 1;
	}
	((void (*)(id, SEL, int))original_audio_cfg_set_mode)(self, selector, mode);
}

static int
audio_cfg_get_mode(id self, SEL selector)
{
	int mode = ((int (*)(id, SEL))original_audio_cfg_get_mode)(self, selector);

	return mode >= 2 ? 1 : mode;
}

static IMP original_quality_prioritization;

static int
quality_prioritization(id self, SEL selector)
{
	int asked = ((int (*)(id, SEL))original_quality_prioritization)(self, selector);
	static bool said;

	if (asked > 1 && !said) {
		said = true;
		say("redwood: media: clamping still qualityPrioritization %d -> 1 (speed / single-frame)\n", asked);
	}
	return asked > 1 ? 1 : asked;
}

/*
 * Path B1: legacy FigSampleBufferProcessor nodes (BWGNRNode, BWHDRNode, BWSISNode) rely on
 * GNR/HDR/SIS VideoProcessors bundles absent on 23G90 (V53). BWHDRNode::_setupSampleBufferProcessor
 * (CMCapture+0x4fa420) dereferences CMBaseObjectGetVTable(NULL)->baseClass (SIGSEGV far=8) during
 * background deferredPrepare. Skip _setupSampleBufferProcessor by calling only BWNode's super
 * prepareForCurrentConfigurationToBecomeLive, and pass still buffers straight downstream.
 */
static void
sbp_node_prepare(id self, SEL selector)
{
	Class super_cls = self != nil ? class_getSuperclass(object_getClass(self)) : Nil;
	IMP super_imp = NULL;
	static unsigned log_cnt;

	while (super_cls != Nil) {
		Method m = class_getInstanceMethod(super_cls, selector);
		IMP cand = m != NULL ? method_getImplementation(m) : NULL;
		if (cand != NULL && cand != (IMP)sbp_node_prepare) {
			super_imp = cand;
			break;
		}
		super_cls = class_getSuperclass(super_cls);
	}
	if (log_cnt < 12) {
		log_cnt++;
		say("redwood: media: -[%s prepareForCurrentConfigurationToBecomeLive] super-only (Path B1)\n",
		    self != nil ? object_getClassName(self) : "nil");
	}
	if (super_imp != NULL) {
		((void (*)(id, SEL))super_imp)(self, selector);
	}
}

static void
sbp_node_render(id self, __unused SEL selector, void *sample_buffer, __unused id input)
{
	id output = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("output"));
	static unsigned log_cnt;

	if (log_cnt < 8) {
		log_cnt++;
		say("redwood: media: %s passthrough active (Path B1)\n",
		    self != nil ? object_getClassName(self) : "nil");
	}
	if (output != nil) {
		((void (*)(id, SEL, void *))objc_msgSend)(output, sel_registerName("emitSampleBuffer:"), sample_buffer);
	}
}

/*
 * On V53 (iPhone18,1), the front camera instantiates BWSmartFramingPerceptionSinkNode for
 * Center Stage ANE gaze/face framing. Without ANE/Espresso, BWInferenceScheduler leaves the
 * connection's BWInferenceSchedulerFramebuffer == nil, and performInferencesForConnection:...
 * then dereferences [NULL + 0xc] (failedJobStatus, SIGSEGV far=0xc at CMCapture+0x1aee3d2ec).
 * Neutralize the ANE sink node AND guard BWInferenceScheduler against any nil framebuffer.
 */
static void
smart_framing_sink_render(id self, __unused SEL selector, __unused void *sample_buffer, __unused id input)
{
	static bool said;

	if (!said) {
		said = true;
		say("redwood: media: %s render skipped (no ANE SmartFraming)\n",
		    self != nil ? object_getClassName(self) : "nil");
	}
}

static IMP original_inference_perform;

static int
inference_perform(id self, SEL selector, uint64_t conn_id,
    CMSampleBufferRef input_sb, CMSampleBufferRef attach_sb, id skip_types)
{
	if (self != nil) {
		Class cls = object_getClass(self);
		Ivar lock_iv = class_getInstanceVariable(cls, "_connectionsLock");
		Ivar map_iv = class_getInstanceVariable(cls, "_connectionsByIdentifier");
		if (lock_iv != NULL && map_iv != NULL) {
			os_unfair_lock_t lock = (os_unfair_lock_t)((char *)(void *)self + ivar_getOffset(lock_iv));
			id map = *(id *)((char *)(void *)self + ivar_getOffset(map_iv));
			id fb = nil;

			os_unfair_lock_lock(lock);
			if (map != nil) {
				id conn = ((id (*)(id, SEL, id))objc_msgSend)(map,
				    sel_registerName("objectForKey:"), (id)(uintptr_t)conn_id);
				if (conn != nil) {
					fb = ((id (*)(id, SEL))objc_msgSend)(conn, sel_registerName("framebuffer"));
				}
			}
			os_unfair_lock_unlock(lock);

			if (fb == nil) {
				static unsigned skip_cnt;
				if (skip_cnt < 8) {
					skip_cnt++;
					say("redwood: media: skipping BWInferenceScheduler performInferences "
					    "(conn=%llu framebuffer=nil; avoids SIGSEGV far=0xc)\n",
					    (unsigned long long)conn_id);
				}
				return 0;
			}
		}
	}
	return ((int (*)(id, SEL, uint64_t, CMSampleBufferRef, CMSampleBufferRef, id))original_inference_perform)(
	    self, selector, conn_id, input_sb, attach_sb, skip_types);
}

static bool
is_node(id node, const char *name)
{
	return node != nil && strcmp(object_getClassName(node), name) == 0;
}

static void
time_photo_encoder(id output, CMSampleBufferRef sample_buffer)
{
	CVImageBufferRef image = CMSampleBufferGetImageBuffer(sample_buffer);
	CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sample_buffer);
	id node = ((id (*)(id, SEL))objc_msgSend)(output, sel_registerName("node"));
	static uint64_t began;
	static mach_timebase_info_data_t timebase;

	if (is_node(node, "BWPhotoEncoderNode")) {
		if (began != 0) {
			if (timebase.denom == 0) {
				mach_timebase_info(&timebase);
			}
			size_t blk_len = block != NULL ? CMBlockBufferGetDataLength(block) : 0;
			size_t w = image != NULL ? CVPixelBufferGetWidth(image) : 0;
			size_t h = image != NULL ? CVPixelBufferGetHeight(image) : 0;
			say("redwood: media: photo (%zux%zu, block=%zu B) encoded in %.0f ms\n",
			    w, h, blk_len,
			    (double)(mach_absolute_time() - began) * timebase.numer / timebase.denom / 1e6);
		}
		began = 0;
		return;
	}
	if (image == NULL || CVPixelBufferGetWidth(image) < 1000) {
		return;
	}
	id connection = ((id (*)(id, SEL))objc_msgSend)(output, sel_registerName("connection"));
	id input = connection != nil ? ((id (*)(id, SEL))objc_msgSend)(connection, sel_registerName("input")) : nil;
	if (input != nil && is_node(((id (*)(id, SEL))objc_msgSend)(input, sel_registerName("node")), "BWPhotoEncoderNode")) {
		began = mach_absolute_time();
	}
}

static IMP original_emit_sample_buffer;
static IMP original_emit_node_error;
static IMP original_ms_configure;
static IMP original_ms_allocate_pools;
static IMP original_ms_prepare;
static IMP original_ms_start;
static IMP original_graph_commit;
static IMP original_graph_start;

static BOOL
graph_commit(id self, SEL selector, int64_t config_id, id *error)
{
	BOOL ok = ((BOOL (*)(id, SEL, int64_t, id *))original_graph_commit)(self, selector, config_id, error);
	static unsigned log_cnt;
	if (!ok || log_cnt < 8) {
		log_cnt++;
		id err = (error != NULL) ? *error : nil;
		long code = 0;
		const char *desc = "nil";
		char buf[160] = "nil";
		if (err != nil) {
			code = ((long (*)(id, SEL))objc_msgSend)(err, sel_registerName("code"));
			CFStringRef d = CFCopyDescription((CFTypeRef)err);
			if (d != NULL) {
				if (CFStringGetCString(d, buf, sizeof(buf), kCFStringEncodingUTF8)) {
					desc = buf;
				}
				CFRelease(d);
			}
		}
		say("redwood: media: -[BWGraph commitConfigurationWithID:%lld error:] -> %d code=%ld err=%s\n",
		    (long long)config_id, (int)ok, code, desc);
	}
	return ok;
}

static BOOL
graph_start(id self, SEL selector, id *error)
{
	BOOL ok = ((BOOL (*)(id, SEL, id *))original_graph_start)(self, selector, error);
	static unsigned log_cnt;
	if (!ok || log_cnt < 16) {
		log_cnt++;
		id err = (error != NULL) ? *error : nil;
		long code = 0;
		const char *desc = "nil";
		char buf[160] = "nil";
		if (err != nil) {
			code = ((long (*)(id, SEL))objc_msgSend)(err, sel_registerName("code"));
			CFStringRef d = CFCopyDescription((CFTypeRef)err);
			if (d != NULL) {
				if (CFStringGetCString(d, buf, sizeof(buf), kCFStringEncodingUTF8)) {
					desc = buf;
				}
				CFRelease(d);
			}
		}
		say("redwood: media: -[BWGraph start:] -> %d code=%ld err=%s\n", (int)ok, code, desc);
	}
	return ok;
}

static int
ms_configure(id self, SEL selector, id *error)
{
	int err = ((int (*)(id, SEL, id *))original_ms_configure)(self, selector, error);
	say("redwood: media: -[BWMultiStreamCameraSourceNode configure:] -> %d\n", err);
	return err;
}

static int
pf_ch(uint32_t pf, unsigned shift)
{
	unsigned c = (pf >> shift) & 0xffu;
	return (c >= 0x20u && c <= 0x7eu) ? (int)c : '.';
}

static int
ms_allocate_pools(id self, SEL selector, id node)
{
	static unsigned log_cnt;
	if (log_cnt < 8 && self != nil) {
		log_cnt++;
		id pout = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("previewOutput"));
		id pconn = pout != nil ? ((id (*)(id, SEL))objc_msgSend)(pout, sel_registerName("connection")) : nil;
		id vfmt = pout != nil ? ((id (*)(id, SEL))objc_msgSend)(pout, sel_registerName("videoFormat")) : nil;
		uint32_t pf = vfmt != nil ? ((uint32_t (*)(id, SEL))objc_msgSend)(vfmt, sel_registerName("pixelFormat")) : 0;
		unsigned long pw = vfmt != nil ? ((unsigned long (*)(id, SEL))objc_msgSend)(vfmt, sel_registerName("width")) : 0;
		unsigned long ph = vfmt != nil ? ((unsigned long (*)(id, SEL))objc_msgSend)(vfmt, sel_registerName("height")) : 0;
		say("redwood: media: ms_allocate_pools previewOut=%p conn=%p fmt=0x%08x (%c%c%c%c %lux%lu)\n",
		    (void *)pout, (void *)pconn, pf,
		    pf_ch(pf, 24), pf_ch(pf, 16), pf_ch(pf, 8), pf_ch(pf, 0), pw, ph);
	}
	int err = ((int (*)(id, SEL, id))original_ms_allocate_pools)(self, selector, node);
	say("redwood: media: -[BWMultiStreamCameraSourceNode allocateOrReuseBufferPoolsFromSourceNode:] -> %d\n", err);
	return err;
}

static void
ms_prepare(id self, SEL selector)
{
	say("redwood: media: -[BWMultiStreamCameraSourceNode prepareForCurrentConfigurationToBecomeLive] begin\n");
	((void (*)(id, SEL))original_ms_prepare)(self, selector);
	say("redwood: media: -[BWMultiStreamCameraSourceNode prepareForCurrentConfigurationToBecomeLive] done\n");
}

static BOOL
ms_start(id self, SEL selector, id *error)
{
	BOOL ok = ((BOOL (*)(id, SEL, id *))original_ms_start)(self, selector, error);
	say("redwood: media: -[BWMultiStreamCameraSourceNode start:] -> %d\n", (int)ok);
	return ok;
}

static void
emit_sample_buffer(id self, SEL selector, CMSampleBufferRef sample_buffer)
{
	static bool said_null;
	static unsigned emit_trace_count;
	static unsigned preview_trace_count;

	if (sample_buffer == NULL) {
		if (!said_null) {
			said_null = true;
			say("redwood: media: dropping NULL sample buffer (silent audio source)\n");
		}
		return;
	}
	id node = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("node"));
	BOOL still = is_node(node, "BWStillImageCoordinatorNode") ||
	    is_node(node, "BWPhotonicEngineNode") || is_node(node, "BWPhotoEncoderNode");
	BOOL preview_src = NO;
	unsigned preview_seq = 0;
	if (is_node(node, "BWMultiStreamCameraSourceNode")) {
		preview_seq = ++preview_trace_count;
		preview_src = (preview_seq <= 3 || preview_seq == 15 || preview_seq == 45);
	}
	if ((still && emit_trace_count < 32) || preview_src) {
		unsigned seq = still ? ++emit_trace_count : preview_seq;
		CVImageBufferRef img = CMSampleBufferGetImageBuffer(sample_buffer);
		CMBlockBufferRef bb = CMSampleBufferGetDataBuffer(sample_buffer);
		unsigned surf = 0, lum = 0;
		int lum_ok = -1;
		IOSurfaceRef sf = img != NULL ? CVPixelBufferGetIOSurface(img) : NULL;

		if (sf != NULL) {
			surf = IOSurfaceGetID(sf);
		}
		if (img != NULL && CVPixelBufferLockBaseAddress(img, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
			size_t w = CVPixelBufferGetWidth(img), h = CVPixelBufferGetHeight(img);
			uint32_t fmt = CVPixelBufferGetPixelFormatType(img);
			const uint8_t *base = NULL;
			size_t stride = 0;

			if (fmt == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
			    fmt == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange) {
				base = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(img, 0);
				stride = CVPixelBufferGetBytesPerRowOfPlane(img, 0);
				if (base != NULL && w >= 16 && h >= 16 && stride >= w) {
					size_t sx = w / 16, sy = h / 16;
					for (unsigned i = 0; i < 64; i++) {
						size_t x = (w / 4) + (i % 8) * sx;
						size_t y = (h / 4) + (i / 8) * sy;
						lum += base[y * stride + x];
					}
					lum /= 64;
					lum_ok = 1;
				}
			}
			CVPixelBufferUnlockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
		}
		say("redwood: media: emit %s img=%zux%zu blk=%zu lum=%d:%u surf=%u seq=%u\n",
		    object_getClassName(node),
		    img != NULL ? CVPixelBufferGetWidth(img) : 0,
		    img != NULL ? CVPixelBufferGetHeight(img) : 0,
		    bb != NULL ? CMBlockBufferGetDataLength(bb) : 0,
		    lum_ok, lum, surf, seq);
	}
	time_photo_encoder(self, sample_buffer);
	((void (*)(id, SEL, CMSampleBufferRef))original_emit_sample_buffer)(self, selector, sample_buffer);
}

static void
emit_node_error(id self, SEL selector, id nodeError)
{
	static unsigned err_trace_count;

	if (err_trace_count < 32) {
		err_trace_count++;
		id node = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("node"));
		int code = 0;
		if (nodeError != nil &&
		    ((BOOL (*)(id, SEL, SEL))objc_msgSend)(nodeError, sel_registerName("respondsToSelector:"),
		        sel_registerName("errorCode"))) {
			code = ((int (*)(id, SEL))objc_msgSend)(nodeError, sel_registerName("errorCode"));
		}
		say("redwood: media: emitNodeError node=%s code=%d\n",
		    node != nil ? object_getClassName(node) : "nil", code);
	}
	if (original_emit_node_error != NULL) {
		((void (*)(id, SEL, id))original_emit_node_error)(self, selector, nodeError);
	}
}

/* Register SM8750 Iris VPU v3.5 hardware H.265/H.264 video encoders (userland/iris_vt_encoder.c). */
/* Encoder registration forwarded via libredwood-vt.dylib (nx789j_register_iris_video_encoders) */

/* Register Apple's software HEVC encoder in VCPHEVC.videocodec with VideoToolbox for HEIC still encoding. */
static void
register_hevc_encoder(void)
{
	void *codec = dlopen("/System/Library/VideoCodecs/VCPHEVC.videocodec", RTLD_NOW | RTLD_LOCAL);
	void *vt = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", RTLD_NOW | RTLD_GLOBAL);
	void *create = codec != NULL ? dlsym(codec, "HEVCVideoEncoder_CreateInstance") : NULL;
	int (*reg_fn)(uint32_t, CFDictionaryRef, void *) = vt != NULL ? dlsym(vt, "VTRegisterVideoEncoderWithInfo") : NULL;
	CFStringRef *id_key = vt != NULL ? dlsym(vt, "kVTVideoEncoderList_EncoderID") : NULL;
	CFStringRef *name_key = vt != NULL ? dlsym(vt, "kVTVideoEncoderList_EncoderName") : NULL;
	CFStringRef *hw_key = vt != NULL ? dlsym(vt, "kVTVideoEncoderList_IsHardwareAccelerated") : NULL;

	if (create == NULL || reg_fn == NULL || id_key == NULL || name_key == NULL || hw_key == NULL) {
		say("redwood: media: software HEVC encoder unavailable (%s)\n",
		    codec == NULL ? "no VCPHEVC.videocodec" :
		    create == NULL ? "no HEVCVideoEncoder_CreateInstance" : "no VTRegisterVideoEncoderWithInfo");
		return;
	}
	const void *keys[] = { *id_key, *name_key, *hw_key };
	const void *values[] = { CFSTR("com.apple.videotoolbox.videoencoder.hevc.vcp"),
		CFSTR("HEVC (VCPHEVC, software)"), kCFBooleanFalse };
	CFDictionaryRef info = CFDictionaryCreate(NULL, keys, values, 3,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	int status = reg_fn('hvc1', info, create);

	CFRelease(info);
	say("redwood: media: VCPHEVC software HEVC encoder registered for 'hvc1' (%d)\n", status);
}

/* Clear CMCapture's 4 hardcoded compression flags when CoreVideo has no compressed pixel formats ('&xf2'). */
static int
clear_cmcapture_compression_flag(const char *sym)
{
	typedef uint8_t (*cap_fn_t)(void);
	void *raw = dlsym(RTLD_DEFAULT, sym);
	if (raw == NULL) {
		return -1;
	}
	cap_fn_t fn = (cap_fn_t)raw;
	if (fn() == 0) {
		return 0;
	}
	uintptr_t pc = STRIP_FN(raw) + 0x10u;
	const uint32_t *insns = (const uint32_t *)pc;
	uint32_t i_adrp = insns[0];
	uint32_t i_ldrb = insns[1];
	uint32_t i_ret = insns[2];

	if ((i_adrp & 0x9f00001fu) != 0x90000008u ||
	    (i_ldrb & 0xffc003ffu) != 0x39400100u ||
	    i_ret != 0xd65f03c0u) {
		return -2;
	}
	int64_t imm21 = (int64_t)(((i_adrp >> 5) & 0x7ffffu) << 2 | ((i_adrp >> 29) & 0x3u));
	imm21 = (imm21 << 43) >> 43;
	uint32_t imm12 = (i_ldrb >> 10) & 0xfffu;
	uintptr_t addr = (pc & ~(uintptr_t)0xfffu) + (uintptr_t)((uint64_t)imm21 << 12) + imm12;
	*(volatile uint8_t *)addr = 0;
	return fn() == 0 ? 1 : -3;
}

static void
align_cmcapture_compression_caps(void)
{
	CFDictionaryRef d10 = CVPixelFormatDescriptionCreateWithPixelFormatType(
	    kCFAllocatorDefault, 0x26786632u /* '&xf2' */);
	if (d10 != NULL) {
		CFRelease(d10);
		return;
	}
	int r_univ = clear_cmcapture_compression_flag("FigCapturePlatformSupportsUniversalCompression");
	int r_lossy = clear_cmcapture_compression_flag("FigCapturePlatformSupportsUniversalLossyCompression");
	int r_h16 = clear_cmcapture_compression_flag("FigCapturePlatformSupportsHTPC16x8Compression");
	int r_h32 = clear_cmcapture_compression_flag("FigCapturePlatformSupportsHTPC32x4Compression");
	say("redwood: media: aligned CMCapture compression caps (univ=%d lossy=%d htpc16=%d htpc32=%d)\n",
	    r_univ, r_lossy, r_h16, r_h32);
}

struct method_spec {
	const char *selector;
	const char *types;
	IMP imp;
};

static Class
make_class(const char *name, const struct method_spec *methods, size_t count)
{
	Class cls = objc_allocateClassPair(objc_getClass("NSObject"), name, 0);

	for (size_t i = 0; i < count; i++) {
		class_addMethod(cls, sel_registerName(methods[i].selector), methods[i].imp, methods[i].types);
	}
	objc_registerClassPair(cls);
	return cls;
}

static void
register_flashlight_classes(void)
{
	static const struct method_spec vendor_methods[] = {
		{ "isActiveDefaultDeviceAvailableToFlashlight:", "B@:@", (IMP)fl_is_avail },
		{ "registerClientWithPID:clientDescription:clientPriority:canStealFromClientsWithSamePriority:"
		  "deviceSharingWithOtherClientsAllowed:clientType:deviceAvailabilityChangedHandler:",
		  "i@:i@iBBi@", (IMP)fl_register_client },
		{ "unregisterClient:", "v@:i", (IMP)fl_unregister_client },
		{ "copyDeviceForClient:informClientWhenDeviceAvailableAgain:error:", "@@:iB^i", (IMP)fl_copy_device },
		{ "copyStreamWithoutControlFromDevice:position:deviceType:error:", "@@:@ii^i", (IMP)fl_copy_stream_noctrl },
		{ "takeBackDevice:forClient:informClientWhenDeviceAvailableAgain:prefersDeviceInvalidatedImmediately:",
		  "v@:@iBB", (IMP)fl_take_back },
	};
	static const struct method_spec stream_methods[] = {
		{ "supportedProperties", "@@:", (IMP)fl_stream_props },
		{ "setProperty:value:", "i@:@@", (IMP)fl_stream_set_prop },
		{ "getProperty:error:", "@@:@^i", (IMP)fl_stream_get_prop },
		{ "getPropertyIfSupported:error:", "@@:@^i", (IMP)fl_stream_get_prop },
	};

	vendor_class = make_class("RedwoodFlashlightVendor26", vendor_methods, sizeof(vendor_methods) / sizeof(vendor_methods[0]));
	device_class = make_class("RedwoodFlashlightDevice26", NULL, 0);
	stream_class = make_class("RedwoodFlashlightStream26", stream_methods, sizeof(stream_methods) / sizeof(stream_methods[0]));
}

/*
 * Coerce 10-bit video formats ('x420'/'x422'/'xf20'/'p420'/'p422') and HDR color spaces
 * (>=2, HLG_BT2020/AppleLog) to 8-bit SDR ('420v', sRGB=0) on FigCaptureSourceConfiguration
 * inside cameracaptured before BWGraph builds nodes:
 *   - On 23G90 (V53 / iPhone18,1), Camera.app defaults Video/Slo-Mo to 10-bit HDR ('x420',
 *     ColorSpace=2). BWPreviewStitcherNode then picks packed 10-bit 'p420' and invokes
 *     VTRotationCeleste, which requires VideoToolbox.framework/default.metallib (2.4 MB, not
 *     packed in vendor_boot) and fails every frame with kVTPixelRotationNotSupportedErr (-12914).
 *   - Coercing here preserves all 67 AVCaptureDeviceFormats for Camera.app mode matching (so
 *     Video keeps native 16:9 1920x1080 single-scaler format 24 instead of falling back to
 *     Photo's 4032x3024 dual-scaler format), eliminates CPU 10-bit shift work, and routes
 *     clean 8-bit NV12 ('420v' -> '420f') through BWPreviewStitcherNode with zero errors.
 */
static IMP original_src_cfg_init_xpc;
static IMP original_src_cfg_set_req_fmt;
static IMP original_src_cfg_set_cs;

static bool
hdr10_video_enabled(void)
{
	const char *env = getenv("REDWOOD_HDR10_VIDEO");
	if (env != NULL && env[0] != '\0') {
		return atoi(env) != 0;
	}
	return access("/private/var/tmp/redwood_hdr10_video", F_OK) == 0;
}

static bool
is_ten_bit_pixel_format(uint32_t pf)
{
	return pf == 0x78343230u /* 'x420' */ ||
	    pf == 0x78343232u /* 'x422' */ ||
	    pf == 0x78663230u /* 'xf20' */ ||
	    pf == 0x70343230u /* 'p420' */ ||
	    pf == 0x70343232u /* 'p422' */;
}

static id
coerce_source_format_to_8bit(id fmt)
{
	if (fmt == nil) {
		return nil;
	}
	SEL fmt_sel = sel_registerName("format");
	SEL copy_sel = sel_registerName("copyWithNewPixelFormat:");
	if (!((BOOL (*)(id, SEL, SEL))objc_msgSend)(fmt, sel_registerName("respondsToSelector:"), fmt_sel) ||
	    !((BOOL (*)(id, SEL, SEL))objc_msgSend)(fmt, sel_registerName("respondsToSelector:"), copy_sel)) {
		return nil;
	}
	uint32_t pf = ((uint32_t (*)(id, SEL))objc_msgSend)(fmt, fmt_sel);
	if (!is_ten_bit_pixel_format(pf)) {
		return nil;
	}
	if (hdr10_video_enabled()) {
		/* Native 10-bit HDR10/HLG P010 ('x420'/'xf20') passes straight to Iris HEVC Main10;
		 * rewrite only packed 10-bit ('p420'/'p422') or 4:2:2 ('x422') -> planar 'x420' P010. */
		if (pf == 0x78343230u /* 'x420' */ || pf == 0x78663230u /* 'xf20' */) {
			return nil;
		}
		id fmt10 = ((id (*)(id, SEL, uint32_t))objc_msgSend)(fmt, copy_sel, 0x78343230u /* 'x420' */);
		if (fmt10 != nil) {
			static unsigned log10_cnt;
			if (log10_cnt < 16) {
				log10_cnt++;
				say("redwood: media: normalized 10-bit HDR format '%c%c%c%c' -> 'x420' (P010)\n",
				    pf_ch(pf, 24), pf_ch(pf, 16), pf_ch(pf, 8), pf_ch(pf, 0));
			}
		}
		return fmt10;
	}
	id fmt8 = ((id (*)(id, SEL, uint32_t))objc_msgSend)(fmt, copy_sel, 0x34323076u /* '420v' */);
	if (fmt8 != nil) {
		static unsigned log_cnt;
		if (log_cnt < 16) {
			log_cnt++;
			say("redwood: media: coerced 10-bit source format '%c%c%c%c' -> '420v' (8-bit SDR)\n",
			    pf_ch(pf, 24), pf_ch(pf, 16), pf_ch(pf, 8), pf_ch(pf, 0));
		}
	}
	return fmt8;
}

static id
src_cfg_init_xpc(id self, SEL selector, id xpc)
{
	id obj = ((id (*)(id, SEL, id))original_src_cfg_init_xpc)(self, selector, xpc);
	if (obj == nil) {
		return nil;
	}
	id req = ((id (*)(id, SEL))objc_msgSend)(obj, sel_registerName("requiredFormat"));
	id fmt8 = coerce_source_format_to_8bit(req);
	if (fmt8 != nil) {
		if (original_src_cfg_set_req_fmt != NULL) {
			((void (*)(id, SEL, id))original_src_cfg_set_req_fmt)(obj, sel_registerName("setRequiredFormat:"), fmt8);
		} else {
			((void (*)(id, SEL, id))objc_msgSend)(obj, sel_registerName("setRequiredFormat:"), fmt8);
		}
		CFRelease((CFTypeRef)fmt8);
	}
	int cs = ((int (*)(id, SEL))objc_msgSend)(obj, sel_registerName("colorSpace"));
	if (!hdr10_video_enabled() && (cs >= 2 || (fmt8 != nil && cs != 0))) {
		static unsigned cs_log;
		if (cs_log < 16) {
			cs_log++;
			say("redwood: media: clamped source colorSpace %d -> 0 (sRGB)\n", cs);
		}
		if (original_src_cfg_set_cs != NULL) {
			((void (*)(id, SEL, int))original_src_cfg_set_cs)(obj, sel_registerName("setColorSpace:"), 0);
		} else {
			((void (*)(id, SEL, int))objc_msgSend)(obj, sel_registerName("setColorSpace:"), 0);
		}
	}
	return obj;
}

static void
src_cfg_set_req_fmt(id self, SEL selector, id fmt)
{
	id fmt8 = coerce_source_format_to_8bit(fmt);
	if (fmt8 != nil) {
		((void (*)(id, SEL, id))original_src_cfg_set_req_fmt)(self, selector, fmt8);
		CFRelease((CFTypeRef)fmt8);
		return;
	}
	((void (*)(id, SEL, id))original_src_cfg_set_req_fmt)(self, selector, fmt);
}

static void
src_cfg_set_cs(id self, SEL selector, int cs)
{
	if (!hdr10_video_enabled() && cs >= 2) {
		cs = 0;
	}
	((void (*)(id, SEL, int))original_src_cfg_set_cs)(self, selector, cs);
}

/*
 * Stage B (trial-134): True 8-bit HEVC_Main fast recording inside cameracaptured.
 * DYLD_INTERPOSE(VTSessionSetProperty) does not intercept direct calls inside the iOS 26
 * dyld shared cache (CMCapture -> VideoToolbox). Sanitizing the ObjC videoSettings /
 * compressionSettings dictionaries before VTCompressionSessionCreate forces VCPHEVC onto
 * 8-bit HEVC_Main_AutoLevel + BT.709 SDR (profile_idc=1, bits=8), cutting encode time ~2.5x.
 * When REDWOOD_HDR10_VIDEO=1 is active, preserves HEVC_Main10 + BT.2020 HLG/PQ for Iris Main10.
 */
static CFMutableDictionaryRef
sanitize_hevc_dict(CFDictionaryRef src, bool *changed_out)
{
	if (hdr10_video_enabled()) {
		if (changed_out != NULL) {
			*changed_out = false;
		}
		return NULL;
	}
	if (src == NULL || CFGetTypeID(src) != CFDictionaryGetTypeID()) {
		return NULL;
	}
	CFIndex n = CFDictionaryGetCount(src);
	if (n <= 0) {
		return NULL;
	}
	const void **keys = calloc((size_t)n, sizeof(void *));
	const void **vals = calloc((size_t)n, sizeof(void *));
	if (keys == NULL || vals == NULL) {
		free(keys);
		free(vals);
		return NULL;
	}
	CFDictionaryGetKeysAndValues(src, keys, vals);
	CFMutableDictionaryRef mut = NULL;
	bool changed = false;

	for (CFIndex i = 0; i < n; i++) {
		CFTypeRef k = keys[i], v = vals[i];
		if (k == NULL || CFGetTypeID(k) != CFStringGetTypeID()) {
			continue;
		}
		CFStringRef ks = (CFStringRef)k;
		if (v != NULL && CFGetTypeID(v) == CFDictionaryGetTypeID()) {
			bool sub_changed = false;
			CFMutableDictionaryRef sub = sanitize_hevc_dict((CFDictionaryRef)v, &sub_changed);
			if (sub != NULL && sub_changed) {
				if (mut == NULL) {
					mut = CFDictionaryCreateMutableCopy(NULL, 0, src);
				}
				if (mut != NULL) {
					CFDictionarySetValue(mut, ks, sub);
					changed = true;
				}
				CFRelease(sub);
			} else if (sub != NULL) {
				CFRelease(sub);
			}
			continue;
		}
		if (CFEqual(ks, CFSTR("HDRMetadataInsertionMode")) ||
		    CFEqual(ks, CFSTR("PreserveDynamicHDRMetadata"))) {
			if (mut == NULL) {
				mut = CFDictionaryCreateMutableCopy(NULL, 0, src);
			}
			if (mut != NULL) {
				CFDictionaryRemoveValue(mut, ks);
				changed = true;
			}
			continue;
		}
		if (v == NULL || CFGetTypeID(v) != CFStringGetTypeID()) {
			continue;
		}
		CFStringRef vs = (CFStringRef)v;
		CFStringRef repl = NULL;
		if (CFEqual(ks, CFSTR("ProfileLevel")) && CFStringHasPrefix(vs, CFSTR("HEVC_Main10"))) {
			repl = CFSTR("HEVC_Main_AutoLevel");
		} else if ((CFEqual(ks, CFSTR("ColorPrimaries")) || CFEqual(ks, CFSTR("YCbCrMatrix"))) &&
		    CFEqual(vs, CFSTR("ITU_R_2020"))) {
			repl = CFSTR("ITU_R_709_2");
		} else if (CFEqual(ks, CFSTR("TransferFunction")) &&
		    (CFEqual(vs, CFSTR("ITU_R_2100_HLG")) || CFEqual(vs, CFSTR("SMPTE_ST_2084_PQ")))) {
			repl = CFSTR("ITU_R_709_2");
		}
		if (repl != NULL) {
			if (mut == NULL) {
				mut = CFDictionaryCreateMutableCopy(NULL, 0, src);
			}
			if (mut != NULL) {
				CFDictionarySetValue(mut, ks, repl);
				changed = true;
			}
		}
	}
	free(keys);
	free(vals);
	if (changed_out != NULL) {
		*changed_out = changed;
	}
	if (!changed && mut != NULL) {
		CFRelease(mut);
		return NULL;
	}
	return mut;
}

static IMP original_movie_set_vs;
static IMP original_movie_get_vs;
static IMP original_comp_prepare;

static void
movie_set_video_settings(id self, SEL selector, id vs)
{
	bool changed = false;
	CFMutableDictionaryRef clean = sanitize_hevc_dict((CFDictionaryRef)vs, &changed);

	if (clean != NULL && changed) {
		static unsigned log_cnt;
		if (log_cnt < 16) {
			log_cnt++;
			say("redwood: media: coerced MovieFileRecordingSettings setVideoSettings HEVC_Main10 -> HEVC_Main_AutoLevel (8-bit SDR)\n");
		}
		((void (*)(id, SEL, id))original_movie_set_vs)(self, selector, (id)clean);
		CFRelease(clean);
		return;
	}
	if (clean != NULL) {
		CFRelease(clean);
	}
	((void (*)(id, SEL, id))original_movie_set_vs)(self, selector, vs);
}

static id
movie_get_video_settings(id self, SEL selector)
{
	id vs = ((id (*)(id, SEL))original_movie_get_vs)(self, selector);
	if (vs == nil) {
		return nil;
	}
	bool changed = false;
	CFMutableDictionaryRef clean = sanitize_hevc_dict((CFDictionaryRef)vs, &changed);
	if (clean != NULL && changed) {
		static unsigned get_log;
		if (get_log < 16) {
			get_log++;
			say("redwood: media: coerced MovieFileRecordingSettings videoSettings HEVC_Main10 -> HEVC_Main_AutoLevel (8-bit SDR)\n");
		}
		if (original_movie_set_vs != NULL) {
			((void (*)(id, SEL, id))original_movie_set_vs)(self, sel_registerName("setVideoSettings:"), (id)clean);
		}
		CFRelease(clean);
		return ((id (*)(id, SEL))original_movie_get_vs)(self, selector);
	}
	if (clean != NULL) {
		CFRelease(clean);
	}
	return vs;
}

static void
comp_node_prepare(id self, SEL selector)
{
	Ivar iv = class_getInstanceVariable(object_getClass(self), "_compressionSettings");
	if (iv != NULL) {
		ptrdiff_t off = ivar_getOffset(iv);
		id *slot = (id *)((char *)self + off);
		id cur = *slot;
		if (cur != nil && CFGetTypeID((CFTypeRef)cur) == CFDictionaryGetTypeID()) {
			bool changed = false;
			CFMutableDictionaryRef clean = sanitize_hevc_dict((CFDictionaryRef)cur, &changed);
			if (clean != NULL && changed) {
				static unsigned c_log;
				if (c_log < 16) {
					c_log++;
					say("redwood: media: coerced BWVideoCompressorNode _compressionSettings HEVC_Main10 -> HEVC_Main_AutoLevel (8-bit SDR)\n");
				}
				CFDictionaryRef imm = CFDictionaryCreateCopy(NULL, clean);
				CFRelease(clean);
				if (imm != NULL) {
					*slot = (id)imm;
					CFRelease((CFTypeRef)cur);
				}
			} else if (clean != NULL) {
				CFRelease(clean);
			}
		}
	}
	if (original_comp_prepare != NULL) {
		((void (*)(id, SEL))original_comp_prepare)(self, selector);
	}
}

/*
 * Stage B (trial-134): Lightweight Camera.app (CameraUI) capability alignment.
 * Only active when loaded into Camera.app (via /redwood/etc/inject.conf):
 *   1. Keeps Back camera selected when switching into Cinematic mode (_backCinematicModeSupported=1)
 *      so Rear -> Cinematic never forces a jump to the Front camera.
 *   2. Advertises Back 4K60, 1080p120, 1080p240 & Slo-Mo backed by OV50E40 mode4/mode7.
 *   Note: Leave _HDR10BitVideoSupported untouched in CameraUI so Camera.app selects native 16:9
 *   1920x1080 single-scaler video formats (instead of falling back to the 12.2MP 4032x3024 unified
 *   Photo/Video graph); cameracaptured coerces pixel format ('x420'->'420v') and encoder settings
 *   (HEVC_Main10 -> HEVC_Main_AutoLevel 8-bit SDR) transparently.
 */
static IMP original_cam_caps;
static IMP original_portrait_for_pos;
static IMP original_supported_mode_dev;
static bool cam_ui_caps_done;

static bool
str_contains_ci(const char *hay, const char *needle)
{
	if (hay == NULL || needle == NULL || needle[0] == '\0') {
		return false;
	}
	for (const char *h = hay; *h != '\0'; h++) {
		const char *a = h, *b = needle;
		while (*a != '\0' && *b != '\0') {
			char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a + 32) : *a;
			char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b + 32) : *b;
			if (ca != cb) {
				break;
			}
			a++;
			b++;
		}
		if (*b == '\0') {
			return true;
		}
	}
	return false;
}

static bool
is_unsafe_portrait_ivar(const char *name)
{
	static const char *const deny[] = {
		"Dual", "Triple", "Quadra", "Telephoto", "SuperWide", "UltraWide",
		"LiDAR", "TrueDepth", "Pearl", "Stereo", "Spatial", "SmartFraming",
		"Macro", "Depth", "Zoom", "Split", "Matte", "AutoMacro",
	};
	for (size_t i = 0; i < sizeof(deny) / sizeof(deny[0]); i++) {
		if (str_contains_ci(name, deny[i])) {
			return true;
		}
	}
	return false;
}

static bool
cam_ret_true(__unused id self, __unused SEL _cmd)
{
	return true;
}

static bool
hook_portrait_for_pos(id self, SEL _cmd, long pos)
{
	if (pos == 0) {
		return true;
	}
	return original_portrait_for_pos != NULL ?
	    ((bool (*)(id, SEL, long))original_portrait_for_pos)(self, _cmd, pos) : false;
}

static bool
hook_supported_mode_dev(id self, SEL _cmd, long mode, long dev)
{
	if (mode == 6 && dev == 0) {
		return true;
	}
	return original_supported_mode_dev != NULL ?
	    ((bool (*)(id, SEL, long, long))original_supported_mode_dev)(self, _cmd, mode, dev) : false;
}

static void
set_bool_ivar(id obj, const char *ivar_name, bool value)
{
	Ivar iv = class_getInstanceVariable(object_getClass(obj), ivar_name);
	if (iv != NULL) {
		*(uint8_t *)((char *)obj + ivar_getOffset(iv)) = value ? 1u : 0u;
	}
}

static int
get_bool_ivar(id obj, const char *ivar_name)
{
	Ivar iv = class_getInstanceVariable(object_getClass(obj), ivar_name);
	return iv != NULL ? (int)(*(uint8_t *)((char *)obj + ivar_getOffset(iv))) : -1;
}

static id
hook_cam_capabilities(id cls, SEL selector)
{
	id caps = ((id (*)(id, SEL))original_cam_caps)(cls, selector);
	static bool patched;
	if (caps != nil && !patched) {
		patched = true;
		Class cap_cls = object_getClass(caps);
		int b_cin = get_bool_ivar(caps, "_backCinematicModeSupported");
		int f_cin = get_bool_ivar(caps, "_frontCinematicModeSupported");
		int b4k60 = get_bool_ivar(caps, "_back4k60VideoSupported");
		int b120 = get_bool_ivar(caps, "_back1080p120Supported");
		int b240 = get_bool_ivar(caps, "_back1080p240Supported");
		int b_port = get_bool_ivar(caps, "_backPortraitModeSupported");
		int f_port = get_bool_ivar(caps, "_frontPortraitModeSupported");
		int b_sc_port = get_bool_ivar(caps, "_backSingleCameraPortraitModeSupported");
		int f_sc_port = get_bool_ivar(caps, "_frontSingleCameraPortraitModeSupported");

		set_bool_ivar(caps, "_backCinematicModeSupported", true);
		set_bool_ivar(caps, "_back4k60VideoSupported", true);
		set_bool_ivar(caps, "_back1080p120Supported", true);
		set_bool_ivar(caps, "_back1080p240Supported", true);
		set_bool_ivar(caps, "_backSlomoSupported", true);
		set_bool_ivar(caps, "_backPortraitModeSupported", true);
		set_bool_ivar(caps, "_backSingleCameraPortraitModeSupported", true);
		set_bool_ivar(caps, "_portraitModeSupported", true);

		/* Mirror any safe Front single-camera Portrait capability ivars onto Back */
		unsigned int icnt = 0;
		Ivar *ivars = class_copyIvarList(cap_cls, &icnt);
		unsigned int mirrored = 0;
		if (ivars != NULL) {
			for (unsigned int i = 0; i < icnt; i++) {
				const char *nm = ivar_getName(ivars[i]);
				const char *tp = ivar_getTypeEncoding(ivars[i]);
				if (nm == NULL || tp == NULL || (tp[0] != 'B' && tp[0] != 'c')) {
					continue;
				}
				uint8_t val = *(uint8_t *)((char *)caps + ivar_getOffset(ivars[i]));
				if (str_contains_ci(nm, "portrait") || str_contains_ci(nm, "singlecamera")) {
					say("redwood: camera-ui: ivar %s=%u\n", nm, (unsigned)val);
				}
				if (val != 0 && strncmp(nm, "_front", 6) == 0 &&
				    str_contains_ci(nm, "portrait") && !is_unsafe_portrait_ivar(nm)) {
					char back_nm[128];
					int n = snprintf(back_nm, sizeof(back_nm), "_back%s", nm + 6);
					if (n > 0 && (size_t)n < sizeof(back_nm)) {
						Ivar biv = class_getInstanceVariable(cap_cls, back_nm);
						if (biv != NULL) {
							const char *btp = ivar_getTypeEncoding(biv);
							if (btp != NULL && (btp[0] == 'B' || btp[0] == 'c')) {
								uint8_t *bp = (uint8_t *)((char *)caps + ivar_getOffset(biv));
								if (*bp == 0) {
									*bp = 1u;
									mirrored++;
									say("redwood: camera-ui: mirrored %s=1 -> %s=1\n", nm, back_nm);
								}
							}
						}
					}
				}
			}
			free(ivars);
		}

		/* Method-level safeguards so Rear Portrait never falls back to Front */
		int m_bport = -1, m_fport = -1, m_pos0 = -1, m_pos1 = -1, m_m6b = -1, m_m6f = -1;
		SEL s_bport = sel_registerName("isBackPortraitModeSupported");
		Method mm_bport = class_getInstanceMethod(cap_cls, s_bport);
		if (mm_bport != NULL) {
			IMP imp = method_getImplementation(mm_bport);
			m_bport = ((bool (*)(id, SEL))imp)(caps, s_bport) ? 1 : 0;
			if (m_bport == 0) {
				method_setImplementation(mm_bport, (IMP)cam_ret_true);
				m_bport = 2;
			}
		}
		SEL s_bsc = sel_registerName("isBackSingleCameraPortraitModeSupported");
		Method mm_bsc = class_getInstanceMethod(cap_cls, s_bsc);
		if (mm_bsc != NULL) {
			IMP imp = method_getImplementation(mm_bsc);
			if (!((bool (*)(id, SEL))imp)(caps, s_bsc)) {
				method_setImplementation(mm_bsc, (IMP)cam_ret_true);
			}
		}
		SEL s_fport = sel_registerName("isFrontPortraitModeSupported");
		Method mm_fport = class_getInstanceMethod(cap_cls, s_fport);
		if (mm_fport != NULL) {
			IMP imp = method_getImplementation(mm_fport);
			m_fport = ((bool (*)(id, SEL))imp)(caps, s_fport) ? 1 : 0;
		}
		SEL s_pos = sel_registerName("isPortraitModeSupportedForDevicePosition:");
		Method mm_pos = class_getInstanceMethod(cap_cls, s_pos);
		if (mm_pos != NULL) {
			IMP imp = method_getImplementation(mm_pos);
			m_pos0 = ((bool (*)(id, SEL, long))imp)(caps, s_pos, 0) ? 1 : 0;
			m_pos1 = ((bool (*)(id, SEL, long))imp)(caps, s_pos, 1) ? 1 : 0;
			if (m_pos0 == 0 && m_pos1 == 1) {
				original_portrait_for_pos = imp;
				method_setImplementation(mm_pos, (IMP)hook_portrait_for_pos);
				m_pos0 = 2;
			}
		}
		SEL s_mdev = sel_registerName("isSupportedMode:withDevice:");
		Method mm_mdev = class_getInstanceMethod(cap_cls, s_mdev);
		if (mm_mdev != NULL) {
			IMP imp = method_getImplementation(mm_mdev);
			m_m6b = ((bool (*)(id, SEL, long, long))imp)(caps, s_mdev, 6, 0) ? 1 : 0;
			m_m6f = ((bool (*)(id, SEL, long, long))imp)(caps, s_mdev, 6, 1) ? 1 : 0;
			if (m_m6b == 0 && m_m6f == 1) {
				original_supported_mode_dev = imp;
				method_setImplementation(mm_mdev, (IMP)hook_supported_mode_dev);
				m_m6b = 2;
			}
		}

		say("redwood: camera-ui: CAMCaptureCapabilities patched (before: backCin=%d frontCin=%d 4k60=%d 120=%d 240=%d backPort=%d/%d frontPort=%d/%d mirrored=%u; methods: bPort=%d fPort=%d pos0/1=%d/%d m6=%d/%d)\n",
		    b_cin, f_cin, b4k60, b120, b240, b_port, b_sc_port, f_port, f_sc_port,
		    mirrored, m_bport, m_fport, m_pos0, m_pos1, m_m6b, m_m6f);
	}
	return caps;
}

static void
camera_ui_image_added(__unused const struct mach_header *header, __unused intptr_t slide)
{
	if (!cam_ui_caps_done) {
		Class cls = objc_getClass("CAMCaptureCapabilities");
		if (cls != NULL) {
			SEL sel = sel_registerName("capabilities");
			Method m = class_getClassMethod(cls, sel);
			if (m != NULL) {
				original_cam_caps = method_getImplementation(m);
				method_setImplementation(m, (IMP)hook_cam_capabilities);
				cam_ui_caps_done = true;
				say("redwood: camera-ui: hooked +[CAMCaptureCapabilities capabilities]\n");
			}
		}
	}
}

static struct replacement {
	const char *class_name;
	const char *selector;
	IMP replacement;
	IMP *original;
	bool instance;
	bool done;
} replacements[] = {
	{ "NSBundle", "bundleWithPath:",
	  (IMP)hook_bundle_with_path, &original_bundle_with_path, false, false },
	{ "NSBundle", "loadAndReturnError:",
	  (IMP)hook_bundle_load_err, &original_bundle_load_err, true, false },
	{ "NSBundle", "principalClass",
	  (IMP)hook_bundle_principal, &original_bundle_principal, true, false },
	{ "FigPulseGenerator", "isSupported",
	  (IMP)pulse_gen_is_supported, NULL, false, false },
	{ "FigPulseGenerator", "sharedInstance",
	  (IMP)pulse_gen_shared_instance, NULL, false, false },
	{ "FigPulseGenerator", "init",
	  (IMP)pulse_gen_init, NULL, true, false },
	{ "BWGraph", "commitConfigurationWithID:error:",
	  (IMP)graph_commit, &original_graph_commit, true, false },
	{ "BWGraph", "start:",
	  (IMP)graph_start, &original_graph_start, true, false },
	{ "BWCoreImageFilterRenderer", "prewarmPortraitFilterVersion:semanticStyleFilters:",
	  (IMP)noop_prewarm, NULL, false, false },
	{ "BWFigCaptureDeviceVendor", "sharedCaptureDeviceVendorWithDefaultDeviceCreateFunction:",
	  (IMP)shared_vendor_with_func, &original_shared_vendor_with_func, false, false },
	{ "BWFigCaptureDeviceVendor", "sharedCaptureDeviceVendor",
	  (IMP)shared_vendor, &original_shared_vendor, false, false },
	{ "BWAudioSourceNode", "start:",
	  (IMP)audio_source_start, &original_audio_source_start, true, false },
	{ "FigAudioCaptureConnectionConfiguration", "setAudioCaptureMode:",
	  (IMP)audio_cfg_set_mode, &original_audio_cfg_set_mode, true, false },
	{ "FigAudioCaptureConnectionConfiguration", "audioCaptureMode",
	  (IMP)audio_cfg_get_mode, &original_audio_cfg_get_mode, true, false },
	{ "BWAudioRemixAnalysisMetadataNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)sbp_node_prepare, NULL, true, false },
	{ "BWAudioRemixAnalysisMetadataNode", "renderSampleBuffer:forInput:",
	  (IMP)sbp_node_render, NULL, true, false },
	{ "FigVideoCaptureConnectionConfiguration", "videoStabilizationMethod",
	  (IMP)video_stabilization_method, NULL, true, false },
	{ "FigVideoCaptureConnectionConfiguration", "videoStabilizationType",
	  (IMP)video_stabilization_type, NULL, true, false },
	{ "FigCaptureStillImageSettings", "qualityPrioritization",
	  (IMP)quality_prioritization, &original_quality_prioritization, true, false },
	{ "BWGNRNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)sbp_node_prepare, NULL, true, false },
	{ "BWGNRNode", "renderSampleBuffer:forInput:",
	  (IMP)sbp_node_render, NULL, true, false },
	{ "BWHDRNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)sbp_node_prepare, NULL, true, false },
	{ "BWHDRNode", "renderSampleBuffer:forInput:",
	  (IMP)sbp_node_render, NULL, true, false },
	{ "BWSISNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)sbp_node_prepare, NULL, true, false },
	{ "BWSISNode", "renderSampleBuffer:forInput:",
	  (IMP)sbp_node_render, NULL, true, false },
	{ "BWSmartFramingPerceptionSinkNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)sbp_node_prepare, NULL, true, false },
	{ "BWSmartFramingPerceptionSinkNode", "renderSampleBuffer:forInput:",
	  (IMP)smart_framing_sink_render, NULL, true, false },
	{ "BWInferenceScheduler",
	  "performInferencesForConnection:usingInputSampleBuffer:attachingResultsToSampleBuffer:skippingInferencesWithTypes:",
	  (IMP)inference_perform, &original_inference_perform, true, false },
	{ "BWNodeOutput", "emitSampleBuffer:",
	  (IMP)emit_sample_buffer, &original_emit_sample_buffer, true, false },
	{ "BWNodeOutput", "emitNodeError:",
	  (IMP)emit_node_error, &original_emit_node_error, true, false },
	{ "BWMultiStreamCameraSourceNode", "configure:",
	  (IMP)ms_configure, &original_ms_configure, true, false },
	{ "BWMultiStreamCameraSourceNode", "allocateOrReuseBufferPoolsFromSourceNode:",
	  (IMP)ms_allocate_pools, &original_ms_allocate_pools, true, false },
	{ "BWMultiStreamCameraSourceNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)ms_prepare, &original_ms_prepare, true, false },
	{ "FigCaptureSourceConfiguration", "initWithXPCEncoding:",
	  (IMP)src_cfg_init_xpc, &original_src_cfg_init_xpc, true, false },
	{ "FigCaptureSourceConfiguration", "setRequiredFormat:",
	  (IMP)src_cfg_set_req_fmt, &original_src_cfg_set_req_fmt, true, false },
	{ "FigCaptureSourceConfiguration", "setColorSpace:",
	  (IMP)src_cfg_set_cs, &original_src_cfg_set_cs, true, false },
	{ "FigCaptureMovieFileRecordingSettings", "setVideoSettings:",
	  (IMP)movie_set_video_settings, &original_movie_set_vs, true, false },
	{ "FigCaptureMovieFileRecordingSettings", "videoSettings",
	  (IMP)movie_get_video_settings, &original_movie_get_vs, true, false },
	{ "BWVideoCompressorNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)comp_node_prepare, &original_comp_prepare, true, false },
	{ "BWMultiStreamCameraSourceNode", "start:",
	  (IMP)ms_start, &original_ms_start, true, false },
};

static bool metal_init_hooked;

static void
image_added(__unused const struct mach_header *header, __unused intptr_t image_slide)
{
	resolve_cm_slide();

	if (!metal_init_hooked && !metal_left_alone && in_cameracaptured()) {
		Class mcls = objc_getClass("NativeAdrenoMetalDevice");
		if (mcls != NULL) {
			Method m = class_getInstanceMethod(mcls, sel_registerName("initWithAcceleratorPort:"));
			if (m != NULL) {
				method_setImplementation(m, (IMP)deny_metal_device_init);
				metal_init_hooked = true;
				say("redwood: media: hooked -[NativeAdrenoMetalDevice initWithAcceleratorPort:] -> nil (Path B1)\n");
			}
		}
	}

	for (size_t i = 0; i < sizeof(replacements) / sizeof(replacements[0]); i++) {
		struct replacement *r = &replacements[i];
		if (r->done) {
			continue;
		}
		Class cls = objc_getClass(r->class_name);
		if (cls == NULL) {
			continue;
		}
		SEL sel = sel_registerName(r->selector);
		Class target_cls = r->instance ? cls : object_getClass((id)cls);
		Method m = r->instance ? class_getInstanceMethod(cls, sel) :
		    class_getClassMethod(cls, sel);
		IMP orig = m != NULL ? method_getImplementation(m) : NULL;
		if (orig == NULL) {
			continue;
		}
		r->done = true;
		if (r->original != NULL) {
			*r->original = orig;
		}
		/* Use class_addMethod first so hooking a subclass that inherits a method (e.g.
		 * BWAudioRemixAnalysisMetadataNode -> BWNode) never overwrites the superclass IMP. */
		if (!class_addMethod(target_cls, sel, r->replacement, method_getTypeEncoding(m))) {
			method_setImplementation(m, r->replacement);
		}
		say("redwood: media: hooked %c[%s %s]\n", r->instance ? '-' : '+', r->class_name, r->selector);
	}
}

#define REDWOOD_CAM_VOLATILE_STAMP_PATH "/private/var/mobile/Library/Preferences/.redwood_v53_cam_stamp"
#define REDWOOD_CAM_VOLATILE_STAMP_VAL  "t156-v53-front-fov1x-v2\n"

/*
 * Clear any stale com.apple.VideoProcessing short-string plist keys (VCPHEVC reads our static
 * non-tagged CFSTR("config") -> /redwood/lib/vcp_hevc.cfg via DYLD_INTERPOSE above), and disable
 * wirelessdisplay overhead in com.apple.coremedia.
 */
static void
apply_vcphevc_preferences(void)
{
	int32_t zero = 0;
	CFNumberRef z = CFNumberCreate(NULL, kCFNumberSInt32Type, &zero);

	if (z != NULL) {
		CFPreferencesSetAppValue(CFSTR("wirelessdisplay_max_count"), z, CFSTR("com.apple.coremedia"));
		CFRelease(z);
	}
	CFPreferencesAppSynchronize(CFSTR("com.apple.coremedia"));
}

/*
 * Only invalidate com.apple.cameracapture.volatile when our V53 resource stamp changes (or is
 * missing), avoiding a ~1.6 s CaptureSourceInfo repopulation stall on every cold Camera launch.
 */
static void
invalidate_volatile_camera_cache_if_needed(void)
{
	char cur[64] = { 0 };
	bool match = false;
	int fd = open(REDWOOD_CAM_VOLATILE_STAMP_PATH, O_RDONLY);

	if (fd >= 0) {
		ssize_t n = read(fd, cur, sizeof(cur) - 1);
		close(fd);
		if (n > 0 && strcmp(cur, REDWOOD_CAM_VOLATILE_STAMP_VAL) == 0) {
			match = true;
		}
	}
	if (match) {
		say("redwood: media: reusing cached com.apple.cameracapture.volatile (stamp matched)\n");
		return;
	}
	unlink("/private/var/mobile/Library/Preferences/com.apple.cameracapture.volatile.plist");
	unlink("/private/var/root/Library/Preferences/com.apple.cameracapture.volatile.plist");
	unlink("/private/var/preferences/com.apple.cameracapture.volatile.plist");
	CFPreferencesSetValue(CFSTR("CaptureSourceInfo"), NULL, CFSTR("com.apple.cameracapture.volatile"),
	    kCFPreferencesCurrentUser, kCFPreferencesCurrentHost);
	CFPreferencesSynchronize(CFSTR("com.apple.cameracapture.volatile"),
	    kCFPreferencesCurrentUser, kCFPreferencesCurrentHost);
	fd = open(REDWOOD_CAM_VOLATILE_STAMP_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0) {
		(void)write(fd, REDWOOD_CAM_VOLATILE_STAMP_VAL, strlen(REDWOOD_CAM_VOLATILE_STAMP_VAL));
		close(fd);
	}
	say("redwood: media: refreshed com.apple.cameracapture.volatile for %s", REDWOOD_CAM_VOLATILE_STAMP_VAL);
}

__attribute__((constructor))
static void
redwood_torch26_init(void)
{
	const char *name = getprogname();

	if (name != NULL && strcmp(name, "Camera") == 0) {
		_dyld_register_func_for_add_image(camera_ui_image_added);
		say("redwood: camera-ui: loaded in Camera (pid %d)\n", getpid());
		return;
	}
	if (name != NULL && strcmp(name, "com.apple.WebKit.GPU") == 0) {
		nx789j_register_iris_video_decoders();
		say("redwood: media: iris HW decoders registered in WebKit.GPU (pid %d)\n", getpid());
		return;
	}
	if (name == NULL || (strcmp(name, "cameracaptured") != 0 &&
	    strcmp(name, "mediaserverd") != 0 &&
	    strcmp(name, "deferredmediad") != 0 &&
	    strcmp(name, "videocodecd") != 0)) {
		return;
	}
	apply_vcphevc_preferences();
	if (strcmp(name, "videocodecd") == 0) {
		register_hevc_encoder();
		nx789j_register_iris_video_encoders();
		nx789j_register_iris_video_decoders();
		say("redwood: media: loaded in videocodecd (pid %d)\n", getpid());
		return;
	}
	if (strcmp(name, "deferredmediad") == 0) {
		register_hevc_encoder();
		nx789j_register_iris_video_encoders();
		nx789j_register_iris_video_decoders();
		(void)dlopen("/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture", RTLD_LAZY | RTLD_GLOBAL);
		align_cmcapture_compression_caps();
		say("redwood: media: loaded in deferredmediad (pid %d)\n", getpid());
		return;
	}

	metal_left_alone = !boot_arg("mediamtl=0");
	preload_shaders_allowed = boot_arg("campreload=1");
	torch_fd = open("/dev/redwood-torch", O_WRONLY);
	camera_present = access("/dev/redwood-camera", F_OK) == 0;
	register_flashlight_classes();
	_dyld_register_func_for_add_image(image_added);

	if (camera_present) {
		register_hevc_encoder();
		nx789j_register_iris_video_encoders();
	}
	nx789j_register_iris_video_decoders();
	if (strcmp(name, "cameracaptured") == 0) {
		invalidate_volatile_camera_cache_if_needed();
		const char *fn = getenv("REDWOOD_FIG_NOTES");
		bool want_notes = (fn != NULL && fn[0] != '\0' && strcmp(fn, "0") != 0) ||
		    access("/private/var/tmp/fig_notes", F_OK) == 0;
		CFPreferencesSetAppValue(CFSTR("fig_notes"), want_notes ? CFSTR("stderr") : NULL,
		    CFSTR("com.apple.coremedia"));
		CFPreferencesAppSynchronize(CFSTR("com.apple.coremedia"));
		(void)dlopen("/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture", RTLD_LAZY | RTLD_GLOBAL);
		align_cmcapture_compression_caps();
		front_cam_rotation_watch_start();
	}
	Dl_info dl_self = { 0 };
	(void)dladdr((const void *)STRIP_FN(&redwood_torch26_init), &dl_self);
	say("redwood: media: loaded in %s (pid %d, base=%p, camera=%d, torch_fd=%d, mediamtl=%d, preload=%d)\n",
	    name, getpid(), dl_self.dli_fbase, camera_present ? 1 : 0, torch_fd,
	    metal_left_alone ? 1 : 0, preload_shaders_allowed ? 1 : 0);
}
