/*
 * libredwood-torch26.dylib: iOS 26 (23G90) cameracaptured FigFlashlight bridge -> /dev/redwood-torch.
 *
 * Verified against iOS 26 (23G90) CMCapture.framework (0x1ae946000) disassembly:
 *   - com.apple.coremedia.flashlight is served by /usr/libexec/cameracaptured (_FigFlashlightServerStart).
 *   - FigFlashlight calls +[BWFigCaptureDeviceVendor sharedCaptureDeviceVendor] from 3 code regions:
 *       1) 0x1ae9849e0..0x1ae984c00 (flashlight_videoDeviceAvailabilityListener_block_invoke)
 *       2) 0x1ae986080..0x1ae986240 (flashlight_teardownDevice)
 *       3) 0x1aead3c00..0x1aead4650 (flashlight_IsAvailable / _NotifyForCurrentState / _setupDevice / _createDeviceAndStream)
 *   - Exact iOS 26 selectors invoked on BWFigCaptureDeviceVendor & BWFigCaptureStream:
 *       Vendor:
 *         - isActiveDefaultDeviceAvailableToFlashlight: (B@:@)
 *         - registerClientWithPID:clientDescription:clientPriority:canStealFromClientsWithSamePriority:
 *             deviceSharingWithOtherClientsAllowed:clientType:deviceAvailabilityChangedHandler: (i@:i@iBBi@)
 *         - copyDeviceForClient:informClientWhenDeviceAvailableAgain:error: (@@:iB^i)
 *         - copyStreamWithoutControlFromDevice:position:deviceType:error: (@@:@ii^i)
 *         - takeBackDevice:forClient:informClientWhenDeviceAvailableAgain:prefersDeviceInvalidatedImmediately: (v@:@iBB)
 *         - unregisterClient: (v@:i)
 *       Stream:
 *         - supportedProperties (@@:)
 *         - setProperty:value: (i@:@@)   [handles CFSTR("TorchLevel") float 0..1 -> uint32_t 0..1000]
 *         - getProperty:error: / getPropertyIfSupported:error: (@@:@^i)
 *
 * Also neutralizes +[BWCoreImageFilterRenderer prewarmPortraitFilterVersion:semanticStyleFilters:]
 * and removes Metal device from cameracaptured (unless mediamtl=1) so missing AppleCVAPhoto
 * cvadepth-iOS.metallib never crashes cameracaptured on startup.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <ptrauth.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static void
say(const char *format, ...)
{
	char line[256];
	va_list ap;
	int n;

	va_start(ap, format);
	n = vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (n > (int)sizeof(line) - 1) {
		n = (int)sizeof(line) - 1;
	}
	if (n > 0) {
		(void)write(2, line, (size_t)n);
	}
}

#define DYLD_INTERPOSE(_replacement, _replacee) \
	__attribute__((used)) static struct { const void *replacement; const void *replacee; } \
	_interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
		(const void *)(unsigned long)&_replacement, \
		(const void *)(unsigned long)&_replacee \
	};

extern bool _os_feature_enabled_impl(const char *domain, const char *feature);
extern id MTLCreateSystemDefaultDevice(void);
extern int FigCapturePreloadShaders(void);

static bool metal_left_alone;

static int
my_FigCapturePreloadShaders(void)
{
	if (!metal_left_alone) {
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
	if (!metal_left_alone) {
		return NULL;
	}
	return MTLCreateSystemDefaultDevice();
}
DYLD_INTERPOSE(my_MTLCreateSystemDefaultDevice, MTLCreateSystemDefaultDevice)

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

/* Unslid _FigFlashlightCreate in iOS 26 (23G90) CMCapture.framework */
#define FIG_FLASHLIGHT_CREATE_UNSLID 0x1aead35e4UL

static const struct { uintptr_t from, to; } flashlight_code[] = {
	{ 0x1ae9849e0UL, 0x1ae984c00UL }, /* flashlight_videoDeviceAvailabilityListener_block_invoke */
	{ 0x1ae986080UL, 0x1ae986240UL }, /* flashlight_teardownDevice */
	{ 0x1aead3c00UL, 0x1aead4650UL }, /* flashlight_IsAvailable / _setupDevice / _createDeviceAndStream */
};

static int torch_fd = -1;
static uintptr_t cm_slide;
static bool cm_slide_known;
static Class vendor_class, device_class, stream_class;
static IMP original_shared_vendor;
static unsigned torch_said;

static void
resolve_cm_slide(void)
{
	if (cm_slide_known) {
		return;
	}
	void *sym = dlsym(RTLD_DEFAULT, "FigFlashlightCreate");
	if (sym != NULL) {
		uintptr_t addr = (uintptr_t)ptrauth_strip(sym, ptrauth_key_function_pointer);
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

/* +[BWFigCaptureDeviceVendor sharedCaptureDeviceVendor] */
static id
shared_vendor(id self, SEL selector)
{
	void *ra = ptrauth_strip(__builtin_return_address(0), ptrauth_key_return_address);
	id vendor = original_shared_vendor ? ((id (*)(id, SEL))original_shared_vendor)(self, selector) : NULL;
	static id ours;

	if (vendor != NULL) {
		return vendor;
	}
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

static void
noop_prewarm(__unused id self, __unused SEL selector, __unused int version, __unused BOOL styles)
{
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

static bool vendor_hooked, prewarm_hooked;

static void
image_added(__unused const struct mach_header *header, __unused intptr_t image_slide)
{
	resolve_cm_slide();

	if (!vendor_hooked) {
		Class cls = objc_getClass("BWFigCaptureDeviceVendor");
		if (cls != NULL) {
			Method m = class_getClassMethod(cls, sel_registerName("sharedCaptureDeviceVendor"));
			if (m != NULL) {
				original_shared_vendor = method_setImplementation(m, (IMP)shared_vendor);
				vendor_hooked = true;
				say("torch26: hooked +[BWFigCaptureDeviceVendor sharedCaptureDeviceVendor]\n");
			}
		}
	}
	if (!prewarm_hooked) {
		Class cls = objc_getClass("BWCoreImageFilterRenderer");
		if (cls != NULL) {
			Method m = class_getClassMethod(cls, sel_registerName("prewarmPortraitFilterVersion:semanticStyleFilters:"));
			if (m != NULL) {
				method_setImplementation(m, (IMP)noop_prewarm);
				prewarm_hooked = true;
				say("torch26: skipped +[BWCoreImageFilterRenderer prewarmPortraitFilterVersion:semanticStyleFilters:]\n");
			}
		}
	}
}

__attribute__((constructor))
static void
redwood_torch26_init(void)
{
	const char *name = getprogname();

	if (name == NULL || strcmp(name, "cameracaptured") != 0) {
		return;
	}
	metal_left_alone = boot_arg("mediamtl=1");
	torch_fd = open("/dev/redwood-torch", O_WRONLY);
	register_flashlight_classes();
	say("torch26: loaded in cameracaptured (pid %d, /dev/redwood-torch fd=%d)\n", getpid(), torch_fd);
	_dyld_register_func_for_add_image(image_added);
}
