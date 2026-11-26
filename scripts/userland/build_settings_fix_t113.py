#!/usr/bin/env python3
"""Build & ad-hoc sign libredwood26_settings.dylib (Preferences companion dylib for NX789J iOS 26 / 23G90).

Loaded ONLY into Preferences (/Applications/Preferences.app/Preferences) via XNU's multi-group
kern.exec_inject (/etc/inject.conf '; /redwood/lib/libredwood26_settings.dylib Preferences').
Leaves libredwood26.dylib (t96) and libredwood26_t112.dylib (SpringBoard) 100% untouched.

Implements four evidence-backed surgical protections verified against 23G90__iPhone18,1 DSC and
trial-112 live Preferences.app audit (prefs_audit_v2.json / prefs_audit_live.json):
  1. NSURL nil-path crash guard (fixes P0-2 General -> iPhone Storage SIGABRT at 1.08s):
     SafariCore (0x1bab11e34) passes nil from sandbox_container_path_for_pid() into
     +[NSURL fileURLWithPath:nil isDirectory:YES], raising NSInvalidArgumentException.
     Substitutes writable fallback dir ONLY when path == nil; non-nil paths pass through untouched.
  2. CarKit synchronous XPC short-circuit (fixes P1-1 Settings -> Notifications NON_RUNLOOP hang):
     CRPairedVehicleManager -syncFetchAllVehiclesWithCompletion: / -fetchAllVehiclesWithCompletion:
     and CRCarKitServiceClient -performSynchronousServiceBlock:errorHandler: (0x1cafaa7b4) block
     the main thread on hardware-less carkitd. Returns empty NSSet / NSCocoaErrorDomain 4099 in 0 ms.
  3. CoreData missing-NSXPCStore retry guard (fixes P1-2 Settings -> Screen Time usleep freeze):
     STAdminPersistenceController -init (0x1ba995824) loads an NSXPCStore backed by pruned
     com.apple.ScreenTimeAgent.persistence, trapping CoreData in a main-thread usleep retry loop.
     Probes the target Mach service live via bootstrap_look_up; ONLY if unreachable, fails fast with
     NSCocoaErrorDomain 4099. Local SQLite/InMemory stores and live services pass through 100%.
  4. CoreBluetooth missing-bluetoothd fallback (dormant when /usr/sbin/bluetoothd is present):
     Only installed if access("/usr/sbin/bluetoothd", X_OK) != 0, preventing CBXpcConnection
     -_sendBarrier (0x1c38210e8) and -sendSyncMsg:args: (0x1c37c9368) deadlocks on mismatched images
     while never interfering with real bluetoothd in trial-113+.
"""
import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

BASE = Path("/root/hakios-nx789j")
IOS_SDK = BASE / "sdk/iPhoneOS.sdk"
DEFAULT_OUT_DYLIB = BASE / "tmp_test/libredwood26_settings.dylib"
MAX_ZLIB_BYTES = 10240
TARGET_ZLIB_BYTES = 8192

BUILD_ENV = os.environ.copy()
BUILD_ENV["PATH"] = (
    "/root/hakios-nx789j/host-bin:"
    "/opt/unixnu-linux/CommandLineTools/usr/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

SETTINGS_FIX_T113_C = r'''/*
 * libredwood26_settings.dylib -- Preferences-only companion hooks for NX789J iOS 26 (23G90__iPhone18,1)
 * Trial-113 Step 31:
 *   1. NSURL nil fileURLWithPath guard (fixes General -> Storage SIGABRT from SafariCore 0x1bab11e34)
 *   2. CarKit sync XPC short-circuit (fixes Notifications hang in CRCarKitServiceClient 0x1cafaa7b4)
 *   3. CoreData missing-NSXPCStore retry guard (fixes Screen Time usleep hang in STAdminPersistenceController 0x1ba995824)
 *   4. CoreBluetooth missing-bluetoothd fallback (strictly dormant whenever /usr/sbin/bluetoothd exists)
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define RW_SETTINGS_FALLBACK_DIR "/private/var/mobile/Library/Caches/com.apple.Preferences"
#define RW_SETTINGS_ST_SERVICE   "com.apple.ScreenTimeAgent.persistence"

/* ---- Pure decision helpers (shared verbatim with host ASan+UBSan unit tests) ---- */

static inline bool
rw_settings_is_target_process(const char *progname)
{
	return progname != NULL && strcmp(progname, "Preferences") == 0;
}

static inline const char *
rw_settings_url_path_or_fallback(const char *path)
{
	if (path == NULL) {
		return RW_SETTINGS_FALLBACK_DIR;
	}
	return path;
}

static inline bool
rw_settings_looks_like_mach_service(const char *s)
{
	if (s == NULL) {
		return false;
	}
	return strncmp(s, "com.apple.", 10) == 0 && s[10] != '\0';
}

static inline bool
rw_settings_is_xpc_store_type(const char *store_type)
{
	if (store_type == NULL) {
		return false;
	}
	return strstr(store_type, "XPC") != NULL || strstr(store_type, "xpc") != NULL;
}

static inline bool
rw_settings_is_screentime_service(const char *service_name)
{
	if (service_name == NULL) {
		return false;
	}
	return strncmp(service_name, "com.apple.ScreenTimeAgent", 25) == 0;
}

/*
 * Decide whether an NSPersistentStoreDescription should fail fast instead of entering
 * CoreData's main-thread NSXPCStore usleep retry loop.
 *   - Never blocks local SQLite / Binary / InMemory stores.
 *   - Never blocks if the target Mach service is currently reachable (service_is_up == true).
 *   - Blocks ONLY when the store is an NSXPCStore (or explicitly targets ScreenTimeAgent)
 *     AND the target Mach service is unreachable.
 */
static inline bool
rw_settings_xpc_store_should_block(
    const char *store_type,
    const char *service_name,
    const char *config_name,
    bool service_is_up,
    bool st_fallback_service_is_up)
{
	bool is_xpc = rw_settings_is_xpc_store_type(store_type);
	bool is_st = rw_settings_is_screentime_service(service_name);

	if (is_st) {
		return !service_is_up;
	}
	if (!is_xpc) {
		return false;
	}
	if (rw_settings_looks_like_mach_service(service_name)) {
		return !service_is_up;
	}
	if (config_name != NULL && strcmp(config_name, "Local") == 0) {
		return !st_fallback_service_is_up;
	}
	return false;
}

static inline bool
rw_settings_should_install_bt_fallback(bool bluetoothd_executable)
{
	return !bluetoothd_executable;
}

#ifndef RW_SETTINGS_HOST_TEST

#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static pthread_mutex_t g_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_active;
static volatile int g_hooked_nsurl;
static volatile int g_hooked_nsbundle;
static volatile int g_hooked_carkit_mgr;
static volatile int g_hooked_carkit_cli;
static volatile int g_hooked_coredata;
static volatile int g_hooked_cbxpc;
static volatile int g_dyld_async_pending;

static volatile int g_log_nsurl_cnt;
static volatile int g_log_carkit_cnt;
static volatile int g_log_st_cnt;
static volatile int g_log_bt_cnt;

static IMP g_orig_url_cls_with_dir;
static IMP g_orig_url_cls_no_dir;
static IMP g_orig_url_init_with_dir;
static IMP g_orig_url_init_no_dir;
static IMP g_orig_bundle_load_err;
static IMP g_orig_bundle_load;
static IMP g_orig_psc_add_store;

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));

static void
say(const char *format, ...)
{
	char line[384];
	va_list ap;
	int n, console;

	va_start(ap, format);
	n = vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n >= (int)sizeof(line)) {
		n = (int)sizeof(line) - 1;
	}
	(void)write(2, line, (size_t)n);
	console = open("/dev/console", O_WRONLY | O_NOCTTY);
	if (console >= 0) {
		(void)write(console, line, (size_t)n);
		(void)close(console);
	}
}

static int
rw_hook_inst(Class cls, const char *sel_name, IMP repl, IMP *orig)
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
rw_hook_cls(Class cls, const char *sel_name, IMP repl, IMP *orig)
{
	Method m = cls != Nil ? class_getClassMethod(cls, sel_registerName(sel_name)) : NULL;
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

static bool
rw_responds(id obj, SEL sel)
{
	if (obj == nil || sel == NULL) {
		return false;
	}
	return ((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, sel_registerName("respondsToSelector:"), sel) != NO;
}

static bool
rw_nsstring_to_cstr(id obj, char *buf, size_t cap)
{
	CFStringRef cfs;

	if (obj == nil || buf == NULL || cap == 0) {
		return false;
	}
	if (CFGetTypeID((CFTypeRef)obj) != CFStringGetTypeID()) {
		return false;
	}
	cfs = (CFStringRef)obj;
	return CFStringGetCString(cfs, buf, (CFIndex)cap, kCFStringEncodingUTF8) != false;
}

static id
rw_make_xpc_invalid_error(void)
{
	Class err_cls = objc_getClass("NSError");

	if (err_cls == Nil) {
		return nil;
	}
	return ((id (*)(id, SEL, id, long, id))objc_msgSend)(
	    (id)err_cls,
	    sel_registerName("errorWithDomain:code:userInfo:"),
	    (id)CFSTR("NSCocoaErrorDomain"),
	    4099L,
	    nil);
}

static id
rw_make_empty_set(void)
{
	Class set_cls = objc_getClass("NSSet");

	if (set_cls == Nil) {
		return nil;
	}
	return ((id (*)(id, SEL))objc_msgSend)((id)set_cls, sel_registerName("set"));
}

typedef kern_return_t (*rw_bootstrap_lookup_fn)(mach_port_t, const char *, mach_port_t *);

static bool
rw_mach_service_available(const char *svc_name)
{
	static rw_bootstrap_lookup_fn fn_lookup;
	static int resolved;
	mach_port_t bp = MACH_PORT_NULL;
	mach_port_t sp = MACH_PORT_NULL;
	kern_return_t kr;
	bool ok = false;

	if (svc_name == NULL || svc_name[0] == '\0') {
		return false;
	}
	if (!__atomic_load_n(&resolved, __ATOMIC_ACQUIRE)) {
		rw_bootstrap_lookup_fn p = (rw_bootstrap_lookup_fn)dlsym(RTLD_DEFAULT, "bootstrap_look_up");
		__atomic_store_n(&fn_lookup, p, __ATOMIC_RELEASE);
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

static void
rw_ensure_fallback_dir(void)
{
	(void)mkdir("/private/var/mobile/Library/Caches", 0755);
	(void)mkdir(RW_SETTINGS_FALLBACK_DIR, 0755);
}

/* ---- 1. NSURL nil-path guard (P0-2 Storage SIGABRT) ---- */

static id
rw_guard_nil_path(id path)
{
	if (path != nil) {
		return path;
	}
	rw_ensure_fallback_dir();
	if (__atomic_fetch_add(&g_log_nsurl_cnt, 1, __ATOMIC_RELAXED) < 3) {
		say("[redwood26-settings] guarded nil NSURL file path -> %s\n", RW_SETTINGS_FALLBACK_DIR);
	}
	return (id)CFSTR(RW_SETTINGS_FALLBACK_DIR);
}

static id
rw_nsurl_fileURLWithPath_isDirectory(id self, SEL _cmd, id path, BOOL is_dir)
{
	typedef id (*fn_t)(id, SEL, id, BOOL);
	id safe = rw_guard_nil_path(path);
	return ((fn_t)g_orig_url_cls_with_dir)(self, _cmd, safe, is_dir);
}

static id
rw_nsurl_fileURLWithPath(id self, SEL _cmd, id path)
{
	typedef id (*fn_t)(id, SEL, id);
	id safe = rw_guard_nil_path(path);
	return ((fn_t)g_orig_url_cls_no_dir)(self, _cmd, safe);
}

static id
rw_nsurl_initFileURLWithPath_isDirectory(id self, SEL _cmd, id path, BOOL is_dir)
{
	typedef id (*fn_t)(id, SEL, id, BOOL);
	id safe = rw_guard_nil_path(path);
	return ((fn_t)g_orig_url_init_with_dir)(self, _cmd, safe, is_dir);
}

static id
rw_nsurl_initFileURLWithPath(id self, SEL _cmd, id path)
{
	typedef id (*fn_t)(id, SEL, id);
	id safe = rw_guard_nil_path(path);
	return ((fn_t)g_orig_url_init_no_dir)(self, _cmd, safe);
}

/* ---- 2. CarKit synchronous XPC short-circuit (P1-1 Notifications hang) ---- */

static void
rw_carkit_fetch_vehicles_completion(id self, SEL _cmd, id completion)
{
	(void)self;
	(void)_cmd;
	if (__atomic_fetch_add(&g_log_carkit_cnt, 1, __ATOMIC_RELAXED) < 3) {
		say("[redwood26-settings] CarKit vehicle fetch -> immediate empty NSSet\n");
	}
	if (completion != nil) {
		void (^cb)(id, id) = (void (^)(id, id))completion;
		cb(rw_make_empty_set(), nil);
	}
}

static void
rw_carkit_perform_sync_block(id self, SEL _cmd, id service_block, id error_handler)
{
	(void)self;
	(void)_cmd;
	(void)service_block;
	if (__atomic_fetch_add(&g_log_carkit_cnt, 1, __ATOMIC_RELAXED) < 3) {
		say("[redwood26-settings] CRCarKitServiceClient sync XPC -> immediate fail-fast\n");
	}
	if (error_handler != nil) {
		void (^eh)(id) = (void (^)(id))error_handler;
		eh(rw_make_xpc_invalid_error());
	}
}

/* ---- 3. CoreData missing-NSXPCStore retry guard (P1-2 Screen Time hang) ---- */

static void
rw_extract_store_service_name(id desc, char *svc_buf, size_t svc_cap)
{
	SEL sel_opts = sel_registerName("options");
	id opts;
	id vals;
	unsigned long count, i;

	svc_buf[0] = '\0';
	if (desc == nil || !rw_responds(desc, sel_opts)) {
		return;
	}
	opts = ((id (*)(id, SEL))objc_msgSend)(desc, sel_opts);
	if (opts == nil || !rw_responds(opts, sel_registerName("allValues"))) {
		return;
	}
	vals = ((id (*)(id, SEL))objc_msgSend)(opts, sel_registerName("allValues"));
	if (vals == nil || !rw_responds(vals, sel_registerName("count"))) {
		return;
	}
	count = ((unsigned long (*)(id, SEL))objc_msgSend)(vals, sel_registerName("count"));
	for (i = 0; i < count && i < 64; i++) {
		id v = ((id (*)(id, SEL, unsigned long))objc_msgSend)(vals, sel_registerName("objectAtIndex:"), i);
		char tmp[160];
		if (!rw_nsstring_to_cstr(v, tmp, sizeof(tmp))) {
			continue;
		}
		if (rw_settings_is_screentime_service(tmp)) {
			strncpy(svc_buf, tmp, svc_cap - 1);
			svc_buf[svc_cap - 1] = '\0';
			return;
		}
		if (svc_buf[0] == '\0' && rw_settings_looks_like_mach_service(tmp)) {
			strncpy(svc_buf, tmp, svc_cap - 1);
			svc_buf[svc_cap - 1] = '\0';
		}
	}
}

static void
rw_psc_add_store_with_desc(id self, SEL _cmd, id desc, id completion)
{
	typedef void (*fn_t)(id, SEL, id, id);
	char type_buf[64];
	char svc_buf[160];
	char cfg_buf[64];
	bool svc_up = true;
	bool st_up = true;

	type_buf[0] = '\0';
	svc_buf[0] = '\0';
	cfg_buf[0] = '\0';

	if (desc != nil) {
		if (rw_responds(desc, sel_registerName("type"))) {
			id t = ((id (*)(id, SEL))objc_msgSend)(desc, sel_registerName("type"));
			(void)rw_nsstring_to_cstr(t, type_buf, sizeof(type_buf));
		}
		if (rw_responds(desc, sel_registerName("configuration"))) {
			id c = ((id (*)(id, SEL))objc_msgSend)(desc, sel_registerName("configuration"));
			(void)rw_nsstring_to_cstr(c, cfg_buf, sizeof(cfg_buf));
		}
		rw_extract_store_service_name(desc, svc_buf, sizeof(svc_buf));
		if (svc_buf[0] != '\0') {
			svc_up = rw_mach_service_available(svc_buf);
		} else if (rw_settings_is_xpc_store_type(type_buf) && strcmp(cfg_buf, "Local") == 0) {
			st_up = rw_mach_service_available(RW_SETTINGS_ST_SERVICE);
		}
	}

	if (rw_settings_xpc_store_should_block(
	        type_buf[0] ? type_buf : NULL,
	        svc_buf[0] ? svc_buf : NULL,
	        cfg_buf[0] ? cfg_buf : NULL,
	        svc_up,
	        st_up)) {
		if (__atomic_fetch_add(&g_log_st_cnt, 1, __ATOMIC_RELAXED) < 3) {
			say("[redwood26-settings] missing XPCStore svc=%s type=%s -> fail-fast (skip CoreData retry)\n",
			    svc_buf[0] ? svc_buf : RW_SETTINGS_ST_SERVICE,
			    type_buf[0] ? type_buf : "?");
		}
		if (completion != nil) {
			void (^cb)(id, id) = (void (^)(id, id))completion;
			cb(desc, rw_make_xpc_invalid_error());
		}
		return;
	}

	((fn_t)g_orig_psc_add_store)(self, _cmd, desc, completion);
}

/* ---- 4. CoreBluetooth missing-bluetoothd fallback (dormant when /usr/sbin/bluetoothd exists) ---- */

static id
rw_cbxpc_send_sync_msg(id self, SEL _cmd, uint16_t msg_id, id args)
{
	(void)self;
	(void)_cmd;
	(void)msg_id;
	(void)args;
	if (__atomic_fetch_add(&g_log_bt_cnt, 1, __ATOMIC_RELAXED) < 2) {
		say("[redwood26-settings] bluetoothd missing on disk -> CBXpcConnection sendSyncMsg fail-fast\n");
	}
	return nil;
}

static void
rw_cbxpc_send_barrier(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
}

/* ---- Lazy framework hook installation (safe across NSBundle load + dyld add_image) ---- */

static void
rw_settings_install_hooks(void)
{
	Class cls;

	if (!__atomic_load_n(&g_active, __ATOMIC_ACQUIRE)) {
		return;
	}
	pthread_mutex_lock(&g_hook_lock);

	if (!g_hooked_nsurl) {
		cls = objc_getClass("NSURL");
		if (cls != Nil) {
			int ok = 0;
			ok += rw_hook_cls(cls, "fileURLWithPath:isDirectory:", (IMP)rw_nsurl_fileURLWithPath_isDirectory, &g_orig_url_cls_with_dir);
			ok += rw_hook_cls(cls, "fileURLWithPath:", (IMP)rw_nsurl_fileURLWithPath, &g_orig_url_cls_no_dir);
			ok += rw_hook_inst(cls, "initFileURLWithPath:isDirectory:", (IMP)rw_nsurl_initFileURLWithPath_isDirectory, &g_orig_url_init_with_dir);
			ok += rw_hook_inst(cls, "initFileURLWithPath:", (IMP)rw_nsurl_initFileURLWithPath, &g_orig_url_init_no_dir);
			if (ok > 0) {
				g_hooked_nsurl = 1;
				say("[redwood26-settings] hooked NSURL nil-path guard (%d/4)\n", ok);
			}
		}
	}

	if (!g_hooked_carkit_mgr) {
		cls = objc_getClass("CRPairedVehicleManager");
		if (cls != Nil) {
			int ok = 0;
			ok += rw_hook_inst(cls, "syncFetchAllVehiclesWithCompletion:", (IMP)rw_carkit_fetch_vehicles_completion, NULL);
			ok += rw_hook_inst(cls, "fetchAllVehiclesWithCompletion:", (IMP)rw_carkit_fetch_vehicles_completion, NULL);
			if (ok > 0) {
				g_hooked_carkit_mgr = 1;
				say("[redwood26-settings] hooked CRPairedVehicleManager (%d/2)\n", ok);
			}
		}
	}

	if (!g_hooked_carkit_cli) {
		cls = objc_getClass("CRCarKitServiceClient");
		if (cls != Nil) {
			if (rw_hook_inst(cls, "performSynchronousServiceBlock:errorHandler:", (IMP)rw_carkit_perform_sync_block, NULL)) {
				g_hooked_carkit_cli = 1;
				say("[redwood26-settings] hooked CRCarKitServiceClient sync guard\n");
			}
		}
	}

	if (!g_hooked_coredata) {
		cls = objc_getClass("NSPersistentStoreCoordinator");
		if (cls != Nil) {
			if (rw_hook_inst(cls, "addPersistentStoreWithDescription:completionHandler:", (IMP)rw_psc_add_store_with_desc, &g_orig_psc_add_store)) {
				g_hooked_coredata = 1;
				say("[redwood26-settings] hooked NSPersistentStoreCoordinator XPCStore guard\n");
			}
		}
	}

	if (!g_hooked_cbxpc) {
		bool btd_present = (access("/usr/sbin/bluetoothd", X_OK) == 0);
		if (!rw_settings_should_install_bt_fallback(btd_present)) {
			g_hooked_cbxpc = 1;
		} else {
			cls = objc_getClass("CBXpcConnection");
			if (cls != Nil) {
				int ok = 0;
				ok += rw_hook_inst(cls, "sendSyncMsg:args:", (IMP)rw_cbxpc_send_sync_msg, NULL);
				ok += rw_hook_inst(cls, "_sendBarrier", (IMP)rw_cbxpc_send_barrier, NULL);
				if (ok > 0) {
					g_hooked_cbxpc = 1;
					say("[redwood26-settings] bluetoothd absent -> hooked CBXpcConnection fallback (%d/2)\n", ok);
				}
			}
		}
	}

	pthread_mutex_unlock(&g_hook_lock);
}

static BOOL
rw_nsbundle_load_err(id self, SEL _cmd, id *out_err)
{
	typedef BOOL (*fn_t)(id, SEL, id *);
	BOOL res = ((fn_t)g_orig_bundle_load_err)(self, _cmd, out_err);
	if (res) {
		rw_settings_install_hooks();
	}
	return res;
}

static BOOL
rw_nsbundle_load(id self, SEL _cmd)
{
	typedef BOOL (*fn_t)(id, SEL);
	BOOL res = ((fn_t)g_orig_bundle_load)(self, _cmd);
	if (res) {
		rw_settings_install_hooks();
	}
	return res;
}

static void
rw_on_dyld_image_added(const struct mach_header *mh, intptr_t vmaddr_slide)
{
	(void)mh;
	(void)vmaddr_slide;
	if (!__atomic_load_n(&g_active, __ATOMIC_ACQUIRE)) {
		return;
	}
	if (g_hooked_carkit_mgr && g_hooked_carkit_cli && g_hooked_coredata && g_hooked_cbxpc) {
		return;
	}
	if (__atomic_exchange_n(&g_dyld_async_pending, 1, __ATOMIC_ACQ_REL) == 0) {
		dispatch_async(dispatch_get_main_queue(), ^{
			__atomic_store_n(&g_dyld_async_pending, 0, __ATOMIC_RELEASE);
			rw_settings_install_hooks();
		});
	}
}

__attribute__((constructor))
static void
redwood26_settings_init(void)
{
	const char *name = getprogname();
	Class bcls;

	if (!rw_settings_is_target_process(name)) {
		return;
	}
	__atomic_store_n(&g_active, 1, __ATOMIC_RELEASE);
	rw_ensure_fallback_dir();
	say("[redwood26-settings] t113 companion loaded in Preferences\n");

	bcls = objc_getClass("NSBundle");
	if (bcls != Nil && !g_hooked_nsbundle) {
		int ok = 0;
		ok += rw_hook_inst(bcls, "loadAndReturnError:", (IMP)rw_nsbundle_load_err, &g_orig_bundle_load_err);
		ok += rw_hook_inst(bcls, "load", (IMP)rw_nsbundle_load, &g_orig_bundle_load);
		if (ok > 0) {
			g_hooked_nsbundle = 1;
		}
	}

	rw_settings_install_hooks();
	_dyld_register_func_for_add_image(rw_on_dyld_image_added);
}

#endif /* !RW_SETTINGS_HOST_TEST */
'''


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def zlib_size(p: Path) -> int:
    return len(zlib.compress(p.read_bytes(), 9))


def run(cmd, **kwargs):
    print("$", " ".join(str(x) for x in cmd))
    return subprocess.run(cmd, env=BUILD_ENV, check=True, **kwargs)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & sign libredwood26_settings.dylib (Preferences companion)")
    ap.add_argument("--out-dylib", type=Path, default=DEFAULT_OUT_DYLIB, help="Output dylib path")
    ap.add_argument("--emit-c", type=Path, default=None, help="Optional path to save generated C source")
    args = ap.parse_args()

    out_dylib: Path = args.out_dylib
    out_dylib.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="settings_fix_t113_") as td:
        src_c = Path(td) / "settings_fix_t113.c"
        src_c.write_text(SETTINGS_FIX_T113_C, encoding="utf-8", newline="\n")
        if args.emit_c is not None:
            args.emit_c.parent.mkdir(parents=True, exist_ok=True)
            args.emit_c.write_text(SETTINGS_FIX_T113_C, encoding="utf-8", newline="\n")

        run([
            "xnu-clang", "-arch", "arm64e",
            "-isysroot", str(IOS_SDK),
            "-miphoneos-version-min=17.0",
            "-Os", "-fblocks", "-dynamiclib",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_settings.dylib",
            "-framework", "CoreFoundation",
            "-lobjc",
            "-o", str(out_dylib),
            str(src_c),
        ])

    run(["codesign", "-f", "-s", "-", str(out_dylib)])
    run(["codesign", "-v", str(out_dylib)])
    os.chmod(out_dylib, 0o755)

    otool_l = subprocess.run(["otool", "-L", str(out_dylib)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout
    nm_u = subprocess.run(["nm", "-u", str(out_dylib)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout
    strings_out = subprocess.run(["strings", str(out_dylib)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout

    print("\n--- otool -L ---")
    print(otool_l.strip())
    print("\n--- nm -u ---")
    print(nm_u.strip())

    # Strict symbol, install_name & selector audits (verified against 23G90__iPhone18,1 DSC)
    assert "/redwood/lib/libredwood26_settings.dylib" in otool_l
    for tok in (
        "Preferences",
        "fileURLWithPath:isDirectory:",
        "initFileURLWithPath:isDirectory:",
        "CRPairedVehicleManager",
        "syncFetchAllVehiclesWithCompletion:",
        "CRCarKitServiceClient",
        "performSynchronousServiceBlock:errorHandler:",
        "NSPersistentStoreCoordinator",
        "addPersistentStoreWithDescription:completionHandler:",
        "com.apple.ScreenTimeAgent.persistence",
        "CBXpcConnection",
        "sendSyncMsg:args:",
        "_sendBarrier",
        "bootstrap_look_up",
        "/usr/sbin/bluetoothd",
    ):
        assert tok in strings_out, f"Missing expected token in dylib: {tok}"

    sz = out_dylib.stat().st_size
    zsz = zlib_size(out_dylib)
    sha = sha256_file(out_dylib)
    print(f"\nBUILT {out_dylib}: raw={sz} B, zlib={zsz} B (target < {TARGET_ZLIB_BYTES} B, hard cap < {MAX_ZLIB_BYTES} B), sha256={sha}")
    assert zsz < MAX_ZLIB_BYTES, f"Compressed dylib too large for vendor_boot budget: {zsz} B >= {MAX_ZLIB_BYTES} B"
    print("LIBREDWOOD26_SETTINGS_T113_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
