// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * RedwoodCCFanSupport.m -- SpringBoard-only ControlCenterServices module loader hook
 * for NX789J iOS 26.6.2 (23G90).
 *
 * Links ONLY public frameworks (Foundation, CoreFoundation, libobjc, libSystem.B).
 * ZERO PrivateFrameworks link dependencies.
 *
 * Verified against 23G90 ControlCenterServices.framework disassembly:
 *   1. +[CCSModuleRepository _defaultModuleDirectories]
 *        Appends /var/jb/Library/ControlCenter/Bundles and /redwood/ControlCenter/Bundles
 *        (when present on disk) so native Control Center bundles live cleanly on writable/overlay
 *        storage without touching read-only /System/Library/ControlCenter/Bundles.
 *   2. +[CCSModuleRepository _defaultModuleIdentifierAllowedList]
 *        Adds "com.redwood.control-center.FanModule" to the repository allowlist so
 *        CCSModuleRepository marks the bundle loadable and ControlCenterUI automatically
 *        exposes it in the native iOS 26 Control Gallery (+ Add a Control).
 *   3. One-shot idempotent auto-placement (runs AT MOST ONCE per install, persisted via
 *        /var/mobile/Library/Preferences/com.redwood.ccfan.plist didAutoAddOnce=YES):
 *        Uses native CCSControlCenterOperationService + CCSIconElementRequest(intent=2
 *        AddIfElementDoesNotExistInControlCenter) so the fan button appears automatically
 *        after install/respring while respecting any future user removal/rearrangement.
 *        Zero persistent timers, zero background wakeups.
 */
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <fcntl.h>
#import <mach-o/dyld.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <stdarg.h>
#import <stdbool.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <unistd.h>

static NSString *const kRWFanModuleIdentifier = @"com.redwood.control-center.FanModule";
static NSString *const kRWFanPrefsPath = @"/var/mobile/Library/Preferences/com.redwood.ccfan.plist";
static const char *const kRWFanDisableSentinel = "/var/jb/.ccfan_disabled";

static const char *const kRWBundleSearchDirs[] = {
	"/var/jb/Library/ControlCenter/Bundles",
	"/redwood/ControlCenter/Bundles",
};

static const char *const kRWFanBundlePaths[] = {
	"/var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle",
	"/redwood/ControlCenter/Bundles/RedwoodFanModule.bundle",
};

static volatile int g_hooks_installed = 0;
static volatile int g_auto_add_scheduled = 0;

static NSArray<NSURL *> *(*orig_defaultModuleDirectories)(id, SEL) = NULL;
static NSSet<NSString *> *(*orig_defaultModuleIdentifierAllowedList)(id, SEL) = NULL;

static void rw_ccfan_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void
rw_ccfan_log(const char *fmt, ...)
{
	char buf[320];
	va_list ap;
	int n, fd;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n >= (int)sizeof(buf)) {
		n = (int)sizeof(buf) - 1;
	}
	fd = open("/dev/console", O_WRONLY | O_NOCTTY);
	if (fd >= 0) {
		(void)write(fd, buf, (size_t)n);
		close(fd);
	}
}

static bool
rw_ccfan_bundle_exists_on_disk(void)
{
	struct stat st;
	for (size_t i = 0; i < sizeof(kRWFanBundlePaths) / sizeof(kRWFanBundlePaths[0]); i++) {
		if (stat(kRWFanBundlePaths[i], &st) == 0 && S_ISDIR(st.st_mode)) {
			return true;
		}
	}
	return false;
}

static NSArray<NSURL *> *
hook_defaultModuleDirectories(id self, SEL _cmd)
{
	NSArray<NSURL *> *base = orig_defaultModuleDirectories != NULL
	    ? orig_defaultModuleDirectories(self, _cmd)
	    : @[];
	NSMutableArray<NSURL *> *out = [NSMutableArray arrayWithArray:base ?: @[]];

	for (size_t i = 0; i < sizeof(kRWBundleSearchDirs) / sizeof(kRWBundleSearchDirs[0]); i++) {
		struct stat st;
		if (stat(kRWBundleSearchDirs[i], &st) == 0 && S_ISDIR(st.st_mode)) {
			NSString *path = [NSString stringWithUTF8String:kRWBundleSearchDirs[i]];
			NSURL *url = [NSURL fileURLWithPath:path isDirectory:YES];
			if (url != nil && ![out containsObject:url]) {
				[out addObject:url];
			}
		}
	}
	return [out copy];
}

static NSSet<NSString *> *
hook_defaultModuleIdentifierAllowedList(id self, SEL _cmd)
{
	NSSet<NSString *> *base = orig_defaultModuleIdentifierAllowedList != NULL
	    ? orig_defaultModuleIdentifierAllowedList(self, _cmd)
	    : [NSSet set];
	if (base == nil) {
		base = [NSSet set];
	}
	if ([base containsObject:kRWFanModuleIdentifier]) {
		return base;
	}
	return [base setByAddingObject:kRWFanModuleIdentifier];
}

static void
rw_ccfan_mark_auto_added(void)
{
	NSMutableDictionary *dict = [NSMutableDictionary dictionaryWithContentsOfFile:kRWFanPrefsPath];
	if (![dict isKindOfClass:[NSMutableDictionary class]]) {
		dict = [NSMutableDictionary dictionary];
	}
	dict[@"didAutoAddOnce"] = @YES;
	[dict writeToFile:kRWFanPrefsPath atomically:YES];
}

static bool
rw_ccfan_already_auto_added(void)
{
	NSDictionary *dict = [NSDictionary dictionaryWithContentsOfFile:kRWFanPrefsPath];
	if ([dict isKindOfClass:[NSDictionary class]]) {
		id v = dict[@"didAutoAddOnce"];
		if ([v isKindOfClass:[NSNumber class]] && [v boolValue]) {
			return true;
		}
	}
	return false;
}

static void
rw_ccfan_try_auto_add(int attempt)
{
	if (attempt > 6 || rw_ccfan_already_auto_added() || !rw_ccfan_bundle_exists_on_disk()) {
		return;
	}

	Class repoCls = objc_getClass("CCSModuleRepository");
	Class opCls = objc_getClass("CCSControlCenterOperationService");
	Class reqCls = objc_getClass("CCSIconElementRequest");
	if (repoCls == Nil || opCls == Nil || reqCls == Nil) {
		if (attempt < 6) {
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 4LL * NSEC_PER_SEC),
			    dispatch_get_main_queue(), ^{
				    rw_ccfan_try_auto_add(attempt + 1);
			    });
		}
		return;
	}

	id repo = ((id (*)(Class, SEL))objc_msgSend)(repoCls, sel_registerName("sharedInstance"));
	NSSet *loadable = repo != nil
	    ? ((NSSet *(*)(id, SEL))objc_msgSend)(repo, sel_registerName("loadableModuleIdentifiers"))
	    : nil;
	id svc = ((id (*)(Class, SEL))objc_msgSend)(opCls, sel_registerName("sharedService"));
	id del = svc != nil ? ((id (*)(id, SEL))objc_msgSend)(svc, sel_registerName("delegate")) : nil;

	if (del == nil || loadable == nil || ![loadable containsObject:kRWFanModuleIdentifier]) {
		if (attempt < 6) {
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 4LL * NSEC_PER_SEC),
			    dispatch_get_main_queue(), ^{
				    rw_ccfan_try_auto_add(attempt + 1);
			    });
		} else {
			rw_ccfan_log("[cc-fan] auto-add skipped after %d attempts (del=%d loadable=%d)\n",
			    attempt, del != nil ? 1 : 0,
			    (loadable != nil && [loadable containsObject:kRWFanModuleIdentifier]) ? 1 : 0);
		}
		return;
	}

	SEL initSel = sel_registerName("initWithIntent:moduleIdentifier:containerBundleIdentifier:size:");
	id allocReq = ((id (*)(Class, SEL))objc_msgSend)(reqCls, sel_registerName("alloc"));
	if (allocReq == nil || !((BOOL (*)(id, SEL, SEL))objc_msgSend)(allocReq, sel_registerName("respondsToSelector:"), initSel)) {
		rw_ccfan_log("[cc-fan] CCSIconElementRequest init selector unavailable; user can add via Gallery\n");
		return;
	}
	/* intent=2 (AddIfElementDoesNotExistInControlCenter), size=0 (1x1 small default) */
	id req = ((id (*)(id, SEL, long long, id, id, unsigned long long))objc_msgSend)(
	    allocReq, initSel, 2LL, kRWFanModuleIdentifier, @"com.apple.springboard", 0ULL);
	if (req == nil) {
		return;
	}

	SEL handleSel = sel_registerName("handleIconElementRequest:completionHandler:");
	if (!((BOOL (*)(id, SEL, SEL))objc_msgSend)(svc, sel_registerName("respondsToSelector:"), handleSel)) {
		return;
	}
	/*
	 * Empirically verified in 23G90 ControlCenterUI sub_223ee42c4:
	 *   w1 = BOOL success (and w1, w20, #0x1)
	 *   x2 = NSError *error (bridged Swift Error or nil)
	 */
	((void (*)(id, SEL, id, void (^)(BOOL, NSError *)))objc_msgSend)(
	    svc,
	    handleSel,
	    req,
	    ^(BOOL success, NSError *error) {
		    NSString *errDesc = [error isKindOfClass:[NSError class]]
		        ? ([error localizedDescription] ?: @"?")
		        : nil;
		    long errCode = [error isKindOfClass:[NSError class]] ? (long)error.code : 0L;
		    dispatch_async(dispatch_get_main_queue(), ^{
			    rw_ccfan_mark_auto_added();
			    if (success && errDesc == nil) {
				    rw_ccfan_log("[cc-fan] auto-added %s to Control Center (1x1)\n",
				        [kRWFanModuleIdentifier UTF8String]);
			    } else if (errDesc != nil) {
				    rw_ccfan_log("[cc-fan] auto-add finished (ok=%d note=%s code=%ld)\n",
				        success ? 1 : 0, [errDesc UTF8String] ?: "?", errCode);
			    } else {
				    rw_ccfan_log("[cc-fan] auto-add finished (ok=%d already_present)\n",
				        success ? 1 : 0);
			    }
		    });
	    });
}

static void
rw_ccfan_install_hooks_if_ready(void)
{
	if (__atomic_load_n(&g_hooks_installed, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	Class repoCls = objc_getClass("CCSModuleRepository");
	if (repoCls == Nil) {
		return;
	}
	if (__atomic_exchange_n(&g_hooks_installed, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}

	int ok_dirs = 0;
	int ok_allow = 0;

	Method mDirs = class_getClassMethod(repoCls, sel_registerName("_defaultModuleDirectories"));
	if (mDirs != NULL) {
		orig_defaultModuleDirectories = (NSArray<NSURL *> *(*)(id, SEL))method_getImplementation(mDirs);
		method_setImplementation(mDirs, (IMP)hook_defaultModuleDirectories);
		ok_dirs = 1;
	}

	Method mAllow = class_getClassMethod(repoCls, sel_registerName("_defaultModuleIdentifierAllowedList"));
	if (mAllow != NULL) {
		orig_defaultModuleIdentifierAllowedList = (NSSet<NSString *> *(*)(id, SEL))method_getImplementation(mAllow);
		method_setImplementation(mAllow, (IMP)hook_defaultModuleIdentifierAllowedList);
		ok_allow = 1;
	}

	rw_ccfan_log("[cc-fan] CCSModuleRepository hooked in SpringBoard (dirs=%d allow=%d bundle=%d)\n",
	    ok_dirs, ok_allow, rw_ccfan_bundle_exists_on_disk() ? 1 : 0);

	if (ok_dirs && ok_allow && !rw_ccfan_already_auto_added() &&
	    __atomic_exchange_n(&g_auto_add_scheduled, 1, __ATOMIC_ACQ_REL) == 0) {
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 6LL * NSEC_PER_SEC),
		    dispatch_get_main_queue(), ^{
			    rw_ccfan_try_auto_add(1);
		    });
	}
}

static void
rw_ccfan_on_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	rw_ccfan_install_hooks_if_ready();
}

static void
rw_ccfan_write_sysctl_int(const char *name, int val)
{
	(void)sysctlbyname(name, NULL, NULL, &val, sizeof(val));
}

static int
rw_ccfan_read_sysctl_int(const char *name, int fallback)
{
	int val = fallback;
	size_t sz = sizeof(val);
	if (sysctlbyname(name, &val, &sz, NULL, 0) == 0 && sz == sizeof(val)) {
		return val;
	}
	return fallback;
}

/*
 * One-shot startup restore aligned with Stock Android 15 RedMagicOS (FanControllerImpl):
 *   - Persisted explicit OFF (activeMode == 0): enforces auto=0, duty=0 so user's hard-OFF
 *     stays OFF across reboots and resprings.
 *   - Persisted Quiet Auto (activeMode == 1): enforces auto=1, duty=0.
 *   - Unset or Smart Auto (activeMode == 2): kernel boots in auto=2; on respring restores auto=2
 *     only if not already running a manual duty.
 *   - Temporary manual constant speed (3/5/6): preserved across resprings (target_duty > 0),
 *     while a cold reboot (target_duty == 0) safely stays in Smart Auto (auto=2) matching stock
 *     resetManualFanSwitchState().
 * Zero timers, zero PrivateFrameworks, zero background wakeups.
 */
static void
rw_ccfan_restore_persisted_mode(void)
{
	NSDictionary *dict = [NSDictionary dictionaryWithContentsOfFile:kRWFanPrefsPath];
	if (![dict isKindOfClass:[NSDictionary class]]) {
		return;
	}
	id val = dict[@"activeMode"];
	if (![val isKindOfClass:[NSNumber class]]) {
		return;
	}
	int saved = [val intValue];
	int cur_auto = rw_ccfan_read_sysctl_int("hw.nx789j_fan_auto", -1);
	int cur_duty = rw_ccfan_read_sysctl_int("hw.nx789j_fan_duty", -1);
	if (cur_auto < 0 || cur_duty < 0) {
		return;
	}
	if (saved == 0) {
		if (cur_auto != 0 || cur_duty != 0) {
			rw_ccfan_write_sysctl_int("hw.nx789j_fan_auto", 0);
			rw_ccfan_write_sysctl_int("hw.nx789j_fan_duty", 0);
			rw_ccfan_log("[cc-fan] restored persisted explicit OFF (was auto=%d duty=%d)\n",
			    cur_auto, cur_duty);
		}
	} else if (saved == 1) {
		if (cur_auto != 1 || cur_duty != 0) {
			rw_ccfan_write_sysctl_int("hw.nx789j_fan_auto", 1);
			rw_ccfan_write_sysctl_int("hw.nx789j_fan_duty", 0);
			rw_ccfan_log("[cc-fan] restored persisted Quiet Auto\n");
		}
	} else if (saved == 2) {
		if (cur_duty == 0 && cur_auto != 2) {
			rw_ccfan_write_sysctl_int("hw.nx789j_fan_auto", 2);
			rw_ccfan_log("[cc-fan] restored persisted Smart Auto\n");
		}
	} else if (saved == 3 || saved == 5 || saved == 6) {
		if (cur_duty == 0) {
			/* Cold reboot cleared temporary manual force-ON: normalize activeMode to Smart Auto. */
			if (cur_auto != 2) {
				rw_ccfan_write_sysctl_int("hw.nx789j_fan_auto", 2);
			}
			NSMutableDictionary *mut = [dict mutableCopy];
			mut[@"activeMode"] = @(2);
			[mut writeToFile:kRWFanPrefsPath atomically:YES];
			rw_ccfan_log("[cc-fan] cold boot normalized manual mode %d -> Smart Auto\n", saved);
		}
	}
}

__attribute__((constructor))
static void
rw_ccfan_support_init(void)
{
	@autoreleasepool {
		struct stat st;
		const char *prog = getprogname();
		NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
		BOOL isSB = (prog != NULL && strcmp(prog, "SpringBoard") == 0) ||
		    [bid isEqualToString:@"com.apple.springboard"];
		if (!isSB) {
			return;
		}
		if (stat(kRWFanDisableSentinel, &st) == 0) {
			rw_ccfan_log("[cc-fan] disabled via %s\n", kRWFanDisableSentinel);
			return;
		}
		rw_ccfan_install_hooks_if_ready();
		_dyld_register_func_for_add_image(rw_ccfan_on_image_added);
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 500LL * NSEC_PER_MSEC),
		    dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
			    @autoreleasepool {
				    rw_ccfan_restore_persisted_mode();
			    }
		    });
	}
}
