// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * RedwoodFanModule.m -- Native iOS 26.6.2 (23G90) Control Center module for NX789J
 * (RedMagic 10 Pro) active cooling centrifugal fan (redwood_rm_fan.c).
 *
 * Architecture (empirically verified against 23G90 DSC ControlCenterUIKit/ControlCenterUI):
 *   - Principal class: RWFanControlCenterModule <CCUIContentModule>
 *       * supportedGridSizeClasses = 0x15 (1x1 small | 2x1 smallWide | 2x2 medium)
 *       * expandsGridSizeClassesForAccessibility = YES
 *       * Returns a fresh RWFanModuleViewController per contentViewControllerForContext:
 *         (matches stock CCUILowPowerModule so Control Gallery preview & CC grid never collide)
 *   - View controller: RWFanModuleViewController : CCUIMenuModuleViewController
 *       * Single tap: toggles Off <-> last active mode (default Smart Auto, remembers
 *         Smart Auto or any manual constant speed), with SF Symbol fan / fan.fill,
 *         mode color accent, and native CCUIStatusUpdate banner.
 *       * Long press: expands native iOS 26 Liquid Glass menu with 5 modes
 *         (Off / Smart Auto / Low 45% / Medium 75% / Max 100%), clearly separating
 *         screen-on+off thermal curve from constant-speed manual override, with
 *         trailing checkmark and live RPM / duty / SoC & battery temp subtitle.
 *   - Zero dark-screen wakeup / zero idle timer guarantee:
 *       * NO timer exists while collapsed, dismissed, or screen-off.
 *       * 1 Hz telemetry poll runs on a serial background queue ONLY while expanded
 *         (willTransitionToExpandedContentMode:YES) and is canceled immediately in
 *         willTransitionToExpandedContentMode:NO, controlCenterDidDismiss, displayWillTurnOff,
 *         viewWillDisappear:, and dealloc.
 *   - Dual-path sysctl write bridge:
 *       * Primary (v27+ kernel): direct sysctlbyname("hw.nx789j_fan_{auto,duty}") from
 *         SpringBoard (CTLFLAG_ANYBODY + SpringBoard caller guard, zero daemon/IPC).
 *       * EPERM fallback (v26-all zero-reboot hot-test): invokes strictly-validated setuid
 *         helper /var/jb/usr/libexec/rw-fanctl on background queue only when direct write
 *         returns EPERM/EACCES.
 */
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dispatch/dispatch.h>
#import <errno.h>
#import <fcntl.h>
#import <notify.h>
#import <spawn.h>
#import <stdarg.h>
#import <stdio.h>
#import <string.h>
#import <sys/sysctl.h>
#import <sys/wait.h>
#import <unistd.h>

#include "rw_fan_core.h"

/* ---- 23G90 ControlCenterUIKit private declarations (verified via ipsw class-dump) ---- */

@class CCUIContentModuleContext;

@protocol CCUIContentModuleContentViewController <NSObject>
@property (readonly, nonatomic) double preferredExpandedContentHeight;
@optional
@property (nonatomic) long long gridSizeClass;
- (BOOL)shouldExpandModuleOnTouch:(UITouch *)touch;
- (BOOL)shouldBeginTransitionToExpandedContentModule;
- (void)willTransitionToExpandedContentMode:(BOOL)expanded;
- (void)didTransitionToExpandedContentMode:(BOOL)expanded;
- (void)controlCenterWillPresent;
- (void)controlCenterDidDismiss;
- (void)displayWillTurnOff;
@end

@protocol CCUIContentModule <NSObject>
@optional
@property (readonly, nonatomic) UIViewController<CCUIContentModuleContentViewController> *contentViewController;
@property (readonly, nonatomic) unsigned long long supportedGridSizeClasses;
@property (readonly, copy, nonatomic) NSString *moduleDescription;
@property (readonly, nonatomic) BOOL expandsGridSizeClassesForAccessibility;
- (UIViewController<CCUIContentModuleContentViewController> *)contentViewControllerForContext:(CCUIContentModuleContext *)context;
- (void)setContentModuleContext:(CCUIContentModuleContext *)context;
@end

@interface CCUIStatusUpdate : NSObject
+ (instancetype)statusUpdateWithMessage:(NSString *)message type:(unsigned long long)type;
@end

@interface CCUIContentModuleContext : NSObject
- (void)enqueueStatusUpdate:(CCUIStatusUpdate *)update;
- (void)dismissModule;
@end

@interface CCUIButtonModuleViewController : UIViewController <CCUIContentModuleContentViewController>
@property (copy, nonatomic) NSString *title;
@property (copy, nonatomic) NSString *valueText;
@property (copy, nonatomic) NSString *selectedValueText;
@property (retain, nonatomic) UIImage *glyphImage;
@property (retain, nonatomic) UIColor *glyphColor;
@property (retain, nonatomic) UIImage *selectedGlyphImage;
@property (retain, nonatomic) UIColor *selectedGlyphColor;
@property (nonatomic, getter=isSelected) BOOL selected;
@property (nonatomic, getter=isExpanded) BOOL expanded;
@property (nonatomic) long long gridSizeClass;
- (void)buttonTapped:(id)sender forEvent:(UIEvent *)event;
- (void)willTransitionToExpandedContentMode:(BOOL)expanded;
- (void)didTransitionToExpandedContentMode:(BOOL)expanded;
@end

@interface CCUIMenuModuleItem : NSObject
@property (copy, nonatomic) NSString *identifier;
@property (copy, nonatomic) NSString *title;
@property (copy, nonatomic) NSString *subtitle;
@property (readonly, copy, nonatomic) UIImage *image;
@property (nonatomic, getter=isSelected) BOOL selected;
- (instancetype)initWithTitle:(NSString *)title
                   identifier:(NSString *)identifier
                        image:(UIImage *)image
                      handler:(BOOL (^)(void))handler;
@end

@interface CCUIMenuModuleViewController : CCUIButtonModuleViewController
@property (copy, nonatomic) NSString *subtitle;
@property (nonatomic) unsigned long long minimumMenuItems;
@property (nonatomic) double visibleMenuItems;
@property (nonatomic) unsigned long long indentation;
@property (nonatomic) BOOL useTrailingCheckmarkLayout;
@property (weak, nonatomic) CCUIContentModuleContext *contentModuleContext;
- (instancetype)initWithContentModuleContext:(CCUIContentModuleContext *)context;
- (void)setMenuItems:(NSArray<CCUIMenuModuleItem *> *)items;
- (UIImage *)leadingImageForMenuItem:(CCUIMenuModuleItem *)item;
- (double)preferredExpandedContentHeight;
@end

/* ---- Constants & Helpers ---- */

static NSString *const kRWFanPrefsPath = @"/var/mobile/Library/Preferences/com.redwood.ccfan.plist";
static const char *const kRWFanStateNotify = "com.redwood.ccfan.stateChanged";
static const char *const kRWFanCtlHelperPaths[] = {
	"/var/jb/usr/libexec/rw-fanctl",
	"/redwood/bin/rw-fanctl",
};

static void rw_fan_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void
rw_fan_log(const char *fmt, ...)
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
rw_fan_is_zh(void)
{
	NSString *lang = [[NSLocale preferredLanguages] firstObject];
	return lang != nil && [lang hasPrefix:@"zh"];
}

static UIImage *
rw_fan_symbol(NSString *primary, NSString *fallback, CGFloat pointSize, UIImageSymbolWeight weight)
{
	UIImageSymbolConfiguration *cfg = [UIImageSymbolConfiguration configurationWithPointSize:pointSize weight:weight];
	UIImage *img = [UIImage systemImageNamed:primary withConfiguration:cfg];
	if (img == nil && fallback != nil) {
		img = [UIImage systemImageNamed:fallback withConfiguration:cfg];
	}
	if (img != nil) {
		img = [img imageWithRenderingMode:UIImageRenderingModeAlwaysTemplate];
	}
	return img;
}

static rw_fan_mode_t
rw_fan_load_last_on_mode(void)
{
	NSDictionary *dict = [NSDictionary dictionaryWithContentsOfFile:kRWFanPrefsPath];
	if ([dict isKindOfClass:[NSDictionary class]]) {
		id val = dict[@"lastOnMode"];
		if ([val isKindOfClass:[NSNumber class]]) {
			int m = [val intValue];
			if (rw_fan_is_valid_on_mode((rw_fan_mode_t)m)) {
				return rw_fan_normalize_saved_on_mode((rw_fan_mode_t)m);
			}
		}
	}
	return RW_FAN_MODE_PERF;
}

static void
rw_fan_save_last_on_mode(rw_fan_mode_t mode)
{
	if (!rw_fan_is_valid_on_mode(mode)) {
		return;
	}
	NSMutableDictionary *dict = [NSMutableDictionary dictionaryWithContentsOfFile:kRWFanPrefsPath];
	if (![dict isKindOfClass:[NSMutableDictionary class]]) {
		dict = [NSMutableDictionary dictionary];
	}
	dict[@"lastOnMode"] = @((int)mode);
	[dict writeToFile:kRWFanPrefsPath atomically:YES];
}

static void
rw_fan_save_active_mode(rw_fan_mode_t mode)
{
	if (mode != RW_FAN_MODE_OFF && !rw_fan_is_valid_on_mode(mode)) {
		return;
	}
	NSMutableDictionary *dict = [NSMutableDictionary dictionaryWithContentsOfFile:kRWFanPrefsPath];
	if (![dict isKindOfClass:[NSMutableDictionary class]]) {
		dict = [NSMutableDictionary dictionary];
	}
	dict[@"activeMode"] = @((int)mode);
	if (rw_fan_is_valid_on_mode(mode)) {
		dict[@"lastOnMode"] = @((int)rw_fan_normalize_saved_on_mode(mode));
	}
	[dict writeToFile:kRWFanPrefsPath atomically:YES];
}

static bool
rw_fan_read_telemetry(rw_fan_telemetry_t *out)
{
	char raw[640];
	size_t len = sizeof(raw) - 1;

	if (out == NULL) {
		return false;
	}
	if (sysctlbyname("hw.nx789j_fan_stats", raw, &len, NULL, 0) != 0) {
		memset(out, 0, sizeof(*out));
		return false;
	}
	raw[len < sizeof(raw) ? len : sizeof(raw) - 1] = '\0';
	return rw_fan_parse_stats(raw, out);
}

static int
rw_fan_write_sysctl_int(const char *name, int val)
{
	if (sysctlbyname(name, NULL, NULL, &val, sizeof(val)) != 0) {
		return errno != 0 ? errno : EIO;
	}
	return 0;
}

static int
rw_fan_spawn_helper(rw_fan_mode_t mode)
{
	const char *cli = rw_fan_mode_cli_name(mode);
	const char *helper = NULL;
	pid_t pid = -1;
	int status = 0;

	if (cli == NULL) {
		return EINVAL;
	}
	for (size_t i = 0; i < sizeof(kRWFanCtlHelperPaths) / sizeof(kRWFanCtlHelperPaths[0]); i++) {
		if (access(kRWFanCtlHelperPaths[i], X_OK) == 0) {
			helper = kRWFanCtlHelperPaths[i];
			break;
		}
	}
	if (helper == NULL) {
		return ENOENT;
	}

	char *const argv_exec[] = { (char *)helper, (char *)cli, NULL };
	char *const envp_exec[] = { NULL };
	int rc = posix_spawn(&pid, helper, NULL, NULL, argv_exec, envp_exec);
	if (rc != 0) {
		return rc;
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) {
			return errno;
		}
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
		return 0;
	}
	return EIO;
}

static int
rw_fan_apply_mode_blocking(rw_fan_mode_t mode)
{
	int auto_val = 0;
	int duty_val = 0;
	bool duty_first = false;
	int err;

	if (!rw_fan_mode_to_sysctls(mode, &auto_val, &duty_val, &duty_first)) {
		return EINVAL;
	}

	if (duty_first) {
		err = rw_fan_write_sysctl_int("hw.nx789j_fan_duty", duty_val);
		if (err == 0) {
			err = rw_fan_write_sysctl_int("hw.nx789j_fan_auto", auto_val);
		}
	} else {
		err = rw_fan_write_sysctl_int("hw.nx789j_fan_auto", auto_val);
		if (err == 0) {
			err = rw_fan_write_sysctl_int("hw.nx789j_fan_duty", duty_val);
		}
	}

	if (err == EPERM || err == EACCES) {
		int helper_err = rw_fan_spawn_helper(mode);
		if (helper_err == 0) {
			return 0;
		}
		rw_fan_log("[cc-fan] direct sysctl EPERM and rw-fanctl fallback failed (err=%d)\n", helper_err);
		return helper_err;
	}
	if (err != 0) {
		rw_fan_log("[cc-fan] sysctl write failed (mode=%d auto=%d duty=%d err=%d)\n",
		    (int)mode, auto_val, duty_val, err);
	}
	return err;
}

/* ---- RWFanModuleViewController ---- */

@interface RWFanModuleViewController : CCUIMenuModuleViewController {
	dispatch_queue_t _ioQueue;
	dispatch_source_t _pollTimer;
	rw_fan_telemetry_t _telemetry;
	rw_fan_mode_t _lastOnMode;
	rw_fan_mode_t _lastMenuMode;
	BOOL _menuBuilt;
	BOOL _menuZh;
	BOOL _expandedActive;
	BOOL _lastStalledNotified;
	BOOL _lastDegradedNotified;
	int _stateNotifyToken;
	uint64_t _requestSeq;
	uint64_t _latestApplySeq;
	bool _pendingStallReset;
	uint32_t _consecutiveReadFailures;
}
@end

@implementation RWFanModuleViewController

- (void)_rwCommonInit
{
	if (_ioQueue != NULL) {
		return;
	}
	_ioQueue = dispatch_queue_create("com.redwood.ccfan.io", DISPATCH_QUEUE_SERIAL);
	_pollTimer = NULL;
	memset(&_telemetry, 0, sizeof(_telemetry));
	_lastOnMode = rw_fan_load_last_on_mode();
	_lastMenuMode = RW_FAN_MODE_OFF;
	_menuBuilt = NO;
	_menuZh = NO;
	_expandedActive = NO;
	_lastStalledNotified = NO;
	_lastDegradedNotified = NO;
	_stateNotifyToken = -1;
	_requestSeq = 0;
	_latestApplySeq = 0;
	_consecutiveReadFailures = 0;
}

- (instancetype)initWithNibName:(NSString *)nibNameOrNil bundle:(NSBundle *)nibBundleOrNil
{
	self = [super initWithNibName:nibNameOrNil bundle:nibBundleOrNil];
	if (self) {
		[self _rwCommonInit];
	}
	return self;
}

- (instancetype)initWithContentModuleContext:(CCUIContentModuleContext *)context
{
	self = [super initWithContentModuleContext:context];
	if (self) {
		[self _rwCommonInit];
	}
	return self;
}

- (void)dealloc
{
	[self _stopExpandedPollTimer];
	if (_stateNotifyToken >= 0) {
		notify_cancel(_stateNotifyToken);
		_stateNotifyToken = -1;
	}
}

- (BOOL)_canShowWhileLocked
{
	return YES;
}

- (BOOL)shouldBeginTransitionToExpandedContentModule
{
	return YES;
}

- (BOOL)shouldExpandModuleOnTouch:(UITouch *)touch
{
	(void)touch;
	/* Single tap toggles ON/OFF directly; long press expands full mode menu. */
	return NO;
}

- (void)viewDidLoad
{
	[super viewDidLoad];

	BOOL zh = rw_fan_is_zh();
	self.title = zh ? @"散热风扇" : @"Cooling Fan";
	self.valueText = zh ? @"关闭" : @"Off";
	self.selectedValueText = zh ? @"温控待命" : @"Auto Standby";
	self.subtitle = zh ? @"正在读取风扇状态…" : @"Reading fan telemetry…";

	self.glyphImage = rw_fan_symbol(@"fan", @"fanblades", 24.0, UIImageSymbolWeightMedium);
	self.selectedGlyphImage = rw_fan_symbol(@"fan.fill", @"fanblades.fill", 24.0, UIImageSymbolWeightMedium);
	self.selectedGlyphColor = [UIColor systemCyanColor];

	self.useTrailingCheckmarkLayout = YES;
	self.indentation = 0;
	self.minimumMenuItems = 5;
	self.visibleMenuItems = 5.0;

	[self _rebuildMenuItems];
	[self _registerStateNotifyIfNeeded];
	[self _refreshTelemetryAsyncWithDelayMs:0];
}

- (void)viewWillAppear:(BOOL)animated
{
	[super viewWillAppear:animated];
	[self _refreshTelemetryAsyncWithDelayMs:0];
}

- (void)viewWillDisappear:(BOOL)animated
{
	[super viewWillDisappear:animated];
	[self _stopExpandedPollTimer];
}

- (void)controlCenterWillPresent
{
	[self _refreshTelemetryAsyncWithDelayMs:0];
}

- (void)controlCenterDidDismiss
{
	_expandedActive = NO;
	[self _stopExpandedPollTimer];
}

- (void)displayWillTurnOff
{
	_expandedActive = NO;
	[self _stopExpandedPollTimer];
}

- (void)willTransitionToExpandedContentMode:(BOOL)expanded
{
	[super willTransitionToExpandedContentMode:expanded];
	_expandedActive = expanded;
	if (expanded) {
		[self _refreshTelemetryAsyncWithDelayMs:0];
		[self _startExpandedPollTimer];
	} else {
		[self _stopExpandedPollTimer];
	}
}

- (UIImage *)leadingImageForMenuItem:(CCUIMenuModuleItem *)item
{
	return item.image;
}

- (void)buttonTapped:(id)sender forEvent:(UIEvent *)event
{
	(void)sender;
	(void)event;

	rw_fan_mode_t cur = rw_fan_classify_mode(&_telemetry);
	rw_fan_mode_t next = _telemetry.stalled ? RW_FAN_MODE_OFF : rw_fan_next_toggle_mode(cur, _lastOnMode);
	[self _selectMode:next postStatusBanner:YES];
}

- (void)_registerStateNotifyIfNeeded
{
	if (_stateNotifyToken >= 0) {
		return;
	}
	__weak typeof(self) weakSelf = self;
	int tok = -1;
	uint32_t rc = notify_register_dispatch(
	    kRWFanStateNotify,
	    &tok,
	    dispatch_get_main_queue(),
	    ^(int token) {
		    (void)token;
		    __strong typeof(self) strongSelf = weakSelf;
		    if (!strongSelf) {
			    return;
		    }
		    if (strongSelf.viewIfLoaded.window != nil) {
			    [strongSelf _refreshTelemetryAsyncWithDelayMs:0];
		    }
	    });
	if (rc == NOTIFY_STATUS_OK) {
		_stateNotifyToken = tok;
	}
}

- (void)_startExpandedPollTimer
{
	if (_pollTimer != NULL) {
		return;
	}
	dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, _ioQueue);
	if (timer == NULL) {
		return;
	}
	dispatch_source_set_timer(
	    timer,
	    dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1000LL * NSEC_PER_MSEC)),
	    (uint64_t)(1000ULL * NSEC_PER_MSEC),
	    (uint64_t)(100ULL * NSEC_PER_MSEC));

	__weak typeof(self) weakSelf = self;
	dispatch_source_set_event_handler(timer, ^{
		rw_fan_telemetry_t snap;
		bool ok = rw_fan_read_telemetry(&snap);
		dispatch_async(dispatch_get_main_queue(), ^{
			__strong typeof(self) strongSelf = weakSelf;
			if (!strongSelf || !strongSelf->_expandedActive) {
				return;
			}
			if (ok) {
				strongSelf->_consecutiveReadFailures = 0;
				[strongSelf _applyTelemetrySnapshot:&snap];
			} else {
				[strongSelf _handleTelemetryReadFailure];
			}
		});
	});
	_pollTimer = timer;
	dispatch_resume(timer);
}

- (void)_stopExpandedPollTimer
{
	if (_pollTimer != NULL) {
		dispatch_source_cancel(_pollTimer);
		_pollTimer = NULL;
	}
}

- (void)_handleTelemetryReadFailure
{
	_consecutiveReadFailures++;
	if (_consecutiveReadFailures >= 2u) {
		BOOL zh = rw_fan_is_zh();
		_telemetry.valid = false;
		_telemetry.rpm = 0;
		self.subtitle = zh ? @"风扇遥测暂不可用" : @"Fan telemetry unavailable";
	}
}

- (void)_refreshTelemetryAsyncWithDelayMs:(int64_t)delayMs
{
	__weak typeof(self) weakSelf = self;
	dispatch_block_t work = ^{
		rw_fan_telemetry_t snap;
		bool ok = rw_fan_read_telemetry(&snap);
		dispatch_async(dispatch_get_main_queue(), ^{
			__strong typeof(self) strongSelf = weakSelf;
			if (!strongSelf) {
				return;
			}
			if (ok) {
				strongSelf->_consecutiveReadFailures = 0;
				[strongSelf _applyTelemetrySnapshot:&snap];
			} else {
				[strongSelf _handleTelemetryReadFailure];
			}
		});
	};
	if (delayMs > 0) {
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delayMs * NSEC_PER_MSEC), _ioQueue, work);
	} else {
		dispatch_async(_ioQueue, work);
	}
}

- (UIColor *)_accentColorForMode:(rw_fan_mode_t)mode
{
	switch (mode) {
	case RW_FAN_MODE_LOW:
		return [UIColor systemTealColor];
	case RW_FAN_MODE_MID:
		return [UIColor systemOrangeColor];
	case RW_FAN_MODE_MAX:
		return [UIColor systemRedColor];
	case RW_FAN_MODE_MANUAL:
		return [UIColor systemIndigoColor];
	case RW_FAN_MODE_PERF:
	case RW_FAN_MODE_QUIET:
	case RW_FAN_MODE_OFF:
	default:
		return [UIColor systemCyanColor];
	}
}

- (NSString *)_statusBannerTextForMode:(rw_fan_mode_t)mode zh:(BOOL)zh
{
	switch (mode) {
	case RW_FAN_MODE_OFF:
		return zh ? @"散热风扇：已关闭" : @"Cooling Fan: Off";
	case RW_FAN_MODE_QUIET:
		return zh ? @"散热风扇：静音温控" : @"Cooling Fan: Quiet Auto";
	case RW_FAN_MODE_PERF:
		return zh ? @"散热风扇：智能温控" : @"Cooling Fan: Smart Auto";
	case RW_FAN_MODE_LOW:
		return zh ? @"散热风扇：低速 45%（恒速）" : @"Cooling Fan: Low 45% (Const)";
	case RW_FAN_MODE_MID:
		return zh ? @"散热风扇：中速 75%（恒速）" : @"Cooling Fan: Medium 75% (Const)";
	case RW_FAN_MODE_MAX:
		return zh ? @"散热风扇：满速 100%（恒速）" : @"Cooling Fan: Max 100% (Const)";
	case RW_FAN_MODE_MANUAL:
	default:
		return zh ? @"散热风扇：手动恒速" : @"Cooling Fan: Manual";
	}
}

- (void)_selectMode:(rw_fan_mode_t)mode postStatusBanner:(BOOL)postBanner
{
	BOOL zh = rw_fan_is_zh();
	if (mode == RW_FAN_MODE_OFF && _telemetry.stalled) {
		/* Preserve explicit stall-reset OFF even if a rapid OFF->ON tap coalesces this block. */
		__atomic_store_n(&_pendingStallReset, true, __ATOMIC_RELEASE);
	}
	if (rw_fan_is_valid_on_mode(mode)) {
		_lastOnMode = rw_fan_remember_on_mode(mode, _lastOnMode);
		rw_fan_save_last_on_mode(_lastOnMode);
	}
	rw_fan_save_active_mode(mode);

	/* Optimistic UI update so tile response is instantaneous (<16 ms). */
	rw_fan_telemetry_t optimistic = _telemetry;
	optimistic.valid = true;
	optimistic.ready = true;
	int auto_v = 0, duty_v = 0;
	bool df = false;
	if (rw_fan_mode_to_sysctls(mode, &auto_v, &duty_v, &df)) {
		optimistic.auto_mode = auto_v;
		optimistic.target_duty = duty_v;
		if (mode == RW_FAN_MODE_OFF) {
			optimistic.running = false;
			optimistic.stalled = false;
			optimistic.duty = 0;
			optimistic.rpm = 0;
		} else if (duty_v > 0) {
			optimistic.running = true;
			optimistic.duty = duty_v;
		}
	}
	[self _applyTelemetrySnapshot:&optimistic];

	if (postBanner && self.contentModuleContext != nil) {
		NSString *msg = [self _statusBannerTextForMode:mode zh:zh];
		CCUIStatusUpdate *update = [CCUIStatusUpdate statusUpdateWithMessage:msg type:0];
		if (update != nil) {
			[self.contentModuleContext enqueueStatusUpdate:update];
		}
	}

	uint64_t seq = ++_requestSeq;
	__atomic_store_n(&_latestApplySeq, seq, __ATOMIC_RELEASE);
	__weak typeof(self) weakSelf = self;
	dispatch_async(_ioQueue, ^{
		__strong typeof(self) gateSelf = weakSelf;
		if (gateSelf != nil &&
		    __atomic_load_n(&gateSelf->_latestApplySeq, __ATOMIC_ACQUIRE) != seq) {
			/* Coalesce rapid repeated taps: newer user selection already queued. */
			return;
		}
		if (gateSelf != nil) {
			if (mode != RW_FAN_MODE_OFF &&
			    __atomic_exchange_n(&gateSelf->_pendingStallReset, false, __ATOMIC_ACQ_REL)) {
				(void)rw_fan_apply_mode_blocking(RW_FAN_MODE_OFF);
			} else if (mode == RW_FAN_MODE_OFF) {
				__atomic_store_n(&gateSelf->_pendingStallReset, false, __ATOMIC_RELEASE);
			}
		}
		int err = rw_fan_apply_mode_blocking(mode);
		if (err == 0) {
			notify_post(kRWFanStateNotify);
		}
		/* Allow 180 ms for 100 ms fan rail stabilization + PWM sync before reading back. */
		int64_t delayMs = (err == 0) ? 180 : 0;
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delayMs * NSEC_PER_MSEC), _ioQueue, ^{
			rw_fan_telemetry_t snap;
			bool ok = rw_fan_read_telemetry(&snap);
			dispatch_async(dispatch_get_main_queue(), ^{
				__strong typeof(self) strongSelf = weakSelf;
				if (!strongSelf || strongSelf->_requestSeq != seq) {
					return;
				}
				if (ok) {
					strongSelf->_consecutiveReadFailures = 0;
					[strongSelf _applyTelemetrySnapshot:&snap];
					/* One-shot post-ramp settle read when tile is visible & collapsed (zero timer). */
					if (snap.ramping && !strongSelf->_expandedActive &&
					    strongSelf.viewIfLoaded.window != nil) {
						[strongSelf _refreshTelemetryAsyncWithDelayMs:1200];
					}
				} else {
					[strongSelf _handleTelemetryReadFailure];
				}
				if (err != 0 && strongSelf.contentModuleContext != nil) {
					NSString *emsg = zh ? @"散热风扇切换失败" : @"Cooling Fan Failed";
					CCUIStatusUpdate *eu = [CCUIStatusUpdate statusUpdateWithMessage:emsg type:0];
					if (eu != nil) {
						[strongSelf.contentModuleContext enqueueStatusUpdate:eu];
					}
				}
			});
		});
	});
}

- (void)_applyTelemetrySnapshot:(const rw_fan_telemetry_t *)snap
{
	if (snap == NULL) {
		return;
	}
	_telemetry = *snap;

	BOOL zh = rw_fan_is_zh();
	rw_fan_mode_t mode = rw_fan_classify_mode(&_telemetry);
	BOOL active = rw_fan_is_active(&_telemetry) && !_telemetry.broken && !_telemetry.stalled;

	char compactBuf[96];
	char expandedBuf[160];
	rw_fan_format_compact_value(&_telemetry, zh ? true : false, compactBuf, sizeof(compactBuf));
	rw_fan_format_expanded_subtitle(&_telemetry, zh ? true : false, expandedBuf, sizeof(expandedBuf));

	NSString *compactText = [NSString stringWithUTF8String:compactBuf];
	NSString *expandedText = [NSString stringWithUTF8String:expandedBuf];

	self.selectedGlyphColor = [self _accentColorForMode:mode];
	if (active) {
		self.selectedValueText = compactText;
	} else {
		self.valueText = compactText;
	}
	self.selected = active;
	self.subtitle = expandedText;

	if (_telemetry.stalled) {
		if (!_lastStalledNotified && self.contentModuleContext != nil && self.viewIfLoaded.window != nil) {
			_lastStalledNotified = YES;
			NSString *smsg = zh ? @"散热风扇堵转保护：已安全断电" : @"Cooling Fan Stall: Power Cut";
			CCUIStatusUpdate *su = [CCUIStatusUpdate statusUpdateWithMessage:smsg type:0];
			if (su != nil) {
				[self.contentModuleContext enqueueStatusUpdate:su];
			}
		}
	} else {
		_lastStalledNotified = NO;
	}
	if (_telemetry.degraded && !_telemetry.stalled && !_telemetry.broken) {
		if (!_lastDegradedNotified && self.contentModuleContext != nil && self.viewIfLoaded.window != nil) {
			_lastDegradedNotified = YES;
			NSString *dmsg = zh ? @"散热风扇转速偏低：建议清理进风口" : @"Cooling Fan Low RPM: Check Intake Duct";
			CCUIStatusUpdate *du = [CCUIStatusUpdate statusUpdateWithMessage:dmsg type:0];
			if (du != nil) {
				[self.contentModuleContext enqueueStatusUpdate:du];
			}
		}
	} else if (!_telemetry.degraded) {
		_lastDegradedNotified = NO;
	}

	if (!_menuBuilt || _lastMenuMode != mode || _menuZh != zh) {
		self.title = zh ? @"散热风扇" : @"Cooling Fan";
		[self _rebuildMenuItems];
	}
}

- (CCUIMenuModuleItem *)_makeItemWithId:(NSString *)ident
                                  title:(NSString *)title
                               subtitle:(NSString *)subtitle
                             symbolName:(NSString *)symbolName
                               fallback:(NSString *)fallback
                               selected:(BOOL)selected
                                   mode:(rw_fan_mode_t)mode
{
	__weak typeof(self) weakSelf = self;
	UIImage *img = rw_fan_symbol(symbolName, fallback, 18.0, UIImageSymbolWeightMedium);
	CCUIMenuModuleItem *item = [[CCUIMenuModuleItem alloc]
	    initWithTitle:title
	       identifier:ident
	            image:img
	          handler:^BOOL {
		          __strong typeof(self) strongSelf = weakSelf;
		          if (strongSelf != nil) {
			          [strongSelf _selectMode:mode postStatusBanner:NO];
		          }
		          /* Keep expanded platter open so user sees checkmark + live RPM ramp. */
		          return NO;
	          }];
	item.subtitle = subtitle;
	item.selected = selected;
	return item;
}

- (void)_rebuildMenuItems
{
	BOOL zh = rw_fan_is_zh();
	rw_fan_mode_t cur = rw_fan_classify_mode(&_telemetry);

	CCUIMenuModuleItem *offItem = [self _makeItemWithId:@"rw.fan.off"
	                                              title:zh ? @"关闭" : @"Off"
	                                           subtitle:zh ? @"停止主动散热风扇" : @"Stop active cooling fan"
	                                         symbolName:@"power"
	                                           fallback:@"fan.slash"
	                                           selected:(cur == RW_FAN_MODE_OFF)
	                                               mode:RW_FAN_MODE_OFF];

	CCUIMenuModuleItem *autoItem = [self _makeItemWithId:@"rw.fan.auto"
	                                               title:zh ? @"智能温控" : @"Smart Auto"
	                                            subtitle:zh ? @"亮/息屏连续温控（电池 35°C / SoC 58°C 起平滑调速）" : @"Smooth thermal curve (35°C batt / 58°C SoC, screen on/off)"
	                                          symbolName:@"thermometer.medium"
	                                            fallback:@"leaf.fill"
	                                            selected:(cur == RW_FAN_MODE_PERF || cur == RW_FAN_MODE_QUIET)
	                                                mode:RW_FAN_MODE_PERF];

	CCUIMenuModuleItem *lowItem = [self _makeItemWithId:@"rw.fan.low"
	                                              title:zh ? @"低速 45%" : @"Low 45%"
	                                           subtitle:zh ? @"无视温控 · 45% 恒速（息屏不停）" : @"Ignores thermal curve · Constant 45%"
	                                         symbolName:@"fan"
	                                           fallback:@"wind"
	                                           selected:(cur == RW_FAN_MODE_LOW)
	                                               mode:RW_FAN_MODE_LOW];

	CCUIMenuModuleItem *midItem = [self _makeItemWithId:@"rw.fan.mid"
	                                              title:zh ? @"中速 75%" : @"Medium 75%"
	                                           subtitle:zh ? @"无视温控 · 75% 恒速（息屏不停）" : @"Ignores thermal curve · Constant 75%"
	                                         symbolName:@"fan.fill"
	                                           fallback:@"wind"
	                                           selected:(cur == RW_FAN_MODE_MID)
	                                               mode:RW_FAN_MODE_MID];

	CCUIMenuModuleItem *maxItem = [self _makeItemWithId:@"rw.fan.max"
	                                              title:zh ? @"满速 100%" : @"Max 100%"
	                                           subtitle:zh ? @"无视温控 · 100% 恒速（息屏不停）" : @"Ignores thermal curve · Constant 100%"
	                                         symbolName:@"flame.fill"
	                                           fallback:@"wind"
	                                           selected:(cur == RW_FAN_MODE_MAX)
	                                               mode:RW_FAN_MODE_MAX];

	[self setMenuItems:@[offItem, autoItem, lowItem, midItem, maxItem]];
	_lastMenuMode = cur;
	_menuZh = zh;
	_menuBuilt = YES;
}

@end

/* ---- RWFanControlCenterModule (NSPrincipalClass) ---- */

@interface RWFanControlCenterModule : NSObject <CCUIContentModule>
@property (nonatomic, strong) CCUIContentModuleContext *contentModuleContext;
@property (nonatomic, strong) RWFanModuleViewController *fallbackViewController;
@end

@implementation RWFanControlCenterModule

- (unsigned long long)supportedGridSizeClasses
{
	/* Verified 23G90 ControlCenterUIKit bitmask: 0x01 (1x1) | 0x04 (2x1) | 0x10 (2x2). */
	return 0x15ULL;
}

- (BOOL)expandsGridSizeClassesForAccessibility
{
	return YES;
}

- (NSString *)moduleDescription
{
	return rw_fan_is_zh()
	    ? @"控制红魔主动散热风扇开关、智能温控与手动恒速档位"
	    : @"Control RedMagic active cooling fan smart auto and manual speeds";
}

- (UIViewController<CCUIContentModuleContentViewController> *)contentViewControllerForContext:(CCUIContentModuleContext *)context
{
	CCUIContentModuleContext *ctx = context != nil ? context : self.contentModuleContext;
	RWFanModuleViewController *vc = [[RWFanModuleViewController alloc] initWithContentModuleContext:ctx];
	vc.contentModuleContext = ctx;
	return vc;
}

- (UIViewController<CCUIContentModuleContentViewController> *)contentViewController
{
	if (_fallbackViewController == nil) {
		_fallbackViewController = [[RWFanModuleViewController alloc] initWithContentModuleContext:self.contentModuleContext];
		_fallbackViewController.contentModuleContext = self.contentModuleContext;
	}
	return _fallbackViewController;
}

@end
