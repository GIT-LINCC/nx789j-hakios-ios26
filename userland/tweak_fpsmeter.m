// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * RedwoodFPSMeter.dylib — Native iOS 26 (arm64 + arm64e) real-time refresh rate / FPS corner HUD.
 * Loaded cleanly into SpringBoard via /var/jb/usr/lib/TweakInject/RedwoodFPSMeter.plist (ElleKit/RedwoodTweaks).
 *
 * Features:
 *   - Zero private SpringBoard hooks; pure UIWindowScene + CADisplayLink overlay.
 *   - Pass-through hit testing (_ignoresHitTest + hitTest:nil + canBecomeKeyWindow:NO).
 *   - Updates label ONLY when displayed integer changes (minimal CALayer traffic).
 *   - Automatically pauses CADisplayLink when screen blanks (com.apple.springboard.hasBlankedScreen).
 *   - Live-configurable via Settings -> 实时刷新率 (PreferenceLoader) with Darwin notify instant reload.
 */
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>
#import <dispatch/dispatch.h>
#import <fcntl.h>
#import <math.h>
#import <notify.h>
#import <stdarg.h>
#import <stdio.h>
#import <string.h>
#import <sys/sysctl.h>
#import <unistd.h>

static NSString *const kPrefsDomain = @"com.redwood.fpsmeter";
static NSString *const kPrefsPath = @"/var/mobile/Library/Preferences/com.redwood.fpsmeter.plist";
static const char *const kReloadNotifyName = "com.redwood.fpsmeter/reload";
static const char *const kBlankNotifyName = "com.apple.springboard.hasBlankedScreen";

static BOOL
readPresentedFrames(uint64_t *frames)
{
    size_t size = sizeof(*frames);
    return sysctlbyname("hw.nx789j_fb_presented", frames, &size, NULL, 0) == 0 &&
           size == sizeof(*frames);
}

static void
fps_log(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) {
        return;
    }
    if (n >= (int)sizeof(buf)) {
        n = (int)sizeof(buf) - 1;
    }
    int fd = open("/dev/console", O_WRONLY | O_NOCTTY);
    if (fd >= 0) {
        (void)write(fd, buf, (size_t)n);
        close(fd);
    }
}

@interface RWFPSOverlayWindow : UIWindow
@property (nonatomic, assign) CGRect rwTargetFrame;
@end

@implementation RWFPSOverlayWindow

+ (BOOL)_isSecure
{
    return YES;
}

- (BOOL)_shouldCreateContextAsSecure
{
    return YES;
}

- (BOOL)_ignoresHitTest
{
    return YES;
}

- (BOOL)canBecomeKeyWindow
{
    return NO;
}

- (void)setFrame:(CGRect)frame
{
    if (!CGRectIsEmpty(self.rwTargetFrame)) {
        frame = self.rwTargetFrame;
    }
    [super setFrame:frame];
}

- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event
{
    (void)point;
    (void)event;
    return nil;
}

@end

@interface RWFPSRootViewController : UIViewController
@end

@implementation RWFPSRootViewController

- (BOOL)_canShowWhileLocked
{
    return YES;
}

- (BOOL)shouldAutorotate
{
    return NO;
}

@end

@interface RWFPSMeterManager : NSObject
@property (nonatomic, strong) RWFPSOverlayWindow *window;
@property (nonatomic, strong) UIView *pillView;
@property (nonatomic, strong) UILabel *fpsLabel;
@property (nonatomic, strong) CADisplayLink *displayLink;
@property (nonatomic, strong) dispatch_source_t swapTimer;
@property (nonatomic, assign) CFTimeInterval windowStart;
@property (nonatomic, assign) NSUInteger frameCount;
@property (nonatomic, assign) uint64_t presentedStart;
@property (nonatomic, assign) NSInteger lastShownValue;
@property (nonatomic, assign) BOOL selfRenderedLastTick;
@property (nonatomic, assign) BOOL enabled;
@property (nonatomic, assign) NSInteger corner;   /* 0=右上状态栏旁, 1=左上, 2=右上, 3=右下, 4=左下 */
@property (nonatomic, assign) NSInteger format;   /* 0=Hz, 1=FPS, 2=纯数字 */
@property (nonatomic, assign) BOOL screenBlanked;
@property (nonatomic, assign) NSInteger attachRetries;
@property (nonatomic, assign) int reloadToken;
@property (nonatomic, assign) int blankToken;
+ (instancetype)sharedManager;
- (void)start;
@end

@implementation RWFPSMeterManager

+ (instancetype)sharedManager
{
    static RWFPSMeterManager *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[RWFPSMeterManager alloc] init];
    });
    return shared;
}

- (instancetype)init
{
    self = [super init];
    if (self) {
        _lastShownValue = -1;
        _enabled = YES;
        _corner = 0;
        _format = 0;
        _screenBlanked = NO;
        _attachRetries = 0;
        _reloadToken = -1;
        _blankToken = -1;
    }
    return self;
}

- (void)loadPreferences
{
    BOOL enabled = YES;
    NSInteger corner = 0;
    NSInteger format = 1;

    CFPreferencesAppSynchronize((__bridge CFStringRef)kPrefsDomain);
    NSDictionary *dict = [NSDictionary dictionaryWithContentsOfFile:kPrefsPath];
    if ([dict isKindOfClass:[NSDictionary class]]) {
        if (dict[@"enabled"] != nil) {
            enabled = [dict[@"enabled"] boolValue];
        }
        if (dict[@"corner"] != nil) {
            corner = [dict[@"corner"] integerValue];
        }
        if (dict[@"format"] != nil) {
            format = [dict[@"format"] integerValue];
        }
    } else {
        CFPropertyListRef vEn = CFPreferencesCopyAppValue(CFSTR("enabled"), (__bridge CFStringRef)kPrefsDomain);
        if (vEn != NULL) {
            if (CFGetTypeID(vEn) == CFBooleanGetTypeID()) {
                enabled = CFBooleanGetValue((CFBooleanRef)vEn) ? YES : NO;
            }
            CFRelease(vEn);
        }
        CFPropertyListRef vCo = CFPreferencesCopyAppValue(CFSTR("corner"), (__bridge CFStringRef)kPrefsDomain);
        if (vCo != NULL) {
            if (CFGetTypeID(vCo) == CFNumberGetTypeID()) {
                CFNumberGetValue((CFNumberRef)vCo, kCFNumberNSIntegerType, &corner);
            }
            CFRelease(vCo);
        }
        CFPropertyListRef vFm = CFPreferencesCopyAppValue(CFSTR("format"), (__bridge CFStringRef)kPrefsDomain);
        if (vFm != NULL) {
            if (CFGetTypeID(vFm) == CFNumberGetTypeID()) {
                CFNumberGetValue((CFNumberRef)vFm, kCFNumberNSIntegerType, &format);
            }
            CFRelease(vFm);
        }
    }

    if (corner < 0 || corner > 4) {
        corner = 0;
    }
    if (format < 0 || format > 2) {
        format = 0;
    }

    self.enabled = enabled;
    self.corner = corner;
    uint64_t frames;
    self.format = format != 0 && !readPresentedFrames(&frames) ? 0 : format;
    self.windowStart = 0.0;
    self.frameCount = 0;
    self.lastShownValue = -1;
}

- (void)start
{
    [self loadPreferences];

    __weak typeof(self) weakSelf = self;
    notify_register_dispatch(kReloadNotifyName, &_reloadToken, dispatch_get_main_queue(), ^(int token) {
        (void)token;
        __strong typeof(self) strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        [strongSelf loadPreferences];
        [strongSelf applyStateAndLayout];
    });

    notify_register_dispatch(kBlankNotifyName, &_blankToken, dispatch_get_main_queue(), ^(int token) {
        uint64_t state = 0;
        notify_get_state(token, &state);
        __strong typeof(self) strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        strongSelf.screenBlanked = (state != 0);
        [strongSelf updateDisplayLinkPauseState];
    });

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(handleScreenOrOrientationChange:)
                                                 name:UIDeviceOrientationDidChangeNotification
                                               object:nil];

    [self scheduleAttachAttempt:1.5];
}

- (void)scheduleAttachAttempt:(NSTimeInterval)delay
{
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        [self tryAttachOverlay];
    });
}

- (UIWindowScene *)findActiveWindowScene
{
    UIApplication *app = [UIApplication sharedApplication];
    if (!app) {
        return nil;
    }
    UIWindowScene *fallback = nil;
    for (UIScene *scene in app.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) {
            continue;
        }
        UIWindowScene *ws = (UIWindowScene *)scene;
        if (ws.activationState == UISceneActivationStateForegroundActive) {
            return ws;
        }
        if (!fallback) {
            fallback = ws;
        }
    }
    return fallback;
}

- (void)tryAttachOverlay
{
    if (self.window != nil) {
        return;
    }

    UIWindowScene *scene = [self findActiveWindowScene];
    if (scene == nil && self.attachRetries < 25) {
        self.attachRetries++;
        [self scheduleAttachAttempt:0.8];
        return;
    }

    CGRect bounds = (scene != nil) ? scene.coordinateSpace.bounds : UIScreen.mainScreen.bounds;
    if (bounds.size.width < 100.0 || bounds.size.height < 100.0) {
        if (self.attachRetries < 25) {
            self.attachRetries++;
            [self scheduleAttachAttempt:0.8];
            return;
        }
        bounds = CGRectMake(0.0, 0.0, 405.33, 896.0);
    }

    RWFPSOverlayWindow *win = nil;
    if (scene != nil) {
        win = [[RWFPSOverlayWindow alloc] initWithWindowScene:scene];
    } else {
        win = [[RWFPSOverlayWindow alloc] initWithFrame:CGRectMake(0.0, 0.0, 54.0, 18.0)];
    }

    win.windowLevel = 1000000.0;
    win.backgroundColor = [UIColor clearColor];
    win.opaque = NO;
    win.userInteractionEnabled = NO;
    win.clipsToBounds = YES;
    win.autoresizingMask = UIViewAutoresizingNone;

    RWFPSRootViewController *vc = [[RWFPSRootViewController alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    vc.view.userInteractionEnabled = NO;
    vc.view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    win.rootViewController = vc;

    UIView *pill = [[UIView alloc] initWithFrame:CGRectMake(0.0, 0.0, 54.0, 18.0)];
    pill.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    pill.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.62];
    pill.layer.cornerRadius = 6.0;
    pill.layer.borderWidth = 0.5;
    pill.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.24].CGColor;
    pill.clipsToBounds = YES;
    pill.userInteractionEnabled = NO;

    UILabel *label = [[UILabel alloc] initWithFrame:pill.bounds];
    label.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    label.textAlignment = NSTextAlignmentCenter;
    label.font = [UIFont monospacedDigitSystemFontOfSize:10.5 weight:UIFontWeightSemibold];
    label.textColor = [UIColor colorWithRed:0.20 green:0.91 blue:0.47 alpha:1.0];
    label.backgroundColor = [UIColor clearColor];
    label.adjustsFontSizeToFitWidth = YES;
    label.minimumScaleFactor = 0.8;
    label.text = @"--";

    [pill addSubview:label];
    [vc.view addSubview:pill];

    self.window = win;
    self.pillView = pill;
    self.fpsLabel = label;

    [self applyStateAndLayout];
    fps_log("[fpsmeter] attached compact overlay scene=%d screen=%.1fx%.1f pill=%.0fx%.0f maxHz=%ld corner=%ld fmt=%ld\n",
            scene != nil ? 1 : 0,
            bounds.size.width,
            bounds.size.height,
            win.frame.size.width,
            win.frame.size.height,
            (long)((scene != nil) ? scene.screen.maximumFramesPerSecond : UIScreen.mainScreen.maximumFramesPerSecond),
            (long)self.corner,
            (long)self.format);
}

- (void)handleScreenOrOrientationChange:(NSNotification *)note
{
    (void)note;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self layoutPill];
    });
}

- (void)layoutPill
{
    if (!self.window || !self.pillView) {
        return;
    }
    CGRect bounds = self.window.windowScene ? self.window.windowScene.coordinateSpace.bounds : UIScreen.mainScreen.bounds;
    if (bounds.size.width < 100.0 || bounds.size.height < 100.0) {
        bounds = UIScreen.mainScreen.bounds;
    }

    CGFloat w = bounds.size.width;
    CGFloat h = bounds.size.height;
    BOOL landscape = (w > h);
    CGFloat pillW = (self.format == 2) ? 34.0 : ((self.format == 1) ? 54.0 : 50.0);
    CGFloat pillH = 18.0;

    CGFloat x = 0.0;
    CGFloat y = 0.0;
    switch (self.corner) {
        case 0: /* 右上角状态栏外侧（红魔直角屏专属零遮挡位，与电池齐平） */
            x = w - pillW - 4.0;
            y = landscape ? 8.0 : 18.0;
            break;
        case 1: /* 左上角（状态栏下方） */
            x = 8.0;
            y = landscape ? 8.0 : 44.0;
            break;
        case 2: /* 右上角（状态栏下方） */
            x = w - pillW - 8.0;
            y = landscape ? 8.0 : 44.0;
            break;
        case 3: /* 右下角 */
            x = w - pillW - 8.0;
            y = h - pillH - (landscape ? 12.0 : 28.0);
            break;
        case 4: /* 左下角 */
            x = 8.0;
            y = h - pillH - (landscape ? 12.0 : 28.0);
            break;
        default:
            x = w - pillW - 4.0;
            y = landscape ? 8.0 : 18.0;
            break;
    }

    /* Size the overlay UIWindow tightly to the pill rect (54x18 pt instead of full-screen 405x896 pt)
     * so backboardd never alpha-composites 3.26M transparent pixels across full-screen games/videos. */
    CGRect pillFrame = CGRectMake(floor(x), floor(y), pillW, pillH);
    self.window.rwTargetFrame = pillFrame;
    if (!CGRectEqualToRect(self.window.frame, pillFrame)) {
        self.window.frame = pillFrame;
    }
    CGRect localBounds = CGRectMake(0.0, 0.0, pillW, pillH);
    if (self.window.rootViewController != nil) {
        self.window.rootViewController.view.frame = localBounds;
    }
    self.pillView.frame = localBounds;
}

- (void)stopSwapTimer
{
    if (self.swapTimer != nil) {
        dispatch_source_cancel(self.swapTimer);
        self.swapTimer = nil;
    }
}

- (void)startSwapTimerIfNeeded
{
    if (self.swapTimer != nil) {
        return;
    }
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    if (timer == nil) {
        return;
    }
    dispatch_source_set_timer(
        timer,
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500LL * NSEC_PER_MSEC)),
        (uint64_t)(500ULL * NSEC_PER_MSEC),
        (uint64_t)(50ULL * NSEC_PER_MSEC));
    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(timer, ^{
        __strong typeof(self) strongSelf = weakSelf;
        if (strongSelf != nil) {
            [strongSelf onSwapTimerTick];
        }
    });
    self.swapTimer = timer;
    dispatch_resume(timer);
}

- (void)stopDisplayLink
{
    if (self.displayLink != nil) {
        [self.displayLink invalidate];
        self.displayLink = nil;
    }
}

- (void)startDisplayLinkIfNeeded
{
    if (self.displayLink != nil) {
        return;
    }
    CADisplayLink *link = [CADisplayLink displayLinkWithTarget:self selector:@selector(onDisplayLink:)];
    NSInteger maxHz = self.window.windowScene
        ? self.window.windowScene.screen.maximumFramesPerSecond
        : UIScreen.mainScreen.maximumFramesPerSecond;
    float rate = (float)MAX(maxHz, 60);
    link.preferredFrameRateRange = CAFrameRateRangeMake(10.0f, rate, rate);
    [link addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
    self.displayLink = link;
}

- (void)updateDisplayLinkPauseState
{
    BOOL shouldRun = self.enabled && !self.screenBlanked;
    BOOL useSwaps = (self.format != 0);
    if (!shouldRun) {
        [self stopSwapTimer];
        if (self.displayLink != nil) {
            self.displayLink.paused = YES;
        }
        self.windowStart = 0.0;
        self.frameCount = 0;
        return;
    }
    if (useSwaps) {
        /* FPS / numeric mode reads kernel swap counter via 2 Hz dispatch_source_timer (0 CADisplayLink VSync hooks). */
        [self stopDisplayLink];
        [self startSwapTimerIfNeeded];
    } else {
        [self stopSwapTimer];
        [self startDisplayLinkIfNeeded];
        self.displayLink.paused = NO;
    }
}

- (void)applyStateAndLayout
{
    if (!self.window) {
        return;
    }
    self.window.hidden = !self.enabled;
    [self layoutPill];
    [self updateDisplayLinkPauseState];
}

- (void)onSwapTimerTick
{
    if (!self.enabled || self.screenBlanked || self.format == 0) {
        return;
    }
    CFTimeInterval now = CACurrentMediaTime();
    uint64_t frames = 0;
    if (!readPresentedFrames(&frames)) {
        self.windowStart = 0.0;
        self.fpsLabel.text = @"--";
        self.lastShownValue = -1;
        return;
    }
    if (self.windowStart <= 0.0 || frames < self.presentedStart) {
        self.presentedStart = frames;
        self.windowStart = now;
        return;
    }
    CFTimeInterval dt = now - self.windowStart;
    if (dt < 0.30) {
        return;
    }
    uint64_t count = frames - self.presentedStart;
    self.presentedStart = frames;
    self.windowStart = now;

    /* Prevent 0 FPS <-> 2 FPS self-oscillation on a truly static screen: updating our own UILabel
     * submits 1-2 CoreAnimation swaps, which would otherwise be read back on the next 0.5 s tick. */
    if (self.selfRenderedLastTick) {
        self.selfRenderedLastTick = NO;
        if (count <= 2ULL) {
            count = 0ULL;
        }
    }

    double rawFps = (double)count / dt;
    NSInteger maxHz = self.window.windowScene
        ? self.window.windowScene.screen.maximumFramesPerSecond
        : UIScreen.mainScreen.maximumFramesPerSecond;
    if (maxHz < 60) {
        maxHz = 120;
    }
    NSInteger shown = (NSInteger)llround(rawFps);
    if (shown < 0) {
        shown = 0;
    } else if (shown > maxHz) {
        shown = maxHz;
    }
    if (shown != self.lastShownValue) {
        self.selfRenderedLastTick = YES;
        [self renderValue:shown];
    }
}

- (void)renderValue:(NSInteger)val
{
    if (val == self.lastShownValue) {
        return;
    }
    self.lastShownValue = val;

    NSString *text = nil;
    if (self.format == 1) {
        text = [NSString stringWithFormat:@"%ld FPS", (long)val];
    } else if (self.format == 2) {
        text = [NSString stringWithFormat:@"%ld", (long)val];
    } else {
        text = [NSString stringWithFormat:@"%ld Hz", (long)val];
    }

    UIColor *color = nil;
    if (val >= 90) {
        color = [UIColor colorWithRed:0.20 green:0.91 blue:0.47 alpha:1.0];
    } else if (val >= 45) {
        color = [UIColor colorWithRed:1.00 green:0.82 blue:0.25 alpha:1.0];
    } else {
        color = [UIColor colorWithRed:1.00 green:0.35 blue:0.35 alpha:1.0];
    }

    self.fpsLabel.text = text;
    self.fpsLabel.textColor = color;
}

- (void)onDisplayLink:(CADisplayLink *)link
{
    BOOL useSwaps = self.format != 0;
    CFTimeInterval now = useSwaps ? CACurrentMediaTime() : link.timestamp;
    if (self.windowStart <= 0.0) {
        if (useSwaps) {
            uint64_t frames;
            if (!readPresentedFrames(&frames)) {
                self.fpsLabel.text = @"--";
                self.lastShownValue = -1;
                return;
            }
            self.presentedStart = frames;
        }
        self.windowStart = now;
        self.frameCount = 0;
        return;
    }
    self.frameCount++;
    CFTimeInterval dt = now - self.windowStart;
    if (dt < 0.30) {
        return;
    }

    uint64_t count = self.frameCount;
    if (useSwaps) {
        uint64_t frames;
        if (!readPresentedFrames(&frames) || frames < self.presentedStart) {
            self.windowStart = 0.0;
            self.fpsLabel.text = @"--";
            self.lastShownValue = -1;
            return;
        }
        count = frames - self.presentedStart;
        self.presentedStart = frames;
    }
    double rawFps = (double)count / dt;
    NSInteger maxHz = self.window.windowScene
        ? self.window.windowScene.screen.maximumFramesPerSecond
        : UIScreen.mainScreen.maximumFramesPerSecond;
    if (maxHz < 60) {
        maxHz = 120;
    }

    NSInteger shown = (NSInteger)llround(rawFps);
    if (shown < 0) {
        shown = 0;
    } else if (shown > maxHz) {
        shown = maxHz;
    }

    self.windowStart = now;
    self.frameCount = 0;
    [self renderValue:shown];
}

@end

__attribute__((constructor))
static void
rw_fpsmeter_entry(void)
{
    @autoreleasepool {
        NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
        if (![bid isEqualToString:@"com.apple.springboard"]) {
            return;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [[RWFPSMeterManager sharedManager] start];
        });
    }
}
