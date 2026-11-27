#import "ScreenCaptureGuard.h"

#import <UIKit/UIKit.h>

@interface ScreenCaptureGuard ()
@property (nonatomic, assign) BOOL blocked;
@property (nonatomic, assign) BOOL screenshotPending;
@property (nonatomic, assign) BOOL recordingPending;
@property (nonatomic, assign) BOOL observing;
@property (nonatomic, strong, nullable) UITextField *secureField;
@end

@implementation ScreenCaptureGuard

+ (instancetype)shared
{
    static ScreenCaptureGuard *instance;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
      instance = [[ScreenCaptureGuard alloc] init];
    });
    return instance;
}

- (void)setBlocked:(BOOL)blocked
{
    self.blocked = blocked;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self applySecureOverlay:blocked];
    });
    if (blocked) {
        [self startObserving];
    }
}

- (BOOL)isBlocked
{
    return self.blocked;
}

- (void)startObserving
{
    if (self.observing) {
        return;
    }
    self.observing = YES;

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onScreenshot)
                                                 name:UIApplicationUserDidTakeScreenshotNotification
                                               object:nil];

    if (@available(iOS 11.0, *)) {
        [[NSNotificationCenter defaultCenter] addObserver:self
                                                 selector:@selector(onCapturedDidChange)
                                                     name:UIScreenCapturedDidChangeNotification
                                                   object:nil];
        if (UIScreen.mainScreen.isCaptured) {
            self.recordingPending = YES;
        }
    }
}

- (void)stopObserving
{
    if (!self.observing) {
        return;
    }
    self.observing = NO;
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)onScreenshot
{
    self.screenshotPending = YES;
}

- (void)onCapturedDidChange
{
    if (@available(iOS 11.0, *)) {
        if (UIScreen.mainScreen.isCaptured) {
            self.recordingPending = YES;
        }
    }
}

- (NSArray<FortressThreatResult *> *)consumeDetectionThreats
{
    NSMutableArray<FortressThreatResult *> *threats = [NSMutableArray array];

    if (self.screenshotPending) {
        self.screenshotPending = NO;
        FortressThreatResult *threat = [[FortressThreatResult alloc] init];
        threat.type = @"screenshot";
        threat.severity = @"medium";
        threat.message = @"Screenshot detected";
        threat.code = @"SCREENSHOT_DETECTED";
        threat.detector = @"ScreenCaptureGuard";
        threat.evidence = @{ @"flagSecure": @(self.blocked) };
        [threats addObject:threat];
    }

    if (self.recordingPending) {
        self.recordingPending = NO;
        FortressThreatResult *threat = [[FortressThreatResult alloc] init];
        threat.type = @"screen_recording";
        threat.severity = @"medium";
        threat.message = @"Screen recording / AirPlay capture detected";
        threat.code = @"SCREEN_RECORDING";
        threat.detector = @"ScreenCaptureGuard";
        threat.evidence = @{ @"flagSecure": @(self.blocked) };
        [threats addObject:threat];
    }

    return threats;
}

- (NSDictionary *)attestationSignals
{
    BOOL captured = NO;
    if (@available(iOS 11.0, *)) {
        captured = UIScreen.mainScreen.isCaptured;
    }
    return @{
        @"screenCaptureBlocked": @(self.blocked),
        @"screenCurrentlyCaptured": @(captured),
        @"screenshotDetectedPending": @(self.screenshotPending),
        @"recordingDetectedPending": @(self.recordingPending),
    };
}

- (void)applySecureOverlay:(BOOL)blocked
{
    UIWindow *window = nil;
    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) {
                continue;
            }
            for (UIWindow *candidate in ((UIWindowScene *)scene).windows) {
                if (candidate.isKeyWindow) {
                    window = candidate;
                    break;
                }
            }
            if (window != nil) {
                break;
            }
        }
    }
    if (window == nil) {
        window = UIApplication.sharedApplication.windows.firstObject;
    }
    if (window == nil) {
        return;
    }

    if (!blocked) {
        [self.secureField removeFromSuperview];
        self.secureField = nil;
        return;
    }

    if (self.secureField != nil) {
        return;
    }

    // Layer a secure UITextField so system screenshots/recordings blank sensitive UI.
    UITextField *field = [[UITextField alloc] initWithFrame:window.bounds];
    field.secureTextEntry = YES;
    field.userInteractionEnabled = NO;
    field.backgroundColor = [UIColor clearColor];
    field.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [window addSubview:field];
    [window sendSubviewToBack:field];
    self.secureField = field;
}

- (void)dealloc
{
    [self stopObserving];
}

@end
