#import <Foundation/Foundation.h>

#import "FortressThreatResult.h"

NS_ASSUME_NONNULL_BEGIN

@interface ScreenCaptureGuard : NSObject

+ (instancetype)shared;
- (void)setBlocked:(BOOL)blocked;
- (BOOL)isBlocked;
- (void)startObserving;
- (void)stopObserving;
- (NSArray<FortressThreatResult *> *)consumeDetectionThreats;
- (NSDictionary *)attestationSignals;

@end

NS_ASSUME_NONNULL_END
