// macOS notification delegate for OSC 7501. Rust resolves the pane on the UI thread.
#import <Foundation/Foundation.h>
#import <UserNotifications/UserNotifications.h>
#include <stdbool.h>

@interface CefiroNotifications : NSObject <UNUserNotificationCenterDelegate>
@property(nonatomic) void (*clicked)(uint64_t);
@property(nonatomic, copy) NSString *session;
@end

@implementation CefiroNotifications
- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completion {
    completion(UNNotificationPresentationOptionBanner);
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center
 didReceiveNotificationResponse:(UNNotificationResponse *)response
         withCompletionHandler:(void (^)(void))completion {
    NSDictionary *info = response.notification.request.content.userInfo;
    // Entity IDs are local to the current process.
    if ([response.actionIdentifier isEqualToString:UNNotificationDefaultActionIdentifier] &&
        [self.session isEqual:info[@"session"]]) {
        self.clicked([info[@"pane"] unsignedLongLongValue]);
    }
    completion();
}
@end

static CefiroNotifications *delegate;

bool cefiro_notifications_install(void (*clicked)(uint64_t)) {
    if (![[NSBundle mainBundle].bundlePath.pathExtension isEqualToString:@"app"] ||
        ![NSBundle mainBundle].bundleIdentifier) return false;
    delegate = [CefiroNotifications new];
    delegate.clicked = clicked;
    delegate.session = [NSUUID UUID].UUIDString;
    [UNUserNotificationCenter currentNotificationCenter].delegate = delegate;
    return true;
}

void cefiro_notify(uint64_t pane, const char *title, const char *body) {
    UNMutableNotificationContent *content = [UNMutableNotificationContent new];
    content.title = [NSString stringWithUTF8String:title];
    content.body = [NSString stringWithUTF8String:body];
    content.userInfo = @{@"pane": @(pane), @"session": delegate.session};
    UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
    [center requestAuthorizationWithOptions:UNAuthorizationOptionAlert completionHandler:^(BOOL ok, NSError *error) {
        if (!ok || error) return;
        NSString *identifier = [NSString stringWithFormat:@"program-%llu", (unsigned long long)pane];
        UNNotificationRequest *request = [UNNotificationRequest requestWithIdentifier:identifier content:content trigger:nil];
        [center addNotificationRequest:request withCompletionHandler:nil];
    }];
}
