/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 GIT-LINCC & contributors */
/* Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26 */
#ifndef RW_STORE_SWITCH_ENGINE_H
#define RW_STORE_SWITCH_ENGINE_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface RWStoreAccountSlot : NSObject
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *maskedUsername;
@property (nonatomic, copy) NSString *alias;
@property (nonatomic, copy) NSString *storefront;
@property (nonatomic, copy) NSString *storefrontPrefix;
@property (nonatomic, copy) NSString *regionCode;
@property (nonatomic, copy) NSString *regionName;
@property (nonatomic, copy) NSString *regionFlag;
@property (nonatomic, assign) uint64_t dsid;
@property (nonatomic, assign) uint32_t fairplayUserId;
@property (nonatomic, assign) BOOL active;
@property (nonatomic, assign) BOOL authenticated;
@property (nonatomic, assign) BOOL hasSecureToken;
@property (nonatomic, assign) BOOL hasCookies;
@property (nonatomic, assign) BOOL hasFairPlayCred;
@property (nonatomic, copy) NSString *displayTitle;
- (NSDictionary *)toJSONDictionary;
@end

@interface RWStoreSwitchEngine : NSObject

+ (instancetype)sharedEngine;

/* Ensure CLI running as root drops to mobile (uid 501) so Accounts/Keychain/LS match AppStore. */
+ (void)dropToMobileIfRoot;

- (NSArray<RWStoreAccountSlot *> *)listAccounts:(NSError * _Nullable * _Nullable)errorOut;
- (nullable RWStoreAccountSlot *)resolveSelector:(NSString *)selector
                                        inSlots:(NSArray<RWStoreAccountSlot *> *)slots
                                          error:(NSError * _Nullable * _Nullable)errorOut;

- (BOOL)switchToIdentifier:(NSString *)identifier
                   openApp:(BOOL)openApp
             bounceDaemons:(BOOL)bounceDaemons
                     error:(NSError * _Nullable * _Nullable)errorOut;

- (BOOL)flipAccountAndOpenApp:(BOOL)openApp
                bounceDaemons:(BOOL)bounceDaemons
                  switchedOut:(RWStoreAccountSlot * _Nullable * _Nullable)switchedOut
                        error:(NSError * _Nullable * _Nullable)errorOut;

- (BOOL)parkActiveAccountAndOpenApp:(BOOL)openApp
                              error:(NSError * _Nullable * _Nullable)errorOut;

- (BOOL)isParkGuardHookReady:(pid_t * _Nullable)accountsdPidOut;
- (BOOL)openAppStore;

- (BOOL)setAlias:(nullable NSString *)alias
   forIdentifier:(NSString *)identifier
           error:(NSError * _Nullable * _Nullable)errorOut;

- (BOOL)quickFlipEnabled;
- (BOOL)setQuickFlipEnabled:(BOOL)enabled error:(NSError * _Nullable * _Nullable)errorOut;
- (NSString *)currentOverrideStorefront;

@end

NS_ASSUME_NONNULL_END

#endif /* RW_STORE_SWITCH_ENGINE_H */
