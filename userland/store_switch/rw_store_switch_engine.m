/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 GIT-LINCC & contributors */
/* Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26 */
/*
 * Native iOS 26 App Store Multi-Account Hot Switcher Engine.
 *
 * Design principles:
 *  - Dynamically loads Accounts.framework + AppleMediaServices.framework at runtime
 *    (0 link-time PrivateFrameworks dependencies).
 *  - Strictly scoped to production non-local com.apple.account.iTunesStore accounts;
 *    NEVER touches iCloud (AppleAccount), AuthKit (idms), profile.bin, or apns_identity.p12.
 *  - Preserves inactive accounts' Keychain secureToken + per-UUID AMS cookies.sqlitedb:
 *      * Switching activates ONLY the target account via ACAccountStore saveAccount:,
 *        causing AMSAccountNotificationPlugin's _deactivateAllAccountsExcept: to flip
 *        the previous account to active=NO via updateAccountNoSave: (zero logout!).
 *      * Parking (for adding a new region account) arms a 15s single-account park_guard.json
 *        verified by accountsd's inject_store26.m hook after checking .hook_ready PID.
 *  - No background keepalive / polling / heartbeat switching.
 */

#import "rw_store_switch_engine.h"
#include "rw_store_switch_logic.h"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static NSString *const kRWStoreSwitchErrorDomain = @"com.redwood.storeswitch";
static NSString *const kRWiTunesStoreAccountType = @"com.apple.account.iTunesStore";
static NSString *const kRWAppStoreBundleID = @"com.apple.AppStore";

typedef int (*proc_pidpath_fn_t)(int pid, void *buffer, uint32_t buffersize);

static NSError *
rw_sw_make_error(NSInteger code, NSString *desc)
{
	return [NSError errorWithDomain:kRWStoreSwitchErrorDomain
	                           code:code
	                       userInfo:@{ NSLocalizedDescriptionKey: desc ?: @"unknown error" }];
}

static bool
rw_sw_ensure_state_dir(void)
{
	struct stat st;
	if (lstat(RW_SW_STATE_DIR, &st) == 0 && S_ISDIR(st.st_mode)) {
		return true;
	}
	if (mkdir(RW_SW_STATE_DIR, 0700) == 0 || errno == EEXIST) {
		(void)chmod(RW_SW_STATE_DIR, 0700);
		return true;
	}
	return false;
}

static bool
rw_sw_atomic_write(const char *path, const void *data, size_t len, mode_t mode)
{
	if (!rw_sw_ensure_state_dir()) return false;
	char tmp[256];
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%d.%lld", path, (int)getpid(), (long long)time(NULL));
	if (n <= 0 || (size_t)n >= sizeof(tmp)) return false;
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
	if (fd < 0) return false;
	const uint8_t *p = (const uint8_t *)data;
	size_t off = 0u;
	bool ok = true;
	while (off < len) {
		ssize_t w = write(fd, p + off, len - off);
		if (w < 0) {
			if (errno == EINTR) continue;
			ok = false;
			break;
		}
		off += (size_t)w;
	}
	if (ok && fsync(fd) != 0) ok = false;
	if (close(fd) != 0) ok = false;
	if (!ok) {
		unlink(tmp);
		return false;
	}
	(void)chmod(tmp, mode);
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return false;
	}
	return true;
}

static void
rw_sw_load_frameworks(void)
{
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		(void)dlopen("/System/Library/Frameworks/Accounts.framework/Accounts", RTLD_NOW | RTLD_GLOBAL);
		(void)dlopen("/System/Library/PrivateFrameworks/AppleMediaServices.framework/AppleMediaServices", RTLD_NOW | RTLD_GLOBAL);
		(void)dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_NOW | RTLD_GLOBAL);
		(void)dlopen("/System/Library/PrivateFrameworks/FrontBoardServices.framework/FrontBoardServices", RTLD_NOW | RTLD_GLOBAL);
	});
}

static id
rw_sw_shared_account_store(void)
{
	rw_sw_load_frameworks();
	Class cls = NSClassFromString(@"ACAccountStore");
	if (cls == Nil) return nil;
	SEL amsShared = sel_registerName("ams_sharedAccountStore");
	if ([cls respondsToSelector:amsShared]) {
		id s = ((id (*)(id, SEL))objc_msgSend)((id)cls, amsShared);
		if (s != nil) return s;
	}
	return ((id (*)(id, SEL))objc_msgSend)((id)cls, sel_registerName("defaultStore"));
}

static id
rw_sw_media_type(id store)
{
	SEL sel = sel_registerName("ams_mediaType");
	if (store != nil && [store respondsToSelector:sel]) {
		id mt = ((id (*)(id, SEL))objc_msgSend)(store, sel);
		if (mt != nil) return mt;
	}
	return @"com.apple.AppleMediaServices.accountmediatype.production";
}

static BOOL
rw_sw_acct_bool_sel(id obj, const char *selName)
{
	if (obj == nil || selName == NULL) return NO;
	SEL sel = sel_registerName(selName);
	if (![obj respondsToSelector:sel]) return NO;
	return ((BOOL (*)(id, SEL))objc_msgSend)(obj, sel);
}

static id
rw_sw_acct_id_sel(id obj, const char *selName)
{
	if (obj == nil || selName == NULL) return nil;
	SEL sel = sel_registerName(selName);
	if (![obj respondsToSelector:sel]) return nil;
	return ((id (*)(id, SEL))objc_msgSend)(obj, sel);
}

static BOOL
rw_sw_is_eligible_acaccount(id acct)
{
	if (acct == nil) return NO;
	id acctType = rw_sw_acct_id_sel(acct, "accountType");
	id typeId = rw_sw_acct_id_sel(acctType, "identifier");
	if (![typeId isKindOfClass:[NSString class]]) return NO;

	BOOL isLocal = rw_sw_acct_bool_sel(acct, "ams_isLocalAccount");
	if (!isLocal && [acct respondsToSelector:sel_registerName("accountPropertyForKey:")]) {
		id v = ((id (*)(id, SEL, id))objc_msgSend)(acct, sel_registerName("accountPropertyForKey:"), @"isLocalAccount");
		if ([v respondsToSelector:@selector(boolValue)] && [v boolValue]) isLocal = YES;
	}
	BOOL isSandbox = rw_sw_acct_bool_sel(acct, "ams_isSandboxAccount");
	return rw_sw_is_eligible_store_account([(NSString *)typeId UTF8String], isLocal ? true : false, isSandbox ? true : false) ? YES : NO;
}

static NSArray *
rw_sw_fetch_raw_itunes_accounts(id store)
{
	if (store == nil) return @[];
	SEL fetchAll = sel_registerName("ams_iTunesAccounts");
	if ([store respondsToSelector:fetchAll]) {
		id arr = ((id (*)(id, SEL))objc_msgSend)(store, fetchAll);
		if ([arr isKindOfClass:[NSArray class]]) return (NSArray *)arr;
	}
	SEL typeSel = sel_registerName("accountTypeWithAccountTypeIdentifier:");
	SEL acctsSel = sel_registerName("accountsWithAccountType:");
	if ([store respondsToSelector:typeSel] && [store respondsToSelector:acctsSel]) {
		id t = ((id (*)(id, SEL, id))objc_msgSend)(store, typeSel, kRWiTunesStoreAccountType);
		if (t != nil) {
			id arr = ((id (*)(id, SEL, id))objc_msgSend)(store, acctsSel, t);
			if ([arr isKindOfClass:[NSArray class]]) return (NSArray *)arr;
		}
	}
	return @[];
}

static BOOL
rw_sw_save_acaccount_sync(id store, id acct, NSError **errorOut)
{
	if (store == nil || acct == nil) {
		if (errorOut) *errorOut = rw_sw_make_error(100, @"invalid account store or account");
		return NO;
	}
	/*
	 * Prefer saveVerifiedAccount:withCompletionHandler: (verify=0) so local hot-switch
	 * and parking NEVER trigger a network AMSVerifyCredentialsTask round-trip.
	 */
	SEL saveSel = sel_registerName("saveVerifiedAccount:withCompletionHandler:");
	if (![store respondsToSelector:saveSel]) {
		saveSel = sel_registerName("saveAccount:withCompletionHandler:");
	}
	if (![store respondsToSelector:saveSel]) {
		if (errorOut) *errorOut = rw_sw_make_error(101, @"ACAccountStore missing saveAccount selector");
		return NO;
	}
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	__block BOOL ok = NO;
	__block NSError *saveErr = nil;
	void (^completion)(BOOL, NSError *) = ^(BOOL success, NSError *err) {
		ok = success;
		saveErr = err;
		dispatch_semaphore_signal(sem);
	};
	((void (*)(id, SEL, id, id))objc_msgSend)(store, saveSel, acct, completion);
	long timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 12LL * NSEC_PER_SEC));
	if (timedOut != 0) {
		if (errorOut) *errorOut = rw_sw_make_error(102, @"accountsd saveAccount timed out (12s)");
		return NO;
	}
	if (!ok && errorOut != NULL) {
		*errorOut = saveErr ?: rw_sw_make_error(103, @"saveAccount failed");
	}
	return ok;
}

static NSSet<NSString *> *
rw_sw_fetch_fairplay_user_prefixes(void)
{
	NSMutableSet<NSString *> *set = [NSMutableSet set];
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) return set;

	struct timeval tv = { 1, 500000 };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(6969);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
		close(fd);
		return set;
	}
	static const char kReq[] =
	    "GET /v1/fairplay/enroll_status HTTP/1.0\r\n"
	    "Host: 127.0.0.1:6969\r\n"
	    "Connection: close\r\n\r\n";
	ssize_t wr = write(fd, kReq, sizeof(kReq) - 1u);
	if (wr <= 0) {
		close(fd);
		return set;
	}
	NSMutableData *raw = [NSMutableData data];
	char buf[2048];
	while (raw.length < 32768u) {
		ssize_t nr = read(fd, buf, sizeof(buf));
		if (nr > 0) {
			[raw appendBytes:buf length:(NSUInteger)nr];
		} else if (nr < 0 && errno == EINTR) {
			continue;
		} else {
			break;
		}
	}
	close(fd);

	NSData *sep = [@"\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding];
	NSRange r = [raw rangeOfData:sep options:0 range:NSMakeRange(0, raw.length)];
	if (r.location == NSNotFound) return set;
	NSData *body = [raw subdataWithRange:NSMakeRange(r.location + r.length, raw.length - (r.location + r.length))];
	if (body.length == 0) return set;

	id obj = [NSJSONSerialization JSONObjectWithData:body options:0 error:nil];
	if ([obj isKindOfClass:[NSDictionary class]]) {
		id sels = ((NSDictionary *)obj)[@"selectors"];
		if ([sels isKindOfClass:[NSArray class]]) {
			for (id item in (NSArray *)sels) {
				if ([item isKindOfClass:[NSString class]]) {
					NSString *s = [(NSString *)item lowercaseString];
					if (s.length >= 9) {
						unichar sepChar = [s characterAtIndex:8];
						if (sepChar == ':' || sepChar == '_') {
							[set addObject:[s substringToIndex:8]];
						}
					}
				}
			}
		}
	}
	return set;
}

static BOOL
rw_sw_find_proc_pids(const char *exactName, pid_t *pidsOut, size_t maxPids, size_t *countOut, BOOL allowlistOnly)
{
	if (countOut) *countOut = 0u;
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
	size_t sz = 0u;
	if (sysctl(mib, 3, NULL, &sz, NULL, 0) != 0 || sz == 0u) return NO;
	sz += sz / 4u + 4096u;
	struct kinfo_proc *procs = (struct kinfo_proc *)malloc(sz);
	if (procs == NULL) return NO;
	if (sysctl(mib, 3, procs, &sz, NULL, 0) != 0) {
		free(procs);
		return NO;
	}
	proc_pidpath_fn_t fn_pidpath = (proc_pidpath_fn_t)dlsym(RTLD_DEFAULT, "proc_pidpath");
	size_t nprocs = sz / sizeof(struct kinfo_proc);
	size_t found = 0u;
	pid_t selfPid = getpid();
	for (size_t i = 0u; i < nprocs; i++) {
		pid_t pid = procs[i].kp_proc.p_pid;
		if (pid <= 1 || pid == selfPid) continue;
		char pathbuf[1024];
		const char *name = procs[i].kp_proc.p_comm;
		if (fn_pidpath != NULL && fn_pidpath((int)pid, pathbuf, (uint32_t)sizeof(pathbuf)) > 0) {
			const char *sl = strrchr(pathbuf, '/');
			name = (sl != NULL && sl[1] != '\0') ? (sl + 1) : pathbuf;
		}
		BOOL match = NO;
		if (exactName != NULL) {
			match = (strcmp(name, exactName) == 0);
		} else if (allowlistOnly) {
			match = rw_sw_is_bounceable_store_proc(name) ? YES : NO;
		}
		if (match) {
			if (pidsOut != NULL && found < maxPids) {
				pidsOut[found] = pid;
			}
			found++;
		}
	}
	free(procs);
	if (countOut) *countOut = found;
	return YES;
}

static void
rw_sw_bounce_store_daemons(void)
{
	pid_t pids[64];
	size_t count = 0u;
	if (!rw_sw_find_proc_pids(NULL, pids, 64u, &count, YES) || count == 0u) {
		return;
	}
	if (count > 64u) count = 64u;
	for (size_t i = 0u; i < count; i++) {
		(void)kill(pids[i], SIGTERM);
	}
	/* Poll up to 1.2s for clean exit */
	for (int round = 0; round < 12; round++) {
		BOOL anyAlive = NO;
		for (size_t i = 0u; i < count; i++) {
			if (pids[i] > 1 && kill(pids[i], 0) == 0) {
				anyAlive = YES;
				break;
			}
		}
		if (!anyAlive) return;
		usleep(100000);
	}
	for (size_t i = 0u; i < count; i++) {
		if (pids[i] > 1 && kill(pids[i], 0) == 0) {
			(void)kill(pids[i], SIGKILL);
		}
	}
	usleep(120000);
}

@implementation RWStoreAccountSlot

- (NSDictionary *)toJSONDictionary
{
	return @{
		@"identifier": self.identifier ?: @"",
		@"masked_username": self.maskedUsername ?: @"",
		@"alias": self.alias ?: @"",
		@"display_title": self.displayTitle ?: @"",
		@"storefront": self.storefront ?: @"",
		@"storefront_prefix": self.storefrontPrefix ?: @"",
		@"region_code": self.regionCode ?: @"",
		@"region_name": self.regionName ?: @"",
		@"region_flag": self.regionFlag ?: @"",
		@"fairplay_user_id": [NSString stringWithFormat:@"%08x", self.fairplayUserId],
		@"active": @(self.active),
		@"authenticated": @(self.authenticated),
		@"has_secure_token": @(self.hasSecureToken),
		@"has_cookies": @(self.hasCookies),
		@"has_fairplay_cred": @(self.hasFairPlayCred),
	};
}

@end

@implementation RWStoreSwitchEngine

+ (instancetype)sharedEngine
{
	static RWStoreSwitchEngine *inst = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		inst = [[RWStoreSwitchEngine alloc] init];
	});
	return inst;
}

+ (void)dropToMobileIfRoot
{
	if (getuid() == 0) {
		(void)setgid(501);
		(void)setuid(501);
		(void)setenv("HOME", "/var/mobile", 1);
		(void)setenv("USER", "mobile", 1);
	}
}

- (NSMutableDictionary *)loadConfigDict
{
	NSData *d = [NSData dataWithContentsOfFile:@RW_SW_CONFIG_FILE];
	if (d.length > 0) {
		id obj = [NSJSONSerialization JSONObjectWithData:d options:NSJSONReadingMutableContainers error:nil];
		if ([obj isKindOfClass:[NSMutableDictionary class]]) {
			return (NSMutableDictionary *)obj;
		}
	}
	return [NSMutableDictionary dictionary];
}

- (BOOL)saveConfigDict:(NSDictionary *)dict error:(NSError **)errorOut
{
	NSData *json = [NSJSONSerialization dataWithJSONObject:dict options:NSJSONWritingPrettyPrinted error:errorOut];
	if (json.length == 0) return NO;
	if (!rw_sw_atomic_write(RW_SW_CONFIG_FILE, json.bytes, json.length, 0600)) {
		if (errorOut) *errorOut = rw_sw_make_error(110, @"failed to persist switcher config");
		return NO;
	}
	return YES;
}

- (BOOL)quickFlipEnabled
{
	NSDictionary *cfg = [self loadConfigDict];
	id v = cfg[@"quick_flip_on_launch"];
	return [v respondsToSelector:@selector(boolValue)] && [v boolValue];
}

- (BOOL)setQuickFlipEnabled:(BOOL)enabled error:(NSError **)errorOut
{
	NSMutableDictionary *cfg = [self loadConfigDict];
	cfg[@"quick_flip_on_launch"] = @(enabled);
	return [self saveConfigDict:cfg error:errorOut];
}

- (BOOL)setAlias:(NSString *)alias forIdentifier:(NSString *)identifier error:(NSError **)errorOut
{
	if (identifier.length == 0 || !rw_sw_valid_uuid_id(identifier.UTF8String)) {
		if (errorOut) *errorOut = rw_sw_make_error(111, @"invalid account identifier");
		return NO;
	}
	NSMutableDictionary *cfg = [self loadConfigDict];
	NSMutableDictionary *aliases = [cfg[@"aliases"] isKindOfClass:[NSDictionary class]]
	    ? [cfg[@"aliases"] mutableCopy] : [NSMutableDictionary dictionary];
	if (alias == nil || alias.length == 0) {
		[aliases removeObjectForKey:identifier];
	} else {
		char clean[96];
		if (!rw_sw_sanitize_alias(alias.UTF8String, clean, sizeof(clean))) {
			if (errorOut) *errorOut = rw_sw_make_error(112, @"alias cannot be empty after sanitization");
			return NO;
		}
		aliases[identifier] = [NSString stringWithUTF8String:clean];
	}
	cfg[@"aliases"] = aliases;
	return [self saveConfigDict:cfg error:errorOut];
}

- (NSString *)currentOverrideStorefront
{
	NSString *s = [NSString stringWithContentsOfFile:@RW_SW_STOREFRONT_FILE encoding:NSUTF8StringEncoding error:nil];
	if (s.length == 0) {
		s = [NSString stringWithContentsOfFile:@RW_SW_LEGACY_SF_FILE encoding:NSUTF8StringEncoding error:nil];
	}
	if (s.length == 0) return @"";
	NSString *trim = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
	return rw_sw_valid_storefront(trim.UTF8String) ? trim : @"";
}

- (NSArray<RWStoreAccountSlot *> *)listAccounts:(NSError **)errorOut
{
	id store = rw_sw_shared_account_store();
	if (store == nil) {
		if (errorOut) *errorOut = rw_sw_make_error(200, @"unable to acquire ACAccountStore");
		return @[];
	}
	NSDictionary *cfg = [self loadConfigDict];
	NSDictionary *aliases = [cfg[@"aliases"] isKindOfClass:[NSDictionary class]] ? cfg[@"aliases"] : @{};
	NSSet<NSString *> *fpPrefixes = rw_sw_fetch_fairplay_user_prefixes();
	NSArray *raw = rw_sw_fetch_raw_itunes_accounts(store);

	NSMutableArray<RWStoreAccountSlot *> *out = [NSMutableArray array];
	for (id acct in raw) {
		if (!rw_sw_is_eligible_acaccount(acct)) continue;
		NSString *ident = rw_sw_acct_id_sel(acct, "identifier");
		if (![ident isKindOfClass:[NSString class]] || !rw_sw_valid_uuid_id(ident.UTF8String)) continue;

		RWStoreAccountSlot *slot = [[RWStoreAccountSlot alloc] init];
		slot.identifier = ident;

		NSString *uname = rw_sw_acct_id_sel(acct, "username");
		char masked[96];
		rw_sw_mask_username([uname isKindOfClass:[NSString class]] ? uname.UTF8String : NULL, masked, sizeof(masked));
		slot.maskedUsername = [NSString stringWithUTF8String:masked];

		NSString *al = aliases[ident];
		slot.alias = [al isKindOfClass:[NSString class]] ? al : @"";

		id sfObj = rw_sw_acct_id_sel(acct, "ams_storefront");
		if (![sfObj isKindOfClass:[NSString class]] && [acct respondsToSelector:sel_registerName("accountPropertyForKey:")]) {
			sfObj = ((id (*)(id, SEL, id))objc_msgSend)(acct, sel_registerName("accountPropertyForKey:"), @"storefrontID");
		}
		NSString *sf = [sfObj isKindOfClass:[NSString class]] ? (NSString *)sfObj : @"";
		slot.storefront = sf;
		char pfx[16] = "";
		if (rw_sw_extract_storefront_prefix(sf.UTF8String, pfx)) {
			slot.storefrontPrefix = [NSString stringWithUTF8String:pfx];
		} else {
			slot.storefrontPrefix = @"";
		}
		const rw_sw_region_t *reg = rw_sw_lookup_region(sf.UTF8String);
		if (reg != NULL) {
			slot.regionCode = [NSString stringWithUTF8String:reg->code];
			slot.regionName = [NSString stringWithUTF8String:reg->zh_name];
			slot.regionFlag = [NSString stringWithUTF8String:reg->flag];
		} else {
			slot.regionCode = @"INTL";
			slot.regionName = slot.storefrontPrefix.length > 0
			    ? [NSString stringWithFormat:@"区域 %@", slot.storefrontPrefix]
			    : @"未知区域";
			slot.regionFlag = @"🌐";
		}

		id dsidObj = rw_sw_acct_id_sel(acct, "ams_DSID");
		if (dsidObj == nil && [acct respondsToSelector:sel_registerName("accountPropertyForKey:")]) {
			dsidObj = ((id (*)(id, SEL, id))objc_msgSend)(acct, sel_registerName("accountPropertyForKey:"), @"dsid");
		}
		if ([dsidObj respondsToSelector:@selector(unsignedLongLongValue)]) {
			slot.dsid = [dsidObj unsignedLongLongValue];
			slot.fairplayUserId = (uint32_t)(slot.dsid & 0xffffffffULL);
		}
		NSString *uidHex = [NSString stringWithFormat:@"%08x", slot.fairplayUserId];
		slot.hasFairPlayCred = (slot.fairplayUserId != 0u && [fpPrefixes containsObject:uidHex]);

		slot.active = rw_sw_acct_bool_sel(acct, "isActive");
		slot.authenticated = rw_sw_acct_bool_sel(acct, "isAuthenticated");

		NSArray *amsCookies = rw_sw_acct_id_sel(acct, "ams_cookies");
		BOOL hasCookieList = ([amsCookies isKindOfClass:[NSArray class]] && amsCookies.count > 0);
		BOOL hasSessionCookie = NO;
		if (hasCookieList) {
			for (id c in amsCookies) {
				if ([c isKindOfClass:[NSHTTPCookie class]]) {
					NSString *cn = [(NSHTTPCookie *)c name];
					if ([cn isEqualToString:@"X-Token"] ||
					    [cn hasPrefix:@"mz_at0"] ||
					    [cn isEqualToString:@"itspod"] ||
					    [cn isEqualToString:@"hsaccnt"]) {
						hasSessionCookie = YES;
						break;
					}
				}
			}
		}
		slot.hasCookies = hasCookieList;

		BOOL hasTok = NO;
		SEL tokSel = sel_registerName("ams_secureTokenForAccount:");
		if ([store respondsToSelector:tokSel]) {
			id tok = ((id (*)(id, SEL, id))objc_msgSend)(store, tokSel, acct);
			if ([tok isKindOfClass:[NSString class]] && [(NSString *)tok length] > 0) hasTok = YES;
		}
		if (!hasTok) {
			id tok = rw_sw_acct_id_sel(acct, "ams_secureToken");
			if ([tok isKindOfClass:[NSString class]] && [(NSString *)tok length] > 0) hasTok = YES;
		}
		if (!hasTok && slot.authenticated && (hasSessionCookie || hasCookieList)) {
			/* iOS 26 AMS stores active App Store session tokens inside isolated per-account AMSCookieDatabase. */
			hasTok = YES;
		}
		slot.hasSecureToken = hasTok;

		if (slot.alias.length > 0) {
			slot.displayTitle = [NSString stringWithFormat:@"%@ %@ (%@)", slot.regionFlag, slot.alias, slot.regionName];
		} else {
			slot.displayTitle = [NSString stringWithFormat:@"%@ %@ (%@)", slot.regionFlag, slot.regionName, slot.regionCode];
		}
		[out addObject:slot];
	}

	[out sortUsingComparator:^NSComparisonResult(RWStoreAccountSlot *a, RWStoreAccountSlot *b) {
		if (a.active != b.active) return a.active ? NSOrderedAscending : NSOrderedDescending;
		return [a.identifier compare:b.identifier];
	}];
	return out;
}

- (RWStoreAccountSlot *)resolveSelector:(NSString *)selector
                                inSlots:(NSArray<RWStoreAccountSlot *> *)slots
                                  error:(NSError **)errorOut
{
	if (slots.count == 0) {
		if (errorOut) *errorOut = rw_sw_make_error(201, @"no App Store accounts found");
		return nil;
	}
	size_t n = slots.count;
	rw_sw_slot_view_t *views = (rw_sw_slot_view_t *)calloc(n, sizeof(rw_sw_slot_view_t));
	if (views == NULL) return nil;
	for (size_t i = 0u; i < n; i++) {
		RWStoreAccountSlot *s = slots[i];
		views[i].identifier = s.identifier.UTF8String;
		views[i].alias = s.alias.UTF8String;
		views[i].storefront = s.storefront.UTF8String;
		views[i].region_code = s.regionCode.UTF8String;
		views[i].active = s.active ? true : false;
		views[i].authenticated = s.authenticated ? true : false;
		views[i].has_token = s.hasSecureToken ? true : false;
	}
	int idx = rw_sw_match_selector(views, n, selector.UTF8String);
	free(views);
	if (idx == -2) {
		if (errorOut) *errorOut = rw_sw_make_error(202, [NSString stringWithFormat:@"selector '%@' matches multiple accounts; use index, alias, or UUID prefix", selector]);
		return nil;
	}
	if (idx < 0 || (size_t)idx >= n) {
		if (errorOut) *errorOut = rw_sw_make_error(203, [NSString stringWithFormat:@"no App Store account matching '%@'", selector]);
		return nil;
	}
	return slots[(NSUInteger)idx];
}

- (void)syncLocalStorefront:(NSString *)storefront inStore:(id)store
{
	if (storefront.length == 0 || !rw_sw_valid_storefront(storefront.UTF8String)) return;
	NSString *line = [storefront stringByAppendingString:@"\n"];
	NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
	(void)rw_sw_atomic_write(RW_SW_STOREFRONT_FILE, data.bytes, data.length, 0644);

	if (store == nil) return;
	id localAcct = rw_sw_acct_id_sel(store, "ams_localiTunesAccount");
	if (localAcct != nil) {
		NSString *curSf = rw_sw_acct_id_sel(localAcct, "ams_storefront");
		if (![curSf isKindOfClass:[NSString class]] || ![curSf isEqualToString:storefront]) {
			SEL setSfMedia = sel_registerName("ams_setStorefront:forMediaType:");
			if ([localAcct respondsToSelector:setSfMedia]) {
				((void (*)(id, SEL, id, id))objc_msgSend)(localAcct, setSfMedia, storefront, rw_sw_media_type(store));
			} else if ([localAcct respondsToSelector:sel_registerName("setAccountProperty:forKey:")]) {
				((void (*)(id, SEL, id, id))objc_msgSend)(localAcct, sel_registerName("setAccountProperty:forKey:"), storefront, @"storefrontID");
			}
			(void)rw_sw_save_acaccount_sync(store, localAcct, NULL);
		}
	}
}

- (BOOL)openAppStore
{
	rw_sw_load_frameworks();
	Class wsCls = NSClassFromString(@"LSApplicationWorkspace");
	if (wsCls != Nil) {
		SEL defSel = sel_registerName("defaultWorkspace");
		SEL openSel = sel_registerName("openApplicationWithBundleID:");
		if ([wsCls respondsToSelector:defSel]) {
			id ws = ((id (*)(id, SEL))objc_msgSend)((id)wsCls, defSel);
			if (ws != nil && [ws respondsToSelector:openSel]) {
				BOOL ok = ((BOOL (*)(id, SEL, id))objc_msgSend)(ws, openSel, kRWAppStoreBundleID);
				if (ok) return YES;
			}
		}
	}
	if (access("/jb/usr/bin/uiopen", X_OK) == 0) {
		pid_t pid = 0;
		char *argv[] = { (char *)"/jb/usr/bin/uiopen", (char *)"--bundleid", (char *)"com.apple.AppStore", NULL };
		if (posix_spawn(&pid, "/jb/usr/bin/uiopen", NULL, NULL, argv, environ) == 0 && pid > 0) {
			int st = 0;
			(void)waitpid(pid, &st, 0);
			return WIFEXITED(st) && WEXITSTATUS(st) == 0;
		}
	}
	return NO;
}

- (BOOL)switchToIdentifier:(NSString *)identifier
                   openApp:(BOOL)openApp
             bounceDaemons:(BOOL)bounceDaemons
                     error:(NSError **)errorOut
{
	if (identifier.length == 0 || !rw_sw_valid_uuid_id(identifier.UTF8String)) {
		if (errorOut) *errorOut = rw_sw_make_error(210, @"invalid target account identifier");
		return NO;
	}
	id store = rw_sw_shared_account_store();
	if (store == nil) {
		if (errorOut) *errorOut = rw_sw_make_error(211, @"unable to acquire ACAccountStore");
		return NO;
	}
	NSArray *raw = rw_sw_fetch_raw_itunes_accounts(store);
	id targetAcct = nil;
	id oldActiveAcct = nil;
	for (id acct in raw) {
		if (!rw_sw_is_eligible_acaccount(acct)) continue;
		NSString *ident = rw_sw_acct_id_sel(acct, "identifier");
		if ([ident isKindOfClass:[NSString class]] && [ident isEqualToString:identifier]) {
			targetAcct = acct;
		} else if (oldActiveAcct == nil && rw_sw_acct_bool_sel(acct, "isActive")) {
			oldActiveAcct = acct;
		}
	}
	if (targetAcct == nil) {
		if (errorOut) *errorOut = rw_sw_make_error(212, @"target iTunesStore account not found");
		return NO;
	}

	NSString *targetSf = rw_sw_acct_id_sel(targetAcct, "ams_storefront");
	if (![targetSf isKindOfClass:[NSString class]] && [targetAcct respondsToSelector:sel_registerName("accountPropertyForKey:")]) {
		targetSf = ((id (*)(id, SEL, id))objc_msgSend)(targetAcct, sel_registerName("accountPropertyForKey:"), @"storefrontID");
	}
	BOOL alreadyActive = rw_sw_acct_bool_sel(targetAcct, "isActive");

	if (!alreadyActive) {
		/*
		 * Fail-closed safety gate: on iOS 26 (23G90), activating targetAcct triggers
		 * AMSAccountNotificationPlugin _deactivateAllAccountsExcept: which invokes
		 * _removeAuthenticationStateForAccount: + _logoutOfAccount: + AMSLogoutTask
		 * on oldActiveAcct asynchronously on _processingQueue. Arm a 10s single-UUID
		 * park_guard.json scoped strictly to oldActiveAcct BEFORE saving targetAcct!
		 */
		if (oldActiveAcct != nil) {
			pid_t acdPid = 0;
			if (![self isParkGuardHookReady:&acdPid]) {
				if (errorOut) {
					*errorOut = rw_sw_make_error(213,
					    [NSString stringWithFormat:
					        @"安全驻留保护钩子尚未在当前 accountsd (pid=%d) 生效；为防止切换时误登出当前账号并清除其 Token/Cookie，已阻止切换。",
					        (int)acdPid]);
				}
				return NO;
			}
			NSString *oldIdent = rw_sw_acct_id_sel(oldActiveAcct, "identifier");
			if (![oldIdent isKindOfClass:[NSString class]] || !rw_sw_valid_uuid_id(oldIdent.UTF8String)) {
				if (errorOut) *errorOut = rw_sw_make_error(214, @"active account identifier invalid");
				return NO;
			}
			char guardBuf[160];
			int64_t expires = (int64_t)time(NULL) + 10LL;
			if (!rw_sw_format_park_guard(oldIdent.UTF8String, expires, guardBuf, sizeof(guardBuf)) ||
			    !rw_sw_atomic_write(RW_SW_PARK_GUARD_FILE, guardBuf, strlen(guardBuf), 0600)) {
				if (errorOut) *errorOut = rw_sw_make_error(215, @"failed to arm switch park guard");
				return NO;
			}
		}

		if ([targetAcct respondsToSelector:sel_registerName("setActive:")]) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(targetAcct, sel_registerName("setActive:"), YES);
		}
		SEL setActMedia = sel_registerName("ams_setActive:forMediaType:");
		if ([targetAcct respondsToSelector:setActMedia]) {
			((void (*)(id, SEL, BOOL, id))objc_msgSend)(targetAcct, setActMedia, YES, rw_sw_media_type(store));
		}
		NSError *saveErr = nil;
		if (!rw_sw_save_acaccount_sync(store, targetAcct, &saveErr)) {
			if (oldActiveAcct != nil) {
				unlink(RW_SW_PARK_GUARD_FILE);
			}
			if (errorOut) *errorOut = saveErr;
			return NO;
		}
		/*
		 * Keep the 10s single-UUID guard intact (do NOT prematurely unlink) so trailing
		 * async _processingQueue logout callbacks on oldActiveAcct remain blocked.
		 */
		if (oldActiveAcct != nil) {
			usleep(600000);
		}
	}

	if ([targetSf isKindOfClass:[NSString class]] && targetSf.length > 0) {
		[self syncLocalStorefront:targetSf inStore:store];
	}
	if (bounceDaemons && !alreadyActive) {
		rw_sw_bounce_store_daemons();
	}
	if (openApp) {
		(void)[self openAppStore];
	}
	return YES;
}

- (BOOL)flipAccountAndOpenApp:(BOOL)openApp
                bounceDaemons:(BOOL)bounceDaemons
                  switchedOut:(RWStoreAccountSlot **)switchedOut
                        error:(NSError **)errorOut
{
	NSError *err = nil;
	NSArray<RWStoreAccountSlot *> *slots = [self listAccounts:&err];
	if (slots.count < 2) {
		if (errorOut) {
			*errorOut = err ?: rw_sw_make_error(220, @"至少需要保存 2 个 App Store 账号才能使用一键互切（请先点击「添加新地区账号」）");
		}
		return NO;
	}
	size_t n = slots.count;
	rw_sw_slot_view_t *views = (rw_sw_slot_view_t *)calloc(n, sizeof(rw_sw_slot_view_t));
	if (views == NULL) return NO;
	for (size_t i = 0u; i < n; i++) {
		RWStoreAccountSlot *s = slots[i];
		views[i].identifier = s.identifier.UTF8String;
		views[i].active = s.active ? true : false;
		views[i].authenticated = s.authenticated ? true : false;
		views[i].has_token = s.hasSecureToken ? true : false;
	}
	int targetIdx = rw_sw_pick_quick_flip_target(views, n);
	free(views);
	if (targetIdx < 0 || (size_t)targetIdx >= n) {
		if (errorOut) *errorOut = rw_sw_make_error(221, @"no alternate account available");
		return NO;
	}
	RWStoreAccountSlot *target = slots[(NSUInteger)targetIdx];
	if (![self switchToIdentifier:target.identifier openApp:openApp bounceDaemons:bounceDaemons error:errorOut]) {
		return NO;
	}
	if (switchedOut != NULL) *switchedOut = target;
	return YES;
}

- (BOOL)isParkGuardHookReady:(pid_t *)accountsdPidOut
{
	if (accountsdPidOut != NULL) *accountsdPidOut = 0;
	pid_t livePids[8];
	size_t liveCnt = 0u;
	if (!rw_sw_find_proc_pids("accountsd", livePids, 8u, &liveCnt, NO) || liveCnt == 0u) {
		return NO;
	}
	pid_t livePid = livePids[0];
	if (accountsdPidOut != NULL) *accountsdPidOut = livePid;

	NSString *txt = [NSString stringWithContentsOfFile:@RW_SW_HOOK_READY_FILE encoding:NSUTF8StringEncoding error:nil];
	if (txt.length == 0) return NO;
	long long readyPid = [[txt stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] longLongValue];
	return (readyPid > 1LL && (pid_t)readyPid == livePid);
}

- (BOOL)parkActiveAccountAndOpenApp:(BOOL)openApp error:(NSError **)errorOut
{
	pid_t acdPid = 0;
	if (![self isParkGuardHookReady:&acdPid]) {
		if (errorOut) {
			*errorOut = rw_sw_make_error(230,
			    [NSString stringWithFormat:
			        @"安全驻留保护钩子尚未在当前 accountsd (pid=%d) 生效；为防止误触发远程退出并清除当前账号 Token，已拒绝操作。请刷入/重启至包含最新 libredwood26_store.dylib 的镜像后再试。",
			        (int)acdPid]);
		}
		return NO;
	}

	id store = rw_sw_shared_account_store();
	if (store == nil) {
		if (errorOut) *errorOut = rw_sw_make_error(231, @"unable to acquire ACAccountStore");
		return NO;
	}
	NSArray *raw = rw_sw_fetch_raw_itunes_accounts(store);
	id activeAcct = nil;
	for (id acct in raw) {
		if (!rw_sw_is_eligible_acaccount(acct)) continue;
		if (rw_sw_acct_bool_sel(acct, "isActive")) {
			activeAcct = acct;
			break;
		}
	}
	if (activeAcct == nil) {
		/* Already parked (no active iTunesStore account); clear stale storefront override and open App Store. */
		(void)unlink(RW_SW_STOREFRONT_FILE);
		if (openApp) (void)[self openAppStore];
		return YES;
	}
	NSString *ident = rw_sw_acct_id_sel(activeAcct, "identifier");
	if (![ident isKindOfClass:[NSString class]] || !rw_sw_valid_uuid_id(ident.UTF8String)) {
		if (errorOut) *errorOut = rw_sw_make_error(232, @"active account identifier invalid");
		return NO;
	}

	char guardBuf[160];
	int64_t expires = (int64_t)time(NULL) + 10LL;
	if (!rw_sw_format_park_guard(ident.UTF8String, expires, guardBuf, sizeof(guardBuf))) {
		if (errorOut) *errorOut = rw_sw_make_error(233, @"failed to build park guard");
		return NO;
	}
	if (!rw_sw_atomic_write(RW_SW_PARK_GUARD_FILE, guardBuf, strlen(guardBuf), 0600)) {
		if (errorOut) *errorOut = rw_sw_make_error(234, @"failed to arm park guard file");
		return NO;
	}

	BOOL saved = NO;
	NSError *saveErr = nil;
	if ([activeAcct respondsToSelector:sel_registerName("setActive:")]) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(activeAcct, sel_registerName("setActive:"), NO);
	}
	SEL setActMedia = sel_registerName("ams_setActive:forMediaType:");
	if ([activeAcct respondsToSelector:setActMedia]) {
		((void (*)(id, SEL, BOOL, id))objc_msgSend)(activeAcct, setActMedia, NO, rw_sw_media_type(store));
	}
	saved = rw_sw_save_acaccount_sync(store, activeAcct, &saveErr);
	if (!saved) {
		unlink(RW_SW_PARK_GUARD_FILE);
		if (errorOut) *errorOut = saveErr ?: rw_sw_make_error(235, @"park saveAccount failed");
		return NO;
	}
	/* Keep the 10s single-UUID guard intact so async _processingQueue logout callbacks stay blocked. */
	usleep(600000);

	/* Clear pinned storefront override while parked so a different-region sign-in starts clean. */
	(void)unlink(RW_SW_STOREFRONT_FILE);

	rw_sw_bounce_store_daemons();
	if (openApp) {
		(void)[self openAppStore];
	}
	return YES;
}

@end
