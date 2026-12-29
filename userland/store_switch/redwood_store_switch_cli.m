/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (c) 2026 GIT-LINCC & contributors */
/* Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26 */
/*
 * CLI frontend: /redwood/bin/redwood_store_switch
 * Controls multi-region App Store account hot-switching cleanly from terminal / hot.py.
 */
#import "rw_store_switch_engine.h"
#include "rw_store_switch_logic.h"

#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static void
print_usage(void)
{
	fprintf(stderr,
	    "Usage: redwood_store_switch <command> [args]\n"
	    "Commands:\n"
	    "  list [--json]                     List saved App Store (iTunesStore) accounts\n"
	    "  status [--json]                   Show active slot, hook readiness, and storefront\n"
	    "  switch <sel> [--open] [--no-bounce]\n"
	    "                                    Hot-switch to index/alias/region(CN|TW|US|JP)/UUID\n"
	    "  flip [--open] [--no-bounce]       Quick-flip to the next saved region account\n"
	    "  park [--open]                     Safe-park current account (keep token/cookies) to sign into a new region\n"
	    "  alias <sel> <name>                Assign a custom label (pass \"\" to clear)\n"
	    "  quick-flip <on|off>               Toggle Home Screen icon 1-tap instant flip mode\n"
	    "  install-app                       Sync /redwood/apps/RedwoodStoreSwitch.app -> /var/jb/Applications & uicache\n"
	    "  open                              Open native App Store\n");
}

static int
cmd_install_app_root(void)
{
	if (getuid() != 0) {
		fprintf(stderr, "error: install-app requires root\n");
		return 1;
	}
	if (access("/redwood/apps/RedwoodStoreSwitch.app/RedwoodStoreSwitch", X_OK) != 0) {
		fprintf(stderr, "error: /redwood/apps/RedwoodStoreSwitch.app not found\n");
		return 1;
	}
	const char *script =
	    "export PATH=/jb/usr/bin:/jb/bin:/usr/bin:/bin; "
	    "mkdir -p /private/var/jb/Applications && "
	    "rm -rf /private/var/jb/Applications/RedwoodStoreSwitch.app && "
	    "cp -Rp /redwood/apps/RedwoodStoreSwitch.app /private/var/jb/Applications/RedwoodStoreSwitch.app && "
	    "/jb/usr/bin/uicache -p /private/var/jb/Applications/RedwoodStoreSwitch.app";
	char *argv[] = { (char *)"/jb/bin/sh", (char *)"-c", (char *)script, NULL };
	pid_t pid = 0;
	int rc = posix_spawn(&pid, "/jb/bin/sh", NULL, NULL, argv, environ);
	if (rc != 0 || pid <= 0) {
		fprintf(stderr, "error: failed to spawn /jb/bin/sh (rc=%d)\n", rc);
		return 1;
	}
	int st = 0;
	(void)waitpid(pid, &st, 0);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr, "error: install-app shell exited with status %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
		return 1;
	}
	printf("INSTALL_APP_OK path=/private/var/jb/Applications/RedwoodStoreSwitch.app\n");
	return 0;
}

static void
print_json(id obj)
{
	NSData *d = [NSJSONSerialization dataWithJSONObject:obj options:NSJSONWritingPrettyPrinted error:nil];
	if (d.length > 0) {
		fwrite(d.bytes, 1, d.length, stdout);
		fputc('\n', stdout);
	}
}

static void
print_slots_table(NSArray<RWStoreAccountSlot *> *slots)
{
	if (slots.count == 0) {
		printf("(no saved com.apple.account.iTunesStore accounts)\n");
		return;
	}
	for (NSUInteger i = 0; i < slots.count; i++) {
		RWStoreAccountSlot *s = slots[i];
		printf("[%lu] %s %-4s %-12s sf=%-12s user=%-18s active=%d auth=%d tok=%d ck=%d fp=%d(%08x) id=%.8s%s%s\n",
		    (unsigned long)(i + 1),
		    s.active ? "*" : " ",
		    s.regionCode.UTF8String,
		    s.regionName.UTF8String,
		    s.storefront.length > 0 ? s.storefront.UTF8String : "none",
		    s.maskedUsername.UTF8String,
		    s.active ? 1 : 0,
		    s.authenticated ? 1 : 0,
		    s.hasSecureToken ? 1 : 0,
		    s.hasCookies ? 1 : 0,
		    s.hasFairPlayCred ? 1 : 0,
		    s.fairplayUserId,
		    s.identifier.UTF8String,
		    s.alias.length > 0 ? " alias=" : "",
		    s.alias.length > 0 ? s.alias.UTF8String : "");
	}
}

int
main(int argc, char **argv)
{
	@autoreleasepool {
		if (argc >= 2 && strcmp(argv[1], "install-app") == 0) {
			return cmd_install_app_root();
		}
		[RWStoreSwitchEngine dropToMobileIfRoot];
		if (argc < 2) {
			print_usage();
			return 2;
		}
		RWStoreSwitchEngine *eng = [RWStoreSwitchEngine sharedEngine];
		NSString *cmd = [NSString stringWithUTF8String:argv[1]];
		BOOL asJson = NO;
		BOOL openApp = NO;
		BOOL bounce = YES;
		for (int i = 2; i < argc; i++) {
			if (strcmp(argv[i], "--json") == 0) asJson = YES;
			else if (strcmp(argv[i], "--open") == 0) openApp = YES;
			else if (strcmp(argv[i], "--no-bounce") == 0) bounce = NO;
		}

		if ([cmd isEqualToString:@"list"]) {
			NSError *err = nil;
			NSArray<RWStoreAccountSlot *> *slots = [eng listAccounts:&err];
			if (err != nil) {
				fprintf(stderr, "error: %s\n", err.localizedDescription.UTF8String);
				return 1;
			}
			if (asJson) {
				NSMutableArray *arr = [NSMutableArray arrayWithCapacity:slots.count];
				for (RWStoreAccountSlot *s in slots) [arr addObject:[s toJSONDictionary]];
				print_json(@{ @"accounts": arr });
			} else {
				print_slots_table(slots);
			}
			return 0;
		}

		if ([cmd isEqualToString:@"status"]) {
			NSError *err = nil;
			NSArray<RWStoreAccountSlot *> *slots = [eng listAccounts:&err];
			pid_t acdPid = 0;
			BOOL hookReady = [eng isParkGuardHookReady:&acdPid];
			NSString *overrideSf = [eng currentOverrideStorefront];
			BOOL qf = [eng quickFlipEnabled];
			RWStoreAccountSlot *active = nil;
			for (RWStoreAccountSlot *s in slots) {
				if (s.active) { active = s; break; }
			}
			if (asJson) {
				print_json(@{
					@"count": @(slots.count),
					@"park_guard_ready": @(hookReady),
					@"accountsd_pid": @((int)acdPid),
					@"override_storefront": overrideSf ?: @"",
					@"quick_flip": @(qf),
					@"active": active != nil ? [active toJSONDictionary] : [NSNull null],
				});
			} else {
				printf("accounts=%lu park_guard_ready=%d (accountsd_pid=%d) override_sf=%s quick_flip=%d\n",
				    (unsigned long)slots.count, hookReady ? 1 : 0, (int)acdPid,
				    overrideSf.length > 0 ? overrideSf.UTF8String : "none", qf ? 1 : 0);
				print_slots_table(slots);
			}
			return 0;
		}

		if ([cmd isEqualToString:@"switch"]) {
			if (argc < 3 || argv[2][0] == '-') {
				fprintf(stderr, "error: missing target selector\n");
				print_usage();
				return 2;
			}
			NSString *sel = [NSString stringWithUTF8String:argv[2]];
			NSError *err = nil;
			NSArray<RWStoreAccountSlot *> *slots = [eng listAccounts:&err];
			RWStoreAccountSlot *target = [eng resolveSelector:sel inSlots:slots error:&err];
			if (target == nil) {
				fprintf(stderr, "error: %s\n", err.localizedDescription.UTF8String);
				return 1;
			}
			if (![eng switchToIdentifier:target.identifier openApp:openApp bounceDaemons:bounce error:&err]) {
				fprintf(stderr, "error: %s\n", err.localizedDescription.UTF8String);
				return 1;
			}
			printf("SWITCH_OK region=%s sf=%s id=%.8s open=%d bounce=%d\n",
			    target.regionCode.UTF8String,
			    target.storefront.UTF8String,
			    target.identifier.UTF8String,
			    openApp ? 1 : 0, bounce ? 1 : 0);
			return 0;
		}

		if ([cmd isEqualToString:@"flip"]) {
			NSError *err = nil;
			RWStoreAccountSlot *target = nil;
			if (![eng flipAccountAndOpenApp:openApp bounceDaemons:bounce switchedOut:&target error:&err]) {
				fprintf(stderr, "error: %s\n", err.localizedDescription.UTF8String);
				return 1;
			}
			printf("FLIP_OK region=%s sf=%s id=%.8s open=%d\n",
			    target.regionCode.UTF8String,
			    target.storefront.UTF8String,
			    target.identifier.UTF8String,
			    openApp ? 1 : 0);
			return 0;
		}

		if ([cmd isEqualToString:@"park"]) {
			NSError *err = nil;
			if (![eng parkActiveAccountAndOpenApp:openApp error:&err]) {
				fprintf(stderr, "error: %s\n", err.localizedDescription.UTF8String);
				return 1;
			}
			printf("PARK_OK open=%d (previous account token/cookies preserved; sign in to new account in App Store)\n",
			    openApp ? 1 : 0);
			return 0;
		}

		if ([cmd isEqualToString:@"alias"]) {
			if (argc < 4) {
				fprintf(stderr, "error: usage: redwood_store_switch alias <selector> <name>\n");
				return 2;
			}
			NSError *err = nil;
			NSArray<RWStoreAccountSlot *> *slots = [eng listAccounts:&err];
			RWStoreAccountSlot *target = [eng resolveSelector:[NSString stringWithUTF8String:argv[2]] inSlots:slots error:&err];
			if (target == nil) {
				fprintf(stderr, "error: %s\n", err.localizedDescription.UTF8String);
				return 1;
			}
			NSString *name = [NSString stringWithUTF8String:argv[3]];
			if (![eng setAlias:name forIdentifier:target.identifier error:&err]) {
				fprintf(stderr, "error: %s\n", err.localizedDescription.UTF8String);
				return 1;
			}
			printf("ALIAS_OK id=%.8s alias=%s\n", target.identifier.UTF8String, name.UTF8String);
			return 0;
		}

		if ([cmd isEqualToString:@"quick-flip"]) {
			if (argc < 3) {
				fprintf(stderr, "error: usage: redwood_store_switch quick-flip <on|off>\n");
				return 2;
			}
			BOOL en = (strcmp(argv[2], "on") == 0 || strcmp(argv[2], "1") == 0 || strcmp(argv[2], "true") == 0);
			NSError *err = nil;
			if (![eng setQuickFlipEnabled:en error:&err]) {
				fprintf(stderr, "error: %s\n", err.localizedDescription.UTF8String);
				return 1;
			}
			printf("QUICK_FLIP=%d\n", en ? 1 : 0);
			return 0;
		}

		if ([cmd isEqualToString:@"open"]) {
			BOOL ok = [eng openAppStore];
			printf("OPEN_APPSTORE=%d\n", ok ? 1 : 0);
			return ok ? 0 : 1;
		}

		print_usage();
		return 2;
	}
}
