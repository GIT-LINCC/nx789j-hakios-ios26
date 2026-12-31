#!/usr/bin/env python3
"""Host ASan+UBSan+LSan & 6-thread TSan + LaunchDaemon security-sanitizer suite for Wave 6.

Covers:
  1. Static hygiene & kernel safety redlines across MiniSandboxPolicyCore.h, kern_minimac.c,
     sanitize_security_daemons.py, and test_effaceable_sec_w6_host.py (pure LF, 0 forbidden tokens,
     FP_ARITH=0, 0 new default boot-args, lock-free hot-path mpo_vnode_check_open).
  2. Dual-compiler (clang & gcc) C11 -Wall -Wextra -Werror ASan+UBSan+LSan & 6-thread TSan stress
     on MiniSandboxPolicyCore.h:
     - Exact mobileassetd /dev/console write deflection (344 AppleImage4 [DEBUG] lines -> 0) while
       preserving read opens, non-console char devices, regular files, all other daemons, and
       minisandbox_log=1 debug override;
     - Routine minisandbox extension issue/consume success silence (32 -> 0) while preserving 100%
       of real errors up to RW_MSBX_SB_LOG_MAX and atomic telemetry accounting;
     - Known 11 iOS 26.6.2 Sandbox syscall silence (11 -> 0) while preserving first-seen logging
       for any unknown new syscall number;
     - Lock-free atomic 32-slot privilege refusal deduplication under 60k-op 6-thread TSan stress.
  3. Complete positive + negative unit & CLI audit of scripts/pack/sanitize_security_daemons.py:
     - Exact pruning of all 6 non-iOS variant/hardware plists (sysmond.darwinos, systemstatusd-nonui,
       corerepaird.darwinos, checkerboard, checkerboardd, devicerecoveryassistant) + idempotency;
     - Zero touching of protected normal iOS plists (logd, systemstatusd, corerepaird, passd,
       sharingd, mobileassetd);
     - Fail-closed refusal when plist metadata does not match variant/hardware spec;
     - Security boundary audit + negative tamper catches for passd, sharingd, and mobileassetd;
     - COM6 Wave 6 noise profiler accuracy on synthetic v58-wave23e boot excerpts.
"""
from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SEC_CORE_H = ROOT / "patches/xnu-12377/added/bsd/kern/MiniSandboxPolicyCore.h"
MINIMAC_C = ROOT / "patches/xnu-12377/added/bsd/kern/kern_minimac.c"
SANITIZER_PY = ROOT / "scripts/pack/sanitize_security_daemons.py"
SELF_PY = Path(__file__).resolve()

C_HOST_TEST = r'''
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "MiniSandboxPolicyCore.h"

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		g_fail++; \
		fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
	} \
} while (0)

struct TsanWorkerArg {
	struct RwMiniSandboxState *st;
	uint32_t tid;
	uint32_t unknownLogged;
	uint32_t privLogged;
	uint32_t errLogged;
};

static void *
tsan_worker(void *arg)
{
	struct TsanWorkerArg *w = (struct TsanWorkerArg *)arg;
	struct RwMiniSandboxState *st = w->st;
	const int knownCalls[] = { 1, 2, 4, 5, 6, 7, 12, 15, 16, 22, 28 };
	const int unknownCalls[] = { 9, 17, 33, 45, 63 };

	for (uint32_t i = 0u; i < 10000u; i++) {
		/* Concurrent console open checks (mobileassetd vs others) */
		bool d1 = rw_msbx_should_deny_console_open(st, true, 0u, RW_MSBX_FWRITE, "mobileassetd", "mobileassetd", 0u);
		assert(d1);
		bool d2 = rw_msbx_should_deny_console_open(st, true, 0u, RW_MSBX_FWRITE, "launchd", "launchd", 0u);
		assert(!d2);

		/* Wave 7: Concurrent kern.bootargs sysctl checks (mobileassetd vs others / other sysctls) */
		bool b1 = rw_msbx_should_deny_bootargs_sysctl(st, "kern.bootargs", false, "mobileassetd", "mobileassetd", 0u);
		assert(b1);
		bool b2 = rw_msbx_should_deny_bootargs_sysctl(st, "kern.bootargs", false, "init", "init", 0u);
		assert(!b2);
		bool b3 = rw_msbx_should_deny_bootargs_sysctl(st, "kern.osrelease", false, "mobileassetd", "mobileassetd", 0u);
		assert(!b3);

		/* Wave 42: Concurrent third-party app CS_PLATFORM_BINARY decision */
		bool gApp = rw_msbx_should_grant_platform_binary(st, RW_MSBX_CS_ADHOC,
		    "/private/var/containers/Bundle/Application/UUID-1/WeChat.app/WeChat", 1u);
		assert(!gApp);
		bool gSys = rw_msbx_should_grant_platform_binary(st, RW_MSBX_CS_ADHOC,
		    "/System/Library/CoreServices/SpringBoard.app/SpringBoard", 1u);
		assert(gSys);
		uint32_t vcApp = rw_msbx_choose_validation_category(st, false,
		    "/private/var/containers/Bundle/Application/UUID-1/WeChat.app/WeChat");
		assert(vcApp == RW_MSBX_VALCAT_APP_STORE);
		char tidBuf[RW_MSBX_MAX_TEAMID_LEN];
		assert(rw_msbx_extract_teamid_from_entitlements(st, "88L2Q4487U",
		    "532LCLCWL8.com.tencent.xin", tidBuf, sizeof(tidBuf)));
		assert(strcmp(tidBuf, "88L2Q4487U") == 0);
		/* Wave 57: Concurrent App Store stock sandbox parity checks */
		assert(rw_msbx_should_hide_jb_path(st, RW_MSBX_VALCAT_APP_STORE, "/Applications/Sileo.app", 1u));
		assert(rw_msbx_should_hide_jb_path(st, RW_MSBX_VALCAT_APP_STORE, "/jb/.procursus_strapped", 1u));
		assert(rw_msbx_should_hide_jb_path(st, RW_MSBX_VALCAT_APP_STORE, "/bin/chmod", 1u));
		assert(!rw_msbx_should_hide_jb_path(st, RW_MSBX_VALCAT_APP_STORE, "/redwood/lib/RedwoodMetal.bundle/RedwoodMetal", 1u));
		assert(rw_msbx_should_deny_app_fork(st, RW_MSBX_VALCAT_APP_STORE, 1u));
		assert(!rw_msbx_should_deny_app_fork(st, RW_MSBX_VALCAT_PLATFORM, 1u));
		assert(rw_msbx_should_deny_app_write(st, RW_MSBX_VALCAT_APP_STORE, "/private/var/tmp/jb.txt", false, 1u));
		assert(!rw_msbx_should_deny_app_write(st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/Containers/Data/Application/U/tmp/a", false, 1u));
		assert(rw_msbx_should_deny_app_connect(st, RW_MSBX_VALCAT_APP_STORE, RW_MSBX_AF_INET, 22u, 0x7f000001u, NULL, 1u));
		assert(!rw_msbx_should_deny_app_connect(st, RW_MSBX_VALCAT_APP_STORE, RW_MSBX_AF_INET, 443u, 0x7f000001u, NULL, 1u));
		assert(rw_msbx_should_deny_app_sysctl(st, RW_MSBX_VALCAT_APP_STORE, "kern.bootargs", false, 1u));
		assert(rw_msbx_should_deny_app_readdir(st, RW_MSBX_VALCAT_APP_STORE, "/Applications", 1u));
		assert(rw_msbx_should_hide_mount(st, RW_MSBX_VALCAT_APP_STORE, "/redwood", "root_device", "apfs", 1u));

		/* Concurrent routine ok & fault sb ops */
		bool logOk = rw_msbx_record_sb_op(st, (i & 1u) == 0u, 0, 0u);
		assert(!logOk);
		if ((i % 2500u) == 0u) {
			if (rw_msbx_record_sb_op(st, true, 14, 0u)) {
				w->errLogged++;
			}
		}

		/* Concurrent known & unknown syscall tracking */
		int kc = knownCalls[(i + w->tid) % (sizeof(knownCalls) / sizeof(knownCalls[0]))];
		assert(!rw_msbx_record_syscall_first_seen(st, kc, 0u));

		int uc = unknownCalls[(i + w->tid) % (sizeof(unknownCalls) / sizeof(unknownCalls[0]))];
		if (rw_msbx_record_syscall_first_seen(st, uc, 0u)) {
			w->unknownLogged++;
		}

		/* Concurrent privilege refusal dedup across 40 distinct privs (table cap = 32) */
		int32_t priv = (int32_t)(1000u + ((i + w->tid * 7u) % 40u));
		if (rw_msbx_record_priv_refused(st, priv)) {
			w->privLogged++;
		}
	}
	return NULL;
}

int
main(void)
{
	/* T1: mobileassetd /dev/console write deflection (344 AppleImage4 [DEBUG] -> 0) */
	{
		struct RwMiniSandboxState st;
		rw_msbx_state_init(&st);

		/* Exact hit: mobileassetd + VCHR + rdev=0 + FWRITE + verbose=0 */
		CHECK(rw_msbx_should_deny_console_open(&st, true, 0u, RW_MSBX_FWRITE, "mobileassetd", "mobileassetd", 0u),
		    "T1.1 deny mobileassetd write /dev/console");
		CHECK(rw_msbx_should_deny_console_open(&st, true, 0u, 0x0003, "mobileassetd", "", 0u),
		    "T1.2 deny mobileassetd FREAD|FWRITE /dev/console via p_comm");
		CHECK(rw_msbx_should_deny_console_open(&st, true, 0u, RW_MSBX_FWRITE, "truncated", "mobileassetd", 0u),
		    "T1.3 deny mobileassetd write /dev/console via p_name");
		CHECK(st.img4ConsoleDenied == 3u, "T1.4 deny counter == 3");

		/* Must NOT deny: verbose=1 debug override */
		CHECK(!rw_msbx_should_deny_console_open(&st, true, 0u, RW_MSBX_FWRITE, "mobileassetd", "mobileassetd", 1u),
		    "T1.5 verbose=1 allows mobileassetd /dev/console");
		/* Must NOT deny: read-only open, non-VCHR, non-console cdev (e.g. /dev/null or /dev/tty) */
		CHECK(!rw_msbx_should_deny_console_open(&st, true, 0u, 0x0001, "mobileassetd", "mobileassetd", 0u),
		    "T1.6 read-only open allowed");
		CHECK(!rw_msbx_should_deny_console_open(&st, false, 0u, RW_MSBX_FWRITE, "mobileassetd", "mobileassetd", 0u),
		    "T1.7 non-VCHR file allowed");
		CHECK(!rw_msbx_should_deny_console_open(&st, true, (2u << 24), RW_MSBX_FWRITE, "mobileassetd", "mobileassetd", 0u),
		    "T1.8 /dev/tty (rdev!=0) allowed");
		CHECK(!rw_msbx_should_deny_console_open(&st, true, (3u << 24) | 2u, RW_MSBX_FWRITE, "mobileassetd", "mobileassetd", 0u),
		    "T1.9 /dev/null (rdev!=0) allowed");

		/* Must NOT deny: any other system daemon */
		const char *allowedProcs[] = {
			"init", "launchd", "hotd", "cam3ad", "SpringBoard", "backboardd",
			"keybagd", "vktest", "passd", "sharingd", "mobileassetd_helper", ""
		};
		for (size_t i = 0; i < sizeof(allowedProcs) / sizeof(allowedProcs[0]); i++) {
			CHECK(!rw_msbx_should_deny_console_open(&st, true, 0u, RW_MSBX_FWRITE,
			    allowedProcs[i], allowedProcs[i], 0u), "T1.10 other daemon allowed on /dev/console");
		}
		CHECK(st.img4ConsoleDenied == 3u, "T1.11 deny counter unchanged on allowed opens");
	}

	/* T2: minisandbox extension issue/consume routine log silence + 100% error visibility */
	{
		struct RwMiniSandboxState st;
		rw_msbx_state_init(&st);

		uint32_t quietLogs = 0u;
		for (uint32_t i = 0u; i < 64u; i++) {
			if (rw_msbx_record_sb_op(&st, (i & 1u) == 0u, 0, 0u)) {
				quietLogs++;
			}
		}
		CHECK(quietLogs == 0u && st.sbIssueOk == 32u && st.sbConsumeOk == 32u && st.sbErrCount == 0u,
		    "T2.1 64 routine ok ops produce 0 console lines and exact ok counters");

		/* Real errors ALWAYS logged up to RW_MSBX_SB_LOG_MAX (32) */
		uint32_t errLogs = 0u;
		for (uint32_t i = 0u; i < 50u; i++) {
			if (rw_msbx_record_sb_op(&st, true, 14, 0u)) {
				errLogs++;
			}
		}
		CHECK(errLogs == RW_MSBX_SB_LOG_MAX && st.sbErrCount == 50u,
		    "T2.2 real errors logged up to bounded 32-line cap with exact error counter");

		/* verbose=1 restores legacy 32-line success logging */
		uint32_t verbLogs = 0u;
		for (uint32_t i = 0u; i < 50u; i++) {
			if (rw_msbx_record_sb_op(&st, false, 0, 1u)) {
				verbLogs++;
			}
		}
		CHECK(verbLogs == RW_MSBX_SB_LOG_MAX && st.sbConsumeOk == 82u,
		    "T2.3 verbose=1 restores 32-line routine success logging");
	}

	/* T3: Known 11 iOS 26.6.2 Sandbox syscalls silent; unknown requests STILL logged once */
	{
		struct RwMiniSandboxState st;
		rw_msbx_state_init(&st);

		const int known11[] = { 1, 2, 4, 5, 6, 7, 12, 15, 16, 22, 28 };
		uint32_t knownLogs = 0u;
		for (size_t i = 0; i < sizeof(known11) / sizeof(known11[0]); i++) {
			if (rw_msbx_record_syscall_first_seen(&st, known11[i], 0u)) {
				knownLogs++;
			}
		}
		CHECK(knownLogs == 0u && st.seenSyscallMask == RW_MSBX_KNOWN_SYSCALL_MASK,
		    "T3.1 all 11 audited syscalls silent & recorded in seenSyscallMask");

		/* Unknown syscall #31 logged ONCE, second call silent */
		CHECK(rw_msbx_record_syscall_first_seen(&st, 31, 0u), "T3.2 unknown syscall #31 logged first time");
		CHECK(!rw_msbx_record_syscall_first_seen(&st, 31, 0u), "T3.3 unknown syscall #31 silent second time");

		/* Out-of-range syscall numbers safe & ignored */
		CHECK(!rw_msbx_record_syscall_first_seen(&st, -1, 1u), "T3.4 negative call safe");
		CHECK(!rw_msbx_record_syscall_first_seen(&st, 64, 1u), "T3.5 call>=64 safe");

		/* Fresh state with verbose=1 logs all 11 known syscalls once */
		struct RwMiniSandboxState stV;
		rw_msbx_state_init(&stV);
		uint32_t vLogs = 0u;
		for (size_t i = 0; i < sizeof(known11) / sizeof(known11[0]); i++) {
			if (rw_msbx_record_syscall_first_seen(&stV, known11[i], 1u)) vLogs++;
			if (rw_msbx_record_syscall_first_seen(&stV, known11[i], 1u)) vLogs++;
		}
		CHECK(vLogs == 11u, "T3.6 verbose=1 logs all 11 known syscalls once each");
	}

	/* T4: 6-thread x 10,000-op TSan stress (60,000 ops total, zero races, exact atomic dedup) */
	{
		struct RwMiniSandboxState st;
		rw_msbx_state_init(&st);
		pthread_t th[6];
		struct TsanWorkerArg args[6];
		for (uint32_t t = 0u; t < 6u; t++) {
			memset(&args[t], 0, sizeof(args[t]));
			args[t].st = &st;
			args[t].tid = t;
			assert(pthread_create(&th[t], NULL, tsan_worker, &args[t]) == 0);
		}
		uint32_t totUnk = 0u, totPriv = 0u, totErrLog = 0u;
		for (uint32_t t = 0u; t < 6u; t++) {
			assert(pthread_join(th[t], NULL) == 0);
			totUnk += args[t].unknownLogged;
			totPriv += args[t].privLogged;
			totErrLog += args[t].errLogged;
		}
		CHECK(st.img4ConsoleDenied == 60000u, "T4.1 exact 60,000 atomic console denials");
		CHECK(st.img4BootargsDenied == 60000u, "T4.1b exact 60,000 atomic bootargs sysctl denials");
		CHECK(st.appNoPlatformCount == 60000u, "T4.1c exact 60,000 atomic third-party app no-platform grants");
		CHECK(st.appValCatCount == 60000u, "T4.1d exact 60,000 atomic third-party app validation category tags");
		CHECK(st.teamidSynthCount == 60000u, "T4.1e exact 60,000 atomic TeamIdentifier fallback extractions");
		CHECK(st.jbHideCount == 180000u, "T4.1f exact 180,000 atomic jb path hide interceptions");
		CHECK(st.jbForkDenyCount == 60000u, "T4.1g exact 60,000 atomic fork denials");
		CHECK(st.jbWriteDenyCount == 60000u, "T4.1h exact 60,000 atomic container-escape write denials");
		CHECK(st.jbPortDenyCount == 60000u, "T4.1i exact 60,000 atomic loopback probe port denials");
		CHECK(st.jbSysctlDenyCount == 60000u, "T4.1j exact 60,000 atomic app sysctl denials");
		CHECK(st.jbReaddirDenyCount == 60000u, "T4.1k exact 60,000 atomic sensitive readdir denials");
		CHECK(st.jbMountHideCount == 60000u, "T4.1l exact 60,000 atomic mount hide skips");
		CHECK(st.sbIssueOk + st.sbConsumeOk == 60000u, "T4.2 exact 60,000 atomic sb ok ops");
		CHECK(st.sbErrCount == 24u && totErrLog == 24u, "T4.3 exact 24 atomic error logs");
		CHECK(totUnk == 5u, "T4.4 exact 5 distinct unknown syscalls logged once across 6 threads");
		CHECK(totPriv == RW_MSBX_PRIV_SEEN_MAX && st.privSeenCount == RW_MSBX_PRIV_SEEN_MAX,
		    "T4.5 exact 32 distinct priv refusals deduplicated across 6 threads");
	}

	/* T5 (Wave 7): mpo_system_check_sysctlbyname kern.bootargs root-cause interception */
	{
		struct RwMiniSandboxState st;
		rw_msbx_state_init(&st);

		/* Exact hits: mobileassetd reading exact "kern.bootargs" with verbose=0 */
		CHECK(rw_msbx_should_deny_bootargs_sysctl(&st, "kern.bootargs", false, "mobileassetd", "mobileassetd", 0u),
		    "T5.1 deny mobileassetd read kern.bootargs");
		CHECK(rw_msbx_should_deny_bootargs_sysctl(&st, "kern.bootargs", false, "mobileassetd", "", 0u),
		    "T5.2 deny mobileassetd read kern.bootargs via p_comm");
		CHECK(rw_msbx_should_deny_bootargs_sysctl(&st, "kern.bootargs", false, "truncated", "mobileassetd", 0u),
		    "T5.3 deny mobileassetd read kern.bootargs via p_name");
		CHECK(st.img4BootargsDenied == 3u && st.img4ConsoleDenied == 0u,
		    "T5.4 img4BootargsDenied == 3 (isolated from img4ConsoleDenied)");

		/* Must NOT deny: verbose=1 debug override, write attempts, NULL, empty, lookalike sysctls */
		CHECK(!rw_msbx_should_deny_bootargs_sysctl(&st, "kern.bootargs", false, "mobileassetd", "mobileassetd", 1u),
		    "T5.5 verbose=1 allows mobileassetd kern.bootargs");
		CHECK(!rw_msbx_should_deny_bootargs_sysctl(&st, "kern.bootargs", true, "mobileassetd", "mobileassetd", 0u),
		    "T5.6 write request bypassed (handled by CTLFLAG_RD)");
		CHECK(!rw_msbx_should_deny_bootargs_sysctl(&st, NULL, false, "mobileassetd", "mobileassetd", 0u),
		    "T5.7 NULL namestring safe");
		const char *allowedSysctls[] = {
			"", "k", "kern", "kern.", "kern.bootarg", "kern.bootargs.", "kern.bootargs.extra",
			"kern.osrelease", "kern.ostype", "kern.version", "hw.nx789j_minimac_stats",
			"sysctl.name2oid", "security.mac.vnode_enforce", "KERN.BOOTARGS"
		};
		for (size_t i = 0; i < sizeof(allowedSysctls) / sizeof(allowedSysctls[0]); i++) {
			CHECK(!rw_msbx_should_deny_bootargs_sysctl(&st, allowedSysctls[i], false,
			    "mobileassetd", "mobileassetd", 0u), "T5.8 non-bootargs sysctl allowed for mobileassetd");
		}

		/* Must NOT deny: any other process reading kern.bootargs */
		const char *allowedProcs[] = {
			"init", "launchd", "hotd", "sysctl", "cam3ad", "SpringBoard", "backboardd",
			"keybagd", "vktest", "passd", "sharingd", "mobileassetd_helper", "amobileassetd", ""
		};
		for (size_t i = 0; i < sizeof(allowedProcs) / sizeof(allowedProcs[0]); i++) {
			CHECK(!rw_msbx_should_deny_bootargs_sysctl(&st, "kern.bootargs", false,
			    allowedProcs[i], allowedProcs[i], 0u), "T5.9 other daemon allowed to read kern.bootargs");
		}
		CHECK(!rw_msbx_should_deny_bootargs_sysctl(&st, "kern.bootargs", false, NULL, NULL, 0u),
		    "T5.10 NULL proc names safe");
		CHECK(st.img4BootargsDenied == 3u, "T5.11 deny counter unchanged on all allowed queries");
	}

	/* T6: Third-party app bundle CS_PLATFORM_BINARY scoping (preserves 100% of system/jb/redwood binaries) */
	{
		struct RwMiniSandboxState st;
		rw_msbx_state_init(&st);

		const char *thirdPartyPaths[] = {
			"/private/var/containers/Bundle/Application/190150CB-E814-4C3B-98BA-D5E86A7F1578/WeChat.app/WeChat",
			"/private/var/containers/Bundle/Application/190150CB-E814-4C3B-98BA-D5E86A7F1578/WeChat.app/Frameworks/Matrix.framework/Matrix",
			"/var/containers/Bundle/Application/ABCD-1234/CoolMarket.app/CoolMarket",
			"/private/var/containers/Bundle/Application/UUID/App.app/PlugIns/Ext.appex/Ext",
		};
		for (size_t i = 0; i < sizeof(thirdPartyPaths) / sizeof(thirdPartyPaths[0]); i++) {
			CHECK(rw_msbx_is_thirdparty_app_bundle_path(thirdPartyPaths[i]),
			    "T6.1 third-party app bundle path matched");
			CHECK(!rw_msbx_should_grant_platform_binary(&st, RW_MSBX_CS_ADHOC, thirdPartyPaths[i], 1u),
			    "T6.2 withhold CS_PLATFORM_BINARY for third-party app");
			CHECK(rw_msbx_should_grant_platform_binary(&st, RW_MSBX_CS_ADHOC, thirdPartyPaths[i], 0u),
			    "T6.3 boot-arg miniamfi_app_no_platform=0 restores legacy platform bit");
		}
		CHECK(st.appNoPlatformCount == 4u, "T6.4 exact 4 appNoPlatformCount increments");

		const char *systemPaths[] = {
			"/sbin/launchd",
			"/System/Library/CoreServices/SpringBoard.app/SpringBoard",
			"/Applications/MobileSMS.app/MobileSMS",
			"/usr/libexec/securityd",
			"/usr/libexec/cloudd",
			"/redwood/bin/hotd",
			"/redwood/bin/cam3ad",
			"/var/jb/usr/bin/ssh",
			"/private/var/containers/Bundle/Application",
			"/private/var/containers/Data/Application/UUID/tmp/tool",
			"",
			NULL,
		};
		for (size_t i = 0; i < sizeof(systemPaths) / sizeof(systemPaths[0]); i++) {
			CHECK(!rw_msbx_is_thirdparty_app_bundle_path(systemPaths[i]),
			    "T6.5 system/non-app path never matched");
			CHECK(rw_msbx_should_grant_platform_binary(&st, RW_MSBX_CS_ADHOC, systemPaths[i], 1u),
			    "T6.6 system/non-app ad-hoc binary keeps CS_PLATFORM_BINARY");
		}
		CHECK(!rw_msbx_should_grant_platform_binary(&st, 0u, "/sbin/launchd", 1u),
		    "T6.7 non-adhoc binary never gets ad-hoc platform grant");
		CHECK(st.appNoPlatformCount == 4u, "T6.8 appNoPlatformCount unchanged on system paths");
	}

	/* T7: Validation category & TeamIdentifier entitlement fallback */
	{
		struct RwMiniSandboxState st;
		rw_msbx_state_init(&st);
		char buf[RW_MSBX_MAX_TEAMID_LEN];

		CHECK(rw_msbx_choose_validation_category(&st, true, "/sbin/launchd") == RW_MSBX_VALCAT_PLATFORM,
		    "T7.1 platform binary gets VALCAT_PLATFORM");
		CHECK(rw_msbx_choose_validation_category(&st, false,
		    "/private/var/containers/Bundle/Application/3E103DF0/WeChat.app/WeChat") == RW_MSBX_VALCAT_APP_STORE,
		    "T7.2 third-party app gets VALCAT_APP_STORE");
		CHECK(rw_msbx_choose_validation_category(&st, false,
		    "/var/containers/Bundle/Application/C5407230/CoolMarket.app/CoolMarket") == RW_MSBX_VALCAT_APP_STORE,
		    "T7.3 /var/containers app gets VALCAT_APP_STORE");
		CHECK(rw_msbx_choose_validation_category(&st, false, "/var/jb/usr/bin/ldid") == RW_MSBX_VALCAT_INVALID,
		    "T7.4 non-platform non-app keeps VALCAT_INVALID");
		CHECK(st.appValCatCount == 2u, "T7.5 exact 2 appValCatCount increments");

		/* Primary key: com.apple.developer.team-identifier overrides application-identifier prefix */
		CHECK(rw_msbx_extract_teamid_from_entitlements(&st, "88L2Q4487U", "532LCLCWL8.com.tencent.xin",
		    buf, sizeof(buf)) && strcmp(buf, "88L2Q4487U") == 0,
		    "T7.6 prefers com.apple.developer.team-identifier (WeChat 88L2Q4487U)");
		/* Fallback: 10-char [A-Z0-9] prefix of application-identifier */
		CHECK(rw_msbx_extract_teamid_from_entitlements(&st, NULL, "532LCLCWL8.com.tencent.xin",
		    buf, sizeof(buf)) && strcmp(buf, "532LCLCWL8") == 0,
		    "T7.7 falls back to 10-char application-identifier prefix");
		/* Negative guards: invalid chars, empty, too short/long, malformed app-id, tiny buffer */
		CHECK(!rw_msbx_extract_teamid_from_entitlements(&st, "", NULL, buf, sizeof(buf)),
		    "T7.8 empty team-id rejected");
		CHECK(!rw_msbx_extract_teamid_from_entitlements(&st, "BAD-TEAM!", NULL, buf, sizeof(buf)),
		    "T7.9 non-alnum team-id rejected");
		CHECK(!rw_msbx_extract_teamid_from_entitlements(&st, NULL, "short.com.app", buf, sizeof(buf)),
		    "T7.10 non-10-char app-id prefix rejected");
		CHECK(!rw_msbx_extract_teamid_from_entitlements(&st, NULL, "532LCLCWL8.", buf, sizeof(buf)),
		    "T7.11 trailing-dot empty bundle-id rejected");
		CHECK(!rw_msbx_extract_teamid_from_entitlements(&st, "88L2Q4487U", NULL, buf, 4u),
		    "T7.12 undersized out_buf rejected safely");
		CHECK(st.teamidSynthCount == 2u, "T7.13 exact 2 teamidSynthCount increments");
	}

	/* T8: VFS /var/jb hiding scoped strictly to App Store third-party apps */
	{
		struct RwMiniSandboxState st;
		rw_msbx_state_init(&st);

		const char *hiddenPaths[] = {
			"/var/jb",
			"/var/jb/",
			"/var/jb/usr/bin/ssh",
			"/private/var/jb",
			"/private/var/jb/",
			"/private/var/jb/Library/MobileSubstrate",
			"//var/jb/usr/bin/ldid",
			"///private/var/jb",
		};
		for (size_t i = 0; i < sizeof(hiddenPaths) / sizeof(hiddenPaths[0]); i++) {
			CHECK(rw_msbx_is_jb_hidden_path(hiddenPaths[i]), "T8.1 jb path matched");
			CHECK(rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, hiddenPaths[i], 1u),
			    "T8.2 hidden from App Store app");
			CHECK(!rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_PLATFORM, hiddenPaths[i], 1u),
			    "T8.3 visible to platform daemon");
			CHECK(!rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_INVALID, hiddenPaths[i], 1u),
			    "T8.4 visible to jb/shell tool");
			CHECK(!rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, hiddenPaths[i], 0u),
			    "T8.5 boot-arg hakios_hide_jb_apps=0 disables hiding");
		}
		CHECK(st.jbHideCount == 8u, "T8.6 exact 8 jbHideCount increments");

		const char *visiblePaths[] = {
			"/var/jb2",
			"/var/jbs",
			"/private/var/jb_backup",
			"/private/var/hakios_fonts/PingFangUI.ttc",
			"/var/containers/Bundle/Application/UUID/WeChat.app/WeChat",
			"/var/mobile/Library/Preferences",
			"/redwood/lib/RedwoodMetal.bundle/RedwoodMetal",
			"/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib",
			"/redwood/videodecoders/H8.videodecoder",
			"/redwood/hal/RedwoodAudio.driver",
			"/System/Library/CoreServices/SpringBoard.app/SpringBoard",
			"/Applications/AppStore.app",
			"/etc/passwd",
			"/private/etc/passwd",
			"",
			NULL,
		};
		for (size_t i = 0; i < sizeof(visiblePaths) / sizeof(visiblePaths[0]); i++) {
			CHECK(!rw_msbx_is_jb_hidden_path(visiblePaths[i]), "T8.7 non-jb path never matched");
			CHECK(!rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, visiblePaths[i], 1u),
			    "T8.8 non-jb path always visible to App Store app");
		}
		CHECK(st.jbHideCount == 8u, "T8.9 jbHideCount unchanged on visible paths");
	}

	/* T9: Wave 57 expanded App Store stock sandbox parity (paths, fork, write, port, readdir, sysctl, mount, sandbox_check) */
	{
		struct RwMiniSandboxState st;
		rw_msbx_state_init(&st);

		const char *w57Hidden[] = {
			"/jb",
			"/jb/.procursus_strapped",
			"//jb/usr/bin/ldid",
			"/Applications/Sileo.app",
			"//Applications/Sileo.app/Info.plist",
			"/Applications/RedwoodTriangle.app",
			"/Applications/Cydia.app",
			"/bin/chmod",
			"/bin/cp",
			"/bin/mv",
			"/bin/rm",
			"/bin/mkdir",
			"/bin/ps",
			"/bin/df",
			"/bin/bash",
			"/bin/sh",
			"/etc/inject.conf",
			"/private/etc/inject.conf",
			"/redwood",
			"/redwood/",
			"/redwood/bin/hotd",
			"/redwood/etc/inject.conf",
			"/redwood/LaunchDaemons/com.redwood.anisetted.plist",
			"/Library/LaunchDaemons",
			"/Library/LaunchDaemons/com.apple.factory.NFQRCoded.plist",
			"/System/Library/LaunchDaemons/com.redwood.sshd.plist",
			"/System/Library/LaunchDaemons/com.redwood.jb.plist",
			"/etc/master.passwd",
			"/private/etc/master.passwd",
			"/var/root",
			"/private/var/root/.ssh",
			"/sbin/launchd.ios",
			"/sbin/mount",
			"/sbin/ifconfig",
			"/.b",
			"/.procursus_strapped",
			"/private/var/hakios/fairplay/a.cred",
			"/var/hakios_sapd/anisette_url.txt",
			"/private/var/hakios_clash/config.yaml",
			"/private/var/anisetted.log",
			"/private/var/sapd.log",
		};
		for (size_t i = 0; i < sizeof(w57Hidden) / sizeof(w57Hidden[0]); i++) {
			CHECK(rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, w57Hidden[i], 1u),
			    "T9.1 hidden from App Store app");
			CHECK(!rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_PLATFORM, w57Hidden[i], 1u),
			    "T9.2 visible to PLATFORM daemon");
			CHECK(!rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, w57Hidden[i], 0u),
			    "T9.3 kill-switch disables hiding");
		}
		CHECK(st.jbHideCount == sizeof(w57Hidden) / sizeof(w57Hidden[0]), "T9.4 exact jbHideCount");

		/* Fork denial strictly for APP_STORE */
		CHECK(rw_msbx_should_deny_app_fork(&st, RW_MSBX_VALCAT_APP_STORE, 1u), "T9.5 deny fork APP_STORE");
		CHECK(!rw_msbx_should_deny_app_fork(&st, RW_MSBX_VALCAT_PLATFORM, 1u), "T9.6 allow fork PLATFORM");
		CHECK(!rw_msbx_should_deny_app_fork(&st, RW_MSBX_VALCAT_INVALID, 1u), "T9.7 allow fork shell/jb");
		CHECK(!rw_msbx_should_deny_app_fork(&st, RW_MSBX_VALCAT_APP_STORE, 0u), "T9.8 kill-switch allows fork");
		CHECK(st.jbForkDenyCount == 1u, "T9.9 fork deny count == 1");

		/* Container-escape write probes denied; legitimate containers & Media allowed */
		CHECK(rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/tmp", true, 1u), "T9.10 create in /private/var/tmp denied");
		CHECK(rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile", true, 1u), "T9.11 create directly in /private/var/mobile denied");
		CHECK(rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/Library", true, 1u), "T9.12 create directly in /private/var/mobile/Library denied");
		CHECK(rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private", true, 1u), "T9.13 create in /private denied");
		CHECK(rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private/jailbreak.txt", false, 1u), "T9.14 write /private/jailbreak.txt denied");
		CHECK(rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/tmp/sub/probe.txt", false, 1u), "T9.15 write under /private/var/tmp denied");
		CHECK(rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/jb.txt", false, 1u), "T9.16 write direct child of /private/var/mobile denied");
		CHECK(!rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/Containers/Data/Application/UUID/tmp/x", false, 1u), "T9.17 app Data container write allowed");
		CHECK(!rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/Containers/Shared/AppGroup/UUID/db", false, 1u), "T9.18 AppGroup container write allowed");
		CHECK(!rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/Containers/Data/Application/UUID/Documents", true, 1u), "T9.19 create in app Documents allowed");
		CHECK(!rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/Media/DCIM/100APPLE/a.jpg", false, 1u), "T9.20 Media write allowed");
		CHECK(!rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/folders/xx/yy/T/cache", false, 1u), "T9.21 /private/var/folders cache allowed");
		CHECK(!rw_msbx_should_deny_app_write(&st, RW_MSBX_VALCAT_PLATFORM, "/private/var/tmp/cam3ad.log", false, 1u), "T9.22 PLATFORM write /private/var/tmp allowed");

		/* Readdir denial strictly on sensitive dirs */
		CHECK(rw_msbx_should_deny_app_readdir(&st, RW_MSBX_VALCAT_APP_STORE, "/", 1u), "T9.23 readdir / denied");
		CHECK(rw_msbx_should_deny_app_readdir(&st, RW_MSBX_VALCAT_APP_STORE, "/Applications", 1u), "T9.24 readdir /Applications denied");
		CHECK(rw_msbx_should_deny_app_readdir(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var", 1u), "T9.25 readdir /private/var denied");
		CHECK(rw_msbx_should_deny_app_readdir(&st, RW_MSBX_VALCAT_APP_STORE, "/redwood", 1u), "T9.26 readdir /redwood denied");
		CHECK(!rw_msbx_should_deny_app_readdir(&st, RW_MSBX_VALCAT_APP_STORE, "/redwood/lib/RedwoodMetal.bundle", 1u), "T9.27 readdir Metal bundle allowed");
		CHECK(!rw_msbx_should_deny_app_readdir(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/Containers/Data/Application/UUID", 1u), "T9.28 readdir app container allowed");
		CHECK(!rw_msbx_should_deny_app_readdir(&st, RW_MSBX_VALCAT_PLATFORM, "/Applications", 1u), "T9.29 PLATFORM readdir /Applications allowed");

		/* Loopback TCP probe port blocking (IPv4 + IPv6 + IPv4-mapped) */
		const uint8_t ip6_lo[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
		const uint8_t ip6_v4lo[16] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff,127,0,0,1};
		const uint8_t ip6_pub[16] = {0x24,0x08,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
		CHECK(rw_msbx_should_deny_app_connect(&st, RW_MSBX_VALCAT_APP_STORE, RW_MSBX_AF_INET, 22u, 0x7f000001u, NULL, 1u), "T9.30 block 127.0.0.1:22");
		CHECK(rw_msbx_should_deny_app_connect(&st, RW_MSBX_VALCAT_APP_STORE, RW_MSBX_AF_INET, 6969u, 0x7f000001u, NULL, 1u), "T9.31 block 127.0.0.1:6969");
		CHECK(rw_msbx_should_deny_app_connect(&st, RW_MSBX_VALCAT_APP_STORE, RW_MSBX_AF_INET, 27042u, 0x7f000001u, NULL, 1u), "T9.32 block 127.0.0.1:27042");
		CHECK(rw_msbx_should_deny_app_connect(&st, RW_MSBX_VALCAT_APP_STORE, RW_MSBX_AF_INET6, 22u, 0u, ip6_lo, 1u), "T9.33 block [::1]:22");
		CHECK(rw_msbx_should_deny_app_connect(&st, RW_MSBX_VALCAT_APP_STORE, RW_MSBX_AF_INET6, 22u, 0u, ip6_v4lo, 1u), "T9.34 block [::ffff:127.0.0.1]:22");
		CHECK(!rw_msbx_should_deny_app_connect(&st, RW_MSBX_VALCAT_APP_STORE, RW_MSBX_AF_INET, 1080u, 0x7f000001u, NULL, 1u), "T9.35 allow 127.0.0.1:1080 proxy");
		CHECK(!rw_msbx_should_deny_app_connect(&st, RW_MSBX_VALCAT_APP_STORE, RW_MSBX_AF_INET, 443u, 0x01010101u, NULL, 1u), "T9.36 allow public :443");
		CHECK(!rw_msbx_should_deny_app_connect(&st, RW_MSBX_VALCAT_APP_STORE, RW_MSBX_AF_INET, 22u, 0x08080808u, NULL, 1u), "T9.37 allow remote :22");
		CHECK(!rw_msbx_should_deny_app_connect(&st, RW_MSBX_VALCAT_APP_STORE, RW_MSBX_AF_INET6, 22u, 0u, ip6_pub, 1u), "T9.38 allow remote IPv6 :22");
		CHECK(!rw_msbx_should_deny_app_connect(&st, RW_MSBX_VALCAT_PLATFORM, RW_MSBX_AF_INET, 6969u, 0x7f000001u, NULL, 1u), "T9.39 allow PLATFORM :6969");

		/* Sysctl & mount hiding & sandbox_check */
		CHECK(rw_msbx_should_deny_app_sysctl(&st, RW_MSBX_VALCAT_APP_STORE, "kern.bootargs", false, 1u), "T9.40 deny kern.bootargs APP_STORE");
		CHECK(rw_msbx_should_deny_app_sysctl(&st, RW_MSBX_VALCAT_APP_STORE, "kern.exec_inject", false, 1u), "T9.41 deny kern.exec_inject APP_STORE");
		CHECK(rw_msbx_should_deny_app_sysctl(&st, RW_MSBX_VALCAT_APP_STORE, "kern.proc.all", false, 1u), "T9.41b deny kern.proc.all APP_STORE");
		CHECK(rw_msbx_should_deny_app_sysctl(&st, RW_MSBX_VALCAT_APP_STORE, "kern.proc.uid.501", false, 1u), "T9.41c deny kern.proc.uid APP_STORE");
		CHECK(!rw_msbx_should_deny_app_sysctl(&st, RW_MSBX_VALCAT_APP_STORE, "kern.proc.pid.340", false, 1u), "T9.41d allow kern.proc.pid self check");
		CHECK(!rw_msbx_should_deny_app_sysctl(&st, RW_MSBX_VALCAT_PLATFORM, "kern.proc.all", false, 1u), "T9.41e allow kern.proc.all PLATFORM");
		CHECK(!rw_msbx_should_deny_app_sysctl(&st, RW_MSBX_VALCAT_APP_STORE, "kern.osrelease", false, 1u), "T9.42 allow kern.osrelease APP_STORE");
		CHECK(!rw_msbx_should_deny_app_sysctl(&st, RW_MSBX_VALCAT_PLATFORM, "kern.bootargs", false, 1u), "T9.43 allow kern.bootargs PLATFORM");
		CHECK(rw_msbx_should_deny_app_global_proc_info(&st, RW_MSBX_VALCAT_APP_STORE, 1u), "T9.43b deny PRIV_GLOBAL_PROC_INFO APP_STORE");
		CHECK(!rw_msbx_should_deny_app_global_proc_info(&st, RW_MSBX_VALCAT_PLATFORM, 1u), "T9.43c allow PRIV_GLOBAL_PROC_INFO PLATFORM");
		CHECK(!rw_msbx_should_deny_app_global_proc_info(&st, RW_MSBX_VALCAT_APP_STORE, 0u), "T9.43d kill-switch allows PRIV_GLOBAL_PROC_INFO");
		CHECK(rw_msbx_amfi_dyld_policy_flags(&st, RW_MSBX_VALCAT_APP_STORE, 1u) == 0x001ULL, "T9.43e AMFI 0x5a App Store => 0x001 only");
		CHECK(rw_msbx_amfi_dyld_policy_flags(&st, RW_MSBX_VALCAT_PLATFORM, 1u) == 0x1ffULL, "T9.43f AMFI 0x5a PLATFORM => 0x1ff");
		CHECK(rw_msbx_amfi_bootarg_state(&st, RW_MSBX_VALCAT_APP_STORE, 1u) == 0ULL, "T9.43g AMFI 0x60 App Store => 0");
		CHECK(rw_msbx_amfi_bootarg_state(&st, RW_MSBX_VALCAT_PLATFORM, 1u) == 0x86ULL, "T9.43h AMFI 0x60 PLATFORM => 0x86");
		CHECK(rw_msbx_should_hide_mount(&st, RW_MSBX_VALCAT_APP_STORE, "/redwood", "root_device", "apfs", 1u), "T9.44 hide /redwood mount");
		CHECK(rw_msbx_should_hide_mount(&st, RW_MSBX_VALCAT_APP_STORE, "/System/Library/Audio/Plug-Ins/HAL", "/redwood/hal", "bindfs", 1u), "T9.45 hide bindfs mount");
		CHECK(!rw_msbx_should_hide_mount(&st, RW_MSBX_VALCAT_APP_STORE, "/", "/dev/ufs_dsu", "apfs", 1u), "T9.46 keep / mount");
		CHECK(!rw_msbx_should_hide_mount(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var", "/dev/ufs_var", "hfs", 1u), "T9.47 keep /private/var mount");
		CHECK(!rw_msbx_should_hide_mount(&st, RW_MSBX_VALCAT_PLATFORM, "/redwood", "root_device", "apfs", 1u), "T9.48 keep /redwood for PLATFORM");
		CHECK(rw_msbx_sandbox_check_should_deny(RW_MSBX_VALCAT_APP_STORE, NULL, true, 1u), "T9.49 sandbox_check NULL => confined");
		CHECK(rw_msbx_sandbox_check_should_deny(RW_MSBX_VALCAT_APP_STORE, "process-fork", true, 1u), "T9.50 sandbox_check process-fork => denied");
		CHECK(rw_msbx_sandbox_check_should_deny(RW_MSBX_VALCAT_APP_STORE, "mach-task-name", true, 1u), "T9.50b sandbox_check mach-task-name => denied");
		CHECK(rw_msbx_sandbox_check_should_deny(RW_MSBX_VALCAT_APP_STORE, "process-info-pidinfo", false, 1u), "T9.50c sandbox_check process-info-pidinfo other => denied");
		CHECK(!rw_msbx_sandbox_check_should_deny(RW_MSBX_VALCAT_APP_STORE, "process-info-pidinfo", true, 1u), "T9.50d sandbox_check process-info-pidinfo self => allowed");
		CHECK(!rw_msbx_sandbox_check_should_deny(RW_MSBX_VALCAT_APP_STORE, "mach-lookup", true, 1u), "T9.51 sandbox_check mach-lookup => allowed");
		CHECK(!rw_msbx_sandbox_check_should_deny(RW_MSBX_VALCAT_PLATFORM, NULL, true, 1u), "T9.52 PLATFORM sandbox_check NULL => 0");
		CHECK(rw_msbx_should_deny_app_dir_read(&st, RW_MSBX_VALCAT_APP_STORE, "/Applications", 1u), "T9.52b deny open /Applications");
		CHECK(rw_msbx_should_deny_app_dir_read(&st, RW_MSBX_VALCAT_APP_STORE, "/Library/Ringtones", 1u), "T9.52c deny open /Library/Ringtones");
		CHECK(!rw_msbx_should_deny_app_dir_read(&st, RW_MSBX_VALCAT_APP_STORE, "/System/Library/Frameworks", 1u), "T9.52d allow open /System/Library/Frameworks");
		CHECK(!rw_msbx_should_deny_app_dir_read(&st, RW_MSBX_VALCAT_PLATFORM, "/Applications", 1u), "T9.52e PLATFORM open /Applications allowed");
		CHECK(rw_msbx_jb_diag_path_is_noise("/System/Library/Frameworks/UIKit.framework/UIKit"), "T9.53 diag path noise filtered");
		CHECK(rw_msbx_jb_diag_path_is_noise("/System/Library/FeatureFlags/Global.plist"), "T9.53b diag FeatureFlags noise filtered");
		CHECK(rw_msbx_jb_diag_path_is_noise("/Library/Preferences/FeatureFlags/Global.plist"), "T9.53c diag Prefs FeatureFlags noise filtered");
		CHECK(!rw_msbx_jb_diag_path_is_noise("/Applications/Sileo.app"), "T9.54 diag path probe kept");
		CHECK(rw_msbx_jb_diag_sysctl_is_noise("hw.optional.arm64"), "T9.55 diag sysctl cpu feature filtered");
		CHECK(!rw_msbx_jb_diag_sysctl_is_noise("kern.secure_kernel"), "T9.56 diag sysctl kern.secure_kernel kept");
		CHECK(rw_msbx_should_deny_iokit_prop(&st, RW_MSBX_VALCAT_APP_STORE, "debug-enabled", 1u), "T9.57 deny debug-enabled IOKit prop");
		CHECK(rw_msbx_should_deny_iokit_prop(&st, RW_MSBX_VALCAT_APP_STORE, "IOKitBuildVersion", 1u), "T9.58 deny IOKitBuildVersion IOKit prop");
		CHECK(rw_msbx_should_deny_iokit_prop(&st, RW_MSBX_VALCAT_APP_STORE, "hakios,psci-osi", 1u), "T9.59 deny hakios,* IOKit prop");
		CHECK(!rw_msbx_should_deny_iokit_prop(&st, RW_MSBX_VALCAT_APP_STORE, "IOPlatformUUID", 1u), "T9.60 allow IOPlatformUUID IOKit prop");
		CHECK(!rw_msbx_should_deny_iokit_prop(&st, RW_MSBX_VALCAT_PLATFORM, "debug-enabled", 1u), "T9.61 PLATFORM allow debug-enabled");
		CHECK(!rw_msbx_should_deny_iokit_prop(&st, RW_MSBX_VALCAT_APP_STORE, "debug-enabled", 0u), "T9.62 kill-switch allow debug-enabled");
		CHECK(rw_msbx_iokit_prop_is_diag_interesting("IOPlatformSerialNumber"), "T9.63 diag IOKit serial kept");
		CHECK(!rw_msbx_iokit_prop_is_diag_interesting("IOSurfacePixelFormat"), "T9.64 diag IOKit noisy prop filtered");
		/* Wave 57f: hide JB artifacts under /(private/)var/mobile/Library/ subdirs while preserving GPU caches */
		CHECK(rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, "/var/mobile/Library/HTTPStorages/org.coolstar.SileoStore", 1u), "T9.65 hide HTTPStorages SileoStore");
		CHECK(rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/Library/Caches/org.coolstar.SileoStore", 1u), "T9.66 hide Caches SileoStore");
		CHECK(rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, "/var/mobile/Library/Preferences/com.opa334.TrollStoreLite.plist", 1u), "T9.67 hide Preferences TrollStoreLite");
		CHECK(rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, "/var/mobile/Library/Saved Application State/org.coolstar.SileoStore.savedState", 1u), "T9.68 hide SavedState SileoStore");
		CHECK(rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/Library/SplashBoard/Snapshots/org.coolstar.SileoStore", 1u), "T9.69 hide SplashBoard SileoStore");
		CHECK(!rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/Library/Caches/RedwoodMetal/cache.bin", 1u), "T9.70 preserve RedwoodMetal shader cache");
		CHECK(!rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, "/var/mobile/Library/Caches/com.redwood.turnip-cache/vk.bin", 1u), "T9.71 preserve turnip shader cache");
		CHECK(!rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, "/var/mobile/Library/Caches/org.unixnu.metal/m.bin", 1u), "T9.72 preserve unixnu metal cache");
		CHECK(!rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_APP_STORE, "/var/mobile/Library/Preferences/com.apple.UIKit.plist", 1u), "T9.73 preserve Apple prefs");
		CHECK(!rw_msbx_should_hide_jb_path(&st, RW_MSBX_VALCAT_PLATFORM, "/var/mobile/Library/HTTPStorages/org.coolstar.SileoStore", 1u), "T9.74 PLATFORM sees SileoStore");
		CHECK(rw_msbx_should_deny_app_readdir(&st, RW_MSBX_VALCAT_APP_STORE, "/private/var/mobile/Library/HTTPStorages", 1u), "T9.75 deny readdir HTTPStorages");
		CHECK(rw_msbx_should_deny_app_readdir(&st, RW_MSBX_VALCAT_APP_STORE, "/var/mobile/Library/Preferences", 1u), "T9.76 deny readdir mobile Preferences");
	}

	printf("SEC_MINIMAC_W6_HOST_SUMMARY: %d passed, %d failed\n", g_pass, g_fail);
	if (g_fail != 0) {
		return 1;
	}
	puts("TEST_SEC_MINIMAC_W6_HOST_PASS");
	return 0;
}
'''


def gate1_static_audit() -> None:
    forbidden = ("anni" + "bale").encode("ascii")
    for p in (SEC_CORE_H, MINIMAC_C, SANITIZER_PY, SELF_PY):
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token found in {p}"

    core_s = SEC_CORE_H.read_text(encoding="utf-8")
    mm_s = MINIMAC_C.read_text(encoding="utf-8")

    def strip_comments(src: str) -> str:
        src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
        src = re.sub(r"//.*", "", src)
        return src

    for name, code in (("MiniSandboxPolicyCore.h", strip_comments(core_s)), ("kern_minimac.c", strip_comments(mm_s))):
        assert not re.search(r"\b(float|double)\b", code), f"Floating-point type in {name}"
        assert "CONFIG_PROTECT" not in code, f"Encryption macro in {name}"

    # Verify exact single-source-of-truth wiring in kern_minimac.c
    assert '#include "MiniSandboxPolicyCore.h"' in mm_s
    assert "_Static_assert(FWRITE == RW_MSBX_FWRITE" in mm_s
    assert "_Static_assert(makedev(0, 0) == RW_MSBX_CONSOLE_RDEV" in mm_s
    assert "_Static_assert(CS_ADHOC == RW_MSBX_CS_ADHOC" in mm_s
    assert "rw_msbx_should_grant_platform_binary(" in mm_s

    # Wave-84: App Store stock-parity cpufamily MUST be non-SME (SM8750 Oryon has FEAT_SME=0).
    w57d_patch = ROOT / "patches/xnu-12377/app-stock-parity-w57d.patch"
    w57d_raw = w57d_patch.read_bytes()
    assert b"\r" not in w57d_raw, f"CR found in {w57d_patch}"
    w57d_s = w57d_raw.decode("utf-8")
    assert "cpufamily = (int)CPUFAMILY_ARM_COLL;" in w57d_s
    for sme_fam in (
        "CPUFAMILY_ARM_TILOS",
        "CPUFAMILY_ARM_THERA",
        "CPUFAMILY_ARM_TUPAI",
        "CPUFAMILY_ARM_TAHITI",
        "CPUFAMILY_ARM_DONAN",
        "CPUFAMILY_ARM_BRAVA",
    ):
        assert f"(int){sme_fam}" not in w57d_s, f"SME cpufamily {sme_fam} must not be exposed on SM8750"
    assert "rw_msbx_choose_validation_category(" in mm_s
    assert "rw_msbx_extract_teamid_from_entitlements(" in mm_s
    assert "rw_msbx_should_hide_jb_path(" in mm_s
    assert "app_no_plat=%llu" in mm_s
    assert "app_valcat=%llu" in mm_s
    assert "teamid_synth=%llu" in mm_s
    assert "jb_hide=%llu" in mm_s
    assert "jb_fork=%llu" in mm_s
    assert "jb_wr=%llu" in mm_s
    assert "jb_port=%llu" in mm_s
    assert "jb_sysctl=%llu" in mm_s
    assert "jb_rd=%llu" in mm_s
    assert "jb_mnt=%llu" in mm_s
    assert ".mpo_system_check_sysctlbyname = minisandbox_system_check_sysctlbyname," in mm_s
    assert ".mpo_proc_check_fork = minisandbox_proc_check_fork," in mm_s
    assert ".mpo_socket_check_connect = minisandbox_socket_check_connect," in mm_s
    assert ".mpo_vnode_check_open = minisandbox_vnode_check_open," in mm_s
    assert ".mpo_vnode_check_create = minisandbox_vnode_check_create," in mm_s
    assert ".mpo_vnode_check_access = minisandbox_vnode_check_access," in mm_s
    assert ".mpo_vnode_check_readdir = minisandbox_vnode_check_readdir," in mm_s
    assert "rw_msbx_should_deny_bootargs_sysctl(" in mm_s
    assert "rw_msbx_should_deny_console_open(" in mm_s
    assert "rw_msbx_record_sb_op(" in mm_s
    assert "rw_msbx_record_syscall_first_seen(" in mm_s
    assert "rw_msbx_record_priv_refused(" in mm_s
    assert "nx789j_minimac_stats" in mm_s and "CTLFLAG_RD" in mm_s
    assert "img4_ba_deny=%llu" in mm_s
    # Hot-path MAC hooks must NEVER allocate memory, take locks, or touch userspace/console
    for fn_name in (
        "minisandbox_vnode_check_open(",
        "minisandbox_vnode_check_create(",
        "minisandbox_vnode_check_access(",
        "minisandbox_vnode_check_readdir(",
        "minisandbox_proc_check_fork(",
        "minisandbox_socket_check_connect(",
        "minisandbox_system_check_sysctlbyname(",
        "minisandbox_iokit_check_filter_properties(",
        "minisandbox_iokit_check_get_property(",
    ):
        fn_idx = mm_s.index(fn_name)
        fn_end = mm_s.index("\n}\n", fn_idx)
        fn_body = mm_s[fn_idx:fn_end]
        for banned in ("kalloc", "malloc", "IOLock", "lck_mtx", "printf", "IOLog", "copyin", "copyout"):
            assert banned not in fn_body, f"Hot-path {fn_name} must not call {banned}"
    print("[gate1/static] PASS (pure LF, FP=0, lock-free hot-path, dual-layer wired)")


def gate2_run_c_suite(cc: str, sanitizer: str, td: Path) -> None:
    src = td / f"test_sec_minimac_{Path(cc).name}_{sanitizer}.c"
    exe = td / f"test_sec_minimac_{Path(cc).name}_{sanitizer}"
    src.write_text(C_HOST_TEST, encoding="utf-8")

    is_clang = "clang" in Path(cc).name.lower()
    flags = [
        "-std=c11", "-O1", "-g", "-pthread",
        "-Wall", "-Wextra", "-Werror",
        f"-I{SEC_CORE_H.parent}",
    ]
    if is_clang:
        flags.append("-Wshorten-64-to-32")

    run_env = os.environ.copy()
    if os.name != "nt":
        if sanitizer == "asan":
            flags.append("-fsanitize=address,undefined")
            run_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
            run_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        elif sanitizer == "tsan":
            flags.append("-fsanitize=thread")
            run_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

    subprocess.run([cc, *flags, str(src), "-o", str(exe)], check=True)
    cmd = [str(exe)]
    if os.name != "nt" and sanitizer == "tsan":
        setarch = shutil.which("setarch")
        if setarch:
            cmd = [setarch, os.uname().machine, "-R", str(exe)]
    r = subprocess.run(cmd, env=run_env, capture_output=True, text=True)
    if r.stdout:
        print(f"[{Path(cc).name}/{sanitizer}] {r.stdout.strip()}")
    if r.stderr:
        print(f"[{Path(cc).name}/{sanitizer}] {r.stderr.strip()}", file=sys.stderr)
    if r.returncode != 0:
        raise SystemExit(r.returncode)
    assert "TEST_SEC_MINIMAC_W6_HOST_PASS" in r.stdout


def _write_plist(path: Path, obj: dict) -> None:
    path.write_bytes(plistlib.dumps(obj, fmt=plistlib.FMT_XML, sort_keys=True))


def gate3_test_daemon_sanitizer(td: Path) -> None:
    sys.path.insert(0, str(SANITIZER_PY.parent))
    import sanitize_security_daemons as ssd  # noqa: E402

    # 1. Realistic staged LaunchDaemons dir with all 6 unloadable plists + protected normal iOS plists
    ld = td / "LaunchDaemons"
    ld.mkdir(parents=True, exist_ok=True)
    _write_plist(ld / "com.apple.sysmond.darwinos.plist", {
        "Label": "com.apple.sysmond", "_LimitLoadToVariant": "IsDarwinOS",
        "Program": "/usr/libexec/sysmond",
    })
    _write_plist(ld / "com.apple.systemstatusd-nonui.plist", {
        "Label": "com.apple.systemstatusd", "_LimitLoadToVariant": "HasFactoryContent",
    })
    _write_plist(ld / "com.apple.corerepaird.darwinos.plist", {
        "Label": "com.apple.corerepaird", "_LimitLoadToVariant": "IsDarwinOS",
        "LimitLoadToHardware": {"osenvironment": ["repair"]},
    })
    _write_plist(ld / "com.apple.checkerboard.plist", {
        "Label": "com.apple.checkerboard",
        "LimitLoadToHardware": {"osenvironment": ["diagnostics"]},
    })
    _write_plist(ld / "com.apple.checkerboardd.plist", {
        "Label": "com.apple.checkerboardd",
        "LimitLoadToHardware": {"osenvironment": ["diagnostics"]},
    })
    _write_plist(ld / "com.apple.devicerecoveryassistant.plist", {
        "Label": "com.apple.devicerecoveryassistant",
        "LimitLoadToHardware": {"osenvironment": ["device-recovery"]},
    })
    # Protected normal iOS plists (MUST survive untouched)
    _write_plist(ld / "com.apple.logd.plist", {
        "Label": "com.apple.logd", "_LimitLoadToVariant": "HasFullLogging",
    })
    _write_plist(ld / "com.apple.systemstatusd.plist", {"Label": "com.apple.systemstatusd"})
    _write_plist(ld / "com.apple.corerepaird.plist", {"Label": "com.apple.corerepaird"})
    _write_plist(ld / "com.apple.passd.plist", {
        "Label": "com.apple.passd",
        "RunAtLoad": False,
        "MachServices": {s: True for s in ssd.PASSD_REQUIRED_MACH_SERVICES},
    })
    _write_plist(ld / "com.apple.sharingd.plist", {
        "Label": "com.apple.sharingd",
        "RunAtLoad": False,
        "MachServices": {s: True for s in ssd.SHARINGD_REQUIRED_MACH_SERVICES},
    })
    _write_plist(ld / "com.apple.mobileassetd.plist", {
        "Label": "com.apple.mobileassetd",
        "StandardErrorPath": "/dev/null",
        "MachServices": {s: True for s in ssd.MOBILEASSETD_REQUIRED_MACH_SERVICES},
    })

    # Audit-only mode must NOT delete files
    r_aud = ssd.sanitize_launch_daemons_dir(ld, apply=False)
    assert r_aud["overall_pass"] is True and len(r_aud["would_prune"]) == 6 and len(r_aud["pruned"]) == 0
    assert (ld / "com.apple.sysmond.darwinos.plist").is_file()

    # Apply mode via CLI prunes exact 6/6 and leaves all protected plists intact
    p_cli = subprocess.run(
        [sys.executable, str(SANITIZER_PY), "--launch-daemons", str(ld), "--apply", "--json"],
        capture_output=True, text=True, check=False,
    )
    assert p_cli.returncode == 0, f"CLI --apply failed: {p_cli.stderr} {p_cli.stdout}"
    rep = json.loads(p_cli.stdout)
    assert rep["overall_pass"] is True and len(rep["pruned"]) == 6
    ssd.assert_security_daemons_audit_ok(rep)
    for fn in ssd.UNLOADABLE_VARIANT_PLISTS:
        assert not (ld / fn).exists(), f"Expected {fn} pruned"
    for fn in ("com.apple.logd.plist", "com.apple.systemstatusd.plist", "com.apple.corerepaird.plist",
               "com.apple.passd.plist", "com.apple.sharingd.plist", "com.apple.mobileassetd.plist"):
        assert (ld / fn).is_file(), f"Protected plist missing: {fn}"

    # Idempotency on second run
    rep2 = ssd.sanitize_launch_daemons_dir(ld, apply=True)
    assert rep2["overall_pass"] is True and rep2["pruned"] == [] and len(rep2["already_absent"]) == 6

    # Negative guard 1: tampered sysmond.darwinos without _LimitLoadToVariant MUST be refused (NOT deleted!)
    _write_plist(ld / "com.apple.sysmond.darwinos.plist", {
        "Label": "com.apple.sysmond",
        "Program": "/usr/libexec/sysmond",
    })
    rep_bad_meta = ssd.sanitize_launch_daemons_dir(ld, apply=True)
    assert rep_bad_meta["overall_pass"] is False and len(rep_bad_meta["refused_mismatch"]) == 1
    assert (ld / "com.apple.sysmond.darwinos.plist").is_file(), "Mismatched plist must NOT be deleted!"
    (ld / "com.apple.sysmond.darwinos.plist").unlink()

    # Negative guard 2: re-introducing pruned com.apple.passd.cloud-store MUST fail audit
    _write_plist(ld / "com.apple.passd.plist", {
        "Label": "com.apple.passd",
        "RunAtLoad": False,
        "MachServices": {**{s: True for s in ssd.PASSD_REQUIRED_MACH_SERVICES}, "com.apple.passd.cloud-store": True},
    })
    rep_bad_passd = ssd.sanitize_launch_daemons_dir(ld, apply=False)
    assert rep_bad_passd["overall_pass"] is False and any("passd_forbidden_reintroduced" in x for x in rep_bad_passd["boundaries"]["issues"])
    _write_plist(ld / "com.apple.passd.plist", {
        "Label": "com.apple.passd",
        "RunAtLoad": False,
        "MachServices": {s: True for s in ssd.PASSD_REQUIRED_MACH_SERVICES},
    })

    # Negative guard 3: re-introducing pruned com.apple.sharingd.pairedcontactmanager MUST fail audit
    _write_plist(ld / "com.apple.sharingd.plist", {
        "Label": "com.apple.sharingd",
        "RunAtLoad": False,
        "MachServices": {**{s: True for s in ssd.SHARINGD_REQUIRED_MACH_SERVICES}, "com.apple.sharingd.pairedcontactmanager": True},
    })
    rep_bad_sd = ssd.sanitize_launch_daemons_dir(ld, apply=False)
    assert rep_bad_sd["overall_pass"] is False and any("sharingd_forbidden_reintroduced" in x for x in rep_bad_sd["boundaries"]["issues"])
    _write_plist(ld / "com.apple.sharingd.plist", {
        "Label": "com.apple.sharingd",
        "RunAtLoad": False,
        "MachServices": {s: True for s in ssd.SHARINGD_REQUIRED_MACH_SERVICES},
    })

    # Negative guard 4: mobileassetd StandardErrorPath != /dev/null MUST fail audit
    _write_plist(ld / "com.apple.mobileassetd.plist", {
        "Label": "com.apple.mobileassetd",
        "StandardErrorPath": "/dev/console",
        "MachServices": {s: True for s in ssd.MOBILEASSETD_REQUIRED_MACH_SERVICES},
    })
    rep_bad_ma = ssd.sanitize_launch_daemons_dir(ld, apply=False)
    assert rep_bad_ma["overall_pass"] is False and any("mobileassetd_stderr_not_dev_null" in x for x in rep_bad_ma["boundaries"]["issues"])

    # COM6 Wave 6 noise profiler check (via CLI --com6-log)
    sample_log = td / "sample_wave23e.log"
    sample_log.write_text("\n".join([
        "mobileassetd: AppleImage4 [DEBUG] queried property: iuob => 0x0",
        "mobileassetd: AppleImage4  [INFO]   iuob  internal use-only build : 0",
        "minisandbox: request 2 (first seen from vktest[3]): answered",
        "minisandbox: lsd consume token -> 0",
        "com.apple.xpc.launchd (user/501) <Error>: Failed to bootstrap path: path = /System/Library/LaunchDaemons/com.apple.sysmond.darwinos.plist, error = 158: Service cannot be loaded on current os variant",
        "com.apple.xpc.launchd (user/501) <Warning>: failed activation: name = com.apple.passd.usage, flags = 0x100, requestor = passd[137], error = 1: Operation not permitted",
        "com.apple.xpc.launchd (user/501) <Warning>: failed activation: name = com.apple.sharingd.pairedcontactmanager, flags = 0x0, requestor = sharingd[85], error = 1: Operation not permitted",
    ]) + "\n", encoding="utf-8")
    p_log = subprocess.run(
        [sys.executable, str(SANITIZER_PY), "--com6-log", str(sample_log), "--json"],
        capture_output=True, text=True, check=True,
    )
    la = json.loads(p_log.stdout)
    assert la["apple_image4_lines"] == 2 and la["apple_image4_debug_lines"] == 1
    assert la["minisandbox_lines"] == 2 and la["minisandbox_routine_ok_lines"] == 1 and la["minisandbox_req_first_lines"] == 1
    assert la["variant_bootstrap_error_lines"] == 1 and la["variant_error_files"] == ["com.apple.sysmond.darwinos.plist"]
    assert la["passd_expected_pruned_activations"] == 1 and la["sharingd_expected_pruned_activations"] == 1
    print("[gate3/sanitize_security_daemons] PASS (6/6 prune + idempotent + 4/4 neg guards + COM6 audit)")


def _find_host_compiler(name: str) -> str | None:
    if os.name != "nt":
        sys_cc = Path("/usr/bin") / name
        if sys_cc.is_file() and os.access(sys_cc, os.X_OK):
            return str(sys_cc)
    p = shutil.which(name)
    if p and "/opt/unixnu-linux/" not in p.replace("\\", "/"):
        return p
    return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all-compilers", action="store_true",
                    help="Run both clang and gcc across ASan+UBSan+LSan and 6T TSan")
    args = ap.parse_args()

    gate1_static_audit()

    compilers = []
    if args.all_compilers:
        for cand in ("clang", "gcc"):
            p = _find_host_compiler(cand)
            if p:
                compilers.append(p)
        assert compilers, "No host C compiler found"
    else:
        cc = _find_host_compiler("clang") or _find_host_compiler("gcc") or _find_host_compiler("cc")
        assert cc, "No host C compiler found"
        compilers = [cc]

    with tempfile.TemporaryDirectory(prefix="sec_minimac_w6_") as td_s:
        td = Path(td_s)
        for cc in compilers:
            gate2_run_c_suite(cc, "asan", td)
            if os.name != "nt":
                gate2_run_c_suite(cc, "tsan", td)
        gate3_test_daemon_sanitizer(td)

    print("EFFACEABLE_SEC_W6_ALL_GATES_PASS")


if __name__ == "__main__":
    main()
