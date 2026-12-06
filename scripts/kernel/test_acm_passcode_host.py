#!/usr/bin/env python3
"""Host ASan+UBSan+LSan unit & AKS-integration test suite for NX789J Stage 2 MiniAppleCredentialManager.

Covers:
  1. Static contract & security redline checks on MiniAppleCredentialManagerCore.h,
     MiniAppleCredentialManager.cpp, and MiniAppleKeyStore.cpp weak bridge.
  2. Compiled C++17 ASan+UBSan+LSan suite exercising BOTH MiniAppleCredentialManagerCore.h
     and MiniAppleKeyStoreCore.h together:
     - DRCS v2 header framing, Ping (0x1d/0x2f), bad magic/short buffer rejection
     - Context lifecycle: Create(0x01->17B), CreateEx(0x24/0x34->21B), CreateWithExt(0x12->5B, 0x25->9B),
       refcounting, Delete(0x02) full zeroization, 300s idle TTL expiry & 64-slot eviction wipe
     - Passcode credentials (types 1..4): AddCredential(0x05), ContainsCredential(0x04),
       RemoveByType(0x09), RemoveByValue(0x06) with full secret wipe
     - Hard security rejections (-14): biometric/SEP cred types, biometry-only VerifyPolicy
       ("Biometry"/"TouchID"/"FaceID" exact boundary), biometric CredGetProperty(0x1b/0x36),
       ACMSEPControl(0x33), ACMTRM*(0x2b/0x2c), GetUnlockSecret(0x32)
     - Data & env slots: SetData(0x28), GetData(0x29), CopyData(0x35 including self-copy),
       GetInfo(0x2e->12B), SetEnv(0x1a), GetEnv(0x19)
     - End-to-end ACM <-> MiniAppleKeyStore real Argon2id + RFC 3394 bridge:
       passwordless -7, wrong passcode -10 & AKS strike count, right passcode 0 + rw_acm_copy_passphrase
       unlocking real Class A/P RFC 3394 wrapped keys, AKS backoff enforcement, zero memory leaks.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL_DIR = ROOT / "patches/xnu-12377/added/iokit/Kernel"
ACM_CORE_H = KERNEL_DIR / "MiniAppleCredentialManagerCore.h"
ACM_CPP = KERNEL_DIR / "MiniAppleCredentialManager.cpp"
KS_CORE_H = KERNEL_DIR / "MiniAppleKeyStoreCore.h"
KS_CPP = KERNEL_DIR / "MiniAppleKeyStore.cpp"
SELF_PY = Path(__file__).resolve()

CPP_TEST = r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "MiniAppleKeyStoreCore.h"
#include "MiniAppleCredentialManagerCore.h"

/* =========================================================================
 * Combined Mock Platform (Real RwAksEngine + RwAcmEngine)
 * ========================================================================= */

struct CombinedEnv {
	uint64_t nowNs = 1000000000ULL;
	uint64_t rngState = 0x51a7c0de99112233ULL;
	uint8_t  slots[2][RW_AKS_SLOT_SIZE];
	bool     slotValid[2] = { false, false };
	size_t   allocs = 0;
	size_t   frees = 0;
	struct RwAksEngine aks;
	struct RwAcmEngine acm;
};

static uint64_t
next_u64(CombinedEnv *e)
{
	uint64_t x = e->rngState;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	e->rngState = x;
	return x;
}

static void
cb_rand(void *ctx, uint8_t *buf, size_t len)
{
	CombinedEnv *e = (CombinedEnv *)ctx;
	for (size_t i = 0; i < len; i++) {
		buf[i] = (uint8_t)(next_u64(e) & 0xffu);
	}
}

static uint64_t
cb_uptime(void *ctx)
{
	return ((CombinedEnv *)ctx)->nowNs;
}

static void *
cb_alloc(void *ctx, size_t len)
{
	((CombinedEnv *)ctx)->allocs++;
	return std::malloc(len);
}

static void
cb_free(void *ctx, void *ptr, size_t len)
{
	(void)len;
	if (ptr != nullptr) {
		((CombinedEnv *)ctx)->frees++;
		std::free(ptr);
	}
}

static int
cb_read_slot(void *ctx, uint32_t slotIdx, uint8_t outBuf[RW_AKS_SLOT_SIZE])
{
	CombinedEnv *e = (CombinedEnv *)ctx;
	if (slotIdx >= 2u || !e->slotValid[slotIdx]) {
		return 1; /* ENOENT */
	}
	std::memcpy(outBuf, e->slots[slotIdx], RW_AKS_SLOT_SIZE);
	return 0;
}

static int
cb_write_slot(void *ctx, uint32_t slotIdx, const uint8_t inBuf[RW_AKS_SLOT_SIZE])
{
	CombinedEnv *e = (CombinedEnv *)ctx;
	if (slotIdx >= 2u) {
		return -1;
	}
	std::memcpy(e->slots[slotIdx], inBuf, RW_AKS_SLOT_SIZE);
	e->slotValid[slotIdx] = true;
	return 0;
}

static uint64_t
cb_calendar(void *ctx)
{
	return 1770000000ULL + (((CombinedEnv *)ctx)->nowNs / 1000000000ULL);
}

static bool
cb_writable(void *ctx)
{
	(void)ctx;
	return true;
}

static int32_t
cb_acm_verify_passcode(void *ctx, const uint8_t *pass, size_t len)
{
	CombinedEnv *e = (CombinedEnv *)ctx;
	bool changed = false;
	rw_aks_engine_load(&e->aks, &changed);
	return rw_aks_try_passcode_sync(&e->aks, pass, len, false, nullptr, nullptr);
}

static void
cb_acm_query_state(void *ctx, bool *hasPassOut, bool *lockedOut, uint32_t *failedOut, uint32_t *blockedOut)
{
	CombinedEnv *e = (CombinedEnv *)ctx;
	bool changed = false;
	rw_aks_engine_load(&e->aks, &changed);
	if (hasPassOut) *hasPassOut = (e->aks.record.hasPasscode != 0u);
	if (lockedOut)  *lockedOut  = e->aks.locked;
	if (failedOut)  *failedOut  = e->aks.record.failedAttempts;
	if (blockedOut) *blockedOut = rw_aks_seconds_blocked(e->nowNs, e->aks.blockedUntilUptimeNs);
}

static void
init_env(CombinedEnv *e)
{
	struct RwAksPlatformOps aksOps = {};
	aksOps.ctx = e;
	aksOps.readSlot = cb_read_slot;
	aksOps.writeSlot = cb_write_slot;
	aksOps.randomBytes = cb_rand;
	aksOps.uptimeNs = cb_uptime;
	aksOps.calendarSec = cb_calendar;
	aksOps.allocBuf = cb_alloc;
	aksOps.freeBuf = cb_free;
	aksOps.isStorageWritable = cb_writable;
	rw_aks_engine_init(&e->aks, &aksOps);
	/* Keep host test fast while running real Argon2id v1.3 */
	e->aks.cfgArgon2KiB = 128u;
	e->aks.cfgArgon2Passes = 1u;

	struct RwAcmPlatformOps acmOps = {};
	acmOps.ctx = e;
	acmOps.randomBytes = cb_rand;
	acmOps.uptimeNs = cb_uptime;
	acmOps.verifyPasscode = cb_acm_verify_passcode;
	acmOps.queryKeystoreState = cb_acm_query_state;
	rw_acm_engine_init(&e->acm, &acmOps);
}

static std::vector<uint8_t>
build_drcs(uint8_t cmd, const std::vector<uint8_t> &payload = {})
{
	std::vector<uint8_t> buf(RW_ACM_DRCS_HDR_SIZE + payload.size(), 0u);
	rw_acm_store32_le(buf.data(), RW_ACM_DRCS_MAGIC);
	buf[4] = cmd;
	buf[5] = 0u;
	buf[6] = 0u;
	buf[7] = RW_ACM_DRCS_VERSION;
	if (!payload.empty()) {
		std::memcpy(buf.data() + RW_ACM_DRCS_HDR_SIZE, payload.data(), payload.size());
	}
	return buf;
}

static void
append_u32(std::vector<uint8_t> &v, uint32_t x)
{
	uint8_t tmp[4];
	rw_acm_store32_le(tmp, x);
	v.insert(v.end(), tmp, tmp + 4);
}

static bool
is_all_zero(const void *ptr, size_t n)
{
	const uint8_t *p = (const uint8_t *)ptr;
	for (size_t i = 0; i < n; i++) {
		if (p[i] != 0u) return false;
	}
	return true;
}

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		g_fail++; \
		std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
	} \
} while (0)

int
main(void)
{
	CombinedEnv env;
	init_env(&env);

	uint8_t out[1024];
	size_t outLen = 0;

	/* ---- T1: DRCS header framing & unknown opcode ---- */
	{
		uint8_t shortBuf[4] = { 'D', 'R', 'C', 'S' };
		CHECK(rw_acm_dispatch_drcs(&env.acm, shortBuf, sizeof(shortBuf), out, sizeof(out), &outLen) == RW_ACM_ERR_INVALID_PARAM,
		    "T1.1 short header -> -3");

		auto badMagic = build_drcs(RW_ACM_CMD_PING);
		badMagic[0] = 'X';
		CHECK(rw_acm_dispatch_drcs(&env.acm, badMagic.data(), badMagic.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_INVALID_PARAM,
		    "T1.2 bad magic -> -3");

		auto badCmd = build_drcs(0xeeu);
		CHECK(rw_acm_dispatch_drcs(&env.acm, badCmd.data(), badCmd.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_NOT_SUPPORTED,
		    "T1.3 unknown cmd -> -14");
	}

	/* ---- T2: Ping (0x1d & 0x2f) ---- */
	{
		auto p1 = build_drcs(RW_ACM_CMD_PING_LEGACY);
		auto p2 = build_drcs(RW_ACM_CMD_PING);
		CHECK(rw_acm_dispatch_drcs(&env.acm, p1.data(), p1.size(), out, sizeof(out), &outLen) == 0 && outLen == 0,
		    "T2.1 ping legacy 0x1d -> 0");
		CHECK(rw_acm_dispatch_drcs(&env.acm, p2.data(), p2.size(), out, sizeof(out), &outLen) == 0 && outLen == 0,
		    "T2.2 ping 0x2f -> 0");
	}

	/* ---- T3 & T4: Create, CreateEx, CreateWithExt, Refcount & Delete wipe ---- */
	uint8_t h1[16], h2[16];
	uint32_t id2 = 0;
	{
		auto c1 = build_drcs(RW_ACM_CMD_CREATE);
		CHECK(rw_acm_dispatch_drcs(&env.acm, c1.data(), c1.size(), out, sizeof(out), &outLen) == 0 && outLen == 17u,
		    "T3.1 create 0x01 -> 17B");
		CHECK(out[16] == 1u, "T3.2 create isNew=1");
		std::memcpy(h1, out, 16);

		auto c2 = build_drcs(RW_ACM_CMD_CREATE_EX);
		CHECK(rw_acm_dispatch_drcs(&env.acm, c2.data(), c2.size(), out, sizeof(out), &outLen) == 0 && outLen == 21u,
		    "T3.3 create_ex 0x24 -> 21B");
		CHECK(out[16] == 1u, "T3.4 create_ex isNew=1");
		std::memcpy(h2, out, 16);
		id2 = rw_acm_load32_le(out + 17);
		CHECK(id2 == 2u && std::memcmp(h1, h2, 16) != 0, "T3.5 unique handles & monotonic numericId");

		auto c3 = build_drcs(RW_ACM_CMD_CREATE_EX2);
		CHECK(rw_acm_dispatch_drcs(&env.acm, c3.data(), c3.size(), out, sizeof(out), &outLen) == 0 && outLen == 21u,
		    "T3.6 create_ex2 0x34 -> 21B");
		CHECK(rw_acm_load32_le(out + 17) == 3u, "T3.7 numericId == 3");

		/* Attach h1 via CreateWithExt (0x12) -> 5B [valid=1][isNew=0], refCount 1->2 */
		std::vector<uint8_t> pExt(h1, h1 + 16);
		auto ext1 = build_drcs(RW_ACM_CMD_CREATE_EXT, pExt);
		CHECK(rw_acm_dispatch_drcs(&env.acm, ext1.data(), ext1.size(), out, sizeof(out), &outLen) == 0 && outLen == 5u,
		    "T4.1 create_with_ext 0x12 -> 5B");
		CHECK(rw_acm_load32_le(out) == 1u && out[4] == 0u, "T4.2 valid=1 isNew=0");

		/* Unknown handle -> valid=0 */
		std::vector<uint8_t> badH(16, 0xAB);
		auto extBad = build_drcs(RW_ACM_CMD_CREATE_EXT_EX, badH);
		CHECK(rw_acm_dispatch_drcs(&env.acm, extBad.data(), extBad.size(), out, sizeof(out), &outLen) == 0 && outLen == 9u,
		    "T4.3 create_with_ext_ex 0x25 -> 9B");
		CHECK(rw_acm_load32_le(out) == 0u, "T4.4 unknown ext handle -> valid=0");

		/* Known handle h2 -> 9B valid=1, id=id2 */
		std::vector<uint8_t> pExt2(h2, h2 + 16);
		auto ext2 = build_drcs(RW_ACM_CMD_CREATE_EXT_EX, pExt2);
		CHECK(rw_acm_dispatch_drcs(&env.acm, ext2.data(), ext2.size(), out, sizeof(out), &outLen) == 0 && outLen == 9u,
		    "T4.5 ext_ex valid handle -> 9B");
		CHECK(rw_acm_load32_le(out) == 1u && rw_acm_load32_le(out + 5) == id2, "T4.6 ext_ex matches numericId");

		/* Put secret in h1, delete once (refCount 2->1 stays alive), delete twice (wiped!) */
		std::vector<uint8_t> addP(h1, h1 + 16);
		append_u32(addP, RW_ACM_CRED_PASSPHRASE_ENTERED);
		addP.insert(addP.end(), 24, 0u);
		const char *sec = "SecretPass!";
		append_u32(addP, (uint32_t)std::strlen(sec));
		addP.insert(addP.end(), (const uint8_t *)sec, (const uint8_t *)sec + std::strlen(sec));
		append_u32(addP, RW_ACM_SCOPE_CONTEXT);
		auto addCmd = build_drcs(RW_ACM_CMD_ADD_CRED, addP);
		CHECK(rw_acm_dispatch_drcs(&env.acm, addCmd.data(), addCmd.size(), out, sizeof(out), &outLen) == 0,
		    "T4.7 add passcode cred on h1");

		struct RwAcmContext *h1Slot = rw_acm_find_context(&env.acm, h1, env.nowNs);
		CHECK(h1Slot != nullptr && h1Slot->refCount == 2u, "T4.8 h1 refCount == 2");

		auto del1 = build_drcs(RW_ACM_CMD_DELETE, std::vector<uint8_t>(h1, h1 + 16));
		CHECK(rw_acm_dispatch_drcs(&env.acm, del1.data(), del1.size(), out, sizeof(out), &outLen) == 0,
		    "T4.9 first delete decrements refCount");
		CHECK(h1Slot->inUse && h1Slot->refCount == 1u, "T4.10 still alive with refCount=1");
		CHECK(rw_acm_dispatch_drcs(&env.acm, del1.data(), del1.size(), out, sizeof(out), &outLen) == 0,
		    "T4.11 second delete frees & wipes slot");
		CHECK(!h1Slot->inUse && is_all_zero(h1Slot->passphrase, sizeof(h1Slot->passphrase)) &&
		      is_all_zero(h1Slot->handle, sizeof(h1Slot->handle)),
		    "T4.12 deleted slot secret & handle completely zeroed");
	}

	/* ---- T5 & T6: Passcode creds + Hard Rejections (-14) on Biometry/SEP/TRM ---- */
	{
		/* Reject biometric/SEP credential types in ADD_CRED (0x05) */
		uint32_t badTypes[] = { 0u, 5u, 6u, 7u, 10u, 23u, 0xffu };
		for (uint32_t bt : badTypes) {
			std::vector<uint8_t> p(h2, h2 + 16);
			append_u32(p, bt);
			p.insert(p.end(), 24, 0u);
			append_u32(p, 4u);
			p.insert(p.end(), { 1, 2, 3, 4 });
			append_u32(p, RW_ACM_SCOPE_CONTEXT);
			auto cmd = build_drcs(RW_ACM_CMD_ADD_CRED, p);
			CHECK(rw_acm_dispatch_drcs(&env.acm, cmd.data(), cmd.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_NOT_SUPPORTED,
			    "T6.1 non-passcode cred type rejected -14");
		}
		CHECK(env.acm.stats.bioRejected == 7u, "T6.2 bioRejected counter == 7");

		/* Add valid passcode cred type 1..4 & query CONTAINS_CRED + REMOVE */
		for (uint32_t pt = 1u; pt <= 4u; pt++) {
			std::vector<uint8_t> p(h2, h2 + 16);
			append_u32(p, pt);
			p.insert(p.end(), 24, 0u);
			append_u32(p, 6u);
			p.insert(p.end(), { '1', '2', '3', '4', '5', '6' });
			append_u32(p, RW_ACM_SCOPE_CONTEXT);
			auto cmd = build_drcs(RW_ACM_CMD_ADD_CRED, p);
			CHECK(rw_acm_dispatch_drcs(&env.acm, cmd.data(), cmd.size(), out, sizeof(out), &outLen) == 0,
			    "T5.1 passcode cred type 1..4 accepted");

			std::vector<uint8_t> q(h2, h2 + 16);
			append_u32(q, pt);
			append_u32(q, RW_ACM_SCOPE_CONTEXT);
			auto qcmd = build_drcs(RW_ACM_CMD_CONTAINS_CRED, q);
			CHECK(rw_acm_dispatch_drcs(&env.acm, qcmd.data(), qcmd.size(), out, sizeof(out), &outLen) == 0 &&
			      outLen == 4u && rw_acm_load32_le(out) == 1u,
			    "T5.2 contains_cred returns 1");
		}

		/* Querying biometry credType=5 via CONTAINS_CRED honestly returns found=0 */
		{
			std::vector<uint8_t> q(h2, h2 + 16);
			append_u32(q, 5u);
			append_u32(q, RW_ACM_SCOPE_CONTEXT);
			auto qcmd = build_drcs(RW_ACM_CMD_CONTAINS_CRED, q);
			CHECK(rw_acm_dispatch_drcs(&env.acm, qcmd.data(), qcmd.size(), out, sizeof(out), &outLen) == 0 &&
			      outLen == 4u && rw_acm_load32_le(out) == 0u,
			    "T6.3 contains_cred(biometry=5) returns 0");
		}

		/* RemoveByType (0x09) wipes passphrase */
		struct RwAcmContext *h2Slot = rw_acm_find_context(&env.acm, h2, env.nowNs);
		{
			std::vector<uint8_t> r(h2, h2 + 16);
			append_u32(r, RW_ACM_CRED_PASSPHRASE_ENTERED);
			append_u32(r, RW_ACM_SCOPE_CONTEXT);
			auto rcmd = build_drcs(RW_ACM_CMD_REMOVE_CRED_TYPE, r);
			CHECK(rw_acm_dispatch_drcs(&env.acm, rcmd.data(), rcmd.size(), out, sizeof(out), &outLen) == 0,
			    "T5.3 remove_cred_type 0x09 -> 0");
			CHECK(!h2Slot->hasPassphrase && is_all_zero(h2Slot->passphrase, sizeof(h2Slot->passphrase)),
			    "T5.4 remove_cred_type zeroes passphrase");
		}

		/* Re-add and RemoveByValue (0x06) wipes passphrase */
		{
			std::vector<uint8_t> p(h2, h2 + 16);
			append_u32(p, RW_ACM_CRED_PASSPHRASE_ENTERED);
			p.insert(p.end(), 24, 0u);
			append_u32(p, 4u);
			p.insert(p.end(), { '9', '8', '7', '6' });
			append_u32(p, RW_ACM_SCOPE_CONTEXT);
			CHECK(rw_acm_dispatch_drcs(&env.acm, build_drcs(RW_ACM_CMD_ADD_CRED, p).data(),
			      build_drcs(RW_ACM_CMD_ADD_CRED, p).size(), out, sizeof(out), &outLen) == 0,
			    "T5.5 re-add cred");
			auto rmv = build_drcs(RW_ACM_CMD_REMOVE_CRED_VAL, std::vector<uint8_t>(h2, h2 + 16));
			CHECK(rw_acm_dispatch_drcs(&env.acm, rmv.data(), rmv.size(), out, sizeof(out), &outLen) == 0,
			    "T5.6 remove_cred_val 0x06 -> 0");
			CHECK(!h2Slot->hasPassphrase && is_all_zero(h2Slot->passphrase, sizeof(h2Slot->passphrase)),
			    "T5.7 remove_cred_val zeroes passphrase");
		}

		/* Biometry-only policy tags in VERIFY_POLICY (exact edge lengths 6/7/8!) -> -14 */
		const char *bioPols[] = { "FaceID", "TouchID", "Biometry", "DeviceOwnerAuthenticationWithBiometrics" };
		for (const char *bp : bioPols) {
			std::vector<uint8_t> p(h2, h2 + 16);
			p.insert(p.end(), (const uint8_t *)bp, (const uint8_t *)bp + std::strlen(bp));
			auto cmd = build_drcs(RW_ACM_CMD_VERIFY_POLICY, p);
			int32_t rc = rw_acm_dispatch_drcs(&env.acm, cmd.data(), cmd.size(), out, sizeof(out), &outLen);
			if (std::strcmp(bp, "DeviceOwnerAuthenticationWithBiometrics") == 0) {
				/* "Biometrics" does not contain exact "Biometry", should fail cleanly via AKS (-7 no passcode) */
				CHECK(rc == RW_ACM_ERR_CRED_NOT_FOUND, "T6.4 non-matching tag reaches AKS no-passcode (-7)");
			} else {
				CHECK(rc == RW_ACM_ERR_NOT_SUPPORTED, "T6.5 FaceID/TouchID/Biometry exact policy rejected -14");
			}
		}

		/* Global & Context CredGetProperty reject biometry type 5 -> -14 */
		{
			std::vector<uint8_t> gp;
			append_u32(gp, 5u);
			append_u32(gp, 1u);
			auto gcmd = build_drcs(RW_ACM_CMD_GLOBAL_CRED_PROP, gp);
			CHECK(rw_acm_dispatch_drcs(&env.acm, gcmd.data(), gcmd.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_NOT_SUPPORTED,
			    "T6.6 global cred_prop(bio=5) -> -14");

			std::vector<uint8_t> cp(h2, h2 + 16);
			append_u32(cp, 6u);
			append_u32(cp, 1u);
			auto ccmd = build_drcs(RW_ACM_CMD_CTX_CRED_PROP, cp);
			CHECK(rw_acm_dispatch_drcs(&env.acm, ccmd.data(), ccmd.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_NOT_SUPPORTED,
			    "T6.7 ctx cred_prop(bio=6) -> -14");
		}

		/* Hard reject SEPControl(0x33), TRM(0x2b/0x2c), GetUnlockSecret(0x32) -> -14 */
		uint8_t sepCmds[] = {
			RW_ACM_CMD_SEP_CONTROL, RW_ACM_CMD_TRM_SAVE, RW_ACM_CMD_TRM_LOAD, RW_ACM_CMD_GET_UNLOCK_SECRET
		};
		for (uint8_t sc : sepCmds) {
			auto cmd = build_drcs(sc, std::vector<uint8_t>(h2, h2 + 16));
			CHECK(rw_acm_dispatch_drcs(&env.acm, cmd.data(), cmd.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_NOT_SUPPORTED,
			    "T6.8 SEP/TRM/GetUnlockSecret hard rejected -14");
		}
		CHECK(env.acm.stats.sepRejected == 4u, "T6.9 sepRejected counter == 4");
	}

	/* ---- T7: SetData, GetData, CopyData (incl self-copy), GetInfo, EnvVar ---- */
	{
		const char *blob = "ACM-DATA-BLOB-42";
		std::vector<uint8_t> sd(h2, h2 + 16);
		append_u32(sd, 7u);
		append_u32(sd, (uint32_t)std::strlen(blob));
		sd.insert(sd.end(), (const uint8_t *)blob, (const uint8_t *)blob + std::strlen(blob));
		auto sdCmd = build_drcs(RW_ACM_CMD_SET_DATA, sd);
		CHECK(rw_acm_dispatch_drcs(&env.acm, sdCmd.data(), sdCmd.size(), out, sizeof(out), &outLen) == 0,
		    "T7.1 set_data 0x28 -> 0");

		std::vector<uint8_t> gd(h2, h2 + 16);
		append_u32(gd, 7u);
		gd.push_back(0u);
		auto gdCmd = build_drcs(RW_ACM_CMD_GET_DATA, gd);
		CHECK(rw_acm_dispatch_drcs(&env.acm, gdCmd.data(), gdCmd.size(), out, sizeof(out), &outLen) == 0 &&
		      outLen == std::strlen(blob) && std::memcmp(out, blob, outLen) == 0,
		    "T7.2 get_data 0x29 roundtrip exact");

		/* Self-copy (same ctx, same type) must preserve data rather than wiping it! */
		std::vector<uint8_t> selfCp;
		append_u32(selfCp, 1u);
		selfCp.insert(selfCp.end(), h2, h2 + 16);
		selfCp.insert(selfCp.end(), h2, h2 + 16);
		append_u32(selfCp, 7u);
		append_u32(selfCp, 7u);
		auto scCmd = build_drcs(RW_ACM_CMD_COPY_DATA, selfCp);
		CHECK(rw_acm_dispatch_drcs(&env.acm, scCmd.data(), scCmd.size(), out, sizeof(out), &outLen) == 0,
		    "T7.3 copy_data self-copy -> 0");
		CHECK(rw_acm_dispatch_drcs(&env.acm, gdCmd.data(), gdCmd.size(), out, sizeof(out), &outLen) == 0 &&
		      outLen == std::strlen(blob) && std::memcmp(out, blob, outLen) == 0,
		    "T7.4 self-copy preserved bytes intact");

		/* Copy to another context & different dataType */
		auto crDst = build_drcs(RW_ACM_CMD_CREATE);
		CHECK(rw_acm_dispatch_drcs(&env.acm, crDst.data(), crDst.size(), out, sizeof(out), &outLen) == 0, "T7.5 create dst");
		uint8_t hDst[16];
		std::memcpy(hDst, out, 16);
		std::vector<uint8_t> cp;
		append_u32(cp, 1u);
		cp.insert(cp.end(), hDst, hDst + 16);
		cp.insert(cp.end(), h2, h2 + 16);
		append_u32(cp, 9u);
		append_u32(cp, 7u);
		auto cpCmd = build_drcs(RW_ACM_CMD_COPY_DATA, cp);
		CHECK(rw_acm_dispatch_drcs(&env.acm, cpCmd.data(), cpCmd.size(), out, sizeof(out), &outLen) == 0,
		    "T7.6 copy_data cross-context -> 0");

		std::vector<uint8_t> gdDst(hDst, hDst + 16);
		append_u32(gdDst, 9u);
		gdDst.push_back(0u);
		auto gdDstCmd = build_drcs(RW_ACM_CMD_GET_DATA, gdDst);
		CHECK(rw_acm_dispatch_drcs(&env.acm, gdDstCmd.data(), gdDstCmd.size(), out, sizeof(out), &outLen) == 0 &&
		      outLen == std::strlen(blob) && std::memcmp(out, blob, outLen) == 0,
		    "T7.7 copy_data destination matches");

		/* GetInfo (0x2e -> 12B) */
		std::vector<uint8_t> gi;
		append_u32(gi, 1u);
		gi.insert(gi.end(), h2, h2 + 16);
		append_u32(gi, 0u);
		auto giCmd = build_drcs(RW_ACM_CMD_GET_INFO, gi);
		CHECK(rw_acm_dispatch_drcs(&env.acm, giCmd.data(), giCmd.size(), out, sizeof(out), &outLen) == 0 &&
		      outLen == 12u && rw_acm_load32_le(out) == 1u && rw_acm_load32_le(out + 4) == id2,
		    "T7.8 get_info 0x2e returns 12B [valid=1][numericId]");

		/* SetEnv (0x1a) / GetEnv (0x19) */
		std::vector<uint8_t> se;
		append_u32(se, 42u);
		append_u32(se, 3u);
		se.insert(se.end(), { 'A', 'C', 'M' });
		auto seCmd = build_drcs(RW_ACM_CMD_SET_ENV, se);
		CHECK(rw_acm_dispatch_drcs(&env.acm, seCmd.data(), seCmd.size(), out, sizeof(out), &outLen) == 0,
		    "T7.9 set_env 0x1a -> 0");
		std::vector<uint8_t> ge;
		append_u32(ge, 42u);
		auto geCmd = build_drcs(RW_ACM_CMD_GET_ENV, ge);
		CHECK(rw_acm_dispatch_drcs(&env.acm, geCmd.data(), geCmd.size(), out, sizeof(out), &outLen) == 0 &&
		      outLen == 3u && std::memcmp(out, "ACM", 3) == 0,
		    "T7.10 get_env 0x19 roundtrip exact");
	}

	/* ---- T8: 300s Idle TTL Expiry & 64-slot Eviction Wipe ---- */
	{
		env.nowNs += RW_ACM_CTX_TTL_NS + 1000000ULL;
		rw_acm_sweep_expired(&env.acm, env.nowNs);
		CHECK(rw_acm_active_count(&env.acm) == 0u, "T8.1 all stale contexts expired after 300s TTL");
		bool allZero = true;
		for (uint32_t i = 0; i < RW_ACM_MAX_CONTEXTS; i++) {
			if (!is_all_zero(&env.acm.contexts[i], sizeof(env.acm.contexts[i]))) {
				allZero = false;
			}
		}
		CHECK(allZero, "T8.2 expired contexts completely zeroed");

		/* Fill all 64 slots, attach secret to oldest slot #0, allocate #65 -> evicts & wipes #0 */
		uint8_t oldestH[16];
		for (uint32_t i = 0; i < RW_ACM_MAX_CONTEXTS; i++) {
			env.nowNs += 1000000ULL;
			auto cr = build_drcs(RW_ACM_CMD_CREATE);
			CHECK(rw_acm_dispatch_drcs(&env.acm, cr.data(), cr.size(), out, sizeof(out), &outLen) == 0, "T8.3 fill slot");
			if (i == 0u) {
				std::memcpy(oldestH, out, 16);
				std::vector<uint8_t> p(oldestH, oldestH + 16);
				append_u32(p, RW_ACM_CRED_PASSPHRASE_ENTERED);
				p.insert(p.end(), 24, 0u);
				append_u32(p, 4u);
				p.insert(p.end(), { 'E', 'V', 'I', 'C' });
				append_u32(p, RW_ACM_SCOPE_CONTEXT);
				auto ac = build_drcs(RW_ACM_CMD_ADD_CRED, p);
				CHECK(rw_acm_dispatch_drcs(&env.acm, ac.data(), ac.size(), out, sizeof(out), &outLen) == 0,
				    "T8.4 attach secret to oldest slot");
			}
		}
		CHECK(rw_acm_active_count(&env.acm) == RW_ACM_MAX_CONTEXTS, "T8.5 64 active contexts");

		env.nowNs += 1000000ULL;
		auto cr65 = build_drcs(RW_ACM_CMD_CREATE);
		CHECK(rw_acm_dispatch_drcs(&env.acm, cr65.data(), cr65.size(), out, sizeof(out), &outLen) == 0,
		    "T8.6 65th create evicts oldest cleanly");
		CHECK(rw_acm_active_count(&env.acm) == RW_ACM_MAX_CONTEXTS, "T8.7 active stays 64");
		CHECK(rw_acm_find_context(&env.acm, oldestH, env.nowNs) == nullptr, "T8.8 oldest handle evicted");
		uint8_t tmpPass[64];
		size_t tmpLen = 0;
		CHECK(!rw_acm_copy_passphrase(&env.acm, oldestH, 16, tmpPass, sizeof(tmpPass), &tmpLen),
		    "T8.9 evicted handle lookup misses");

		/* Expire all 64 before T9 */
		env.nowNs += RW_ACM_CTX_TTL_NS + 1000000ULL;
		rw_acm_sweep_expired(&env.acm, env.nowNs);
		CHECK(rw_acm_active_count(&env.acm) == 0u, "T8.10 clean slate before T9");
	}

	/* ---- T9: End-to-End ACM <-> MiniAppleKeyStore (Real Argon2id + RFC 3394 + Backoff) ---- */
	{
		bool changed = false;
		rw_aks_engine_load(&env.aks, &changed);

		/* 9a. Passwordless global prop says hasPass=0 */
		{
			std::vector<uint8_t> gp;
			append_u32(gp, RW_ACM_CRED_PASSPHRASE_ENTERED);
			append_u32(gp, 1u);
			auto gcmd = build_drcs(RW_ACM_CMD_GLOBAL_CRED_PROP, gp);
			CHECK(rw_acm_dispatch_drcs(&env.acm, gcmd.data(), gcmd.size(), out, sizeof(out), &outLen) == 0 &&
			      outLen == 4u && rw_acm_load32_le(out) == 0u,
			    "T9.1 passwordless global prop hasPass==0");
		}

		/* 9b. Set real passcode "246810" in MiniAppleKeyStore */
		const uint8_t goodPass[] = { '2', '4', '6', '8', '1', '0' };
		const uint8_t badPass[]  = { '0', '0', '0', '0', '0', '0' };
		bool chg = false, fst = false;
		CHECK(rw_aks_change_secret_sync(&env.aks, nullptr, 0, goodPass, sizeof(goodPass),
		      nullptr, 0, &chg, &fst) == RW_AKS_RET_SUCCESS && chg,
		    "T9.2 commit real passcode 246810 via Argon2id");

		/* Wrap real Class A (class 6) & Class P (class 12) Keychain keys (32B -> 40B RFC 3394) */
		uint8_t plainA[32], wrappedA[40], plainP[32], wrappedP[40];
		cb_rand(&env, plainA, sizeof(plainA));
		cb_rand(&env, plainP, sizeof(plainP));
		CHECK(rw_aks_bag_wrap(&env.aks, 6u, plainA, sizeof(plainA), wrappedA) == 0,
		    "T9.3 wrap Class A (6) RFC 3394");
		CHECK(rw_aks_bag_wrap(&env.aks, 12u, plainP, sizeof(plainP), wrappedP) == 0,
		    "T9.4 wrap Class P (12) RFC 3394");

		/* Global prop now reports hasPass=1 */
		{
			std::vector<uint8_t> gp;
			append_u32(gp, RW_ACM_CRED_PASSPHRASE_ENTERED);
			append_u32(gp, 1u);
			auto gcmd = build_drcs(RW_ACM_CMD_GLOBAL_CRED_PROP, gp);
			CHECK(rw_acm_dispatch_drcs(&env.acm, gcmd.data(), gcmd.size(), out, sizeof(out), &outLen) == 0 &&
			      rw_acm_load32_le(out) == 1u,
			    "T9.6 global prop hasPass==1 after passcode set");
		}

		/* Lock device -> Class A unwrap must fail with 0xe00002e2 (RW_AKS_RET_NOT_PERMITTED) */
		bool lockChg = false;
		rw_aks_engine_lock(&env.aks, &lockChg);
		uint8_t unA[32];
		CHECK(lockChg && rw_aks_bag_unwrap(&env.aks, 6u, wrappedA, sizeof(wrappedA), unA) == RW_AKS_RET_NOT_PERMITTED,
		    "T9.7 Class A unwrap locked -> 0xe00002e2");

		/* Create ACM ctx, verify without credential -> -7 */
		auto cr = build_drcs(RW_ACM_CMD_CREATE);
		CHECK(rw_acm_dispatch_drcs(&env.acm, cr.data(), cr.size(), out, sizeof(out), &outLen) == 0, "T9.8 create acm ctx");
		uint8_t hAuth[16];
		std::memcpy(hAuth, out, 16);

		auto vpEmpty = build_drcs(RW_ACM_CMD_VERIFY_POLICY, std::vector<uint8_t>(hAuth, hAuth + 16));
		CHECK(rw_acm_dispatch_drcs(&env.acm, vpEmpty.data(), vpEmpty.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_CRED_NOT_FOUND,
		    "T9.9 verify_policy with no cred -> -7");

		/* Attach WRONG passcode -> VERIFY_POLICY fails (-10) & increments AKS strike */
		{
			std::vector<uint8_t> ap(hAuth, hAuth + 16);
			append_u32(ap, RW_ACM_CRED_PASSPHRASE_ENTERED);
			ap.insert(ap.end(), 24, 0u);
			append_u32(ap, (uint32_t)sizeof(badPass));
			ap.insert(ap.end(), badPass, badPass + sizeof(badPass));
			append_u32(ap, RW_ACM_SCOPE_CONTEXT);
			auto ac = build_drcs(RW_ACM_CMD_ADD_CRED, ap);
			CHECK(rw_acm_dispatch_drcs(&env.acm, ac.data(), ac.size(), out, sizeof(out), &outLen) == 0,
			    "T9.10 attach wrong passcode");
			auto vp = build_drcs(RW_ACM_CMD_VERIFY_POLICY, std::vector<uint8_t>(hAuth, hAuth + 16));
			CHECK(rw_acm_dispatch_drcs(&env.acm, vp.data(), vp.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_AUTH_FAILED,
			    "T9.11 wrong passcode verify_policy -> -10");
			CHECK(env.aks.record.failedAttempts == 1u, "T9.12 AKS failedAttempts incremented to 1");
		}

		/* Query failed count via CTX_CRED_PROP (0x36, propId=2) -> 1 */
		{
			std::vector<uint8_t> cpq(hAuth, hAuth + 16);
			append_u32(cpq, RW_ACM_CRED_PASSPHRASE_ENTERED);
			append_u32(cpq, 2u);
			auto ccmd = build_drcs(RW_ACM_CMD_CTX_CRED_PROP, cpq);
			CHECK(rw_acm_dispatch_drcs(&env.acm, ccmd.data(), ccmd.size(), out, sizeof(out), &outLen) == 0 &&
			      rw_acm_load32_le(out) == 1u,
			    "T9.13 ctx cred_prop(failedAttempts) == 1");
		}

		/* Attach RIGHT passcode -> VERIFY_POLICY succeeds (0) and resets AKS strikes */
		{
			std::vector<uint8_t> ap(hAuth, hAuth + 16);
			append_u32(ap, RW_ACM_CRED_PASSPHRASE_ENTERED);
			ap.insert(ap.end(), 24, 0u);
			append_u32(ap, (uint32_t)sizeof(goodPass));
			ap.insert(ap.end(), goodPass, goodPass + sizeof(goodPass));
			append_u32(ap, RW_ACM_SCOPE_CONTEXT);
			auto ac = build_drcs(RW_ACM_CMD_ADD_CRED, ap);
			CHECK(rw_acm_dispatch_drcs(&env.acm, ac.data(), ac.size(), out, sizeof(out), &outLen) == 0,
			    "T9.14 attach right passcode");
			auto vp = build_drcs(RW_ACM_CMD_VERIFY_POLICY, std::vector<uint8_t>(hAuth, hAuth + 16));
			CHECK(rw_acm_dispatch_drcs(&env.acm, vp.data(), vp.size(), out, sizeof(out), &outLen) == 0,
			    "T9.15 right passcode verify_policy -> 0");
			CHECK(env.aks.record.failedAttempts == 0u, "T9.16 AKS failedAttempts reset to 0");
			/* Cached verified flag -> second call also 0 */
			CHECK(rw_acm_dispatch_drcs(&env.acm, vp.data(), vp.size(), out, sizeof(out), &outLen) == 0,
			    "T9.17 second verify_policy hits cached verified -> 0");
		}

		/* Kernel bridge: rw_acm_copy_passphrase -> AKS unlock -> real Class A & P RFC 3394 unwrap! */
		{
			uint8_t bridgePass[RW_ACM_MAX_SECRET];
			size_t bridgeLen = 0u;
			CHECK(rw_acm_copy_passphrase(&env.acm, hAuth, 16, bridgePass, sizeof(bridgePass), &bridgeLen) &&
			      bridgeLen == sizeof(goodPass) && std::memcmp(bridgePass, goodPass, sizeof(goodPass)) == 0,
			    "T9.18 rw_acm_copy_passphrase returns exact passcode to AKS");

			bool uChg = false, uFirst = false;
			int32_t urc = rw_aks_try_passcode_sync(&env.aks, bridgePass, bridgeLen, true, &uChg, &uFirst);
			rw_aks_wipe(bridgePass, sizeof(bridgePass));
			CHECK(urc == RW_AKS_RET_SUCCESS && uChg && !env.aks.locked,
			    "T9.19 AKS unlock via ACM handle succeeds");

			CHECK(rw_aks_bag_unwrap(&env.aks, 6u, wrappedA, sizeof(wrappedA), unA) == 0 &&
			      std::memcmp(unA, plainA, sizeof(plainA)) == 0,
			    "T9.20 Class A RFC 3394 unwrap matches original plaintext");
			uint8_t unP[32];
			CHECK(rw_aks_bag_unwrap(&env.aks, 12u, wrappedP, sizeof(wrappedP), unP) == 0 &&
			      std::memcmp(unP, plainP, sizeof(plainP)) == 0,
			    "T9.21 Class P RFC 3394 unwrap matches original plaintext");
		}

		/* Trigger 5 consecutive bad attempts -> AKS backoff (60s) blocks even right passcode in ACM */
		{
			for (int i = 0; i < 5; i++) {
				std::vector<uint8_t> ap(hAuth, hAuth + 16);
				append_u32(ap, RW_ACM_CRED_PASSPHRASE_ENTERED);
				ap.insert(ap.end(), 24, 0u);
				append_u32(ap, (uint32_t)sizeof(badPass));
				ap.insert(ap.end(), badPass, badPass + sizeof(badPass));
				append_u32(ap, RW_ACM_SCOPE_CONTEXT);
				auto ac = build_drcs(RW_ACM_CMD_ADD_CRED, ap);
				CHECK(rw_acm_dispatch_drcs(&env.acm, ac.data(), ac.size(), out, sizeof(out), &outLen) == 0, "T9.22 add bad");
				auto vp = build_drcs(RW_ACM_CMD_VERIFY_POLICY, std::vector<uint8_t>(hAuth, hAuth + 16));
				CHECK(rw_acm_dispatch_drcs(&env.acm, vp.data(), vp.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_AUTH_FAILED,
				    "T9.23 bad strike rejected -10");
			}
			/* Check propId=3 reports blockedSec > 0 */
			std::vector<uint8_t> gp;
			append_u32(gp, RW_ACM_CRED_PASSPHRASE_ENTERED);
			append_u32(gp, 3u);
			auto gcmd = build_drcs(RW_ACM_CMD_GLOBAL_CRED_PROP, gp);
			CHECK(rw_acm_dispatch_drcs(&env.acm, gcmd.data(), gcmd.size(), out, sizeof(out), &outLen) == 0 &&
			      rw_acm_load32_le(out) >= 50u,
			    "T9.24 global prop blockedSec >= 50s after 5 strikes");

			/* Even right passcode MUST fail during backoff */
			std::vector<uint8_t> ap(hAuth, hAuth + 16);
			append_u32(ap, RW_ACM_CRED_PASSPHRASE_ENTERED);
			ap.insert(ap.end(), 24, 0u);
			append_u32(ap, (uint32_t)sizeof(goodPass));
			ap.insert(ap.end(), goodPass, goodPass + sizeof(goodPass));
			append_u32(ap, RW_ACM_SCOPE_CONTEXT);
			auto ac = build_drcs(RW_ACM_CMD_ADD_CRED, ap);
			CHECK(rw_acm_dispatch_drcs(&env.acm, ac.data(), ac.size(), out, sizeof(out), &outLen) == 0, "T9.25 attach good during backoff");
			auto vp = build_drcs(RW_ACM_CMD_VERIFY_POLICY, std::vector<uint8_t>(hAuth, hAuth + 16));
			CHECK(rw_acm_dispatch_drcs(&env.acm, vp.data(), vp.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_AUTH_FAILED,
			    "T9.26 right passcode blocked during AKS backoff");

			/* Advance 61s -> backoff clears -> right passcode passes! */
			env.nowNs += 61ULL * 1000000000ULL;
			CHECK(rw_acm_dispatch_drcs(&env.acm, vp.data(), vp.size(), out, sizeof(out), &outLen) == 0,
			    "T9.27 right passcode succeeds after backoff expires");
		}
	}

	CHECK(env.allocs == env.frees, "T10.1 zero heap leak (allocs == frees)");

	std::printf("ACM_PASSCODE_HOST_SUMMARY: %d passed, %d failed (allocs=%zu frees=%zu)\n",
	    g_pass, g_fail, env.allocs, env.frees);
	if (g_fail != 0) {
		return 1;
	}
	std::puts("TEST_ACM_PASSCODE_HOST_PASS");
	return 0;
}
'''


def static_audit() -> None:
    forbidden = ("anni" + "bale").encode("ascii")
    for p in (ACM_CORE_H, ACM_CPP, KS_CORE_H, KS_CPP, SELF_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden branding token in {p}"

    acm_h = ACM_CORE_H.read_text(encoding="utf-8")
    acm_cpp = ACM_CPP.read_text(encoding="utf-8")
    ks_cpp = KS_CPP.read_text(encoding="utf-8")

    # No forbidden spoofing or bad error codes in executable code
    assert "ApplePearlSEPDriver" not in acm_h
    assert "AppleMesaSEPDriver" not in acm_h
    assert "aks_ref_key" not in acm_h
    assert "0xe007c008" not in acm_h and "0xe007c008" not in acm_cpp
    # Ensure AppleCredentialManager registers exact expected service & userclient
    assert 'setName("AppleCredentialManager")' in acm_cpp
    assert 'setProperty(kIOUserClientClassKey, "AppleCredentialManagerUserClient")' in acm_cpp
    assert "in->prepare()" in acm_cpp and "out->prepare()" in acm_cpp
    assert "hw" in acm_cpp and "nx789j_acm" in acm_cpp
    assert "CTLFLAG_RD" in acm_cpp
    assert "rw_acm_payload_has_biometry_policy" in acm_h and "rw_acm_payload_has_biometry_policy" in acm_cpp
    # Lock-free verify path: gACMLock unlocked before MiniAppleKeyStoreVerifyPasscodeKernel
    v_idx = acm_cpp.index("MiniAppleKeyStoreVerifyPasscodeKernel(snapPass")
    u_idx = acm_cpp.rindex("IOLockUnlock(gACMLock);", 0, v_idx)
    l_idx = acm_cpp.rindex("IOLockLock(gACMLock);", 0, v_idx)
    assert u_idx > l_idx, "gACMLock must be unlocked before calling MiniAppleKeyStoreVerifyPasscodeKernel!"
    # Weak bridge in MiniAppleKeyStore.cpp
    assert "__attribute__((weak))" in ks_cpp
    assert "MiniAppleCredentialManagerStart" in ks_cpp
    assert "MiniAppleCredentialManagerCopyPassphrase" in ks_cpp
    assert "MiniAppleKeyStoreVerifyPasscodeKernel" in ks_cpp
    assert "MiniAppleKeyStoreQueryStateKernel" in ks_cpp


def main() -> None:
    static_audit()
    cxx = shutil.which("clang++") or shutil.which("g++") or shutil.which("c++")
    assert cxx, "No C++ compiler found"

    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "test_acm_passcode.cpp"
        exe = Path(td) / "test_acm_passcode"
        src.write_text(CPP_TEST, encoding="utf-8")
        flags = [
            "-std=c++17", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wshorten-64-to-32",
            f"-I{KERNEL_DIR}",
        ]
        if os.name != "nt":
            flags += ["-fsanitize=address,undefined"]
        subprocess.run([cxx, *flags, str(src), "-o", str(exe)], check=True)
        run_env = os.environ.copy()
        if os.name != "nt":
            run_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
            run_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        r = subprocess.run([str(exe)], env=run_env, capture_output=True, text=True)
        if r.stdout:
            print(r.stdout.strip())
        if r.stderr:
            print(r.stderr.strip(), file=sys.stderr)
        if r.returncode != 0:
            raise SystemExit(r.returncode)
        assert "TEST_ACM_PASSCODE_HOST_PASS" in r.stdout


if __name__ == "__main__":
    main()
