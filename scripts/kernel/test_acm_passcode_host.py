#!/usr/bin/env python3
"""Host ASan+UBSan+LSan unit & AKS-integration test suite for NX789J Stage 2 MiniAppleCredentialManager.

Covers:
  1. Static contract & security redline checks on MiniAppleCredentialManagerCore.h,
     MiniAppleCredentialManager.cpp, and MiniAppleKeyStore.cpp weak bridge.
  2. Compiled C++17 ASan+UBSan+LSan suite exercising BOTH MiniAppleCredentialManagerCore.h
     and MiniAppleKeyStoreCore.h together:
     - DRCS v2 header framing, Ping (0x1d/0x2f), bad magic/short buffer rejection
     - Context lifecycle: Create(0x01->17B), CreateEx(0x24/0x34->21B), CreateWithExt(0x12->5B, 0x25->9B),
       GetExternalForm(0x13 with outBuf=NULL/outCap=0 -> 0 for valid ctx, -8 for invalid/deleted),
       refcounting, Delete(0x02) full zeroization, 300s idle TTL expiry & 64-slot eviction wipe
     - Passcode credentials (types 1..4): AddCredential(0x05), ContainsCredential(0x04),
       ContainsPassphraseWithPurpose(0x0d), RemoveByType(0x09), RemoveByValue(0x06),
       RemovePassphraseWithPurpose(0x10 incl. global scope) with full secret wipe
     - 23G90 VerifyPolicy(0x03) wire protocol & exact byte-level _DeserializeRequirement validation:
       * DeviceOwnerAuthentication (passwordless -> rc=0, satisfied=0, PasscodeValidated state=1;
         passcode set unverified -> rc=0, satisfied=0, state=1; preflight=1 never burns AKS strikes;
         wrong passcode -> rc=0, satisfied=0, state=1 & AKS strike++; right passcode -> rc=0,
         satisfied=1, PasscodeValidated state=2 & AKS strikes reset; AKS backoff -> satisfied=0)
       * DeviceOwnerAuthenticationWithBiometrics -> rc=0, satisfied=0, BiometryMatched(type=3, state=1, 241B)
       * DeviceOwnerAuthenticationWithWatch -> rc=0, satisfied=0, Companion(type=15, state=1, 20B)
       * DeviceOwnerAuthenticationWithBiometricsOrWatch -> rc=0, satisfied=0, KofN(type=7, k=1, count=2, 281B)
     - Hard security rejections (-14): biometric/SEP cred types, Stockholm/BiometricRatchetAuthentication/
       FaceID/TouchID/Biometry policies, biometric CredGetProperty(0x1b/0x36), ACMKernelControl(0x1a),
       ACMTRMLoad/Save(0x26/0x27/0x2b), ACMSecContextGetUnlockSecret(0x32), ACMSEPControl(0x33),
       and SEP/biometry/DTO env var writes (42/43/46/51/61/62/63)
     - 23G90 EnvVar 0x2c (SetEnv, 44B+valLen) & 0x19 (GetEnv): Variable 38 (OwnerNotPresent)
       unset->-7, set(1B)->0, get->exact byte, clear(valLen=0)->-7, invalid ctxHandle->-8
     - Data slots: SetData(0x28), GetData(0x29), CopyData(0x35 including self-copy), GetInfo(0x2e->12B)
     - End-to-end ACM <-> MiniAppleKeyStore real Argon2id + RFC 3394 bridge & zero memory leaks.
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

/* Exact 23G90 _SerializeVerifyPolicy wire request builder */
static std::vector<uint8_t>
build_verify_req(const uint8_t handle[16], const char *policy, uint8_t preflight = 0u, uint32_t maxAge = 0u)
{
	std::vector<uint8_t> p(handle, handle + 16);
	size_t n = std::strlen(policy);
	p.insert(p.end(), (const uint8_t *)policy, (const uint8_t *)policy + n);
	p.push_back(0u);
	p.push_back(preflight);
	append_u32(p, maxAge);
	append_u32(p, 0u); /* 0 params */
	return build_drcs(RW_ACM_CMD_VERIFY_POLICY, p);
}

/* Exact 23G90 _LibCall_ACMSetEnvironmentVariable (0x2c) wire builder (44B + valLen) */
static std::vector<uint8_t>
build_set_env_23g90(uint32_t varType, const std::vector<uint8_t> &val, const uint8_t *ctxHandle = nullptr)
{
	std::vector<uint8_t> p;
	append_u32(p, varType);
	append_u32(p, 2u); /* version = 2 */
	append_u32(p, (uint32_t)val.size());
	p.insert(p.end(), 16u, 0u); /* bagUUID[16] */
	if (ctxHandle != nullptr) {
		p.insert(p.end(), ctxHandle, ctxHandle + 16);
	} else {
		p.insert(p.end(), 16u, 0u);
	}
	p.insert(p.end(), val.begin(), val.end());
	return build_drcs(RW_ACM_CMD_SET_ENV, p);
}

/* Exact 23G90 _DeserializeRequirement (0x1b235c734) structural verifier */
struct ParsedReq {
	uint32_t type = 0;
	uint32_t state = 0;
	uint32_t priority = 0;
	uint32_t dataLen = 0;
	uint32_t k = 0;
	std::vector<ParsedReq> children;
};

static uint32_t
expected_leaf_datalen(uint32_t type)
{
	switch (type) {
	case 1u:  return 0x04u;
	case 2u:  return 0x88u;
	case 3u:  return 0xddu;
	case 6u: case 9u: case 10u: case 12u: case 14u: case 15u:
	case 18u: case 19u: case 22u: case 23u: case 27u: case 28u:
		return 0x00u;
	case 11u: return 0x08u;
	default:  return 0xffffffffu;
	}
}

static bool
deserialize_requirement_23g90(const uint8_t *buf, size_t len, ParsedReq *out, size_t *consumed)
{
	if (buf == nullptr || len < 16u || out == nullptr || consumed == nullptr) {
		return false;
	}
	uint32_t type = rw_acm_load32_le(buf + 0u);
	uint32_t state = rw_acm_load32_le(buf + 4u);
	uint32_t priority = rw_acm_load32_le(buf + 8u);
	uint32_t dataLen = rw_acm_load32_le(buf + 12u);
	if (type > 0x1cu) {
		return false;
	}
	out->type = type;
	out->state = state;
	out->priority = priority;
	out->dataLen = dataLen;
	out->k = 0u;
	out->children.clear();

	const uint32_t leafMask = 0x1ffcff4eu; /* exact mask from 0x1b235c78c */
	if (((1u << type) & leafMask) != 0u) {
		uint32_t needData = expected_leaf_datalen(type);
		if (needData == 0xffffffffu || needData > dataLen || len < 16u + (size_t)dataLen) {
			return false;
		}
		*consumed = 16u + (size_t)dataLen;
		return true;
	}
	if (type == 7u) { /* KofN */
		if (len < 24u) return false;
		uint32_t k = rw_acm_load32_le(buf + 16u);
		uint32_t count = rw_acm_load32_le(buf + 20u);
		if (count > 10u || len < 24u + (size_t)count * 8u) {
			return false;
		}
		out->k = k;
		size_t off = 24u;
		for (uint32_t i = 0u; i < count; i++) {
			ParsedReq ch;
			size_t chCons = 0u;
			if (!deserialize_requirement_23g90(buf + off, len - off, &ch, &chCons)) {
				return false;
			}
			out->children.push_back(ch);
			off += chCons;
		}
		*consumed = off;
		return true;
	}
	return false;
}

static bool
parse_verify_resp_23g90(const uint8_t *out, size_t outLen, uint32_t *satisfiedOut, ParsedReq *reqOut)
{
	if (outLen < 20u) {
		return false;
	}
	*satisfiedOut = rw_acm_load32_le(out);
	size_t consumed = 0u;
	if (!deserialize_requirement_23g90(out + 4u, outLen - 4u, reqOut, &consumed)) {
		return false;
	}
	return (4u + consumed == outLen);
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
		CHECK(rw_acm_dispatch_drcs(&env.acm, p1.data(), p1.size(), nullptr, 0u, &outLen) == 0 && outLen == 0,
		    "T2.1 ping legacy 0x1d -> 0 (outBuf=NULL)");
		CHECK(rw_acm_dispatch_drcs(&env.acm, p2.data(), p2.size(), nullptr, 0u, &outLen) == 0 && outLen == 0,
		    "T2.2 ping 0x2f -> 0 (outBuf=NULL)");
	}

	/* ---- T3 & T4: Create, CreateEx, CreateWithExt, GetExternalForm(0x13), Refcount & Delete wipe ---- */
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

		/* 23G90 GetExternalForm (0x13): outBuf=NULL, outCap=0 -> 0 for valid handle, -8 for unknown */
		auto gef1 = build_drcs(RW_ACM_CMD_GET_EXTERNAL_FORM, std::vector<uint8_t>(h1, h1 + 16));
		CHECK(rw_acm_dispatch_drcs(&env.acm, gef1.data(), gef1.size(), nullptr, 0u, &outLen) == 0 && outLen == 0u,
		    "T3.8 get_external_form 0x13 valid handle (outBuf=NULL) -> 0");
		auto gefBad = build_drcs(RW_ACM_CMD_GET_EXTERNAL_FORM, std::vector<uint8_t>(16u, 0x5au));
		CHECK(rw_acm_dispatch_drcs(&env.acm, gefBad.data(), gefBad.size(), nullptr, 0u, &outLen) == RW_ACM_ERR_INVALID_CONTEXT,
		    "T3.9 get_external_form 0x13 unknown handle -> -8");
		auto gefShort = build_drcs(RW_ACM_CMD_GET_EXTERNAL_FORM, std::vector<uint8_t>(8u, 0x11u));
		CHECK(rw_acm_dispatch_drcs(&env.acm, gefShort.data(), gefShort.size(), nullptr, 0u, &outLen) == RW_ACM_ERR_INVALID_PARAM,
		    "T3.10 get_external_form 0x13 short payload -> -3");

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
		/* Deleted handle must fail GetExternalForm (0x13) with -8 */
		CHECK(rw_acm_dispatch_drcs(&env.acm, gef1.data(), gef1.size(), nullptr, 0u, &outLen) == RW_ACM_ERR_INVALID_CONTEXT,
		    "T4.13 get_external_form on deleted handle -> -8");
	}

	/* ---- T5 & T6: Passcode creds (incl. 0x0d/0x10) + 23G90 Policy Trees + Hard Rejections (-14) ---- */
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

		/* Add valid passcode cred type 1..4 & query CONTAINS_CRED + CONTAINS_PASS_PURP(0x0d) + REMOVE */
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

		/* ContainsPassphraseWithPurpose (0x0d) -> 1, RemovePassphraseWithPurpose (0x10) -> wipes -> 0 */
		{
			std::vector<uint8_t> qp(h2, h2 + 16);
			append_u32(qp, 0u); /* purpose */
			append_u32(qp, RW_ACM_SCOPE_CONTEXT);
			auto qpcmd = build_drcs(RW_ACM_CMD_CONTAINS_PASS_PURP, qp);
			CHECK(rw_acm_dispatch_drcs(&env.acm, qpcmd.data(), qpcmd.size(), out, sizeof(out), &outLen) == 0 &&
			      outLen == 4u && rw_acm_load32_le(out) == 1u,
			    "T5.2b contains_pass_purpose 0x0d -> 1");
			auto rpcmd = build_drcs(RW_ACM_CMD_REMOVE_PASS_PURP, qp);
			CHECK(rw_acm_dispatch_drcs(&env.acm, rpcmd.data(), rpcmd.size(), nullptr, 0u, &outLen) == 0,
			    "T5.2c remove_pass_purpose 0x10 -> 0");
			CHECK(rw_acm_dispatch_drcs(&env.acm, qpcmd.data(), qpcmd.size(), out, sizeof(out), &outLen) == 0 &&
			      rw_acm_load32_le(out) == 0u,
			    "T5.2d contains_pass_purpose after remove -> 0");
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

		/* Re-add, test RemoveByType (0x09) and RemoveByValue (0x06) secret wipe */
		struct RwAcmContext *h2Slot = rw_acm_find_context(&env.acm, h2, env.nowNs);
		{
			std::vector<uint8_t> p(h2, h2 + 16);
			append_u32(p, RW_ACM_CRED_PASSPHRASE_ENTERED);
			p.insert(p.end(), 24, 0u);
			append_u32(p, 4u);
			p.insert(p.end(), { '9', '8', '7', '6' });
			append_u32(p, RW_ACM_SCOPE_CONTEXT);
			auto addc = build_drcs(RW_ACM_CMD_ADD_CRED, p);
			CHECK(rw_acm_dispatch_drcs(&env.acm, addc.data(), addc.size(), out, sizeof(out), &outLen) == 0,
			    "T5.3a re-add cred for 0x09");

			std::vector<uint8_t> r(h2, h2 + 16);
			append_u32(r, RW_ACM_CRED_PASSPHRASE_ENTERED);
			append_u32(r, RW_ACM_SCOPE_CONTEXT);
			auto rcmd = build_drcs(RW_ACM_CMD_REMOVE_CRED_TYPE, r);
			CHECK(rw_acm_dispatch_drcs(&env.acm, rcmd.data(), rcmd.size(), out, sizeof(out), &outLen) == 0,
			    "T5.3b remove_cred_type 0x09 -> 0");
			CHECK(!h2Slot->hasPassphrase && is_all_zero(h2Slot->passphrase, sizeof(h2Slot->passphrase)),
			    "T5.4 remove_cred_type zeroes passphrase");

			CHECK(rw_acm_dispatch_drcs(&env.acm, addc.data(), addc.size(), out, sizeof(out), &outLen) == 0,
			    "T5.5 re-add cred for 0x06");
			auto rmv = build_drcs(RW_ACM_CMD_REMOVE_CRED_VAL, std::vector<uint8_t>(h2, h2 + 16));
			CHECK(rw_acm_dispatch_drcs(&env.acm, rmv.data(), rmv.size(), out, sizeof(out), &outLen) == 0,
			    "T5.6 remove_cred_val 0x06 -> 0");
			CHECK(!h2Slot->hasPassphrase && is_all_zero(h2Slot->passphrase, sizeof(h2Slot->passphrase)),
			    "T5.7 remove_cred_val zeroes passphrase");
		}

		/* 23G90 VerifyPolicy: Biometrics / Watch / BiometricsOrWatch return rc=0, satisfied=0 + exact ACMRequirement! */
		{
			uint32_t sat = 99u;
			ParsedReq pr;

			auto vb = build_verify_req(h2, "DeviceOwnerAuthenticationWithBiometrics", 1u);
			CHECK(rw_acm_dispatch_drcs(&env.acm, vb.data(), vb.size(), out, sizeof(out), &outLen) == 0 &&
			      outLen == 241u && parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
			      sat == 0u && pr.type == RW_ACM_REQ_TYPE_BIOMETRY && pr.state == RW_ACM_REQ_STATE_DEFAULT &&
			      pr.dataLen == RW_ACM_REQ_BIOMETRY_DATALEN,
			    "T6.4 DeviceOwnerAuthenticationWithBiometrics -> rc=0, sat=0, BiometryMatched(type=3, state=1, 241B)");

			auto vw = build_verify_req(h2, "DeviceOwnerAuthenticationWithWatch", 1u);
			CHECK(rw_acm_dispatch_drcs(&env.acm, vw.data(), vw.size(), out, sizeof(out), &outLen) == 0 &&
			      outLen == 20u && parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
			      sat == 0u && pr.type == RW_ACM_REQ_TYPE_COMPANION && pr.state == RW_ACM_REQ_STATE_DEFAULT &&
			      pr.dataLen == 0u,
			    "T6.4b DeviceOwnerAuthenticationWithWatch -> rc=0, sat=0, Companion(type=15, state=1, 20B)");

			auto vbw = build_verify_req(h2, "DeviceOwnerAuthenticationWithBiometricsOrWatch", 1u);
			CHECK(rw_acm_dispatch_drcs(&env.acm, vbw.data(), vbw.size(), out, sizeof(out), &outLen) == 0 &&
			      outLen == 281u && parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
			      sat == 0u && pr.type == RW_ACM_REQ_TYPE_KOFN && pr.state == RW_ACM_REQ_STATE_DEFAULT &&
			      pr.k == 1u && pr.children.size() == 2u &&
			      pr.children[0].type == RW_ACM_REQ_TYPE_BIOMETRY && pr.children[0].state == RW_ACM_REQ_STATE_DEFAULT &&
			      pr.children[1].type == RW_ACM_REQ_TYPE_COMPANION && pr.children[1].state == RW_ACM_REQ_STATE_DEFAULT,
			    "T6.4c DeviceOwnerAuthenticationWithBiometricsOrWatch -> rc=0, sat=0, KofN(1-of-2: Bio|Watch, 281B)");

			/* Hard-rejected SEP / Apple Pay / forged-bio policies -> -14 */
			const char *rejPols[] = { "Stockholm", "BiometricRatchetAuthentication", "FaceID", "TouchID", "Biometry" };
			for (const char *rp : rejPols) {
				auto vr = build_verify_req(h2, rp, 0u);
				CHECK(rw_acm_dispatch_drcs(&env.acm, vr.data(), vr.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_NOT_SUPPORTED,
				    "T6.5 Stockholm/Ratchet/FaceID/TouchID/Biometry policy hard rejected -14");
			}
		}

		/* Global & Context CredGetProperty reject biometry type 5/6 -> -14 */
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

		/* Hard reject KernelControl(0x1a), TRM(0x26/0x27/0x2b), GetUnlockSecret(0x32), SEPControl(0x33) -> -14 */
		uint64_t sepBefore = env.acm.stats.sepRejected;
		uint8_t sepCmds[] = {
			RW_ACM_CMD_KERNEL_CONTROL, RW_ACM_CMD_TRM_LOAD, RW_ACM_CMD_TRM_SAVE,
			RW_ACM_CMD_TRM_SAVE_ALT, RW_ACM_CMD_GET_UNLOCK_SECRET, RW_ACM_CMD_SEP_CONTROL
		};
		for (uint8_t sc : sepCmds) {
			auto cmd = build_drcs(sc, std::vector<uint8_t>(h2, h2 + 16));
			CHECK(rw_acm_dispatch_drcs(&env.acm, cmd.data(), cmd.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_NOT_SUPPORTED,
			    "T6.8 KernelControl/TRM/GetUnlockSecret/SEPControl hard rejected -14");
		}
		CHECK(env.acm.stats.sepRejected == sepBefore + 6u, "T6.9 sepRejected counter incremented by 6");
	}

	/* ---- T7: SetData, GetData, CopyData (incl self-copy), GetInfo, 23G90 EnvVar 0x2c/0x19 ---- */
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

		/* 23G90 EnvVar 0x2c (SetEnv) & 0x19 (GetEnv) for Variable 38 (LACStorageKeyOwnerNotPresent) */
		std::vector<uint8_t> ge38;
		append_u32(ge38, 38u);
		auto ge38Cmd = build_drcs(RW_ACM_CMD_GET_ENV, ge38);
		CHECK(rw_acm_dispatch_drcs(&env.acm, ge38Cmd.data(), ge38Cmd.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_CRED_NOT_FOUND,
		    "T7.9 get_env(38) unset -> -7 (nil without LACStorageError Code=3)");

		auto se38 = build_set_env_23g90(38u, { 0u }, h2);
		CHECK(rw_acm_dispatch_drcs(&env.acm, se38.data(), se38.size(), nullptr, 0u, &outLen) == 0,
		    "T7.10 set_env 0x2c var=38 (OwnerNotPresent=0, valid ctx) -> 0");
		CHECK(rw_acm_dispatch_drcs(&env.acm, ge38Cmd.data(), ge38Cmd.size(), out, sizeof(out), &outLen) == 0 &&
		      outLen == 1u && out[0] == 0u,
		    "T7.11 get_env 0x19 var=38 returns exact 1B {0}");

		/* Clear var=38 with valLen=0 (contextless) -> subsequent get_env returns -7 */
		auto clr38 = build_set_env_23g90(38u, {}, nullptr);
		CHECK(rw_acm_dispatch_drcs(&env.acm, clr38.data(), clr38.size(), nullptr, 0u, &outLen) == 0,
		    "T7.12 set_env 0x2c var=38 valLen=0 clears slot -> 0");
		CHECK(rw_acm_dispatch_drcs(&env.acm, ge38Cmd.data(), ge38Cmd.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_CRED_NOT_FOUND,
		    "T7.13 get_env var=38 after clear -> -7");

		/* Invalid non-zero ctxHandle on set_env -> -8 */
		uint8_t bogusH[16];
		std::memset(bogusH, 0xdd, sizeof(bogusH));
		auto seBadCtx = build_set_env_23g90(38u, { 1u }, bogusH);
		CHECK(rw_acm_dispatch_drcs(&env.acm, seBadCtx.data(), seBadCtx.size(), nullptr, 0u, &outLen) == RW_ACM_ERR_INVALID_CONTEXT,
		    "T7.14 set_env 0x2c invalid ctxHandle -> -8");

		/* Strict security boundary: SEP/Biometry/DTO env var writes MUST return -14, reads -7 */
		uint32_t sepVars[] = { 42u, 43u, 46u, 51u, 61u, 62u, 63u };
		for (uint32_t sv : sepVars) {
			auto sev = build_set_env_23g90(sv, { 1u }, nullptr);
			CHECK(rw_acm_dispatch_drcs(&env.acm, sev.data(), sev.size(), nullptr, 0u, &outLen) == RW_ACM_ERR_NOT_SUPPORTED,
			    "T7.15 set_env 0x2c SEP/bio/DTO var hard rejected -14");
			std::vector<uint8_t> gev;
			append_u32(gev, sv);
			auto gevCmd = build_drcs(RW_ACM_CMD_GET_ENV, gev);
			CHECK(rw_acm_dispatch_drcs(&env.acm, gevCmd.data(), gevCmd.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_CRED_NOT_FOUND,
			    "T7.16 get_env 0x19 SEP/bio/DTO var -> -7 (nil)");
		}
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

		/* Fill all 64 slots: attach secret to #0, empty probes in #1..#63 -> #65 evicts #1 (protecting #0)! */
		uint8_t oldestH[16], oldestEmptyH[16];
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
			} else if (i == 1u) {
				std::memcpy(oldestEmptyH, out, 16);
			}
		}
		CHECK(rw_acm_active_count(&env.acm) == RW_ACM_MAX_CONTEXTS, "T8.5 64 active contexts");

		env.nowNs += 1000000ULL;
		auto cr65 = build_drcs(RW_ACM_CMD_CREATE);
		CHECK(rw_acm_dispatch_drcs(&env.acm, cr65.data(), cr65.size(), out, sizeof(out), &outLen) == 0,
		    "T8.6 65th create evicts oldest empty probe cleanly");
		CHECK(rw_acm_active_count(&env.acm) == RW_ACM_MAX_CONTEXTS, "T8.7 active stays 64");
		CHECK(rw_acm_find_context(&env.acm, oldestEmptyH, env.nowNs) == nullptr &&
		      rw_acm_find_context(&env.acm, oldestH, env.nowNs) != nullptr,
		    "T8.8 priority eviction evicts oldest empty probe #1 while protecting passcode slot #0");

		/* Now fill ALL 64 slots with passcode payloads -> #65 MUST evict & wipe the oldest passcode slot! */
		env.nowNs += RW_ACM_CTX_TTL_NS + 1000000ULL;
		rw_acm_sweep_expired(&env.acm, env.nowNs);
		uint8_t oldestPassH[16];
		for (uint32_t i = 0; i < RW_ACM_MAX_CONTEXTS; i++) {
			env.nowNs += 1000000ULL;
			auto cr = build_drcs(RW_ACM_CMD_CREATE);
			CHECK(rw_acm_dispatch_drcs(&env.acm, cr.data(), cr.size(), out, sizeof(out), &outLen) == 0, "T8.8b fill passcode slot");
			uint8_t hCur[16];
			std::memcpy(hCur, out, 16);
			if (i == 0u) {
				std::memcpy(oldestPassH, hCur, 16);
			}
			std::vector<uint8_t> p(hCur, hCur + 16);
			append_u32(p, RW_ACM_CRED_PASSPHRASE_ENTERED);
			p.insert(p.end(), 24, 0u);
			append_u32(p, 4u);
			p.insert(p.end(), { 'E', 'V', 'I', 'C' });
			append_u32(p, RW_ACM_SCOPE_CONTEXT);
			auto ac = build_drcs(RW_ACM_CMD_ADD_CRED, p);
			CHECK(rw_acm_dispatch_drcs(&env.acm, ac.data(), ac.size(), out, sizeof(out), &outLen) == 0,
			    "T8.8c attach secret to passcode slot");
		}
		env.nowNs += 1000000ULL;
		auto cr65p = build_drcs(RW_ACM_CMD_CREATE);
		CHECK(rw_acm_dispatch_drcs(&env.acm, cr65p.data(), cr65p.size(), out, sizeof(out), &outLen) == 0 &&
		      rw_acm_find_context(&env.acm, oldestPassH, env.nowNs) == nullptr,
		    "T8.8d when all 64 slots carry passcodes, oldest passcode slot #0 is evicted");
		uint8_t tmpPass[64];
		size_t tmpLen = 0;
		CHECK(!rw_acm_copy_passphrase(&env.acm, oldestPassH, 16, tmpPass, sizeof(tmpPass), &tmpLen),
		    "T8.9 evicted passcode handle lookup misses & secret wiped");

		/* Expire all 64 before T9 */
		env.nowNs += RW_ACM_CTX_TTL_NS + 1000000ULL;
		rw_acm_sweep_expired(&env.acm, env.nowNs);
		CHECK(rw_acm_active_count(&env.acm) == 0u, "T8.10 clean slate before T9");
	}

	/* ---- T9: End-to-End ACM <-> MiniAppleKeyStore (Real Argon2id + RFC 3394 + 23G90 Requirements + Backoff) ---- */
	{
		bool changed = false;
		rw_aks_engine_load(&env.aks, &changed);

		/* 9a. Passwordless global prop says hasPass=0 AND VerifyPolicy(DeviceOwnerAuthentication) -> rc=0, sat=0, PasscodeValidated(state=1) */
		{
			std::vector<uint8_t> gp;
			append_u32(gp, RW_ACM_CRED_PASSPHRASE_ENTERED);
			append_u32(gp, 1u);
			auto gcmd = build_drcs(RW_ACM_CMD_GLOBAL_CRED_PROP, gp);
			CHECK(rw_acm_dispatch_drcs(&env.acm, gcmd.data(), gcmd.size(), out, sizeof(out), &outLen) == 0 &&
			      outLen == 4u && rw_acm_load32_le(out) == 0u,
			    "T9.1 passwordless global prop hasPass==0");

			auto cr0 = build_drcs(RW_ACM_CMD_CREATE);
			CHECK(rw_acm_dispatch_drcs(&env.acm, cr0.data(), cr0.size(), out, sizeof(out), &outLen) == 0, "T9.1b create passwordless ctx");
			uint8_t h0[16];
			std::memcpy(h0, out, 16);
			auto vp0 = build_verify_req(h0, "DeviceOwnerAuthentication", 1u);
			uint32_t sat = 99u;
			ParsedReq pr;
			CHECK(rw_acm_dispatch_drcs(&env.acm, vp0.data(), vp0.size(), out, sizeof(out), &outLen) == 0 &&
			      outLen == 24u && parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
			      sat == 0u && pr.type == RW_ACM_REQ_TYPE_PASSCODE && pr.state == RW_ACM_REQ_STATE_DEFAULT,
			    "T9.1c passwordless DeviceOwnerAuthentication -> rc=0, sat=0, PasscodeValidated(state=1) -> MechPasscode maps to -5");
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

		/* Create ACM ctx, verify without credential -> rc=0, sat=0, PasscodeValidated(state=1) */
		auto cr = build_drcs(RW_ACM_CMD_CREATE);
		CHECK(rw_acm_dispatch_drcs(&env.acm, cr.data(), cr.size(), out, sizeof(out), &outLen) == 0, "T9.8 create acm ctx");
		uint8_t hAuth[16];
		std::memcpy(hAuth, out, 16);

		uint32_t sat = 99u;
		ParsedReq pr;
		auto vpEmpty = build_verify_req(hAuth, "DeviceOwnerAuthentication", 0u);
		CHECK(rw_acm_dispatch_drcs(&env.acm, vpEmpty.data(), vpEmpty.size(), out, sizeof(out), &outLen) == 0 &&
		      parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
		      sat == 0u && pr.type == RW_ACM_REQ_TYPE_PASSCODE && pr.state == RW_ACM_REQ_STATE_DEFAULT,
		    "T9.9 verify_policy with no cred -> rc=0, sat=0, PasscodeValidated(state=1)");

		/* Attach WRONG passcode: preflight=1 must NOT burn an AKS strike; preflight=0 increments AKS strike & returns sat=0 */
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

			auto vpPre = build_verify_req(hAuth, "DeviceOwnerAuthentication", 1u);
			CHECK(rw_acm_dispatch_drcs(&env.acm, vpPre.data(), vpPre.size(), out, sizeof(out), &outLen) == 0 &&
			      parse_verify_resp_23g90(out, outLen, &sat, &pr) && sat == 0u && env.aks.record.failedAttempts == 0u,
			    "T9.10b preflight=1 does not burn AKS strike");

			auto vp = build_verify_req(hAuth, "DeviceOwnerAuthentication", 0u);
			CHECK(rw_acm_dispatch_drcs(&env.acm, vp.data(), vp.size(), out, sizeof(out), &outLen) == 0 &&
			      parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
			      sat == 0u && pr.type == RW_ACM_REQ_TYPE_PASSCODE && pr.state == RW_ACM_REQ_STATE_DEFAULT,
			    "T9.11 wrong passcode verify_policy -> rc=0, sat=0, state=1");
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

		/* Attach RIGHT passcode -> VERIFY_POLICY succeeds (rc=0, sat=1, state=2) and resets AKS strikes */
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
			auto vp = build_verify_req(hAuth, "DeviceOwnerAuthentication", 0u);
			CHECK(rw_acm_dispatch_drcs(&env.acm, vp.data(), vp.size(), out, sizeof(out), &outLen) == 0 &&
			      parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
			      sat == 1u && pr.type == RW_ACM_REQ_TYPE_PASSCODE && pr.state == RW_ACM_REQ_STATE_SATISFIED,
			    "T9.15 right passcode verify_policy -> rc=0, sat=1, PasscodeValidated(state=2)");
			CHECK(env.aks.record.failedAttempts == 0u, "T9.16 AKS failedAttempts reset to 0");
			/* Cached verified flag -> preflight=1 & second call also return sat=1, state=2 */
			auto vpPre = build_verify_req(hAuth, "DeviceOwnerAuthentication", 1u);
			CHECK(rw_acm_dispatch_drcs(&env.acm, vpPre.data(), vpPre.size(), out, sizeof(out), &outLen) == 0 &&
			      parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
			      sat == 1u && pr.state == RW_ACM_REQ_STATE_SATISFIED,
			    "T9.17 cached verified hits sat=1 on preflight=1");
			/* Even with verified passcode, Biometrics-only MUST NEVER be satisfied! */
			auto vb = build_verify_req(hAuth, "DeviceOwnerAuthenticationWithBiometrics", 0u);
			CHECK(rw_acm_dispatch_drcs(&env.acm, vb.data(), vb.size(), out, sizeof(out), &outLen) == 0 &&
			      parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
			      sat == 0u && pr.type == RW_ACM_REQ_TYPE_BIOMETRY && pr.state == RW_ACM_REQ_STATE_DEFAULT,
			    "T9.17b verified passcode NEVER satisfies Biometrics-only policy");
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
				auto vp = build_verify_req(hAuth, "DeviceOwnerAuthentication", 0u);
				CHECK(rw_acm_dispatch_drcs(&env.acm, vp.data(), vp.size(), out, sizeof(out), &outLen) == 0 &&
				      parse_verify_resp_23g90(out, outLen, &sat, &pr) && sat == 0u,
				    "T9.23 bad strike -> rc=0, sat=0");
			}
			/* Check propId=3 reports blockedSec > 0 */
			std::vector<uint8_t> gp;
			append_u32(gp, RW_ACM_CRED_PASSPHRASE_ENTERED);
			append_u32(gp, 3u);
			auto gcmd = build_drcs(RW_ACM_CMD_GLOBAL_CRED_PROP, gp);
			CHECK(rw_acm_dispatch_drcs(&env.acm, gcmd.data(), gcmd.size(), out, sizeof(out), &outLen) == 0 &&
			      rw_acm_load32_le(out) >= 50u,
			    "T9.24 global prop blockedSec >= 50s after 5 strikes");

			/* Even right passcode MUST NOT satisfy during backoff */
			std::vector<uint8_t> ap(hAuth, hAuth + 16);
			append_u32(ap, RW_ACM_CRED_PASSPHRASE_ENTERED);
			ap.insert(ap.end(), 24, 0u);
			append_u32(ap, (uint32_t)sizeof(goodPass));
			ap.insert(ap.end(), goodPass, goodPass + sizeof(goodPass));
			append_u32(ap, RW_ACM_SCOPE_CONTEXT);
			auto ac = build_drcs(RW_ACM_CMD_ADD_CRED, ap);
			CHECK(rw_acm_dispatch_drcs(&env.acm, ac.data(), ac.size(), out, sizeof(out), &outLen) == 0, "T9.25 attach good during backoff");
			auto vp = build_verify_req(hAuth, "DeviceOwnerAuthentication", 0u);
			CHECK(rw_acm_dispatch_drcs(&env.acm, vp.data(), vp.size(), out, sizeof(out), &outLen) == 0 &&
			      parse_verify_resp_23g90(out, outLen, &sat, &pr) && sat == 0u,
			    "T9.26 right passcode blocked during AKS backoff (sat=0)");

			/* Advance 61s -> backoff clears -> right passcode satisfies (sat=1, state=2)! */
			env.nowNs += 61ULL * 1000000000ULL;
			CHECK(rw_acm_dispatch_drcs(&env.acm, vp.data(), vp.size(), out, sizeof(out), &outLen) == 0 &&
			      parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
			      sat == 1u && pr.state == RW_ACM_REQ_STATE_SATISFIED,
			    "T9.27 right passcode satisfies after backoff expires (sat=1, state=2)");
		}

		/* Wave 22: ManagedConfiguration ACMContextSetData (dataType 5/7) bridge to AKS + strict non-passcode isolation */
		{
			uint8_t hMc[16];
			auto cr = build_drcs(RW_ACM_CMD_CREATE, {});
			CHECK(rw_acm_dispatch_drcs(&env.acm, cr.data(), cr.size(), out, sizeof(out), &outLen) == 0 && outLen == 17u,
			    "T9.28 create MC passcode ACM context");
			std::memcpy(hMc, out, 16);

			/* Non-passcode dataType=99 MUST NOT be exposed by rw_acm_copy_passphrase */
			std::vector<uint8_t> sd99(hMc, hMc + 16);
			append_u32(sd99, 99u);
			append_u32(sd99, 4u);
			sd99.insert(sd99.end(), {'t', 'e', 's', 't'});
			auto cmd99 = build_drcs(RW_ACM_CMD_SET_DATA, sd99);
			CHECK(rw_acm_dispatch_drcs(&env.acm, cmd99.data(), cmd99.size(), out, sizeof(out), &outLen) == 0,
			    "T9.29 set non-passcode dataType=99");
			uint8_t pbuf[64];
			size_t plen = 0u;
			CHECK(!rw_acm_copy_passphrase(&env.acm, hMc, 16, pbuf, sizeof(pbuf), &plen),
			    "T9.30 rw_acm_copy_passphrase ignores non-passcode dataType=99");

			/* MCExtractablePasscodeContextWrapper dataType=7 resolves cleanly */
			std::vector<uint8_t> sd7(hMc, hMc + 16);
			append_u32(sd7, RW_ACM_DATA_TYPE_MC_EXTRACTABLE_PASSCODE);
			append_u32(sd7, (uint32_t)sizeof(goodPass));
			sd7.insert(sd7.end(), goodPass, goodPass + sizeof(goodPass));
			auto cmd7 = build_drcs(RW_ACM_CMD_SET_DATA, sd7);
			CHECK(rw_acm_dispatch_drcs(&env.acm, cmd7.data(), cmd7.size(), out, sizeof(out), &outLen) == 0 &&
			      rw_acm_copy_passphrase(&env.acm, hMc, 16, pbuf, sizeof(pbuf), &plen) &&
			      plen == sizeof(goodPass) && std::memcmp(pbuf, goodPass, sizeof(goodPass)) == 0,
			    "T9.31 MC dataType=7 resolves exact passcode for AKS");

			/* MCSecurePasscodeContextWrapper dataType=5 takes priority over dataType=7 */
			const uint8_t secPass[] = {'9', '8', '7', '6', '5', '4'};
			std::vector<uint8_t> sd5(hMc, hMc + 16);
			append_u32(sd5, RW_ACM_DATA_TYPE_MC_SECURE_PASSCODE);
			append_u32(sd5, (uint32_t)sizeof(secPass));
			sd5.insert(sd5.end(), secPass, secPass + sizeof(secPass));
			auto cmd5 = build_drcs(RW_ACM_CMD_SET_DATA, sd5);
			CHECK(rw_acm_dispatch_drcs(&env.acm, cmd5.data(), cmd5.size(), out, sizeof(out), &outLen) == 0 &&
			      rw_acm_copy_passphrase(&env.acm, hMc, 16, pbuf, sizeof(pbuf), &plen) &&
			      plen == sizeof(secPass) && std::memcmp(pbuf, secPass, sizeof(secPass)) == 0,
			    "T9.32 MC dataType=5 takes priority over dataType=7");

			/* Delete wipes data slots so subsequent lookup fails */
			auto del = build_drcs(RW_ACM_CMD_DELETE, std::vector<uint8_t>(hMc, hMc + 16));
			CHECK(rw_acm_dispatch_drcs(&env.acm, del.data(), del.size(), out, sizeof(out), &outLen) == 0 &&
			      !rw_acm_copy_passphrase(&env.acm, hMc, 16, pbuf, sizeof(pbuf), &plen),
			    "T9.33 delete wipes MC passcode data slots");
			rw_acm_wipe(pbuf, sizeof(pbuf));
		}
	}

	/* ---- T10: Wave 23 End-to-End ACM <-> KeyStore 23G90 params (0x0/0x1/0x4/0x5) & Two-Phase Zero-Lockout ---- */
	{
		auto acmBridge = [](void *ctx, const uint8_t *extHandle, size_t extLen,
		                    uint8_t *outBuf, size_t maxLen, size_t *outLen) -> bool {
			return rw_acm_copy_passphrase(&((CombinedEnv *)ctx)->acm, extHandle, extLen, outBuf, maxLen, outLen);
		};

		/* Full 23G90 12-scalar handleChangeSecret + kAKSSaveBag + kAKSSetSystem/kAKSUnloadBag simulator using real Core.h:
		 * sc[0]=handle, sc[1]=genOpt, sc[2]=slot (0x00 keybagd / 0xff _aks_change_secret),
		 * sc[3..4]=oldPtr/oldLen, sc[5..6]=newPtr/newLen, sc[7..10]=kek/wrap, sc[11]=params */
		auto runChangeSecret23g90Ex = [&](uint64_t genOpt, uint64_t slot, uint32_t scalarCount, uint64_t paramsIn11,
		                                  const uint8_t *rawOld, size_t rawOldLen,
		                                  const uint8_t *rawNew, size_t rawNewLen,
		                                  uint32_t *tempHandleOut) -> int32_t {
			uint64_t sc[12] = {};
			sc[0]  = 0u;
			sc[1]  = genOpt;
			sc[2]  = slot;
			sc[3]  = (uint64_t)(uintptr_t)rawOld;
			sc[4]  = (uint64_t)rawOldLen;
			sc[5]  = (uint64_t)(uintptr_t)rawNew;
			sc[6]  = (uint64_t)rawNewLen;
			sc[11] = paramsIn11;
			uint64_t params = rw_aks_change_secret_extract_params(sc, scalarCount);
			uint8_t oldSec[RW_AKS_MAX_SECRET], newSec[RW_AKS_MAX_SECRET];
			size_t oldLen = 0u, newLen = 0u;
			bool oldIsAcm = false, acmOldResolved = false;
			int32_t rrc = rw_aks_resolve_change_secrets(params, rawOld, rawOldLen, rawNew, rawNewLen,
			    acmBridge, &env, oldSec, &oldLen, &oldIsAcm, &acmOldResolved, newSec, &newLen);
			if (rrc != RW_AKS_RET_SUCCESS) {
				rw_aks_wipe(oldSec, sizeof(oldSec));
				rw_aks_wipe(newSec, sizeof(newSec));
				return rrc;
			}
			bool hadPass = (env.aks.record.hasPasscode != 0u);
			if (hadPass && oldIsAcm && !acmOldResolved) {
				rw_aks_wipe(oldSec, sizeof(oldSec));
				rw_aks_wipe(newSec, sizeof(newSec));
				return RW_AKS_RET_NOT_PERMITTED;
			}
			uint8_t oldRoots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE];
			std::memset(oldRoots, 0, sizeof(oldRoots));
			if (hadPass) {
				struct RwAksKdfParams okp;
				uint64_t gSnap = 0u;
				int32_t prep = rw_aks_try_prepare(&env.aks, &okp, &gSnap);
				if (prep < 0) {
					rw_aks_wipe(oldSec, sizeof(oldSec));
					rw_aks_wipe(newSec, sizeof(newSec));
					return prep;
				}
				uint8_t okey[32];
				uint32_t oms = 0u;
				int32_t krc = rw_aks_run_kdf(&env.aks.ops, &okp, oldSec, oldLen, okey, &oms);
				if (krc != RW_AKS_RET_SUCCESS) {
					rw_aks_wipe(okey, sizeof(okey));
					rw_aks_wipe(oldSec, sizeof(oldSec));
					rw_aks_wipe(newSec, sizeof(newSec));
					return krc;
				}
				int32_t vrc = rw_aks_try_commit(&env.aks, okey, gSnap, oms, false, nullptr, nullptr, oldRoots);
				rw_aks_wipe(okey, sizeof(okey));
				if (vrc != RW_AKS_RET_SUCCESS) {
					rw_aks_wipe(oldRoots, sizeof(oldRoots));
					rw_aks_wipe(oldSec, sizeof(oldSec));
					rw_aks_wipe(newSec, sizeof(newSec));
					return vrc;
				}
			}
			struct RwAksKdfParams nkp;
			uint8_t nkey[32];
			uint32_t nms = 0u;
			std::memset(&nkp, 0, sizeof(nkp));
			std::memset(nkey, 0, sizeof(nkey));
			if (newLen > 0u) {
				int32_t drc = rw_aks_derive_new_secret_key(&env.aks, newSec, newLen, &nkp, nkey, &nms);
				if (drc != RW_AKS_RET_SUCCESS) {
					rw_aks_wipe(oldRoots, sizeof(oldRoots));
					rw_aks_wipe(nkey, sizeof(nkey));
					rw_aks_wipe(oldSec, sizeof(oldSec));
					rw_aks_wipe(newSec, sizeof(newSec));
					return drc;
				}
			}
			int32_t rc;
			if (genOpt != 0u) {
				uint32_t th = 0u;
				rc = rw_aks_change_secret_stage(&env.aks, hadPass, oldRoots, newLen > 0u,
				    &nkp, nkey, nms, nullptr, 0u, &th);
				if (rc == RW_AKS_RET_SUCCESS && tempHandleOut != nullptr) {
					*tempHandleOut = th;
				}
			} else {
				bool c = false, f = false;
				rc = rw_aks_change_secret_commit(&env.aks, hadPass, oldRoots, newLen > 0u,
				    &nkp, nkey, nms, nullptr, 0u, &c, &f);
			}
			rw_aks_wipe(oldRoots, sizeof(oldRoots));
			rw_aks_wipe(nkey, sizeof(nkey));
			rw_aks_wipe(oldSec, sizeof(oldSec));
			rw_aks_wipe(newSec, sizeof(newSec));
			return rc;
		};
		auto runChangeSecret23g90 = [&](uint64_t genOpt, uint64_t params,
		                                const uint8_t *rawOld, size_t rawOldLen,
		                                const uint8_t *rawNew, size_t rawNewLen,
		                                uint32_t *tempHandleOut) -> int32_t {
			/* Real 23G90 keybagd always passes slot=0x00 in sc[2] and params in sc[11] (12 scalars) */
			return runChangeSecret23g90Ex(genOpt, 0x00u, 12u, params, rawOld, rawOldLen, rawNew, rawNewLen, tempHandleOut);
		};

		auto makeAcmWithPass = [&](const char *pass, bool viaMcData, uint8_t hOut[16]) -> bool {
			auto cr = build_drcs(RW_ACM_CMD_CREATE);
			if (rw_acm_dispatch_drcs(&env.acm, cr.data(), cr.size(), out, sizeof(out), &outLen) != 0 || outLen != 17u) {
				return false;
			}
			std::memcpy(hOut, out, 16);
			size_t plen = std::strlen(pass);
			if (viaMcData) {
				std::vector<uint8_t> sd(hOut, hOut + 16);
				append_u32(sd, RW_ACM_DATA_TYPE_MC_SECURE_PASSCODE);
				append_u32(sd, (uint32_t)plen);
				sd.insert(sd.end(), (const uint8_t *)pass, (const uint8_t *)pass + plen);
				auto cmd = build_drcs(RW_ACM_CMD_SET_DATA, sd);
				return rw_acm_dispatch_drcs(&env.acm, cmd.data(), cmd.size(), out, sizeof(out), &outLen) == 0;
			}
			std::vector<uint8_t> ap(hOut, hOut + 16);
			append_u32(ap, RW_ACM_CRED_PASSPHRASE_ENTERED);
			ap.insert(ap.end(), 24, 0u);
			append_u32(ap, (uint32_t)plen);
			ap.insert(ap.end(), (const uint8_t *)pass, (const uint8_t *)pass + plen);
			append_u32(ap, RW_ACM_SCOPE_CONTEXT);
			auto cmd = build_drcs(RW_ACM_CMD_ADD_CRED, ap);
			return rw_acm_dispatch_drcs(&env.acm, cmd.data(), cmd.size(), out, sizeof(out), &outLen) == 0;
		};

		/* First remove T9 passcode "246810" so T10 starts cleanly from passwordless (Turn Passcode ON) */
		CHECK(runChangeSecret23g90(0u, 0x0u, (const uint8_t *)"246810", 6u, nullptr, 0u, nullptr) == RW_AKS_RET_SUCCESS &&
		      env.aks.record.hasPasscode == 0u,
		    "T10.0 reset to passwordless for Turn-Passcode-On E2E test");

		/* 10a. Exact P0 repro: Settings Turn Passcode ON with params=0x4, genOpt=4, MC ACM newSecret handle */
		uint8_t hTurnOn[16];
		CHECK(makeAcmWithPass("654321", true, hTurnOn), "T10.1 create MC ACM handle for 654321");

		/* Case 1: KBSecureSaveObject fails -> keybagd calls kAKSUnloadBag(th) -> ZERO LOCKOUT! */
		uint32_t thAbort = 0u;
		CHECK(runChangeSecret23g90(4u, 0x4u, nullptr, 0u, hTurnOn, 16u, &thAbort) == RW_AKS_RET_SUCCESS &&
		      thAbort >= RW_AKS_FIRST_TEMP_HANDLE && env.aks.pendingValid && env.aks.record.hasPasscode == 0u,
		    "T10.2 two-phase Turn-On stages without activating or locking");
		uint8_t saveBlob[64];
		rw_aks_build_save_bag_blob(&env.aks, thAbort, saveBlob);
		CHECK(std::memcmp(saveBlob, "RWKSBAG", 8u) == 0 && saveBlob[24] == 1u,
		    "T10.3 kAKSSaveBag(tempHandle) serializes staged bag (hasPasscode=1)");
		CHECK(rw_aks_change_secret_abort(&env.aks, thAbort) && !env.aks.pendingValid &&
		      env.aks.record.hasPasscode == 0u &&
		      rw_aks_lock_state(false, env.aks.locked, env.aks.damaged) == 3u,
		    "T10.4 kAKSUnloadBag aborts cleanly -> ZERO lockout (sls=3)");

		/* Case 2: KBSecureSaveObject succeeds -> keybagd calls kAKSSetSystem(th) -> real passcode "654321" active, NOT 16B handle! */
		uint32_t thCommit = 0u;
		bool c = false, f = false;
		CHECK(runChangeSecret23g90(4u, 0x4u, nullptr, 0u, hTurnOn, 16u, &thCommit) == RW_AKS_RET_SUCCESS &&
		      rw_aks_change_secret_activate(&env.aks, thCommit, &c, &f, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
		      c && env.aks.record.hasPasscode == 1u,
		    "T10.5 two-phase Turn-On commits via kAKSSetSystem");
		rw_aks_engine_lock(&env.aks, &c);
		CHECK(rw_aks_try_passcode_sync(&env.aks, hTurnOn, 16u, true, &c, &f) == RW_AKS_RET_NOT_READABLE &&
		      env.aks.locked,
		    "T10.6 CRITICAL P0 guard: raw 16B ACM handle bytes DO NOT unlock device!");
		CHECK(rw_aks_try_passcode_sync(&env.aks, (const uint8_t *)"654321", 6u, true, &c, &f) == RW_AKS_RET_SUCCESS &&
		      !env.aks.locked,
		    "T10.7 real unwrapped passcode 654321 unlocks device cleanly!");

		/* 10b. Invalid / empty / deleted / expired newSecret ACM handles MUST fail closed (0xe00002e2) */
		uint8_t hEmpty[16], hDeleted[16], hBogus[16];
		auto crEmpty = build_drcs(RW_ACM_CMD_CREATE);
		CHECK(rw_acm_dispatch_drcs(&env.acm, crEmpty.data(), crEmpty.size(), out, sizeof(out), &outLen) == 0, "T10.8a create empty ctx");
		std::memcpy(hEmpty, out, 16);
		CHECK(runChangeSecret23g90(4u, 0x4u, (const uint8_t *)"654321", 6u, hEmpty, 16u, nullptr) == RW_AKS_RET_NOT_PERMITTED &&
		      !env.aks.pendingValid,
		    "T10.8b empty ACM handle (no cred) rejected fail-closed 0xe00002e2");

		CHECK(makeAcmWithPass("999999", false, hDeleted), "T10.8c create handle to delete");
		auto delCmd = build_drcs(RW_ACM_CMD_DELETE, std::vector<uint8_t>(hDeleted, hDeleted + 16));
		CHECK(rw_acm_dispatch_drcs(&env.acm, delCmd.data(), delCmd.size(), out, sizeof(out), &outLen) == 0, "T10.8d delete handle");
		CHECK(runChangeSecret23g90(4u, 0x4u, (const uint8_t *)"654321", 6u, hDeleted, 16u, nullptr) == RW_AKS_RET_NOT_PERMITTED,
		    "T10.8e deleted newSecret ACM handle rejected fail-closed 0xe00002e2");

		std::memset(hBogus, 0xee, sizeof(hBogus));
		CHECK(runChangeSecret23g90(4u, 0x5u, hTurnOn, 16u, hBogus, 16u, nullptr) == RW_AKS_RET_NOT_PERMITTED,
		    "T10.8f forged 16B newSecret ACM handle (params=0x5) rejected fail-closed 0xe00002e2");

		/* Expired (>300s TTL) newSecret ACM handle rejected fail-closed */
		uint8_t hExp[16];
		CHECK(makeAcmWithPass("888888", false, hExp), "T10.8g create handle to expire");
		env.nowNs += RW_ACM_CTX_TTL_NS + 1000000ULL;
		CHECK(runChangeSecret23g90(4u, 0x4u, (const uint8_t *)"654321", 6u, hExp, 16u, nullptr) == RW_AKS_RET_NOT_PERMITTED,
		    "T10.8h expired (>300s TTL) newSecret ACM handle rejected fail-closed 0xe00002e2");

		/* 10c. Full 4-mode params matrix (0x0 / 0x1 / 0x4 mixed & 23G90 dual-ACM / 0x5 + remove boundary) */
		/* Mode 0x0: raw 654321 -> raw 111111 */
		CHECK(runChangeSecret23g90(0u, 0x0u, (const uint8_t *)"654321", 6u, (const uint8_t *)"111111", 6u, nullptr) == RW_AKS_RET_SUCCESS &&
		      rw_aks_try_passcode_sync(&env.aks, (const uint8_t *)"111111", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS,
		    "T10.9 params=0x0 (raw->raw) 654321->111111 ok");

		/* Mode 0x1: ACM 111111 -> raw 222222 (two-phase) */
		uint8_t h111[16];
		uint32_t th = 0u;
		CHECK(makeAcmWithPass("111111", false, h111) &&
		      runChangeSecret23g90(4u, 0x1u, h111, 16u, (const uint8_t *)"222222", 6u, &th) == RW_AKS_RET_SUCCESS &&
		      rw_aks_change_secret_activate(&env.aks, th, &c, &f, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
		      rw_aks_try_passcode_sync(&env.aks, (const uint8_t *)"222222", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS,
		    "T10.10 params=0x1 (ACM->raw) 111111->222222 ok");

		/* Mode 0x4 (mixed): raw 222222 -> ACM 333333 (two-phase) */
		uint8_t h333[16];
		CHECK(makeAcmWithPass("333333", false, h333) &&
		      runChangeSecret23g90(4u, 0x4u, (const uint8_t *)"222222", 6u, h333, 16u, &th) == RW_AKS_RET_SUCCESS &&
		      rw_aks_change_secret_activate(&env.aks, th, &c, &f, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
		      rw_aks_try_passcode_sync(&env.aks, (const uint8_t *)"333333", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS,
		    "T10.11 params=0x4 (raw->ACM) 222222->333333 ok");

		/* Mode 0x4 (23G90 keybagd dual-ACM): ACM 333333 -> ACM 444444 (two-phase) */
		uint8_t h444[16];
		CHECK(makeAcmWithPass("444444", true, h444) &&
		      runChangeSecret23g90(4u, 0x4u, h333, 16u, h444, 16u, &th) == RW_AKS_RET_SUCCESS &&
		      rw_aks_change_secret_activate(&env.aks, th, &c, &f, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
		      rw_aks_try_passcode_sync(&env.aks, (const uint8_t *)"444444", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS,
		    "T10.12 params=0x4 (23G90 dual-ACM) 333333->444444 ok");

		/* Mode 0x5: ACM 444444 -> ACM 555555 (two-phase) */
		uint8_t h555[16];
		CHECK(makeAcmWithPass("555555", false, h555) &&
		      runChangeSecret23g90(4u, 0x5u, h444, 16u, h555, 16u, &th) == RW_AKS_RET_SUCCESS &&
		      rw_aks_change_secret_activate(&env.aks, th, &c, &f, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
		      rw_aks_try_passcode_sync(&env.aks, (const uint8_t *)"555555", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS,
		    "T10.13 params=0x5 (ACM->ACM) 444444->555555 ok");

		/* Mode 0x5 remove passcode boundary: ACM 555555 -> empty newSecret (two-phase) */
		CHECK(runChangeSecret23g90(4u, 0x5u, h555, 16u, nullptr, 0u, &th) == RW_AKS_RET_SUCCESS &&
		      rw_aks_change_secret_activate(&env.aks, th, &c, &f, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
		      env.aks.record.hasPasscode == 0u &&
		      rw_aks_lock_state(false, env.aks.locked, env.aks.damaged) == 3u,
		    "T10.14 params=0x5 remove passcode (newLen=0) -> passwordless sls=3");

		/* 10d. Wave 23b P0 negative regressions:
		 *  - _aks_change_secret passes slot=0xff in sc[2] and params=0x0 in sc[11]: MUST stay raw!
		 *  - Legacy 7-scalar call with sc[2]=0xff and sc[11]=0x4: MUST ignore both sc[2] & OOB sc[11]!
		 *  - keybagd slot=0x00, sc[11]=0xc (0x4 | 0x8 extraOut): MUST unwrap ACM cleanly! */
		CHECK(runChangeSecret23g90Ex(0u, 0xffu, 12u, 0x0u, nullptr, 0u, (const uint8_t *)"777777", 6u, nullptr) == RW_AKS_RET_SUCCESS &&
		      env.aks.record.hasPasscode == 1u &&
		      rw_aks_try_passcode_sync(&env.aks, (const uint8_t *)"777777", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS,
		    "T10.15 Wave 23b P0: _aks_change_secret (slot=0xff, sc[11]=0x0) sets raw passcode 777777 without ACM rejection");
		CHECK(runChangeSecret23g90Ex(0u, 0xffu, 7u, 0x4u, (const uint8_t *)"777777", 6u, (const uint8_t *)"888888", 6u, nullptr) == RW_AKS_RET_SUCCESS &&
		      rw_aks_try_passcode_sync(&env.aks, (const uint8_t *)"888888", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS,
		    "T10.16 Wave 23b P0: legacy 7-scalar call (slot=0xff) ignores sc[2] and out-of-range sc[11]");
		uint8_t h999[16];
		CHECK(makeAcmWithPass("999999", true, h999) &&
		      runChangeSecret23g90Ex(4u, 0x00u, 12u, 0xcu, (const uint8_t *)"888888", 6u, h999, 16u, &th) == RW_AKS_RET_SUCCESS &&
		      rw_aks_change_secret_activate(&env.aks, th, &c, &f, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
		      rw_aks_try_passcode_sync(&env.aks, h999, 16u, false, nullptr, nullptr) == RW_AKS_RET_NOT_READABLE &&
		      rw_aks_try_passcode_sync(&env.aks, (const uint8_t *)"999999", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS,
		    "T10.17 Wave 23b P0: keybagd (slot=0x00, sc[11]=0xc) unwraps ACM 999999 and rejects raw 16B handle");
		CHECK(runChangeSecret23g90Ex(0u, 0xffu, 12u, 0x0u, (const uint8_t *)"999999", 6u, nullptr, 0u, nullptr) == RW_AKS_RET_SUCCESS &&
		      env.aks.record.hasPasscode == 0u,
		    "T10.18 Wave 23b P0: _aks_change_secret (slot=0xff, sc[11]=0x0) removes raw passcode cleanly");

		/* 10e. Wave 23c P0 E2E: Settings Turn-ON -> SpringBoard nil-probe (0 strikes) ->
		 *      2-slot kAKSVerifyPassword [passcode][emptyOldAcmCtx] -> auto-attach verified passphrase
		 *      -> ACMContextVerifyPolicy(sat=1) -> Change Passcode -> Turn Passcode OFF! */
		{
			auto runVerify2Slot = [&](const char *pass, const uint8_t *slot1Acm, size_t slot1Len) -> int32_t {
				size_t plen = pass ? std::strlen(pass) : 0u;
				size_t padded0 = (plen + 3u) & ~(size_t)3u;
				std::vector<uint8_t> pkt(8u + padded0 + 4u + slot1Len, 0u);
				rw_aks_store32_le(pkt.data(), 2u);
				rw_aks_store32_le(pkt.data() + 4u, (uint32_t)plen);
				if (plen > 0u) std::memcpy(pkt.data() + 8u, pass, plen);
				rw_aks_store32_le(pkt.data() + 8u + padded0, (uint32_t)slot1Len);
				if (slot1Len > 0u) std::memcpy(pkt.data() + 8u + padded0 + 4u, slot1Acm, slot1Len);

				size_t poff = 0u, outPlen = 0u, aoff = 0u, alen = 0u;
				if (!rw_aks_parse_verify_packed_ex(pkt.data(), pkt.size(), &poff, &outPlen, &aoff, &alen)) {
					return RW_AKS_RET_BAD_ARGUMENT;
				}
				int32_t rc = rw_aks_try_passcode_sync(&env.aks, pkt.data() + poff, outPlen, false, nullptr, nullptr);
				if (rc == RW_AKS_RET_SUCCESS && env.aks.record.hasPasscode != 0u &&
				    alen == RW_AKS_ACM_HANDLE_SIZE && outPlen > 0u) {
					(void)rw_acm_attach_verified_passphrase(&env.acm, pkt.data() + aoff, alen,
					    pkt.data() + poff, outPlen);
				}
				return rc;
			};

			/* Step 1: Turn Passcode ON -> 123456 */
			uint8_t hOn[16];
			CHECK(makeAcmWithPass("123456", true, hOn) &&
			      runChangeSecret23g90(4u, 0x4u, nullptr, 0u, hOn, 16u, &th) == RW_AKS_RET_SUCCESS &&
			      rw_aks_change_secret_activate(&env.aks, th, &c, &f, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
			      env.aks.record.hasPasscode == 1u,
			    "T10.19 Wave 23c E2E: Turn Passcode ON (123456)");

			/* Step 2: Lock + 10x SpringBoard empty nil-passcode wake probes -> 0 strikes */
			rw_aks_engine_lock(&env.aks, &c);
			bool nilClean = true;
			for (int k = 0; k < 10; k++) {
				if (rw_aks_try_passcode_sync(&env.aks, nullptr, 0u, true, &c, &f) != RW_AKS_RET_NOT_READABLE ||
				    env.aks.record.failedAttempts != 0u) {
					nilClean = false;
					break;
				}
			}
			CHECK(nilClean, "T10.20 Wave 23c: 10x SpringBoard empty passcode probes burn 0 strikes");

			/* Step 3: Settings Change Passcode (empty oldAcmCtx -> 2-slot verify -> ACM policy -> change 123456->654321) */
			uint8_t hOldVerify[16];
			auto crOld = build_drcs(RW_ACM_CMD_CREATE);
			CHECK(rw_acm_dispatch_drcs(&env.acm, crOld.data(), crOld.size(), out, sizeof(out), &outLen) == 0,
			    "T10.21 create empty oldAcmCtx for Settings Change Passcode");
			std::memcpy(hOldVerify, out, 16);

			/* Wrong passcode with slot1 MUST NOT attach credential to oldAcmCtx! */
			CHECK(runVerify2Slot("000000", hOldVerify, 16u) == RW_AKS_RET_NOT_READABLE,
			    "T10.22 wrong passcode in 2-slot verify rejected (0xe00002ce)");
			uint8_t tmpPass[RW_ACM_MAX_SECRET];
			size_t tmpLen = 0u;
			CHECK(!rw_acm_copy_passphrase(&env.acm, hOldVerify, 16u, tmpPass, sizeof(tmpPass), &tmpLen),
			    "T10.23 failed 2-slot verify NEVER attaches credential to oldAcmCtx");

			/* Correct passcode "123456" with slot1=hOldVerify -> attaches verified credential! */
			CHECK(runVerify2Slot("123456", hOldVerify, 16u) == RW_AKS_RET_SUCCESS &&
			      env.aks.record.failedAttempts == 0u,
			    "T10.24 2-slot aks_verify_password(123456, oldAcmCtx) succeeds & resets strikes");

			uint32_t sat = 0u;
			ParsedReq pr;
			auto vpPre = build_verify_req(hOldVerify, "DeviceOwnerAuthentication", 1u);
			auto vpLive = build_verify_req(hOldVerify, "DeviceOwnerAuthentication", 0u);
			CHECK(rw_acm_dispatch_drcs(&env.acm, vpPre.data(), vpPre.size(), out, sizeof(out), &outLen) == 0 &&
			      parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
			      sat == 1u && pr.state == RW_ACM_REQ_STATE_SATISFIED,
			    "T10.25 ACMContextVerifyPolicy(preflight=1) on slot1-attached ctx immediately satisfied (sat=1)");
			CHECK(rw_acm_dispatch_drcs(&env.acm, vpLive.data(), vpLive.size(), out, sizeof(out), &outLen) == 0 &&
			      parse_verify_resp_23g90(out, outLen, &sat, &pr) &&
			      sat == 1u && pr.state == RW_ACM_REQ_STATE_SATISFIED,
			    "T10.26 ACMContextVerifyPolicy(preflight=0) on slot1-attached ctx immediately satisfied (sat=1)");

			uint8_t hNew654[16];
			CHECK(makeAcmWithPass("654321", true, hNew654) &&
			      runChangeSecret23g90(4u, 0x4u, hOldVerify, 16u, hNew654, 16u, &th) == RW_AKS_RET_SUCCESS &&
			      rw_aks_change_secret_activate(&env.aks, th, &c, &f, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
			      rw_aks_try_passcode_sync(&env.aks, (const uint8_t *)"654321", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
			      rw_aks_try_passcode_sync(&env.aks, (const uint8_t *)"123456", 6u, false, nullptr, nullptr) == RW_AKS_RET_NOT_READABLE,
			    "T10.27 Wave 23c P0 E2E: Settings Change Passcode (old=hOldVerify, new=hNew654) 123456->654321 succeeds!");

			/* Step 4: Settings Turn Passcode OFF (empty offAcmCtx -> 2-slot verify -> remove passcode) */
			uint8_t hOffVerify[16];
			auto crOff = build_drcs(RW_ACM_CMD_CREATE);
			CHECK(rw_acm_dispatch_drcs(&env.acm, crOff.data(), crOff.size(), out, sizeof(out), &outLen) == 0,
			    "T10.28 create empty offAcmCtx for Settings Turn Passcode OFF");
			std::memcpy(hOffVerify, out, 16);
			CHECK(runVerify2Slot("654321", hOffVerify, 16u) == RW_AKS_RET_SUCCESS &&
			      runChangeSecret23g90(4u, 0x4u, hOffVerify, 16u, nullptr, 0u, &th) == RW_AKS_RET_SUCCESS &&
			      rw_aks_change_secret_activate(&env.aks, th, &c, &f, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
			      env.aks.record.hasPasscode == 0u &&
			      rw_aks_lock_state(false, env.aks.locked, env.aks.damaged) == 3u,
			    "T10.29 Wave 23c P0 E2E: Settings Turn Passcode OFF (old=hOffVerify, new=empty) -> sls=3!");

			/* Step 5: Negative guards on rw_acm_attach_verified_passphrase + cred_prop helpers */
			uint8_t bogus[16];
			std::memset(bogus, 0x55, sizeof(bogus));
			CHECK(!rw_acm_attach_verified_passphrase(&env.acm, bogus, 16u, (const uint8_t *)"123456", 6u) &&
			      !rw_acm_attach_verified_passphrase(&env.acm, hOffVerify, 15u, (const uint8_t *)"123456", 6u) &&
			      !rw_acm_attach_verified_passphrase(&env.acm, hOffVerify, 16u, (const uint8_t *)"", 0u),
			    "T10.30 attach_verified_passphrase rejects unknown handle, bad len, and empty pass");

			struct RwAcmCredPropReq preq;
			uint8_t gbuf[8], cbuf[24];
			rw_acm_store32_le(gbuf, RW_ACM_CRED_PASSPHRASE_ENTERED);
			rw_acm_store32_le(gbuf + 4u, 3u);
			std::memcpy(cbuf, hOffVerify, 16u);
			rw_acm_store32_le(cbuf + 16u, RW_ACM_CRED_PASSPHRASE);
			rw_acm_store32_le(cbuf + 20u, 2u);
			CHECK(rw_acm_parse_cred_prop_req(RW_ACM_CMD_GLOBAL_CRED_PROP, gbuf, 8u, &preq) &&
			      !preq.hasHandle && preq.credType == RW_ACM_CRED_PASSPHRASE_ENTERED && preq.propId == 3u &&
			      !rw_acm_parse_cred_prop_req(RW_ACM_CMD_GLOBAL_CRED_PROP, gbuf, 7u, &preq) &&
			      rw_acm_parse_cred_prop_req(RW_ACM_CMD_CTX_CRED_PROP, cbuf, 24u, &preq) &&
			      preq.hasHandle && preq.credType == RW_ACM_CRED_PASSPHRASE && preq.propId == 2u &&
			      !rw_acm_parse_cred_prop_req(RW_ACM_CMD_CTX_CRED_PROP, cbuf, 23u, &preq) &&
			      rw_acm_encode_cred_prop_val(1u, true, false, 4u, 60u) == 1u &&
			      rw_acm_encode_cred_prop_val(2u, true, false, 4u, 60u) == 4u &&
			      rw_acm_encode_cred_prop_val(3u, true, false, 4u, 60u) == 60u &&
			      rw_acm_encode_cred_prop_val(9u, true, true, 4u, 60u) == 1u,
			    "T10.31 rw_acm_parse_cred_prop_req & rw_acm_encode_cred_prop_val cover 0x1b/0x36 cleanly");
		}

		/* 10f. Wave 25: Exact 23G90 live COM6 bluetoothd(0x1a inLen=16) & coreauthd(0x33 inLen=44)
		 *      non-SEP rejection contracts (ZERO HIDRM false-enable, ZERO DTO Ratchet spoofing) */
		{
			/* Exact bluetoothd[51] 16B packet: [8B DRCS cmd=0x1a][u32 ctl=0x12][u32 0x0b] */
			std::vector<uint8_t> btPayload;
			append_u32(btPayload, RW_ACM_KCTL_HIDRM_QUERY);
			append_u32(btPayload, 0x0bu);
			auto btPkt = build_drcs(RW_ACM_CMD_KERNEL_CONTROL, btPayload);
			uint64_t sepBefore = env.acm.stats.sepRejected;
			outLen = 99u;
			CHECK(btPkt.size() == 16u &&
			      rw_acm_dispatch_drcs(&env.acm, btPkt.data(), btPkt.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_NOT_SUPPORTED &&
			      outLen == 0u && env.acm.stats.sepRejected == sepBefore + 1u &&
			      rw_acm_is_expected_nosep_reject(RW_ACM_CMD_KERNEL_CONTROL, btPkt.data(), btPkt.size()),
			    "T10.32 Wave 25: bluetoothd 16B ACMKernelControl(0x1a, op=0x12 HIDRM) rejected -14 (never 0!) & log-suppressed");

			/* Unknown ACMKernelControl opcode (0x99) or short <12B: still rejected -14, NOT log-suppressed */
			std::vector<uint8_t> unkPayload;
			append_u32(unkPayload, 0x99u);
			auto unkPkt = build_drcs(RW_ACM_CMD_KERNEL_CONTROL, unkPayload);
			auto shortPkt = build_drcs(RW_ACM_CMD_KERNEL_CONTROL, {});
			CHECK(rw_acm_dispatch_drcs(&env.acm, unkPkt.data(), unkPkt.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_NOT_SUPPORTED &&
			      !rw_acm_is_expected_nosep_reject(RW_ACM_CMD_KERNEL_CONTROL, unkPkt.data(), unkPkt.size()) &&
			      !rw_acm_is_expected_nosep_reject(RW_ACM_CMD_KERNEL_CONTROL, shortPkt.data(), shortPkt.size()),
			    "T10.33 Wave 25: unknown/short ACMKernelControl opcodes stay rejected -14 and remain logged");

			/* Exact coreauthd[128] 44B packet: +[LACACMHelper ratchetStatusWithConfig:]
			 * [8B DRCS cmd=0x33][16B zero handle][4B 0 params][4B len=12][u32 1, u32 2, u32 0] */
			std::vector<uint8_t> sepPayload(16u, 0u);
			append_u32(sepPayload, 0u);  /* 0 parameters */
			append_u32(sepPayload, 12u); /* 12B SEP control payload */
			append_u32(sepPayload, 1u);
			append_u32(sepPayload, 2u);  /* ratchetStatusWithConfig */
			append_u32(sepPayload, 0u);
			auto sepPkt = build_drcs(RW_ACM_CMD_SEP_CONTROL, sepPayload);
			sepBefore = env.acm.stats.sepRejected;
			CHECK(sepPkt.size() == 44u &&
			      rw_acm_dispatch_drcs(&env.acm, sepPkt.data(), sepPkt.size(), out, sizeof(out), &outLen) == RW_ACM_ERR_NOT_SUPPORTED &&
			      outLen == 0u && env.acm.stats.sepRejected == sepBefore + 1u &&
			      rw_acm_is_expected_nosep_reject(RW_ACM_CMD_SEP_CONTROL, sepPkt.data(), sepPkt.size()),
			    "T10.34 Wave 25: coreauthd 44B ACMSEPControl(0x33 DTO Ratchet) rejected -14 (never spoofed!) & log-suppressed");

			/* Wave 31: verify sepCmdMask accurately records exact DRCS cmd bits for live triage */
			const uint64_t expectedBits = (1ULL << RW_ACM_CMD_KERNEL_CONTROL) | (1ULL << RW_ACM_CMD_SEP_CONTROL);
			CHECK((env.acm.stats.sepCmdMask & expectedBits) == expectedBits,
			    "T10.34b Wave 31: sepCmdMask records exact DRCS 0x1a & 0x33 bits for hw.nx789j_acm / hw.nx789j_aks_stats");
		}
		/* 10g. Wave 27: Cold-reboot BFU -> ACM VerifyPolicy vs MKBUnlockDevice(isAcm=1) + 64-slot priority eviction */
		{
			/* Set passcode "246810", wrap A/C/D/P, then simulate cold reboot (fresh RwAksEngine from disk slots) */
			uint8_t hSet[16];
			CHECK(makeAcmWithPass("246810", true, hSet) &&
			      runChangeSecret23g90(4u, 0x4u, nullptr, 0u, hSet, 16u, &th) == RW_AKS_RET_SUCCESS &&
			      rw_aks_change_secret_activate(&env.aks, th, &c, &f, nullptr, nullptr) == RW_AKS_RET_SUCCESS,
			    "T10.35 Wave 27 BFU: set passcode 246810");
			uint8_t kIn[32], wA[40], wC[40], wD[40], wP[40], kOut[32];
			cb_rand(&env, kIn, sizeof(kIn));
			CHECK(rw_aks_bag_wrap(&env.aks, 6u, kIn, 32u, wA) == 0 &&
			      rw_aks_bag_wrap(&env.aks, 7u, kIn, 32u, wC) == 0 &&
			      rw_aks_bag_wrap(&env.aks, 8u, kIn, 32u, wD) == 0 &&
			      rw_aks_bag_wrap(&env.aks, 12u, kIn, 32u, wP) == 0,
			    "T10.36 Wave 27 BFU: wrap A/C/D/P before cold reboot");

			/* Cold reboot: fresh RwAksEngine + fresh RwAcmEngine loaded from persistent disk slots */
			init_env(&env);
			bool lchg = false;
			rw_aks_engine_load(&env.aks, &lchg);
			CHECK(env.aks.record.hasPasscode == 1u && env.aks.locked && !env.aks.unlockedOnce &&
			      rw_aks_state_flags(true, env.aks.locked, env.aks.unlockedOnce, env.aks.damaged) == 1u &&
			      rw_aks_bag_unwrap(&env.aks, 6u, wA, 40u, kOut) == RW_AKS_RET_NOT_PERMITTED &&
			      rw_aks_bag_unwrap(&env.aks, 7u, wC, 40u, kOut) == RW_AKS_RET_NOT_PERMITTED &&
			      rw_aks_bag_unwrap(&env.aks, 12u, wP, 40u, kOut) == RW_AKS_RET_NOT_PERMITTED &&
			      rw_aks_bag_unwrap(&env.aks, 8u, wD, 40u, kOut) == RW_AKS_RET_SUCCESS,
			    "T10.37 Wave 27 BFU: cold reboot starts BFU (ss=0x1, A/C/P shut 0xe00002e2, D open)");

			/* Create ACM ctx with passcode, VerifyPolicy succeeds (sat=1) WITHOUT unlocking BFU! */
			uint8_t hBfu[16];
			CHECK(makeAcmWithPass("246810", false, hBfu), "T10.38 create BFU ACM context");
			uint32_t satB = 0u;
			ParsedReq prB;
			auto vpB = build_verify_req(hBfu, "DeviceOwnerAuthentication", 0u);
			CHECK(rw_acm_dispatch_drcs(&env.acm, vpB.data(), vpB.size(), out, sizeof(out), &outLen) == 0 &&
			      parse_verify_resp_23g90(out, outLen, &satB, &prB) && satB == 1u &&
			      env.aks.locked && !env.aks.unlockedOnce,
			    "T10.39 Wave 27 BFU: ACMContextVerifyPolicy verifies without prematurely unlocking BFU");

			/* MKBUnlockDevice(isAcm=1) via rw_aks_resolve_unlock_secret transitions BFU -> AFU! */
			uint8_t uPass[RW_AKS_MAX_SECRET];
			size_t uLen = 0u;
			bool acmRes = false;
			CHECK(rw_aks_resolve_unlock_secret(true, hBfu, 16u, acmBridge, &env, uPass, &uLen, &acmRes) == RW_AKS_RET_SUCCESS &&
			      acmRes && uLen == 6u && std::memcmp(uPass, "246810", 6u) == 0,
			    "T10.40 Wave 27 BFU: rw_aks_resolve_unlock_secret(isAcm=1) unwraps live BFU ACM handle");
			bool uChg = false, uFirst = false;
			CHECK(rw_aks_try_passcode_sync(&env.aks, uPass, uLen, true, &uChg, &uFirst) == RW_AKS_RET_SUCCESS &&
			      uChg && uFirst && !env.aks.locked && env.aks.unlockedOnce &&
			      rw_aks_state_flags(true, env.aks.locked, env.aks.unlockedOnce, env.aks.damaged) == 4u &&
			      rw_aks_bag_unwrap(&env.aks, 6u, wA, 40u, kOut) == RW_AKS_RET_SUCCESS &&
			      rw_aks_bag_unwrap(&env.aks, 7u, wC, 40u, kOut) == RW_AKS_RET_SUCCESS &&
			      rw_aks_bag_unwrap(&env.aks, 12u, wP, 40u, kOut) == RW_AKS_RET_SUCCESS,
			    "T10.41 Wave 27 BFU: MKBUnlockDevice(ACM) triggers first=true AFU (ss=0x4) & opens A/C/P");
			rw_aks_wipe(uPass, sizeof(uPass));

			/* Re-lock -> ss=0x5, Class C stays open, A/P shut */
			rw_aks_engine_lock(&env.aks, &uChg);
			CHECK(env.aks.locked && env.aks.unlockedOnce &&
			      rw_aks_state_flags(true, env.aks.locked, env.aks.unlockedOnce, env.aks.damaged) == 5u &&
			      rw_aks_bag_unwrap(&env.aks, 7u, wC, 40u, kOut) == RW_AKS_RET_SUCCESS &&
			      rw_aks_bag_unwrap(&env.aks, 6u, wA, 40u, kOut) == RW_AKS_RET_NOT_PERMITTED &&
			      rw_aks_bag_unwrap(&env.aks, 12u, wP, 40u, kOut) == RW_AKS_RET_NOT_PERMITTED,
			    "T10.42 Wave 27 AFU re-lock: ss=0x5, Class C stays open, A/P wiped");

			/* Priority-aware 64-slot eviction: pin 2 passcode contexts + 1 multi-ref context, flood 200 empty probes! */
			uint8_t hPinPass[16], hPinMc[16], hPinRef[16];
			CHECK(makeAcmWithPass("246810", false, hPinPass) &&
			      makeAcmWithPass("654321", true, hPinMc),
			    "T10.43 create 2 active passcode contexts");
			auto crRef = build_drcs(RW_ACM_CMD_CREATE);
			CHECK(rw_acm_dispatch_drcs(&env.acm, crRef.data(), crRef.size(), out, sizeof(out), &outLen) == 0,
			    "T10.44a create multi-ref context");
			std::memcpy(hPinRef, out, 16u);
			auto extCmd = build_drcs(RW_ACM_CMD_CREATE_EXT, std::vector<uint8_t>(hPinRef, hPinRef + 16));
			CHECK(rw_acm_dispatch_drcs(&env.acm, extCmd.data(), extCmd.size(), out, sizeof(out), &outLen) == 0,
			    "T10.44b bump refCount=2 on hPinRef");
			for (int i = 0; i < 200; i++) {
				env.nowNs += 1000000ULL; /* +1 ms each (well inside 300 s TTL) */
				auto crProbe = build_drcs(RW_ACM_CMD_CREATE);
				CHECK(rw_acm_dispatch_drcs(&env.acm, crProbe.data(), crProbe.size(), out, sizeof(out), &outLen) == 0,
				    "T10.45 background daemon probe context create");
			}
			uint8_t pCheck[RW_ACM_MAX_SECRET];
			size_t pCheckLen = 0u;
			CHECK(rw_acm_active_count(&env.acm) == RW_ACM_MAX_CONTEXTS &&
			      rw_acm_copy_passphrase(&env.acm, hPinPass, 16u, pCheck, sizeof(pCheck), &pCheckLen) &&
			      pCheckLen == 6u && std::memcmp(pCheck, "246810", 6u) == 0 &&
			      rw_acm_copy_passphrase(&env.acm, hPinMc, 16u, pCheck, sizeof(pCheck), &pCheckLen) &&
			      pCheckLen == 6u && std::memcmp(pCheck, "654321", 6u) == 0 &&
			      rw_acm_find_context(&env.acm, hPinRef, env.nowNs) != nullptr,
			    "T10.46 Wave 27 priority eviction: 200 probe floods NEVER evict active passcode or multi-ref contexts!");
			/* Oversized 20B handle MUST be rejected by rw_acm_copy_passphrase (exact 16B guard) */
			uint8_t overH[20];
			std::memcpy(overH, hPinPass, 16u);
			overH[16] = overH[17] = overH[18] = overH[19] = 0xAAu;
			CHECK(!rw_acm_copy_passphrase(&env.acm, overH, sizeof(overH), pCheck, sizeof(pCheck), &pCheckLen),
			    "T10.47 Wave 27 exact 16B ACM handle guard rejects 20B oversized handle");
			rw_aks_wipe(pCheck, sizeof(pCheck));
		}
	}

	CHECK(env.allocs == env.frees, "T11.1 zero heap leak (allocs == frees)");

	std::printf("ACM_PASSCODE_HOST_SUMMARY: %d passed, %d failed (allocs=%zu frees=%zu)\n",
	    g_pass, g_fail, env.allocs, env.frees);
	if (g_fail != 0) {
		return 1;
	}
	std::puts("TEST_ACM_PASSCODE_HOST_PASS");
	return 0;
}
'''

CPP_TSAN_TEST = r'''
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#include "MiniAppleKeyStoreCore.h"
#include "MiniAppleCredentialManagerCore.h"

struct TsanEnv {
	std::mutex acmLock;
	std::mutex kdfLock;
	std::mutex aksLock;
	std::atomic<uint64_t> nowNs{1000000000ULL};
	std::atomic<uint64_t> rng{0x987654321fedcba0ULL};
	std::atomic<size_t> allocs{0};
	std::atomic<size_t> frees{0};
	uint8_t slots[2][RW_AKS_SLOT_SIZE];
	bool slotValid[2] = { false, false };
	struct RwAksEngine aks;
	struct RwAcmEngine acm;
};

static void ts_rand(void *ctx, uint8_t *buf, size_t len) {
	TsanEnv *e = (TsanEnv *)ctx;
	uint64_t x = e->rng.fetch_add(0x9e3779b97f4a7c15ULL);
	for (size_t i = 0; i < len; i++) {
		x ^= x << 13; x ^= x >> 7; x ^= x << 17;
		buf[i] = (uint8_t)(x & 0xffu);
	}
}
static uint64_t ts_uptime(void *ctx) { return ((TsanEnv *)ctx)->nowNs.load(); }
static uint64_t ts_cal(void *ctx) { return 1796000000ULL + (((TsanEnv *)ctx)->nowNs.load() / 1000000000ULL); }
static bool ts_writable(void *) { return true; }
static void *ts_alloc(void *ctx, size_t len) { ((TsanEnv *)ctx)->allocs.fetch_add(1u); return std::malloc(len); }
static void ts_free(void *ctx, void *ptr, size_t) { if (ptr) { ((TsanEnv *)ctx)->frees.fetch_add(1u); std::free(ptr); } }
static int ts_read(void *ctx, uint32_t s, uint8_t b[RW_AKS_SLOT_SIZE]) {
	TsanEnv *e = (TsanEnv *)ctx;
	if (s >= 2u || !e->slotValid[s]) return 1;
	std::memcpy(b, e->slots[s], RW_AKS_SLOT_SIZE);
	return 0;
}
static int ts_write(void *ctx, uint32_t s, const uint8_t b[RW_AKS_SLOT_SIZE]) {
	TsanEnv *e = (TsanEnv *)ctx;
	if (s >= 2u) return -1;
	std::memcpy(e->slots[s], b, RW_AKS_SLOT_SIZE);
	e->slotValid[s] = true;
	return 0;
}
static void ts_query_ks(void *ctx, bool *hp, bool *lk, uint32_t *fa, uint32_t *blk) {
	TsanEnv *e = (TsanEnv *)ctx;
	std::lock_guard<std::mutex> ag(e->aksLock);
	if (hp) *hp = (e->aks.record.hasPasscode != 0u);
	if (lk) *lk = e->aks.locked;
	if (fa) *fa = e->aks.record.failedAttempts;
	if (blk) *blk = rw_aks_seconds_blocked(e->nowNs.load(), e->aks.blockedUntilUptimeNs);
}
static bool ts_copy_acm(void *ctx, const uint8_t *h, size_t hlen, uint8_t *out, size_t cap, size_t *olen) {
	TsanEnv *e = (TsanEnv *)ctx;
	std::lock_guard<std::mutex> mg(e->acmLock);
	return rw_acm_copy_passphrase(&e->acm, h, hlen, out, cap, olen);
}

static std::vector<uint8_t> mk_drcs(uint8_t cmd, const std::vector<uint8_t> &p = {}) {
	std::vector<uint8_t> b(RW_ACM_DRCS_HDR_SIZE + p.size(), 0u);
	rw_acm_store32_le(b.data(), RW_ACM_DRCS_MAGIC);
	b[4] = cmd; b[7] = RW_ACM_DRCS_VERSION;
	if (!p.empty()) std::memcpy(b.data() + RW_ACM_DRCS_HDR_SIZE, p.data(), p.size());
	return b;
}

int main(void) {
	TsanEnv env;
	RwAksPlatformOps aksOps = { &env, ts_read, ts_write, ts_rand, ts_uptime, ts_cal, ts_alloc, ts_free, ts_writable };
	rw_aks_engine_init(&env.aks, &aksOps);
	env.aks.cfgArgon2KiB = 32u;
	env.aks.cfgArgon2Passes = 1u;
	bool chg = false;
	rw_aks_engine_load(&env.aks, &chg);

	RwAcmPlatformOps acmOps = { &env, ts_rand, ts_uptime, nullptr, ts_query_ks };
	rw_acm_engine_init(&env.acm, &acmOps);

	std::atomic<int> fails{0};
	std::atomic<bool> stop{false};

	/* Thread 1: ACM context create + set_data(5) -> AKS resolve(params=0x4) BEFORE kdfLock -> stage -> commit/abort -> delete */
	std::thread t1([&]() {
		uint8_t out[128];
		size_t outLen = 0u;
		for (int i = 0; i < 16; i++) {
			uint8_t h[16];
			{
				std::lock_guard<std::mutex> mg(env.acmLock);
				auto cr = mk_drcs(RW_ACM_CMD_CREATE);
				if (rw_acm_dispatch_drcs(&env.acm, cr.data(), cr.size(), out, sizeof(out), &outLen) != 0) {
					fails++; break;
				}
				std::memcpy(h, out, 16);
				std::vector<uint8_t> sd(h, h + 16);
				uint8_t tbuf[8];
				rw_acm_store32_le(tbuf, RW_ACM_DATA_TYPE_MC_SECURE_PASSCODE);
				rw_acm_store32_le(tbuf + 4, 6u);
				sd.insert(sd.end(), tbuf, tbuf + 8);
				const char *p = "246810";
				sd.insert(sd.end(), (const uint8_t *)p, (const uint8_t *)p + 6);
				auto sc = mk_drcs(RW_ACM_CMD_SET_DATA, sd);
				if (rw_acm_dispatch_drcs(&env.acm, sc.data(), sc.size(), out, sizeof(out), &outLen) != 0) {
					fails++; break;
				}
			}

			/* Strictly resolve ACM handle BEFORE acquiring kdfLock / aksLock using 23G90 12-scalar layout! */
			uint64_t sc12[12] = {};
			sc12[0] = 0u; sc12[1] = 4u; sc12[2] = 0x00u; sc12[11] = 0x4u;
			uint8_t oSec[RW_AKS_MAX_SECRET], nSec[RW_AKS_MAX_SECRET];
			size_t oLen = 0u, nLen = 0u;
			bool oAcm = false, oRes = false;
			int32_t rrc = rw_aks_resolve_change_secrets(
			    rw_aks_change_secret_extract_params(sc12, 12u), h, 16u, h, 16u,
			    ts_copy_acm, &env, oSec, &oLen, &oAcm, &oRes, nSec, &nLen);
			if (rrc != RW_AKS_RET_SUCCESS || nLen != 6u || std::memcmp(nSec, "246810", 6u) != 0) {
				fails++; break;
			}

			{
				std::lock_guard<std::mutex> kg(env.kdfLock);
				bool had = false;
				RwAksKdfParams okp, nkp;
				uint64_t gSnap = 0u;
				std::memset(&okp, 0, sizeof(okp));
				std::memset(&nkp, 0, sizeof(nkp));
				{
					std::lock_guard<std::mutex> ag(env.aksLock);
					had = (env.aks.record.hasPasscode != 0u);
					if (had && rw_aks_try_prepare(&env.aks, &okp, &gSnap) != 0) had = false;
				}
				uint8_t oldRoots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE];
				std::memset(oldRoots, 0, sizeof(oldRoots));
				bool okOld = true;
				if (had) {
					uint8_t ok[32]; uint32_t ms = 0u;
					if (rw_aks_run_kdf(&env.aks.ops, &okp, oSec, oLen, ok, &ms) != 0) okOld = false;
					else {
						std::lock_guard<std::mutex> ag(env.aksLock);
						okOld = (rw_aks_try_commit(&env.aks, ok, gSnap, ms, false, nullptr, nullptr, oldRoots) == 0);
					}
					rw_aks_wipe(ok, sizeof(ok));
				}
				if (okOld) {
					uint8_t nk[32]; uint32_t nms = 0u;
					if (rw_aks_derive_new_secret_key(&env.aks, nSec, nLen, &nkp, nk, &nms) == 0) {
						uint32_t th = 0u;
						std::lock_guard<std::mutex> ag(env.aksLock);
						if (rw_aks_change_secret_stage(&env.aks, had, oldRoots, true, &nkp, nk, nms, nullptr, 0u, &th) == 0) {
							if ((i & 1) == 0) {
								rw_aks_change_secret_abort(&env.aks, th);
							} else {
								bool c = false, f = false;
								(void)rw_aks_change_secret_activate(&env.aks, th, &c, &f, nullptr, nullptr);
							}
						}
					}
					rw_aks_wipe(nk, sizeof(nk));
				}
				rw_aks_wipe(oldRoots, sizeof(oldRoots));
			}

			{
				std::lock_guard<std::mutex> mg(env.acmLock);
				auto dl = mk_drcs(RW_ACM_CMD_DELETE, std::vector<uint8_t>(h, h + 16));
				(void)rw_acm_dispatch_drcs(&env.acm, dl.data(), dl.size(), out, sizeof(out), &outLen);
			}
		}
		stop.store(true);
	});

	/* Thread 2: concurrent lock-free ACM GLOBAL_CRED_PROP & CTX_CRED_PROP (NEVER nests acmLock -> aksLock!) */
	std::thread t2([&]() {
		uint8_t out[64];
		size_t outLen = 0u;
		uint8_t ctxH[16];
		{
			std::lock_guard<std::mutex> mg(env.acmLock);
			auto cr = mk_drcs(RW_ACM_CMD_CREATE);
			if (rw_acm_dispatch_drcs(&env.acm, cr.data(), cr.size(), out, sizeof(out), &outLen) != 0) {
				fails++; return;
			}
			std::memcpy(ctxH, out, 16);
		}
		uint8_t payload[24];
		std::memcpy(payload, ctxH, 16);
		rw_acm_store32_le(payload + 16, RW_ACM_CRED_PASSPHRASE_ENTERED);
		rw_acm_store32_le(payload + 20, 1u);
		while (!stop.load()) {
			struct RwAcmCredPropReq preq;
			if (!rw_acm_parse_cred_prop_req(RW_ACM_CMD_CTX_CRED_PROP, payload, sizeof(payload), &preq)) {
				fails++; break;
			}
			bool ctxOk = false;
			{
				std::lock_guard<std::mutex> mg(env.acmLock);
				ctxOk = (rw_acm_find_context(&env.acm, preq.handle, env.nowNs.load()) != nullptr);
			}
			if (!ctxOk) {
				fails++; break;
			}
			/* Strictly outside acmLock: query KeyStore under aksLock only! */
			bool hp = false, lk = false;
			uint32_t fa = 0u, blk = 0u;
			ts_query_ks(&env, &hp, &lk, &fa, &blk);
			(void)rw_acm_encode_cred_prop_val(preq.propId, hp, lk, fa, blk);
		}
		{
			std::lock_guard<std::mutex> mg(env.acmLock);
			auto dl = mk_drcs(RW_ACM_CMD_DELETE, std::vector<uint8_t>(ctxH, ctxH + 16));
			(void)rw_acm_dispatch_drcs(&env.acm, dl.data(), dl.size(), out, sizeof(out), &outLen);
		}
	});

	/* Thread 3: concurrent 2-slot kAKSVerifyPassword -> release kdfLock/aksLock -> attach to ACM */
	std::thread t3([&]() {
		uint8_t out[64];
		size_t outLen = 0u;
		uint8_t hV[16];
		{
			std::lock_guard<std::mutex> mg(env.acmLock);
			auto cr = mk_drcs(RW_ACM_CMD_CREATE);
			if (rw_acm_dispatch_drcs(&env.acm, cr.data(), cr.size(), out, sizeof(out), &outLen) != 0) {
				fails++; return;
			}
			std::memcpy(hV, out, 16);
		}
		while (!stop.load()) {
			bool verified = false;
			{
				std::lock_guard<std::mutex> kg(env.kdfLock);
				RwAksKdfParams kp;
				uint64_t gSnap = 0u;
				int32_t prep = 1;
				{
					std::lock_guard<std::mutex> ag(env.aksLock);
					prep = rw_aks_try_prepare(&env.aks, &kp, &gSnap);
				}
				if (prep == 0) {
					uint8_t key[32];
					uint32_t ms = 0u;
					if (rw_aks_run_kdf(&env.aks.ops, &kp, (const uint8_t *)"246810", 6u, key, &ms) == 0) {
						std::lock_guard<std::mutex> ag(env.aksLock);
						verified = (rw_aks_try_commit(&env.aks, key, gSnap, ms, false, nullptr, nullptr, nullptr) == 0);
					}
					rw_aks_wipe(key, sizeof(key));
				}
			}
			/* Strictly outside kdfLock & aksLock: attach verified passphrase to ACM under acmLock! */
			if (verified) {
				std::lock_guard<std::mutex> mg(env.acmLock);
				if (!rw_acm_attach_verified_passphrase(&env.acm, hV, 16u, (const uint8_t *)"246810", 6u)) {
					fails++; break;
				}
			}
		}
		{
			std::lock_guard<std::mutex> mg(env.acmLock);
			auto dl = mk_drcs(RW_ACM_CMD_DELETE, std::vector<uint8_t>(hV, hV + 16));
			(void)rw_acm_dispatch_drcs(&env.acm, dl.data(), dl.size(), out, sizeof(out), &outLen);
		}
	});

	/* Thread 4 (Wave 27): multi-process 64-slot CREATE/CREATE_EXT/DELETE churn + concurrent MKBUnlockDevice(isAcm=1) */
	std::thread t4([&]() {
		uint8_t out[64];
		size_t outLen = 0u;
		while (!stop.load()) {
			uint8_t h1[16], h2[16];
			{
				std::lock_guard<std::mutex> mg(env.acmLock);
				auto cr1 = mk_drcs(RW_ACM_CMD_CREATE);
				if (rw_acm_dispatch_drcs(&env.acm, cr1.data(), cr1.size(), out, sizeof(out), &outLen) != 0) {
					fails++; break;
				}
				std::memcpy(h1, out, 16u);
				auto crExt = mk_drcs(RW_ACM_CMD_CREATE_EXT, std::vector<uint8_t>(h1, h1 + 16));
				(void)rw_acm_dispatch_drcs(&env.acm, crExt.data(), crExt.size(), out, sizeof(out), &outLen);
				/* Also churn an uncredentialed probe context */
				auto cr2 = mk_drcs(RW_ACM_CMD_CREATE);
				if (rw_acm_dispatch_drcs(&env.acm, cr2.data(), cr2.size(), out, sizeof(out), &outLen) != 0) {
					fails++; break;
				}
				std::memcpy(h2, out, 16u);
				std::vector<uint8_t> ap(h1, h1 + 16);
				uint8_t hdr[32] = {};
				rw_acm_store32_le(hdr, RW_ACM_CRED_PASSPHRASE_ENTERED);
				rw_acm_store32_le(hdr + 28u, 6u);
				ap.insert(ap.end(), hdr, hdr + 32u);
				const char *p = "246810";
				ap.insert(ap.end(), (const uint8_t *)p, (const uint8_t *)p + 6);
				uint8_t sc[4] = {};
				rw_acm_store32_le(sc, RW_ACM_SCOPE_CONTEXT);
				ap.insert(ap.end(), sc, sc + 4u);
				auto ac = mk_drcs(RW_ACM_CMD_ADD_CRED, ap);
				(void)rw_acm_dispatch_drcs(&env.acm, ac.data(), ac.size(), out, sizeof(out), &outLen);
			}
			/* Resolve ACM outside kdfLock/aksLock, then run MKBUnlockDevice path */
			uint8_t uPass[RW_AKS_MAX_SECRET];
			size_t uLen = 0u;
			bool acmRes = false;
			(void)rw_aks_resolve_unlock_secret(true, h1, 16u, ts_copy_acm, &env, uPass, &uLen, &acmRes);
			if (acmRes) {
				std::lock_guard<std::mutex> kg(env.kdfLock);
				RwAksKdfParams kp;
				uint64_t gSnap = 0u;
				int32_t prep = 1;
				{
					std::lock_guard<std::mutex> ag(env.aksLock);
					prep = rw_aks_try_prepare(&env.aks, &kp, &gSnap);
				}
				if (prep == 0) {
					uint8_t key[32]; uint32_t ms = 0u;
					if (rw_aks_run_kdf(&env.aks.ops, &kp, uPass, uLen, key, &ms) == 0) {
						std::lock_guard<std::mutex> ag(env.aksLock);
						(void)rw_aks_try_commit(&env.aks, key, gSnap, ms, true, nullptr, nullptr, nullptr);
					}
					rw_aks_wipe(key, sizeof(key));
				}
			}
			rw_aks_wipe(uPass, sizeof(uPass));
			{
				std::lock_guard<std::mutex> mg(env.acmLock);
				/* Drop both refs on h1 + delete h2 cleanly -> zero leaked slots */
				auto d1 = mk_drcs(RW_ACM_CMD_DELETE, std::vector<uint8_t>(h1, h1 + 16));
				(void)rw_acm_dispatch_drcs(&env.acm, d1.data(), d1.size(), out, sizeof(out), &outLen);
				(void)rw_acm_dispatch_drcs(&env.acm, d1.data(), d1.size(), out, sizeof(out), &outLen);
				auto d2 = mk_drcs(RW_ACM_CMD_DELETE, std::vector<uint8_t>(h2, h2 + 16));
				(void)rw_acm_dispatch_drcs(&env.acm, d2.data(), d2.size(), out, sizeof(out), &outLen);
			}
		}
	});

	t1.join();
	t2.join();
	t3.join();
	t4.join();
	{
		std::lock_guard<std::mutex> mg(env.acmLock);
		if (rw_acm_active_count(&env.acm) != 0u) fails++;
	}
	if (env.allocs.load() != env.frees.load()) fails++;
	std::printf("ACM_KS_TSAN_SUMMARY: fails=%d allocs=%zu frees=%zu\n",
	    fails.load(), env.allocs.load(), env.frees.load());
	return fails.load() == 0 ? 0 : 1;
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
    # Ensure 23G90 DRCS opcodes & shared verify serializer are wired in both .h and .cpp
    assert "RW_ACM_CMD_GET_EXTERNAL_FORM" in acm_h
    assert "RW_ACM_CMD_SET_ENV" in acm_h and "= 0x2cu" in acm_h
    assert "rw_acm_parse_verify_policy" in acm_h and "rw_acm_parse_verify_policy" in acm_cpp
    assert "rw_acm_encode_verify_response" in acm_h and "rw_acm_encode_verify_response" in acm_cpp
    assert "rw_acm_is_sep_or_bio_env_var" in acm_h
    # Lock-free verify & cred_prop paths: gACMLock NEVER held while calling MiniAppleKeyStore!
    v_idx = acm_cpp.index("MiniAppleKeyStoreVerifyPasscodeKernel(snapPass")
    u_idx = acm_cpp.rindex("IOLockUnlock(gACMLock);", 0, v_idx)
    l_idx = acm_cpp.rindex("IOLockLock(gACMLock);", 0, v_idx)
    assert u_idx > l_idx, "gACMLock must be unlocked before calling MiniAppleKeyStoreVerifyPasscodeKernel!"

    cp_idx = acm_cpp.index("cmd == RW_ACM_CMD_GLOBAL_CRED_PROP || cmd == RW_ACM_CMD_CTX_CRED_PROP")
    cp_end = acm_cpp.index("rw_acm_dispatch_drcs(", cp_idx)
    cp_body = acm_cpp[cp_idx:cp_end]
    q_idx = cp_body.index("MiniAppleKeyStoreQueryStateKernel(&hasPass")
    cu_idx = cp_body.rindex("IOLockUnlock(gACMLock);", 0, q_idx)
    cl_idx = cp_body.rindex("IOLockLock(gACMLock);", 0, q_idx)
    assert cu_idx > cl_idx, "gACMLock must be unlocked before calling MiniAppleKeyStoreQueryStateKernel in 0x1b/0x36!"
    assert ".verifyPasscode     = NULL" in acm_cpp and ".queryKeystoreState = NULL" in acm_cpp, (
        "gACM.ops callbacks into MiniAppleKeyStore must be NULL so rw_acm_dispatch_drcs under gACMLock can never nest!"
    )
    assert "rw_acm_attach_verified_passphrase" in acm_h and "MiniAppleCredentialManagerAttachVerifiedPassphrase" in acm_cpp
    assert "rw_acm_parse_cred_prop_req" in acm_h and "rw_acm_encode_cred_prop_val" in acm_h
    assert "RW_ACM_KCTL_HIDRM_QUERY" in acm_h and "rw_acm_is_expected_nosep_reject" in acm_h
    assert "rw_acm_is_expected_nosep_reject(" in acm_cpp
    assert "MiniAppleCredentialManagerAttachVerifiedPassphrase" in ks_cpp
    # Weak bridge & Wave 23 ACM newSecret + two-phase contracts in MiniAppleKeyStore.cpp
    assert "__attribute__((weak))" in ks_cpp
    assert "MiniAppleCredentialManagerStart" in ks_cpp
    assert "MiniAppleCredentialManagerCopyPassphrase" in ks_cpp
    assert "MiniAppleKeyStoreVerifyPasscodeKernel" in ks_cpp
    assert "MiniAppleKeyStoreQueryStateKernel" in ks_cpp
    assert "RW_AKS_CHANGE_PARAM_OLD_ACM" in ks_cpp and "RW_AKS_CHANGE_PARAM_NEW_ACM" in ks_cpp
    assert "rw_aks_change_secret_extract_params(args->scalarInput, args->scalarInputCount)" in ks_cpp
    assert "params = args->scalarInput[2]" not in ks_cpp, "P0 regression: scalarInput[2] is slot, NEVER params!"
    assert "rw_aks_resolve_change_secrets" in ks_cpp
    assert "rw_aks_resolve_unlock_secret" in ks_cpp
    assert "rw_acm_ctx_has_passcode_payload" in acm_h
    assert "extLen != RW_ACM_HANDLE_SIZE" in acm_h
    assert "rw_aks_change_secret_stage" in ks_cpp
    assert "rw_aks_change_secret_activate" in ks_cpp
    assert "rw_aks_change_secret_abort" in ks_cpp
    cs_idx = ks_cpp.index("AppleKeyStoreUserClient::handleChangeSecret(")
    assert ks_cpp.index("rw_aks_resolve_change_secrets(", cs_idx) < ks_cpp.index("IOLockLock(gKdfLock);", cs_idx)
    ul_idx = ks_cpp.index("AppleKeyStoreUserClient::handleUnlock(")
    assert ks_cpp.index("rw_aks_resolve_unlock_secret(", ul_idx) < ks_cpp.index("IOLockLock(gKdfLock);", ul_idx)
    # Wave 30-31: ACM stats & sepCmdMask bridges exported cleanly without touching gAKSLock
    assert "MiniAppleCredentialManagerQueryStatsKernel" in acm_cpp
    assert "MiniAppleCredentialManagerQueryStatsKernel" in ks_cpp
    assert "MiniAppleCredentialManagerQuerySepMaskKernel" in acm_cpp
    assert "MiniAppleCredentialManagerQuerySepMaskKernel" in ks_cpp
    assert "sep_mask=0x%llx" in acm_cpp
    qs_start = acm_cpp.index("\nvoid\nMiniAppleCredentialManagerQueryStatsKernel(uint32_t *activeOut")
    qs_end = acm_cpp.index("nx789jAcmSysctl", qs_start)
    qs_body = acm_cpp[qs_start:qs_end]
    assert "IOLockLock(gACMLock)" in qs_body and "IOLockUnlock(gACMLock)" in qs_body
    assert "MiniAppleCredentialManagerQuerySepMaskKernel(uint64_t *sepMaskOut)" in qs_body
    assert "gAKSLock" not in qs_body and "MiniAppleKeyStore" not in qs_body, (
        "MiniAppleCredentialManagerQueryStatsKernel/QuerySepMaskKernel must stay leaf-locked under gACMLock with zero AKS calls!"
    )


def main() -> None:
    static_audit()
    compilers: list[tuple[str, str]] = []
    for name in ("clang++", "g++"):
        p = shutil.which(name)
        if p:
            compilers.append((name, p))
    if not compilers:
        p = shutil.which("c++")
        assert p, "No C++ compiler found"
        compilers.append(("c++", p))

    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "test_acm_passcode.cpp"
        src.write_text(CPP_TEST, encoding="utf-8", newline="\n")
        tsrc = Path(td) / "test_acm_tsan.cpp"
        tsrc.write_text(CPP_TSAN_TEST, encoding="utf-8", newline="\n")

        for tag, cxx in compilers:
            exe = Path(td) / f"test_acm_passcode_{tag}"
            flags = [
                "-std=c++17", "-O1", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-Wshorten-64-to-32" if "clang" in tag else "-Wconversion",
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
                print(f"[{tag} ASan+UBSan] {r.stdout.strip()}")
            if r.stderr:
                print(r.stderr.strip(), file=sys.stderr)
            if r.returncode != 0:
                raise SystemExit(r.returncode)
            assert "TEST_ACM_PASSCODE_HOST_PASS" in r.stdout

            if os.name != "nt":
                texe = Path(td) / f"test_acm_tsan_{tag}"
                tflags = [
                    "-std=c++17", "-O1", "-g", "-pthread",
                    "-Wall", "-Wextra", "-Werror",
                    "-Wshorten-64-to-32" if "clang" in tag else "-Wconversion",
                    "-fsanitize=thread",
                    f"-I{KERNEL_DIR}",
                ]
                subprocess.run([cxx, *tflags, str(tsrc), "-o", str(texe)], check=True)
                tenv = os.environ.copy()
                tenv["TSAN_OPTIONS"] = "halt_on_error=1"
                tsan_run_cmd = [str(texe)]
                if sys.platform.startswith("linux") and shutil.which("setarch"):
                    tsan_run_cmd = ["setarch", os.uname().machine, "-R", str(texe)]
                tr = subprocess.run(tsan_run_cmd, env=tenv, capture_output=True, text=True)
                if tr.stdout:
                    print(f"[{tag} TSan] {tr.stdout.strip()}")
                if tr.stderr:
                    print(tr.stderr.strip(), file=sys.stderr)
                if tr.returncode != 0:
                    raise SystemExit(tr.returncode)


if __name__ == "__main__":
    main()
