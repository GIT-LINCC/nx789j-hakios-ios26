#!/usr/bin/env python3
"""
Host ASan+UBSan+LSan verification suite for NX789J Stage 1 native non-encrypting
passcode + real RFC 3394 Keychain keybag (MiniAppleKeyStoreCore.h & MiniAppleKeyStore.cpp).

Run on Linux host (e.g. xiaoxin Ubuntu-24.04):
    python3 scripts/kernel/test_keystore_passcode_host.py
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CORE_H = REPO_ROOT / "patches/xnu-12377/added/iokit/Kernel/MiniAppleKeyStoreCore.h"
DRIVER_CPP = REPO_ROOT / "patches/xnu-12377/added/iokit/Kernel/MiniAppleKeyStore.cpp"
HFS_VNOPS = REPO_ROOT / "patches/xnu-12377/added/bsd/hfs/hfs_vnops.c"
SELF_PY = Path(__file__).resolve()


def strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    return src


def run_static_checks() -> None:
    print("[1/2] Running static contract & safety redline checks...")
    forbidden_brand = "anni" + "bale"
    for p in (CORE_H, DRIVER_CPP, SELF_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p} (must be pure LF)"
        lower = raw.decode("utf-8").lower()
        assert forbidden_brand not in lower, f"Forbidden branding string found in {p}"

    core_txt = CORE_H.read_text(encoding="utf-8")
    drv_txt = DRIVER_CPP.read_text(encoding="utf-8")
    core_code = strip_c_comments(core_txt)
    drv_code = strip_c_comments(drv_txt)

    # Hard redline: NEVER return 0xe007c008 in executable code
    assert "e007c008" not in core_code.lower(), "0xe007c008 must never appear in MiniAppleKeyStoreCore.h code"
    assert "e007c008" not in drv_code.lower(), "0xe007c008 must never appear in MiniAppleKeyStore.cpp code"

    # Required error codes & selectors
    for tok in (
        "0xe00002bc",
        "0xe00002ce",
        "0xe00002e2",
        "0xe00002f0",
        "0xe3ffd00d",
        "0xe3ffd00f",
        "/private/var/hakios-keybag",
    ):
        assert tok in core_code.lower() or tok in core_txt, f"Missing required constant {tok} in Core.h"

    for tok in (
        "kAKSWrapKey",
        "kAKSUnwrapKey",
        "kAKSChangeSecretOpts",
        "kAKSSaveBag",
        "kAKSLoadBag",
        "kAKSSetSystem",
        "kAKSGetSystem",
        "kAKSSESupportInRMIsSet",
        "kAKSChangeSecretEpilogue",
        "kAKSVerifyPassword",
        "kAKSSetConfiguration",
        "kAKSGetConfiguration",
        "kAKSAssertHold",
        "kAKSAssertPromote",
        "kAKSAssertConsume",
        "passcode_reset",
        "keystore_no_legacy_hkwr",
        "xnuIsStorageWritable",
        "MNT_RDONLY",
        "out->prepare()",
        "in->prepare()",
        "out[0] = args->scalarInput[1]",
        "RW_AKS_SYSTEM_HANDLE",
        "messageClients(RW_AKS_MSG_STATUS_CHANGED)",
        "messageClients(RW_AKS_MSG_FIRST_UNLOCK)",
        "acmOldResolved",
        "hadPasscode && isAcm && !acmOldResolved",
    ):
        assert tok in drv_txt, f"Missing required contract token {tok!r} in MiniAppleKeyStore.cpp"

    # Verify CONFIG_PROTECT is still NOT enabled in hfs_vnops.c
    if HFS_VNOPS.is_file():
        hfs_txt = HFS_VNOPS.read_text(encoding="utf-8", errors="replace")
        assert "#define CONFIG_PROTECT 1" not in hfs_txt, "Filesystem encryption must remain disabled"

    print("      static checks: PASS (CR=0, zero 0xe007c008, all 23G90 selectors & safety guards verified)")


HOST_TEST_CPP = r'''
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#include "MiniAppleKeyStoreCore.h"

static int gFails = 0;
static int gPasses = 0;

#define CHECK(desc, cond) do { \
	if (cond) { \
		gPasses++; \
	} else { \
		fprintf(stderr, "FAIL [line %d]: %s\n", __LINE__, (desc)); \
		gFails++; \
	} \
} while (0)

struct HostCtx {
	char     path[512];
	uint64_t rngState;
	uint64_t uptimeNs;
	uint64_t calendarSec;
	size_t   failAllocOver; /* if >0, allocBuf fails when len > failAllocOver */
	bool     storageWritable;
	bool     failWrites;
	uint64_t allocCount;
	uint64_t freeCount;
	uint64_t writeCount;
};

static int
hostReadSlot(void *vctx, uint32_t slotIdx, uint8_t buf[RW_AKS_SLOT_SIZE])
{
	HostCtx *c = (HostCtx *)vctx;
	int fd = open(c->path, O_RDONLY);
	if (fd < 0) {
		return errno == ENOENT ? 1 : -1;
	}
	ssize_t n = pread(fd, buf, RW_AKS_SLOT_SIZE, (off_t)slotIdx * (off_t)RW_AKS_SLOT_SIZE);
	close(fd);
	return (n == (ssize_t)RW_AKS_SLOT_SIZE) ? 0 : -1;
}

static int
hostWriteSlot(void *vctx, uint32_t slotIdx, const uint8_t buf[RW_AKS_SLOT_SIZE])
{
	HostCtx *c = (HostCtx *)vctx;
	if (c->failWrites) {
		return -1;
	}
	int fd = open(c->path, O_CREAT | O_RDWR, 0600);
	if (fd < 0) {
		return -1;
	}
	ssize_t n = pwrite(fd, buf, RW_AKS_SLOT_SIZE, (off_t)slotIdx * (off_t)RW_AKS_SLOT_SIZE);
	int rc = (n == (ssize_t)RW_AKS_SLOT_SIZE && fsync(fd) == 0) ? 0 : -1;
	close(fd);
	if (rc == 0) {
		c->writeCount++;
	}
	return rc;
}

static bool
hostIsStorageWritable(void *vctx)
{
	return ((HostCtx *)vctx)->storageWritable;
}

static void
hostRandomBytes(void *vctx, uint8_t *buf, size_t len)
{
	HostCtx *c = (HostCtx *)vctx;
	for (size_t i = 0; i < len; i++) {
		/* xorshift64* deterministic PRNG for reproducible host tests */
		uint64_t x = c->rngState;
		x ^= x >> 12;
		x ^= x << 25;
		x ^= x >> 27;
		c->rngState = x;
		buf[i] = (uint8_t)((x * 2685821657736338717ULL) >> 56);
	}
}

static uint64_t
hostUptimeNs(void *vctx)
{
	return ((HostCtx *)vctx)->uptimeNs;
}

static uint64_t
hostCalendarSec(void *vctx)
{
	return ((HostCtx *)vctx)->calendarSec;
}

static void *
hostAllocBuf(void *vctx, size_t len)
{
	HostCtx *c = (HostCtx *)vctx;
	if (c->failAllocOver > 0u && len > c->failAllocOver) {
		return NULL;
	}
	void *p = malloc(len);
	if (p != NULL) {
		c->allocCount++;
	}
	return p;
}

static void
hostFreeBuf(void *vctx, void *ptr, size_t len)
{
	(void)len;
	HostCtx *c = (HostCtx *)vctx;
	if (ptr != NULL) {
		c->freeCount++;
		free(ptr);
	}
}

static RwAksPlatformOps
makeOps(HostCtx *c)
{
	RwAksPlatformOps ops = {
		.ctx               = c,
		.readSlot          = hostReadSlot,
		.writeSlot         = hostWriteSlot,
		.randomBytes       = hostRandomBytes,
		.uptimeNs          = hostUptimeNs,
		.calendarSec       = hostCalendarSec,
		.allocBuf          = hostAllocBuf,
		.freeBuf           = hostFreeBuf,
		.isStorageWritable = hostIsStorageWritable,
	};
	return ops;
}

static void
initFastEngine(RwAksEngine *eng, HostCtx *c, bool resetReq)
{
	RwAksPlatformOps ops = makeOps(c);
	rw_aks_engine_init(eng, &ops);
	/* Keep host test runtime fast while still running full Argon2id RFC 9106 engine */
	eng->cfgArgon2KiB = 64u;
	eng->cfgArgon2Passes = 2u;
	eng->cfgPbkdf2Iter = 2000u;
	eng->resetRequested = resetReq;
	bool loadChanged = false;
	rw_aks_engine_load(eng, &loadChanged);
}

static bool
derFindU32(const uint8_t *der, size_t len, const char *wantKey, uint32_t *valOut)
{
	const uint8_t *p = der, *end = der + len, *body = NULL;
	size_t bodyLen = 0;
	uint8_t tag = 0;
	if (!rw_aks_der_next(&p, end, &tag, &body, &bodyLen) || tag != 0x31u) {
		return false;
	}
	p = body;
	end = body + bodyLen;
	while (p < end) {
		const uint8_t *item = NULL, *k = NULL, *num = NULL;
		size_t ilen = 0, klen = 0, nlen = 0;
		uint8_t t1 = 0, t2 = 0;
		if (!rw_aks_der_next(&p, end, &tag, &item, &ilen) || tag != 0x30u) {
			return false;
		}
		const uint8_t *q = item;
		if (!rw_aks_der_next(&q, item + ilen, &t1, &k, &klen) || t1 != 0x0cu ||
		    !rw_aks_der_next(&q, item + ilen, &t2, &num, &nlen) || t2 != 0x02u) {
			return false;
		}
		if (klen == strlen(wantKey) && memcmp(k, wantKey, klen) == 0) {
			uint64_t v = 0;
			for (size_t i = 0; i < nlen; i++) {
				v = (v << 8) | num[i];
			}
			*valOut = (uint32_t)v;
			return true;
		}
	}
	return false;
}

int
main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: %s <temp_dir>\n", argv[0]);
		return 2;
	}

	HostCtx hctx;
	memset(&hctx, 0, sizeof(hctx));
	snprintf(hctx.path, sizeof(hctx.path), "%s/hakios-keybag", argv[1]);
	hctx.rngState = 0x9e3779b97f4a7c15ULL;
	hctx.uptimeNs = 10ULL * 1000000000ULL;
	hctx.calendarSec = 1796000000ULL;
	hctx.storageWritable = true;

	static const uint8_t kItemKey[32] = {
		0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
		0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
		0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
		0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x00,
	};
	const uint8_t none[1] = { 0 };
	uint8_t blobA[40], blobB[40], blobC[40], blobD[40], blobP[40], out[64];
	bool changed = false, first = false;

	/* --- Test 1: Crypto KATs (SHA-256, FIPS 197 C.3, RFC 3394 s4.6, RFC 7914 s11, RFC 9106 s5.3) --- */
	{
		/* 1a. SHA-256("abc") */
		{
			static const uint8_t exp[32] = {
				0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
				0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad,
			};
			uint8_t h[32]; struct RwSha256Ctx sc;
			rw_sha256_init(&sc); rw_sha256_update(&sc, "abc", 3u); rw_sha256_final(&sc, h);
			CHECK("KAT SHA-256(abc)", rw_aks_ct_eq(h, exp, 32u));
		}
		/* 1b. FIPS 197 C.3 AES-256 enc/dec */
		{
			static const uint8_t pl[16] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
			static const uint8_t ex[16] = {0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89};
			uint8_t k[32], ct[16], pt[16]; struct RwAes256Ctx ac;
			for (uint32_t i = 0; i < 32; i++) k[i] = (uint8_t)i;
			rw_aes256_init(&ac, k);
			rw_aes256_encrypt_block(&ac, pl, ct);
			CHECK("KAT FIPS 197 C.3 AES-256 encrypt", rw_aks_ct_eq(ct, ex, 16u));
			rw_aes256_decrypt_block(&ac, ex, pt);
			CHECK("KAT FIPS 197 C.3 AES-256 decrypt", rw_aks_ct_eq(pt, pl, 16u));
		}
		/* 1c. RFC 3394 s4.6 */
		{
			static const uint8_t kd[32] = {
				0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,
				0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
			};
			static const uint8_t ew[40] = {
				0x28,0xc9,0xf4,0x04,0xc4,0xb8,0x10,0xf4,0xcb,0xcc,0xb3,0x5c,0xfb,0x87,0xf8,0x26,
				0x3f,0x57,0x86,0xe2,0xd8,0x0e,0xd3,0x26,0xcb,0xc7,0xf0,0xe7,0x1a,0x99,0xf4,0x3b,
				0xfb,0x98,0x8b,0x9b,0x7a,0x02,0xdd,0x21,
			};
			uint8_t k[32], w[40], u[32];
			for (uint32_t i = 0; i < 32; i++) k[i] = (uint8_t)i;
			CHECK("KAT RFC 3394 s4.6 wrap", rw_aes256_kw_wrap(k, kd, 32u, w) == 0 && rw_aks_ct_eq(w, ew, 40u));
			CHECK("KAT RFC 3394 s4.6 unwrap", rw_aes256_kw_unwrap(k, ew, 40u, u) == 0 && rw_aks_ct_eq(u, kd, 32u));
		}
		/* 1d. RFC 7914 s11 PBKDF2 */
		{
			static const uint8_t ep[64] = {
				0x55,0xac,0x04,0x6e,0x56,0xe3,0x08,0x9f,0xec,0x16,0x91,0xc2,0x25,0x44,0xb6,0x05,
				0xf9,0x41,0x85,0x21,0x6d,0xde,0x04,0x65,0xe6,0x8b,0x9d,0x57,0xc2,0x0d,0xac,0xbc,
				0x49,0xca,0x9c,0xcc,0xf1,0x79,0xb6,0x45,0x99,0x16,0x64,0xb3,0x9d,0x77,0xef,0x31,
				0x7c,0x71,0xb8,0x45,0xb1,0xe3,0x0b,0xd5,0x09,0x11,0x20,0x41,0xd3,0xa1,0x97,0x83,
			};
			uint8_t dk[64];
			rw_pbkdf2_hmac_sha256((const uint8_t *)"passwd", 6u, (const uint8_t *)"salt", 4u, 1u, dk, 64u);
			CHECK("KAT RFC 7914 s11 PBKDF2-HMAC-SHA256", rw_aks_ct_eq(dk, ep, 64u));
		}
		/* 1e. RFC 9106 s5.3 Argon2id */
		{
			static const uint8_t ea[32] = {
				0x0d,0x64,0x0d,0xf5,0x8d,0x78,0x76,0x6c,0x08,0xc0,0x37,0xa3,0x4a,0x8b,0x53,0xc9,
				0xd0,0x1e,0xf0,0x45,0x2d,0x75,0xb6,0x5e,0xb5,0x25,0x20,0xe9,0x6b,0x01,0xe6,0x59,
			};
			void *w32 = malloc(32u * 1024u);
			uint8_t pwd[32], salt[16], sec[8], ad[12], tag[32];
			memset(pwd, 1, sizeof(pwd)); memset(salt, 2, sizeof(salt));
			memset(sec, 3, sizeof(sec)); memset(ad, 4, sizeof(ad));
			CHECK("KAT RFC 9106 s5.3 Argon2id",
			      rw_argon2id_ex(tag, 32u, w32, 32u, 3u, 4u, pwd, 32u, salt, 16u, sec, 8u, ad, 12u) &&
			      rw_aks_ct_eq(tag, ea, 32u));
			CHECK("combined rw_aks_crypto_selftest", rw_aks_crypto_selftest(w32));
			free(w32);
		}
		uint8_t wipeBuf[32];
		memset(wipeBuf, 0xa5, sizeof(wipeBuf));
		rw_aks_wipe(wipeBuf, sizeof(wipeBuf));
		CHECK("rw_aks_wipe zeros memory", rw_aks_is_all_zero(wipeBuf, sizeof(wipeBuf)));
		uint8_t a[4] = {1,2,3,4}, b[4] = {1,2,3,5};
		CHECK("rw_aks_ct_eq matches equal", rw_aks_ct_eq(a, a, 4));
		CHECK("rw_aks_ct_eq rejects diff", !rw_aks_ct_eq(a, b, 4));
	}

	/* --- Test 2: Passwordless default & protection class error-code contract --- */
	RwAksEngine eng;
	initFastEngine(&eng, &hctx, false);
	CHECK("engine initialized & cryptoGood", eng.initialized && eng.cryptoGood && !eng.damaged);
	CHECK("passwordless sls=3 ss=6",
	      rw_aks_lock_state(eng.record.hasPasscode != 0u, eng.locked, eng.damaged) == 3u &&
	      rw_aks_state_flags(eng.record.hasPasscode != 0u, eng.locked, eng.unlockedOnce, eng.damaged) == 6u);
	CHECK("passwordless assert unlocked ok", rw_aks_engine_assert_unlocked(&eng) == RW_AKS_RET_SUCCESS);

	CHECK("wrap class 6 (A) ok", rw_aks_bag_wrap(&eng, 6u, kItemKey, 32u, blobA) == RW_AKS_RET_SUCCESS);
	CHECK("wrap class 2 (B) ok", rw_aks_bag_wrap(&eng, 2u, kItemKey, 32u, blobB) == RW_AKS_RET_SUCCESS);
	CHECK("wrap class 7 (C) ok", rw_aks_bag_wrap(&eng, 7u, kItemKey, 32u, blobC) == RW_AKS_RET_SUCCESS);
	CHECK("wrap class 8 (D) ok", rw_aks_bag_wrap(&eng, 8u, kItemKey, 32u, blobD) == RW_AKS_RET_SUCCESS);
	CHECK("unwrap class 6 (A) round-trip",
	      rw_aks_bag_unwrap(&eng, 6u, blobA, 40u, out) == RW_AKS_RET_SUCCESS && memcmp(out, kItemKey, 32u) == 0);
	CHECK("unwrap class 8 (D) round-trip",
	      rw_aks_bag_unwrap(&eng, 8u, blobD, 40u, out) == RW_AKS_RET_SUCCESS && memcmp(out, kItemKey, 32u) == 0);

	/* Cross-class isolation: class 6 blob cannot unwrap under class 9 (same tier A!) */
	CHECK("cross-class 6->9 rejected with 0xe00002bc",
	      rw_aks_bag_unwrap(&eng, 9u, blobA, 40u, out) == RW_AKS_RET_ERROR);
	/* Class 12 (P) unavailable without passcode -> 0xe00002f0 */
	CHECK("class 12 wrap passwordless -> 0xe00002f0",
	      rw_aks_bag_wrap(&eng, 12u, kItemKey, 32u, blobP) == RW_AKS_RET_NOT_FOUND);
	CHECK("class 12 unwrap passwordless -> 0xe00002f0",
	      rw_aks_bag_unwrap(&eng, 12u, blobA, 40u, out) == RW_AKS_RET_NOT_FOUND);
	CHECK("unknown class 99 -> 0xe00002f0",
	      rw_aks_bag_wrap(&eng, 99u, kItemKey, 32u, out) == RW_AKS_RET_NOT_FOUND);

	/* Legacy 'HKwr' seamless compat (matching class) + wrong-class/truncated/disabled rejection */
	{
		uint8_t legacy[40];
		memcpy(legacy, "HKwr", 4u);
		legacy[4] = 6u; legacy[5] = legacy[6] = legacy[7] = 0u;
		for (size_t i = 0; i < 32u; i++) {
			legacy[8u + i] = (uint8_t)(kItemKey[i] ^ (uint8_t)(0x5au + 37u * i));
		}
		CHECK("legacy HKwr blob (matching class 6) unwraps seamlessly when unlocked",
		      rw_aks_bag_unwrap(&eng, 6u, legacy, 40u, out) == RW_AKS_RET_SUCCESS &&
		      memcmp(out, kItemKey, 32u) == 0);
		CHECK("legacy HKwr wrong class (6 blob as class 9) -> 0xe00002bc",
		      rw_aks_bag_unwrap(&eng, 9u, legacy, 40u, out) == RW_AKS_RET_ERROR);
		legacy[5] = 1u;
		CHECK("legacy HKwr non-zero reserved byte -> 0xe00002bc",
		      rw_aks_bag_unwrap(&eng, 6u, legacy, 40u, out) == RW_AKS_RET_ERROR);
		legacy[5] = 0u;
		eng.noLegacyHkwr = true;
		CHECK("legacy HKwr disabled via keystore_no_legacy_hkwr=1 -> 0xe00002bc",
		      rw_aks_bag_unwrap(&eng, 6u, legacy, 40u, out) == RW_AKS_RET_ERROR);
		eng.noLegacyHkwr = false;
		CHECK("new bagWrap always uses RFC 3394 (never emits HKwr header)",
		      memcmp(blobA, "HKwr", 4u) != 0);
		CHECK("truncated 12B non-HKwr blob -> 0xe00002bc",
		      rw_aks_bag_unwrap(&eng, 6u, blobA, 12u, out) == RW_AKS_RET_ERROR);
	}

	/* --- Test 3: Set passcode, lock (wipes A/B/P), wrong attempt, unlock --- */
	changed = first = false;
	CHECK("set passcode 123456",
	      rw_aks_change_secret_sync(&eng, none, 0u, (const uint8_t *)"123456", 6u,
	          (const uint8_t *)"OPAQUE1", 7u, &changed, &first) == RW_AKS_RET_SUCCESS && changed);
	CHECK("passcode set sls=0 ss=4",
	      rw_aks_lock_state(eng.record.hasPasscode != 0u, eng.locked, eng.damaged) == 0u &&
	      rw_aks_state_flags(eng.record.hasPasscode != 0u, eng.locked, eng.unlockedOnce, eng.damaged) == 4u);
	CHECK("plainTier zeroed in on-disk record once passcode set",
	      rw_aks_is_all_zero((const uint8_t *)eng.record.plainTier, sizeof(eng.record.plainTier)));
	CHECK("existing passwordless A/C/D blobs survive setting passcode",
	      rw_aks_bag_unwrap(&eng, 6u, blobA, 40u, out) == RW_AKS_RET_SUCCESS && memcmp(out, kItemKey, 32u) == 0 &&
	      rw_aks_bag_unwrap(&eng, 7u, blobC, 40u, out) == RW_AKS_RET_SUCCESS && memcmp(out, kItemKey, 32u) == 0);
	CHECK("class 12 (P) now wraps & unwraps",
	      rw_aks_bag_wrap(&eng, 12u, kItemKey, 32u, blobP) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng, 12u, blobP, 40u, out) == RW_AKS_RET_SUCCESS && memcmp(out, kItemKey, 32u) == 0);

	changed = false;
	rw_aks_engine_lock(&eng, &changed);
	CHECK("lock transitioned & sls=1 ss=5",
	      changed &&
	      rw_aks_lock_state(eng.record.hasPasscode != 0u, eng.locked, eng.damaged) == 1u &&
	      rw_aks_state_flags(eng.record.hasPasscode != 0u, eng.locked, eng.unlockedOnce, eng.damaged) == 5u);
	CHECK("lock wiped A/B/P RAM roots",
	      !eng.tierLoaded[RW_AKS_TIER_A] && rw_aks_is_all_zero(eng.tierRoot[RW_AKS_TIER_A], 32u) &&
	      !eng.tierLoaded[RW_AKS_TIER_B] && rw_aks_is_all_zero(eng.tierRoot[RW_AKS_TIER_B], 32u) &&
	      !eng.tierLoaded[RW_AKS_TIER_P] && rw_aks_is_all_zero(eng.tierRoot[RW_AKS_TIER_P], 32u));
	CHECK("lock assertions refused while locked (0xe00002e2)",
	      rw_aks_engine_assert_unlocked(&eng) == RW_AKS_RET_NOT_PERMITTED);
	CHECK("locked A/B/P wrap & unwrap -> 0xe00002e2",
	      rw_aks_bag_unwrap(&eng, 6u, blobA, 40u, out) == RW_AKS_RET_NOT_PERMITTED &&
	      rw_aks_bag_wrap(&eng, 6u, kItemKey, 32u, out) == RW_AKS_RET_NOT_PERMITTED &&
	      rw_aks_bag_unwrap(&eng, 2u, blobB, 40u, out) == RW_AKS_RET_NOT_PERMITTED &&
	      rw_aks_bag_unwrap(&eng, 12u, blobP, 40u, out) == RW_AKS_RET_NOT_PERMITTED);
	CHECK("locked C & D still open after first unlock",
	      rw_aks_bag_unwrap(&eng, 7u, blobC, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng, 8u, blobD, 40u, out) == RW_AKS_RET_SUCCESS);

	CHECK("wrong passcode -> 0xe00002ce, no keys, failedAttempts=1",
	      rw_aks_try_passcode_sync(&eng, (const uint8_t *)"000000", 6u, true, &changed, &first) == RW_AKS_RET_NOT_READABLE &&
	      eng.locked && !eng.tierLoaded[RW_AKS_TIER_A] && eng.record.failedAttempts == 1u);
	changed = first = false;
	CHECK("right passcode unlocks & resets failedAttempts",
	      rw_aks_try_passcode_sync(&eng, (const uint8_t *)"123456", 6u, true, &changed, &first) == RW_AKS_RET_SUCCESS &&
	      !eng.locked && changed && !first && eng.record.failedAttempts == 0u &&
	      rw_aks_bag_unwrap(&eng, 6u, blobA, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng, 12u, blobP, 40u, out) == RW_AKS_RET_SUCCESS);

	/* --- Test 4: Simulated reboot -> locked before first unlock (C shut, D open) --- */
	RwAksEngine eng2;
	initFastEngine(&eng2, &hctx, false);
	CHECK("reboot with passcode starts locked & not unlockedOnce (sls=1, ss=1)",
	      eng2.record.hasPasscode == 1u && !eng2.damaged && eng2.locked && !eng2.unlockedOnce &&
	      rw_aks_lock_state(true, eng2.locked, eng2.damaged) == 1u &&
	      rw_aks_state_flags(true, eng2.locked, eng2.unlockedOnce, eng2.damaged) == 1u);
	CHECK("before first unlock: A/B/C/P shut (0xe00002e2), D open",
	      rw_aks_bag_unwrap(&eng2, 6u, blobA, 40u, out) == RW_AKS_RET_NOT_PERMITTED &&
	      rw_aks_bag_unwrap(&eng2, 2u, blobB, 40u, out) == RW_AKS_RET_NOT_PERMITTED &&
	      rw_aks_bag_unwrap(&eng2, 7u, blobC, 40u, out) == RW_AKS_RET_NOT_PERMITTED &&
	      rw_aks_bag_unwrap(&eng2, 12u, blobP, 40u, out) == RW_AKS_RET_NOT_PERMITTED &&
	      rw_aks_bag_unwrap(&eng2, 8u, blobD, 40u, out) == RW_AKS_RET_SUCCESS && memcmp(out, kItemKey, 32u) == 0);
	changed = first = false;
	CHECK("first unlock sets first=true and opens all blobs from previous boot",
	      rw_aks_try_passcode_sync(&eng2, (const uint8_t *)"123456", 6u, true, &changed, &first) == RW_AKS_RET_SUCCESS &&
	      first && changed &&
	      rw_aks_bag_unwrap(&eng2, 6u, blobA, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng2, 7u, blobC, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng2, 12u, blobP, 40u, out) == RW_AKS_RET_SUCCESS);

	/* --- Test 5: Apple backoff schedule (1..10, never wipe) + DER multi-byte + reboot persist --- */
	rw_aks_engine_lock(&eng2, &changed);
	static const uint32_t expectedDelay[11] = { 0, 0, 0, 0, 0, 60, 300, 900, 900, 3600, 3600 };
	for (uint32_t attempt = 1u; attempt <= 10u; attempt++) {
		int32_t rc = rw_aks_try_passcode_sync(&eng2, (const uint8_t *)"wrong", 5u, true, &changed, &first);
		uint32_t sb = rw_aks_seconds_blocked(hctx.uptimeNs, eng2.blockedUntilUptimeNs);
		CHECK("wrong attempt rejected & matches Apple backoff schedule (never wipe)",
		      rc == RW_AKS_RET_NOT_READABLE && eng2.record.failedAttempts == attempt &&
		      sb == expectedDelay[attempt] && !eng2.damaged);
		if (sb > 0u) {
			/* Right passcode during delay MUST be refused (0xe00002e2) and NOT counted */
			CHECK("right passcode during backoff refused & uncounted",
			      rw_aks_try_passcode_sync(&eng2, (const uint8_t *)"123456", 6u, true, &changed, &first) == RW_AKS_RET_NOT_PERMITTED &&
			      eng2.record.failedAttempts == attempt);
			/* Verify DER multi-byte encoding for sb (60/300/900/3600) */
			uint8_t der[192];
			size_t dlen = rw_aks_der_device_state(der, sb, 5u, attempt, 1u, false);
			uint32_t decSb = 0u, decSfa = 0u, decSls = 0u;
			CHECK("DER deviceState encodes multi-byte sb/sfa/sls accurately",
			      derFindU32(der, dlen, "sb", &decSb) && decSb == sb &&
			      derFindU32(der, dlen, "sfa", &decSfa) && decSfa == attempt &&
			      derFindU32(der, dlen, "sls", &decSls) && decSls == 1u);
			/* On attempt 6, also test reboot persistence & backward clock-jump clamp */
			if (attempt == 6u) {
				hctx.calendarSec += 100u; /* 200s remaining out of 300s */
				RwAksEngine engReboot;
				initFastEngine(&engReboot, &hctx, false);
				uint32_t rsb = rw_aks_seconds_blocked(hctx.uptimeNs, engReboot.blockedUntilUptimeNs);
				CHECK("reboot preserves remaining backoff (200s)", rsb == 200u && engReboot.record.failedAttempts == 6u);
				/* Simulate clock jump backward by 10000s: must clamp to maxDelay=300s */
				hctx.calendarSec -= 10000u;
				initFastEngine(&engReboot, &hctx, false);
				uint32_t clamped = rw_aks_seconds_blocked(hctx.uptimeNs, engReboot.blockedUntilUptimeNs);
				CHECK("backward clock jump clamps remaining backoff to delayAfter(6)=300s", clamped == 300u);
				hctx.calendarSec += 9900u;
			}
			/* Advance clock past delay */
			hctx.uptimeNs += (uint64_t)(sb + 1u) * 1000000000ULL;
			hctx.calendarSec += (uint64_t)(sb + 1u);
		}
	}
	CHECK("after 10th backoff expires, right passcode still unlocks (never wiped)",
	      rw_aks_try_passcode_sync(&eng2, (const uint8_t *)"123456", 6u, true, &changed, &first) == RW_AKS_RET_SUCCESS &&
	      eng2.record.failedAttempts == 0u && !eng2.locked);

	/* --- Test 6: Change passcode, verify without unlock, remove passcode (P dies!) --- */
	CHECK("change with wrong old passcode rejected (0xe00002ce)",
	      rw_aks_change_secret_sync(&eng2, (const uint8_t *)"badold", 6u,
	          (const uint8_t *)"abcdef", 6u, NULL, 0u, &changed, &first) == RW_AKS_RET_NOT_READABLE);
	CHECK("change 123456 -> abcdef ok",
	      rw_aks_change_secret_sync(&eng2, (const uint8_t *)"123456", 6u,
	          (const uint8_t *)"abcdef", 6u, NULL, 0u, &changed, &first) == RW_AKS_RET_SUCCESS);
	CHECK("all blobs A/C/D/P survive passcode change",
	      rw_aks_bag_unwrap(&eng2, 6u, blobA, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng2, 7u, blobC, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng2, 8u, blobD, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng2, 12u, blobP, 40u, out) == RW_AKS_RET_SUCCESS);
	rw_aks_engine_lock(&eng2, &changed);
	CHECK("verify_password (doUnlock=false) succeeds without unlocking",
	      rw_aks_try_passcode_sync(&eng2, (const uint8_t *)"abcdef", 6u, false, &changed, &first) == RW_AKS_RET_SUCCESS &&
	      eng2.locked);
	CHECK("old passcode 123456 no longer works",
	      rw_aks_try_passcode_sync(&eng2, (const uint8_t *)"123456", 6u, false, &changed, &first) == RW_AKS_RET_NOT_READABLE);

	/* Remove passcode -> A/C/D survive, P permanently destroyed */
	CHECK("remove passcode ok",
	      rw_aks_change_secret_sync(&eng2, (const uint8_t *)"abcdef", 6u,
	          none, 0u, NULL, 0u, &changed, &first) == RW_AKS_RET_SUCCESS);
	CHECK("after remove: sls=3, A/C/D open, P -> 0xe00002f0",
	      rw_aks_lock_state(eng2.record.hasPasscode != 0u, eng2.locked, eng2.damaged) == 3u &&
	      rw_aks_bag_unwrap(&eng2, 6u, blobA, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng2, 7u, blobC, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng2, 8u, blobD, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng2, 12u, blobP, 40u, out) == RW_AKS_RET_NOT_FOUND);
	/* Re-set passcode -> fresh P root -> old blobP returns 0xe00002bc (errSecDecode) */
	CHECK("re-set passcode 999999 ok",
	      rw_aks_change_secret_sync(&eng2, none, 0u, (const uint8_t *)"999999", 6u,
	          NULL, 0u, &changed, &first) == RW_AKS_RET_SUCCESS);
	CHECK("old class-P blob now permanently undecodable (0xe00002bc)",
	      rw_aks_bag_unwrap(&eng2, 12u, blobP, 40u, out) == RW_AKS_RET_ERROR);
	CHECK("A/C/D still open after remove+re-set",
	      rw_aks_bag_unwrap(&eng2, 6u, blobA, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng2, 7u, blobC, 40u, out) == RW_AKS_RET_SUCCESS &&
	      rw_aks_bag_unwrap(&eng2, 8u, blobD, 40u, out) == RW_AKS_RET_SUCCESS);

	/* --- Test 7: Dual-slot torn write, double corruption fail-closed, passcode_reset=1 --- */
	{
		/* Corrupt ONLY newest slot (simulating torn power-loss write) */
		uint32_t newest = (uint32_t)eng2.newestSlot;
		uint64_t expectedPrevGen = eng2.record.generation - 1u;
		uint8_t trash[RW_AKS_SLOT_SIZE];
		memset(trash, 0x5a, sizeof(trash));
		CHECK("corrupt newest slot on disk", hostWriteSlot(&hctx, newest, trash) == 0);

		RwAksEngine engTorn;
		initFastEngine(&engTorn, &hctx, false);
		CHECK("torn write recovers cleanly from previous valid slot",
		      !engTorn.damaged && engTorn.record.generation == expectedPrevGen &&
		      engTorn.newestSlot == (int)(newest ^ 1u));

		/* Now corrupt BOTH slots -> must FAIL CLOSED without overwriting disk */
		CHECK("corrupt both slots", hostWriteSlot(&hctx, 0u, trash) == 0 && hostWriteSlot(&hctx, 1u, trash) == 0);
		RwAksEngine engDmg;
		initFastEngine(&engDmg, &hctx, false);
		CHECK("double corruption fails closed (damaged=true, sls=1, ss=1)",
		      engDmg.damaged && engDmg.locked && !engDmg.unlockedOnce &&
		      rw_aks_lock_state(engDmg.record.hasPasscode != 0u, engDmg.locked, engDmg.damaged) == 1u &&
		      rw_aks_state_flags(engDmg.record.hasPasscode != 0u, engDmg.locked, engDmg.unlockedOnce, engDmg.damaged) == 1u);
		CHECK("damaged: A/C/D/P ALL return 0xe00002e2 (never corrupt/delete!)",
		      rw_aks_bag_unwrap(&engDmg, 6u, blobA, 40u, out) == RW_AKS_RET_NOT_PERMITTED &&
		      rw_aks_bag_unwrap(&engDmg, 7u, blobC, 40u, out) == RW_AKS_RET_NOT_PERMITTED &&
		      rw_aks_bag_unwrap(&engDmg, 8u, blobD, 40u, out) == RW_AKS_RET_NOT_PERMITTED &&
		      rw_aks_bag_unwrap(&engDmg, 12u, blobP, 40u, out) == RW_AKS_RET_NOT_PERMITTED);
		CHECK("damaged: assertions refused, unlock refused uncounted, changeSecret refused",
		      rw_aks_engine_assert_unlocked(&engDmg) == RW_AKS_RET_NOT_PERMITTED &&
		      rw_aks_try_passcode_sync(&engDmg, (const uint8_t *)"999999", 6u, true, &changed, &first) == RW_AKS_RET_NOT_READABLE &&
		      engDmg.record.failedAttempts == 0u &&
		      rw_aks_change_secret_sync(&engDmg, (const uint8_t *)"999999", 6u, (const uint8_t *)"1111", 4u, NULL, 0u, &changed, &first) == RW_AKS_RET_NOT_PERMITTED);
		uint8_t checkDisk[RW_AKS_SLOT_SIZE];
		CHECK("damaged file untouched on disk",
		      hostReadSlot(&hctx, 0u, checkDisk) == 0 && checkDisk[0] == 0x5au && checkDisk[4095] == 0x5au);

		/* Escape hatch: passcode_reset=1 wipes BOTH slots and restores passwordless boot */
		RwAksEngine engReset;
		initFastEngine(&engReset, &hctx, true);
		CHECK("passcode_reset=1 recovers cleanly to passwordless sls=3 ss=6",
		      !engReset.damaged && engReset.record.hasPasscode == 0u && !engReset.locked && engReset.unlockedOnce &&
		      rw_aks_lock_state(false, engReset.locked, engReset.damaged) == 3u &&
		      rw_aks_state_flags(false, engReset.locked, engReset.unlockedOnce, engReset.damaged) == 6u);
		CHECK("passcode_reset=1 invalidates ALL old blobs -> 0xe00002bc",
		      rw_aks_bag_unwrap(&engReset, 6u, blobA, 40u, out) == RW_AKS_RET_ERROR &&
		      rw_aks_bag_unwrap(&engReset, 7u, blobC, 40u, out) == RW_AKS_RET_ERROR &&
		      rw_aks_bag_unwrap(&engReset, 8u, blobD, 40u, out) == RW_AKS_RET_ERROR);
		/* Verify BOTH slots on disk are now valid (not 0x5a) */
		uint8_t s0[RW_AKS_SLOT_SIZE], s1[RW_AKS_SLOT_SIZE];
		RwAksRecord r0, r1;
		CHECK("passcode_reset=1 overwrote both slots with valid records",
		      hostReadSlot(&hctx, 0u, s0) == 0 && hostReadSlot(&hctx, 1u, s1) == 0 &&
		      (memcpy(&r0, s0, sizeof(r0)), rw_aks_record_validate(&r0)) &&
		      (memcpy(&r1, s1, sizeof(r1)), rw_aks_record_validate(&r1)));
	}

	/* --- Test 8: OOM PBKDF2 fallback, 23G90 keybagd handle invariants, DER grace & verify parser --- */
	{
		RwAksEngine engPbk;
		initFastEngine(&engPbk, &hctx, false);
		hctx.failAllocOver = 4096u; /* force Argon2id work buffer alloc to fail */
		CHECK("OOM Argon2id gracefully falls back to zero-heap PBKDF2-HMAC-SHA256",
		      rw_aks_change_secret_sync(&engPbk, none, 0u, (const uint8_t *)"pbk123", 6u,
		          NULL, 0u, &changed, &first) == RW_AKS_RET_SUCCESS &&
		      engPbk.record.kdfAlg == RW_AKS_KDF_PBKDF2);
		rw_aks_engine_lock(&engPbk, &changed);
		CHECK("PBKDF2 bag unlocks cleanly under OOM",
		      rw_aks_try_passcode_sync(&engPbk, (const uint8_t *)"pbk123", 6u, true, &changed, &first) == RW_AKS_RET_SUCCESS &&
		      !engPbk.locked);
		hctx.failAllocOver = 0u;

		/* 23G90 keybagd two-phase temp handle & save_bag blob checks */
		uint32_t h1 = rw_aks_alloc_temp_handle(&engPbk);
		uint32_t h2 = rw_aks_alloc_temp_handle(&engPbk);
		CHECK("23G90 temp handles monotonic, non-zero, != -1",
		      h1 >= 1u && h2 > h1 && h1 != 0xffffffffu && h2 != 0xffffffffu);
		uint8_t saveBlob[64];
		rw_aks_build_save_bag_blob(&engPbk, h1, saveBlob);
		CHECK("save_bag blob magic & metadata valid",
		      memcmp(saveBlob, "RWKSBAG", 8u) == 0 &&
		      rw_aks_load32_le(saveBlob + 12u) == h1 &&
		      saveBlob[24] == 1u);

		/* DER grace period round-trip & clamping */
		uint8_t cfgDer[64];
		size_t clen = rw_aks_der_configuration(cfgDer, 900u);
		uint32_t parsedGrace = 0u;
		CHECK("DER configuration round-trips grace=900s",
		      rw_aks_parse_grace_der(cfgDer, clen, &parsedGrace) && parsedGrace == 900u);
		clen = rw_aks_der_configuration(cfgDer, 99999u);
		CHECK("DER parse_grace clamps >14400s to 14400s",
		      rw_aks_parse_grace_der(cfgDer, clen, &parsedGrace) && parsedGrace == RW_AKS_MAX_GRACE);

		/* 23G90 aks_verify_password packed buffer parser */
		uint8_t packed[32];
		memset(packed, 0, sizeof(packed));
		rw_aks_store32_le(packed, 2u);     /* count = 2 */
		rw_aks_store32_le(packed + 4u, 6u); /* len0 = 6 */
		memcpy(packed + 8u, "abcdef", 6u);
		size_t voff = 0u, vlen = 0u;
		CHECK("parse_verify_packed parses 23G90 2-item buffer",
		      rw_aks_parse_verify_packed(packed, sizeof(packed), &voff, &vlen) &&
		      voff == 8u && vlen == 6u && memcmp(packed + voff, "abcdef", 6u) == 0);
		rw_aks_store32_le(packed + 4u, 300u); /* oversized > 256 */
		CHECK("parse_verify_packed rejects oversized secret",
		      !rw_aks_parse_verify_packed(packed, sizeof(packed), &voff, &vlen));
		CHECK("parse_verify_packed rejects truncated buffer",
		      !rw_aks_parse_verify_packed(packed, 4u, &voff, &vlen));
	}

	/* --- Test 9: Coordinator polish — HKwr lock gate, atomic write-fail rollback, early RO deferral --- */
	{
		/* 9a. HKwr MUST still return 0xe00002e2 when locked (never bypasses passcode lock!) */
		RwAksEngine engPol;
		initFastEngine(&engPol, &hctx, false); /* loads pbk123 bag from Test 8 -> locked */
		uint8_t legacy6[40];
		memcpy(legacy6, "HKwr", 4u);
		legacy6[4] = 6u; legacy6[5] = legacy6[6] = legacy6[7] = 0u;
		for (size_t i = 0; i < 32u; i++) {
			legacy6[8u + i] = (uint8_t)(kItemKey[i] ^ (uint8_t)(0x5au + 37u * i));
		}
		CHECK("HKwr class 6 refused (0xe00002e2) while locked",
		      rw_aks_bag_unwrap(&engPol, 6u, legacy6, 40u, out) == RW_AKS_RET_NOT_PERMITTED);
		CHECK("unlock pbk123 then HKwr class 6 unwraps cleanly",
		      rw_aks_try_passcode_sync(&engPol, (const uint8_t *)"pbk123", 6u, true, &changed, &first) == RW_AKS_RET_SUCCESS &&
		      rw_aks_bag_unwrap(&engPol, 6u, legacy6, 40u, out) == RW_AKS_RET_SUCCESS &&
		      memcmp(out, kItemKey, 32u) == 0);

		/* 9b. Atomic rollback on writeSlot failure during change_secret (disk full / I/O error) */
		uint64_t genBefore = engPol.record.generation;
		int slotBefore = engPol.newestSlot;
		uint8_t saltBefore[32];
		memcpy(saltBefore, engPol.record.kdfSalt, 32u);
		hctx.failWrites = true;
		changed = first = false;
		CHECK("change_secret fails cleanly (0xe00002bc) when disk write fails",
		      rw_aks_change_secret_sync(&engPol, (const uint8_t *)"pbk123", 6u,
		          (const uint8_t *)"newpass", 7u, NULL, 0u, &changed, &first) == RW_AKS_RET_ERROR);
		CHECK("write-fail rollback keeps generation, slot, salt, hasPasscode & changed=false intact",
		      engPol.record.generation == genBefore && engPol.newestSlot == slotBefore &&
		      engPol.record.hasPasscode == 1u && !changed &&
		      memcmp(engPol.record.kdfSalt, saltBefore, 32u) == 0);
		/* Also test rollback on passcode removal when write fails */
		CHECK("remove_passcode fails cleanly (0xe00002bc) when disk write fails",
		      rw_aks_change_secret_sync(&engPol, (const uint8_t *)"pbk123", 6u,
		          none, 0u, NULL, 0u, &changed, &first) == RW_AKS_RET_ERROR &&
		      engPol.record.hasPasscode == 1u && engPol.tierLoaded[RW_AKS_TIER_P]);
		hctx.failWrites = false;
		/* Old passcode MUST still verify & unlock cleanly after rolled-back change! */
		rw_aks_engine_lock(&engPol, &changed);
		CHECK("old passcode pbk123 still works after write-fail rollback",
		      rw_aks_try_passcode_sync(&engPol, (const uint8_t *)"pbk123", 6u, true, &changed, &first) == RW_AKS_RET_SUCCESS);

		/* 9c. Early-boot MNT_RDONLY deferral: does NOT latch loaded=true, reloads once RW */
		RwAksEngine engRo;
		RwAksPlatformOps opsRo = makeOps(&hctx);
		uint64_t writesBefore = hctx.writeCount;
		hctx.storageWritable = false;
		rw_aks_engine_init(&engRo, &opsRo);
		engRo.cfgArgon2KiB = 64u;
		engRo.cfgArgon2Passes = 2u;
		engRo.cfgPbkdf2Iter = 2000u;
		bool loadChanged = false;
		rw_aks_engine_load(&engRo, &loadChanged);
		CHECK("early RO mount: loaded remains false, ephemeral passwordless served, zero writes",
		      !engRo.loaded && engRo.ephemeralReady && !loadChanged &&
		      hctx.writeCount == writesBefore &&
		      rw_aks_lock_state(engRo.record.hasPasscode != 0u, engRo.locked, engRo.damaged) == 3u);
		CHECK("early RO mount: change_secret refused (0xe00002e2) while not loaded",
		      rw_aks_change_secret_commit(&engRo, false, NULL, false, NULL, NULL, 0u, NULL, 0u, &changed, &first) == RW_AKS_RET_NOT_PERMITTED);
		/* Now /private/var remounts RW: next access loads real passcode bag and sets loadChanged=true */
		hctx.storageWritable = true;
		loadChanged = false;
		rw_aks_engine_load(&engRo, &loadChanged);
		CHECK("after RW mount: loads real passcode bag, latched loaded=true, sets loadChanged=true",
		      engRo.loaded && !engRo.ephemeralReady && loadChanged &&
		      engRo.record.hasPasscode == 1u && engRo.locked && !engRo.unlockedOnce &&
		      rw_aks_lock_state(true, engRo.locked, engRo.damaged) == 1u);
		CHECK("loaded bag unlocks with pbk123",
		      rw_aks_try_passcode_sync(&engRo, (const uint8_t *)"pbk123", 6u, true, &changed, &first) == RW_AKS_RET_SUCCESS);
	}

	/* Memory balance check (in addition to LSan) */
	CHECK("alloc/free balance exact (zero leaks)", hctx.allocCount == hctx.freeCount && hctx.allocCount > 0u);

	printf("HOST KEYSTORE TESTS: %d passed, %d failed (allocs=%llu frees=%llu)\n",
	       gPasses, gFails, (unsigned long long)hctx.allocCount, (unsigned long long)hctx.freeCount);
	return gFails == 0 ? 0 : 1;
}
'''


def run_host_tests() -> None:
    print("[2/2] Compiling & running ASan+UBSan+LSan host C++ verification suite...")
    compiler = shutil.which("clang++") or shutil.which("g++")
    if not compiler:
        raise RuntimeError("Neither clang++ nor g++ found in PATH")

    with tempfile.TemporaryDirectory(prefix="rw_aks_host_test_") as td:
        td_path = Path(td)
        src_cpp = td_path / "test_aks_host.cpp"
        bin_path = td_path / "test_aks_host"
        src_cpp.write_text(HOST_TEST_CPP, encoding="utf-8", newline="\n")

        cmd = [
            compiler,
            "-std=c++17",
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wshorten-64-to-32" if "clang" in Path(compiler).name else "-Wconversion",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            f"-I{CORE_H.parent}",
            str(src_cpp),
            "-o",
            str(bin_path),
        ]
        print("      compile:", " ".join(cmd))
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print(res.stdout)
            print(res.stderr, file=sys.stderr)
            raise RuntimeError(f"Host test compilation failed with exit code {res.returncode}")

        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        run = subprocess.run([str(bin_path), str(td_path)], env=env, capture_output=True, text=True)
        print("     ", run.stdout.strip())
        if run.stderr.strip():
            print(run.stderr.strip(), file=sys.stderr)
        if run.returncode != 0:
            raise RuntimeError(f"Host test binary failed with exit code {run.returncode}")


def main() -> int:
    run_static_checks()
    run_host_tests()
    print("ALL STAGE 1 KEYSTORE PASSCODE CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
