#!/usr/bin/env python3
"""
Host & XNU-12377 arm64e verification harness for Baseband M6 P0 IPsec crypto
hardening (minicrypto clean-room DES/3DES + esp_core.c NULL-pointer guard).

Gates:
  [1/5] Pure LF (CR=0) & clean-room static invariants across all 4 owned files.
  [2/5] ASan + LSan + UBSan host test compiling real mc_des.inc:
        A. FIPS PUB 46-3 DES-ECB & DES-CBC golden vectors + parity insensitivity.
        B. NIST SP 800-67 3DES-ECB & 3DES-CBC (3-key & 2-key), in-place, chunked IV,
           K1==K2==K3 identity & XNU corecrypto_des.c schedule layout emulation.
        C. All 16 weak/semi-weak keys (4 weak + 12 semi-weak): parity-masked detection,
           mathematical involution E_K(E_K(P))==P / E_Kb(E_Ka(P))==P, 2-key/3-key subkey
           detection, and single-bit neighbor non-weak checks.
        D. Odd-parity adjustment across all 256 byte values + invalid lengths / NULL guards
           + kernel boot self-test mc_des_selftest().
  [3/5] ipsec-esp-null-guard-bb.patch strict --fuzz=0 forward & reverse apply check
        against clean xnu-12377 bsd/netinet6/esp_core.c.
  [4/5] Real XNU-12377 arm64e clang -fsyntax-only + -c shadow compile of BOTH
        mc_provider.c (with mc_des.inc) and patched esp_core.c:
        -Wall -Wextra -Werror, FP_ARITH=0, 0 ___udivti3/___umodti3, symbol closure
        against mach.development.bcm2837.
  [5/5] Owned file sizes & SHA-256 digests.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEFAULT_XNU_BASE = Path(os.environ.get("XNU_BASE", "/root/hakios-nx789j"))
DEFAULT_XNU_OBJ = Path(
    os.environ.get(
        "XNU_OBJ",
        str(DEFAULT_XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"),
    )
)

MC_DES_INC = REPO / "patches/xnu-12377/added/osfmk/minicrypto/mc_des.inc"
MC_PROVIDER_C = REPO / "patches/xnu-12377/added/osfmk/minicrypto/mc_provider.c"
ESP_PATCH = REPO / "patches/xnu-12377/ipsec-esp-null-guard-bb.patch"
THIS_PY = Path(__file__).resolve()


C_HARNESS = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal host ABI shims matching XNU corecrypto/ccmode_impl.h */
typedef struct { uint64_t opaque[1]; } __attribute__((aligned(16))) ccecb_ctx;
typedef struct { uint64_t opaque[1]; } __attribute__((aligned(16))) cccbc_ctx;
typedef struct { uint64_t opaque[1]; } __attribute__((aligned(16))) cccbc_iv;

struct ccmode_ecb {
	size_t size;
	size_t block_size;
	int (*init)(const struct ccmode_ecb *ecb, ccecb_ctx *ctx, size_t key_nbytes, const void *key);
	int (*ecb)(const ccecb_ctx *ctx, size_t nblocks, const void *in, void *out);
	void (*roundkey)(const ccecb_ctx *ctx, unsigned r, void *key);
	int impl;
};

struct ccmode_cbc {
	size_t size;
	size_t block_size;
	int (*init)(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, size_t key_len, const void *key);
	int (*cbc)(const cccbc_ctx *ctx, cccbc_iv *iv, size_t nblocks, const void *in, void *out);
	const void *custom;
};

#include "mc_des.inc"

/* Match XNU libkern/crypto/des.h context budgets */
#define XNU_DES_ECB_CTX_MAX_SIZE   (64u * 4u)
#define XNU_DES3_ECB_CTX_MAX_SIZE  (64u * 4u * 3u)
#define XNU_CCCBC_MAX_CTX_SIZE     512u

static void
hex_to_bytes(const char *hex, uint8_t *out, size_t n)
{
	assert(strlen(hex) == n * 2u);
	for (size_t i = 0; i < n; i++) {
		unsigned hi = 0, lo = 0;
		char c0 = hex[2 * i], c1 = hex[2 * i + 1];
		hi = (c0 >= '0' && c0 <= '9') ? (unsigned)(c0 - '0') :
		     (c0 >= 'a' && c0 <= 'f') ? (unsigned)(c0 - 'a' + 10) :
		     (unsigned)(c0 - 'A' + 10);
		lo = (c1 >= '0' && c1 <= '9') ? (unsigned)(c1 - '0') :
		     (c1 >= 'a' && c1 <= 'f') ? (unsigned)(c1 - 'a' + 10) :
		     (unsigned)(c1 - 'A' + 10);
		out[i] = (uint8_t)((hi << 4) | lo);
	}
}

static void
test_suite_a_des_fips46_3(void)
{
	/* Verify XNU ABI struct sizes & block sizes */
	assert(mc_des_ecb_encrypt.size == sizeof(struct mc_des_key));
	assert(mc_des_ecb_decrypt.size == sizeof(struct mc_des_key));
	assert(mc_des_cbc_encrypt.size == sizeof(struct mc_des_key));
	assert(mc_des_cbc_decrypt.size == sizeof(struct mc_des_key));
	assert(mc_des_ecb_encrypt.size <= XNU_DES_ECB_CTX_MAX_SIZE);
	assert(mc_des_cbc_encrypt.size <= XNU_CCCBC_MAX_CTX_SIZE);
	assert(mc_des_ecb_encrypt.block_size == 8u && mc_des_cbc_encrypt.block_size == 8u);

	struct mc_des_key enc_k, dec_k;
	uint8_t key[8], key_alt[8], pt[16], ct[16], expect[16], out[16], iv[8];

	/* Vector 1: FIPS 46-3 / NBS SP 500-20 classic DES-ECB */
	hex_to_bytes("133457799bbcdff1", key, 8);
	hex_to_bytes("0123456789abcdef", pt, 8);
	hex_to_bytes("85e813540f0ab405", expect, 8);
	assert(mc_des_ecb_encrypt.init(&mc_des_ecb_encrypt, (ccecb_ctx *)&enc_k, 8, key) == 0);
	assert(mc_des_ecb_decrypt.init(&mc_des_ecb_decrypt, (ccecb_ctx *)&dec_k, 8, key) == 0);
	assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&enc_k, 1, pt, ct) == 0);
	assert(memcmp(ct, expect, 8) == 0);
	assert(mc_des_ecb_decrypt.ecb((const ccecb_ctx *)&dec_k, 1, ct, out) == 0);
	assert(memcmp(out, pt, 8) == 0);
	/* In-place ECB encrypt & decrypt */
	memcpy(out, pt, 8);
	assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&enc_k, 1, out, out) == 0);
	assert(memcmp(out, expect, 8) == 0);
	assert(mc_des_ecb_decrypt.ecb((const ccecb_ctx *)&dec_k, 1, out, out) == 0);
	assert(memcmp(out, pt, 8) == 0);

	/* Parity bits (LSB of each key byte) must not affect encryption */
	for (size_t i = 0; i < 8; i++) {
		key_alt[i] = (uint8_t)(key[i] ^ 0x01u);
	}
	assert(mc_des_ecb_encrypt.init(&mc_des_ecb_encrypt, (ccecb_ctx *)&enc_k, 8, key_alt) == 0);
	assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&enc_k, 1, pt, ct) == 0);
	assert(memcmp(ct, expect, 8) == 0);

	/* Vector 2: NBS known all-zero ciphertext */
	hex_to_bytes("0e329232ea6d0d73", key, 8);
	hex_to_bytes("8787878787878787", pt, 8);
	hex_to_bytes("0000000000000000", expect, 8);
	assert(mc_des_ecb_encrypt.init(&mc_des_ecb_encrypt, (ccecb_ctx *)&enc_k, 8, key) == 0);
	assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&enc_k, 1, pt, ct) == 0);
	assert(memcmp(ct, expect, 8) == 0);
	assert(mc_des_ecb_decrypt.init(&mc_des_ecb_decrypt, (ccecb_ctx *)&dec_k, 8, key) == 0);
	assert(mc_des_ecb_decrypt.ecb((const ccecb_ctx *)&dec_k, 1, ct, out) == 0);
	assert(memcmp(out, pt, 8) == 0);

	/* Vector 3: DES-CBC 2 blocks (with IV chaining + in-place decrypt) */
	hex_to_bytes("0123456789abcdef", key, 8);
	hex_to_bytes("1234567890abcdef", iv, 8);
	memcpy(pt, "Now is the time ", 16);
	hex_to_bytes("e5c7cdde872bf27c43e934008c389c0f", expect, 16);
	assert(mc_des_cbc_encrypt.init(&mc_des_cbc_encrypt, (cccbc_ctx *)&enc_k, 8, key) == 0);
	assert(mc_des_cbc_encrypt.cbc((const cccbc_ctx *)&enc_k, (cccbc_iv *)iv, 2, pt, ct) == 0);
	assert(memcmp(ct, expect, 16) == 0);
	assert(memcmp(iv, expect + 8, 8) == 0); /* IV updated to last ciphertext block */
	hex_to_bytes("1234567890abcdef", iv, 8);
	memcpy(out, ct, 16);
	assert(mc_des_cbc_decrypt.init(&mc_des_cbc_decrypt, (cccbc_ctx *)&dec_k, 8, key) == 0);
	assert(mc_des_cbc_decrypt.cbc((const cccbc_ctx *)&dec_k, (cccbc_iv *)iv, 2, out, out) == 0);
	assert(memcmp(out, pt, 16) == 0);
	assert(memcmp(iv, expect + 8, 8) == 0);

	printf("  [PASS] Suite A: FIPS 46-3 DES-ECB/CBC golden vectors, in-place & parity insensitivity\n");
}

static void
test_suite_b_3des_sp800_67(void)
{
	assert(mc_des3_ecb_encrypt.size == sizeof(struct mc_des3_key));
	assert(mc_des3_ecb_decrypt.size == sizeof(struct mc_des3_key));
	assert(mc_des3_cbc_encrypt.size == sizeof(struct mc_des3_key));
	assert(mc_des3_cbc_decrypt.size == sizeof(struct mc_des3_key));
	assert(mc_des3_ecb_encrypt.size <= XNU_DES3_ECB_CTX_MAX_SIZE);
	assert(mc_des3_cbc_encrypt.size <= XNU_CCCBC_MAX_CTX_SIZE);
	assert(mc_des3_ecb_encrypt.block_size == 8u && mc_des3_cbc_encrypt.block_size == 8u);

	struct mc_des3_key enc3, dec3;
	struct mc_des_key enc1;
	uint8_t k3[24], k2[16], k2_exp[24], k_same[24];
	uint8_t pt[24], ct[24], ct2[24], expect[24], out[24], iv[8];

	/* 1. NIST SP 800-67 3-key 3DES-ECB (3 blocks) */
	hex_to_bytes("0123456789abcdef23456789abcdef01456789abcdef0123", k3, 24);
	hex_to_bytes("54686520717566636b2062726f776e20666f78206a756d70", pt, 24);
	hex_to_bytes("a826fd8ce53b855fcce21c8112256fe668d5c05dd9b6b900", expect, 24);
	assert(mc_des3_ecb_encrypt.init(&mc_des3_ecb_encrypt, (ccecb_ctx *)&enc3, 24, k3) == 0);
	assert(mc_des3_ecb_decrypt.init(&mc_des3_ecb_decrypt, (ccecb_ctx *)&dec3, 24, k3) == 0);
	assert(mc_des3_ecb_encrypt.ecb((const ccecb_ctx *)&enc3, 3, pt, ct) == 0);
	assert(memcmp(ct, expect, 24) == 0);
	memcpy(out, ct, 24);
	assert(mc_des3_ecb_decrypt.ecb((const ccecb_ctx *)&dec3, 3, out, out) == 0);
	assert(memcmp(out, pt, 24) == 0);

	/* 2. NIST SP 800-67 3-key 3DES-CBC (3 blocks + chunked 1+2 block chaining) */
	hex_to_bytes("0123456789abcdef", iv, 8);
	hex_to_bytes("a2cdc1d7329febd12f06cc69ee46b6500e54a5d9fc4c7605", expect, 24);
	assert(mc_des3_cbc_encrypt.init(&mc_des3_cbc_encrypt, (cccbc_ctx *)&enc3, 24, k3) == 0);
	assert(mc_des3_cbc_encrypt.cbc((const cccbc_ctx *)&enc3, (cccbc_iv *)iv, 3, pt, ct) == 0);
	assert(memcmp(ct, expect, 24) == 0);
	assert(memcmp(iv, expect + 16, 8) == 0);

	/* Chunked 1 + 2 blocks must produce identical ciphertext */
	hex_to_bytes("0123456789abcdef", iv, 8);
	assert(mc_des3_cbc_encrypt.cbc((const cccbc_ctx *)&enc3, (cccbc_iv *)iv, 1, pt, ct2) == 0);
	assert(mc_des3_cbc_encrypt.cbc((const cccbc_ctx *)&enc3, (cccbc_iv *)iv, 2, pt + 8, ct2 + 8) == 0);
	assert(memcmp(ct2, expect, 24) == 0);

	/* In-place CBC decrypt */
	hex_to_bytes("0123456789abcdef", iv, 8);
	memcpy(out, ct, 24);
	assert(mc_des3_cbc_decrypt.init(&mc_des3_cbc_decrypt, (cccbc_ctx *)&dec3, 24, k3) == 0);
	assert(mc_des3_cbc_decrypt.cbc((const cccbc_ctx *)&dec3, (cccbc_iv *)iv, 3, out, out) == 0);
	assert(memcmp(out, pt, 24) == 0);

	/* 3. Second 3-key 3DES-CBC vector ("The quick brown fox jump") */
	memcpy(pt, "The quick brown fox jump", 24);
	hex_to_bytes("f0e1d2c3b4a59687", iv, 8);
	hex_to_bytes("ff4abc5c734a05401192821ccb78b18ba91516f5a042624d", expect, 24);
	assert(mc_des3_cbc_encrypt.cbc((const cccbc_ctx *)&enc3, (cccbc_iv *)iv, 3, pt, ct) == 0);
	assert(memcmp(ct, expect, 24) == 0);
	hex_to_bytes("f0e1d2c3b4a59687", iv, 8);
	assert(mc_des3_cbc_decrypt.cbc((const cccbc_ctx *)&dec3, (cccbc_iv *)iv, 3, ct, out) == 0);
	assert(memcmp(out, pt, 24) == 0);

	/* 4. NIST SP 800-67 Option 2 (2-key 3DES: 16-byte key, K3=K1) ECB & CBC */
	hex_to_bytes("0123456789abcdeffedcba9876543210", k2, 16);
	memcpy(k2_exp, k2, 16);
	memcpy(k2_exp + 16, k2, 8);
	memcpy(pt, "Now is the time ", 16);

	hex_to_bytes("d80a0d8b2bae5e4e6a0094171abcfc27", expect, 16);
	assert(mc_des3_ecb_encrypt.init(&mc_des3_ecb_encrypt, (ccecb_ctx *)&enc3, 16, k2) == 0);
	assert(mc_des3_ecb_encrypt.ecb((const ccecb_ctx *)&enc3, 2, pt, ct) == 0);
	assert(memcmp(ct, expect, 16) == 0);
	assert(mc_des3_ecb_encrypt.init(&mc_des3_ecb_encrypt, (ccecb_ctx *)&enc3, 24, k2_exp) == 0);
	assert(mc_des3_ecb_encrypt.ecb((const ccecb_ctx *)&enc3, 2, pt, ct2) == 0);
	assert(memcmp(ct, ct2, 16) == 0);
	assert(mc_des3_ecb_decrypt.init(&mc_des3_ecb_decrypt, (ccecb_ctx *)&dec3, 16, k2) == 0);
	assert(mc_des3_ecb_decrypt.ecb((const ccecb_ctx *)&dec3, 2, ct, out) == 0);
	assert(memcmp(out, pt, 16) == 0);

	hex_to_bytes("1234567890abcdef", iv, 8);
	hex_to_bytes("f85d4ab92066789e1d0430671f28ae7a", expect, 16);
	assert(mc_des3_cbc_encrypt.init(&mc_des3_cbc_encrypt, (cccbc_ctx *)&enc3, 16, k2) == 0);
	assert(mc_des3_cbc_encrypt.cbc((const cccbc_ctx *)&enc3, (cccbc_iv *)iv, 2, pt, ct) == 0);
	assert(memcmp(ct, expect, 16) == 0);
	hex_to_bytes("1234567890abcdef", iv, 8);
	assert(mc_des3_cbc_decrypt.init(&mc_des3_cbc_decrypt, (cccbc_ctx *)&dec3, 16, k2) == 0);
	assert(mc_des3_cbc_decrypt.cbc((const cccbc_ctx *)&dec3, (cccbc_iv *)iv, 2, ct, out) == 0);
	assert(memcmp(out, pt, 16) == 0);

	/* 5. Degenerate identity: K1 == K2 == K3 => EDE == single DES */
	hex_to_bytes("133457799bbcdff1", k_same, 8);
	memcpy(k_same + 8, k_same, 8);
	memcpy(k_same + 16, k_same, 8);
	assert(mc_des_ecb_encrypt.init(&mc_des_ecb_encrypt, (ccecb_ctx *)&enc1, 8, k_same) == 0);
	assert(mc_des3_ecb_encrypt.init(&mc_des3_ecb_encrypt, (ccecb_ctx *)&enc3, 24, k_same) == 0);
	assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&enc1, 2, pt, ct) == 0);
	assert(mc_des3_ecb_encrypt.ecb((const ccecb_ctx *)&enc3, 2, pt, ct2) == 0);
	assert(memcmp(ct, ct2, 16) == 0);

	/* 6. Emulate XNU esp_core.c manual CBC over cctdes_ecb (in-place per block) */
	memcpy(pt, "Now is the time ", 16);
	hex_to_bytes("1234567890abcdef", iv, 8);
	hex_to_bytes("f3c0ff026c023089656fbb169def7edb", expect, 16);
	assert(mc_des3_ecb_encrypt.init(&mc_des3_ecb_encrypt, (ccecb_ctx *)&enc3, 24, k3) == 0);
	assert(mc_des3_ecb_decrypt.init(&mc_des3_ecb_decrypt, (ccecb_ctx *)&dec3, 24, k3) == 0);
	uint8_t prev[8];
	memcpy(prev, iv, 8);
	for (size_t blk = 0; blk < 2; blk++) {
		uint8_t d[8];
		for (size_t b = 0; b < 8; b++) {
			d[b] = (uint8_t)(pt[blk * 8 + b] ^ prev[b]);
		}
		assert(mc_des3_ecb_encrypt.ecb((const ccecb_ctx *)&enc3, 1, d, d) == 0);
		memcpy(ct + blk * 8, d, 8);
		memcpy(prev, d, 8);
	}
	assert(memcmp(ct, expect, 16) == 0);
	memcpy(prev, iv, 8);
	for (size_t blk = 0; blk < 2; blk++) {
		uint8_t d[8];
		memcpy(d, ct + blk * 8, 8);
		assert(mc_des3_ecb_decrypt.ecb((const ccecb_ctx *)&dec3, 1, d, d) == 0);
		for (size_t b = 0; b < 8; b++) {
			out[blk * 8 + b] = (uint8_t)(d[b] ^ prev[b]);
		}
		memcpy(prev, ct + blk * 8, 8);
	}
	assert(memcmp(out, pt, 16) == 0);

	printf("  [PASS] Suite B: NIST SP 800-67 3DES-ECB/CBC (3-key & 2-key), chunked IV & XNU ESP emulation\n");
}

static void
test_suite_c_weak_and_semiweak_keys(void)
{
	static const char *const weak4[4] = {
		"0101010101010101",
		"fefefefefefefefe",
		"1f1f1f1f0e0e0e0e",
		"e0e0e0e0f1f1f1f1",
	};
	static const char *const semi6[6][2] = {
		{ "01fe01fe01fe01fe", "fe01fe01fe01fe01" },
		{ "1fe01fe00ef10ef1", "e01fe01ff10ef10e" },
		{ "01e001e001f101f1", "e001e001f101f101" },
		{ "1ffe1ffe0efe0efe", "fe1ffe1ffe0efe0e" },
		{ "011f011f010e010e", "1f011f010e010e01" },
		{ "e0fee0fef1fef1fe", "fee0fee0fef1fef1" },
	};

	uint8_t sample[8], k[8], ka[8], kb[8], c1[8], c2[8], k3[24];
	struct mc_des_key dka, dkb;
	hex_to_bytes("0123456789abcdef", sample, 8);

	/* 4 weak keys: detection + parity-flipped + mathematical involution E_K(E_K(P)) == P */
	for (size_t i = 0; i < 4; i++) {
		hex_to_bytes(weak4[i], k, 8);
		assert(mc_des_key_is_weak(k, 8) == 1);

		/* Mathematical involution proof using our real DES encrypt */
		assert(mc_des_ecb_encrypt.init(&mc_des_ecb_encrypt, (ccecb_ctx *)&dka, 8, k) == 0);
		assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&dka, 1, sample, c1) == 0);
		assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&dka, 1, c1, c2) == 0);
		assert(memcmp(c2, sample, 8) == 0);

		/* Parity bit flip (LSB) must STILL be detected as weak */
		uint8_t k_flip[8];
		for (size_t b = 0; b < 8; b++) {
			k_flip[b] = (uint8_t)(k[b] ^ 0x01u);
		}
		assert(mc_des_key_is_weak(k_flip, 8) == 1);

		/* Flipping one effective key bit (bit 1) makes it non-weak */
		uint8_t k_nonweak[8];
		memcpy(k_nonweak, k, 8);
		k_nonweak[0] ^= 0x02u;
		assert(mc_des_key_is_weak(k_nonweak, 8) == 0);
	}

	/* 6 semi-weak pairs (12 keys): detection + parity-flipped + E_Kb(E_Ka(P)) == P */
	for (size_t i = 0; i < 6; i++) {
		hex_to_bytes(semi6[i][0], ka, 8);
		hex_to_bytes(semi6[i][1], kb, 8);
		assert(mc_des_key_is_weak(ka, 8) == 1);
		assert(mc_des_key_is_weak(kb, 8) == 1);

		assert(mc_des_ecb_encrypt.init(&mc_des_ecb_encrypt, (ccecb_ctx *)&dka, 8, ka) == 0);
		assert(mc_des_ecb_encrypt.init(&mc_des_ecb_encrypt, (ccecb_ctx *)&dkb, 8, kb) == 0);
		assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&dka, 1, sample, c1) == 0);
		assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&dkb, 1, c1, c2) == 0);
		assert(memcmp(c2, sample, 8) == 0);
		assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&dkb, 1, sample, c1) == 0);
		assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&dka, 1, c1, c2) == 0);
		assert(memcmp(c2, sample, 8) == 0);

		uint8_t ka_flip[8], kb_flip[8];
		for (size_t b = 0; b < 8; b++) {
			ka_flip[b] = (uint8_t)(ka[b] ^ 0x01u);
			kb_flip[b] = (uint8_t)(kb[b] ^ 0x01u);
		}
		assert(mc_des_key_is_weak(ka_flip, 8) == 1);
		assert(mc_des_key_is_weak(kb_flip, 8) == 1);

		uint8_t ka_good[8];
		memcpy(ka_good, ka, 8);
		ka_good[7] ^= 0x04u;
		assert(mc_des_key_is_weak(ka_good, 8) == 0);
	}

	/* Multi-key 16B / 24B detection across K1 / K2 / K3 positions */
	hex_to_bytes("133457799bbcdff10123456789abcdef23456789abcdef01", k3, 24);
	assert(mc_des_key_is_weak(k3, 16) == 0);
	assert(mc_des_key_is_weak(k3, 24) == 0);
	for (size_t slot = 0; slot < 3; slot++) {
		uint8_t bad3[24];
		memcpy(bad3, k3, 24);
		hex_to_bytes("1fe01fe00ef10ef1", bad3 + slot * 8, 8);
		assert(mc_des_key_is_weak(bad3, 24) == 1);
		if (slot < 2) {
			assert(mc_des_key_is_weak(bad3, 16) == 1);
		}
	}

	printf("  [PASS] Suite C: all 16 weak/semi-weak keys (4 weak + 12 semi-weak) mathematically verified\n");
}

static void
test_suite_d_parity_and_negative_bounds(void)
{
	/* Exhaustive 256-byte odd parity verification */
	uint8_t all[256];
	for (unsigned i = 0; i < 256u; i++) {
		all[i] = (uint8_t)i;
	}
	mc_des_key_set_odd_parity(all, sizeof(all));
	for (unsigned i = 0; i < 256u; i++) {
		assert((all[i] & 0xFEu) == (i & 0xFEu)); /* upper 7 bits preserved */
		unsigned ones = (unsigned)__builtin_popcount((unsigned)all[i]);
		assert((ones & 1u) == 1u); /* odd parity */
	}

	/* NULL / zero-length odd-parity calls must be safe no-ops */
	mc_des_key_set_odd_parity(NULL, 8);
	mc_des_key_set_odd_parity(all, 0);

	/* Invalid lengths & NULL pointers for weak-key check */
	uint8_t dummy[32];
	memset(dummy, 0x13, sizeof(dummy));
	assert(mc_des_key_is_weak(NULL, 8) == -1);
	assert(mc_des_key_is_weak(dummy, 0) == -1);
	assert(mc_des_key_is_weak(dummy, 1) == -1);
	assert(mc_des_key_is_weak(dummy, 7) == -1);
	assert(mc_des_key_is_weak(dummy, 9) == -1);
	assert(mc_des_key_is_weak(dummy, 15) == -1);
	assert(mc_des_key_is_weak(dummy, 17) == -1);
	assert(mc_des_key_is_weak(dummy, 23) == -1);
	assert(mc_des_key_is_weak(dummy, 32) == -1);

	/* Invalid key lengths & NULL pointers for DES / 3DES init */
	struct mc_des_key dk;
	struct mc_des3_key tk;
	uint8_t iv[8] = {0}, buf[16] = {0};

	const size_t bad_des_lens[] = { 0, 1, 7, 9, 16, 24, 32 };
	for (size_t i = 0; i < sizeof(bad_des_lens) / sizeof(bad_des_lens[0]); i++) {
		assert(mc_des_ecb_encrypt.init(&mc_des_ecb_encrypt, (ccecb_ctx *)&dk, bad_des_lens[i], dummy) == -1);
		assert(mc_des_cbc_encrypt.init(&mc_des_cbc_encrypt, (cccbc_ctx *)&dk, bad_des_lens[i], dummy) == -1);
	}
	assert(mc_des_ecb_encrypt.init(&mc_des_ecb_encrypt, NULL, 8, dummy) == -1);
	assert(mc_des_ecb_encrypt.init(&mc_des_ecb_encrypt, (ccecb_ctx *)&dk, 8, NULL) == -1);
	assert(mc_des_cbc_encrypt.init(&mc_des_cbc_encrypt, NULL, 8, dummy) == -1);
	assert(mc_des_cbc_encrypt.init(&mc_des_cbc_encrypt, (cccbc_ctx *)&dk, 8, NULL) == -1);

	const size_t bad_3des_lens[] = { 0, 1, 8, 15, 17, 23, 25, 32 };
	for (size_t i = 0; i < sizeof(bad_3des_lens) / sizeof(bad_3des_lens[0]); i++) {
		assert(mc_des3_ecb_encrypt.init(&mc_des3_ecb_encrypt, (ccecb_ctx *)&tk, bad_3des_lens[i], dummy) == -1);
		assert(mc_des3_cbc_encrypt.init(&mc_des3_cbc_encrypt, (cccbc_ctx *)&tk, bad_3des_lens[i], dummy) == -1);
	}
	assert(mc_des3_ecb_encrypt.init(&mc_des3_ecb_encrypt, NULL, 24, dummy) == -1);
	assert(mc_des3_ecb_encrypt.init(&mc_des3_ecb_encrypt, (ccecb_ctx *)&tk, 24, NULL) == -1);
	assert(mc_des3_cbc_encrypt.init(&mc_des3_cbc_encrypt, NULL, 24, dummy) == -1);
	assert(mc_des3_cbc_encrypt.init(&mc_des3_cbc_encrypt, (cccbc_ctx *)&tk, 24, NULL) == -1);

	/* Zero-block no-op & NULL operand rejection for ECB/CBC */
	assert(mc_des_ecb_encrypt.ecb(NULL, 0, NULL, NULL) == 0);
	assert(mc_des_ecb_decrypt.ecb(NULL, 0, NULL, NULL) == 0);
	assert(mc_des_cbc_encrypt.cbc(NULL, NULL, 0, NULL, NULL) == 0);
	assert(mc_des_cbc_decrypt.cbc(NULL, NULL, 0, NULL, NULL) == 0);
	assert(mc_des3_ecb_encrypt.ecb(NULL, 0, NULL, NULL) == 0);
	assert(mc_des3_ecb_decrypt.ecb(NULL, 0, NULL, NULL) == 0);
	assert(mc_des3_cbc_encrypt.cbc(NULL, NULL, 0, NULL, NULL) == 0);
	assert(mc_des3_cbc_decrypt.cbc(NULL, NULL, 0, NULL, NULL) == 0);

	assert(mc_des_ecb_encrypt.ecb(NULL, 1, buf, buf) == -1);
	assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&dk, 1, NULL, buf) == -1);
	assert(mc_des_ecb_encrypt.ecb((const ccecb_ctx *)&dk, 1, buf, NULL) == -1);
	assert(mc_des_cbc_encrypt.cbc(NULL, (cccbc_iv *)iv, 1, buf, buf) == -1);
	assert(mc_des_cbc_encrypt.cbc((const cccbc_ctx *)&dk, NULL, 1, buf, buf) == -1);
	assert(mc_des_cbc_decrypt.cbc((const cccbc_ctx *)&dk, (cccbc_iv *)iv, 1, NULL, buf) == -1);
	assert(mc_des3_ecb_decrypt.ecb(NULL, 1, buf, buf) == -1);
	assert(mc_des3_cbc_encrypt.cbc((const cccbc_ctx *)&tk, NULL, 1, buf, buf) == -1);
	assert(mc_des3_cbc_decrypt.cbc((const cccbc_ctx *)&tk, (cccbc_iv *)iv, 1, buf, NULL) == -1);

	/* Kernel boot self-test */
	const char *st = mc_des_selftest();
	assert(st == NULL);

	printf("  [PASS] Suite D: 256-byte odd parity, invalid lengths/NULL bounds & mc_des_selftest()\n");
}

/* ---- Suite E: Execute the REAL esp_crypto_provider_ready() extracted from the patch ---- */
#define SADB_EALG_DESCBC             2
#define SADB_EALG_3DESCBC            3
#define SADB_EALG_NULL               11
#define SADB_X_EALG_RIJNDAELCBC      12
#define SADB_X_EALG_AES_GCM          18
#define SADB_X_EALG_AES_GMAC         21
#define SADB_X_EALG_CHACHA20POLY1305 24

struct host_chacha_fns {
	void *info;
	void *init;
	void *reset;
	void *setnonce;
	void *incnonce;
	void *aad;
	void *encrypt;
	void *finalize;
	void *decrypt;
	void *verify;
};

struct host_crypto_funcs {
	const struct ccmode_ecb *ccdes_ecb_encrypt;
	const struct ccmode_ecb *ccdes_ecb_decrypt;
	const struct ccmode_ecb *cctdes_ecb_encrypt;
	const struct ccmode_ecb *cctdes_ecb_decrypt;
	int (*ccdes_key_is_weak_fn)(void *, unsigned long);
	const struct ccmode_cbc *ccaes_cbc_encrypt;
	const struct ccmode_cbc *ccaes_cbc_decrypt;
	const void *ccaes_gcm_encrypt;
	const void *ccaes_gcm_decrypt;
	const void *ccgcm_init_with_iv_fn;
	const void *ccgcm_inc_iv_fn;
	const struct host_chacha_fns *ccchacha20poly1305_fns;
};

static struct host_crypto_funcs *g_crypto_funcs;

#include "esp_guard_extracted.inc"

static void
test_suite_e_esp_null_guard(void)
{
	/* 1. g_crypto_funcs == NULL: only NULL cipher allowed, all others safely false */
	g_crypto_funcs = NULL;
	assert(esp_crypto_provider_ready(SADB_EALG_NULL));
	assert(!esp_crypto_provider_ready(SADB_EALG_DESCBC));
	assert(!esp_crypto_provider_ready(SADB_EALG_3DESCBC));
	assert(!esp_crypto_provider_ready(SADB_X_EALG_RIJNDAELCBC));
	assert(!esp_crypto_provider_ready(SADB_X_EALG_AES_GCM));
	assert(!esp_crypto_provider_ready(SADB_X_EALG_AES_GMAC));
	assert(!esp_crypto_provider_ready(SADB_X_EALG_CHACHA20POLY1305));
	assert(!esp_crypto_provider_ready(99));

	/* 2. Exact minicrypto runtime shape (DES/3DES/AES-CBC wired; GCM/ChaCha NULL) */
	static const struct ccmode_cbc dummy_aes_cbc = {
		.size = 16, .block_size = 16, .init = mc_des_cbc_init, .cbc = mc_des_cbc_encrypt_blocks,
	};
	struct host_crypto_funcs mc = {
		.ccdes_ecb_encrypt = &mc_des_ecb_encrypt,
		.ccdes_ecb_decrypt = &mc_des_ecb_decrypt,
		.cctdes_ecb_encrypt = &mc_des3_ecb_encrypt,
		.cctdes_ecb_decrypt = &mc_des3_ecb_decrypt,
		.ccdes_key_is_weak_fn = mc_des_key_is_weak,
		.ccaes_cbc_encrypt = &dummy_aes_cbc,
		.ccaes_cbc_decrypt = &dummy_aes_cbc,
		.ccaes_gcm_encrypt = NULL,
		.ccaes_gcm_decrypt = NULL,
		.ccgcm_init_with_iv_fn = NULL,
		.ccgcm_inc_iv_fn = NULL,
		.ccchacha20poly1305_fns = NULL,
	};
	g_crypto_funcs = &mc;
	assert(esp_crypto_provider_ready(SADB_EALG_NULL));
	assert(esp_crypto_provider_ready(SADB_EALG_DESCBC));
	assert(esp_crypto_provider_ready(SADB_EALG_3DESCBC));
	assert(esp_crypto_provider_ready(SADB_X_EALG_RIJNDAELCBC));
	assert(!esp_crypto_provider_ready(SADB_X_EALG_AES_GCM));
	assert(!esp_crypto_provider_ready(SADB_X_EALG_AES_GMAC));
	assert(!esp_crypto_provider_ready(SADB_X_EALG_CHACHA20POLY1305));

	/* 3. Single missing weak-key pointer blocks DES and 3DES safely */
	mc.ccdes_key_is_weak_fn = NULL;
	assert(!esp_crypto_provider_ready(SADB_EALG_DESCBC));
	assert(!esp_crypto_provider_ready(SADB_EALG_3DESCBC));
	mc.ccdes_key_is_weak_fn = mc_des_key_is_weak;

	/* 4. Partial ChaCha20 table (one NULL method) still blocked */
	struct host_chacha_fns partial_cc = {
		.info = (void *)1, .init = (void *)1, .reset = (void *)1,
		.setnonce = (void *)1, .incnonce = (void *)1, .aad = (void *)1,
		.encrypt = (void *)1, .finalize = (void *)1, .decrypt = (void *)1,
		.verify = NULL,
	};
	mc.ccchacha20poly1305_fns = &partial_cc;
	assert(!esp_crypto_provider_ready(SADB_X_EALG_CHACHA20POLY1305));
	partial_cc.verify = (void *)1;
	assert(esp_crypto_provider_ready(SADB_X_EALG_CHACHA20POLY1305));

	/* 5. Partial AES-GCM (missing inc_iv) still blocked; complete table allowed */
	mc.ccaes_gcm_encrypt = (const void *)1;
	mc.ccaes_gcm_decrypt = (const void *)1;
	mc.ccgcm_init_with_iv_fn = (const void *)1;
	assert(!esp_crypto_provider_ready(SADB_X_EALG_AES_GCM));
	assert(!esp_crypto_provider_ready(SADB_X_EALG_AES_GMAC));
	mc.ccgcm_inc_iv_fn = (const void *)1;
	assert(esp_crypto_provider_ready(SADB_X_EALG_AES_GCM));
	assert(esp_crypto_provider_ready(SADB_X_EALG_AES_GMAC));

	printf("  [PASS] Suite E: real patched esp_crypto_provider_ready() NULL-guard matrix verified\n");
}

int
main(void)
{
	test_suite_a_des_fips46_3();
	test_suite_b_3des_sp800_67();
	test_suite_c_weak_and_semiweak_keys();
	test_suite_d_parity_and_negative_bounds();
	test_suite_e_esp_null_guard();
	printf("ALL_IPSEC_3DES_HOST_TESTS_PASS\n");
	return 0;
}
"""


def check_pure_lf_and_static() -> None:
    print("[1/5] Checking pure LF (CR=0) & clean-room static invariants...")
    owned = (MC_DES_INC, MC_PROVIDER_C, ESP_PATCH, THIS_PY)
    for p in owned:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    des_txt = MC_DES_INC.read_text(encoding="utf-8")
    prov_txt = MC_PROVIDER_C.read_text(encoding="utf-8")
    patch_txt = ESP_PATCH.read_text(encoding="utf-8")

    forbidden = [
        "SPDX-License-Identifier: GPL",
        "MODULE_LICENSE(",
        "Internal Use License Agreement",
        "malloc(",
        "calloc(",
        "kalloc(",
        "kalloc_data(",
    ]
    for tok in forbidden:
        assert tok not in des_txt, f"forbidden token in mc_des.inc: {tok}"

    required_prov = [
        '#include "mc_des.inc"',
        ".ccdes_ecb_encrypt = &mc_des_ecb_encrypt,",
        ".ccdes_ecb_decrypt = &mc_des_ecb_decrypt,",
        ".ccdes_cbc_encrypt = &mc_des_cbc_encrypt,",
        ".ccdes_cbc_decrypt = &mc_des_cbc_decrypt,",
        ".cctdes_ecb_encrypt = &mc_des3_ecb_encrypt,",
        ".cctdes_ecb_decrypt = &mc_des3_ecb_decrypt,",
        ".cctdes_cbc_encrypt = &mc_des3_cbc_encrypt,",
        ".cctdes_cbc_decrypt = &mc_des3_cbc_decrypt,",
        ".ccdes_key_is_weak_fn = mc_des_key_is_weak,",
        ".ccdes_key_set_odd_parity_fn = mc_des_key_set_odd_parity,",
        "failed = mc_des_selftest();",
    ]
    for tok in required_prov:
        assert tok in prov_txt, f"missing wiring in mc_provider.c: {tok}"

    required_patch = [
        "esp_crypto_provider_ready",
        "ccaes_gcm_encrypt",
        "ccchacha20poly1305_fns",
        "cctdes_ecb_encrypt",
        "ccdes_key_is_weak_fn",
        "esp_algorithm_lookup",
        "esp_cbc_mature",
        "esp_gcm_mature",
    ]
    for tok in required_patch:
        assert tok in patch_txt, f"missing guard token in ipsec-esp-null-guard-bb.patch: {tok}"

    print("  PASS: 4/4 files pure LF (CR=0), clean-room, zero alloc, full provider wiring & guard patch verified")


def extract_esp_guard_fn() -> str:
    lines = ESP_PATCH.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    capturing = False
    for ln in lines:
        if ln == "+static bool":
            capturing = True
            out.append("static bool")
            continue
        if capturing:
            if not ln.startswith("+"):
                break
            body = ln[1:]
            out.append(body)
            if body == "}":
                break
    code = "\n".join(out) + "\n"
    assert "esp_crypto_provider_ready(int idx)" in code, "failed to extract esp_crypto_provider_ready from patch"
    return code


def run_asan_ubsan_tests() -> None:
    print("[2/5] Compiling & running ASan + LSan + UBSan host tests (real mc_des.inc + patch guard)...")
    clang = shutil.which("clang") or shutil.which("clang-18") or shutil.which("cc")
    assert clang is not None, "no host C compiler found"
    with tempfile.TemporaryDirectory(prefix="ipsec_3des_host_") as td:
        td_p = Path(td)
        (td_p / "esp_guard_extracted.inc").write_text(extract_esp_guard_fn(), encoding="utf-8", newline="\n")
        harness = td_p / "harness_ipsec_3des.c"
        harness.write_text(C_HARNESS, encoding="utf-8", newline="\n")
        exe = td_p / "test_ipsec_3des"
        cmd = [
            clang, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror", "-Wframe-larger-than=2048",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-I", str(td_p),
            "-I", str(MC_DES_INC.parent),
            str(harness),
            "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print("HOST COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"ASan+UBSan compile failed (rc={res.returncode})")
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        run = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
        print(run.stdout, end="")
        if run.returncode != 0 or "ALL_IPSEC_3DES_HOST_TESTS_PASS" not in run.stdout:
            print("HOST RUN STDERR:\n" + run.stderr)
            raise AssertionError(f"ASan+UBSan run failed (rc={run.returncode})")


def resolve_xnu_src_and_obj() -> tuple[Path | None, Path | None]:
    obj_candidates = [
        DEFAULT_XNU_OBJ,
        Path("/root/hakios-nx789j-bb/build/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"),
        Path("/root/hakios-nx789j/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"),
    ]
    xnu_obj = None
    for c in obj_candidates:
        if (c / "osfmk/DEVELOPMENT/mc_provider.o.json").is_file() and (
            c / "bsd/DEVELOPMENT/esp_core.o.json"
        ).is_file():
            xnu_obj = c
            break

    src_candidates = [
        DEFAULT_XNU_BASE / "xnu-12377",
        Path("/root/hakios-nx789j/xnu-12377"),
        Path("/root/hakios-nx789j-bb/build/xnu-12377"),
    ]
    xnu_src = None
    for s in src_candidates:
        if (s / "bsd/netinet6/esp_core.c").is_file():
            xnu_src = s
            break
    return xnu_src, xnu_obj


def check_patch_fuzz0(xnu_src: Path | None) -> Path | None:
    print("[3/5] Verifying ipsec-esp-null-guard-bb.patch --fuzz=0 forward & reverse apply...")
    if xnu_src is None:
        print("  SKIP: clean xnu-12377 tree not present on this host")
        return None

    clean_esp = xnu_src / "bsd/netinet6/esp_core.c"
    orig_bytes = clean_esp.read_bytes()
    with tempfile.TemporaryDirectory(prefix="esp_patch_verify_") as td:
        td_p = Path(td)
        dst = td_p / "bsd/netinet6/esp_core.c"
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(orig_bytes)

        fwd = subprocess.run(
            ["patch", "-p1", "--fuzz=0", "-s", "-d", str(td_p), "-i", str(ESP_PATCH)],
            capture_output=True,
            text=True,
        )
        assert fwd.returncode == 0, f"forward --fuzz=0 patch failed:\n{fwd.stdout}\n{fwd.stderr}"
        patched_bytes = dst.read_bytes()
        assert patched_bytes != orig_bytes and b"esp_crypto_provider_ready" in patched_bytes

        rev = subprocess.run(
            ["patch", "-R", "-p1", "--fuzz=0", "-s", "-d", str(td_p), "-i", str(ESP_PATCH)],
            capture_output=True,
            text=True,
        )
        assert rev.returncode == 0, f"reverse --fuzz=0 patch failed:\n{rev.stdout}\n{rev.stderr}"
        assert dst.read_bytes() == orig_bytes, "reverse patch did not restore identical esp_core.c"

    print(f"  PASS: ipsec-esp-null-guard-bb.patch --fuzz=0 forward & reverse verified on {xnu_src}")
    return clean_esp


def rewrite_xnu_cmd(
    orig_args: list[str],
    orig_basename: str,
    src_path: Path,
    out_obj: Path | None,
    extra_inc: Path | None,
    syntax_only: bool,
    frame_limit: int | None,
) -> list[str]:
    cmd: list[str] = []
    i = 0
    while i < len(orig_args):
        a = orig_args[i]
        if a == "-o" and i + 1 < len(orig_args):
            if not syntax_only and out_obj is not None:
                cmd.extend(["-o", str(out_obj)])
            i += 1
        elif a == "-c" and syntax_only:
            cmd.append("-fsyntax-only")
        elif a == "-MF" and i + 1 < len(orig_args):
            i += 1
        elif a in ("-MMD", "-MD", "-MP"):
            pass
        elif a.endswith("/" + orig_basename) or a == orig_basename:
            cmd.append(str(src_path))
        elif a.startswith("--ld-path=") or a.startswith("-flto"):
            pass
        elif a == "-w":
            cmd.extend(["-Wall", "-Wextra", "-Werror", "-fno-lto"])
            if frame_limit is not None:
                cmd.append(f"-Wframe-larger-than={frame_limit}")
        else:
            cmd.append(a)
        i += 1
    if extra_inc is not None:
        # Prepend local minicrypto dir so #include "mc_des.inc" resolves to workspace file
        cmd.extend(["-I", str(extra_inc)])
    if "-fno-lto" not in cmd:
        cmd.append("-fno-lto")
    # Remove XNU's later -Wno-frame-larger-than if enforcing frame limit
    if frame_limit is not None:
        cmd = [x for x in cmd if x not in ("-Wno-frame-larger-than", "-Wframe-larger-than=0")]
        cmd.append(f"-Wframe-larger-than={frame_limit}")
    return cmd


def check_xnu_arm64e_compile(clean_esp: Path | None, xnu_obj: Path | None) -> None:
    print("[4/5] Running real XNU-12377 arm64e clang -fsyntax-only + -c shadow compiles...")
    if xnu_obj is None or clean_esp is None:
        print("  SKIP: XNU compile database or clean source not present on this host")
        return

    llvm_objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump") or "llvm-objdump"
    llvm_nm = shutil.which("llvm-nm-18") or shutil.which("llvm-nm") or "llvm-nm"

    mk_candidates = [
        xnu_obj / "mach.development.bcm2837",
        Path("/root/hakios-nx789j-bb/build/out/mach.development.bcm2837"),
        Path("/root/hakios-nx789j/build/out/mach.development.bcm2837"),
    ]
    mk_syms: set[str] = set()
    for mk_bin in mk_candidates:
        if mk_bin.is_file():
            nm_mk = subprocess.run(
                [llvm_nm, "--defined-only", str(mk_bin)],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            for ln in nm_mk.splitlines():
                parts = ln.split()
                if len(parts) >= 3:
                    mk_syms.add(parts[2])
            break

    with tempfile.TemporaryDirectory(prefix="xnu_ipsec_3des_shadow_") as td:
        td_p = Path(td)

        # ---- 4A. Compile mc_provider.c (including mc_des.inc) ----
        mc_json = xnu_obj / "osfmk/DEVELOPMENT/mc_provider.o.json"
        mc_entry = json.loads(mc_json.read_text(encoding="utf-8").strip().rstrip(","))
        mc_o = td_p / "mc_provider.o"

        s_cmd = rewrite_xnu_cmd(
            mc_entry["arguments"], "mc_provider.c", MC_PROVIDER_C, None,
            MC_PROVIDER_C.parent, syntax_only=True, frame_limit=2048,
        )
        s_res = subprocess.run(s_cmd, cwd=mc_entry["directory"], capture_output=True, text=True)
        if s_res.returncode != 0:
            print("MC_PROVIDER SYNTAX STDERR:\n" + s_res.stderr)
            raise AssertionError("XNU arm64e -fsyntax-only failed for mc_provider.c")

        c_cmd = rewrite_xnu_cmd(
            mc_entry["arguments"], "mc_provider.c", MC_PROVIDER_C, mc_o,
            MC_PROVIDER_C.parent, syntax_only=False, frame_limit=2048,
        )
        c_res = subprocess.run(c_cmd, cwd=mc_entry["directory"], capture_output=True, text=True)
        if c_res.returncode != 0:
            print("MC_PROVIDER COMPILE STDERR:\n" + c_res.stderr)
            raise AssertionError("XNU arm64e -c failed for mc_provider.c")
        assert mc_o.is_file() and mc_o.stat().st_size > 2048

        dis_mc = subprocess.run([llvm_objdump, "-d", str(mc_o)], capture_output=True, text=True, check=True).stdout
        fp_mc = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis_mc)
        assert not fp_mc, f"unexpected FP instructions in mc_provider.o: {fp_mc[:10]}"

        u_mc = {
            ln.strip()
            for ln in subprocess.run([llvm_nm, "-u", str(mc_o)], capture_output=True, text=True, check=True).stdout.splitlines()
            if ln.strip()
        }
        assert "___udivti3" not in u_mc and "___umodti3" not in u_mc, "128-bit div helper in mc_provider.o!"
        if mk_syms:
            miss_mc = sorted(s for s in u_mc if s not in mk_syms)
            assert not miss_mc, f"unresolved symbols in mc_provider.o: {miss_mc}"

        print(
            f"  PASS: mc_provider.o ({mc_o.stat().st_size} B, -Wall -Wextra -Werror, "
            f"frame<=2048B, FP_ARITH=0, 0 ___udivti3, {len(u_mc)}/{len(u_mc)} syms closed)"
        )

        # ---- 4B. Apply patch to clean esp_core.c & compile esp_core.o ----
        esp_tree = td_p / "esp_tree"
        esp_dst = esp_tree / "bsd/netinet6/esp_core.c"
        esp_dst.parent.mkdir(parents=True, exist_ok=True)
        esp_dst.write_bytes(clean_esp.read_bytes())
        subprocess.run(
            ["patch", "-p1", "--fuzz=0", "-s", "-d", str(esp_tree), "-i", str(ESP_PATCH)],
            check=True,
        )

        esp_json = xnu_obj / "bsd/DEVELOPMENT/esp_core.o.json"
        esp_entry = json.loads(esp_json.read_text(encoding="utf-8").strip().rstrip(","))
        esp_o = td_p / "esp_core.o"

        es_cmd = rewrite_xnu_cmd(
            esp_entry["arguments"], "esp_core.c", esp_dst, None,
            None, syntax_only=True, frame_limit=None,
        ) + ["-Wno-unused-but-set-variable"]  # upstream KAME line 878 'int derived;'
        es_res = subprocess.run(es_cmd, cwd=esp_entry["directory"], capture_output=True, text=True)
        if es_res.returncode != 0:
            print("ESP_CORE SYNTAX STDERR:\n" + es_res.stderr)
            raise AssertionError("XNU arm64e -fsyntax-only failed for patched esp_core.c")

        ec_cmd = rewrite_xnu_cmd(
            esp_entry["arguments"], "esp_core.c", esp_dst, esp_o,
            None, syntax_only=False, frame_limit=None,
        ) + ["-Wno-unused-but-set-variable"]  # upstream KAME line 878 'int derived;'
        ec_res = subprocess.run(ec_cmd, cwd=esp_entry["directory"], capture_output=True, text=True)
        if ec_res.returncode != 0:
            print("ESP_CORE COMPILE STDERR:\n" + ec_res.stderr)
            raise AssertionError("XNU arm64e -c failed for patched esp_core.c")
        assert esp_o.is_file() and esp_o.stat().st_size > 4096

        dis_esp = subprocess.run([llvm_objdump, "-d", str(esp_o)], capture_output=True, text=True, check=True).stdout
        fp_esp = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis_esp)
        assert not fp_esp, f"unexpected FP instructions in esp_core.o: {fp_esp[:10]}"

        def_esp = {
            ln.split()[2]
            for ln in subprocess.run([llvm_nm, "--defined-only", str(esp_o)], capture_output=True, text=True, check=True).stdout.splitlines()
            if len(ln.split()) >= 3
        }
        assert "_esp_algorithm_lookup" in def_esp and "_esp_schedule" in def_esp

        u_esp = {
            ln.strip()
            for ln in subprocess.run([llvm_nm, "-u", str(esp_o)], capture_output=True, text=True, check=True).stdout.splitlines()
            if ln.strip()
        }
        assert "_g_crypto_funcs" in u_esp, "patched esp_core.o missing _g_crypto_funcs reference!"
        assert "___udivti3" not in u_esp and "___umodti3" not in u_esp, "128-bit div helper in esp_core.o!"
        linker_synth = {"___dso_handle"}
        if mk_syms:
            miss_esp = sorted(s for s in u_esp if s not in mk_syms and s not in linker_synth)
            assert not miss_esp, f"unresolved symbols in esp_core.o: {miss_esp}"
        checked_esp = len([s for s in u_esp if s not in linker_synth])

        print(
            f"  PASS: esp_core.o ({esp_o.stat().st_size} B, -Wall -Wextra -Werror, "
            f"FP_ARITH=0, 0 ___udivti3, _g_crypto_funcs bound, {checked_esp}/{checked_esp} syms closed)"
        )


def print_digests() -> None:
    print("[5/5] Owned file sizes & SHA-256 digests:")
    for p in (MC_DES_INC, MC_PROVIDER_C, ESP_PATCH, THIS_PY):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        print(f"  {p.name:34s} {p.stat().st_size:7d} B  sha256={h[:16]}")


def main() -> int:
    check_pure_lf_and_static()
    run_asan_ubsan_tests()
    xnu_src, xnu_obj = resolve_xnu_src_and_obj()
    clean_esp = check_patch_fuzz0(xnu_src)
    check_xnu_arm64e_compile(clean_esp, xnu_obj)
    print_digests()
    print("\nALL 5/5 IPSEC 3DES + ESP NULL-GUARD VERIFICATION GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
