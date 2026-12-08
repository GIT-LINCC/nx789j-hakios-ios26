/*
 * MiniAppleKeyStoreCore.h
 *
 * Self-contained, pure-integer (FP_ARITH=0), constant-time cryptographic keybag
 * engine for NX789J (iOS 26.6.2 / XNU-12377) AppleKeyStore.
 *
 * Shared single-source-of-truth between:
 *   1. XNU-12377 kernel driver (MiniAppleKeyStore.cpp)
 *   2. Host ASan+UBSan+LSan unit test suite (scripts/kernel/test_keystore_passcode_host.py)
 *
 * Security & durability properties:
 *   - Zero filesystem encryption (CONFIG_PROTECT remains disabled; /private/var untouched).
 *   - Constant-time bitsliced AES-256 + RFC 3394 AES-256 Key Wrap (zero lookup tables,
 *     zero FP/NEON instructions, verified against FIPS 197 C.3 & RFC 3394 s4.6).
 *   - Pure-integer Argon2id v1.3 (RFC 9106, default 16 MiB x 2 passes, max 32 MiB)
 *     plus zero-heap PBKDF2-HMAC-SHA256 fallback (RFC 7914), verified at startup.
 *   - Dual-slot 4 KiB persistence (/private/var/hakios-keybag, monotonic generation +
 *     SHA-256 integrity digest); torn writes fall back to previous valid slot; double
 *     corruption fails closed (0xe00002e2); boot-arg passcode_reset=1 wipes both slots
 *     and restores passwordless boot losslessly.
 *   - Strict iOS Keychain protection class hierarchy (A/B/C/P/D) and securityd ks_crypt
 *     error-code contract: 0xe00002e2 (locked/damaged), 0xe00002f0 (missing class),
 *     0xe00002bc (decode/integrity failure), 0xe00002ce (wrong passcode); bag wrap/unwrap
 *     NEVER returns 0xe007c008 (reserved strictly for passcode backoff -> MKB -14).
 *   - Apple backoff schedule (1-4: 0s, 5: 60s, 6: 300s, 7-8: 900s, 9+: 3600s); never wipes.
 */

#ifndef _IOKIT_MINIAPPLEKEYSTORECORE_H
#define _IOKIT_MINIAPPLEKEYSTORECORE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#if defined(__clang__) || defined(__GNUC__)
#define RW_AKS_NOINLINE __attribute__((noinline, unused))
#else
#define RW_AKS_NOINLINE
#endif

/* =========================================================================
 * Constants & Error Codes (matching IOKit IOReturn & MobileKeyBag/securityd)
 * ========================================================================= */

#define RW_AKS_RET_SUCCESS          ((int32_t)0x00000000)
#define RW_AKS_RET_ERROR            ((int32_t)0xe00002bc) /* kIOReturnError -> errSecDecode */
#define RW_AKS_RET_NO_MEMORY        ((int32_t)0xe00002bd) /* kIOReturnNoMemory */
#define RW_AKS_RET_NO_SPACE         ((int32_t)0xe00002bf) /* kIOReturnNoSpace */
#define RW_AKS_RET_BAD_ARGUMENT     ((int32_t)0xe00002c2) /* kIOReturnBadArgument */
#define RW_AKS_RET_UNSUPPORTED      ((int32_t)0xe00002c7) /* kIOReturnUnsupported */
#define RW_AKS_RET_NOT_PRIVILEGED   ((int32_t)0xe00002c1) /* kIOReturnNotPrivileged */
#define RW_AKS_RET_NOT_READABLE     ((int32_t)0xe00002ce) /* kIOReturnNotReadable -> MKB -3 wrong passcode */
#define RW_AKS_RET_NOT_READY        ((int32_t)0xe00002d8) /* kIOReturnNotReady */
#define RW_AKS_RET_NOT_PERMITTED    ((int32_t)0xe00002e2) /* kIOReturnNotPermitted -> locked/damaged */
#define RW_AKS_RET_NOT_FOUND        ((int32_t)0xe00002f0) /* kIOReturnNotFound -> errSecNotAvailable */
#define RW_AKS_RET_BLOCKED          ((int32_t)0xe007c008u) /* AKS backoff -> MKB -14 DeviceIsBlocked (NEVER bag wrap/unwrap!) */

/* IOGeneralInterest messages consumed by MKBEventsRegister / SpringBoard */
#define RW_AKS_MSG_STATUS_CHANGED   0xe3ffd00du
#define RW_AKS_MSG_FIRST_UNLOCK     0xe3ffd00fu

/* State flags ("ss" and selector 7): bit 0 locked, bit 1 no passcode, bit 2 unlocked since boot */
#define RW_AKS_STATE_LOCKED         0x1u
#define RW_AKS_STATE_NOPASSCODE     0x2u
#define RW_AKS_STATE_UNLOCKED_ONCE  0x4u

/* Lock state ("sls" / MKBGetDeviceLockState): 0 unlocked, 1 locked, 3 disabled (no passcode) */
#define RW_AKS_LOCK_UNLOCKED        0u
#define RW_AKS_LOCK_LOCKED          1u
#define RW_AKS_LOCK_DISABLED        3u

#define RW_AKS_BAG_PATH             "/private/var/hakios-keybag"
#define RW_AKS_SLOT_SIZE            4096u
#define RW_AKS_EXPECTED_MODE        0600u       /* root-only rw------- */
#define RW_AKS_EXPECTED_UID         0u          /* root */
#define RW_AKS_EXPECTED_GID         0u          /* wheel */
#define RW_AKS_MAGIC                0x52574b42u /* 'RWKB' */

/* Portable XNU/BSD errno values for F_FULLFSYNC fallback classification */
#define RW_AKS_ERRNO_EINVAL         22
#define RW_AKS_ERRNO_ENOTTY         25
#define RW_AKS_ERRNO_ENOTSUP        45

/* Durability sync policy outcomes for rw_aks_select_sync_policy() */
enum {
	RW_AKS_SYNC_FULL_OK         = 0, /* F_FULLFSYNC barrier succeeded */
	RW_AKS_SYNC_FALLBACK_FSYNC  = 1, /* F_FULLFSYNC unsupported -> fall back to VNOP_FSYNC */
	RW_AKS_SYNC_ERR             = 2, /* Real I/O error -> propagate failure fail-closed */
};
#define RW_AKS_VERSION              1u
#define RW_AKS_MAX_SECRET           256u
#define RW_AKS_MAX_OPAQUE           1024u
#define RW_AKS_MAX_GRACE            (4u * 3600u)
#define RW_AKS_MAX_UNLOCK_ATTEMPTS  10u         /* reported in "mua"; never wipes */
#define RW_AKS_SYSTEM_HANDLE        0u
#define RW_AKS_FIRST_TEMP_HANDLE    0x1000u     /* avoids collision with 0, isAcm(0/1), uid(501), secret lens */
#define RW_AKS_ACM_HANDLE_SIZE      16u

/* 23G90 aks_change_secret_opts (selector 0x0f) scalarInput[11] params bitmask (scalarInput[2] is slot!) */
#define RW_AKS_CHANGE_PARAM_OLD_ACM   0x1u      /* bit 0: oldSecret is 16B ACM externalized handle / memento */
#define RW_AKS_CHANGE_PARAM_NEW_ACM   0x4u      /* bit 2: newSecret is 16B ACM externalized handle (and 23G90 keybagd ACM flag) */
#define RW_AKS_CHANGE_PARAM_EXTRA_OUT 0x8u      /* bit 3: extraOut != NULL (non-ACM metadata flag) */

/* 23G90 aks_bak_get_* (selector 0x87, entitlement "com.apple.keystore.bak") sub-ops in scalarInput[0] */
#define RW_AKS_BAK_OP_BEACON          1u        /* _aks_bak_get_beacon_internal -> 44B SEP FindMy beacon */
#define RW_AKS_BAK_OP_SWIZZLER        2u        /* _aks_bak_get_swizzler_internal -> 196B SEP FindMy swizzler */

#define RW_AKS_ROOT_SIZE            32u
#define RW_AKS_KW_OVERHEAD          8u
#define RW_AKS_WRAPPED_ROOT_SIZE    (RW_AKS_ROOT_SIZE + RW_AKS_KW_OVERHEAD) /* 40 */
#define RW_AKS_MAX_WRAP_KEY         64u

/* KDF parameters & strict kernel memory ceilings */
#define RW_AKS_KDF_NONE             0u
#define RW_AKS_KDF_ARGON2ID         1u
#define RW_AKS_KDF_PBKDF2           2u

#define RW_AKS_ARGON2_DEFAULT_KIB   16384u      /* 16 MiB: ~50ms on SM8750, 4x lower RAM than 64 MiB */
#define RW_AKS_ARGON2_MIN_KIB       32u         /* minimum allowed (also used for fast host tests) */
#define RW_AKS_ARGON2_MAX_KIB       32768u      /* hard 32 MiB kernel ceiling */
#define RW_AKS_ARGON2_DEFAULT_PASS  2u
#define RW_AKS_ARGON2_MAX_PASS      8u
#define RW_AKS_PBKDF2_DEFAULT_ITER  200000u
#define RW_AKS_PBKDF2_MIN_ITER      1000u
#define RW_AKS_PBKDF2_MAX_ITER      2000000u

/* Keychain protection tiers */
enum {
	RW_AKS_TIER_A = 0,      /* classes 1, 6 (ak), 9 (aku): wiped on lock */
	RW_AKS_TIER_B = 1,      /* class 2: wiped on lock */
	RW_AKS_TIER_C = 2,      /* classes 3, 7 (ck), 10 (cku): kept after first unlock until reboot */
	RW_AKS_TIER_P = 3,      /* class 12 (akpu): only with passcode, wiped on lock, destroyed on removal */
	RW_AKS_WRAPPED_TIERS = 4,
	RW_AKS_TIER_D = 4,      /* classes 4, 8 (dk), 11 (dku): always available unless bag damaged */
	RW_AKS_TIER_INVALID = -1,
};

/* =========================================================================
 * On-Disk Dual-Slot Record (4096 B per slot, 2 slots = 8192 B total)
 * ========================================================================= */

struct RwAksRecord {
	uint32_t magic;
	uint32_t version;
	uint64_t generation;
	uint8_t  digest[32];    /* SHA-256 over bytes [offsetof(hasPasscode) .. sizeof(RwAksRecord)) */
	/* --- covered by digest from here --- */
	uint32_t hasPasscode;
	uint32_t kdfAlg;
	uint32_t kdfMemKiB;
	uint32_t kdfPasses;
	uint8_t  kdfSalt[32];
	uint32_t wrappedTiers;  /* bitmask (1u << tier) for tiers 0..3 */
	uint32_t failedAttempts;
	uint32_t gracePeriod;
	uint32_t opaqueLength;
	uint64_t blockedUntilWall;
	uint8_t  bagUUID[16];
	uint8_t  wrappedTier[RW_AKS_WRAPPED_TIERS][RW_AKS_WRAPPED_ROOT_SIZE];
	uint8_t  plainTier[3][RW_AKS_ROOT_SIZE]; /* A, B, C when !hasPasscode; MUST be zero when hasPasscode */
	uint8_t  deviceRoot[RW_AKS_ROOT_SIZE];   /* D (Always) */
	uint8_t  opaque[RW_AKS_MAX_OPAQUE];
};

#define RW_AKS_DIGEST_OFFSET    __builtin_offsetof(struct RwAksRecord, hasPasscode)

#if defined(__cplusplus) && __cplusplus >= 201103L
static_assert(RW_AKS_DIGEST_OFFSET == 48u, "RwAksRecord header must be 48 bytes with no padding");
static_assert(sizeof(struct RwAksRecord) == 1448u, "RwAksRecord layout must have no padding holes");
static_assert(sizeof(struct RwAksRecord) <= RW_AKS_SLOT_SIZE, "RwAksRecord must fit in 4 KiB slot");
#endif

/* =========================================================================
 * Constant-Time Helpers & Safe Zeroization
 * ========================================================================= */

static inline void
rw_aks_wipe(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;
	while (len-- > 0u) {
		*p++ = 0u;
	}
}

static RW_AKS_NOINLINE bool
rw_aks_ct_eq(const uint8_t *a, const uint8_t *b, size_t len)
{
	uint8_t diff = 0u;
#if defined(__clang__)
#pragma clang loop vectorize(disable) unroll(disable)
#endif
	for (size_t i = 0u; i < len; i++) {
		diff |= (uint8_t)(a[i] ^ b[i]);
	}
	return diff == 0u;
}

static RW_AKS_NOINLINE bool
rw_aks_is_all_zero(const uint8_t *a, size_t len)
{
	uint8_t acc = 0u;
#if defined(__clang__)
#pragma clang loop vectorize(disable) unroll(disable)
#endif
	for (size_t i = 0u; i < len; i++) {
		acc |= a[i];
	}
	return acc == 0u;
}

static inline bool
rw_aks_perm_needs_repair(uint16_t mode, uint32_t uid, uint32_t gid)
{
	return ((mode & 07777u) != RW_AKS_EXPECTED_MODE) ||
	       (uid != RW_AKS_EXPECTED_UID) ||
	       (gid != RW_AKS_EXPECTED_GID);
}

static inline int
rw_aks_select_sync_policy(int fullSyncErr)
{
	if (fullSyncErr == 0) {
		return RW_AKS_SYNC_FULL_OK;
	}
	if (fullSyncErr == RW_AKS_ERRNO_ENOTSUP ||
	    fullSyncErr == RW_AKS_ERRNO_ENOTTY ||
	    fullSyncErr == RW_AKS_ERRNO_EINVAL) {
		return RW_AKS_SYNC_FALLBACK_FSYNC;
	}
	return RW_AKS_SYNC_ERR;
}

static inline uint32_t
rw_aks_rotr32(uint32_t x, uint32_t n)
{
	return (x >> n) | (x << (32u - n));
}

static inline uint64_t
rw_aks_rotr64(uint64_t x, uint32_t n)
{
	return (x >> n) | (x << (64u - n));
}

static inline uint16_t
rw_aks_rotr16(uint16_t x, uint32_t n)
{
	return (uint16_t)((x >> n) | (uint16_t)(x << (16u - n)));
}

static inline uint32_t
rw_aks_load32_be(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void
rw_aks_store32_be(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static inline uint32_t
rw_aks_load32_le(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void
rw_aks_store32_le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static inline uint64_t
rw_aks_load64_le(const uint8_t *p)
{
	return (uint64_t)p[0]         | ((uint64_t)p[1] << 8)  |
	       ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
	       ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
	       ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void
rw_aks_store64_le(uint8_t *p, uint64_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
	p[4] = (uint8_t)(v >> 32);
	p[5] = (uint8_t)(v >> 40);
	p[6] = (uint8_t)(v >> 48);
	p[7] = (uint8_t)(v >> 56);
}

/* =========================================================================
 * Pure-Integer SHA-256, HMAC-SHA-256, PBKDF2-HMAC-SHA256
 * ========================================================================= */

struct RwSha256Ctx {
	uint32_t h[8];
	uint64_t totalBits;
	uint8_t  buf[64];
	size_t   bufLen;
};

static RW_AKS_NOINLINE void
rw_sha256_compress(uint32_t state[8], const uint8_t block[64])
{
	static const uint32_t k[64] = {
		0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
		0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
		0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
		0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
		0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
		0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
		0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
		0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
		0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
		0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
		0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
		0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
		0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
		0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
		0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
		0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
	};
	uint32_t w[64];
	for (uint32_t i = 0u; i < 16u; i++) {
		w[i] = rw_aks_load32_be(block + (size_t)i * 4u);
	}
	for (uint32_t i = 16u; i < 64u; i++) {
		uint32_t s0 = rw_aks_rotr32(w[i - 15u], 7u) ^ rw_aks_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
		uint32_t s1 = rw_aks_rotr32(w[i - 2u], 17u) ^ rw_aks_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
		w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
	}
	uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
	uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
	for (uint32_t i = 0u; i < 64u; i++) {
		uint32_t S1 = rw_aks_rotr32(e, 6u) ^ rw_aks_rotr32(e, 11u) ^ rw_aks_rotr32(e, 25u);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + S1 + ch + k[i] + w[i];
		uint32_t S0 = rw_aks_rotr32(a, 2u) ^ rw_aks_rotr32(a, 13u) ^ rw_aks_rotr32(a, 22u);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + maj;
		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}
	state[0] += a; state[1] += b; state[2] += c; state[3] += d;
	state[4] += e; state[5] += f; state[6] += g; state[7] += h;
	rw_aks_wipe(w, sizeof(w));
}

static inline void
rw_sha256_init(struct RwSha256Ctx *ctx)
{
	ctx->h[0] = 0x6a09e667u; ctx->h[1] = 0xbb67ae85u;
	ctx->h[2] = 0x3c6ef372u; ctx->h[3] = 0xa54ff53au;
	ctx->h[4] = 0x510e527fu; ctx->h[5] = 0x9b05688cu;
	ctx->h[6] = 0x1f83d9abu; ctx->h[7] = 0x5be0cd19u;
	ctx->totalBits = 0u;
	ctx->bufLen = 0u;
}

static inline void
rw_sha256_update(struct RwSha256Ctx *ctx, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	ctx->totalBits += (uint64_t)len * 8u;
	if (ctx->bufLen > 0u) {
		size_t take = 64u - ctx->bufLen;
		if (take > len) {
			take = len;
		}
		memcpy(ctx->buf + ctx->bufLen, p, take);
		ctx->bufLen += take;
		p += take;
		len -= take;
		if (ctx->bufLen == 64u) {
			rw_sha256_compress(ctx->h, ctx->buf);
			ctx->bufLen = 0u;
		}
	}
	while (len >= 64u) {
		rw_sha256_compress(ctx->h, p);
		p += 64u;
		len -= 64u;
	}
	if (len > 0u) {
		memcpy(ctx->buf, p, len);
		ctx->bufLen = len;
	}
}

static inline void
rw_sha256_final(struct RwSha256Ctx *ctx, uint8_t out[32])
{
	uint64_t bits = ctx->totalBits;
	ctx->buf[ctx->bufLen++] = 0x80u;
	if (ctx->bufLen > 56u) {
		memset(ctx->buf + ctx->bufLen, 0, 64u - ctx->bufLen);
		rw_sha256_compress(ctx->h, ctx->buf);
		ctx->bufLen = 0u;
	}
	memset(ctx->buf + ctx->bufLen, 0, 56u - ctx->bufLen);
	rw_aks_store32_be(ctx->buf + 56u, (uint32_t)(bits >> 32));
	rw_aks_store32_be(ctx->buf + 60u, (uint32_t)bits);
	rw_sha256_compress(ctx->h, ctx->buf);
	for (uint32_t i = 0u; i < 8u; i++) {
		rw_aks_store32_be(out + (size_t)i * 4u, ctx->h[i]);
	}
	rw_aks_wipe(ctx, sizeof(*ctx));
}

struct RwHmacSha256Key {
	struct RwSha256Ctx inner;
	struct RwSha256Ctx outer;
};

static inline void
rw_hmac_sha256_init(struct RwHmacSha256Key *k, const uint8_t *key, size_t keyLen)
{
	uint8_t block[64];
	uint8_t hashed[32];
	if (keyLen > sizeof(block)) {
		struct RwSha256Ctx c;
		rw_sha256_init(&c);
		rw_sha256_update(&c, key, keyLen);
		rw_sha256_final(&c, hashed);
		key = hashed;
		keyLen = sizeof(hashed);
	}
	memset(block, 0, sizeof(block));
	if (keyLen > 0u) {
		memcpy(block, key, keyLen);
	}
	for (size_t i = 0u; i < sizeof(block); i++) {
		block[i] ^= 0x36u;
	}
	rw_sha256_init(&k->inner);
	rw_sha256_update(&k->inner, block, sizeof(block));
	for (size_t i = 0u; i < sizeof(block); i++) {
		block[i] ^= (uint8_t)(0x36u ^ 0x5cu);
	}
	rw_sha256_init(&k->outer);
	rw_sha256_update(&k->outer, block, sizeof(block));
	rw_aks_wipe(block, sizeof(block));
	rw_aks_wipe(hashed, sizeof(hashed));
}

static inline void
rw_hmac_sha256_eval(const struct RwHmacSha256Key *k, const uint8_t *a, size_t aLen,
    const uint8_t *b, size_t bLen, uint8_t out[32])
{
	struct RwSha256Ctx c = k->inner;
	uint8_t innerHash[32];
	if (aLen > 0u) {
		rw_sha256_update(&c, a, aLen);
	}
	if (bLen > 0u) {
		rw_sha256_update(&c, b, bLen);
	}
	rw_sha256_final(&c, innerHash);
	c = k->outer;
	rw_sha256_update(&c, innerHash, sizeof(innerHash));
	rw_sha256_final(&c, out);
	rw_aks_wipe(innerHash, sizeof(innerHash));
}

static inline void
rw_pbkdf2_hmac_sha256(const uint8_t *pass, size_t passLen, const uint8_t *salt, size_t saltLen,
    uint32_t iterations, uint8_t *out, size_t outLen)
{
	struct RwHmacSha256Key k;
	uint8_t u[32], t[32], idx[4];
	uint32_t blockIdx = 1u;

	rw_hmac_sha256_init(&k, pass, passLen);
	while (outLen > 0u) {
		rw_aks_store32_be(idx, blockIdx++);
		rw_hmac_sha256_eval(&k, salt, saltLen, idx, sizeof(idx), u);
		memcpy(t, u, sizeof(t));
		for (uint32_t i = 1u; i < iterations; i++) {
			rw_hmac_sha256_eval(&k, u, sizeof(u), NULL, 0u, u);
			for (size_t j = 0u; j < sizeof(t); j++) {
				t[j] ^= u[j];
			}
		}
		size_t take = outLen < sizeof(t) ? outLen : sizeof(t);
		memcpy(out, t, take);
		out += take;
		outLen -= take;
	}
	rw_aks_wipe(&k, sizeof(k));
	rw_aks_wipe(u, sizeof(u));
	rw_aks_wipe(t, sizeof(t));
}

/* =========================================================================
 * Constant-Time Bitsliced AES-256 (0 Lookup Tables, 0 FP/NEON) + RFC 3394
 *
 * State layout: 16 bytes in 8 x uint16_t bitplanes q[0..7] (row-major):
 *   bit (4*row + col) of q[b] holds bit b of AES state byte (row, col) = in[4*col + row].
 * ========================================================================= */

struct RwAes256Ctx {
	uint16_t rk[15][8]; /* 15 bitsliced round keys for AES-256 (14 rounds) */
};

static inline void
rw_aes_gf_sqr(const uint16_t a[8], uint16_t out[8])
{
	/* Squaring in GF(2)[x]/(x^8 + x^4 + x^3 + x + 1), bit-parallel across 16 bytes */
	uint16_t b0 = a[0], b1 = a[1], b2 = a[2], b3 = a[3];
	uint16_t b4 = a[4], b5 = a[5], b6 = a[6], b7 = a[7];
	out[0] = (uint16_t)(b0 ^ b4 ^ b6);
	out[1] = (uint16_t)(b4 ^ b6 ^ b7);
	out[2] = (uint16_t)(b1 ^ b5);
	out[3] = (uint16_t)(b4 ^ b5 ^ b6 ^ b7);
	out[4] = (uint16_t)(b2 ^ b4 ^ b7);
	out[5] = (uint16_t)(b5 ^ b6);
	out[6] = (uint16_t)(b3 ^ b5);
	out[7] = (uint16_t)(b6 ^ b7);
}

static inline void
rw_aes_gf_mul(const uint16_t a[8], const uint16_t b[8], uint16_t out[8])
{
	/* Constant-time carryless multiply mod (x^8 + x^4 + x^3 + x + 1) across 16 bytes */
	uint16_t p[8] = { 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u };
	uint16_t aa[8];
	for (uint32_t i = 0u; i < 8u; i++) {
		aa[i] = a[i];
	}
	for (uint32_t bit = 0u; bit < 8u; bit++) {
		uint16_t m = b[bit];
		for (uint32_t i = 0u; i < 8u; i++) {
			p[i] ^= (uint16_t)(aa[i] & m);
		}
		uint16_t hi = aa[7];
		aa[7] = aa[6];
		aa[6] = aa[5];
		aa[5] = aa[4];
		aa[4] = (uint16_t)(aa[3] ^ hi);
		aa[3] = (uint16_t)(aa[2] ^ hi);
		aa[2] = aa[1];
		aa[1] = (uint16_t)(aa[0] ^ hi);
		aa[0] = hi;
	}
	for (uint32_t i = 0u; i < 8u; i++) {
		out[i] = p[i];
	}
}

static inline void
rw_aes_gf_inv(const uint16_t a[8], uint16_t out[8])
{
	/* a^254 via addition chain: 4 multiplies + 7 squarings (0 -> 0) */
	uint16_t a2[8], a3[8], t[8], a12[8], a15[8], a240[8], a252[8];
	rw_aes_gf_sqr(a, a2);
	rw_aes_gf_mul(a2, a, a3);
	rw_aes_gf_sqr(a3, t);
	rw_aes_gf_sqr(t, a12);
	rw_aes_gf_mul(a12, a3, a15);
	rw_aes_gf_sqr(a15, t);
	rw_aes_gf_sqr(t, a240);
	rw_aes_gf_sqr(a240, t);
	rw_aes_gf_sqr(t, a240);
	rw_aes_gf_mul(a240, a12, a252);
	rw_aes_gf_mul(a252, a2, out);
}

static inline void
rw_aes_subbytes(uint16_t q[8])
{
	uint16_t x[8];
	rw_aes_gf_inv(q, x);
	/* Rijndael affine transform + constant 0x63 */
	q[0] = (uint16_t)(x[0] ^ x[4] ^ x[5] ^ x[6] ^ x[7] ^ 0xffffu);
	q[1] = (uint16_t)(x[1] ^ x[5] ^ x[6] ^ x[7] ^ x[0] ^ 0xffffu);
	q[2] = (uint16_t)(x[2] ^ x[6] ^ x[7] ^ x[0] ^ x[1]);
	q[3] = (uint16_t)(x[3] ^ x[7] ^ x[0] ^ x[1] ^ x[2]);
	q[4] = (uint16_t)(x[4] ^ x[0] ^ x[1] ^ x[2] ^ x[3]);
	q[5] = (uint16_t)(x[5] ^ x[1] ^ x[2] ^ x[3] ^ x[4] ^ 0xffffu);
	q[6] = (uint16_t)(x[6] ^ x[2] ^ x[3] ^ x[4] ^ x[5] ^ 0xffffu);
	q[7] = (uint16_t)(x[7] ^ x[3] ^ x[4] ^ x[5] ^ x[6]);
}

static inline void
rw_aes_inv_subbytes(uint16_t q[8])
{
	uint16_t x[8];
	/* Inverse affine transform (constant 0x05) then GF(2^8) inversion */
	x[0] = (uint16_t)(q[2] ^ q[5] ^ q[7] ^ 0xffffu);
	x[1] = (uint16_t)(q[3] ^ q[6] ^ q[0]);
	x[2] = (uint16_t)(q[4] ^ q[7] ^ q[1] ^ 0xffffu);
	x[3] = (uint16_t)(q[5] ^ q[0] ^ q[2]);
	x[4] = (uint16_t)(q[6] ^ q[1] ^ q[3]);
	x[5] = (uint16_t)(q[7] ^ q[2] ^ q[4]);
	x[6] = (uint16_t)(q[0] ^ q[3] ^ q[5]);
	x[7] = (uint16_t)(q[1] ^ q[4] ^ q[6]);
	rw_aes_gf_inv(x, q);
}

static inline void
rw_aes_shiftrows(uint16_t q[8])
{
	for (uint32_t b = 0u; b < 8u; b++) {
		uint16_t x = q[b];
		uint16_t r0 = (uint16_t)(x & 0x000fu);
		uint16_t r1 = (uint16_t)((x >> 4) & 0x000fu);
		uint16_t r2 = (uint16_t)((x >> 8) & 0x000fu);
		uint16_t r3 = (uint16_t)((x >> 12) & 0x000fu);
		r1 = (uint16_t)(((r1 >> 1) | (uint16_t)(r1 << 3)) & 0x000fu);
		r2 = (uint16_t)(((r2 >> 2) | (uint16_t)(r2 << 2)) & 0x000fu);
		r3 = (uint16_t)(((r3 >> 3) | (uint16_t)(r3 << 1)) & 0x000fu);
		q[b] = (uint16_t)(r0 | (uint16_t)(r1 << 4) | (uint16_t)(r2 << 8) | (uint16_t)(r3 << 12));
	}
}

static inline void
rw_aes_inv_shiftrows(uint16_t q[8])
{
	for (uint32_t b = 0u; b < 8u; b++) {
		uint16_t x = q[b];
		uint16_t r0 = (uint16_t)(x & 0x000fu);
		uint16_t r1 = (uint16_t)((x >> 4) & 0x000fu);
		uint16_t r2 = (uint16_t)((x >> 8) & 0x000fu);
		uint16_t r3 = (uint16_t)((x >> 12) & 0x000fu);
		r1 = (uint16_t)(((r1 << 1) | (r1 >> 3)) & 0x000fu);
		r2 = (uint16_t)(((r2 << 2) | (r2 >> 2)) & 0x000fu);
		r3 = (uint16_t)(((r3 << 3) | (r3 >> 1)) & 0x000fu);
		q[b] = (uint16_t)(r0 | (uint16_t)(r1 << 4) | (uint16_t)(r2 << 8) | (uint16_t)(r3 << 12));
	}
}

static inline void
rw_aes_xtime_bs(const uint16_t in[8], uint16_t out[8])
{
	uint16_t hi = in[7];
	out[0] = hi;
	out[1] = (uint16_t)(in[0] ^ hi);
	out[2] = in[1];
	out[3] = (uint16_t)(in[2] ^ hi);
	out[4] = (uint16_t)(in[3] ^ hi);
	out[5] = in[4];
	out[6] = in[5];
	out[7] = in[6];
}

static inline void
rw_aes_mixcolumns(uint16_t q[8])
{
	uint16_t s1[8], s2[8], s3[8], t[8], xt[8];
	for (uint32_t b = 0u; b < 8u; b++) {
		s1[b] = rw_aks_rotr16(q[b], 4u);
		s2[b] = rw_aks_rotr16(q[b], 8u);
		s3[b] = rw_aks_rotr16(q[b], 12u);
		t[b] = (uint16_t)(q[b] ^ s1[b]);
	}
	rw_aes_xtime_bs(t, xt);
	for (uint32_t b = 0u; b < 8u; b++) {
		q[b] = (uint16_t)(xt[b] ^ s1[b] ^ s2[b] ^ s3[b]);
	}
}

static inline void
rw_aes_inv_mixcolumns(uint16_t q[8])
{
	/* InvMixColumns(s) = MixColumns(s ^ xtime^2(s ^ rotr16(s, 8))) */
	uint16_t d[8], u[8], v[8];
	for (uint32_t b = 0u; b < 8u; b++) {
		d[b] = (uint16_t)(q[b] ^ rw_aks_rotr16(q[b], 8u));
	}
	rw_aes_xtime_bs(d, u);
	rw_aes_xtime_bs(u, v);
	for (uint32_t b = 0u; b < 8u; b++) {
		q[b] ^= v[b];
	}
	rw_aes_mixcolumns(q);
}

static RW_AKS_NOINLINE void
rw_aes_load_block(const uint8_t in[16], uint16_t q[8])
{
	for (uint32_t b = 0u; b < 8u; b++) {
		q[b] = 0u;
	}
#if defined(__clang__)
#pragma clang loop vectorize(disable) unroll(disable)
#endif
	for (uint32_t col = 0u; col < 4u; col++) {
#if defined(__clang__)
#pragma clang loop vectorize(disable) unroll(disable)
#endif
		for (uint32_t row = 0u; row < 4u; row++) {
			uint8_t v = in[col * 4u + row];
			uint32_t pos = row * 4u + col;
#if defined(__clang__)
#pragma clang loop vectorize(disable) unroll(disable)
#endif
			for (uint32_t b = 0u; b < 8u; b++) {
				q[b] |= (uint16_t)(((uint16_t)((v >> b) & 1u)) << pos);
			}
		}
	}
}

static RW_AKS_NOINLINE void
rw_aes_store_block(const uint16_t q[8], uint8_t out[16])
{
#if defined(__clang__)
#pragma clang loop vectorize(disable) unroll(disable)
#endif
	for (uint32_t col = 0u; col < 4u; col++) {
#if defined(__clang__)
#pragma clang loop vectorize(disable) unroll(disable)
#endif
		for (uint32_t row = 0u; row < 4u; row++) {
			uint32_t pos = row * 4u + col;
			uint8_t v = 0u;
#if defined(__clang__)
#pragma clang loop vectorize(disable) unroll(disable)
#endif
			for (uint32_t b = 0u; b < 8u; b++) {
				v |= (uint8_t)(((q[b] >> pos) & 1u) << b);
			}
			out[col * 4u + row] = v;
		}
	}
}

static inline uint32_t
rw_aes_subword_ct(uint32_t word)
{
	/* Constant-time S-box on 4 bytes via the bitsliced engine (0 lookup tables) */
	uint8_t in[16];
	uint8_t out[16];
	uint16_t q[8];
	memset(in, 0, sizeof(in));
	in[0] = (uint8_t)(word >> 24);
	in[1] = (uint8_t)(word >> 16);
	in[2] = (uint8_t)(word >> 8);
	in[3] = (uint8_t)word;
	rw_aes_load_block(in, q);
	rw_aes_subbytes(q);
	rw_aes_store_block(q, out);
	uint32_t res = ((uint32_t)out[0] << 24) | ((uint32_t)out[1] << 16) |
	               ((uint32_t)out[2] << 8)  | (uint32_t)out[3];
	rw_aks_wipe(in, sizeof(in));
	rw_aks_wipe(out, sizeof(out));
	rw_aks_wipe(q, sizeof(q));
	return res;
}

static RW_AKS_NOINLINE void
rw_aes256_init(struct RwAes256Ctx *ctx, const uint8_t key[32])
{
	static const uint8_t rcon[7] = { 0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x20u, 0x40u };
	uint32_t w[60];
	uint8_t rkBytes[16];

	for (uint32_t i = 0u; i < 8u; i++) {
		w[i] = rw_aks_load32_be(key + (size_t)i * 4u);
	}
	for (uint32_t i = 8u; i < 60u; i++) {
		uint32_t temp = w[i - 1u];
		if ((i % 8u) == 0u) {
			temp = ((temp << 8) | (temp >> 24));
			temp = rw_aes_subword_ct(temp) ^ ((uint32_t)rcon[(i / 8u) - 1u] << 24);
		} else if ((i % 8u) == 4u) {
			temp = rw_aes_subword_ct(temp);
		}
		w[i] = w[i - 8u] ^ temp;
	}
	for (uint32_t r = 0u; r < 15u; r++) {
		for (uint32_t c = 0u; c < 4u; c++) {
			rw_aks_store32_be(rkBytes + (size_t)c * 4u, w[r * 4u + c]);
		}
		rw_aes_load_block(rkBytes, ctx->rk[r]);
	}
	rw_aks_wipe(w, sizeof(w));
	rw_aks_wipe(rkBytes, sizeof(rkBytes));
}

static RW_AKS_NOINLINE void
rw_aes256_encrypt_block(const struct RwAes256Ctx *ctx, const uint8_t in[16], uint8_t out[16])
{
	uint16_t q[8];
	rw_aes_load_block(in, q);
	for (uint32_t b = 0u; b < 8u; b++) {
		q[b] ^= ctx->rk[0][b];
	}
	for (uint32_t r = 1u; r < 14u; r++) {
		rw_aes_subbytes(q);
		rw_aes_shiftrows(q);
		rw_aes_mixcolumns(q);
		for (uint32_t b = 0u; b < 8u; b++) {
			q[b] ^= ctx->rk[r][b];
		}
	}
	rw_aes_subbytes(q);
	rw_aes_shiftrows(q);
	for (uint32_t b = 0u; b < 8u; b++) {
		q[b] ^= ctx->rk[14][b];
	}
	rw_aes_store_block(q, out);
	rw_aks_wipe(q, sizeof(q));
}

static RW_AKS_NOINLINE void
rw_aes256_decrypt_block(const struct RwAes256Ctx *ctx, const uint8_t in[16], uint8_t out[16])
{
	uint16_t q[8];
	rw_aes_load_block(in, q);
	for (uint32_t b = 0u; b < 8u; b++) {
		q[b] ^= ctx->rk[14][b];
	}
	for (uint32_t r = 13u; r >= 1u; r--) {
		rw_aes_inv_shiftrows(q);
		rw_aes_inv_subbytes(q);
		for (uint32_t b = 0u; b < 8u; b++) {
			q[b] ^= ctx->rk[r][b];
		}
		rw_aes_inv_mixcolumns(q);
	}
	rw_aes_inv_shiftrows(q);
	rw_aes_inv_subbytes(q);
	for (uint32_t b = 0u; b < 8u; b++) {
		q[b] ^= ctx->rk[0][b];
	}
	rw_aes_store_block(q, out);
	rw_aks_wipe(q, sizeof(q));
}

/* RFC 3394 AES-256 Key Wrap / Unwrap */
static inline void
rw_kw_xor_counter(uint8_t a[8], uint64_t t)
{
	for (int i = 7; i >= 0; i--) {
		a[i] ^= (uint8_t)t;
		t >>= 8;
	}
}

static inline bool
rw_kw_len_valid(size_t plainLen)
{
	return plainLen >= 16u && plainLen <= RW_AKS_MAX_WRAP_KEY && (plainLen & 7u) == 0u;
}

static inline int
rw_aes256_kw_wrap(const uint8_t kek[32], const uint8_t *in, size_t n, uint8_t *out)
{
	static const uint8_t kIv[8] = { 0xa6u, 0xa6u, 0xa6u, 0xa6u, 0xa6u, 0xa6u, 0xa6u, 0xa6u };
	struct RwAes256Ctx ctx;
	uint8_t b[16];
	size_t words;

	if (!rw_kw_len_valid(n)) {
		return -1;
	}
	words = n / 8u;
	rw_aes256_init(&ctx, kek);
	memmove(out + 8u, in, n);
	memcpy(b, kIv, 8u);
	for (uint64_t j = 0u; j < 6u; j++) {
		for (size_t i = 1u; i <= words; i++) {
			memcpy(b + 8u, out + 8u * i, 8u);
			rw_aes256_encrypt_block(&ctx, b, b);
			memcpy(out + 8u * i, b + 8u, 8u);
			rw_kw_xor_counter(b, (uint64_t)words * j + (uint64_t)i);
		}
	}
	memcpy(out, b, 8u);
	rw_aks_wipe(b, sizeof(b));
	rw_aks_wipe(&ctx, sizeof(ctx));
	return 0;
}

static inline int
rw_aes256_kw_unwrap(const uint8_t kek[32], const uint8_t *in, size_t n, uint8_t *out)
{
	static const uint8_t kIv[8] = { 0xa6u, 0xa6u, 0xa6u, 0xa6u, 0xa6u, 0xa6u, 0xa6u, 0xa6u };
	struct RwAes256Ctx ctx;
	uint8_t b[16];
	size_t words;
	bool ok;

	if (n < RW_AKS_KW_OVERHEAD || !rw_kw_len_valid(n - RW_AKS_KW_OVERHEAD)) {
		return -1;
	}
	words = (n - RW_AKS_KW_OVERHEAD) / 8u;
	rw_aes256_init(&ctx, kek);
	memcpy(b, in, 8u);
	memmove(out, in + 8u, n - 8u);
	for (uint64_t j = 6u; j-- > 0u;) {
		for (size_t i = words; i >= 1u; i--) {
			rw_kw_xor_counter(b, (uint64_t)words * j + (uint64_t)i);
			memcpy(b + 8u, out + 8u * (i - 1u), 8u);
			rw_aes256_decrypt_block(&ctx, b, b);
			memcpy(out + 8u * (i - 1u), b + 8u, 8u);
		}
	}
	ok = rw_aks_ct_eq(b, kIv, 8u);
	rw_aks_wipe(b, sizeof(b));
	rw_aks_wipe(&ctx, sizeof(ctx));
	if (!ok) {
		rw_aks_wipe(out, n - 8u);
		return -1;
	}
	return 0;
}

/* =========================================================================
 * Pure-Integer Blake2b (RFC 7693) & Argon2id v1.3 (RFC 9106)
 * ========================================================================= */

struct RwBlake2bCtx {
	uint64_t h[8];
	uint64_t t[2];
	uint8_t  buf[128];
	size_t   bufLen;
	size_t   outLen;
};

static RW_AKS_NOINLINE void
rw_blake2b_compress(struct RwBlake2bCtx *ctx, const uint8_t block[128], bool isLast)
{
	static const uint64_t iv[8] = {
		0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
		0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
		0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
		0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
	};
	static const uint8_t sigma[12][16] = {
		{  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
		{ 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
		{ 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
		{  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
		{  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
		{  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
		{ 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
		{ 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
		{  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
		{ 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 },
		{  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
		{ 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
	};
	uint64_t v[16], m[16];
	for (uint32_t i = 0u; i < 8u; i++) {
		v[i] = ctx->h[i];
		v[i + 8u] = iv[i];
	}
	v[12] ^= ctx->t[0];
	v[13] ^= ctx->t[1];
	if (isLast) {
		v[14] = ~v[14];
	}
	for (uint32_t i = 0u; i < 16u; i++) {
		m[i] = rw_aks_load64_le(block + (size_t)i * 8u);
	}
#define RW_B2B_G(a, b, c, d, x, y) do { \
	v[a] += v[b] + (x); v[d] = rw_aks_rotr64(v[d] ^ v[a], 32u); \
	v[c] += v[d];       v[b] = rw_aks_rotr64(v[b] ^ v[c], 24u); \
	v[a] += v[b] + (y); v[d] = rw_aks_rotr64(v[d] ^ v[a], 16u); \
	v[c] += v[d];       v[b] = rw_aks_rotr64(v[b] ^ v[c], 63u); \
} while (0)
	for (uint32_t r = 0u; r < 12u; r++) {
		const uint8_t *s = sigma[r];
		RW_B2B_G(0, 4,  8, 12, m[s[ 0]], m[s[ 1]]);
		RW_B2B_G(1, 5,  9, 13, m[s[ 2]], m[s[ 3]]);
		RW_B2B_G(2, 6, 10, 14, m[s[ 4]], m[s[ 5]]);
		RW_B2B_G(3, 7, 11, 15, m[s[ 6]], m[s[ 7]]);
		RW_B2B_G(0, 5, 10, 15, m[s[ 8]], m[s[ 9]]);
		RW_B2B_G(1, 6, 11, 12, m[s[10]], m[s[11]]);
		RW_B2B_G(2, 7,  8, 13, m[s[12]], m[s[13]]);
		RW_B2B_G(3, 4,  9, 14, m[s[14]], m[s[15]]);
	}
#undef RW_B2B_G
	for (uint32_t i = 0u; i < 8u; i++) {
		ctx->h[i] ^= v[i] ^ v[i + 8u];
	}
	rw_aks_wipe(v, sizeof(v));
	rw_aks_wipe(m, sizeof(m));
}

static inline void
rw_blake2b_init(struct RwBlake2bCtx *ctx, size_t outLen)
{
	static const uint64_t iv[8] = {
		0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
		0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
		0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
		0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
	};
	for (uint32_t i = 0u; i < 8u; i++) {
		ctx->h[i] = iv[i];
	}
	ctx->h[0] ^= 0x01010000ULL ^ (uint64_t)outLen;
	ctx->t[0] = 0u;
	ctx->t[1] = 0u;
	ctx->bufLen = 0u;
	ctx->outLen = outLen;
}

static inline void
rw_blake2b_update(struct RwBlake2bCtx *ctx, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	while (len > 0u) {
		if (ctx->bufLen == 128u) {
			ctx->t[0] += 128u;
			if (ctx->t[0] < 128u) {
				ctx->t[1]++;
			}
			rw_blake2b_compress(ctx, ctx->buf, false);
			ctx->bufLen = 0u;
		}
		size_t take = 128u - ctx->bufLen;
		if (take > len) {
			take = len;
		}
		memcpy(ctx->buf + ctx->bufLen, p, take);
		ctx->bufLen += take;
		p += take;
		len -= take;
	}
}

static inline void
rw_blake2b_update_u32le(struct RwBlake2bCtx *ctx, uint32_t v)
{
	uint8_t b[4];
	rw_aks_store32_le(b, v);
	rw_blake2b_update(ctx, b, 4u);
}

static inline void
rw_blake2b_final(struct RwBlake2bCtx *ctx, uint8_t *out)
{
	uint8_t full[64];
	ctx->t[0] += (uint64_t)ctx->bufLen;
	if (ctx->t[0] < (uint64_t)ctx->bufLen) {
		ctx->t[1]++;
	}
	if (ctx->bufLen < 128u) {
		memset(ctx->buf + ctx->bufLen, 0, 128u - ctx->bufLen);
	}
	rw_blake2b_compress(ctx, ctx->buf, true);
	for (uint32_t i = 0u; i < 8u; i++) {
		rw_aks_store64_le(full + (size_t)i * 8u, ctx->h[i]);
	}
	memcpy(out, full, ctx->outLen);
	rw_aks_wipe(full, sizeof(full));
	rw_aks_wipe(ctx, sizeof(*ctx));
}

static inline void
rw_argon2_hprime(uint8_t *out, uint32_t outLen, const uint8_t *in, size_t inLen)
{
	struct RwBlake2bCtx c;
	if (outLen <= 64u) {
		rw_blake2b_init(&c, outLen);
		rw_blake2b_update_u32le(&c, outLen);
		rw_blake2b_update(&c, in, inLen);
		rw_blake2b_final(&c, out);
		return;
	}
	uint8_t v[64];
	rw_blake2b_init(&c, 64u);
	rw_blake2b_update_u32le(&c, outLen);
	rw_blake2b_update(&c, in, inLen);
	rw_blake2b_final(&c, v);
	memcpy(out, v, 32u);
	out += 32u;
	uint32_t rem = outLen - 32u;
	while (rem > 64u) {
		rw_blake2b_init(&c, 64u);
		rw_blake2b_update(&c, v, 64u);
		rw_blake2b_final(&c, v);
		memcpy(out, v, 32u);
		out += 32u;
		rem -= 32u;
	}
	rw_blake2b_init(&c, rem);
	rw_blake2b_update(&c, v, 64u);
	rw_blake2b_final(&c, out);
	rw_aks_wipe(v, sizeof(v));
}

static inline uint64_t
rw_argon2_fblamka(uint64_t x, uint64_t y)
{
	uint64_t m = (uint64_t)(uint32_t)x * (uint64_t)(uint32_t)y;
	return x + y + (m << 1);
}

static inline void
rw_argon2_p_round(uint64_t *v0, uint64_t *v1, uint64_t *v2, uint64_t *v3,
    uint64_t *v4, uint64_t *v5, uint64_t *v6, uint64_t *v7,
    uint64_t *v8, uint64_t *v9, uint64_t *v10, uint64_t *v11,
    uint64_t *v12, uint64_t *v13, uint64_t *v14, uint64_t *v15)
{
#define RW_A2_GB(a, b, c, d) do { \
	*(a) = rw_argon2_fblamka(*(a), *(b)); *(d) = rw_aks_rotr64(*(d) ^ *(a), 32u); \
	*(c) = rw_argon2_fblamka(*(c), *(d)); *(b) = rw_aks_rotr64(*(b) ^ *(c), 24u); \
	*(a) = rw_argon2_fblamka(*(a), *(b)); *(d) = rw_aks_rotr64(*(d) ^ *(a), 16u); \
	*(c) = rw_argon2_fblamka(*(c), *(d)); *(b) = rw_aks_rotr64(*(b) ^ *(c), 63u); \
} while (0)
	RW_A2_GB(v0, v4,  v8, v12);
	RW_A2_GB(v1, v5,  v9, v13);
	RW_A2_GB(v2, v6, v10, v14);
	RW_A2_GB(v3, v7, v11, v15);
	RW_A2_GB(v0, v5, v10, v15);
	RW_A2_GB(v1, v6, v11, v12);
	RW_A2_GB(v2, v7,  v8, v13);
	RW_A2_GB(v3, v4,  v9, v14);
#undef RW_A2_GB
}

static RW_AKS_NOINLINE void
rw_argon2_g(uint64_t dst[128], const uint64_t x[128], const uint64_t y[128], bool xorDst)
{
	uint64_t r[128];
	uint64_t z[128];
	for (uint32_t i = 0u; i < 128u; i++) {
		r[i] = x[i] ^ y[i];
		z[i] = r[i];
	}
	/* Row-wise P */
	for (uint32_t i = 0u; i < 8u; i++) {
		uint64_t *row = &z[i * 16u];
		rw_argon2_p_round(
		    &row[ 0], &row[ 1], &row[ 2], &row[ 3], &row[ 4], &row[ 5], &row[ 6], &row[ 7],
		    &row[ 8], &row[ 9], &row[10], &row[11], &row[12], &row[13], &row[14], &row[15]);
	}
	/* Column-wise P */
	for (uint32_t i = 0u; i < 8u; i++) {
		uint32_t c = i * 2u;
		rw_argon2_p_round(
		    &z[c +   0u], &z[c +   1u], &z[c +  16u], &z[c +  17u],
		    &z[c +  32u], &z[c +  33u], &z[c +  48u], &z[c +  49u],
		    &z[c +  64u], &z[c +  65u], &z[c +  80u], &z[c +  81u],
		    &z[c +  96u], &z[c +  97u], &z[c + 112u], &z[c + 113u]);
	}
	if (xorDst) {
		for (uint32_t i = 0u; i < 128u; i++) {
			dst[i] ^= z[i] ^ r[i];
		}
	} else {
		for (uint32_t i = 0u; i < 128u; i++) {
			dst[i] = z[i] ^ r[i];
		}
	}
	rw_aks_wipe(r, sizeof(r));
	rw_aks_wipe(z, sizeof(z));
}

static inline void
rw_argon2_next_addrs(uint64_t addrs[128], uint64_t inputBlk[128])
{
	uint64_t zero[128];
	uint64_t tmp[128];
	memset(zero, 0, sizeof(zero));
	inputBlk[6]++;
	rw_argon2_g(tmp, zero, inputBlk, false);
	rw_argon2_g(addrs, zero, tmp, false);
	rw_aks_wipe(tmp, sizeof(tmp));
}

/*
 * Full RFC 9106 Argon2id v1.3 (supports lanes p = 1..4, optional key & ad for RFC 9106 s5.3 KAT).
 * work must hold at least ((memKiB / (4*lanes)) * 4 * lanes) * 1024 bytes.
 */
static RW_AKS_NOINLINE bool
rw_argon2id_ex(uint8_t *out, uint32_t outLen, void *work, uint32_t memKiB, uint32_t passes,
    uint32_t lanes, const uint8_t *pass, size_t passLen, const uint8_t *salt, size_t saltLen,
    const uint8_t *secret, size_t secretLen, const uint8_t *ad, size_t adLen)
{
	if (out == NULL || work == NULL || outLen < 4u || outLen > 64u ||
	    lanes < 1u || lanes > 4u || passes < 1u || memKiB < 8u * lanes) {
		return false;
	}
	uint32_t segLen = memKiB / (4u * lanes);
	uint32_t laneLen = segLen * 4u;
	uint32_t totalBlocks = laneLen * lanes;
	uint64_t *blocks = (uint64_t *)work;

	/* Step 1: H_0 */
	struct RwBlake2bCtx c;
	uint8_t h0[72]; /* 64B H_0 + 4B index + 4B lane */
	rw_blake2b_init(&c, 64u);
	rw_blake2b_update_u32le(&c, lanes);
	rw_blake2b_update_u32le(&c, outLen);
	rw_blake2b_update_u32le(&c, memKiB);
	rw_blake2b_update_u32le(&c, passes);
	rw_blake2b_update_u32le(&c, 0x13u); /* version 1.3 */
	rw_blake2b_update_u32le(&c, 2u);    /* Argon2id */
	rw_blake2b_update_u32le(&c, (uint32_t)passLen);
	if (passLen > 0u) {
		rw_blake2b_update(&c, pass, passLen);
	}
	rw_blake2b_update_u32le(&c, (uint32_t)saltLen);
	if (saltLen > 0u) {
		rw_blake2b_update(&c, salt, saltLen);
	}
	rw_blake2b_update_u32le(&c, (uint32_t)secretLen);
	if (secretLen > 0u) {
		rw_blake2b_update(&c, secret, secretLen);
	}
	rw_blake2b_update_u32le(&c, (uint32_t)adLen);
	if (adLen > 0u) {
		rw_blake2b_update(&c, ad, adLen);
	}
	rw_blake2b_final(&c, h0);

	/* Step 2: Initial blocks B[lane][0] and B[lane][1] */
	uint8_t blkBytes[1024];
	for (uint32_t lane = 0u; lane < lanes; lane++) {
		rw_aks_store32_le(h0 + 68u, lane);
		for (uint32_t idx = 0u; idx < 2u; idx++) {
			rw_aks_store32_le(h0 + 64u, idx);
			rw_argon2_hprime(blkBytes, 1024u, h0, 72u);
			uint64_t *dst = &blocks[((size_t)lane * laneLen + idx) * 128u];
#if defined(__clang__)
#pragma clang loop vectorize(disable) unroll(disable)
#endif
			for (uint32_t w = 0u; w < 128u; w++) {
				dst[w] = rw_aks_load64_le(blkBytes + (size_t)w * 8u);
			}
		}
	}

	/* Step 3: Fill segments */
	uint64_t addrs[128];
	uint64_t inputBlk[128];
	for (uint32_t passIdx = 0u; passIdx < passes; passIdx++) {
		for (uint32_t slice = 0u; slice < 4u; slice++) {
			bool dataIndep = (passIdx == 0u && slice < 2u);
			for (uint32_t lane = 0u; lane < lanes; lane++) {
				uint32_t startIdx = (passIdx == 0u && slice == 0u) ? 2u : 0u;
				uint32_t curOff = slice * segLen + startIdx;
				uint32_t prevOff = (curOff == 0u) ? (laneLen - 1u) : (curOff - 1u);
				if (dataIndep) {
					memset(inputBlk, 0, sizeof(inputBlk));
					inputBlk[0] = passIdx;
					inputBlk[1] = lane;
					inputBlk[2] = slice;
					inputBlk[3] = totalBlocks;
					inputBlk[4] = passes;
					inputBlk[5] = 2u; /* Argon2id */
					inputBlk[6] = 0u;
					rw_argon2_next_addrs(addrs, inputBlk);
				}
				for (uint32_t index = startIdx; index < segLen; index++) {
					uint64_t pseudoRand;
					if (dataIndep) {
						uint32_t posInAddr = index & 127u;
						if (index > 0u && posInAddr == 0u) {
							rw_argon2_next_addrs(addrs, inputBlk);
						}
						pseudoRand = addrs[posInAddr];
					} else {
						pseudoRand = blocks[((size_t)lane * laneLen + prevOff) * 128u];
					}
					uint32_t j1 = (uint32_t)pseudoRand;
					uint32_t j2 = (uint32_t)(pseudoRand >> 32);
					uint32_t refLane = (passIdx == 0u && slice == 0u) ? lane : (j2 % lanes);
					uint32_t area;
					if (passIdx == 0u) {
						if (slice == 0u) {
							area = index - 1u;
						} else if (refLane == lane) {
							area = slice * segLen + index - 1u;
						} else {
							area = slice * segLen - (index == 0u ? 1u : 0u);
						}
					} else {
						if (refLane == lane) {
							area = laneLen - segLen + index - 1u;
						} else {
							area = laneLen - segLen - (index == 0u ? 1u : 0u);
						}
					}
					uint64_t x = ((uint64_t)j1 * (uint64_t)j1) >> 32;
					uint64_t y = ((uint64_t)area * x) >> 32;
					uint32_t z = area - 1u - (uint32_t)y;
					uint32_t startPos = (passIdx != 0u && slice != 3u) ? (slice + 1u) * segLen : 0u;
					uint32_t refIdx = (startPos + z) % laneLen;

					uint64_t *dst = &blocks[((size_t)lane * laneLen + curOff) * 128u];
					const uint64_t *prevPtr = &blocks[((size_t)lane * laneLen + prevOff) * 128u];
					const uint64_t *refPtr = &blocks[((size_t)refLane * laneLen + refIdx) * 128u];
					rw_argon2_g(dst, prevPtr, refPtr, passIdx > 0u);

					prevOff = curOff;
					curOff++;
				}
			}
		}
	}

	/* Step 4: Finalize by XORing last blocks of all lanes */
	uint64_t finalBlk[128];
	memcpy(finalBlk, &blocks[((size_t)laneLen - 1u) * 128u], sizeof(finalBlk));
	for (uint32_t lane = 1u; lane < lanes; lane++) {
		const uint64_t *lastPtr = &blocks[((size_t)lane * laneLen + (laneLen - 1u)) * 128u];
#if defined(__clang__)
#pragma clang loop vectorize(disable)
#endif
		for (uint32_t w = 0u; w < 128u; w++) {
			finalBlk[w] ^= lastPtr[w];
		}
	}
#if defined(__clang__)
#pragma clang loop vectorize(disable)
#endif
	for (uint32_t w = 0u; w < 128u; w++) {
		rw_aks_store64_le(blkBytes + (size_t)w * 8u, finalBlk[w]);
	}
	rw_argon2_hprime(out, outLen, blkBytes, 1024u);

	rw_aks_wipe(h0, sizeof(h0));
	rw_aks_wipe(blkBytes, sizeof(blkBytes));
	rw_aks_wipe(addrs, sizeof(addrs));
	rw_aks_wipe(inputBlk, sizeof(inputBlk));
	rw_aks_wipe(finalBlk, sizeof(finalBlk));
	rw_aks_wipe(work, (size_t)totalBlocks * 1024u);
	return true;
}

/* =========================================================================
 * Startup Crypto Known-Answer Tests (FIPS 197 C.3, RFC 3394 s4.6,
 * RFC 7914 s11, RFC 9106 s5.3)
 * ========================================================================= */

static RW_AKS_NOINLINE bool
rw_aks_crypto_selftest(void *work32KiB)
{
	/* 1. SHA-256("abc") */
	{
		static const uint8_t exp[32] = {
			0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
			0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
			0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
			0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
		};
		uint8_t out[32];
		struct RwSha256Ctx c;
		rw_sha256_init(&c);
		rw_sha256_update(&c, "abc", 3u);
		rw_sha256_final(&c, out);
		if (!rw_aks_ct_eq(out, exp, 32u)) {
			return false;
		}
	}

	/* 2. FIPS 197 Appendix C.3 AES-256 encrypt & decrypt */
	{
		static const uint8_t plain[16] = {
			0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
			0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
		};
		static const uint8_t exp[16] = {
			0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
			0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89,
		};
		uint8_t key[32], ct[16], pt[16];
		struct RwAes256Ctx ctx;
		for (uint32_t i = 0u; i < 32u; i++) {
			key[i] = (uint8_t)i;
		}
		rw_aes256_init(&ctx, key);
		rw_aes256_encrypt_block(&ctx, plain, ct);
		if (!rw_aks_ct_eq(ct, exp, 16u)) {
			return false;
		}
		rw_aes256_decrypt_block(&ctx, ct, pt);
		if (!rw_aks_ct_eq(pt, plain, 16u)) {
			return false;
		}
	}

	/* 3. RFC 3394 Section 4.6 (256-bit KEK, 256-bit Key Data) + tamper rejection */
	{
		static const uint8_t data[32] = {
			0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
			0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
			0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
			0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		};
		static const uint8_t exp[40] = {
			0x28, 0xc9, 0xf4, 0x04, 0xc4, 0xb8, 0x10, 0xf4,
			0xcb, 0xcc, 0xb3, 0x5c, 0xfb, 0x87, 0xf8, 0x26,
			0x3f, 0x57, 0x86, 0xe2, 0xd8, 0x0e, 0xd3, 0x26,
			0xcb, 0xc7, 0xf0, 0xe7, 0x1a, 0x99, 0xf4, 0x3b,
			0xfb, 0x98, 0x8b, 0x9b, 0x7a, 0x02, 0xdd, 0x21,
		};
		uint8_t kek[32], wrapped[40], unwrapped[32], bad[40];
		for (uint32_t i = 0u; i < 32u; i++) {
			kek[i] = (uint8_t)i;
		}
		if (rw_aes256_kw_wrap(kek, data, 32u, wrapped) != 0 || !rw_aks_ct_eq(wrapped, exp, 40u)) {
			return false;
		}
		if (rw_aes256_kw_unwrap(kek, wrapped, 40u, unwrapped) != 0 || !rw_aks_ct_eq(unwrapped, data, 32u)) {
			return false;
		}
		memcpy(bad, wrapped, 40u);
		bad[20] ^= 0x01u;
		if (rw_aes256_kw_unwrap(kek, bad, 40u, unwrapped) == 0) {
			return false;
		}
	}

	/* 4. RFC 7914 Section 11 PBKDF2-HMAC-SHA256("passwd", "salt", c=1, dkLen=64) */
	{
		static const uint8_t exp[64] = {
			0x55, 0xac, 0x04, 0x6e, 0x56, 0xe3, 0x08, 0x9f,
			0xec, 0x16, 0x91, 0xc2, 0x25, 0x44, 0xb6, 0x05,
			0xf9, 0x41, 0x85, 0x21, 0x6d, 0xde, 0x04, 0x65,
			0xe6, 0x8b, 0x9d, 0x57, 0xc2, 0x0d, 0xac, 0xbc,
			0x49, 0xca, 0x9c, 0xcc, 0xf1, 0x79, 0xb6, 0x45,
			0x99, 0x16, 0x64, 0xb3, 0x9d, 0x77, 0xef, 0x31,
			0x7c, 0x71, 0xb8, 0x45, 0xb1, 0xe3, 0x0b, 0xd5,
			0x09, 0x11, 0x20, 0x41, 0xd3, 0xa1, 0x97, 0x83,
		};
		uint8_t out[64];
		rw_pbkdf2_hmac_sha256((const uint8_t *)"passwd", 6u, (const uint8_t *)"salt", 4u, 1u, out, 64u);
		if (!rw_aks_ct_eq(out, exp, 64u)) {
			return false;
		}
	}

	/* 5. RFC 9106 Section 5.3 Argon2id (t=3, m=32 KiB, p=4, tag=32B) */
	if (work32KiB != NULL) {
		static const uint8_t exp[32] = {
			0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c,
			0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53, 0xc9,
			0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e,
			0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01, 0xe6, 0x59,
		};
		uint8_t pwd[32], salt[16], sec[8], ad[12], out[32];
		memset(pwd, 0x01, sizeof(pwd));
		memset(salt, 0x02, sizeof(salt));
		memset(sec, 0x03, sizeof(sec));
		memset(ad, 0x04, sizeof(ad));
		if (!rw_argon2id_ex(out, 32u, work32KiB, 32u, 3u, 4u,
		    pwd, sizeof(pwd), salt, sizeof(salt), sec, sizeof(sec), ad, sizeof(ad))) {
			return false;
		}
		if (!rw_aks_ct_eq(out, exp, 32u)) {
			return false;
		}
	}
	return true;
}

/* =========================================================================
 * Backoff Schedule, State Flags, DER Codec, Verify Parser
 * ========================================================================= */

/* Apple Platform Security backoff schedule; NEVER triggers wipe */
static inline uint32_t
rw_aks_delay_after(uint32_t failedAttempts)
{
	if (failedAttempts < 5u) {
		return 0u;
	}
	switch (failedAttempts) {
	case 5u:  return 60u;
	case 6u:  return 5u * 60u;
	case 7u:
	case 8u:  return 15u * 60u;
	default:  return 60u * 60u;
	}
}

static inline uint32_t
rw_aks_seconds_blocked(uint64_t nowNs, uint64_t untilNs)
{
	if (untilNs == 0u || nowNs >= untilNs) {
		return 0u;
	}
	uint64_t rem = untilNs - nowNs;
	return (uint32_t)((rem + 1000000000ULL - 1ULL) / 1000000000ULL);
}

static inline uint32_t
rw_aks_state_flags(bool hasPasscode, bool locked, bool unlockedOnce, bool damaged)
{
	if (damaged) {
		return RW_AKS_STATE_LOCKED;
	}
	if (!hasPasscode) {
		return RW_AKS_STATE_NOPASSCODE | RW_AKS_STATE_UNLOCKED_ONCE;
	}
	return (locked ? RW_AKS_STATE_LOCKED : 0u) |
	       (unlockedOnce ? RW_AKS_STATE_UNLOCKED_ONCE : 0u);
}

static inline uint32_t
rw_aks_lock_state(bool hasPasscode, bool locked, bool damaged)
{
	if (damaged) {
		return RW_AKS_LOCK_LOCKED;
	}
	if (!hasPasscode) {
		return RW_AKS_LOCK_DISABLED;
	}
	return locked ? RW_AKS_LOCK_LOCKED : RW_AKS_LOCK_UNLOCKED;
}

/* Map iOS Keychain protection class -> tier (A/B/C/P/D or INVALID) */
static inline int
rw_aks_class_to_tier(uint32_t keyClass)
{
	switch (keyClass) {
	case 1u:  /* kAKSKeyClassA */
	case 6u:  /* ak  - WhenUnlocked */
	case 9u:  /* aku - WhenUnlockedThisDeviceOnly */
		return RW_AKS_TIER_A;
	case 2u:  /* kAKSKeyClassB */
		return RW_AKS_TIER_B;
	case 3u:  /* kAKSKeyClassC */
	case 7u:  /* ck  - AfterFirstUnlock */
	case 10u: /* cku - AfterFirstUnlockThisDeviceOnly */
		return RW_AKS_TIER_C;
	case 12u: /* akpu - WhenPasscodeSetThisDeviceOnly */
		return RW_AKS_TIER_P;
	case 4u:  /* kAKSKeyClassD */
	case 8u:  /* dk  - Always */
	case 11u: /* dku - AlwaysThisDeviceOnly */
		return RW_AKS_TIER_D;
	default:
		return RW_AKS_TIER_INVALID;
	}
}

/* Append DER SEQUENCE { UTF8String key, INTEGER value } supporting arbitrary unsigned 32-bit values */
static inline size_t
rw_aks_der_put_u32(uint8_t *buf, size_t off, const char *key, uint32_t value)
{
	size_t klen = strlen(key);
	uint8_t ibuf[5];
	size_t ilen = 0u;

	if (value == 0u) {
		ibuf[0] = 0u;
		ilen = 1u;
	} else {
		uint8_t tmp[4];
		size_t n = 0u;
		uint32_t v = value;
		while (v > 0u) {
			tmp[n++] = (uint8_t)(v & 0xffu);
			v >>= 8;
		}
		if ((tmp[n - 1u] & 0x80u) != 0u) {
			ibuf[ilen++] = 0u; /* positive ASN.1 DER INTEGER leading zero */
		}
		while (n-- > 0u) {
			ibuf[ilen++] = tmp[n];
		}
	}

	buf[off++] = 0x30u;
	buf[off++] = (uint8_t)(2u + klen + 2u + ilen);
	buf[off++] = 0x0cu;
	buf[off++] = (uint8_t)klen;
	memcpy(buf + off, key, klen);
	off += klen;
	buf[off++] = 0x02u;
	buf[off++] = (uint8_t)ilen;
	memcpy(buf + off, ibuf, ilen);
	off += ilen;
	return off;
}

/* Append DER SEQUENCE { UTF8String key, INTEGER value } for signed 32-bit values (canonical minimal DER) */
static inline size_t
rw_aks_der_put_i32(uint8_t *buf, size_t off, const char *key, int32_t value)
{
	if (value >= 0) {
		return rw_aks_der_put_u32(buf, off, key, (uint32_t)value);
	}
	size_t klen = strlen(key);
	uint32_t u = (uint32_t)value;
	uint8_t raw[4] = {
		(uint8_t)(u >> 24),
		(uint8_t)(u >> 16),
		(uint8_t)(u >> 8),
		(uint8_t)(u & 0xffu),
	};
	/* Strip redundant leading 0xFF bytes while next byte still carries sign bit 0x80 */
	size_t start = 0u;
	while (start < 3u && raw[start] == 0xffu && (raw[start + 1u] & 0x80u) != 0u) {
		start++;
	}
	size_t ilen = 4u - start;
	buf[off++] = 0x30u;
	buf[off++] = (uint8_t)(2u + klen + 2u + ilen);
	buf[off++] = 0x0cu;
	buf[off++] = (uint8_t)klen;
	memcpy(buf + off, key, klen);
	off += klen;
	buf[off++] = 0x02u;
	buf[off++] = (uint8_t)ilen;
	memcpy(buf + off, raw + start, ilen);
	off += ilen;
	return off;
}

static inline size_t
rw_aks_der_finish_set(uint8_t *buf, size_t endOff)
{
	size_t body = endOff - 4u;
	if (body < 128u) {
		buf[0] = 0x31u;
		buf[1] = (uint8_t)body;
		memmove(buf + 2u, buf + 4u, body);
		return body + 2u;
	}
	if (body < 256u) {
		buf[0] = 0x31u;
		buf[1] = 0x81u;
		buf[2] = (uint8_t)body;
		memmove(buf + 3u, buf + 4u, body);
		return body + 3u;
	}
	buf[0] = 0x31u;
	buf[1] = 0x82u;
	buf[2] = (uint8_t)(body >> 8);
	buf[3] = (uint8_t)body;
	return body + 4u;
}

/*
 * Device / extended / internal state DER (selectors 0x11, 0x23, 0x8e):
 *   buf must be >= 224 bytes.
 *   Includes 23G90 dasd _AKSIdentityGetSessionTimeWindows keys:
 *     "lt"  = 0  (w_locked = 0 s)
 *     "cxw" = -1 (0x02 0x01 0xff -> signed -1 / unlimited window; omitting "cxw"
 *                 causes dasd to default to 0 and mark Expired=1!)
 */
static inline size_t
rw_aks_der_device_state(uint8_t *buf, uint32_t blockedSec, uint32_t flags,
    uint32_t failedAttempts, uint32_t lockState, bool graceSet)
{
	size_t off = 4u;
	off = rw_aks_der_put_u32(buf, off, "sb", blockedSec);
	off = rw_aks_der_put_u32(buf, off, "sr", 0u);
	off = rw_aks_der_put_u32(buf, off, "ss", flags);
	off = rw_aks_der_put_u32(buf, off, "sas", 0u);
	off = rw_aks_der_put_u32(buf, off, "sfa", failedAttempts);
	off = rw_aks_der_put_u32(buf, off, "sgs", 0u);
	off = rw_aks_der_put_u32(buf, off, "sls", lockState);
	off = rw_aks_der_put_u32(buf, off, "sgpe", graceSet ? 1u : 0u);
	off = rw_aks_der_put_u32(buf, off, "srcd", 0u);
	off = rw_aks_der_put_u32(buf, off, "lt", 0u);
	off = rw_aks_der_put_i32(buf, off, "cxw", -1);
	return rw_aks_der_finish_set(buf, off);
}

/* Configuration DER (selector 31): buf must be >= 64 bytes */
static inline size_t
rw_aks_der_configuration(uint8_t *buf, uint32_t gracePeriod)
{
	size_t off = 4u;
	off = rw_aks_der_put_u32(buf, off, "bd", 0u);
	off = rw_aks_der_put_u32(buf, off, "gp", gracePeriod);
	off = rw_aks_der_put_u32(buf, off, "mua", RW_AKS_MAX_UNLOCK_ATTEMPTS);
	return rw_aks_der_finish_set(buf, off);
}

/*
 * 23G90 selector 0x8b (_aks_memento_get_state, entitlement "com.apple.keystore.memento"):
 * Decoded by AppleKeyStore.framework memento_decode (0x1e4b2a5bc) via 4 exact UTF8String keys:
 *   "ses" (0c 03 73 65 73) -> out[0]   u8  (memento session active: 0 = none)
 *   "sfa" (0c 03 73 66 61) -> out[4]   u32 (memento failed attempts: 0)
 *   "mua" (0c 03 6d 75 61) -> out[8]   u32 (memento max unlock attempts: 0)
 *   "ss"  (0c 02 73 73)    -> out[0xc] u32 (memento state / remaining window: 0)
 * Honestly reports no active previous-passcode memento blob without spoofing SEP state.
 * buf must be >= 64 bytes (encodes to 41 bytes <= 4096 B).
 */
static inline size_t
rw_aks_der_memento_state(uint8_t *buf)
{
	size_t off = 4u;
	off = rw_aks_der_put_u32(buf, off, "ses", 0u);
	off = rw_aks_der_put_u32(buf, off, "sfa", 0u);
	off = rw_aks_der_put_u32(buf, off, "mua", 0u);
	off = rw_aks_der_put_u32(buf, off, "ss", 0u);
	return rw_aks_der_finish_set(buf, off);
}

static inline bool
rw_aks_der_next(const uint8_t **p, const uint8_t *end, uint8_t *tag,
    const uint8_t **val, size_t *vlen)
{
	const uint8_t *q = *p;
	if ((size_t)(end - q) < 2u) {
		return false;
	}
	*tag = *q++;
	size_t n = *q++;
	if ((n & 0x80u) != 0u) {
		size_t bytes = n & 0x7fu;
		if (bytes == 0u || bytes > 2u || (size_t)(end - q) < bytes) {
			return false;
		}
		n = 0u;
		while (bytes-- > 0u) {
			n = (n << 8) | *q++;
		}
	}
	if ((size_t)(end - q) < n) {
		return false;
	}
	*val = q;
	*vlen = n;
	*p = q + n;
	return true;
}

/* Parse "gp" integer from selector 30 DER configuration input */
static inline bool
rw_aks_parse_grace_der(const uint8_t *der, size_t size, uint32_t *graceOut)
{
	const uint8_t *p = der;
	const uint8_t *end = der + size;
	const uint8_t *body = NULL;
	size_t bodyLen = 0u;
	uint8_t tag = 0u;
	bool found = false;

	if (der == NULL || !rw_aks_der_next(&p, end, &tag, &body, &bodyLen) ||
	    (tag != 0x31u && tag != 0x30u)) {
		return false;
	}
	p = body;
	end = body + bodyLen;
	while (p < end) {
		const uint8_t *item = NULL, *key = NULL, *num = NULL;
		size_t itemLen = 0u, keyLen = 0u, numLen = 0u;
		uint8_t t1 = 0u, t2 = 0u;
		if (!rw_aks_der_next(&p, end, &tag, &item, &itemLen) || tag != 0x30u) {
			return found;
		}
		const uint8_t *q = item;
		const uint8_t *iend = item + itemLen;
		if (!rw_aks_der_next(&q, iend, &t1, &key, &keyLen) || t1 != 0x0cu ||
		    !rw_aks_der_next(&q, iend, &t2, &num, &numLen) || t2 != 0x02u ||
		    numLen == 0u || numLen > 8u) {
			continue;
		}
		uint64_t v = 0u;
		for (size_t i = 0u; i < numLen; i++) {
			v = (v << 8) | num[i];
		}
		if (keyLen == 2u && key[0] == 'g' && key[1] == 'p') {
			*graceOut = v > RW_AKS_MAX_GRACE ? RW_AKS_MAX_GRACE : (uint32_t)v;
			found = true;
		}
	}
	return found;
}

/*
 * Parse selector 42 (aks_verify_password) 23G90 _aks_pack_data buffer:
 *   [u32 count][u32 len0][slot0 bytes + 4B align pad][u32 len1][slot1 bytes (16B acmRef)]...
 * Fails closed if count < 1, slot0 > RW_AKS_MAX_SECRET, or count >= 2 with truncated/oversized slot1.
 */
static inline bool
rw_aks_parse_verify_packed_ex(const uint8_t *buf, size_t size,
    size_t *offOut, size_t *lenOut, size_t *acmOffOut, size_t *acmLenOut)
{
	if (acmOffOut != NULL) {
		*acmOffOut = 0u;
	}
	if (acmLenOut != NULL) {
		*acmLenOut = 0u;
	}
	if (buf == NULL || offOut == NULL || lenOut == NULL || size < 8u) {
		return false;
	}
	uint32_t count = rw_aks_load32_le(buf);
	uint32_t passLen = rw_aks_load32_le(buf + 4u);
	if (count < 1u || passLen > RW_AKS_MAX_SECRET || (size_t)passLen > size - 8u) {
		return false;
	}
	if (count >= 2u) {
		size_t slot0Padded = ((size_t)passLen + 3u) & ~(size_t)3u;
		size_t slot1Hdr = 8u + slot0Padded;
		if (slot1Hdr > size || size - slot1Hdr < 4u) {
			return false;
		}
		uint32_t acmLen = rw_aks_load32_le(buf + slot1Hdr);
		if (acmLen > RW_AKS_MAX_OPAQUE || (size_t)acmLen > size - (slot1Hdr + 4u)) {
			return false;
		}
		if (acmLen > 0u) {
			if (acmOffOut != NULL) {
				*acmOffOut = slot1Hdr + 4u;
			}
			if (acmLenOut != NULL) {
				*acmLenOut = (size_t)acmLen;
			}
		}
	}
	*offOut = 8u;
	*lenOut = (size_t)passLen;
	return true;
}

static inline bool
rw_aks_parse_verify_packed(const uint8_t *buf, size_t size, size_t *offOut, size_t *lenOut)
{
	return rw_aks_parse_verify_packed_ex(buf, size, offOut, lenOut, NULL, NULL);
}

/* =========================================================================
 * Domain-Separated Key Derivation Helpers
 * ========================================================================= */

static inline void
rw_aks_derive_tier_wrap_key(const uint8_t passcodeKey[32], uint8_t tierIdx, uint8_t out[32])
{
	static const uint8_t kDomain[16] = {
		'R','W','A','K','S','-','T','I','E','R','-','W','R','A','P','1'
	};
	struct RwSha256Ctx c;
	rw_sha256_init(&c);
	rw_sha256_update(&c, kDomain, sizeof(kDomain));
	rw_sha256_update(&c, passcodeKey, 32u);
	rw_sha256_update(&c, &tierIdx, 1u);
	rw_sha256_final(&c, out);
}

static inline void
rw_aks_derive_class_kek(const uint8_t tierRoot[32], uint32_t keyClass, uint8_t out[32])
{
	static const uint8_t kDomain[16] = {
		'R','W','A','K','S','-','C','L','A','S','S','-','K','E','K','1'
	};
	uint8_t clsLe[4];
	struct RwSha256Ctx c;
	rw_aks_store32_le(clsLe, keyClass);
	rw_sha256_init(&c);
	rw_sha256_update(&c, kDomain, sizeof(kDomain));
	rw_sha256_update(&c, tierRoot, 32u);
	rw_sha256_update(&c, clsLe, sizeof(clsLe));
	rw_sha256_final(&c, out);
}

static inline void
rw_aks_record_compute_digest(const struct RwAksRecord *rec, uint8_t out[32])
{
	const uint8_t *raw = (const uint8_t *)rec;
	struct RwSha256Ctx c;
	rw_sha256_init(&c);
	rw_sha256_update(&c, raw + RW_AKS_DIGEST_OFFSET, sizeof(*rec) - RW_AKS_DIGEST_OFFSET);
	rw_sha256_final(&c, out);
}

static inline bool
rw_aks_record_validate(const struct RwAksRecord *rec)
{
	if (rec->magic != RW_AKS_MAGIC || rec->version != RW_AKS_VERSION || rec->generation == 0u) {
		return false;
	}
	if (rec->hasPasscode > 1u || rec->opaqueLength > RW_AKS_MAX_OPAQUE ||
	    rec->gracePeriod > RW_AKS_MAX_GRACE) {
		return false;
	}
	if (rec->hasPasscode != 0u) {
		if ((rec->wrappedTiers & 0x0fu) != 0x0fu) {
			return false;
		}
		if (rec->kdfAlg == RW_AKS_KDF_ARGON2ID) {
			if (rec->kdfMemKiB < RW_AKS_ARGON2_MIN_KIB || rec->kdfMemKiB > RW_AKS_ARGON2_MAX_KIB ||
			    rec->kdfPasses < 1u || rec->kdfPasses > RW_AKS_ARGON2_MAX_PASS) {
				return false;
			}
		} else if (rec->kdfAlg == RW_AKS_KDF_PBKDF2) {
			if (rec->kdfPasses < RW_AKS_PBKDF2_MIN_ITER || rec->kdfPasses > RW_AKS_PBKDF2_MAX_ITER) {
				return false;
			}
		} else {
			return false;
		}
		/* Plaintext A/B/C slots MUST be zeroed whenever a passcode is set */
		if (!rw_aks_is_all_zero((const uint8_t *)rec->plainTier, sizeof(rec->plainTier))) {
			return false;
		}
	} else {
		if (rec->wrappedTiers != 0u) {
			return false;
		}
	}
	uint8_t digest[32];
	rw_aks_record_compute_digest(rec, digest);
	bool ok = rw_aks_ct_eq(digest, rec->digest, 32u);
	rw_aks_wipe(digest, sizeof(digest));
	return ok;
}

/* =========================================================================
 * Injectable Platform Operations & Core KeyStore Engine
 * ========================================================================= */

/* readSlot returns: 0 = read OK, 1 = file does not exist (ENOENT), < 0 = I/O error */
struct RwAksPlatformOps {
	void     *ctx;
	int      (*readSlot)(void *ctx, uint32_t slotIdx, uint8_t buf[RW_AKS_SLOT_SIZE]);
	int      (*writeSlot)(void *ctx, uint32_t slotIdx, const uint8_t buf[RW_AKS_SLOT_SIZE]);
	void     (*randomBytes)(void *ctx, uint8_t *buf, size_t len);
	uint64_t (*uptimeNs)(void *ctx);
	uint64_t (*calendarSec)(void *ctx);
	void    *(*allocBuf)(void *ctx, size_t len);
	void     (*freeBuf)(void *ctx, void *ptr, size_t len);
	bool     (*isStorageWritable)(void *ctx); /* optional; NULL means always writable */
};

struct RwAksKdfParams {
	uint32_t alg;
	uint32_t memKiB;
	uint32_t passes;
	uint8_t  salt[32];
};

typedef bool (*RwAksCopyAcmPassFn)(void *ctx, const uint8_t *extHandle, size_t extLen,
    uint8_t *outBuf, size_t maxLen, size_t *outLen);

/*
 * Uncommitted staged state for 23G90 two-phase change-secret (genOpt != 0):
 *   Stage 1 (kAKSChangeSecretOpts) builds candidate record + tier roots here WITHOUT
 *   writing /private/var/hakios-keybag or mutating live lock state.
 *   Stage 2a (kAKSSaveBag(tempHandle)) serializes pending.record for keybagd.
 *   Stage 2b (kAKSSetSystem(tempHandle)) atomically persists & activates pending state.
 *   Abort   (kAKSUnloadBag(tempHandle) or lock) wipes & discards pending state cleanly.
 */
struct RwAksPendingChange {
	bool               hadPasscode;
	bool               hasNewPasscode;
	uint32_t           newKdfMs;
	uint64_t           baseSecretEpoch;
	struct RwAksRecord record;
	uint8_t            roots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE];
};

struct RwAksStats {
	uint64_t callsOk;
	uint64_t callsErr;
	uint64_t selUnsup;      /* truly unknown/unhandled default: selectors only */
	uint64_t nosepOp;       /* 0x2b __aks_operation honest non-SEP reject */
	uint64_t nosepBak;      /* 0x87 kAKSBakGet honest non-SEP reject */
	uint64_t nosepPeer;     /* 0x39 kAKSRemotePeerGetState honest NotReady */
	uint64_t nosepSe;       /* 0x9b kAKSSEGetPasscodeDerivation honest non-SE reject */
	uint32_t lastErrSel;    /* last selector that returned a genuine callsErr */
	uint32_t lastErrRet;    /* IOReturn of lastErrSel */
	uint32_t lastUnkSel;    /* last unknown selector that hit default: */
	uint32_t reservedPad;
	uint64_t wrapOk;
	uint64_t unwrapOk;
	uint64_t unwrapErr;
	uint64_t verifyOk;
	uint64_t verifyFail;
	uint64_t unlockOk;
	uint64_t unlockFail;
	uint64_t changeOk;
	uint64_t changeAbort;
};

/* Pure-integer non-secret telemetry snapshot for hw.nx789j_aks_stats (populated lock-free across AKS + ACM) */
struct RwAksTelemetrySnap {
	bool              loaded;
	bool              cryptoGood;
	bool              resetRequested;
	bool              damaged;
	bool              hasPasscode;
	uint32_t          sls;
	uint32_t          ss;
	uint32_t          failedAttempts;
	uint32_t          blockedSec;
	uint32_t          gracePeriod;
	uint64_t          generation;
	uint32_t          kdfAlg;
	uint32_t          kdfMemKiB;
	uint32_t          kdfPasses;
	uint32_t          lastKdfMs;
	uint32_t          pendingHandle;
	uint64_t          fullSyncOk;
	uint64_t          fullSyncFb;
	uint64_t          lastWriteUs;
	uint64_t          maxWriteUs;
	uint64_t          permRepairs;
	struct RwAksStats stats;
	uint32_t          acmActive;
	uint64_t          acmPolOk;
	uint64_t          acmPolFail;
	uint64_t          acmBioRej;
	uint64_t          acmSepRej;
	uint64_t          acmSepMask;
};

static inline size_t
rw_aks_format_stats_line(const struct RwAksTelemetrySnap *snap, char *buf, size_t cap)
{
	if (snap == NULL || buf == NULL || cap == 0u) {
		return 0u;
	}
	uint64_t nosepTot = snap->stats.nosepOp + snap->stats.nosepBak +
	    snap->stats.nosepPeer + snap->stats.nosepSe;
	int n;
	if (!snap->loaded) {
		n = snprintf(buf, cap,
		    "state=unloaded crypto=%s reset=%u ops=(ok=%llu,err=%llu,unsup=%llu) "
		    "nosep=%llu(op=%llu,bak=%llu,peer=%llu,se=%llu) "
		    "acm=(act=%u,pol=%llu/%llu,bio_rej=%llu,sep_rej=%llu) acm_sep_mask=0x%llx",
		    snap->cryptoGood ? "ok" : "FAIL",
		    snap->resetRequested ? 1u : 0u,
		    (unsigned long long)snap->stats.callsOk,
		    (unsigned long long)snap->stats.callsErr,
		    (unsigned long long)snap->stats.selUnsup,
		    (unsigned long long)nosepTot,
		    (unsigned long long)snap->stats.nosepOp,
		    (unsigned long long)snap->stats.nosepBak,
		    (unsigned long long)snap->stats.nosepPeer,
		    (unsigned long long)snap->stats.nosepSe,
		    snap->acmActive,
		    (unsigned long long)snap->acmPolOk,
		    (unsigned long long)snap->acmPolFail,
		    (unsigned long long)snap->acmBioRej,
		    (unsigned long long)snap->acmSepRej,
		    (unsigned long long)snap->acmSepMask);
	} else {
		const char *kdfName = (snap->kdfAlg == RW_AKS_KDF_ARGON2ID) ? "argon2id" :
		                      (snap->kdfAlg == RW_AKS_KDF_PBKDF2) ? "pbkdf2" : "none";
		n = snprintf(buf, cap,
		    "bag=%s passcode=%s sls=%u ss=0x%x failed=%u blocked=%u grace=%u gen=%llu "
		    "kdf=%s(%uKiB,%u) last_ms=%u pending=%u fsync=%llu/%llu wr_us=%llu/%llu perm=%llu "
		    "ops=(ok=%llu,err=%llu,unsup=%llu) nosep=%llu(op=%llu,bak=%llu,peer=%llu,se=%llu) "
		    "wrap=(ok=%llu,unw=%llu/%llu) "
		    "auth=(v=%llu/%llu,u=%llu/%llu,chg=%llu/%llu) "
		    "acm=(act=%u,pol=%llu/%llu,bio_rej=%llu,sep_rej=%llu) acm_sep_mask=0x%llx",
		    snap->damaged ? "damaged" : "ok",
		    snap->hasPasscode ? "set" : "none",
		    snap->sls, snap->ss, snap->failedAttempts, snap->blockedSec, snap->gracePeriod,
		    (unsigned long long)snap->generation,
		    kdfName, snap->kdfMemKiB, snap->kdfPasses, snap->lastKdfMs, snap->pendingHandle,
		    (unsigned long long)snap->fullSyncOk,
		    (unsigned long long)snap->fullSyncFb,
		    (unsigned long long)snap->lastWriteUs,
		    (unsigned long long)snap->maxWriteUs,
		    (unsigned long long)snap->permRepairs,
		    (unsigned long long)snap->stats.callsOk,
		    (unsigned long long)snap->stats.callsErr,
		    (unsigned long long)snap->stats.selUnsup,
		    (unsigned long long)nosepTot,
		    (unsigned long long)snap->stats.nosepOp,
		    (unsigned long long)snap->stats.nosepBak,
		    (unsigned long long)snap->stats.nosepPeer,
		    (unsigned long long)snap->stats.nosepSe,
		    (unsigned long long)snap->stats.wrapOk,
		    (unsigned long long)snap->stats.unwrapOk,
		    (unsigned long long)snap->stats.unwrapErr,
		    (unsigned long long)snap->stats.verifyOk,
		    (unsigned long long)snap->stats.verifyFail,
		    (unsigned long long)snap->stats.unlockOk,
		    (unsigned long long)snap->stats.unlockFail,
		    (unsigned long long)snap->stats.changeOk,
		    (unsigned long long)snap->stats.changeAbort,
		    snap->acmActive,
		    (unsigned long long)snap->acmPolOk,
		    (unsigned long long)snap->acmPolFail,
		    (unsigned long long)snap->acmBioRej,
		    (unsigned long long)snap->acmSepRej,
		    (unsigned long long)snap->acmSepMask);
	}
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	if ((snap->stats.callsErr > 0u || snap->stats.selUnsup > 0u) && (size_t)n < cap) {
		int extra = snprintf(buf + (size_t)n, cap - (size_t)n,
		    " diag=(err=0x%x/0x%x,unk=0x%x)",
		    snap->stats.lastErrSel, snap->stats.lastErrRet, snap->stats.lastUnkSel);
		if (extra > 0) {
			n += extra;
		}
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

struct RwAksEngine {
	struct RwAksPlatformOps ops;
	bool     initialized;
	bool     loaded;
	bool     ephemeralReady;
	bool     cryptoGood;
	bool     damaged;
	bool     locked;
	bool     unlockedOnce;
	bool     notifyState;
	bool     resetRequested;
	bool     preferPbkdf2;
	bool     noLegacyHkwr;          /* true if keystore_no_legacy_hkwr=1 disables HKwr read-compat */
	uint32_t cfgArgon2KiB;
	uint32_t cfgArgon2Passes;
	uint32_t cfgPbkdf2Iter;
	int      newestSlot;            /* -1 = none persisted yet, 0 or 1 */
	uint32_t nextTempHandle;        /* monotonic RW_AKS_FIRST_TEMP_HANDLE..0x7ffffffd for selector 15 / 6 */
	uint32_t pendingHandle;         /* 0 = none */
	bool     pendingValid;          /* true iff pending holds an uncommitted two-phase change */
	uint64_t secretEpoch;           /* monotonic counter bumped on every committed passcode change */
	uint32_t lastKdfMs;
	uint64_t writeOps;              /* successful durable slot writes */
	uint64_t lastWriteUs;           /* last slot write latency (microseconds, pure integer) */
	uint64_t maxWriteUs;            /* peak slot write latency (microseconds, pure integer) */
	uint64_t blockedUntilUptimeNs;
	struct RwAksRecord record;
	struct RwAksPendingChange pending;
	struct RwAksStats stats;
	uint8_t  tierRoot[5][RW_AKS_ROOT_SIZE]; /* 0:A, 1:B, 2:C, 3:P, 4:D */
	bool     tierLoaded[5];
};

static inline void
rw_aks_wipe_pending(struct RwAksEngine *eng)
{
	rw_aks_wipe(&eng->pending, sizeof(eng->pending));
	eng->pendingValid = false;
	eng->pendingHandle = 0u;
}

static inline void
rw_aks_engine_init(struct RwAksEngine *eng, const struct RwAksPlatformOps *ops)
{
	memset(eng, 0, sizeof(*eng));
	eng->ops = *ops;
	eng->newestSlot = -1;
	eng->nextTempHandle = RW_AKS_FIRST_TEMP_HANDLE;
	eng->cfgArgon2KiB = RW_AKS_ARGON2_DEFAULT_KIB;
	eng->cfgArgon2Passes = RW_AKS_ARGON2_DEFAULT_PASS;
	eng->cfgPbkdf2Iter = RW_AKS_PBKDF2_DEFAULT_ITER;

	void *work = eng->ops.allocBuf != NULL ? eng->ops.allocBuf(eng->ops.ctx, 32u * 1024u) : NULL;
	eng->cryptoGood = (work != NULL) && rw_aks_crypto_selftest(work);
	if (work != NULL) {
		rw_aks_wipe(work, 32u * 1024u);
		eng->ops.freeBuf(eng->ops.ctx, work, 32u * 1024u);
	}
	eng->initialized = true;
}

static inline void
rw_aks_wipe_all_ram_roots(struct RwAksEngine *eng)
{
	rw_aks_wipe(eng->tierRoot, sizeof(eng->tierRoot));
	for (uint32_t i = 0u; i < 5u; i++) {
		eng->tierLoaded[i] = false;
	}
}

static inline void
rw_aks_drop_locked_roots(struct RwAksEngine *eng)
{
	/* Lock wipes A, B, P; C stays until reboot if unlockedOnce; D stays */
	rw_aks_wipe(eng->tierRoot[RW_AKS_TIER_A], RW_AKS_ROOT_SIZE);
	eng->tierLoaded[RW_AKS_TIER_A] = false;
	rw_aks_wipe(eng->tierRoot[RW_AKS_TIER_B], RW_AKS_ROOT_SIZE);
	eng->tierLoaded[RW_AKS_TIER_B] = false;
	rw_aks_wipe(eng->tierRoot[RW_AKS_TIER_P], RW_AKS_ROOT_SIZE);
	eng->tierLoaded[RW_AKS_TIER_P] = false;
}

static inline uint32_t
rw_aks_alloc_temp_handle(struct RwAksEngine *eng)
{
	if (eng->nextTempHandle < RW_AKS_FIRST_TEMP_HANDLE || eng->nextTempHandle >= 0x7ffffffeu) {
		eng->nextTempHandle = RW_AKS_FIRST_TEMP_HANDLE;
	}
	uint32_t h = eng->nextTempHandle++;
	if (eng->nextTempHandle >= 0x7ffffffeu) {
		eng->nextTempHandle = RW_AKS_FIRST_TEMP_HANDLE;
	}
	return h;
}

static inline int
rw_aks_write_record_slot(struct RwAksEngine *eng, uint32_t slotIdx, struct RwAksRecord *rec)
{
	uint8_t *slotBuf = (uint8_t *)eng->ops.allocBuf(eng->ops.ctx, RW_AKS_SLOT_SIZE);
	if (slotBuf == NULL) {
		return -1;
	}
	memset(slotBuf, 0, RW_AKS_SLOT_SIZE);
	rec->magic = RW_AKS_MAGIC;
	rec->version = RW_AKS_VERSION;
	rw_aks_record_compute_digest(rec, rec->digest);
	memcpy(slotBuf, rec, sizeof(*rec));
	uint64_t t0 = (eng->ops.uptimeNs != NULL) ? eng->ops.uptimeNs(eng->ops.ctx) : 0u;
	int rc = eng->ops.writeSlot(eng->ops.ctx, slotIdx, slotBuf);
	uint64_t t1 = (eng->ops.uptimeNs != NULL) ? eng->ops.uptimeNs(eng->ops.ctx) : t0;
	if (rc == 0) {
		uint64_t elapsedUs = (t1 >= t0) ? ((t1 - t0) / 1000u) : 0u;
		eng->writeOps++;
		eng->lastWriteUs = elapsedUs;
		if (elapsedUs > eng->maxWriteUs) {
			eng->maxWriteUs = elapsedUs;
		}
	}
	rw_aks_wipe(slotBuf, RW_AKS_SLOT_SIZE);
	eng->ops.freeBuf(eng->ops.ctx, slotBuf, RW_AKS_SLOT_SIZE);
	return rc;
}

static inline int
rw_aks_persist_slot(struct RwAksEngine *eng, uint32_t slotIdx)
{
	return rw_aks_write_record_slot(eng, slotIdx, &eng->record);
}

static inline int
rw_aks_persist_next(struct RwAksEngine *eng)
{
	uint32_t targetSlot = (eng->newestSlot == 0) ? 1u : 0u;
	struct RwAksRecord tmp = eng->record;
	tmp.generation++;
	if (tmp.generation == 0u) {
		tmp.generation = 1u;
	}
	int rc = rw_aks_write_record_slot(eng, targetSlot, &tmp);
	if (rc == 0) {
		eng->record = tmp;
		eng->newestSlot = (int)targetSlot;
	}
	rw_aks_wipe(&tmp, sizeof(tmp));
	return rc;
}

static inline void
rw_aks_make_fresh_passwordless(struct RwAksEngine *eng)
{
	rw_aks_wipe_pending(eng);
	rw_aks_wipe(&eng->record, sizeof(eng->record));
	rw_aks_wipe_all_ram_roots(eng);
	eng->record.magic = RW_AKS_MAGIC;
	eng->record.version = RW_AKS_VERSION;
	eng->record.generation = 0u;
	eng->record.hasPasscode = 0u;
	eng->record.kdfAlg = RW_AKS_KDF_NONE;
	eng->ops.randomBytes(eng->ops.ctx, eng->record.bagUUID, sizeof(eng->record.bagUUID));
	/* Mark UUIDv4 version/variant bits cleanly */
	eng->record.bagUUID[6] = (uint8_t)((eng->record.bagUUID[6] & 0x0fu) | 0x40u);
	eng->record.bagUUID[8] = (uint8_t)((eng->record.bagUUID[8] & 0x3fu) | 0x80u);
	for (uint32_t t = 0u; t < 3u; t++) {
		eng->ops.randomBytes(eng->ops.ctx, eng->record.plainTier[t], RW_AKS_ROOT_SIZE);
		memcpy(eng->tierRoot[t], eng->record.plainTier[t], RW_AKS_ROOT_SIZE);
		eng->tierLoaded[t] = true;
	}
	eng->ops.randomBytes(eng->ops.ctx, eng->record.deviceRoot, RW_AKS_ROOT_SIZE);
	memcpy(eng->tierRoot[RW_AKS_TIER_D], eng->record.deviceRoot, RW_AKS_ROOT_SIZE);
	eng->tierLoaded[RW_AKS_TIER_D] = true;
	eng->tierLoaded[RW_AKS_TIER_P] = false;

	eng->damaged = false;
	eng->locked = false;
	eng->unlockedOnce = true;
	eng->blockedUntilUptimeNs = 0u;
}

/*
 * Load or initialize the dual-slot keybag (called lazily on first request).
 * If /private/var is still read-only / unmounted during early boot, serve an
 * ephemeral passwordless state WITHOUT latching loaded=true so the real bag
 * loads cleanly on the first request after /private/var becomes writable.
 */
static inline void
rw_aks_engine_load(struct RwAksEngine *eng, bool *changedOut)
{
	if (eng->loaded) {
		return;
	}
	if (eng->ops.isStorageWritable != NULL && !eng->ops.isStorageWritable(eng->ops.ctx)) {
		if (!eng->ephemeralReady) {
			rw_aks_make_fresh_passwordless(eng);
			eng->ephemeralReady = true;
		}
		return;
	}

	bool hadEphemeral = eng->ephemeralReady;
	eng->loaded = true;
	eng->ephemeralReady = false;

	/* Escape hatch: passcode_reset=1 wipes BOTH slots and restores passwordless boot */
	if (eng->resetRequested) {
		rw_aks_make_fresh_passwordless(eng);
		eng->record.generation = 1u;
		(void)rw_aks_persist_slot(eng, 0u);
		eng->record.generation = 2u;
		if (rw_aks_persist_slot(eng, 1u) == 0) {
			eng->newestSlot = 1;
		} else {
			eng->newestSlot = 0;
		}
		return;
	}

	uint8_t *buf0 = (uint8_t *)eng->ops.allocBuf(eng->ops.ctx, RW_AKS_SLOT_SIZE);
	uint8_t *buf1 = (uint8_t *)eng->ops.allocBuf(eng->ops.ctx, RW_AKS_SLOT_SIZE);
	if (buf0 == NULL || buf1 == NULL) {
		if (buf0 != NULL) eng->ops.freeBuf(eng->ops.ctx, buf0, RW_AKS_SLOT_SIZE);
		if (buf1 != NULL) eng->ops.freeBuf(eng->ops.ctx, buf1, RW_AKS_SLOT_SIZE);
		rw_aks_wipe_pending(eng);
		rw_aks_wipe_all_ram_roots(eng);
		eng->damaged = true;
		eng->locked = true;
		eng->unlockedOnce = false;
		if (hadEphemeral && changedOut != NULL) {
			*changedOut = true;
		}
		return;
	}

	int r0 = eng->ops.readSlot(eng->ops.ctx, 0u, buf0);
	int r1 = eng->ops.readSlot(eng->ops.ctx, 1u, buf1);

	/* File does not exist yet -> fresh passwordless default (zero regression) */
	if (r0 == 1 && r1 == 1) {
		if (!hadEphemeral) {
			rw_aks_make_fresh_passwordless(eng);
		}
		(void)rw_aks_persist_next(eng);
		rw_aks_wipe(buf0, RW_AKS_SLOT_SIZE);
		rw_aks_wipe(buf1, RW_AKS_SLOT_SIZE);
		eng->ops.freeBuf(eng->ops.ctx, buf0, RW_AKS_SLOT_SIZE);
		eng->ops.freeBuf(eng->ops.ctx, buf1, RW_AKS_SLOT_SIZE);
		return;
	}

	struct RwAksRecord rec0, rec1;
	bool v0 = false, v1 = false;
	if (r0 == 0) {
		memcpy(&rec0, buf0, sizeof(rec0));
		v0 = rw_aks_record_validate(&rec0);
	}
	if (r1 == 0) {
		memcpy(&rec1, buf1, sizeof(rec1));
		v1 = rw_aks_record_validate(&rec1);
	}
	rw_aks_wipe(buf0, RW_AKS_SLOT_SIZE);
	rw_aks_wipe(buf1, RW_AKS_SLOT_SIZE);
	eng->ops.freeBuf(eng->ops.ctx, buf0, RW_AKS_SLOT_SIZE);
	eng->ops.freeBuf(eng->ops.ctx, buf1, RW_AKS_SLOT_SIZE);

	if (!v0 && !v1) {
		/* File exists / unreadable or BOTH slots corrupted -> FAIL CLOSED without overwriting! */
		rw_aks_wipe(&rec0, sizeof(rec0));
		rw_aks_wipe(&rec1, sizeof(rec1));
		rw_aks_wipe(&eng->record, sizeof(eng->record));
		rw_aks_wipe_pending(eng);
		rw_aks_wipe_all_ram_roots(eng);
		eng->damaged = true;
		eng->locked = true;
		eng->unlockedOnce = false;
		eng->newestSlot = -1;
		if (hadEphemeral && changedOut != NULL) {
			*changedOut = true;
		}
		return;
	}

	if (v0 && (!v1 || rec0.generation >= rec1.generation)) {
		eng->record = rec0;
		eng->newestSlot = 0;
	} else {
		eng->record = rec1;
		eng->newestSlot = 1;
	}
	rw_aks_wipe(&rec0, sizeof(rec0));
	rw_aks_wipe(&rec1, sizeof(rec1));

	rw_aks_wipe_all_ram_roots(eng);
	eng->damaged = false;
	memcpy(eng->tierRoot[RW_AKS_TIER_D], eng->record.deviceRoot, RW_AKS_ROOT_SIZE);
	eng->tierLoaded[RW_AKS_TIER_D] = true;

	if (eng->record.hasPasscode != 0u) {
		eng->locked = true;
		eng->unlockedOnce = false;
		if (hadEphemeral && changedOut != NULL) {
			*changedOut = true;
		}
		/* Restore remaining backoff bounded by the maximum delay for failedAttempts */
		uint32_t maxDelay = rw_aks_delay_after(eng->record.failedAttempts);
		uint64_t wallNow = eng->ops.calendarSec(eng->ops.ctx);
		if (maxDelay > 0u && eng->record.blockedUntilWall > wallNow) {
			uint64_t remSec = eng->record.blockedUntilWall - wallNow;
			if (remSec > (uint64_t)maxDelay) {
				remSec = (uint64_t)maxDelay;
			}
			eng->blockedUntilUptimeNs = eng->ops.uptimeNs(eng->ops.ctx) + remSec * 1000000000ULL;
		} else {
			eng->blockedUntilUptimeNs = 0u;
		}
	} else {
		for (uint32_t t = 0u; t < 3u; t++) {
			memcpy(eng->tierRoot[t], eng->record.plainTier[t], RW_AKS_ROOT_SIZE);
			eng->tierLoaded[t] = true;
		}
		eng->locked = false;
		eng->unlockedOnce = true;
		eng->blockedUntilUptimeNs = 0u;
	}
}

/*
 * Lock-free KDF execution helper (call OUTSIDE gAKSLock!).
 * Allocates Argon2id working memory transiently, derives 32B passcodeKey, wipes & frees buffer.
 */
static inline int32_t
rw_aks_run_kdf(const struct RwAksPlatformOps *ops, const struct RwAksKdfParams *kp,
    const uint8_t *secret, size_t secretLen, uint8_t keyOut[32], uint32_t *elapsedMsOut)
{
	uint64_t t0 = ops->uptimeNs(ops->ctx);
	if (kp->alg == RW_AKS_KDF_ARGON2ID) {
		if (kp->memKiB < RW_AKS_ARGON2_MIN_KIB || kp->memKiB > RW_AKS_ARGON2_MAX_KIB ||
		    kp->passes < 1u || kp->passes > RW_AKS_ARGON2_MAX_PASS) {
			return RW_AKS_RET_BAD_ARGUMENT;
		}
		size_t bytes = (size_t)kp->memKiB * 1024u;
		void *work = ops->allocBuf(ops->ctx, bytes);
		if (work == NULL) {
			return RW_AKS_RET_NO_MEMORY;
		}
		bool ok = rw_argon2id_ex(keyOut, 32u, work, kp->memKiB, kp->passes, 1u,
		    secret, secretLen, kp->salt, sizeof(kp->salt), NULL, 0u, NULL, 0u);
		ops->freeBuf(ops->ctx, work, bytes);
		if (!ok) {
			rw_aks_wipe(keyOut, 32u);
			return RW_AKS_RET_ERROR;
		}
	} else if (kp->alg == RW_AKS_KDF_PBKDF2) {
		if (kp->passes < RW_AKS_PBKDF2_MIN_ITER || kp->passes > RW_AKS_PBKDF2_MAX_ITER) {
			return RW_AKS_RET_BAD_ARGUMENT;
		}
		rw_pbkdf2_hmac_sha256(secret, secretLen, kp->salt, sizeof(kp->salt),
		    kp->passes, keyOut, 32u);
	} else {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	uint64_t t1 = ops->uptimeNs(ops->ctx);
	if (elapsedMsOut != NULL) {
		*elapsedMsOut = (t1 >= t0) ? (uint32_t)((t1 - t0) / 1000000ULL) : 0u;
	}
	return RW_AKS_RET_SUCCESS;
}

/* Unwrap all 4 passcode-protected tiers (A, B, C, P) atomically using derived passcodeKey */
static inline bool
rw_aks_unwrap_tiers(const struct RwAksRecord *rec, const uint8_t passcodeKey[32],
    uint8_t rootsOut[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE])
{
	uint8_t wrapKey[32];
	for (uint32_t t = 0u; t < RW_AKS_WRAPPED_TIERS; t++) {
		rw_aks_derive_tier_wrap_key(passcodeKey, (uint8_t)t, wrapKey);
		int rc = rw_aes256_kw_unwrap(wrapKey, rec->wrappedTier[t], RW_AKS_WRAPPED_ROOT_SIZE, rootsOut[t]);
		rw_aks_wipe(wrapKey, sizeof(wrapKey));
		if (rc != 0) {
			rw_aks_wipe(rootsOut, RW_AKS_WRAPPED_TIERS * RW_AKS_ROOT_SIZE);
			return false;
		}
	}
	return true;
}

/* Record a failed passcode attempt and compute updated backoff delay */
static inline void
rw_aks_record_failure(struct RwAksEngine *eng)
{
	if (eng->record.failedAttempts < 0xffffffffu) {
		eng->record.failedAttempts++;
	}
	uint32_t delaySec = rw_aks_delay_after(eng->record.failedAttempts);
	if (delaySec > 0u) {
		eng->blockedUntilUptimeNs = eng->ops.uptimeNs(eng->ops.ctx) + (uint64_t)delaySec * 1000000000ULL;
		eng->record.blockedUntilWall = eng->ops.calendarSec(eng->ops.ctx) + (uint64_t)delaySec;
	} else {
		eng->blockedUntilUptimeNs = 0u;
		eng->record.blockedUntilWall = 0u;
	}
	(void)rw_aks_persist_next(eng);
}

/*
 * Step 1 (under gAKSLock): check if passcode attempt is allowed and snapshot KDF params.
 * Returns:
 *   0  -> ready to run KDF outside lock (outKp populated)
 *   1  -> passwordless fast-path success (no KDF needed)
 *   <0 -> immediate IOReturn error (damaged / blocked / crypto bad)
 */
static inline int32_t
rw_aks_try_prepare(struct RwAksEngine *eng, struct RwAksKdfParams *outKp, uint64_t *genSnapOut)
{
	if (!eng->cryptoGood) {
		return RW_AKS_RET_UNSUPPORTED;
	}
	if (eng->damaged) {
		return RW_AKS_RET_NOT_READABLE; /* fail closed, uncounted */
	}
	if (eng->record.hasPasscode == 0u) {
		return 1;
	}
	if (rw_aks_seconds_blocked(eng->ops.uptimeNs(eng->ops.ctx), eng->blockedUntilUptimeNs) > 0u) {
		return RW_AKS_RET_BLOCKED; /* active backoff: MKB -14 (kMobileKeyBagDeviceIsBlocked), uncounted */
	}
	outKp->alg = eng->record.kdfAlg;
	outKp->memKiB = eng->record.kdfMemKiB;
	outKp->passes = eng->record.kdfPasses;
	memcpy(outKp->salt, eng->record.kdfSalt, sizeof(outKp->salt));
	if (genSnapOut != NULL) {
		/*
		 * Snapshot secretEpoch (not record.generation) so concurrent non-secret metadata
		 * persists (e.g. kAKSSetConfiguration gracePeriod updates during BFU->AFU unlock)
		 * never spuriously fail an in-flight KDF with NOT_READY, while any committed
		 * passcode change (single-phase or kAKSSetSystem) still bumps secretEpoch and
		 * invalidates stale KDFs cleanly.
		 */
		*genSnapOut = eng->secretEpoch;
	}
	return 0;
}

/*
 * Step 2 (under gAKSLock, after lock-free KDF finishes): verify/unlock using derived passcodeKey.
 */
static inline int32_t
rw_aks_try_commit(struct RwAksEngine *eng, const uint8_t passcodeKey[32], uint64_t genSnap,
    uint32_t kdfMs, bool doUnlock, bool *changedOut, bool *firstOut,
    uint8_t recoveredOut[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE])
{
	uint8_t roots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE];
	if (eng->damaged) {
		return RW_AKS_RET_NOT_READABLE;
	}
	if (eng->record.hasPasscode == 0u) {
		return RW_AKS_RET_SUCCESS;
	}
	if (eng->secretEpoch != genSnap) {
		return RW_AKS_RET_NOT_READY;
	}
	if (rw_aks_seconds_blocked(eng->ops.uptimeNs(eng->ops.ctx), eng->blockedUntilUptimeNs) > 0u) {
		return RW_AKS_RET_BLOCKED;
	}
	eng->lastKdfMs = kdfMs;

	if (!rw_aks_unwrap_tiers(&eng->record, passcodeKey, roots)) {
		rw_aks_record_failure(eng);
		return RW_AKS_RET_NOT_READABLE;
	}

	bool needPersist = (eng->record.failedAttempts != 0u || eng->record.blockedUntilWall != 0u);
	eng->record.failedAttempts = 0u;
	eng->record.blockedUntilWall = 0u;
	eng->blockedUntilUptimeNs = 0u;
	if (needPersist) {
		(void)rw_aks_persist_next(eng);
	}

	if (recoveredOut != NULL) {
		memcpy(recoveredOut, roots, sizeof(roots));
	}
	if (doUnlock) {
		for (uint32_t t = 0u; t < RW_AKS_WRAPPED_TIERS; t++) {
			memcpy(eng->tierRoot[t], roots[t], RW_AKS_ROOT_SIZE);
			eng->tierLoaded[t] = true;
		}
		if (eng->locked) {
			eng->locked = false;
			if (changedOut != NULL) *changedOut = true;
		}
		if (!eng->unlockedOnce) {
			eng->unlockedOnce = true;
			if (firstOut != NULL) *firstOut = true;
			if (changedOut != NULL) *changedOut = true;
		}
	}
	rw_aks_wipe(roots, sizeof(roots));
	return RW_AKS_RET_SUCCESS;
}

/*
 * Empty passcode probe guard (SpringBoard::_performNilPasscodeCheck on wake):
 * when a passcode IS configured (prep == 0) and the caller submits 0 bytes, reject
 * immediately with RW_AKS_RET_NOT_READABLE (MKB -3) WITHOUT running KDF or
 * incrementing failedAttempts so wake probes never trigger involuntary backoff.
 */
static inline bool
rw_aks_is_empty_passcode_probe(int32_t prep, size_t secretLen)
{
	return (prep == 0 && secretLen == 0u);
}

/* Single-threaded convenience wrapper (for host tests or when caller owns both locks) */
static inline int32_t
rw_aks_try_passcode_sync(struct RwAksEngine *eng, const uint8_t *secret, size_t secretLen,
    bool doUnlock, bool *changedOut, bool *firstOut)
{
	struct RwAksKdfParams kp;
	uint64_t genSnap = 0u;
	int32_t prep = rw_aks_try_prepare(eng, &kp, &genSnap);
	if (prep == 1) {
		return RW_AKS_RET_SUCCESS;
	}
	if (prep < 0) {
		return prep;
	}
	if (rw_aks_is_empty_passcode_probe(prep, secretLen)) {
		return RW_AKS_RET_NOT_READABLE;
	}
	uint8_t key[32];
	uint32_t ms = 0u;
	int32_t krc = rw_aks_run_kdf(&eng->ops, &kp, secret, secretLen, key, &ms);
	if (krc != RW_AKS_RET_SUCCESS) {
		rw_aks_wipe(key, sizeof(key));
		return krc;
	}
	int32_t ret = rw_aks_try_commit(eng, key, genSnap, ms, doUnlock, changedOut, firstOut, NULL);
	rw_aks_wipe(key, sizeof(key));
	return ret;
}

/*
 * Choose KDF params & fresh salt for a new passcode, then derive newPasscodeKey (lock-free).
 * If Argon2id work buffer allocation fails under extreme pressure, falls back cleanly to PBKDF2.
 */
static inline int32_t
rw_aks_derive_new_secret_key(const struct RwAksEngine *eng, const uint8_t *newSecret, size_t newLen,
    struct RwAksKdfParams *newKpOut, uint8_t newKeyOut[32], uint32_t *elapsedMsOut)
{
	memset(newKpOut, 0, sizeof(*newKpOut));
	eng->ops.randomBytes(eng->ops.ctx, newKpOut->salt, sizeof(newKpOut->salt));
	if (!eng->preferPbkdf2) {
		newKpOut->alg = RW_AKS_KDF_ARGON2ID;
		newKpOut->memKiB = eng->cfgArgon2KiB;
		newKpOut->passes = eng->cfgArgon2Passes;
		int32_t rc = rw_aks_run_kdf(&eng->ops, newKpOut, newSecret, newLen, newKeyOut, elapsedMsOut);
		if (rc == RW_AKS_RET_SUCCESS) {
			return RW_AKS_RET_SUCCESS;
		}
		if (rc != RW_AKS_RET_NO_MEMORY) {
			return rc;
		}
	}
	/* Zero-heap PBKDF2-HMAC-SHA256 fallback */
	newKpOut->alg = RW_AKS_KDF_PBKDF2;
	newKpOut->memKiB = 0u;
	newKpOut->passes = eng->cfgPbkdf2Iter;
	return rw_aks_run_kdf(&eng->ops, newKpOut, newSecret, newLen, newKeyOut, elapsedMsOut);
}

/*
 * Resolve MKBUnlockDevice (selector 9) / kAKSVerifyPassword (selector 42) dual-path secret
 * strictly BEFORE acquiring gKdfLock / gAKSLock (preserving acyclic lock hierarchy):
 *   - isAcm == false: copies raw plaintext passcode bytes (0..RW_AKS_MAX_SECRET).
 *   - isAcm == true:  requires exact 16B ACM externalized handle and unwraps real passcode via
 *                     copyAcm; sets *acmResolvedOut = true on success or wipes passOut and sets
 *                     *acmResolvedOut = false on miss/invalid length so callers return SUCCESS
 *                     if passwordless (prep == 1) and fail closed with NOT_PERMITTED (0 strikes,
 *                     never hashing raw handle bytes!) whenever a passcode is configured.
 */
static inline int32_t
rw_aks_resolve_unlock_secret(bool isAcm, const uint8_t *rawIn, size_t rawLen,
    RwAksCopyAcmPassFn copyAcm, void *acmCtx,
    uint8_t passOut[RW_AKS_MAX_SECRET], size_t *passLenOut, bool *acmResolvedOut)
{
	if (passOut == NULL || passLenOut == NULL || acmResolvedOut == NULL) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	*passLenOut = 0u;
	*acmResolvedOut = false;
	if ((rawLen > 0u && rawIn == NULL) || rawLen > RW_AKS_MAX_SECRET) {
		rw_aks_wipe(passOut, RW_AKS_MAX_SECRET);
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	if (isAcm) {
		if (rawLen == RW_AKS_ACM_HANDLE_SIZE && copyAcm != NULL) {
			size_t resolvedLen = 0u;
			if (copyAcm(acmCtx, rawIn, rawLen, passOut, RW_AKS_MAX_SECRET, &resolvedLen) &&
			    resolvedLen <= RW_AKS_MAX_SECRET) {
				*passLenOut = resolvedLen;
				*acmResolvedOut = true;
			} else {
				rw_aks_wipe(passOut, RW_AKS_MAX_SECRET);
			}
		}
		return RW_AKS_RET_SUCCESS;
	}
	if (rawLen > 0u) {
		memcpy(passOut, rawIn, rawLen);
	}
	*passLenOut = rawLen;
	return RW_AKS_RET_SUCCESS;
}

/*
 * Extract 23G90 aks_change_secret_opts (selector 0x0f) params bitmask from scalarInput[].
 * 23G90 AppleKeyStore.framework::_aks_change_secret_with_kek sends 12 scalars:
 *   [0]=handle, [1]=genOpt, [2]=slot (uint8_t: 0x00 in keybagd, 0xff in _aks_change_secret!),
 *   [3..4]=oldPtr/oldLen, [5..6]=newPtr/newLen,
 *   [7..10]=seKekPtr/seKekLen/wrappedKeyPtr/wrappedKeyLen, [11]=params.
 * CRITICAL: NEVER read scalarInput[2] (slot) as params! Legacy <12-scalar calls have params=0.
 */
static inline uint64_t
rw_aks_change_secret_extract_params(const uint64_t *scalars, uint32_t count)
{
	if (scalars == NULL || count < 12u) {
		return 0u;
	}
	return scalars[11];
}

/*
 * Resolve 23G90 aks_change_secret_opts (selector 0x0f) oldSecret & newSecret from
 * the scalarInput[11] params bitmask (scalarInput[2] is slot: 0x00 in keybagd, 0xff in _aks_change_secret):
 *   - bit 0 (0x1): oldSecret is a 16B ACM externalized handle / memento.
 *   - bit 2 (0x4): newSecret is a 16B ACM externalized handle. In 23G90 keybagd
 *                  (KBChangeSystemNonSeSecret / KBChangeSystemSeSecret / changegeneration),
 *                  params=0x4 is also sent when both oldSecret and newSecret are 16B ACM
 *                  handles (with bit 0 clear because bit 0 marks memento recovery in keybagd).
 *   - bit 3 (0x8): extraOut != NULL (non-ACM flag; ignored for ACM secret unwrapping).
 *
 * Security invariants:
 *   - When newIsAcm && rawNewLen > 0, newSecret MUST be an exact 16B ACM handle that
 *     unwraps via copyAcm; failure returns RW_AKS_RET_NOT_PERMITTED (fail-closed) so
 *     16B random ACM handle bytes are NEVER hashed as a new passcode!
 *   - Removing a passcode (rawNewLen == 0) is allowed regardless of newIsAcm.
 *   - When oldIsAcm (bit 0) is set, acmOldResolvedOut records whether oldSecret unwrapped;
 *     callers enforce (hadPasscode && oldIsAcm && !acmOldResolved) -> NOT_PERMITTED.
 *   - When !oldIsAcm && newIsAcm && rawOldLen == 16, probes live ACM contexts once so
 *     23G90 keybagd Change Passcode / Turn Passcode Off (params=0x4) unwrap seamlessly
 *     while mixed raw-old + ACM-new callers continue to pass raw bytes through untouched.
 */
static inline int32_t
rw_aks_resolve_change_secrets(uint64_t params,
    const uint8_t *rawOld, size_t rawOldLen,
    const uint8_t *rawNew, size_t rawNewLen,
    RwAksCopyAcmPassFn copyAcm, void *acmCtx,
    uint8_t oldOut[RW_AKS_MAX_SECRET], size_t *oldLenOut,
    bool *oldIsAcmOut, bool *acmOldResolvedOut,
    uint8_t newOut[RW_AKS_MAX_SECRET], size_t *newLenOut)
{
	if (oldOut == NULL || oldLenOut == NULL || oldIsAcmOut == NULL ||
	    acmOldResolvedOut == NULL || newOut == NULL || newLenOut == NULL) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	if ((rawOldLen > 0u && rawOld == NULL) || rawOldLen > RW_AKS_MAX_SECRET ||
	    (rawNewLen > 0u && rawNew == NULL) || rawNewLen > RW_AKS_MAX_SECRET) {
		rw_aks_wipe(oldOut, RW_AKS_MAX_SECRET);
		rw_aks_wipe(newOut, RW_AKS_MAX_SECRET);
		*oldLenOut = 0u;
		*newLenOut = 0u;
		return RW_AKS_RET_BAD_ARGUMENT;
	}

	bool oldIsAcm = ((params & RW_AKS_CHANGE_PARAM_OLD_ACM) != 0u);
	bool newIsAcm = ((params & RW_AKS_CHANGE_PARAM_NEW_ACM) != 0u);
	*oldIsAcmOut = oldIsAcm;
	*acmOldResolvedOut = false;
	*oldLenOut = 0u;
	*newLenOut = 0u;

	if (oldIsAcm) {
		if (rawOldLen == RW_AKS_ACM_HANDLE_SIZE && copyAcm != NULL) {
			size_t resolvedLen = 0u;
			if (copyAcm(acmCtx, rawOld, rawOldLen, oldOut, RW_AKS_MAX_SECRET, &resolvedLen) &&
			    resolvedLen <= RW_AKS_MAX_SECRET) {
				*oldLenOut = resolvedLen;
				*acmOldResolvedOut = true;
			} else {
				rw_aks_wipe(oldOut, RW_AKS_MAX_SECRET);
			}
		}
	} else {
		bool resolvedViaDualAcm = false;
		if (newIsAcm && rawOldLen == RW_AKS_ACM_HANDLE_SIZE && copyAcm != NULL) {
			size_t resolvedLen = 0u;
			if (copyAcm(acmCtx, rawOld, rawOldLen, oldOut, RW_AKS_MAX_SECRET, &resolvedLen) &&
			    resolvedLen <= RW_AKS_MAX_SECRET) {
				*oldLenOut = resolvedLen;
				*acmOldResolvedOut = true;
				resolvedViaDualAcm = true;
			} else {
				rw_aks_wipe(oldOut, RW_AKS_MAX_SECRET);
			}
		}
		if (!resolvedViaDualAcm) {
			if (rawOldLen > 0u) {
				memcpy(oldOut, rawOld, rawOldLen);
			}
			*oldLenOut = rawOldLen;
		}
	}

	if (newIsAcm) {
		if (rawNewLen > 0u) {
			size_t resolvedLen = 0u;
			if (rawNewLen != RW_AKS_ACM_HANDLE_SIZE || copyAcm == NULL ||
			    !copyAcm(acmCtx, rawNew, rawNewLen, newOut, RW_AKS_MAX_SECRET, &resolvedLen) ||
			    resolvedLen > RW_AKS_MAX_SECRET) {
				rw_aks_wipe(oldOut, RW_AKS_MAX_SECRET);
				rw_aks_wipe(newOut, RW_AKS_MAX_SECRET);
				*oldLenOut = 0u;
				*newLenOut = 0u;
				return RW_AKS_RET_NOT_PERMITTED;
			}
			*newLenOut = resolvedLen;
		}
	} else {
		if (rawNewLen > 0u) {
			memcpy(newOut, rawNew, rawNewLen);
		}
		*newLenOut = rawNewLen;
	}

	return RW_AKS_RET_SUCCESS;
}

/*
 * Build candidate next keybag record & tier roots without mutating RAM or disk.
 * Shared by single-phase commit (genOpt == 0) and two-phase staging (genOpt != 0).
 */
static inline int32_t
rw_aks_change_secret_build(const struct RwAksEngine *eng, bool hadPasscode,
    const uint8_t recoveredOldRoots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE],
    bool hasNewPasscode, const struct RwAksKdfParams *newKp, const uint8_t newKey[32],
    const uint8_t *opaque, size_t opaqueLen,
    struct RwAksRecord *nextOut, uint8_t rootsOut[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE])
{
	if (!eng->loaded || eng->damaged) {
		return RW_AKS_RET_NOT_PERMITTED;
	}
	if (opaqueLen > RW_AKS_MAX_OPAQUE || nextOut == NULL || rootsOut == NULL) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	if (hadPasscode && recoveredOldRoots == NULL) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	if (hasNewPasscode && (newKp == NULL || newKey == NULL)) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}

	memset(rootsOut, 0, RW_AKS_WRAPPED_TIERS * RW_AKS_ROOT_SIZE);
	if (hadPasscode) {
		memcpy(rootsOut, recoveredOldRoots, RW_AKS_WRAPPED_TIERS * RW_AKS_ROOT_SIZE);
	} else {
		/* Preserve existing A/B/C keys so Keychain items survive setting a passcode! */
		for (uint32_t t = 0u; t < 3u; t++) {
			memcpy(rootsOut[t], eng->tierRoot[t], RW_AKS_ROOT_SIZE);
		}
	}

	struct RwAksRecord next = eng->record;
	next.magic = RW_AKS_MAGIC;
	next.version = RW_AKS_VERSION;
	next.generation++;
	if (next.generation == 0u) {
		next.generation = 1u;
	}
	next.failedAttempts = 0u;
	next.blockedUntilWall = 0u;
	if (opaque != NULL && opaqueLen > 0u) {
		memset(next.opaque, 0, sizeof(next.opaque));
		memcpy(next.opaque, opaque, opaqueLen);
		next.opaqueLength = (uint32_t)opaqueLen;
	}

	if (!hasNewPasscode) {
		/* Remove passcode: keep A/B/C in plainTier, DESTROY P permanently! */
		next.hasPasscode = 0u;
		next.kdfAlg = RW_AKS_KDF_NONE;
		next.kdfMemKiB = 0u;
		next.kdfPasses = 0u;
		rw_aks_wipe(next.kdfSalt, sizeof(next.kdfSalt));
		next.wrappedTiers = 0u;
		rw_aks_wipe(next.wrappedTier, sizeof(next.wrappedTier));
		for (uint32_t t = 0u; t < 3u; t++) {
			memcpy(next.plainTier[t], rootsOut[t], RW_AKS_ROOT_SIZE);
		}
		rw_aks_wipe(next.opaque, sizeof(next.opaque));
		next.opaqueLength = 0u;
	} else {
		/* Set or change passcode: if newly setting, generate brand-new tier P root! */
		if (!hadPasscode) {
			eng->ops.randomBytes(eng->ops.ctx, rootsOut[RW_AKS_TIER_P], RW_AKS_ROOT_SIZE);
		}
		next.hasPasscode = 1u;
		next.kdfAlg = newKp->alg;
		next.kdfMemKiB = newKp->memKiB;
		next.kdfPasses = newKp->passes;
		memcpy(next.kdfSalt, newKp->salt, sizeof(next.kdfSalt));
		next.wrappedTiers = 0x0fu;
		rw_aks_wipe(next.plainTier, sizeof(next.plainTier));

		uint8_t wrapKey[32];
		for (uint32_t t = 0u; t < RW_AKS_WRAPPED_TIERS; t++) {
			rw_aks_derive_tier_wrap_key(newKey, (uint8_t)t, wrapKey);
			int wrc = rw_aes256_kw_wrap(wrapKey, rootsOut[t], RW_AKS_ROOT_SIZE, next.wrappedTier[t]);
			rw_aks_wipe(wrapKey, sizeof(wrapKey));
			if (wrc != 0) {
				rw_aks_wipe(rootsOut, RW_AKS_WRAPPED_TIERS * RW_AKS_ROOT_SIZE);
				rw_aks_wipe(&next, sizeof(next));
				return RW_AKS_RET_ERROR;
			}
		}
	}

	rw_aks_record_compute_digest(&next, next.digest);
	*nextOut = next;
	rw_aks_wipe(&next, sizeof(next));
	return RW_AKS_RET_SUCCESS;
}

static inline void
rw_aks_change_secret_apply_ram(struct RwAksEngine *eng, uint32_t targetSlot,
    const struct RwAksRecord *next,
    const uint8_t roots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE],
    bool hadPasscode, bool hasNewPasscode, uint32_t newKdfMs,
    bool *changedOut, bool *firstOut)
{
	eng->record = *next;
	eng->newestSlot = (int)targetSlot;
	if (!hasNewPasscode) {
		for (uint32_t t = 0u; t < 3u; t++) {
			memcpy(eng->tierRoot[t], roots[t], RW_AKS_ROOT_SIZE);
			eng->tierLoaded[t] = true;
		}
		rw_aks_wipe(eng->tierRoot[RW_AKS_TIER_P], RW_AKS_ROOT_SIZE);
		eng->tierLoaded[RW_AKS_TIER_P] = false;
	} else {
		for (uint32_t t = 0u; t < RW_AKS_WRAPPED_TIERS; t++) {
			memcpy(eng->tierRoot[t], roots[t], RW_AKS_ROOT_SIZE);
			eng->tierLoaded[t] = true;
		}
		eng->lastKdfMs = newKdfMs;
	}

	eng->secretEpoch++;
	eng->blockedUntilUptimeNs = 0u;
	eng->locked = false;
	if (!eng->unlockedOnce) {
		eng->unlockedOnce = true;
		if (firstOut != NULL) *firstOut = true;
	}
	if (changedOut != NULL && (hadPasscode || hasNewPasscode)) {
		*changedOut = true;
	}
}

/*
 * Single-phase commit (genOpt == 0): persists to alternate slot BEFORE mutating RAM.
 * If disk write fails, RAM state stays 100% unchanged and RW_AKS_RET_ERROR is returned.
 */
static inline int32_t
rw_aks_change_secret_commit(struct RwAksEngine *eng, bool hadPasscode,
    const uint8_t recoveredOldRoots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE],
    bool hasNewPasscode, const struct RwAksKdfParams *newKp, const uint8_t newKey[32],
    uint32_t newKdfMs, const uint8_t *opaque, size_t opaqueLen,
    bool *changedOut, bool *firstOut)
{
	struct RwAksRecord next;
	uint8_t roots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE];
	int32_t brc = rw_aks_change_secret_build(eng, hadPasscode, recoveredOldRoots,
	    hasNewPasscode, newKp, newKey, opaque, opaqueLen, &next, roots);
	if (brc != RW_AKS_RET_SUCCESS) {
		return brc;
	}

	/* Persist to alternate slot FIRST; on write failure, abort cleanly with zero RAM mutation! */
	uint32_t targetSlot = (eng->newestSlot == 0) ? 1u : 0u;
	if (rw_aks_write_record_slot(eng, targetSlot, &next) != 0) {
		rw_aks_wipe(&next, sizeof(next));
		rw_aks_wipe(roots, sizeof(roots));
		return RW_AKS_RET_ERROR;
	}

	/* Commit to RAM only after durable slot write succeeded; supersede any stale staged change */
	rw_aks_wipe_pending(eng);
	rw_aks_change_secret_apply_ram(eng, targetSlot, &next, roots, hadPasscode, hasNewPasscode,
	    newKdfMs, changedOut, firstOut);
	rw_aks_wipe(&next, sizeof(next));
	rw_aks_wipe(roots, sizeof(roots));
	return RW_AKS_RET_SUCCESS;
}

/*
 * Two-phase Stage 1 (genOpt != 0): stages candidate record + tier roots in RAM under
 * a fresh monotonic tempHandle WITHOUT writing disk or activating/locking the device!
 * Actual disk persistence & activation happen ONLY on kAKSSetSystem(tempHandle).
 */
static inline int32_t
rw_aks_change_secret_stage(struct RwAksEngine *eng, bool hadPasscode,
    const uint8_t recoveredOldRoots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE],
    bool hasNewPasscode, const struct RwAksKdfParams *newKp, const uint8_t newKey[32],
    uint32_t newKdfMs, const uint8_t *opaque, size_t opaqueLen,
    uint32_t *tempHandleOut)
{
	if (tempHandleOut == NULL) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	struct RwAksRecord next;
	uint8_t roots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE];
	int32_t brc = rw_aks_change_secret_build(eng, hadPasscode, recoveredOldRoots,
	    hasNewPasscode, newKp, newKey, opaque, opaqueLen, &next, roots);
	if (brc != RW_AKS_RET_SUCCESS) {
		return brc;
	}

	rw_aks_wipe_pending(eng);
	eng->pending.hadPasscode = hadPasscode;
	eng->pending.hasNewPasscode = hasNewPasscode;
	eng->pending.newKdfMs = newKdfMs;
	eng->pending.baseSecretEpoch = eng->secretEpoch;
	eng->pending.record = next;
	memcpy(eng->pending.roots, roots, sizeof(roots));

	uint32_t h = rw_aks_alloc_temp_handle(eng);
	eng->pendingHandle = h;
	eng->pendingValid = true;
	*tempHandleOut = h;

	rw_aks_wipe(&next, sizeof(next));
	rw_aks_wipe(roots, sizeof(roots));
	return RW_AKS_RET_SUCCESS;
}

/* Match pendingHandle in kAKSSetSystem scalarInput[0] or scalarInput[1] */
static inline uint32_t
rw_aks_set_system_match_pending(const struct RwAksEngine *eng, const uint64_t *scalars, uint32_t count)
{
	if (!eng->pendingValid || eng->pendingHandle == 0u || scalars == NULL || count == 0u) {
		return 0u;
	}
	if ((uint32_t)scalars[0] == eng->pendingHandle) {
		return eng->pendingHandle;
	}
	if (count >= 2u && (uint32_t)scalars[1] == eng->pendingHandle) {
		return eng->pendingHandle;
	}
	return 0u;
}

/*
 * Two-phase Stage 2 commit (kAKSSetSystem): atomically persists staged candidate to
 * alternate slot FIRST, then activates in RAM and wipes staged buffers.
 */
static inline int32_t
rw_aks_change_secret_activate(struct RwAksEngine *eng, uint32_t handle,
    bool *changedOut, bool *firstOut, bool *hadOldOut, bool *hasNewOut)
{
	if (!eng->loaded || eng->damaged) {
		rw_aks_wipe_pending(eng);
		return RW_AKS_RET_NOT_PERMITTED;
	}
	if (!eng->pendingValid || handle == 0u || handle != eng->pendingHandle) {
		return RW_AKS_RET_NOT_FOUND;
	}
	if (eng->pending.baseSecretEpoch != eng->secretEpoch ||
	    eng->record.hasPasscode != (eng->pending.hadPasscode ? 1u : 0u)) {
		rw_aks_wipe_pending(eng);
		return RW_AKS_RET_NOT_READY;
	}

	struct RwAksRecord next = eng->pending.record;
	/* Reconcile monotonic generation and any concurrent gracePeriod update */
	next.generation = eng->record.generation + 1u;
	if (next.generation == 0u) {
		next.generation = 1u;
	}
	next.gracePeriod = eng->record.gracePeriod;

	uint32_t targetSlot = (eng->newestSlot == 0) ? 1u : 0u;
	if (rw_aks_write_record_slot(eng, targetSlot, &next) != 0) {
		rw_aks_wipe(&next, sizeof(next));
		rw_aks_wipe_pending(eng);
		return RW_AKS_RET_ERROR;
	}

	bool hadOld = eng->pending.hadPasscode;
	bool hasNew = eng->pending.hasNewPasscode;
	uint32_t kdfMs = eng->pending.newKdfMs;
	rw_aks_change_secret_apply_ram(eng, targetSlot, &next, eng->pending.roots,
	    hadOld, hasNew, kdfMs, changedOut, firstOut);
	rw_aks_wipe(&next, sizeof(next));
	rw_aks_wipe_pending(eng);

	if (hadOldOut != NULL) *hadOldOut = hadOld;
	if (hasNewOut != NULL) *hasNewOut = hasNew;
	return RW_AKS_RET_SUCCESS;
}

/*
 * Two-phase abort (kAKSUnloadBag): zeroizes & discards uncommitted staged state with
 * ZERO writes to disk and ZERO mutations to live lock state.
 */
static inline bool
rw_aks_change_secret_abort(struct RwAksEngine *eng, uint32_t handle)
{
	if (eng->pendingValid && handle != 0u && handle == eng->pendingHandle) {
		rw_aks_wipe_pending(eng);
		return true;
	}
	return false;
}

/* Convenience sync changeSecret (for host tests) */
static inline int32_t
rw_aks_change_secret_sync(struct RwAksEngine *eng,
    const uint8_t *oldSecret, size_t oldLen,
    const uint8_t *newSecret, size_t newLen,
    const uint8_t *opaque, size_t opaqueLen,
    bool *changedOut, bool *firstOut)
{
	if (!eng->cryptoGood) {
		return RW_AKS_RET_UNSUPPORTED;
	}
	if (eng->damaged) {
		return RW_AKS_RET_NOT_PERMITTED;
	}
	bool had = (eng->record.hasPasscode != 0u);
	uint8_t oldRoots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE];
	memset(oldRoots, 0, sizeof(oldRoots));

	if (had) {
		struct RwAksKdfParams oldKp;
		uint64_t genSnap = 0u;
		int32_t prep = rw_aks_try_prepare(eng, &oldKp, &genSnap);
		if (prep < 0) {
			return prep;
		}
		uint8_t oldKey[32];
		uint32_t oldMs = 0u;
		int32_t krc = rw_aks_run_kdf(&eng->ops, &oldKp, oldSecret, oldLen, oldKey, &oldMs);
		if (krc != RW_AKS_RET_SUCCESS) {
			rw_aks_wipe(oldKey, sizeof(oldKey));
			return krc;
		}
		int32_t vrc = rw_aks_try_commit(eng, oldKey, genSnap, oldMs, false, NULL, NULL, oldRoots);
		rw_aks_wipe(oldKey, sizeof(oldKey));
		if (vrc != RW_AKS_RET_SUCCESS) {
			rw_aks_wipe(oldRoots, sizeof(oldRoots));
			return vrc;
		}
	}

	struct RwAksKdfParams newKp;
	uint8_t newKey[32];
	uint32_t newMs = 0u;
	memset(&newKp, 0, sizeof(newKp));
	memset(newKey, 0, sizeof(newKey));
	if (newLen > 0u) {
		int32_t drc = rw_aks_derive_new_secret_key(eng, newSecret, newLen, &newKp, newKey, &newMs);
		if (drc != RW_AKS_RET_SUCCESS) {
			rw_aks_wipe(oldRoots, sizeof(oldRoots));
			rw_aks_wipe(newKey, sizeof(newKey));
			return drc;
		}
	}

	int32_t ret = rw_aks_change_secret_commit(eng, had, oldRoots, newLen > 0u, &newKp, newKey,
	    newMs, opaque, opaqueLen, changedOut, firstOut);
	rw_aks_wipe(oldRoots, sizeof(oldRoots));
	rw_aks_wipe(newKey, sizeof(newKey));
	return ret;
}

/* Lock device (wipes A/B/P roots & any uncommitted staged change immediately; C stays until reboot; D stays) */
static inline void
rw_aks_engine_lock(struct RwAksEngine *eng, bool *changedOut)
{
	if (eng->record.hasPasscode != 0u && !eng->locked) {
		eng->locked = true;
		rw_aks_drop_locked_roots(eng);
		rw_aks_wipe_pending(eng);
		if (changedOut != NULL) *changedOut = true;
	}
}

/* Lock assertion check (selectors 0x1a, 0x64, 0x65) */
static inline int32_t
rw_aks_engine_assert_unlocked(const struct RwAksEngine *eng)
{
	if (eng->damaged || (eng->record.hasPasscode != 0u && eng->locked)) {
		return RW_AKS_RET_NOT_PERMITTED;
	}
	return RW_AKS_RET_SUCCESS;
}

/* Keychain class wrap (selector 0x0a) */
static inline int32_t
rw_aks_bag_wrap(const struct RwAksEngine *eng, uint32_t keyClass,
    const uint8_t *plain, size_t plainLen, uint8_t *wrappedOut)
{
	if (!eng->cryptoGood) {
		return RW_AKS_RET_UNSUPPORTED;
	}
	if (eng->damaged) {
		return RW_AKS_RET_NOT_PERMITTED;
	}
	int tier = rw_aks_class_to_tier(keyClass);
	if (tier == RW_AKS_TIER_INVALID) {
		return RW_AKS_RET_NOT_FOUND;
	}
	if (tier == RW_AKS_TIER_P && eng->record.hasPasscode == 0u) {
		return RW_AKS_RET_NOT_FOUND;
	}
	if (!eng->tierLoaded[tier]) {
		return RW_AKS_RET_NOT_PERMITTED;
	}
	if (plain == NULL || wrappedOut == NULL || !rw_kw_len_valid(plainLen)) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	uint8_t kek[32];
	rw_aks_derive_class_kek(eng->tierRoot[tier], keyClass, kek);
	int rc = rw_aes256_kw_wrap(kek, plain, plainLen, wrappedOut);
	rw_aks_wipe(kek, sizeof(kek));
	return rc == 0 ? RW_AKS_RET_SUCCESS : RW_AKS_RET_ERROR;
}

/* Keychain class unwrap (selector 0x0b) - strict securityd ks_crypt error-code contract */
static inline int32_t
rw_aks_bag_unwrap(const struct RwAksEngine *eng, uint32_t keyClass,
    const uint8_t *wrapped, size_t wrappedLen, uint8_t *plainOut)
{
	if (!eng->cryptoGood) {
		return RW_AKS_RET_UNSUPPORTED;
	}
	if (eng->damaged) {
		return RW_AKS_RET_NOT_PERMITTED;
	}
	int tier = rw_aks_class_to_tier(keyClass);
	if (tier == RW_AKS_TIER_INVALID) {
		return RW_AKS_RET_NOT_FOUND;
	}
	if (tier == RW_AKS_TIER_P && eng->record.hasPasscode == 0u) {
		return RW_AKS_RET_NOT_FOUND;
	}
	/* ALWAYS check locked state BEFORE blob decode so locked items are never reported corrupt! */
	if (!eng->tierLoaded[tier]) {
		return RW_AKS_RET_NOT_PERMITTED;
	}
	if (wrapped == NULL || plainOut == NULL || wrappedLen == 0u ||
	    wrappedLen > RW_AKS_MAX_WRAP_KEY + RW_AKS_KW_OVERHEAD) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	if (wrappedLen >= 16u + RW_AKS_KW_OVERHEAD && ((wrappedLen - RW_AKS_KW_OVERHEAD) & 7u) == 0u) {
		uint8_t kek[32];
		rw_aks_derive_class_kek(eng->tierRoot[tier], keyClass, kek);
		int rc = rw_aes256_kw_unwrap(kek, wrapped, wrappedLen, plainOut);
		rw_aks_wipe(kek, sizeof(kek));
		if (rc == 0) {
			return RW_AKS_RET_SUCCESS;
		}
	}
	/*
	 * Seamless read-compat for legacy pre-Stage-1 Keychain items ('HKwr' + class + 3x0 + xor mix)
	 * so existing Wi-Fi & Apple ID credentials survive upgrade & enabling passcode without loss,
	 * while still strictly gated by damaged/tierLoaded lock checks above. New wraps always use RFC 3394.
	 */
	if (!eng->noLegacyHkwr && wrappedLen > 8u &&
	    wrapped[0] == (uint8_t)'H' && wrapped[1] == (uint8_t)'K' &&
	    wrapped[2] == (uint8_t)'w' && wrapped[3] == (uint8_t)'r' &&
	    wrapped[4] == (uint8_t)keyClass && wrapped[5] == 0u && wrapped[6] == 0u && wrapped[7] == 0u) {
		size_t plen = wrappedLen - 8u;
		for (size_t i = 0u; i < plen; i++) {
			plainOut[i] = (uint8_t)(wrapped[8u + i] ^ (uint8_t)(0x5au + 37u * i));
		}
		return RW_AKS_RET_SUCCESS;
	}
	return RW_AKS_RET_ERROR; /* undecodable / wrong-class / reset -> errSecDecode (0xe00002bc), NEVER 0xe007c008 */
}

/* Build serialized 64-byte bag metadata blob for selector 3 (aks_save_bag) */
static inline void
rw_aks_build_save_bag_blob(const struct RwAksEngine *eng, uint32_t handle, uint8_t blob[64])
{
	const struct RwAksRecord *rec = (eng->pendingValid && handle != 0u && handle == eng->pendingHandle)
	    ? &eng->pending.record
	    : &eng->record;
	struct RwSha256Ctx c;
	memset(blob, 0, 64u);
	memcpy(blob, "RWKSBAG", 8u);
	rw_aks_store32_le(blob + 8u, RW_AKS_VERSION);
	rw_aks_store32_le(blob + 12u, handle);
	rw_aks_store64_le(blob + 16u, rec->generation);
	blob[24] = rec->hasPasscode != 0u ? 1u : 0u;
	blob[25] = eng->damaged ? 1u : 0u;
	rw_sha256_init(&c);
	rw_sha256_update(&c, rec->digest, sizeof(rec->digest));
	rw_sha256_update(&c, rec->bagUUID, sizeof(rec->bagUUID));
	rw_sha256_final(&c, blob + 32u);
}

/*
 * 23G90 selector 0x8b (AppleSEPKeyStore case 0x8b, entitlement "com.apple.keystore.memento"):
 *   _aks_memento_get_state(bag_handle, &state): scalarInCount == 1, scalarOutCount == 0,
 *   structureOut <= 4096 B DER dictionary {"ses":0, "sfa":0, "mua":0, "ss":0}.
 */
static inline int32_t
rw_aks_handle_memento_get_state(uint32_t scalarInCount, uint32_t scalarOutCount,
    uint8_t *derOut, size_t derCap, size_t *derLenOut)
{
	if (derLenOut != NULL) {
		*derLenOut = 0u;
	}
	if (scalarInCount != 1u || scalarOutCount != 0u || derOut == NULL || derCap < 64u ||
	    derLenOut == NULL) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	*derLenOut = rw_aks_der_memento_state(derOut);
	return RW_AKS_RET_SUCCESS;
}

/*
 * 23G90 selector 0x87 (AppleSEPKeyStore case 0x87, entitlement "com.apple.keystore.bak"):
 *   - _aks_bak_get_beacon_internal:   scalarIn = {1, flags}, scalarInCnt = 2, scalarOutCnt = 0,
 *                                     optional structIn, 16 KiB OOL structOut -> 44B SEP beacon key
 *                                     (imported by CoverSheet.framework inside SpringBoard[11]).
 *   - _aks_bak_get_swizzler_internal: scalarIn = {2, arg0},  scalarInCnt = 2, scalarOutCnt = 0,
 *                                     0B structIn, 16 KiB OOL structOut -> 196B SEP swizzler key.
 * Pure hardware SEP FindMy/Offline-Finding channel (AppleSEPKeyStore SEP cmd 0x56).
 * Enforce 23G90 scalar-count ABI checks (scalarInCount == 2, scalarOutCount == 0 -> else BAD_ARGUMENT),
 * reject unknown sub-ops with BAD_ARGUMENT, and honestly return UNSUPPORTED for valid sub-ops
 * without ever fabricating or spoofing SEP beacon/swizzler cryptographic keys.
 */
static inline int32_t
rw_aks_handle_bak_get(const uint64_t *scalars, uint32_t scalarInCount, uint32_t scalarOutCount)
{
	if (scalarInCount != 2u || scalarOutCount != 0u || scalars == NULL) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	uint64_t subOp = scalars[0];
	if (subOp != (uint64_t)RW_AKS_BAK_OP_BEACON && subOp != (uint64_t)RW_AKS_BAK_OP_SWIZZLER) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	return RW_AKS_RET_UNSUPPORTED;
}

/*
 * 23G90 selector 0x9b (AppleSEPKeyStore case 0x9b, entitlement
 * "com.apple.keystore.se.passcode_derivation", SEP cmd 0x25):
 *   _aks_se_get_passcode_derivation: scalarIn = {bag_handle, user_der_ptr, user_der_len},
 *   scalarInCount == 3, scalarOutCount == 0, structureOut = 128 B hardware SE derived blob.
 * Pure hardware Secure Element (JCOP/NFC SE) channel on Non-SE hardware: enforce exact
 * 23G90 ABI checks and honestly return UNSUPPORTED without ever fabricating SE secrets.
 */
static inline int32_t
rw_aks_handle_se_passcode_derivation(const uint64_t *scalars, uint32_t scalarInCount,
    uint32_t scalarOutCount)
{
	if (scalarInCount != 3u || scalarOutCount != 0u || scalars == NULL) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	if (scalars[1] == 0u || scalars[2] == 0u || scalars[2] > 4096u) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	return RW_AKS_RET_UNSUPPORTED;
}

#endif /* _IOKIT_MINIAPPLEKEYSTORECORE_H */
