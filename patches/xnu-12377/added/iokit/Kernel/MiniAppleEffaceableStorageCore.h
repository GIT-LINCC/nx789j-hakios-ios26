/*
 * MiniAppleEffaceableStorageCore.h
 *
 * Self-contained, pure-integer (FP_ARITH=0, 0 ___udivti3), non-encrypting
 * AppleEffaceableStorage core state machine & dual-slot persistence engine
 * for NX789J (iOS 26.6.2 / 23G90 / XNU-12377).
 *
 * Shared single-source-of-truth between:
 *   1. XNU-12377 kernel driver (MiniAppleEffaceableStorage.cpp)
 *   2. Host ASan+UBSan+TSan test suite (scripts/kernel/test_effaceable_storage_host.py)
 *
 * Protocol verified against stock 23G90 /usr/libexec/keybagd
 * (storeBlastableBytes / loadBlastableBytes / effaceBlastableBytes) and stock
 * com.apple.driver.AppleEffaceableStorage:
 *   - Selector 0  (getCapacity)     : out scalar[0] = RW_EFF_CAPACITY
 *   - Selector 1  (getBytes)        : debug-only -> kIOReturnUnsupported
 *   - Selector 2  (setBytes)        : debug-only -> kIOReturnUnsupported
 *   - Selector 3  (isFormatted)     : out scalar[0] = 1 (formatted/ready)
 *   - Selector 4  (format)          : refused (kIOReturnNotPermitted; zero-wipe safety)
 *   - Selector 5  (getLocker)       : in scalar[0]=tag; out scalar[0]=actualLen, structOut=bytes
 *   - Selector 6  (setLocker)       : in scalar[0]=tag, structIn=bytes
 *   - Selector 7  (effaceLocker)    : in scalar[0]=tag (single locker only; wildcard refused)
 *   - Selector 8  (lockerSpace)     : in scalar[0]=tag; out scalar[0]=available payload bytes
 *   - Selector 9  (wipe)            : refused (kIOReturnNotPermitted; zero-wipe safety)
 *   - Selector 10 (generateNonce)   : out structOut[20] = boot-cached 20-byte nonce
 *   - Selector 11 (setLockerWithID) : debug-only -> kIOReturnUnsupported
 *
 * Hardware & storage safety invariants:
 *   - ZERO filesystem / volume encryption; never touches raw NAND/NOR/LUNs.
 *   - Dual-slot 4 KiB persistence at /private/var/hakios-effaceable with magic
 *     ('RWEF'), monotonic generation, strict layout validation, and SHA-256 digest.
 *   - Torn writes automatically recover from the alternate valid slot.
 *   - Double corruption falls back cleanly to an empty locker table without
 *     blocking passwordless boot or passcode reset, and self-heals on next write.
 *   - Boot-arg passcode_reset=1 clears both slots synchronously to empty sealed
 *     records so stale wipe keys ('BAG1', etc.) never linger across reset.
 *   - All transient buffers allocated via ops.allocBuf (never 4 KiB on XNU stack)
 *     and wiped via volatile zeroization before free.
 */

#ifndef _IOKIT_MINIAPPLEEFFACEABLESTORAGECORE_H
#define _IOKIT_MINIAPPLEEFFACEABLESTORAGECORE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

#if defined(__clang__) || defined(__GNUC__)
#define RW_EFF_NOINLINE __attribute__((noinline, unused))
#else
#define RW_EFF_NOINLINE
#endif

/* =========================================================================
 * Constants & Error Codes (exact XNU IOReturn.h & stock AppleEffaceableStorage)
 * ========================================================================= */

#define RW_EFF_RET_SUCCESS          ((int32_t)0x00000000)
#define RW_EFF_RET_ERROR            ((int32_t)0xe00002bc) /* kIOReturnError */
#define RW_EFF_RET_NO_MEMORY        ((int32_t)0xe00002bd) /* kIOReturnNoMemory */
#define RW_EFF_RET_NOT_PRIVILEGED   ((int32_t)0xe00002c1) /* kIOReturnNotPrivileged */
#define RW_EFF_RET_BAD_ARGUMENT     ((int32_t)0xe00002c2) /* kIOReturnBadArgument */
#define RW_EFF_RET_UNSUPPORTED      ((int32_t)0xe00002c7) /* kIOReturnUnsupported */
#define RW_EFF_RET_INTERNAL_ERROR   ((int32_t)0xe00002c9) /* kIOReturnInternalError */
#define RW_EFF_RET_IO_ERROR         ((int32_t)0xe00002ca) /* kIOReturnIOError */
#define RW_EFF_RET_NOT_WRITABLE     ((int32_t)0xe00002cf) /* kIOReturnNotWritable */
#define RW_EFF_RET_BAD_MEDIA        ((int32_t)0xe00002d1) /* kIOReturnBadMedia */
#define RW_EFF_RET_NOT_READY        ((int32_t)0xe00002d8) /* kIOReturnNotReady */
#define RW_EFF_RET_NO_SPACE         ((int32_t)0xe00002db) /* kIOReturnNoSpace */
#define RW_EFF_RET_NOT_PERMITTED    ((int32_t)0xe00002e2) /* kIOReturnNotPermitted */
#define RW_EFF_RET_NOT_FOUND        ((int32_t)0xe00002f0) /* kIOReturnNotFound */

/* POSIX errno subsets used by sync policy selector (avoiding host/XNU header coupling) */
#define RW_EFF_ERRNO_EINVAL         22
#define RW_EFF_ERRNO_ENOTTY         25
#define RW_EFF_ERRNO_ENOTSUP        45

enum {
	RW_EFF_SYNC_FULL_OK         = 0,
	RW_EFF_SYNC_FALLBACK_FSYNC  = 1,
	RW_EFF_SYNC_ERR             = -1,
};

#define RW_EFF_EXPECTED_MODE        0600u
#define RW_EFF_EXPECTED_UID         0u /* root */
#define RW_EFF_EXPECTED_GID         0u /* wheel */

/* UserClient selectors (verified against com.apple.driver.AppleEffaceableStorage) */
enum {
	RW_EFF_SEL_GET_CAPACITY       = 0u,
	RW_EFF_SEL_GET_BYTES          = 1u,
	RW_EFF_SEL_SET_BYTES          = 2u,
	RW_EFF_SEL_IS_FORMATTED       = 3u,
	RW_EFF_SEL_FORMAT             = 4u,
	RW_EFF_SEL_GET_LOCKER         = 5u,
	RW_EFF_SEL_SET_LOCKER         = 6u,
	RW_EFF_SEL_EFFACE_LOCKER      = 7u,
	RW_EFF_SEL_LOCKER_SPACE       = 8u,
	RW_EFF_SEL_WIPE               = 9u,
	RW_EFF_SEL_GENERATE_NONCE     = 10u,
	RW_EFF_SEL_SET_LOCKER_WITH_ID = 11u,
};

#define RW_EFF_STORE_PATH           "/private/var/hakios-effaceable"
/* Keep single-call startup/runtime IOLog lines <= 96 B (well below ~101 B SMP USB-CDC split point) */
#define RW_EFF_LOG_MAX_LINE_BYTES   96u
#define RW_EFF_SLOT_SIZE            4096u
#define RW_EFF_MAGIC                0x52574546u /* 'RWEF' */
#define RW_EFF_VERSION              1u
#define RW_EFF_MAX_LOCKERS          32u
#define RW_EFF_CAPACITY             3072u       /* total packed payload bytes */
#define RW_EFF_MAX_LOCKER_DATA      RW_EFF_CAPACITY /* matches 23G90 full-capacity single-locker ceiling */
#define RW_EFF_MAX_WIRE_LOCKER_DATA 0xffffu     /* matches 23G90 uint16_t locker_t length ceiling */
#define RW_EFF_NONCE_SIZE           20u         /* 0x14 bytes (generateNonce contract) */

/* Locker 4CC tags & flag bits (matching stock 23G90 AppleEffaceableStorage) */
#define RW_EFF_TAG_BAG1             0x42414731u /* 'BAG1' */
#define RW_EFF_TAG_LWVM             0x4c77564du /* 'LwVM' */
#define RW_EFF_TAG_LWVM_UPPER       0x4c57564du /* 'LWVM' */
#define RW_EFF_TAG_DKEY             0x444b4559u /* 'DKEY' */
#define RW_EFF_TAG_DKEY_MIXED       0x446b6579u /* 'Dkey' */
#define RW_EFF_TAG_EMF              0x454d4621u /* 'EMF!' */
#define RW_EFF_TAG_NONC             0x4e6f6e63u /* 'Nonc' */
#define RW_EFF_TAG_DONE             0x444f4e45u /* 'DONE' sentinel (never created/effaced) */
#define RW_EFF_TAG_WILDCARD         0x2a2a2a2au /* '****' wildcard (always refused) */
#define RW_EFF_TAG_PROTECTED_BIT    0x80000000u /* bit 31: protected locker */
#define RW_EFF_TAG_PRIVATE_BIT      0x00800000u /* bit 23: driver-private locker */
#define RW_EFF_TAG_ID_MASK          0x7fffffffu /* lookup ignores bit 31 */

/* =========================================================================
 * On-Disk Dual-Slot Record (3392 B record inside 4096 B slot, x2 = 8192 B)
 * ========================================================================= */

struct RwEffLockerMeta {
	uint32_t typeId;
	uint16_t offset;
	uint16_t length;
};

struct RwEffRecord {
	uint32_t magic;
	uint32_t version;
	uint64_t generation;
	uint8_t  digest[32];    /* SHA-256 over [offsetof(lockerCount) .. sizeof(RwEffRecord)) */
	/* --- covered by digest from here (offset 48) --- */
	uint32_t lockerCount;
	uint32_t usedPayload;
	uint32_t reserved0;
	uint32_t reserved1;
	struct RwEffLockerMeta meta[RW_EFF_MAX_LOCKERS];
	uint8_t  payload[RW_EFF_CAPACITY];
};

#define RW_EFF_DIGEST_OFFSET __builtin_offsetof(struct RwEffRecord, lockerCount)

#if defined(__cplusplus) && __cplusplus >= 201103L
static_assert(sizeof(struct RwEffLockerMeta) == 8u, "RwEffLockerMeta must be 8 bytes");
static_assert(RW_EFF_DIGEST_OFFSET == 48u, "RwEffRecord header must be 48 bytes without padding");
static_assert(sizeof(struct RwEffRecord) == 3392u, "RwEffRecord must have no padding holes");
static_assert(sizeof(struct RwEffRecord) <= RW_EFF_SLOT_SIZE, "RwEffRecord must fit in 4 KiB slot");
#endif

/* =========================================================================
 * Constant-Time Helpers, Volatile Zeroization & Pure-Integer SHA-256
 * ========================================================================= */

static inline void
rw_eff_wipe(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;
	while (len-- > 0u) {
		*p++ = 0u;
	}
}

static RW_EFF_NOINLINE bool
rw_eff_ct_eq(const uint8_t *a, const uint8_t *b, size_t len)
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

static RW_EFF_NOINLINE bool
rw_eff_is_all_zero(const uint8_t *a, size_t len)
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

static inline uint32_t
rw_eff_rotr32(uint32_t x, uint32_t n)
{
	return (x >> n) | (x << (32u - n));
}

static inline uint32_t
rw_eff_load32_be(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void
rw_eff_store32_be(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

struct RwEffSha256Ctx {
	uint32_t h[8];
	uint64_t totalBits;
	uint8_t  buf[64];
	size_t   bufLen;
};

static RW_EFF_NOINLINE void
rw_eff_sha256_compress(uint32_t state[8], const uint8_t block[64])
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
#if defined(__clang__)
#pragma clang loop vectorize(disable)
#endif
	for (uint32_t i = 0u; i < 16u; i++) {
		w[i] = rw_eff_load32_be(block + (size_t)i * 4u);
	}
#if defined(__clang__)
#pragma clang loop vectorize(disable)
#endif
	for (uint32_t i = 16u; i < 64u; i++) {
		uint32_t s0 = rw_eff_rotr32(w[i - 15u], 7u) ^ rw_eff_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
		uint32_t s1 = rw_eff_rotr32(w[i - 2u], 17u) ^ rw_eff_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
		w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
	}
	uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
	uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
#if defined(__clang__)
#pragma clang loop vectorize(disable)
#endif
	for (uint32_t i = 0u; i < 64u; i++) {
		uint32_t S1 = rw_eff_rotr32(e, 6u) ^ rw_eff_rotr32(e, 11u) ^ rw_eff_rotr32(e, 25u);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + S1 + ch + k[i] + w[i];
		uint32_t S0 = rw_eff_rotr32(a, 2u) ^ rw_eff_rotr32(a, 13u) ^ rw_eff_rotr32(a, 22u);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}
	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
	state[4] += e;
	state[5] += f;
	state[6] += g;
	state[7] += h;
	rw_eff_wipe(w, sizeof(w));
}

static inline void
rw_eff_sha256_init(struct RwEffSha256Ctx *ctx)
{
	ctx->h[0] = 0x6a09e667u;
	ctx->h[1] = 0xbb67ae85u;
	ctx->h[2] = 0x3c6ef372u;
	ctx->h[3] = 0xa54ff53au;
	ctx->h[4] = 0x510e527fu;
	ctx->h[5] = 0x9b05688cu;
	ctx->h[6] = 0x1f83d9abu;
	ctx->h[7] = 0x5be0cd19u;
	ctx->totalBits = 0u;
	ctx->bufLen = 0u;
}

static RW_EFF_NOINLINE void
rw_eff_sha256_update(struct RwEffSha256Ctx *ctx, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	ctx->totalBits += (uint64_t)len * 8ULL;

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
			rw_eff_sha256_compress(ctx->h, ctx->buf);
			ctx->bufLen = 0u;
		}
	}
	while (len >= 64u) {
		rw_eff_sha256_compress(ctx->h, p);
		p += 64u;
		len -= 64u;
	}
	if (len > 0u) {
		memcpy(ctx->buf, p, len);
		ctx->bufLen = len;
	}
}

static RW_EFF_NOINLINE void
rw_eff_sha256_final(struct RwEffSha256Ctx *ctx, uint8_t out[32])
{
	uint8_t pad[64];
	memset(pad, 0, sizeof(pad));
	pad[0] = 0x80u;
	size_t padLen = (ctx->bufLen < 56u) ? (56u - ctx->bufLen) : (120u - ctx->bufLen);
	uint64_t bits = ctx->totalBits;

	/* Append padding without counting it into totalBits */
	const uint8_t *p = pad;
	size_t rem = padLen;
	while (rem > 0u) {
		size_t take = 64u - ctx->bufLen;
		if (take > rem) {
			take = rem;
		}
		memcpy(ctx->buf + ctx->bufLen, p, take);
		ctx->bufLen += take;
		p += take;
		rem -= take;
		if (ctx->bufLen == 64u) {
			rw_eff_sha256_compress(ctx->h, ctx->buf);
			ctx->bufLen = 0u;
		}
	}
	rw_eff_store32_be(ctx->buf + 56u, (uint32_t)(bits >> 32));
	rw_eff_store32_be(ctx->buf + 60u, (uint32_t)(bits & 0xffffffffu));
	rw_eff_sha256_compress(ctx->h, ctx->buf);

	for (uint32_t i = 0u; i < 8u; i++) {
		rw_eff_store32_be(out + (size_t)i * 4u, ctx->h[i]);
	}
	rw_eff_wipe(ctx, sizeof(*ctx));
}

static RW_EFF_NOINLINE bool
rw_eff_crypto_selftest(void)
{
	static const uint8_t expAbc[32] = {
		0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
		0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
		0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
		0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
	};
	static const uint8_t expEmpty[32] = {
		0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
		0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
		0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
		0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
	};
	uint8_t out[32];
	struct RwEffSha256Ctx c;

	rw_eff_sha256_init(&c);
	rw_eff_sha256_update(&c, "abc", 3u);
	rw_eff_sha256_final(&c, out);
	if (!rw_eff_ct_eq(out, expAbc, 32u)) {
		return false;
	}

	rw_eff_sha256_init(&c);
	rw_eff_sha256_final(&c, out);
	if (!rw_eff_ct_eq(out, expEmpty, 32u)) {
		return false;
	}
	return true;
}

/* =========================================================================
 * Record Digest & Strict Structural Validation
 * ========================================================================= */

static inline bool
rw_eff_tag_is_sentinel_or_wildcard(uint32_t typeId)
{
	uint32_t base = typeId & RW_EFF_TAG_ID_MASK;
	return (typeId == 0u || base == 0u ||
	    base == RW_EFF_TAG_DONE || base == RW_EFF_TAG_WILDCARD);
}

static inline bool
rw_eff_tag_is_private(uint32_t typeId)
{
	return (typeId & RW_EFF_TAG_PRIVATE_BIT) != 0u;
}

static inline bool
rw_eff_tag_is_protected(uint32_t typeId)
{
	return (typeId & RW_EFF_TAG_PROTECTED_BIT) != 0u;
}

static inline bool
rw_eff_tag_matches(uint32_t a, uint32_t b)
{
	return ((a ^ b) & RW_EFF_TAG_ID_MASK) == 0u;
}

/*
 * Single-source-of-truth file permission & ownership policy for /private/var/hakios-effaceable
 * across v58 image upgrades: must strictly be 0600 root:wheel (uid=0, gid=0, no setuid/group/other bits).
 */
static inline bool
rw_eff_perm_needs_repair(uint16_t mode, uint32_t uid, uint32_t gid)
{
	return (((uint32_t)mode & 07777u) != RW_EFF_EXPECTED_MODE) ||
	    (uid != RW_EFF_EXPECTED_UID) ||
	    (gid != RW_EFF_EXPECTED_GID);
}

/*
 * Decide post-write durability sync action from VNOP_IOCTL(vp, F_FULLFSYNC, ...) return code:
 *   0                          -> media barrier flush succeeded (RW_EFF_SYNC_FULL_OK)
 *   ENOTSUP / ENOTTY / EINVAL  -> underlying FS lacks F_FULLFSYNC; fall back to VNOP_FSYNC (RW_EFF_SYNC_FALLBACK_FSYNC)
 *   any other non-zero errno   -> real I/O / media error (RW_EFF_SYNC_ERR); attempt VNOP_FSYNC and propagate failure
 */
static inline int
rw_eff_select_sync_policy(int fullSyncErr)
{
	if (fullSyncErr == 0) {
		return RW_EFF_SYNC_FULL_OK;
	}
	if (fullSyncErr == RW_EFF_ERRNO_ENOTSUP ||
	    fullSyncErr == RW_EFF_ERRNO_ENOTTY ||
	    fullSyncErr == RW_EFF_ERRNO_EINVAL) {
		return RW_EFF_SYNC_FALLBACK_FSYNC;
	}
	return RW_EFF_SYNC_ERR;
}

static inline void
rw_eff_record_compute_digest(const struct RwEffRecord *rec, uint8_t out[32])
{
	const uint8_t *raw = (const uint8_t *)rec;
	struct RwEffSha256Ctx c;
	rw_eff_sha256_init(&c);
	/* Domain-separate magic + version + generation + payload body */
	rw_eff_sha256_update(&c, raw, 16u);
	rw_eff_sha256_update(&c, raw + RW_EFF_DIGEST_OFFSET, sizeof(*rec) - RW_EFF_DIGEST_OFFSET);
	rw_eff_sha256_final(&c, out);
}

static RW_EFF_NOINLINE bool
rw_eff_record_validate(const struct RwEffRecord *rec)
{
	if (rec->magic != RW_EFF_MAGIC || rec->version != RW_EFF_VERSION || rec->generation == 0u) {
		return false;
	}
	if (rec->lockerCount > RW_EFF_MAX_LOCKERS || rec->usedPayload > RW_EFF_CAPACITY ||
	    rec->reserved0 != 0u || rec->reserved1 != 0u) {
		return false;
	}

	uint32_t expectedOff = 0u;
	for (uint32_t i = 0u; i < rec->lockerCount; i++) {
		uint32_t tid = rec->meta[i].typeId;
		uint32_t off = rec->meta[i].offset;
		uint32_t len = rec->meta[i].length;

		if (rw_eff_tag_is_sentinel_or_wildcard(tid)) {
			return false;
		}
		if (len == 0u || len > RW_EFF_MAX_LOCKER_DATA) {
			return false;
		}
		if (off != expectedOff || off + len > rec->usedPayload) {
			return false;
		}
		for (uint32_t j = 0u; j < i; j++) {
			if (rw_eff_tag_matches(rec->meta[j].typeId, tid)) {
				return false;
			}
		}
		expectedOff += len;
	}
	if (expectedOff != rec->usedPayload) {
		return false;
	}

	/* Unused metadata slots and trailing payload bytes must be cleanly zeroed */
	if (rec->lockerCount < RW_EFF_MAX_LOCKERS) {
		const uint8_t *tailMeta = (const uint8_t *)&rec->meta[rec->lockerCount];
		size_t tailMetaBytes = (size_t)(RW_EFF_MAX_LOCKERS - rec->lockerCount) * sizeof(rec->meta[0]);
		if (!rw_eff_is_all_zero(tailMeta, tailMetaBytes)) {
			return false;
		}
	}
	if (rec->usedPayload < RW_EFF_CAPACITY) {
		if (!rw_eff_is_all_zero(rec->payload + rec->usedPayload, RW_EFF_CAPACITY - rec->usedPayload)) {
			return false;
		}
	}

	uint8_t digest[32];
	rw_eff_record_compute_digest(rec, digest);
	bool ok = rw_eff_ct_eq(digest, rec->digest, 32u);
	rw_eff_wipe(digest, sizeof(digest));
	return ok;
}

/* =========================================================================
 * Injectable Platform Operations & Core Effaceable Storage Engine
 * ========================================================================= */

/*
 * readSlot returns:
 *   0   = full 4096-byte slot read
 *   1   = file does not exist (ENOENT) or clean EOF at slot boundary (slot not yet written)
 *  <0   = I/O error or short/torn read
 */
struct RwEffPlatformOps {
	void     *ctx;
	int      (*readSlot)(void *ctx, uint32_t slotIdx, uint8_t buf[RW_EFF_SLOT_SIZE]);
	int      (*writeSlot)(void *ctx, uint32_t slotIdx, const uint8_t buf[RW_EFF_SLOT_SIZE]);
	void     (*randomBytes)(void *ctx, uint8_t *buf, size_t len);
	void    *(*allocBuf)(void *ctx, size_t len);
	void     (*freeBuf)(void *ctx, void *ptr, size_t len);
	bool     (*isStorageWritable)(void *ctx); /* optional; NULL means always writable */
	uint64_t (*uptimeNs)(void *ctx);          /* optional monotonic clock for pure-int write latency */
};

struct RwEffStats {
	uint64_t getHits;
	uint64_t getMisses;
	uint64_t setCalls;
	uint64_t effaceCalls;
	uint64_t spaceCalls;
	uint64_t nonceCalls;
	uint64_t deniedCalls;
	uint64_t tornRecoveries;
	uint64_t corruptFallbacks;
	uint64_t resets;
	uint64_t writeErrors;
	uint64_t writeOps;
	uint64_t lastWriteUs;
	uint64_t maxWriteUs;
	uint64_t totalWriteUs;
};

struct RwEffEngine {
	struct RwEffPlatformOps ops;
	bool     initialized;
	bool     loaded;
	bool     ephemeralReady;
	bool     cryptoGood;
	bool     corruptFallback;
	bool     resetRequested;
	bool     nonceReady;
	int      newestSlot;            /* -1 = none persisted yet, 0 or 1 */
	struct RwEffStats  stats;
	uint8_t  nonce[RW_EFF_NONCE_SIZE];
	struct RwEffRecord record;
};

static inline void
rw_eff_clear_record(struct RwEffRecord *rec)
{
	rw_eff_wipe(rec, sizeof(*rec));
	rec->magic = RW_EFF_MAGIC;
	rec->version = RW_EFF_VERSION;
	rec->generation = 0u;
}

static inline void
rw_eff_engine_init(struct RwEffEngine *eng, const struct RwEffPlatformOps *ops)
{
	rw_eff_wipe(eng, sizeof(*eng));
	eng->ops = *ops;
	eng->newestSlot = -1;
	eng->cryptoGood = rw_eff_crypto_selftest();
	rw_eff_clear_record(&eng->record);
	eng->initialized = true;
}

static inline int
rw_eff_write_record_slot(struct RwEffEngine *eng, uint32_t slotIdx, struct RwEffRecord *rec)
{
	if (eng->ops.allocBuf == NULL || eng->ops.freeBuf == NULL || eng->ops.writeSlot == NULL) {
		return -1;
	}
	uint8_t *slotBuf = (uint8_t *)eng->ops.allocBuf(eng->ops.ctx, RW_EFF_SLOT_SIZE);
	if (slotBuf == NULL) {
		return -1;
	}
	memset(slotBuf, 0, RW_EFF_SLOT_SIZE);
	rec->magic = RW_EFF_MAGIC;
	rec->version = RW_EFF_VERSION;
	rw_eff_record_compute_digest(rec, rec->digest);
	memcpy(slotBuf, rec, sizeof(*rec));
	uint64_t t0 = (eng->ops.uptimeNs != NULL) ? eng->ops.uptimeNs(eng->ops.ctx) : 0u;
	int rc = eng->ops.writeSlot(eng->ops.ctx, slotIdx, slotBuf);
	if (rc == 0) {
		eng->stats.writeOps++;
		if (eng->ops.uptimeNs != NULL) {
			uint64_t t1 = eng->ops.uptimeNs(eng->ops.ctx);
			uint64_t elapsedUs = (t1 >= t0) ? ((t1 - t0) / 1000u) : 0u;
			eng->stats.lastWriteUs = elapsedUs;
			if (elapsedUs > eng->stats.maxWriteUs) {
				eng->stats.maxWriteUs = elapsedUs;
			}
			if (eng->stats.totalWriteUs <= (~((uint64_t)0u) - elapsedUs)) {
				eng->stats.totalWriteUs += elapsedUs;
			}
		}
	}
	rw_eff_wipe(slotBuf, RW_EFF_SLOT_SIZE);
	eng->ops.freeBuf(eng->ops.ctx, slotBuf, RW_EFF_SLOT_SIZE);
	return rc;
}

/*
 * Lazy load (invoked on first operation once /private/var is writable).
 * If /private/var is still read-only during early boot, serves ephemeral empty
 * state WITHOUT latching loaded=true so the real on-disk store loads cleanly
 * as soon as /private/var becomes writable.
 */
static RW_EFF_NOINLINE void
rw_eff_engine_load(struct RwEffEngine *eng)
{
	if (!eng->initialized || !eng->cryptoGood || eng->loaded) {
		return;
	}
	if (eng->ops.isStorageWritable != NULL && !eng->ops.isStorageWritable(eng->ops.ctx)) {
		if (!eng->ephemeralReady) {
			rw_eff_clear_record(&eng->record);
			eng->newestSlot = -1;
			eng->ephemeralReady = true;
		}
		return;
	}

	eng->loaded = true;
	eng->ephemeralReady = false;

	/*
	 * Escape hatch: passcode_reset=1 clears BOTH slots to valid empty sealed records.
	 * Use monotonic generation > any existing valid on-disk slot so even a mid-reset
	 * power cut between slot 0 and slot 1 can NEVER resurrect a pre-reset 'BAG1' locker.
	 */
	if (eng->resetRequested) {
		uint64_t prevMaxGen = 0u;
		if (eng->ops.allocBuf != NULL && eng->ops.freeBuf != NULL && eng->ops.readSlot != NULL) {
			uint8_t *rbuf = (uint8_t *)eng->ops.allocBuf(eng->ops.ctx, RW_EFF_SLOT_SIZE);
			struct RwEffRecord *rrec = (struct RwEffRecord *)eng->ops.allocBuf(eng->ops.ctx, sizeof(struct RwEffRecord));
			if (rbuf != NULL && rrec != NULL) {
				for (uint32_t s = 0u; s < 2u; s++) {
					if (eng->ops.readSlot(eng->ops.ctx, s, rbuf) == 0) {
						memcpy(rrec, rbuf, sizeof(*rrec));
						if (rw_eff_record_validate(rrec) && rrec->generation > prevMaxGen) {
							prevMaxGen = rrec->generation;
						}
					}
				}
			}
			if (rbuf != NULL) { rw_eff_wipe(rbuf, RW_EFF_SLOT_SIZE); eng->ops.freeBuf(eng->ops.ctx, rbuf, RW_EFF_SLOT_SIZE); }
			if (rrec != NULL) { rw_eff_wipe(rrec, sizeof(*rrec)); eng->ops.freeBuf(eng->ops.ctx, rrec, sizeof(*rrec)); }
		}
		uint64_t baseGen = (prevMaxGen < (~((uint64_t)0u) - 2u)) ? (prevMaxGen + 1u) : 1u;

		rw_eff_clear_record(&eng->record);
		rw_eff_wipe(eng->nonce, sizeof(eng->nonce));
		eng->nonceReady = false;
		eng->corruptFallback = false;
		eng->newestSlot = -1;
		eng->record.generation = baseGen;
		int w0 = rw_eff_write_record_slot(eng, 0u, &eng->record);
		if (w0 == 0) {
			eng->newestSlot = 0;
			eng->record.generation = baseGen + 1u;
			if (rw_eff_write_record_slot(eng, 1u, &eng->record) == 0) {
				eng->newestSlot = 1;
			} else {
				eng->record.generation = baseGen;
				eng->stats.writeErrors++;
			}
		} else {
			eng->record.generation = 0u;
			eng->stats.writeErrors++;
		}
		eng->stats.resets++;
		return;
	}

	if (eng->ops.allocBuf == NULL || eng->ops.freeBuf == NULL || eng->ops.readSlot == NULL) {
		rw_eff_clear_record(&eng->record);
		eng->newestSlot = -1;
		eng->corruptFallback = true;
		eng->stats.corruptFallbacks++;
		return;
	}

	uint8_t *buf0 = (uint8_t *)eng->ops.allocBuf(eng->ops.ctx, RW_EFF_SLOT_SIZE);
	uint8_t *buf1 = (uint8_t *)eng->ops.allocBuf(eng->ops.ctx, RW_EFF_SLOT_SIZE);
	struct RwEffRecord *rec0 = (struct RwEffRecord *)eng->ops.allocBuf(eng->ops.ctx, sizeof(struct RwEffRecord));
	struct RwEffRecord *rec1 = (struct RwEffRecord *)eng->ops.allocBuf(eng->ops.ctx, sizeof(struct RwEffRecord));
	if (buf0 == NULL || buf1 == NULL || rec0 == NULL || rec1 == NULL) {
		if (buf0 != NULL) { rw_eff_wipe(buf0, RW_EFF_SLOT_SIZE); eng->ops.freeBuf(eng->ops.ctx, buf0, RW_EFF_SLOT_SIZE); }
		if (buf1 != NULL) { rw_eff_wipe(buf1, RW_EFF_SLOT_SIZE); eng->ops.freeBuf(eng->ops.ctx, buf1, RW_EFF_SLOT_SIZE); }
		if (rec0 != NULL) { rw_eff_wipe(rec0, sizeof(*rec0)); eng->ops.freeBuf(eng->ops.ctx, rec0, sizeof(*rec0)); }
		if (rec1 != NULL) { rw_eff_wipe(rec1, sizeof(*rec1)); eng->ops.freeBuf(eng->ops.ctx, rec1, sizeof(*rec1)); }
		rw_eff_clear_record(&eng->record);
		eng->newestSlot = -1;
		eng->corruptFallback = true;
		eng->stats.corruptFallbacks++;
		return;
	}

	int r0 = eng->ops.readSlot(eng->ops.ctx, 0u, buf0);
	int r1 = eng->ops.readSlot(eng->ops.ctx, 1u, buf1);

	/* File does not exist yet -> clean empty store (zero regression on passwordless boot) */
	if (r0 == 1 && r1 == 1) {
		rw_eff_clear_record(&eng->record);
		eng->newestSlot = -1;
		eng->corruptFallback = false;
		rw_eff_wipe(buf0, RW_EFF_SLOT_SIZE);
		rw_eff_wipe(buf1, RW_EFF_SLOT_SIZE);
		rw_eff_wipe(rec0, sizeof(*rec0));
		rw_eff_wipe(rec1, sizeof(*rec1));
		eng->ops.freeBuf(eng->ops.ctx, buf0, RW_EFF_SLOT_SIZE);
		eng->ops.freeBuf(eng->ops.ctx, buf1, RW_EFF_SLOT_SIZE);
		eng->ops.freeBuf(eng->ops.ctx, rec0, sizeof(*rec0));
		eng->ops.freeBuf(eng->ops.ctx, rec1, sizeof(*rec1));
		return;
	}

	bool v0 = false;
	bool v1 = false;
	if (r0 == 0) {
		memcpy(rec0, buf0, sizeof(*rec0));
		v0 = rw_eff_record_validate(rec0);
	}
	if (r1 == 0) {
		memcpy(rec1, buf1, sizeof(*rec1));
		v1 = rw_eff_record_validate(rec1);
	}
	rw_eff_wipe(buf0, RW_EFF_SLOT_SIZE);
	rw_eff_wipe(buf1, RW_EFF_SLOT_SIZE);
	eng->ops.freeBuf(eng->ops.ctx, buf0, RW_EFF_SLOT_SIZE);
	eng->ops.freeBuf(eng->ops.ctx, buf1, RW_EFF_SLOT_SIZE);

	if (!v0 && !v1) {
		/*
		 * Both slots invalid/corrupted -> safe corrupt fallback:
		 * never return corrupt bytes, never block passwordless boot or passcode reset,
		 * and self-heal on next setLocker / passcode_reset=1.
		 */
		rw_eff_clear_record(&eng->record);
		eng->newestSlot = -1;
		eng->corruptFallback = true;
		eng->stats.corruptFallbacks++;
	} else if (v0 && (!v1 || rec0->generation >= rec1->generation)) {
		memcpy(&eng->record, rec0, sizeof(eng->record));
		eng->newestSlot = 0;
		eng->corruptFallback = false;
		if (!v1 && r1 != 1) {
			eng->stats.tornRecoveries++;
		}
	} else {
		memcpy(&eng->record, rec1, sizeof(eng->record));
		eng->newestSlot = 1;
		eng->corruptFallback = false;
		if (!v0) {
			eng->stats.tornRecoveries++;
		}
	}

	rw_eff_wipe(rec0, sizeof(*rec0));
	rw_eff_wipe(rec1, sizeof(*rec1));
	eng->ops.freeBuf(eng->ops.ctx, rec0, sizeof(*rec0));
	eng->ops.freeBuf(eng->ops.ctx, rec1, sizeof(*rec1));
}

/*
 * Strictly read-only cold-boot auto-load (invoked by hw.nx789j_effaceable sysctl):
 *   - Loads and validates an existing /private/var/hakios-effaceable dual-slot
 *     store (including torn-write fallback) once /private/var is mounted writable.
 *   - NEVER triggers passcode_reset=1 writes or any disk mutation.
 */
static inline void
rw_eff_engine_autoload_ro(struct RwEffEngine *eng)
{
	if (!eng->initialized || !eng->cryptoGood || eng->loaded || eng->resetRequested) {
		return;
	}
	rw_eff_engine_load(eng);
}

/* Find locker index matching (typeId & 0x7fffffffu); returns -1 if absent */
static inline int32_t
rw_eff_find_locker_idx(const struct RwEffRecord *rec, uint32_t typeId)
{
	for (uint32_t i = 0u; i < rec->lockerCount; i++) {
		if (rw_eff_tag_matches(rec->meta[i].typeId, typeId)) {
			return (int32_t)i;
		}
	}
	return -1;
}

/* Remove entry idx from rec and compact payload + metadata cleanly */
static inline void
rw_eff_remove_locker_at(struct RwEffRecord *rec, uint32_t idx)
{
	uint32_t off = rec->meta[idx].offset;
	uint32_t len = rec->meta[idx].length;
	uint32_t tailStart = off + len;
	uint32_t tailBytes = rec->usedPayload - tailStart;

	if (tailBytes > 0u) {
		memmove(rec->payload + off, rec->payload + tailStart, tailBytes);
	}
	rec->usedPayload -= len;
	rw_eff_wipe(rec->payload + rec->usedPayload, len);

	for (uint32_t i = idx + 1u; i < rec->lockerCount; i++) {
		rec->meta[i - 1u] = rec->meta[i];
		rec->meta[i - 1u].offset = (uint16_t)(rec->meta[i - 1u].offset - len);
	}
	rec->lockerCount--;
	rw_eff_wipe(&rec->meta[rec->lockerCount], sizeof(rec->meta[0]));
}

/* =========================================================================
 * Core Operations (Selectors 0..11 + callPlatformFunction)
 * ========================================================================= */

static inline uint32_t
rw_eff_get_capacity(const struct RwEffEngine *eng)
{
	(void)eng;
	return RW_EFF_CAPACITY;
}

static inline uint32_t
rw_eff_is_formatted(struct RwEffEngine *eng)
{
	if (!eng->initialized || !eng->cryptoGood) {
		return 0u;
	}
	rw_eff_engine_load(eng);
	return 1u;
}

/*
 * Selector 5 (getLocker):
 *   - Copies min(bufCap, actualLen) bytes into outBuf (when outBuf != NULL && bufCap > 0).
 *   - Writes full stored locker length into *actualLenOut (even when bufCap == 0 or < actualLen,
 *     matching stock AppleEffaceableStorage size-probe contract).
 *   - Returns RW_EFF_RET_NOT_FOUND if absent, RW_EFF_RET_NOT_PRIVILEGED on private/protected violation.
 */
static RW_EFF_NOINLINE int32_t
rw_eff_get_locker(struct RwEffEngine *eng, uint32_t typeId,
    uint8_t *outBuf, size_t bufCap, size_t *actualLenOut,
    bool isExternal, bool isUntrusted)
{
	if (actualLenOut == NULL) {
		return RW_EFF_RET_BAD_ARGUMENT;
	}
	*actualLenOut = 0u;
	if (!eng->initialized || !eng->cryptoGood) {
		return RW_EFF_RET_NOT_READY;
	}
	rw_eff_engine_load(eng);

	int32_t idx = rw_eff_find_locker_idx(&eng->record, typeId);
	if (idx < 0) {
		eng->stats.getMisses++;
		return RW_EFF_RET_NOT_FOUND;
	}

	const struct RwEffLockerMeta *m = &eng->record.meta[(uint32_t)idx];
	if (isUntrusted && rw_eff_tag_is_protected(m->typeId)) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_NOT_PRIVILEGED;
	}
	if (isExternal && rw_eff_tag_is_private(m->typeId)) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_NOT_PRIVILEGED;
	}

	size_t actualLen = m->length;
	if (outBuf != NULL && bufCap > 0u) {
		size_t toCopy = (bufCap < actualLen) ? bufCap : actualLen;
		memcpy(outBuf, eng->record.payload + m->offset, toCopy);
	}
	*actualLenOut = actualLen;
	eng->stats.getHits++;
	return RW_EFF_RET_SUCCESS;
}

/*
 * Validate an oversized setLocker request (dataLen > RW_EFF_CAPACITY) without
 * requiring the caller to allocate >RW_EFF_CAPACITY bytes on kernel heap.
 * Preserves exact 23G90 privilege / sentinel / writable / NO_SPACE error priority
 * and never mutates eng->record or disk.
 */
static RW_EFF_NOINLINE int32_t
rw_eff_set_locker_oversize_check(struct RwEffEngine *eng, uint32_t typeId,
    size_t dataLen, bool isExternal, bool isUntrusted)
{
	if (!eng->initialized || !eng->cryptoGood) {
		return RW_EFF_RET_NOT_READY;
	}
	if (dataLen == 0u || dataLen > RW_EFF_MAX_WIRE_LOCKER_DATA) {
		return RW_EFF_RET_BAD_ARGUMENT;
	}
	if (isUntrusted && rw_eff_tag_is_protected(typeId)) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_NOT_PRIVILEGED;
	}
	if (isExternal && rw_eff_tag_is_private(typeId)) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_NOT_PRIVILEGED;
	}
	if (rw_eff_tag_is_sentinel_or_wildcard(typeId)) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_BAD_ARGUMENT;
	}

	rw_eff_engine_load(eng);
	if (!eng->loaded) {
		return RW_EFF_RET_NOT_WRITABLE;
	}

	int32_t existingIdx = rw_eff_find_locker_idx(&eng->record, typeId);
	if (existingIdx >= 0) {
		uint32_t storedId = eng->record.meta[(uint32_t)existingIdx].typeId;
		if (isUntrusted && rw_eff_tag_is_protected(storedId)) {
			eng->stats.deniedCalls++;
			return RW_EFF_RET_NOT_PRIVILEGED;
		}
		if (isExternal && rw_eff_tag_is_private(storedId)) {
			eng->stats.deniedCalls++;
			return RW_EFF_RET_NOT_PRIVILEGED;
		}
	}
	return RW_EFF_RET_NO_SPACE;
}

/*
 * Selector 6 (setLocker):
 *   - Atomically creates or replaces a single locker in the alternate dual-slot.
 *   - Enforces full-capacity quota (up to RW_EFF_CAPACITY = 3072 B, matching 23G90)
 *     and rejects overflow atomically with RW_EFF_RET_NO_SPACE without touching disk
 *     or existing lockers ('BAG1', etc.).
 *   - Never mutates eng->record if disk persistence fails (strict RAM/disk consistency).
 */
static RW_EFF_NOINLINE int32_t
rw_eff_set_locker(struct RwEffEngine *eng, uint32_t typeId,
    const uint8_t *data, size_t dataLen,
    bool isExternal, bool isUntrusted)
{
	if (!eng->initialized || !eng->cryptoGood) {
		return RW_EFF_RET_NOT_READY;
	}
	if (data == NULL || dataLen == 0u || dataLen > RW_EFF_MAX_WIRE_LOCKER_DATA) {
		return RW_EFF_RET_BAD_ARGUMENT;
	}
	if (isUntrusted && rw_eff_tag_is_protected(typeId)) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_NOT_PRIVILEGED;
	}
	if (isExternal && rw_eff_tag_is_private(typeId)) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_NOT_PRIVILEGED;
	}
	if (rw_eff_tag_is_sentinel_or_wildcard(typeId)) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_BAD_ARGUMENT;
	}

	rw_eff_engine_load(eng);
	if (!eng->loaded) {
		/* /private/var is still read-only during early boot: refuse volatile fake-persist */
		return RW_EFF_RET_NOT_WRITABLE;
	}

	int32_t existingIdx = rw_eff_find_locker_idx(&eng->record, typeId);
	uint32_t existingLen = 0u;
	if (existingIdx >= 0) {
		uint32_t storedId = eng->record.meta[(uint32_t)existingIdx].typeId;
		if (isUntrusted && rw_eff_tag_is_protected(storedId)) {
			eng->stats.deniedCalls++;
			return RW_EFF_RET_NOT_PRIVILEGED;
		}
		if (isExternal && rw_eff_tag_is_private(storedId)) {
			eng->stats.deniedCalls++;
			return RW_EFF_RET_NOT_PRIVILEGED;
		}
		existingLen = eng->record.meta[(uint32_t)existingIdx].length;
	} else if (eng->record.lockerCount >= RW_EFF_MAX_LOCKERS) {
		return RW_EFF_RET_NO_SPACE;
	}

	if (dataLen > RW_EFF_CAPACITY) {
		return RW_EFF_RET_NO_SPACE;
	}
	uint32_t usedWithout = eng->record.usedPayload - existingLen;
	if ((size_t)usedWithout + dataLen > RW_EFF_CAPACITY) {
		return RW_EFF_RET_NO_SPACE;
	}
	if (eng->record.generation >= (~((uint64_t)0u) - 1u)) {
		return RW_EFF_RET_INTERNAL_ERROR;
	}

	if (eng->ops.allocBuf == NULL || eng->ops.freeBuf == NULL) {
		return RW_EFF_RET_NO_MEMORY;
	}
	struct RwEffRecord *nextRec = (struct RwEffRecord *)eng->ops.allocBuf(eng->ops.ctx, sizeof(struct RwEffRecord));
	if (nextRec == NULL) {
		return RW_EFF_RET_NO_MEMORY;
	}

	memcpy(nextRec, &eng->record, sizeof(*nextRec));
	if (existingIdx >= 0) {
		rw_eff_remove_locker_at(nextRec, (uint32_t)existingIdx);
	}
	uint32_t slotPos = nextRec->lockerCount;
	uint32_t newOff = nextRec->usedPayload;
	nextRec->meta[slotPos].typeId = typeId;
	nextRec->meta[slotPos].offset = (uint16_t)newOff;
	nextRec->meta[slotPos].length = (uint16_t)dataLen;
	memcpy(nextRec->payload + newOff, data, dataLen);
	nextRec->usedPayload = newOff + (uint32_t)dataLen;
	nextRec->lockerCount = slotPos + 1u;
	nextRec->generation++;

	uint32_t targetSlot = (eng->newestSlot == 0) ? 1u : 0u;
	int wrc = rw_eff_write_record_slot(eng, targetSlot, nextRec);
	int32_t ret = RW_EFF_RET_SUCCESS;
	if (wrc == 0) {
		memcpy(&eng->record, nextRec, sizeof(eng->record));
		eng->newestSlot = (int)targetSlot;
		eng->corruptFallback = false;
		eng->stats.setCalls++;
	} else {
		eng->stats.writeErrors++;
		ret = RW_EFF_RET_IO_ERROR;
	}

	rw_eff_wipe(nextRec, sizeof(*nextRec));
	eng->ops.freeBuf(eng->ops.ctx, nextRec, sizeof(*nextRec));
	return ret;
}

/*
 * Selector 7 (effaceLocker):
 *   - Removes a single named locker and persists atomically to the alternate slot.
 *   - Wildcard ('****') is ALWAYS refused (zero mass-wipe safety invariant).
 *   - Sentinel ('DONE') is ALWAYS refused with RW_EFF_RET_BAD_ARGUMENT.
 */
static RW_EFF_NOINLINE int32_t
rw_eff_efface_locker(struct RwEffEngine *eng, uint32_t typeId,
    bool isExternal, bool isUntrusted)
{
	if (!eng->initialized || !eng->cryptoGood) {
		return RW_EFF_RET_NOT_READY;
	}
	uint32_t base = typeId & RW_EFF_TAG_ID_MASK;
	if (base == RW_EFF_TAG_WILDCARD) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_NOT_PERMITTED;
	}
	if (typeId == 0u || base == 0u || base == RW_EFF_TAG_DONE) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_BAD_ARGUMENT;
	}

	rw_eff_engine_load(eng);
	if (!eng->loaded) {
		return RW_EFF_RET_NOT_WRITABLE;
	}

	int32_t idx = rw_eff_find_locker_idx(&eng->record, typeId);
	if (idx < 0) {
		return RW_EFF_RET_NOT_FOUND;
	}
	uint32_t storedId = eng->record.meta[(uint32_t)idx].typeId;
	if (isUntrusted && rw_eff_tag_is_protected(storedId)) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_NOT_PRIVILEGED;
	}
	if (isExternal && rw_eff_tag_is_private(storedId)) {
		eng->stats.deniedCalls++;
		return RW_EFF_RET_NOT_PRIVILEGED;
	}

	if (eng->record.generation >= (~((uint64_t)0u) - 1u)) {
		return RW_EFF_RET_INTERNAL_ERROR;
	}

	if (eng->ops.allocBuf == NULL || eng->ops.freeBuf == NULL) {
		return RW_EFF_RET_NO_MEMORY;
	}
	struct RwEffRecord *nextRec = (struct RwEffRecord *)eng->ops.allocBuf(eng->ops.ctx, sizeof(struct RwEffRecord));
	if (nextRec == NULL) {
		return RW_EFF_RET_NO_MEMORY;
	}

	memcpy(nextRec, &eng->record, sizeof(*nextRec));
	rw_eff_remove_locker_at(nextRec, (uint32_t)idx);
	nextRec->generation++;

	uint32_t targetSlot = (eng->newestSlot == 0) ? 1u : 0u;
	int wrc = rw_eff_write_record_slot(eng, targetSlot, nextRec);
	int32_t ret = RW_EFF_RET_SUCCESS;
	if (wrc == 0) {
		memcpy(&eng->record, nextRec, sizeof(eng->record));
		eng->newestSlot = (int)targetSlot;
		eng->corruptFallback = false;
		eng->stats.effaceCalls++;
	} else {
		eng->stats.writeErrors++;
		ret = RW_EFF_RET_IO_ERROR;
	}

	rw_eff_wipe(nextRec, sizeof(*nextRec));
	eng->ops.freeBuf(eng->ops.ctx, nextRec, sizeof(*nextRec));
	return ret;
}

/*
 * Selector 8 (lockerSpace):
 *   - Returns exact payload bytes guaranteed to fit for setLocker(typeId, ...),
 *     up to full RW_EFF_CAPACITY (3072 B, matching 23G90 AppleEffaceableStorage 0x6584).
 *   - Non-destructive read query: accepts any typeId (including 0 / generic probe,
 *     which never matches a stored locker and returns total remaining free payload).
 */
static RW_EFF_NOINLINE int32_t
rw_eff_locker_space(struct RwEffEngine *eng, uint32_t typeId, uint32_t *spaceOut)
{
	if (spaceOut == NULL) {
		return RW_EFF_RET_BAD_ARGUMENT;
	}
	*spaceOut = 0u;
	if (!eng->initialized || !eng->cryptoGood) {
		return RW_EFF_RET_NOT_READY;
	}
	rw_eff_engine_load(eng);

	int32_t existingIdx = rw_eff_find_locker_idx(&eng->record, typeId);
	uint32_t usedWithout = eng->record.usedPayload;
	if (existingIdx >= 0) {
		usedWithout -= eng->record.meta[(uint32_t)existingIdx].length;
	} else if (eng->record.lockerCount >= RW_EFF_MAX_LOCKERS) {
		eng->stats.spaceCalls++;
		*spaceOut = 0u;
		return RW_EFF_RET_SUCCESS;
	}

	uint32_t avail = (usedWithout < RW_EFF_CAPACITY) ? (RW_EFF_CAPACITY - usedWithout) : 0u;
	if (avail > RW_EFF_MAX_LOCKER_DATA) {
		avail = RW_EFF_MAX_LOCKER_DATA;
	}
	*spaceOut = avail;
	eng->stats.spaceCalls++;
	return RW_EFF_RET_SUCCESS;
}

/*
 * Selector 10 (generateNonce):
 *   - Returns a consistent boot-cached 20-byte nonce derived via SHA-256 over
 *     32 bytes of OS CSPRNG entropy (never writes hardware or encrypts disk).
 */
static RW_EFF_NOINLINE int32_t
rw_eff_generate_nonce(struct RwEffEngine *eng, uint8_t outNonce[RW_EFF_NONCE_SIZE])
{
	if (outNonce == NULL) {
		return RW_EFF_RET_BAD_ARGUMENT;
	}
	if (!eng->initialized || !eng->cryptoGood) {
		return RW_EFF_RET_NOT_READY;
	}
	rw_eff_engine_load(eng);

	if (!eng->nonceReady) {
		if (eng->ops.randomBytes == NULL) {
			return RW_EFF_RET_NOT_READY;
		}
		static const uint8_t kNonceDomain[16] = {
			'N', 'X', '7', '8', '9', 'J', '-', 'E',
			'F', 'F', '-', 'N', 'O', 'N', 'C', 'E',
		};
		uint8_t seed[32];
		uint8_t digest[32];
		struct RwEffSha256Ctx c;

		eng->ops.randomBytes(eng->ops.ctx, seed, sizeof(seed));
		rw_eff_sha256_init(&c);
		rw_eff_sha256_update(&c, kNonceDomain, sizeof(kNonceDomain));
		rw_eff_sha256_update(&c, seed, sizeof(seed));
		rw_eff_sha256_final(&c, digest);
		memcpy(eng->nonce, digest, RW_EFF_NONCE_SIZE);
		eng->nonceReady = true;
		rw_eff_wipe(seed, sizeof(seed));
		rw_eff_wipe(digest, sizeof(digest));
	}

	memcpy(outNonce, eng->nonce, RW_EFF_NONCE_SIZE);
	eng->stats.nonceCalls++;
	return RW_EFF_RET_SUCCESS;
}

/* =========================================================================
 * Single-Source-of-Truth 23G90 UserClient Selector Dispatcher (Selectors 0..11)
 *
 * Verified instruction-for-instruction against 23G90 kc.macho
 * com.apple.driver.AppleEffaceableStorageUserClient::externalMethod
 * (12-entry jump table 0..11; >11 -> kIOReturnUnsupported).
 * Executed under gEffLock in kernel after IOMemoryDescriptor readInput() and
 * before writeOutput()/IOLog()/setProperty(), and tested directly on host.
 * ========================================================================= */

struct RwEffExternalCall {
	/* Inputs */
	uint32_t       scalarInCount;
	uint32_t       scalarOutCount;
	uint64_t       scalarIn[2];
	const uint8_t *structIn;
	size_t         structInSize;
	uint8_t       *structOut;
	size_t         structOutCap;
	size_t         callerOutCap;
	bool           isUntrusted;
	/* Outputs */
	uint64_t       scalarOut[1];
	uint32_t       scalarOutProduced;
	size_t         structOutCopyLen;
	bool           hasStructOut;
	bool           refusedDestructive;
	bool           unknownSelector;
};

static RW_EFF_NOINLINE int32_t
rw_eff_external_method(struct RwEffEngine *eng, uint32_t selector, struct RwEffExternalCall *c)
{
	if (eng == NULL || c == NULL) {
		return RW_EFF_RET_BAD_ARGUMENT;
	}
	c->scalarOut[0] = 0u;
	c->scalarOutProduced = 0u;
	c->structOutCopyLen = 0u;
	c->hasStructOut = false;
	c->refusedDestructive = false;
	c->unknownSelector = false;

	switch (selector) {
	case RW_EFF_SEL_GET_CAPACITY:
		if (c->scalarOutCount != 1u) {
			return RW_EFF_RET_BAD_ARGUMENT;
		}
		c->scalarOut[0] = (uint64_t)rw_eff_get_capacity(eng);
		c->scalarOutProduced = 1u;
		return RW_EFF_RET_SUCCESS;

	case RW_EFF_SEL_IS_FORMATTED:
		if (c->scalarOutCount != 1u) {
			return RW_EFF_RET_BAD_ARGUMENT;
		}
		c->scalarOut[0] = (uint64_t)rw_eff_is_formatted(eng);
		c->scalarOutProduced = 1u;
		return RW_EFF_RET_SUCCESS;

	case RW_EFF_SEL_GET_LOCKER: {
		if (c->scalarInCount != 1u || c->scalarOutCount != 1u) {
			return RW_EFF_RET_BAD_ARGUMENT;
		}
		uint32_t typeId = (uint32_t)c->scalarIn[0];
		size_t actualLen = 0u;
		int32_t rc = rw_eff_get_locker(eng, typeId, c->structOut, c->structOutCap,
		    &actualLen, /*isExternal=*/true, c->isUntrusted);
		c->scalarOutProduced = 1u;
		if (rc == RW_EFF_RET_SUCCESS) {
			size_t copyLen = (c->structOutCap < actualLen) ? c->structOutCap : actualLen;
			c->scalarOut[0] = (uint64_t)actualLen;
			c->structOutCopyLen = copyLen;
			c->hasStructOut = (copyLen > 0u || actualLen < c->callerOutCap);
		} else {
			c->scalarOut[0] = 0u;
		}
		return rc;
	}

	case RW_EFF_SEL_SET_LOCKER: {
		if (c->scalarInCount != 1u || c->structInSize == 0u) {
			return RW_EFF_RET_BAD_ARGUMENT;
		}
		uint32_t typeId = (uint32_t)c->scalarIn[0];
		if (c->structInSize > RW_EFF_MAX_LOCKER_DATA) {
			return rw_eff_set_locker_oversize_check(eng, typeId, c->structInSize,
			    /*isExternal=*/true, c->isUntrusted);
		}
		return rw_eff_set_locker(eng, typeId, c->structIn, c->structInSize,
		    /*isExternal=*/true, c->isUntrusted);
	}

	case RW_EFF_SEL_EFFACE_LOCKER: {
		/*
		 * 23G90 keybagd::effaceBlastableBytes reuses scalarOutCount=1 from its
		 * preceding getLocker call; only validate scalarInCount == 1 (matching
		 * 23G90 kc.macho 0xfffffe0008849904) and emit scalarOutProduced = 0.
		 */
		if (c->scalarInCount != 1u) {
			return RW_EFF_RET_BAD_ARGUMENT;
		}
		uint32_t typeId = (uint32_t)c->scalarIn[0];
		return rw_eff_efface_locker(eng, typeId, /*isExternal=*/true, c->isUntrusted);
	}

	case RW_EFF_SEL_LOCKER_SPACE: {
		if (c->scalarInCount != 1u || c->scalarOutCount != 1u) {
			return RW_EFF_RET_BAD_ARGUMENT;
		}
		uint32_t typeId = (uint32_t)c->scalarIn[0];
		uint32_t space = 0u;
		int32_t rc = rw_eff_locker_space(eng, typeId, &space);
		c->scalarOut[0] = (rc == RW_EFF_RET_SUCCESS) ? (uint64_t)space : 0u;
		c->scalarOutProduced = 1u;
		return rc;
	}

	case RW_EFF_SEL_GENERATE_NONCE: {
		if (c->callerOutCap != RW_EFF_NONCE_SIZE || c->structOut == NULL ||
		    c->structOutCap < RW_EFF_NONCE_SIZE) {
			return RW_EFF_RET_BAD_ARGUMENT;
		}
		int32_t rc = rw_eff_generate_nonce(eng, c->structOut);
		if (rc == RW_EFF_RET_SUCCESS) {
			c->structOutCopyLen = RW_EFF_NONCE_SIZE;
			c->hasStructOut = true;
		}
		return rc;
	}

	case RW_EFF_SEL_FORMAT:
	case RW_EFF_SEL_WIPE:
		/* Hard zero-wipe safety invariant (also matches 23G90 default without effaceable-enable-wipe=1) */
		eng->stats.deniedCalls++;
		c->refusedDestructive = true;
		return RW_EFF_RET_NOT_PERMITTED;

	case RW_EFF_SEL_GET_BYTES:
		if (c->scalarInCount != 1u || c->callerOutCap == 0u) {
			return RW_EFF_RET_BAD_ARGUMENT;
		}
		return RW_EFF_RET_UNSUPPORTED;

	case RW_EFF_SEL_SET_BYTES:
		if (c->scalarInCount != 1u || c->structInSize == 0u) {
			return RW_EFF_RET_BAD_ARGUMENT;
		}
		return RW_EFF_RET_UNSUPPORTED;

	case RW_EFF_SEL_SET_LOCKER_WITH_ID:
		if (c->scalarInCount != 2u || c->structInSize == 0u) {
			return RW_EFF_RET_BAD_ARGUMENT;
		}
		return RW_EFF_RET_UNSUPPORTED;

	default:
		c->unknownSelector = true;
		return RW_EFF_RET_UNSUPPORTED;
	}
}

#endif /* _IOKIT_MINIAPPLEEFFACEABLESTORAGECORE_H */
