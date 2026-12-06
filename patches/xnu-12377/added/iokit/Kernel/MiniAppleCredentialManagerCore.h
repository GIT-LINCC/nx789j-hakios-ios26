/*
 * MiniAppleCredentialManagerCore.h
 *
 * Minimal passcode-only AppleCredentialManager (DRCS v2) core engine for NX789J
 * (iOS 26.6.2 / XNU-12377).
 *
 * Strictly scoped to passcode credentials & context lifecycle:
 *   - Supports 23G90 DRCS v2 wire envelope (IOConnectCallStructMethod sel=0):
 *     Create(0x01/0x24/0x34), Delete(0x02), CreateWithExternalForm(0x12/0x25),
 *     AddCredential(0x05, passcode types 1..4 ONLY), ContainsCredential(0x04),
 *     RemoveCredential(0x06/0x09), VerifyPolicy(0x03), SetData(0x28), GetData(0x29),
 *     CopyData(0x35), GetInfo(0x2e), CredGetProperty(0x1b/0x36), EnvVar(0x19/0x1a),
 *     Ping(0x1d/0x2f).
 *   - NEVER fabricates SEP keys, Apple Pay credentials, or TouchID/FaceID biometric
 *     credentials: biometric credential types, ACMSEPControl(0x33), ACMTRM*(0x2b/0x2c),
 *     and ACMSecContextGetUnlockSecret(0x32) are strictly rejected (-14).
 *   - Pure integer (FP_ARITH=0), explicit secret zeroization on delete/remove/expiry,
 *     single-source-of-truth shared with host ASan+UBSan+LSan unit tests.
 */

#ifndef _IOKIT_MINIAPPLECREDENTIALMANAGERCORE_H
#define _IOKIT_MINIAPPLECREDENTIALMANAGERCORE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

/* =========================================================================
 * 23G90 DRCS Wire Constants & ACM Error Codes
 * ========================================================================= */

#define RW_ACM_DRCS_MAGIC               0x53435244u /* "DRCS" LE */
#define RW_ACM_DRCS_VERSION             2u
#define RW_ACM_DRCS_HDR_SIZE            8u
#define RW_ACM_HANDLE_SIZE              16u

/* ACM error codes (matching coreauthd/keybagd performCommand contract) */
#define RW_ACM_ERR_SUCCESS              ((int32_t)0)
#define RW_ACM_ERR_INVALID_PARAM        ((int32_t)-3)
#define RW_ACM_ERR_MEMORY               ((int32_t)-4)
#define RW_ACM_ERR_INTERNAL             ((int32_t)-5)
#define RW_ACM_ERR_CRED_NOT_FOUND       ((int32_t)-7)
#define RW_ACM_ERR_INVALID_CONTEXT      ((int32_t)-8)
#define RW_ACM_ERR_AUTH_FAILED          ((int32_t)-10)
#define RW_ACM_ERR_NOT_SUPPORTED        ((int32_t)-14)

/* 23G90 DRCS command opcodes (verified from 23G90 keybagd & coreauthd) */
enum {
	RW_ACM_CMD_CREATE               = 0x01u,
	RW_ACM_CMD_DELETE               = 0x02u,
	RW_ACM_CMD_VERIFY_POLICY        = 0x03u,
	RW_ACM_CMD_CONTAINS_CRED        = 0x04u,
	RW_ACM_CMD_ADD_CRED             = 0x05u,
	RW_ACM_CMD_REMOVE_CRED_VAL      = 0x06u,
	RW_ACM_CMD_REMOVE_CRED_TYPE     = 0x09u,
	RW_ACM_CMD_CREATE_EXT           = 0x12u,
	RW_ACM_CMD_GET_ENV              = 0x19u,
	RW_ACM_CMD_SET_ENV              = 0x1au,
	RW_ACM_CMD_GLOBAL_CRED_PROP     = 0x1bu,
	RW_ACM_CMD_PING_LEGACY          = 0x1du,
	RW_ACM_CMD_CREATE_EX            = 0x24u,
	RW_ACM_CMD_CREATE_EXT_EX        = 0x25u,
	RW_ACM_CMD_SET_DATA             = 0x28u,
	RW_ACM_CMD_GET_DATA             = 0x29u,
	RW_ACM_CMD_TRM_SAVE             = 0x2bu, /* rejected -14 */
	RW_ACM_CMD_TRM_LOAD             = 0x2cu, /* rejected -14 */
	RW_ACM_CMD_GET_INFO             = 0x2eu,
	RW_ACM_CMD_PING                 = 0x2fu,
	RW_ACM_CMD_GET_UNLOCK_SECRET    = 0x32u, /* rejected -14 */
	RW_ACM_CMD_SEP_CONTROL          = 0x33u, /* rejected -14 */
	RW_ACM_CMD_CREATE_EX2           = 0x34u,
	RW_ACM_CMD_COPY_DATA            = 0x35u,
	RW_ACM_CMD_CTX_CRED_PROP        = 0x36u,
};

/* Passcode-only credential types (1..4); all biometric/SEP types rejected */
#define RW_ACM_CRED_PASSPHRASE          1u
#define RW_ACM_CRED_PASSPHRASE_ENTERED  2u
#define RW_ACM_CRED_PASSPHRASE_PURPOSE  3u
#define RW_ACM_CRED_CUSTOM_PASSPHRASE   4u

#define RW_ACM_SCOPE_CONTEXT            1u
#define RW_ACM_SCOPE_GLOBAL             2u

#define RW_ACM_MAX_CONTEXTS             64u
#define RW_ACM_MAX_SECRET               256u
#define RW_ACM_MAX_DATA_SLOTS           8u
#define RW_ACM_MAX_DATA_BYTES           512u
#define RW_ACM_MAX_ENV_SLOTS            8u
#define RW_ACM_MAX_ENV_BYTES            64u
#define RW_ACM_CTX_TTL_NS               (300ULL * 1000000000ULL) /* 5 min idle TTL */

/* =========================================================================
 * Helpers (Pure Integer, Zero FP/NEON)
 * ========================================================================= */

static inline void
rw_acm_wipe(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;
	while (len-- > 0u) {
		*p++ = 0u;
	}
}

static inline bool
rw_acm_ct_eq(const uint8_t *a, const uint8_t *b, size_t len)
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

static inline uint32_t
rw_acm_load32_le(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void
rw_acm_store32_le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static inline void
rw_acm_store64_le(uint8_t *p, uint64_t v)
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

static inline bool
rw_acm_is_passcode_cred_type(uint32_t credType)
{
	return credType >= RW_ACM_CRED_PASSPHRASE && credType <= RW_ACM_CRED_CUSTOM_PASSPHRASE;
}

static inline bool
rw_acm_payload_has_biometry_policy(const uint8_t *p, size_t rem)
{
	if (p == NULL || rem < 6u) {
		return false;
	}
	for (size_t i = 0u; i + 6u <= rem; i++) {
		if ((i + 8u <= rem && memcmp(p + i, "Biometry", 8u) == 0) ||
		    (i + 7u <= rem && memcmp(p + i, "TouchID", 7u) == 0) ||
		    memcmp(p + i, "FaceID", 6u) == 0) {
			return true;
		}
	}
	return false;
}

/* =========================================================================
 * Context, Data Slot & Platform Callbacks
 * ========================================================================= */

struct RwAcmDataSlot {
	bool     inUse;
	uint32_t dataType;
	uint32_t length;
	uint8_t  bytes[RW_ACM_MAX_DATA_BYTES];
};

struct RwAcmContext {
	bool     inUse;
	uint32_t numericId;
	uint32_t refCount;
	uint64_t lastTouchNs;
	uint8_t  handle[RW_ACM_HANDLE_SIZE];
	bool     hasPassphrase;
	bool     passphraseVerified;
	uint32_t passphraseType;
	uint32_t passphraseLen;
	uint8_t  passphrase[RW_ACM_MAX_SECRET];
	struct RwAcmDataSlot data[RW_ACM_MAX_DATA_SLOTS];
};

struct RwAcmEnvSlot {
	bool     inUse;
	uint32_t varType;
	uint32_t length;
	uint8_t  bytes[RW_ACM_MAX_ENV_BYTES];
};

struct RwAcmPlatformOps {
	void     *ctx;
	void     (*randomBytes)(void *ctx, uint8_t *buf, size_t len);
	uint64_t (*uptimeNs)(void *ctx);
	/* Returns 0 (verified), RW_AKS_RET_NOT_READABLE (wrong), RW_AKS_RET_NOT_PERMITTED (blocked) */
	int32_t  (*verifyPasscode)(void *ctx, const uint8_t *pass, size_t len);
	void     (*queryKeystoreState)(void *ctx, bool *hasPasscodeOut, bool *lockedOut,
	             uint32_t *failedOut, uint32_t *blockedSecOut);
};

struct RwAcmStats {
	uint64_t created;
	uint64_t deleted;
	uint64_t expired;
	uint64_t passCredsAdded;
	uint64_t policyOk;
	uint64_t policyFail;
	uint64_t bioRejected;
	uint64_t sepRejected;
	uint64_t aksLookupsOk;
	uint64_t aksLookupsMiss;
};

struct RwAcmEngine {
	struct RwAcmPlatformOps ops;
	bool     initialized;
	uint32_t nextNumericId;
	struct RwAcmContext contexts[RW_ACM_MAX_CONTEXTS];
	struct RwAcmEnvSlot envVars[RW_ACM_MAX_ENV_SLOTS];
	struct RwAcmStats stats;
};

static inline void
rw_acm_engine_init(struct RwAcmEngine *eng, const struct RwAcmPlatformOps *ops)
{
	memset(eng, 0, sizeof(*eng));
	eng->ops = *ops;
	eng->nextNumericId = 1u;
	eng->initialized = true;
}

static inline void
rw_acm_wipe_context(struct RwAcmContext *c)
{
	rw_acm_wipe(c, sizeof(*c));
}

static inline void
rw_acm_sweep_expired(struct RwAcmEngine *eng, uint64_t nowNs)
{
	for (uint32_t i = 0u; i < RW_ACM_MAX_CONTEXTS; i++) {
		struct RwAcmContext *c = &eng->contexts[i];
		if (c->inUse && nowNs > c->lastTouchNs && (nowNs - c->lastTouchNs) >= RW_ACM_CTX_TTL_NS) {
			rw_acm_wipe_context(c);
			eng->stats.expired++;
		}
	}
}

static inline struct RwAcmContext *
rw_acm_find_context(struct RwAcmEngine *eng, const uint8_t handle[RW_ACM_HANDLE_SIZE], uint64_t nowNs)
{
	rw_acm_sweep_expired(eng, nowNs);
	for (uint32_t i = 0u; i < RW_ACM_MAX_CONTEXTS; i++) {
		struct RwAcmContext *c = &eng->contexts[i];
		if (c->inUse && rw_acm_ct_eq(c->handle, handle, RW_ACM_HANDLE_SIZE)) {
			c->lastTouchNs = nowNs;
			return c;
		}
	}
	return NULL;
}

static inline struct RwAcmContext *
rw_acm_alloc_context(struct RwAcmEngine *eng, uint64_t nowNs)
{
	rw_acm_sweep_expired(eng, nowNs);
	struct RwAcmContext *freeSlot = NULL;
	struct RwAcmContext *oldest = NULL;

	for (uint32_t i = 0u; i < RW_ACM_MAX_CONTEXTS; i++) {
		struct RwAcmContext *c = &eng->contexts[i];
		if (!c->inUse) {
			freeSlot = c;
			break;
		}
		if (oldest == NULL || c->lastTouchNs < oldest->lastTouchNs) {
			oldest = c;
		}
	}
	if (freeSlot == NULL) {
		/* Evict oldest idle context cleanly with full secret wipe */
		if (oldest == NULL) {
			return NULL;
		}
		rw_acm_wipe_context(oldest);
		eng->stats.expired++;
		freeSlot = oldest;
	}
	rw_acm_wipe_context(freeSlot);
	freeSlot->inUse = true;
	freeSlot->refCount = 1u;
	freeSlot->lastTouchNs = nowNs;
	freeSlot->numericId = eng->nextNumericId++;
	if (eng->nextNumericId == 0u) {
		eng->nextNumericId = 1u;
	}
	eng->ops.randomBytes(eng->ops.ctx, freeSlot->handle, RW_ACM_HANDLE_SIZE);
	eng->stats.created++;
	return freeSlot;
}

static inline uint32_t
rw_acm_active_count(const struct RwAcmEngine *eng)
{
	uint32_t n = 0u;
	for (uint32_t i = 0u; i < RW_ACM_MAX_CONTEXTS; i++) {
		if (eng->contexts[i].inUse) {
			n++;
		}
	}
	return n;
}

/* Kernel-to-kernel lookup used by MiniAppleKeyStore (aks_*_with_acm) */
static inline bool
rw_acm_copy_passphrase(struct RwAcmEngine *eng, const uint8_t *extHandle, size_t extLen,
    uint8_t *outBuf, size_t maxLen, size_t *outLen)
{
	if (!eng->initialized || extHandle == NULL || extLen < RW_ACM_HANDLE_SIZE ||
	    outBuf == NULL || outLen == NULL) {
		eng->stats.aksLookupsMiss++;
		return false;
	}
	uint64_t nowNs = eng->ops.uptimeNs(eng->ops.ctx);
	struct RwAcmContext *c = rw_acm_find_context(eng, extHandle, nowNs);
	if (c == NULL || !c->hasPassphrase || c->passphraseLen > maxLen) {
		eng->stats.aksLookupsMiss++;
		return false;
	}
	if (c->passphraseLen > 0u) {
		memcpy(outBuf, c->passphrase, c->passphraseLen);
	}
	*outLen = c->passphraseLen;
	eng->stats.aksLookupsOk++;
	return true;
}

/* =========================================================================
 * Core DRCS v2 Command Dispatcher (IOConnectCallStructMethod selector 0)
 * ========================================================================= */

static inline int32_t
rw_acm_dispatch_drcs(struct RwAcmEngine *eng, const uint8_t *inBuf, size_t inLen,
    uint8_t *outBuf, size_t outCap, size_t *outLen)
{
	if (outLen != NULL) {
		*outLen = 0u;
	}
	if (!eng->initialized || inBuf == NULL || inLen < RW_ACM_DRCS_HDR_SIZE) {
		return RW_ACM_ERR_INVALID_PARAM;
	}
	uint32_t magic = rw_acm_load32_le(inBuf);
	if (magic != RW_ACM_DRCS_MAGIC) {
		return RW_ACM_ERR_INVALID_PARAM;
	}
	uint8_t cmd = inBuf[4];
	const uint8_t *payload = inBuf + RW_ACM_DRCS_HDR_SIZE;
	size_t plen = inLen - RW_ACM_DRCS_HDR_SIZE;
	uint64_t nowNs = eng->ops.uptimeNs(eng->ops.ctx);

	switch (cmd) {
	case RW_ACM_CMD_PING_LEGACY:
	case RW_ACM_CMD_PING:
		return RW_ACM_ERR_SUCCESS;

	case RW_ACM_CMD_CREATE: {
		/* Output: 17B [handle:16][isNew:1] */
		if (outBuf == NULL || outCap < 17u || outLen == NULL) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		struct RwAcmContext *c = rw_acm_alloc_context(eng, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_MEMORY;
		}
		memcpy(outBuf, c->handle, RW_ACM_HANDLE_SIZE);
		outBuf[16] = 1u;
		*outLen = 17u;
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_CREATE_EX:
	case RW_ACM_CMD_CREATE_EX2: {
		/* Output: 21B [handle:16][isNew:1][numericId:4] */
		if (outBuf == NULL || outCap < 21u || outLen == NULL) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		struct RwAcmContext *c = rw_acm_alloc_context(eng, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_MEMORY;
		}
		memcpy(outBuf, c->handle, RW_ACM_HANDLE_SIZE);
		outBuf[16] = 1u;
		rw_acm_store32_le(outBuf + 17u, c->numericId);
		*outLen = 21u;
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_DELETE: {
		if (plen < RW_ACM_HANDLE_SIZE) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		struct RwAcmContext *c = rw_acm_find_context(eng, payload, nowNs);
		if (c != NULL) {
			if (c->refCount > 1u) {
				c->refCount--;
			} else {
				rw_acm_wipe_context(c);
				eng->stats.deleted++;
			}
		}
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_CREATE_EXT:
	case RW_ACM_CMD_CREATE_EXT_EX: {
		/* Input: 16B handle; Output: 5B [valid:4][flags:1] or 9B [valid:4][flags:1][id:4] */
		size_t need = (cmd == RW_ACM_CMD_CREATE_EXT_EX) ? 9u : 5u;
		if (plen < RW_ACM_HANDLE_SIZE || outBuf == NULL || outCap < need || outLen == NULL) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		struct RwAcmContext *c = rw_acm_find_context(eng, payload, nowNs);
		memset(outBuf, 0, need);
		if (c != NULL) {
			if (c->refCount < 0xffffffffu) {
				c->refCount++;
			}
			rw_acm_store32_le(outBuf, 1u); /* valid = 1 */
			outBuf[4] = 0u;                /* isNew = 0 */
			if (need == 9u) {
				rw_acm_store32_le(outBuf + 5u, c->numericId);
			}
		}
		*outLen = need;
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_ADD_CRED: {
		/*
		 * 23G90 SerializeAddCredential layout (verified at coreauthd 0x100025bdc / 0x1000256e4):
		 *   [0..15]  handle[16]
		 *   [16..19] credType (u32)
		 *   [20..43] cred metadata (24B)
		 *   [44..47] dataLen (u32)
		 *   [48 .. 48+dataLen) data[dataLen]
		 *   [48+dataLen .. 52+dataLen) scope (u32)
		 */
		if (plen < 52u) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		uint32_t credType = rw_acm_load32_le(payload + 16u);
		uint32_t dataLen = rw_acm_load32_le(payload + 44u);
		if (dataLen > RW_ACM_MAX_SECRET || (size_t)dataLen + 52u > plen) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		/* STRICT BOUNDARY: NEVER accept biometric or SEP credentials! */
		if (!rw_acm_is_passcode_cred_type(credType)) {
			eng->stats.bioRejected++;
			return RW_ACM_ERR_NOT_SUPPORTED;
		}
		struct RwAcmContext *c = rw_acm_find_context(eng, payload, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		rw_acm_wipe(c->passphrase, sizeof(c->passphrase));
		if (dataLen > 0u) {
			memcpy(c->passphrase, payload + 48u, dataLen);
		}
		c->passphraseLen = dataLen;
		c->passphraseType = credType;
		c->hasPassphrase = true;
		c->passphraseVerified = false;
		eng->stats.passCredsAdded++;
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_CONTAINS_CRED: {
		/* Input: 24B [handle:16][credType:4][scope:4]; Output: 4B u32 found */
		if (plen < 24u || outBuf == NULL || outCap < 4u || outLen == NULL) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		uint32_t credType = rw_acm_load32_le(payload + 16u);
		struct RwAcmContext *c = rw_acm_find_context(eng, payload, nowNs);
		uint32_t found = 0u;
		if (c != NULL && c->hasPassphrase && rw_acm_is_passcode_cred_type(credType) &&
		    (credType == c->passphraseType || credType == RW_ACM_CRED_PASSPHRASE ||
		     credType == RW_ACM_CRED_PASSPHRASE_ENTERED)) {
			found = 1u;
		}
		rw_acm_store32_le(outBuf, found);
		*outLen = 4u;
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_REMOVE_CRED_TYPE: {
		/* Input: 24B [handle:16][credType:4][scope:4] */
		if (plen < 24u) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		uint32_t credType = rw_acm_load32_le(payload + 16u);
		struct RwAcmContext *c = rw_acm_find_context(eng, payload, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		if (c->hasPassphrase && (credType == 0u || rw_acm_is_passcode_cred_type(credType))) {
			rw_acm_wipe(c->passphrase, sizeof(c->passphrase));
			c->passphraseLen = 0u;
			c->passphraseType = 0u;
			c->hasPassphrase = false;
			c->passphraseVerified = false;
		}
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_REMOVE_CRED_VAL: {
		if (plen < RW_ACM_HANDLE_SIZE) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		struct RwAcmContext *c = rw_acm_find_context(eng, payload, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		rw_acm_wipe(c->passphrase, sizeof(c->passphrase));
		c->passphraseLen = 0u;
		c->passphraseType = 0u;
		c->hasPassphrase = false;
		c->passphraseVerified = false;
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_VERIFY_POLICY: {
		/*
		 * Minimal passcode-only policy verification:
		 *   Input starts with [handle:16][policyLen/tag...].
		 *   Verifies against real MiniAppleKeyStore:
		 *     - Biometry-only policy -> RW_ACM_ERR_NOT_SUPPORTED (-14)
		 *     - No passcode configured -> RW_ACM_ERR_CRED_NOT_FOUND (-7)
		 *     - Passcode configured & context holds valid passphrase -> verified via AKS!
		 */
		if (plen < RW_ACM_HANDLE_SIZE) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		struct RwAcmContext *c = rw_acm_find_context(eng, payload, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		/* Reject explicit biometry-only policy names if present in payload */
		if (plen > RW_ACM_HANDLE_SIZE &&
		    rw_acm_payload_has_biometry_policy(payload + RW_ACM_HANDLE_SIZE, plen - RW_ACM_HANDLE_SIZE)) {
			eng->stats.bioRejected++;
			return RW_ACM_ERR_NOT_SUPPORTED;
		}

		bool hasPass = false, locked = false;
		uint32_t failed = 0u, blocked = 0u;
		if (eng->ops.queryKeystoreState != NULL) {
			eng->ops.queryKeystoreState(eng->ops.ctx, &hasPass, &locked, &failed, &blocked);
		}
		if (!hasPass) {
			eng->stats.policyFail++;
			return RW_ACM_ERR_CRED_NOT_FOUND;
		}
		if (blocked > 0u) {
			eng->stats.policyFail++;
			return RW_ACM_ERR_AUTH_FAILED;
		}
		if (!c->hasPassphrase) {
			eng->stats.policyFail++;
			return RW_ACM_ERR_CRED_NOT_FOUND;
		}
		if (!c->passphraseVerified) {
			if (eng->ops.verifyPasscode == NULL) {
				eng->stats.policyFail++;
				return RW_ACM_ERR_INTERNAL;
			}
			int32_t vrc = eng->ops.verifyPasscode(eng->ops.ctx, c->passphrase, c->passphraseLen);
			if (vrc != 0) {
				eng->stats.policyFail++;
				return RW_ACM_ERR_AUTH_FAILED;
			}
			c->passphraseVerified = true;
		}
		eng->stats.policyOk++;
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_SET_DATA: {
		/*
		 * 23G90 SerializeSetData layout (verified at coreauthd 0x100026610):
		 *   [0..15]  handle[16]
		 *   [16..19] dataType (u32, non-zero)
		 *   [20..23] dataLen (u32)
		 *   [24 .. 24+dataLen) bytes
		 */
		if (plen < 24u) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		uint32_t dataType = rw_acm_load32_le(payload + 16u);
		uint32_t dataLen = rw_acm_load32_le(payload + 20u);
		if (dataType == 0u || dataLen > RW_ACM_MAX_DATA_BYTES || (size_t)dataLen + 24u > plen) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		struct RwAcmContext *c = rw_acm_find_context(eng, payload, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		struct RwAcmDataSlot *slot = NULL;
		for (uint32_t i = 0u; i < RW_ACM_MAX_DATA_SLOTS; i++) {
			if (c->data[i].inUse && c->data[i].dataType == dataType) {
				slot = &c->data[i];
				break;
			}
			if (!c->data[i].inUse && slot == NULL) {
				slot = &c->data[i];
			}
		}
		if (slot == NULL) {
			return RW_ACM_ERR_MEMORY;
		}
		rw_acm_wipe(slot->bytes, sizeof(slot->bytes));
		slot->inUse = true;
		slot->dataType = dataType;
		slot->length = dataLen;
		if (dataLen > 0u) {
			memcpy(slot->bytes, payload + 24u, dataLen);
		}
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_GET_DATA: {
		/*
		 * 23G90 SerializeGetData layout (verified at coreauthd 0x1000267a8):
		 *   [0..15]  handle[16]
		 *   [16..19] dataType (u32)
		 *   [20]     flags (u8)
		 */
		if (plen < 21u || outBuf == NULL || outLen == NULL) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		uint32_t dataType = rw_acm_load32_le(payload + 16u);
		struct RwAcmContext *c = rw_acm_find_context(eng, payload, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		for (uint32_t i = 0u; i < RW_ACM_MAX_DATA_SLOTS; i++) {
			if (c->data[i].inUse && c->data[i].dataType == dataType) {
				if (c->data[i].length > outCap) {
					return RW_ACM_ERR_INVALID_PARAM;
				}
				if (c->data[i].length > 0u) {
					memcpy(outBuf, c->data[i].bytes, c->data[i].length);
				}
				*outLen = c->data[i].length;
				return RW_ACM_ERR_SUCCESS;
			}
		}
		return RW_ACM_ERR_CRED_NOT_FOUND;
	}

	case RW_ACM_CMD_COPY_DATA: {
		/*
		 * 23G90 LibCall_ACMContextCopyData layout (verified at keybagd 0x100023200):
		 *   [0..3]   version (1)
		 *   [4..19]  dstHandle[16]
		 *   [20..35] srcHandle[16]
		 *   [36..39] dstType
		 *   [40..43] srcType
		 */
		if (plen < 44u) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		struct RwAcmContext *dst = rw_acm_find_context(eng, payload + 4u, nowNs);
		struct RwAcmContext *src = rw_acm_find_context(eng, payload + 20u, nowNs);
		if (dst == NULL || src == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		uint32_t dstType = rw_acm_load32_le(payload + 36u);
		uint32_t srcType = rw_acm_load32_le(payload + 40u);
		struct RwAcmDataSlot *srcSlot = NULL;
		for (uint32_t i = 0u; i < RW_ACM_MAX_DATA_SLOTS; i++) {
			if (src->data[i].inUse && src->data[i].dataType == srcType) {
				srcSlot = &src->data[i];
				break;
			}
		}
		if (srcSlot == NULL) {
			return RW_ACM_ERR_CRED_NOT_FOUND;
		}
		struct RwAcmDataSlot *dstSlot = NULL;
		for (uint32_t i = 0u; i < RW_ACM_MAX_DATA_SLOTS; i++) {
			if (dst->data[i].inUse && dst->data[i].dataType == dstType) {
				dstSlot = &dst->data[i];
				break;
			}
			if (!dst->data[i].inUse && dstSlot == NULL) {
				dstSlot = &dst->data[i];
			}
		}
		if (dstSlot == NULL) {
			return RW_ACM_ERR_MEMORY;
		}
		if (dstSlot == srcSlot) {
			return RW_ACM_ERR_SUCCESS;
		}
		rw_acm_wipe(dstSlot->bytes, sizeof(dstSlot->bytes));
		dstSlot->inUse = true;
		dstSlot->dataType = dstType;
		dstSlot->length = srcSlot->length;
		if (srcSlot->length > 0u) {
			memcpy(dstSlot->bytes, srcSlot->bytes, srcSlot->length);
		}
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_GET_INFO: {
		/*
		 * 23G90 LibCall_ACMContextGetInfo (verified at coreauthd 0x10002d338):
		 *   In:  24B [version:4][handle:16][infoType:4]
		 *   Out: 12B [valid:4][value:8]
		 */
		if (plen < 24u || outBuf == NULL || outCap < 12u || outLen == NULL) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		struct RwAcmContext *c = rw_acm_find_context(eng, payload + 4u, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		rw_acm_store32_le(outBuf, 1u);
		rw_acm_store64_le(outBuf + 4u, (uint64_t)c->numericId);
		*outLen = 12u;
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_GLOBAL_CRED_PROP:
	case RW_ACM_CMD_CTX_CRED_PROP: {
		/*
		 * Passcode-only property query:
		 *   Global (0x1b): [credType:4][propId:4]
		 *   Context (0x36): [handle:16][credType:4][propId:4]
		 * Rejects non-passcode (biometric/SEP) credential types cleanly!
		 */
		uint32_t credType = 0u, propId = 0u;
		if (cmd == RW_ACM_CMD_GLOBAL_CRED_PROP) {
			if (plen < 8u) return RW_ACM_ERR_INVALID_PARAM;
			credType = rw_acm_load32_le(payload);
			propId = rw_acm_load32_le(payload + 4u);
		} else {
			if (plen < 24u) return RW_ACM_ERR_INVALID_PARAM;
			if (rw_acm_find_context(eng, payload, nowNs) == NULL) {
				return RW_ACM_ERR_INVALID_CONTEXT;
			}
			credType = rw_acm_load32_le(payload + 16u);
			propId = rw_acm_load32_le(payload + 20u);
		}
		if (!rw_acm_is_passcode_cred_type(credType)) {
			eng->stats.bioRejected++;
			return RW_ACM_ERR_NOT_SUPPORTED;
		}
		if (outBuf == NULL || outCap < 4u || outLen == NULL) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		bool hasPass = false, locked = false;
		uint32_t failed = 0u, blocked = 0u;
		if (eng->ops.queryKeystoreState != NULL) {
			eng->ops.queryKeystoreState(eng->ops.ctx, &hasPass, &locked, &failed, &blocked);
		}
		uint32_t val = 0u;
		if (propId == 1u) {
			val = hasPass ? 1u : 0u;
		} else if (propId == 2u) {
			val = failed;
		} else if (propId == 3u) {
			val = blocked;
		} else {
			val = locked ? 1u : 0u;
		}
		rw_acm_store32_le(outBuf, val);
		*outLen = 4u;
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_GET_ENV: {
		if (plen < 4u || outBuf == NULL || outLen == NULL) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		uint32_t varType = rw_acm_load32_le(payload);
		for (uint32_t i = 0u; i < RW_ACM_MAX_ENV_SLOTS; i++) {
			if (eng->envVars[i].inUse && eng->envVars[i].varType == varType) {
				if (eng->envVars[i].length > outCap) {
					return RW_ACM_ERR_INVALID_PARAM;
				}
				if (eng->envVars[i].length > 0u) {
					memcpy(outBuf, eng->envVars[i].bytes, eng->envVars[i].length);
				}
				*outLen = eng->envVars[i].length;
				return RW_ACM_ERR_SUCCESS;
			}
		}
		return RW_ACM_ERR_CRED_NOT_FOUND;
	}

	case RW_ACM_CMD_SET_ENV: {
		if (plen < 8u) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		uint32_t varType = rw_acm_load32_le(payload);
		uint32_t varLen = rw_acm_load32_le(payload + 4u);
		if (varLen > RW_ACM_MAX_ENV_BYTES || (size_t)varLen + 8u > plen) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		struct RwAcmEnvSlot *slot = NULL;
		for (uint32_t i = 0u; i < RW_ACM_MAX_ENV_SLOTS; i++) {
			if (eng->envVars[i].inUse && eng->envVars[i].varType == varType) {
				slot = &eng->envVars[i];
				break;
			}
			if (!eng->envVars[i].inUse && slot == NULL) {
				slot = &eng->envVars[i];
			}
		}
		if (slot == NULL) {
			return RW_ACM_ERR_MEMORY;
		}
		rw_acm_wipe(slot->bytes, sizeof(slot->bytes));
		slot->inUse = true;
		slot->varType = varType;
		slot->length = varLen;
		if (varLen > 0u) {
			memcpy(slot->bytes, payload + 8u, varLen);
		}
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_SEP_CONTROL:
	case RW_ACM_CMD_TRM_SAVE:
	case RW_ACM_CMD_TRM_LOAD:
	case RW_ACM_CMD_GET_UNLOCK_SECRET:
		/* Hard security boundary: never spoof SEP/TRM/hardware unlock secrets */
		eng->stats.sepRejected++;
		return RW_ACM_ERR_NOT_SUPPORTED;

	default:
		return RW_ACM_ERR_NOT_SUPPORTED;
	}
}

#endif /* _IOKIT_MINIAPPLECREDENTIALMANAGERCORE_H */
