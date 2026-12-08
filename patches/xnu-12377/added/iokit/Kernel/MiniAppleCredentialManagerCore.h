/*
 * MiniAppleCredentialManagerCore.h
 *
 * Minimal passcode-only AppleCredentialManager (DRCS v2) core engine for NX789J
 * (iOS 26.6.2 / 23G90 / XNU-12377).
 *
 * Strictly scoped to passcode credentials & context lifecycle:
 *   - Supports 23G90 DRCS v2 wire envelope (IOConnectCallStructMethod sel=0):
 *     Create(0x01/0x24/0x34), Delete(0x02), VerifyPolicy(0x03 with 23G90
 *     [satisfied:4][ACMRequirement] serialization), ContainsCredential(0x04),
 *     AddCredential(0x05, passcode types 1..4 ONLY), RemoveCredential(0x06/0x09),
 *     ContainsPassphraseWithPurpose(0x0d), RemovePassphraseWithPurpose(0x10),
 *     CreateWithExternalForm(0x12/0x25), GetExternalForm(0x13),
 *     GetEnv(0x19), SetEnv(0x2c, 23G90 44B+valLen layout, non-SEP/non-bio vars),
 *     CredGetProperty(0x1b/0x36), Ping(0x1d/0x2f), SetData(0x28), GetData(0x29),
 *     GetInfo(0x2e), CopyData(0x35).
 *   - NEVER fabricates SEP keys, Apple Pay credentials, DTO Ratchet state, or
 *     TouchID/FaceID biometric credentials: biometric credential types,
 *     ACMKernelControl(0x1a), ACMTRMLoad/Save(0x26/0x27/0x2b),
 *     ACMSecContextGetUnlockSecret(0x32), ACMSEPControl(0x33), Stockholm/Ratchet
 *     policies, and SEP/biometry/DTO env var writes are strictly rejected (-14).
 *     Biometry/Watch policy queries honestly return satisfied=0 with an
 *     unsatisfied ACMRequirement node so stock ModuleACM/BiometryHelper maps
 *     them to LAErrorBiometryNotAvailable (-6) / companion unavailable rather
 *     than LAErrorUnknown (-1000).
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

/* ACM error codes (matching 23G90 LocalAuthenticationCore / keybagd contract) */
#define RW_ACM_ERR_SUCCESS              ((int32_t)0)
#define RW_ACM_ERR_INVALID_PARAM        ((int32_t)-3)
#define RW_ACM_ERR_MEMORY               ((int32_t)-4)
#define RW_ACM_ERR_INTERNAL             ((int32_t)-5)
#define RW_ACM_ERR_CRED_NOT_FOUND       ((int32_t)-7)
#define RW_ACM_ERR_INVALID_CONTEXT      ((int32_t)-8)
#define RW_ACM_ERR_AUTH_FAILED          ((int32_t)-10)
#define RW_ACM_ERR_NOT_SUPPORTED        ((int32_t)-14)

/* 23G90 DRCS command opcodes (verified from 23G90 LocalAuthenticationCore & keybagd) */
enum {
	RW_ACM_CMD_CREATE               = 0x01u,
	RW_ACM_CMD_DELETE               = 0x02u,
	RW_ACM_CMD_VERIFY_POLICY        = 0x03u,
	RW_ACM_CMD_CONTAINS_CRED        = 0x04u,
	RW_ACM_CMD_ADD_CRED             = 0x05u,
	RW_ACM_CMD_REMOVE_CRED_VAL      = 0x06u,
	RW_ACM_CMD_REMOVE_CRED_TYPE     = 0x09u,
	RW_ACM_CMD_CONTAINS_PASS_PURP   = 0x0du,
	RW_ACM_CMD_REMOVE_PASS_PURP     = 0x10u,
	RW_ACM_CMD_CREATE_EXT           = 0x12u,
	RW_ACM_CMD_GET_EXTERNAL_FORM    = 0x13u,
	RW_ACM_CMD_GET_ENV              = 0x19u,
	RW_ACM_CMD_KERNEL_CONTROL       = 0x1au, /* rejected -14 */
	RW_ACM_CMD_GLOBAL_CRED_PROP     = 0x1bu,
	RW_ACM_CMD_PING_LEGACY          = 0x1du,
	RW_ACM_CMD_CREATE_EX            = 0x24u,
	RW_ACM_CMD_CREATE_EXT_EX        = 0x25u,
	RW_ACM_CMD_TRM_LOAD             = 0x26u, /* rejected -14 */
	RW_ACM_CMD_TRM_SAVE             = 0x27u, /* rejected -14 */
	RW_ACM_CMD_SET_DATA             = 0x28u,
	RW_ACM_CMD_GET_DATA             = 0x29u,
	RW_ACM_CMD_TRM_SAVE_ALT         = 0x2bu, /* rejected -14 */
	RW_ACM_CMD_SET_ENV              = 0x2cu, /* 23G90 LibCall_ACMSetEnvironmentVariable */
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

/* Known 23G90 ACMKernelControl (0x1a) opcodes */
#define RW_ACM_KCTL_HIDRM_QUERY         0x12u /* bluetoothd HIDRM probe: MUST return -14 (never 0+zeros!) */

/* 23G90 ACMRequirement wire types & states (verified from _DeserializeRequirement & ModuleACM) */
#define RW_ACM_REQ_TYPE_PASSCODE        1u  /* alloc=0x14, dataLen=0x04 */
#define RW_ACM_REQ_TYPE_PASSPHRASE      2u  /* alloc=0x98, dataLen=0x88 */
#define RW_ACM_REQ_TYPE_BIOMETRY        3u  /* alloc=0xed, dataLen=0xdd */
#define RW_ACM_REQ_TYPE_KOFN            7u  /* alloc=0x68, dataLen=0x58, wire hdr 24B */
#define RW_ACM_REQ_TYPE_COMPANION       15u /* alloc=0x10, dataLen=0x00 */

#define RW_ACM_REQ_STATE_DEFAULT        1u  /* NotSatisfied / actionable */
#define RW_ACM_REQ_STATE_SATISFIED      2u  /* Satisfied */

#define RW_ACM_REQ_HDR_SIZE             16u
#define RW_ACM_REQ_PASSCODE_DATALEN     0x04u
#define RW_ACM_REQ_PASSCODE_WIRE_SIZE   (RW_ACM_REQ_HDR_SIZE + RW_ACM_REQ_PASSCODE_DATALEN)
#define RW_ACM_REQ_BIOMETRY_DATALEN     0xddu
#define RW_ACM_REQ_BIOMETRY_WIRE_SIZE   (RW_ACM_REQ_HDR_SIZE + RW_ACM_REQ_BIOMETRY_DATALEN)
#define RW_ACM_REQ_COMPANION_DATALEN    0x00u
#define RW_ACM_REQ_COMPANION_WIRE_SIZE  (RW_ACM_REQ_HDR_SIZE + RW_ACM_REQ_COMPANION_DATALEN)
#define RW_ACM_REQ_KOFN_DATALEN         0x58u
#define RW_ACM_REQ_KOFN_WIRE_HDR_SIZE   24u

#define RW_ACM_SET_ENV_HDR_SIZE         44u /* [varType:4][ver:4][len:4][bagUUID:16][ctxHandle:16] */
#define RW_ACM_MAX_POLICY_LEN           128u

#define RW_ACM_MAX_CONTEXTS             64u
#define RW_ACM_MAX_SECRET               256u
#define RW_ACM_MAX_DATA_SLOTS           8u
#define RW_ACM_MAX_DATA_BYTES           512u
#define RW_ACM_MAX_ENV_SLOTS            16u
#define RW_ACM_MAX_ENV_BYTES            128u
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

static inline bool
rw_acm_is_all_zero(const uint8_t *p, size_t len)
{
	uint8_t acc = 0u;
	for (size_t i = 0u; i < len; i++) {
		acc |= p[i];
	}
	return acc == 0u;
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

/*
 * Identify known expected non-SEP hardware probes that MUST keep returning
 * RW_ACM_ERR_NOT_SUPPORTED (-14) and counting sepRejected, without emitting
 * false-alarm "unsupported/rejected" warnings on COM6:
 *   - DRCS 0x1a (ACMKernelControl) with controlCode == 0x12 (bluetoothd HIDRM query;
 *     returning 0 + zeros would falsely ENABLE HIDRM and block Bluetooth HID on lockscreen)
 *   - DRCS 0x33 (ACMSEPControl / ACMSEPControlEx: coreauthd DTO Ratchet / Biometry control)
 */
static inline bool
rw_acm_is_expected_nosep_reject(uint8_t cmd, const uint8_t *inBuf, size_t inLen)
{
	if (cmd == RW_ACM_CMD_SEP_CONTROL) {
		return true;
	}
	if (cmd == RW_ACM_CMD_KERNEL_CONTROL && inBuf != NULL &&
	    inLen >= RW_ACM_DRCS_HDR_SIZE + 4u) {
		uint32_t ctlCode = rw_acm_load32_le(inBuf + RW_ACM_DRCS_HDR_SIZE);
		if (ctlCode == RW_ACM_KCTL_HIDRM_QUERY) {
			return true;
		}
	}
	return false;
}

/*
 * SEP / Biometry / Stolen Device Protection (DTO) environment variables
 * verified from 23G90 LocalAuthenticationCore _LACStorageKey* -> _acmVariableForKey:
 *   42 (0x2a) DSLMode, 43 (0x2b) DSLModeEnabled, 46 (0x2e) DSLLostModeEnabled,
 *   51 (0x33) BiometricLivenessFlag / BiometricSuccessAge,
 *   61 (0x3d) DSLStrictModeEnabled,
 *   62 (0x3e) InstalledBiometricSensorUUID, 63 (0x3f) TrustedBiometricSensorUUID.
 * Writes to these are strictly rejected (-14); reads return -7 (unset / nil).
 * Safe non-SEP OS flags such as 38 (0x26, LACStorageKeyOwnerNotPresent) are allowed.
 */
static inline bool
rw_acm_is_sep_or_bio_env_var(uint32_t varType)
{
	switch (varType) {
	case 42u:
	case 43u:
	case 46u:
	case 51u:
	case 61u:
	case 62u:
	case 63u:
		return true;
	default:
		return false;
	}
}

/* =========================================================================
 * 23G90 VerifyPolicy Request Parser & ACMRequirement Wire Serializer
 * ========================================================================= */

enum RwAcmPolicyKind {
	RW_ACM_POLICY_PASSCODE          = 0,
	RW_ACM_POLICY_BIOMETRY          = 1,
	RW_ACM_POLICY_WATCH             = 2,
	RW_ACM_POLICY_BIOMETRY_OR_WATCH = 3,
	RW_ACM_POLICY_SEP_REJECT        = 4,
};

struct RwAcmVerifyReq {
	uint8_t              handle[RW_ACM_HANDLE_SIZE];
	enum RwAcmPolicyKind kind;
	bool                 preflight;
};

static inline bool
rw_acm_str_eq_n(const uint8_t *s, size_t len, const char *lit)
{
	size_t l = strlen(lit);
	return len == l && (len == 0u || memcmp(s, lit, len) == 0);
}

static inline enum RwAcmPolicyKind
rw_acm_classify_policy(const uint8_t *name, size_t len)
{
	if (len == 0u) {
		return RW_ACM_POLICY_PASSCODE;
	}
	/* Hard-reject Apple Pay / SEP Ratchet / explicit forged-biometry policies */
	if (rw_acm_str_eq_n(name, len, "Stockholm") ||
	    rw_acm_str_eq_n(name, len, "BiometricRatchetAuthentication") ||
	    rw_acm_str_eq_n(name, len, "FaceID") ||
	    rw_acm_str_eq_n(name, len, "TouchID") ||
	    rw_acm_str_eq_n(name, len, "Biometry")) {
		return RW_ACM_POLICY_SEP_REJECT;
	}
	/* Biometry-or-Watch composite requirement (KofN 1-of-2: BiometryMatched | Companion) */
	if (rw_acm_str_eq_n(name, len, "DeviceOwnerAuthenticationWithBiometricsOrWatch")) {
		return RW_ACM_POLICY_BIOMETRY_OR_WATCH;
	}
	/* Biometry-only policies: honestly return unsatisfied BiometryMatched (type=3, state=1) */
	if (rw_acm_str_eq_n(name, len, "DeviceOwnerAuthenticationWithBiometrics") ||
	    rw_acm_str_eq_n(name, len, "UserIdentificationWithBiometrics") ||
	    rw_acm_str_eq_n(name, len, "TouchIdEnrollment")) {
		return RW_ACM_POLICY_BIOMETRY;
	}
	/* Watch/Companion-only policy: honestly return unsatisfied Companion (type=15, state=1) */
	if (rw_acm_str_eq_n(name, len, "DeviceOwnerAuthenticationWithWatch")) {
		return RW_ACM_POLICY_WATCH;
	}
	/* Passcode-backed policies (DeviceOwnerAuthentication, DeviceOwner, Marzipan*, etc.) */
	return RW_ACM_POLICY_PASSCODE;
}

/*
 * Parse 23G90 SerializeVerifyPolicy payload (verified at 0x1b235fae8 & 0x1b24b185c):
 *   [0..15]          handle[16]
 *   [16 .. 16+N]     NUL-terminated ASCII policy name (N <= 128)
 *   [16+N+1]         uint8_t preflight (optional for legacy short callers)
 *   [16+N+2..16+N+5] uint32_t maxGlobalCredentialAge (optional)
 *   [16+N+6..]       optional serialized parameters
 */
static inline bool
rw_acm_parse_verify_policy(const uint8_t *payload, size_t plen, struct RwAcmVerifyReq *out)
{
	if (payload == NULL || plen < RW_ACM_HANDLE_SIZE || out == NULL) {
		return false;
	}
	memcpy(out->handle, payload, RW_ACM_HANDLE_SIZE);
	out->kind = RW_ACM_POLICY_PASSCODE;
	out->preflight = false;

	if (plen == RW_ACM_HANDLE_SIZE) {
		return true;
	}
	const uint8_t *name = payload + RW_ACM_HANDLE_SIZE;
	size_t rem = plen - RW_ACM_HANDLE_SIZE;
	size_t nameLen = 0u;
	bool hasNul = false;
	while (nameLen < rem && nameLen <= RW_ACM_MAX_POLICY_LEN) {
		if (name[nameLen] == 0u) {
			hasNul = true;
			break;
		}
		nameLen++;
	}
	if (nameLen > RW_ACM_MAX_POLICY_LEN) {
		return false;
	}
	out->kind = rw_acm_classify_policy(name, nameLen);
	if (hasNul && RW_ACM_HANDLE_SIZE + nameLen + 1u < plen) {
		out->preflight = (payload[RW_ACM_HANDLE_SIZE + nameLen + 1u] != 0u);
	}
	return true;
}

static inline void
rw_acm_write_req_hdr(uint8_t *dst, uint32_t type, uint32_t state, uint32_t priority, uint32_t dataLen)
{
	rw_acm_store32_le(dst + 0u, type);
	rw_acm_store32_le(dst + 4u, state);
	rw_acm_store32_le(dst + 8u, priority);
	rw_acm_store32_le(dst + 12u, dataLen);
}

/*
 * Encode 23G90 VerifyPolicy response: [uint32_t satisfied][ACMRequirement tree].
 * Guaranteed NEVER to mark any non-passcode requirement satisfied!
 */
static inline int32_t
rw_acm_encode_verify_response(enum RwAcmPolicyKind kind, bool satisfied,
    uint8_t *outBuf, size_t outCap, size_t *outLen)
{
	if (outBuf == NULL || outLen == NULL) {
		return RW_ACM_ERR_INVALID_PARAM;
	}
	if (kind != RW_ACM_POLICY_PASSCODE) {
		satisfied = false;
	}
	uint32_t satU32 = satisfied ? 1u : 0u;

	switch (kind) {
	case RW_ACM_POLICY_PASSCODE: {
		size_t need = 4u + RW_ACM_REQ_PASSCODE_WIRE_SIZE; /* 24B */
		if (outCap < need) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		memset(outBuf, 0, need);
		rw_acm_store32_le(outBuf, satU32);
		rw_acm_write_req_hdr(outBuf + 4u, RW_ACM_REQ_TYPE_PASSCODE,
		    satisfied ? RW_ACM_REQ_STATE_SATISFIED : RW_ACM_REQ_STATE_DEFAULT,
		    1u, RW_ACM_REQ_PASSCODE_DATALEN);
		*outLen = need;
		return RW_ACM_ERR_SUCCESS;
	}
	case RW_ACM_POLICY_BIOMETRY: {
		size_t need = 4u + RW_ACM_REQ_BIOMETRY_WIRE_SIZE; /* 241B */
		if (outCap < need) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		memset(outBuf, 0, need);
		rw_acm_store32_le(outBuf, 0u);
		rw_acm_write_req_hdr(outBuf + 4u, RW_ACM_REQ_TYPE_BIOMETRY,
		    RW_ACM_REQ_STATE_DEFAULT, 1u, RW_ACM_REQ_BIOMETRY_DATALEN);
		*outLen = need;
		return RW_ACM_ERR_SUCCESS;
	}
	case RW_ACM_POLICY_WATCH: {
		size_t need = 4u + RW_ACM_REQ_COMPANION_WIRE_SIZE; /* 20B */
		if (outCap < need) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		memset(outBuf, 0, need);
		rw_acm_store32_le(outBuf, 0u);
		rw_acm_write_req_hdr(outBuf + 4u, RW_ACM_REQ_TYPE_COMPANION,
		    RW_ACM_REQ_STATE_DEFAULT, 1u, RW_ACM_REQ_COMPANION_DATALEN);
		*outLen = need;
		return RW_ACM_ERR_SUCCESS;
	}
	case RW_ACM_POLICY_BIOMETRY_OR_WATCH: {
		size_t need = 4u + RW_ACM_REQ_KOFN_WIRE_HDR_SIZE +
		              RW_ACM_REQ_BIOMETRY_WIRE_SIZE +
		              RW_ACM_REQ_COMPANION_WIRE_SIZE; /* 281B */
		if (outCap < need) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		memset(outBuf, 0, need);
		rw_acm_store32_le(outBuf, 0u);
		uint8_t *kofn = outBuf + 4u;
		rw_acm_write_req_hdr(kofn, RW_ACM_REQ_TYPE_KOFN,
		    RW_ACM_REQ_STATE_DEFAULT, 1u, RW_ACM_REQ_KOFN_DATALEN);
		rw_acm_store32_le(kofn + 16u, 1u); /* k = 1 */
		rw_acm_store32_le(kofn + 20u, 2u); /* count = 2 */
		uint8_t *child0 = kofn + RW_ACM_REQ_KOFN_WIRE_HDR_SIZE;
		rw_acm_write_req_hdr(child0, RW_ACM_REQ_TYPE_BIOMETRY,
		    RW_ACM_REQ_STATE_DEFAULT, 1u, RW_ACM_REQ_BIOMETRY_DATALEN);
		uint8_t *child1 = child0 + RW_ACM_REQ_BIOMETRY_WIRE_SIZE;
		rw_acm_write_req_hdr(child1, RW_ACM_REQ_TYPE_COMPANION,
		    RW_ACM_REQ_STATE_DEFAULT, 1u, RW_ACM_REQ_COMPANION_DATALEN);
		*outLen = need;
		return RW_ACM_ERR_SUCCESS;
	}
	default:
		return RW_ACM_ERR_NOT_SUPPORTED;
	}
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
	uint64_t sepCmdMask;    /* bit (1ULL << cmd) for DRCS cmd < 64 triggering sepRejected */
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
rw_acm_record_sep_reject(struct RwAcmEngine *eng, uint8_t cmd)
{
	if (eng == NULL) {
		return;
	}
	eng->stats.sepRejected++;
	if (cmd < 64u) {
		eng->stats.sepCmdMask |= (1ULL << cmd);
	}
}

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
rw_acm_wipe_passphrase(struct RwAcmContext *c)
{
	rw_acm_wipe(c->passphrase, sizeof(c->passphrase));
	c->passphraseLen = 0u;
	c->passphraseType = 0u;
	c->hasPassphrase = false;
	c->passphraseVerified = false;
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

/* Passcode-carrying ACMContextSetData dataTypes used by 23G90 ManagedConfiguration */
#define RW_ACM_DATA_TYPE_MC_SECURE_PASSCODE       5u
#define RW_ACM_DATA_TYPE_MC_EXTRACTABLE_PASSCODE  7u

static inline bool
rw_acm_ctx_has_passcode_payload(const struct RwAcmContext *c)
{
	if (c == NULL || !c->inUse) {
		return false;
	}
	if (c->hasPassphrase) {
		return true;
	}
	for (uint32_t i = 0u; i < RW_ACM_MAX_DATA_SLOTS; i++) {
		if (c->data[i].inUse &&
		    (c->data[i].dataType == RW_ACM_DATA_TYPE_MC_SECURE_PASSCODE ||
		     c->data[i].dataType == RW_ACM_DATA_TYPE_MC_EXTRACTABLE_PASSCODE)) {
			return true;
		}
	}
	return false;
}

static inline struct RwAcmContext *
rw_acm_alloc_context(struct RwAcmEngine *eng, uint64_t nowNs)
{
	rw_acm_sweep_expired(eng, nowNs);
	struct RwAcmContext *freeSlot = NULL;
	/*
	 * Wave 27 priority-aware 64-slot eviction:
	 *   Tier 1: oldest empty single-ref probe context (!passcode && refCount <= 1)
	 *   Tier 2: oldest empty multi-ref context        (!passcode)
	 *   Tier 3: oldest single-ref credential context  (refCount <= 1)
	 *   Tier 4: oldest overall fallback
	 * Prevents background daemons (bluetoothd/coreauthd/SpringBoard probe churn) from
	 * evicting an active Settings/SpringBoard/keybagd passcode context mid-unlock.
	 */
	struct RwAcmContext *victimEmptySingle = NULL;
	struct RwAcmContext *victimEmptyAny = NULL;
	struct RwAcmContext *victimSingle = NULL;
	struct RwAcmContext *victimAny = NULL;

	for (uint32_t i = 0u; i < RW_ACM_MAX_CONTEXTS; i++) {
		struct RwAcmContext *c = &eng->contexts[i];
		if (!c->inUse) {
			freeSlot = c;
			break;
		}
		bool hasPass = rw_acm_ctx_has_passcode_payload(c);
		bool singleRef = (c->refCount <= 1u);
		if (!hasPass && singleRef &&
		    (victimEmptySingle == NULL || c->lastTouchNs < victimEmptySingle->lastTouchNs)) {
			victimEmptySingle = c;
		}
		if (!hasPass &&
		    (victimEmptyAny == NULL || c->lastTouchNs < victimEmptyAny->lastTouchNs)) {
			victimEmptyAny = c;
		}
		if (singleRef &&
		    (victimSingle == NULL || c->lastTouchNs < victimSingle->lastTouchNs)) {
			victimSingle = c;
		}
		if (victimAny == NULL || c->lastTouchNs < victimAny->lastTouchNs) {
			victimAny = c;
		}
	}
	if (freeSlot == NULL) {
		struct RwAcmContext *victim = victimEmptySingle;
		if (victim == NULL) victim = victimEmptyAny;
		if (victim == NULL) victim = victimSingle;
		if (victim == NULL) victim = victimAny;
		if (victim == NULL) {
			return NULL;
		}
		rw_acm_wipe_context(victim);
		eng->stats.expired++;
		freeSlot = victim;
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
	if (!eng->initialized || extHandle == NULL || extLen != RW_ACM_HANDLE_SIZE ||
	    outBuf == NULL || outLen == NULL) {
		eng->stats.aksLookupsMiss++;
		return false;
	}
	uint64_t nowNs = eng->ops.uptimeNs(eng->ops.ctx);
	struct RwAcmContext *c = rw_acm_find_context(eng, extHandle, nowNs);
	if (c == NULL) {
		eng->stats.aksLookupsMiss++;
		return false;
	}
	if (c->hasPassphrase) {
		if (c->passphraseLen > maxLen) {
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
	/*
	 * 23G90 ManagedConfiguration (MCSecurePasscodeContextWrapper=5,
	 * MCExtractablePasscodeContextWrapper=7) attaches passcodes via ACMContextSetData
	 * before passing the externalized handle to profiled/keybagd/AKS.
	 */
	const struct RwAcmDataSlot *mcSlot = NULL;
	for (uint32_t i = 0u; i < RW_ACM_MAX_DATA_SLOTS; i++) {
		if (!c->data[i].inUse) {
			continue;
		}
		if (c->data[i].dataType == RW_ACM_DATA_TYPE_MC_SECURE_PASSCODE) {
			mcSlot = &c->data[i];
			break;
		}
		if (c->data[i].dataType == RW_ACM_DATA_TYPE_MC_EXTRACTABLE_PASSCODE && mcSlot == NULL) {
			mcSlot = &c->data[i];
		}
	}
	if (mcSlot != NULL && mcSlot->length <= maxLen) {
		if (mcSlot->length > 0u) {
			memcpy(outBuf, mcSlot->bytes, mcSlot->length);
		}
		*outLen = mcSlot->length;
		eng->stats.aksLookupsOk++;
		return true;
	}
	eng->stats.aksLookupsMiss++;
	return false;
}

/*
 * Kernel-to-kernel credential injection used by MiniAppleKeyStore::handleVerify()
 * when 23G90 aks_verify_password (selector 0x2a) passes slot1 = 16B acmRef.
 * Marks the context's passphrase credential as already verified so subsequent
 * ACMContextVerifyPolicy & aks_change_secret_opts(old=acmRef) succeed seamlessly.
 */
static inline bool
rw_acm_attach_verified_passphrase(struct RwAcmEngine *eng, const uint8_t *extHandle,
    size_t extLen, const uint8_t *pass, size_t passLen)
{
	if (eng == NULL || !eng->initialized || extHandle == NULL ||
	    extLen != RW_ACM_HANDLE_SIZE || pass == NULL ||
	    passLen == 0u || passLen > RW_ACM_MAX_SECRET) {
		return false;
	}
	uint64_t nowNs = eng->ops.uptimeNs(eng->ops.ctx);
	struct RwAcmContext *c = rw_acm_find_context(eng, extHandle, nowNs);
	if (c == NULL) {
		return false;
	}
	rw_acm_wipe_passphrase(c);
	memcpy(c->passphrase, pass, passLen);
	c->passphraseLen = (uint32_t)passLen;
	c->passphraseType = RW_ACM_CRED_PASSPHRASE_ENTERED;
	c->hasPassphrase = true;
	c->passphraseVerified = true;
	eng->stats.passCredsAdded++;
	return true;
}

/* Shared parser & encoder for GLOBAL_CRED_PROP (0x1b) and CTX_CRED_PROP (0x36) */
struct RwAcmCredPropReq {
	bool     hasHandle;
	uint8_t  handle[RW_ACM_HANDLE_SIZE];
	uint32_t credType;
	uint32_t propId;
};

static inline bool
rw_acm_parse_cred_prop_req(uint8_t cmd, const uint8_t *payload, size_t plen,
    struct RwAcmCredPropReq *out)
{
	memset(out, 0, sizeof(*out));
	if (payload == NULL) {
		return false;
	}
	if (cmd == RW_ACM_CMD_GLOBAL_CRED_PROP) {
		if (plen < 8u) {
			return false;
		}
		out->hasHandle = false;
		out->credType = rw_acm_load32_le(payload);
		out->propId = rw_acm_load32_le(payload + 4u);
		return true;
	}
	if (cmd == RW_ACM_CMD_CTX_CRED_PROP) {
		if (plen < 24u) {
			return false;
		}
		out->hasHandle = true;
		memcpy(out->handle, payload, RW_ACM_HANDLE_SIZE);
		out->credType = rw_acm_load32_le(payload + 16u);
		out->propId = rw_acm_load32_le(payload + 20u);
		return true;
	}
	return false;
}

static inline uint32_t
rw_acm_encode_cred_prop_val(uint32_t propId, bool hasPass, bool locked,
    uint32_t failed, uint32_t blocked)
{
	if (propId == 1u) {
		return hasPass ? 1u : 0u;
	}
	if (propId == 2u) {
		return failed;
	}
	if (propId == 3u) {
		return blocked;
	}
	return locked ? 1u : 0u;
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

	case RW_ACM_CMD_GET_EXTERNAL_FORM: {
		/*
		 * 23G90 _ACMContextGetExternalForm (verified at 0x1b24a22f0):
		 *   In:  16B [handle:16]
		 *   Out: 0B (outBuf=NULL, outLen=0). On return 0, caller yields handle[16].
		 */
		if (plen < RW_ACM_HANDLE_SIZE) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		if (rw_acm_find_context(eng, payload, nowNs) == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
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

	case RW_ACM_CMD_CONTAINS_PASS_PURP: {
		/*
		 * 23G90 _ACMContextContainsPassphraseCredentialWithPurpose (0x1b24b5728):
		 *   In:  24B [handle:16][purpose:4][scope:4]
		 *   Out: 4B  u32 found (caller maps 0 -> -7, non-zero -> 0)
		 */
		if (plen < 24u || outBuf == NULL || outCap < 4u || outLen == NULL) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		struct RwAcmContext *c = rw_acm_find_context(eng, payload, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		rw_acm_store32_le(outBuf, c->hasPassphrase ? 1u : 0u);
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
			rw_acm_wipe_passphrase(c);
		}
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_REMOVE_PASS_PURP: {
		/*
		 * 23G90 _ACMContextRemovePassphraseCredentialsByPurposeAndScope (0x1b24b53c4):
		 *   In:  24B [handle:16][purpose:4][scope:4]
		 *   Out: 0B. All-zero handle with scope == RW_ACM_SCOPE_GLOBAL wipes all contexts.
		 */
		if (plen < 24u) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		uint32_t scope = rw_acm_load32_le(payload + 20u);
		if (scope == RW_ACM_SCOPE_GLOBAL && rw_acm_is_all_zero(payload, RW_ACM_HANDLE_SIZE)) {
			rw_acm_sweep_expired(eng, nowNs);
			for (uint32_t i = 0u; i < RW_ACM_MAX_CONTEXTS; i++) {
				if (eng->contexts[i].inUse && eng->contexts[i].hasPassphrase) {
					rw_acm_wipe_passphrase(&eng->contexts[i]);
				}
			}
			return RW_ACM_ERR_SUCCESS;
		}
		struct RwAcmContext *c = rw_acm_find_context(eng, payload, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		if (c->hasPassphrase) {
			rw_acm_wipe_passphrase(c);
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
		rw_acm_wipe_passphrase(c);
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_VERIFY_POLICY: {
		/*
		 * 23G90 _LibCall_ACMContextVerifyPolicyAndCopyRequirementEx (0x1b235bed8):
		 *   In:  [handle:16][policy NUL-str][preflight:1][maxAge:4][params...]
		 *   Out: [satisfied:4][serialized ACMRequirement tree]
		 * Returning 0 with satisfied=0 and an honest ACMRequirement node allows stock
		 * ModuleACM / MechPasscode / BiometryHelper to produce exact LAErrorPasscodeNotSet(-5)
		 * and LAErrorBiometryNotAvailable(-6) instead of LAErrorUnknown(-1000).
		 */
		struct RwAcmVerifyReq vreq;
		if (!rw_acm_parse_verify_policy(payload, plen, &vreq)) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		if (vreq.kind == RW_ACM_POLICY_SEP_REJECT) {
			rw_acm_record_sep_reject(eng, cmd);
			return RW_ACM_ERR_NOT_SUPPORTED;
		}
		struct RwAcmContext *c = rw_acm_find_context(eng, vreq.handle, nowNs);
		if (c == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		if (vreq.kind != RW_ACM_POLICY_PASSCODE) {
			eng->stats.policyFail++;
			return rw_acm_encode_verify_response(vreq.kind, false, outBuf, outCap, outLen);
		}

		bool hasPass = false, locked = false;
		uint32_t failed = 0u, blocked = 0u;
		if (eng->ops.queryKeystoreState != NULL) {
			eng->ops.queryKeystoreState(eng->ops.ctx, &hasPass, &locked, &failed, &blocked);
		}
		bool satisfied = false;
		if (hasPass && blocked == 0u && c->hasPassphrase) {
			if (c->passphraseVerified) {
				satisfied = true;
			} else if (!vreq.preflight && eng->ops.verifyPasscode != NULL) {
				int32_t vrc = eng->ops.verifyPasscode(eng->ops.ctx, c->passphrase, c->passphraseLen);
				if (vrc == 0) {
					c->passphraseVerified = true;
					satisfied = true;
				}
			}
		}
		if (satisfied) {
			eng->stats.policyOk++;
		} else {
			eng->stats.policyFail++;
		}
		return rw_acm_encode_verify_response(RW_ACM_POLICY_PASSCODE, satisfied, outBuf, outCap, outLen);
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
		struct RwAcmCredPropReq preq;
		if (!rw_acm_parse_cred_prop_req(cmd, payload, plen, &preq)) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		if (preq.hasHandle && rw_acm_find_context(eng, preq.handle, nowNs) == NULL) {
			return RW_ACM_ERR_INVALID_CONTEXT;
		}
		if (!rw_acm_is_passcode_cred_type(preq.credType)) {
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
		uint32_t val = rw_acm_encode_cred_prop_val(preq.propId, hasPass, locked, failed, blocked);
		rw_acm_store32_le(outBuf, val);
		*outLen = 4u;
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_GET_ENV: {
		/*
		 * 23G90 _LibCall_ACMGetEnvironmentVariable (0x1b234f79c):
		 *   In:  4B [varType:4]
		 *   Out: raw bytes (0..128B). Returning -7 signals "unset / nil" without error
		 *   in -[LACSecureStorage _variable:completionHandler:] (0x1b23cf398).
		 */
		if (plen < 4u || outBuf == NULL || outLen == NULL) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		uint32_t varType = rw_acm_load32_le(payload);
		if (rw_acm_is_sep_or_bio_env_var(varType)) {
			return RW_ACM_ERR_CRED_NOT_FOUND;
		}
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
		/*
		 * 23G90 _LibCall_ACMSetEnvironmentVariable (0x1b2358bf4, cmd=0x2c):
		 *   [0..3]   varType (u32, e.g. 38 = LACStorageKeyOwnerNotPresent)
		 *   [4..7]   version (u32 = 2)
		 *   [8..11]  valLen (u32, 0..128; 0 removes the variable)
		 *   [12..27] bagUUID[16] (optional)
		 *   [28..43] ctxHandle[16] (all-zero if contextless, else must be valid live ctx)
		 *   [44 .. 44+valLen) value bytes
		 */
		if (plen < RW_ACM_SET_ENV_HDR_SIZE) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		uint32_t varType = rw_acm_load32_le(payload + 0u);
		uint32_t varLen = rw_acm_load32_le(payload + 8u);
		if (varLen > RW_ACM_MAX_ENV_BYTES || (size_t)varLen + RW_ACM_SET_ENV_HDR_SIZE > plen) {
			return RW_ACM_ERR_INVALID_PARAM;
		}
		/* STRICT BOUNDARY: never allow writing fake biometry/SEP/DTO state */
		if (rw_acm_is_sep_or_bio_env_var(varType)) {
			rw_acm_record_sep_reject(eng, cmd);
			return RW_ACM_ERR_NOT_SUPPORTED;
		}
		const uint8_t *ctxHandle = payload + 28u;
		if (!rw_acm_is_all_zero(ctxHandle, RW_ACM_HANDLE_SIZE)) {
			if (rw_acm_find_context(eng, ctxHandle, nowNs) == NULL) {
				return RW_ACM_ERR_INVALID_CONTEXT;
			}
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
		if (varLen == 0u) {
			if (slot != NULL && slot->inUse && slot->varType == varType) {
				rw_acm_wipe(slot, sizeof(*slot));
			}
			return RW_ACM_ERR_SUCCESS;
		}
		if (slot == NULL) {
			return RW_ACM_ERR_MEMORY;
		}
		rw_acm_wipe(slot->bytes, sizeof(slot->bytes));
		slot->inUse = true;
		slot->varType = varType;
		slot->length = varLen;
		memcpy(slot->bytes, payload + RW_ACM_SET_ENV_HDR_SIZE, varLen);
		return RW_ACM_ERR_SUCCESS;
	}

	case RW_ACM_CMD_KERNEL_CONTROL:
	case RW_ACM_CMD_TRM_LOAD:
	case RW_ACM_CMD_TRM_SAVE:
	case RW_ACM_CMD_TRM_SAVE_ALT:
	case RW_ACM_CMD_GET_UNLOCK_SECRET:
	case RW_ACM_CMD_SEP_CONTROL:
		/* Hard security boundary: never spoof SEP/DTO Ratchet/TRM/hardware unlock secrets */
		rw_acm_record_sep_reject(eng, cmd);
		return RW_ACM_ERR_NOT_SUPPORTED;

	default:
		return RW_ACM_ERR_NOT_SUPPORTED;
	}
}

#endif /* _IOKIT_MINIAPPLECREDENTIALMANAGERCORE_H */
