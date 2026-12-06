/*
 * MiniAppleCredentialManager.cpp
 *
 * Minimal passcode-only AppleCredentialManager (DRCS v2) IOKit driver for
 * NX789J (iOS 26.6.2 / XNU-12377).
 *
 * Publishes IOService:/IOResources/AppleCredentialManager with user client
 * AppleCredentialManagerUserClient so stock coreauthd / keybagd / Settings
 * passcode flows can create ACM contexts, attach passcode credentials, and
 * verify them against MiniAppleKeyStore without spoofing SEP or biometry.
 *
 * Hard security boundaries:
 *   - ZERO ApplePearlSEPDriver / AppleMesaSEPDriver / aks_ref_key_* spoofing.
 *   - Rejects biometric credential types, ACMSEPControl (0x33), ACMTRM* (0x2b/0x2c),
 *     and ACMSecContextGetUnlockSecret (0x32) with -14 (kACMErrorNotSupported).
 *   - All credential buffers explicitly wiped on delete/remove/expiry.
 *   - FP_ARITH=0 (zero floating-point arithmetic instructions in kernel object).
 */

#include <IOKit/IOLib.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <sys/systm.h>
#include <sys/proc.h>
#include <sys/random.h>
#include <sys/errno.h>
#include <sys/sysctl.h>

#include "MiniDrivers.h"
#include "MiniAppleCredentialManagerCore.h"

extern "C" {
void    MiniAppleCredentialManagerStart(void);
bool    MiniAppleCredentialManagerCopyPassphrase(const uint8_t *extHandle, size_t extLen,
            uint8_t *outBuf, size_t maxLen, size_t *outLen);
int32_t MiniAppleKeyStoreVerifyPasscodeKernel(const uint8_t *passcode, size_t len);
void    MiniAppleKeyStoreQueryStateKernel(bool *hasPasscodeOut, bool *lockedOut,
            uint32_t *failedOut, uint32_t *blockedSecOut);
}

/* =========================================================================
 * Global State & Lock (never held while calling into MiniAppleKeyStore!)
 * ========================================================================= */

static IOLock             *gACMLock;
static struct RwAcmEngine  gACM;
static uint64_t            gACMLogged[4];

#define RW_ACM_MAX_WIRE_IO 4096u

static void
acmRandomBytes(__unused void *ctx, uint8_t *buf, size_t len)
{
	read_random(buf, (u_int)len);
}

static uint64_t
acmUptimeNs(__unused void *ctx)
{
	uint64_t abstime = 0u, ns = 0u;
	clock_get_uptime(&abstime);
	absolutetime_to_nanoseconds(abstime, &ns);
	return ns;
}

static int32_t
acmVerifyPasscode(__unused void *ctx, const uint8_t *pass, size_t len)
{
	return MiniAppleKeyStoreVerifyPasscodeKernel(pass, len);
}

static void
acmQueryKeystoreState(__unused void *ctx, bool *hasPasscodeOut, bool *lockedOut,
    uint32_t *failedOut, uint32_t *blockedSecOut)
{
	MiniAppleKeyStoreQueryStateKernel(hasPasscodeOut, lockedOut, failedOut, blockedSecOut);
}

/* =========================================================================
 * Kernel-to-Kernel Bridge Exported to MiniAppleKeyStore
 * ========================================================================= */

bool
MiniAppleCredentialManagerCopyPassphrase(const uint8_t *extHandle, size_t extLen,
    uint8_t *outBuf, size_t maxLen, size_t *outLen)
{
	if (gACMLock == NULL) {
		return false;
	}
	IOLockLock(gACMLock);
	bool ok = rw_acm_copy_passphrase(&gACM, extHandle, extLen, outBuf, maxLen, outLen);
	IOLockUnlock(gACMLock);
	return ok;
}

/* =========================================================================
 * Read-Only Non-Secret Sysctl Telemetry (hw.nx789j_acm)
 * ========================================================================= */

static int
nx789jAcmSysctl SYSCTL_HANDLER_ARGS
{
	(void)oidp;
	(void)arg1;
	(void)arg2;
	char line[224];

	if (gACMLock == NULL) {
		return ENOENT;
	}
	IOLockLock(gACMLock);
	snprintf(line, sizeof(line),
	    "active=%u created=%llu deleted=%llu expired=%llu pass_creds=%llu pol_ok=%llu pol_fail=%llu bio_rej=%llu sep_rej=%llu aks_ok=%llu aks_miss=%llu",
	    rw_acm_active_count(&gACM),
	    (unsigned long long)gACM.stats.created,
	    (unsigned long long)gACM.stats.deleted,
	    (unsigned long long)gACM.stats.expired,
	    (unsigned long long)gACM.stats.passCredsAdded,
	    (unsigned long long)gACM.stats.policyOk,
	    (unsigned long long)gACM.stats.policyFail,
	    (unsigned long long)gACM.stats.bioRejected,
	    (unsigned long long)gACM.stats.sepRejected,
	    (unsigned long long)gACM.stats.aksLookupsOk,
	    (unsigned long long)gACM.stats.aksLookupsMiss);
	IOLockUnlock(gACMLock);
	return SYSCTL_OUT(req, line, strlen(line) + 1u);
}

static SYSCTL_PROC(_hw, OID_AUTO, nx789j_acm,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, nx789jAcmSysctl, "A",
    "NX789J AppleCredentialManager passcode-only non-secret telemetry");

/* =========================================================================
 * IOService & IOUserClient
 * ========================================================================= */

class AppleCredentialManager : public IOService
{
	OSDeclareDefaultStructors(AppleCredentialManager);

public:
	virtual bool start(IOService *provider) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleCredentialManager, IOService);

bool
AppleCredentialManager::start(IOService *provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	setProperty(kIOUserClientClassKey, "AppleCredentialManagerUserClient");
	setName("AppleCredentialManager");
	registerService();
	return true;
}

class AppleCredentialManagerUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(AppleCredentialManagerUserClient);

	static IOReturn readInput(IOExternalMethodArguments *args, uint8_t *buf, size_t maxLen, size_t *outLen);
	static IOReturn writeOutput(IOExternalMethodArguments *args, const uint8_t *buf, size_t len);

public:
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
	    IOExternalMethodDispatch *dispatch, OSObject *target, void *reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleCredentialManagerUserClient, IOUserClient);

IOReturn
AppleCredentialManagerUserClient::clientClose(void)
{
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

IOReturn
AppleCredentialManagerUserClient::readInput(IOExternalMethodArguments *args, uint8_t *buf, size_t maxLen, size_t *outLen)
{
	if (args->structureInputDescriptor != NULL) {
		IOMemoryDescriptor *in = args->structureInputDescriptor;
		size_t n = (size_t)in->getLength();
		if (n > maxLen) {
			return kIOReturnBadArgument;
		}
		IOReturn ret = in->prepare();
		if (ret != kIOReturnSuccess) {
			return ret;
		}
		size_t got = (size_t)in->readBytes(0, buf, n);
		in->complete();
		if (got != n) {
			return kIOReturnIOError;
		}
		*outLen = n;
		return kIOReturnSuccess;
	}
	if (args->structureInput == NULL || args->structureInputSize > maxLen) {
		return kIOReturnBadArgument;
	}
	if (args->structureInputSize > 0u) {
		memcpy(buf, args->structureInput, args->structureInputSize);
	}
	*outLen = args->structureInputSize;
	return kIOReturnSuccess;
}

IOReturn
AppleCredentialManagerUserClient::writeOutput(IOExternalMethodArguments *args, const uint8_t *buf, size_t len)
{
	if (args->structureOutputDescriptor != NULL) {
		IOMemoryDescriptor *out = args->structureOutputDescriptor;
		if (out->getLength() < len) {
			return kIOReturnNoSpace;
		}
		IOReturn ret = out->prepare();
		if (ret == kIOReturnSuccess) {
			if (len > 0u) {
				out->writeBytes(0, buf, len);
			}
			out->complete();
			args->structureOutputDescriptorSize = (uint32_t)len;
		}
		return ret;
	}
	if (len == 0u) {
		args->structureOutputSize = 0;
		return kIOReturnSuccess;
	}
	if (args->structureOutput == NULL || args->structureOutputSize < len) {
		return kIOReturnNoSpace;
	}
	memcpy(args->structureOutput, buf, len);
	args->structureOutputSize = (uint32_t)len;
	return kIOReturnSuccess;
}

IOReturn
AppleCredentialManagerUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
    __unused IOExternalMethodDispatch *dispatch, __unused OSObject *target, __unused void *reference)
{
	if (gACMLock == NULL) {
		return (IOReturn)RW_ACM_ERR_INTERNAL;
	}
	/* 23G90 keybagd & coreauthd route all DRCS commands via selector 0 (IOConnectCallStructMethod) */
	if (selector != 0u) {
		return kIOReturnUnsupported;
	}

	uint8_t *inBuf = (uint8_t *)IOMallocData(RW_ACM_MAX_WIRE_IO);
	uint8_t *outBuf = (uint8_t *)IOMallocData(RW_ACM_MAX_WIRE_IO);
	if (inBuf == NULL || outBuf == NULL) {
		if (inBuf != NULL) IOFreeData(inBuf, RW_ACM_MAX_WIRE_IO);
		if (outBuf != NULL) IOFreeData(outBuf, RW_ACM_MAX_WIRE_IO);
		return (IOReturn)RW_ACM_ERR_MEMORY;
	}

	size_t inLen = 0u;
	size_t outLen = 0u;
	IOReturn ioRet = readInput(args, inBuf, RW_ACM_MAX_WIRE_IO, &inLen);
	int32_t acmRet = RW_ACM_ERR_INVALID_PARAM;

	if (ioRet == kIOReturnSuccess && inLen >= RW_ACM_DRCS_HDR_SIZE &&
	    rw_acm_load32_le(inBuf) == RW_ACM_DRCS_MAGIC) {
		uint8_t cmd = inBuf[4];
		size_t outCap = RW_ACM_MAX_WIRE_IO;
		if (args->structureOutputDescriptor != NULL) {
			size_t dlen = (size_t)args->structureOutputDescriptor->getLength();
			if (dlen < outCap) outCap = dlen;
		} else if (args->structureOutput != NULL && args->structureOutputSize < outCap) {
			outCap = args->structureOutputSize;
		}

		if (cmd == RW_ACM_CMD_VERIFY_POLICY) {
			/*
			 * Avoid holding gACMLock while calling MiniAppleKeyStoreVerifyPasscodeKernel
			 * (which runs Argon2id under gKdfLock): snapshot passphrase under gACMLock,
			 * run AKS verification outside gACMLock, then commit verified flag only if
			 * the stored passphrase still matches the snapshot.
			 */
			uint8_t snapPass[RW_ACM_MAX_SECRET];
			size_t snapLen = 0u;
			uint8_t handleSnap[RW_ACM_HANDLE_SIZE];
			bool needVerify = false;
			bool bioRejected = false;
			bool foundCtx = false;
			bool alreadyVerified = false;
			bool hasCred = false;

			if (inLen >= RW_ACM_DRCS_HDR_SIZE + RW_ACM_HANDLE_SIZE) {
				memcpy(handleSnap, inBuf + RW_ACM_DRCS_HDR_SIZE, RW_ACM_HANDLE_SIZE);
				if (inLen > RW_ACM_DRCS_HDR_SIZE + RW_ACM_HANDLE_SIZE) {
					bioRejected = rw_acm_payload_has_biometry_policy(
					    inBuf + RW_ACM_DRCS_HDR_SIZE + RW_ACM_HANDLE_SIZE,
					    inLen - (RW_ACM_DRCS_HDR_SIZE + RW_ACM_HANDLE_SIZE));
				}
				IOLockLock(gACMLock);
				if (bioRejected) {
					gACM.stats.bioRejected++;
				} else {
					struct RwAcmContext *c = rw_acm_find_context(&gACM, handleSnap, acmUptimeNs(NULL));
					if (c != NULL) {
						foundCtx = true;
						hasCred = c->hasPassphrase;
						alreadyVerified = c->passphraseVerified;
						if (hasCred && !alreadyVerified) {
							snapLen = c->passphraseLen;
							if (snapLen > 0u) {
								memcpy(snapPass, c->passphrase, snapLen);
							}
							needVerify = true;
						}
					}
				}
				IOLockUnlock(gACMLock);

				if (bioRejected) {
					acmRet = RW_ACM_ERR_NOT_SUPPORTED;
				} else if (!foundCtx) {
					acmRet = RW_ACM_ERR_INVALID_CONTEXT;
				} else {
					bool hasPass = false, locked = false;
					uint32_t failed = 0u, blocked = 0u;
					MiniAppleKeyStoreQueryStateKernel(&hasPass, &locked, &failed, &blocked);
					if (!hasPass) {
						IOLockLock(gACMLock);
						gACM.stats.policyFail++;
						IOLockUnlock(gACMLock);
						acmRet = RW_ACM_ERR_CRED_NOT_FOUND;
					} else if (blocked > 0u) {
						IOLockLock(gACMLock);
						gACM.stats.policyFail++;
						IOLockUnlock(gACMLock);
						acmRet = RW_ACM_ERR_AUTH_FAILED;
					} else if (!hasCred) {
						IOLockLock(gACMLock);
						gACM.stats.policyFail++;
						IOLockUnlock(gACMLock);
						acmRet = RW_ACM_ERR_CRED_NOT_FOUND;
					} else if (alreadyVerified) {
						IOLockLock(gACMLock);
						gACM.stats.policyOk++;
						IOLockUnlock(gACMLock);
						acmRet = RW_ACM_ERR_SUCCESS;
					} else if (needVerify) {
						int32_t vrc = MiniAppleKeyStoreVerifyPasscodeKernel(snapPass, snapLen);
						IOLockLock(gACMLock);
						if (vrc == 0) {
							struct RwAcmContext *c = rw_acm_find_context(&gACM, handleSnap, acmUptimeNs(NULL));
							if (c != NULL && c->hasPassphrase && c->passphraseLen == snapLen &&
							    (snapLen == 0u || rw_acm_ct_eq(c->passphrase, snapPass, snapLen))) {
								c->passphraseVerified = true;
							}
							gACM.stats.policyOk++;
							acmRet = RW_ACM_ERR_SUCCESS;
						} else {
							gACM.stats.policyFail++;
							acmRet = RW_ACM_ERR_AUTH_FAILED;
						}
						IOLockUnlock(gACMLock);
					}
				}
			}
			rw_acm_wipe(snapPass, sizeof(snapPass));
		} else {
			IOLockLock(gACMLock);
			acmRet = rw_acm_dispatch_drcs(&gACM, inBuf, inLen, outBuf, outCap, &outLen);
			IOLockUnlock(gACMLock);
		}

		if (acmRet == RW_ACM_ERR_NOT_SUPPORTED && !(gACMLogged[cmd / 64u] & (1ULL << (cmd % 64u)))) {
			char procname[32] = "?";
			gACMLogged[cmd / 64u] |= 1ULL << (cmd % 64u);
			proc_selfname(procname, sizeof(procname));
			IOLog("MiniAppleCredentialManager: %s[%d] DRCS cmd 0x%x unsupported/rejected (inLen=%zu)\n",
			    procname, proc_selfpid(), (unsigned int)cmd, inLen);
		}
	}

	IOReturn finalRet = (IOReturn)acmRet;
	if (acmRet == RW_ACM_ERR_SUCCESS) {
		IOReturn wr = writeOutput(args, outBuf, outLen);
		if (wr != kIOReturnSuccess) {
			finalRet = (IOReturn)RW_ACM_ERR_INVALID_PARAM;
		}
	}
	args->scalarOutputCount = 0;

	rw_acm_wipe(inBuf, RW_ACM_MAX_WIRE_IO);
	rw_acm_wipe(outBuf, RW_ACM_MAX_WIRE_IO);
	IOFreeData(inBuf, RW_ACM_MAX_WIRE_IO);
	IOFreeData(outBuf, RW_ACM_MAX_WIRE_IO);
	return finalRet;
}

/* =========================================================================
 * Driver Entry Point (started alongside MiniAppleKeyStore)
 * ========================================================================= */

void
MiniAppleCredentialManagerStart(void)
{
	IOService *resources = IOService::getResourceService();
	AppleCredentialManager *acm = OSTypeAlloc(AppleCredentialManager);

	gACMLock = IOLockAlloc();
	if (gACMLock == NULL || resources == NULL || acm == NULL ||
	    !acm->init() || !acm->attach(resources)) {
		OSSafeReleaseNULL(acm);
		IOLog("MiniAppleCredentialManager: cannot create the service\n");
		return;
	}

	struct RwAcmPlatformOps ops = {
		.ctx                = NULL,
		.randomBytes        = acmRandomBytes,
		.uptimeNs           = acmUptimeNs,
		.verifyPasscode     = acmVerifyPasscode,
		.queryKeystoreState = acmQueryKeystoreState,
	};
	rw_acm_engine_init(&gACM, &ops);

	if (!acm->start(resources)) {
		acm->detach(resources);
		acm->release();
		return;
	}
	acm->release();
	IOLog("MiniAppleCredentialManager: started (DRCS v2 passcode-only, max_ctx=%u)\n",
	    (unsigned int)RW_ACM_MAX_CONTEXTS);
}
