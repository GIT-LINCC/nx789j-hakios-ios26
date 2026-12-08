/*
 * MiniAppleCredentialManager.cpp
 *
 * Minimal passcode-only AppleCredentialManager (DRCS v2) IOKit driver for
 * NX789J (iOS 26.6.2 / 23G90 / XNU-12377).
 *
 * Publishes IOService:/IOResources/AppleCredentialManager with user client
 * AppleCredentialManagerUserClient so stock coreauthd / keybagd / Settings
 * passcode flows can create ACM contexts, export external forms, attach
 * passcode credentials, and verify policies with 23G90 ACMRequirement wire
 * responses against MiniAppleKeyStore without spoofing SEP or biometry.
 *
 * Hard security boundaries:
 *   - ZERO ApplePearlSEPDriver / AppleMesaSEPDriver / aks_ref_key_* spoofing.
 *   - Rejects biometric credential types, ACMKernelControl (0x1a),
 *     ACMTRMLoad/Save (0x26/0x27/0x2b), ACMSecContextGetUnlockSecret (0x32),
 *     ACMSEPControl (0x33), Stockholm/Ratchet policies, and SEP/biometry/DTO
 *     env var writes with -14 (kACMErrorNotSupported).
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
bool    MiniAppleCredentialManagerAttachVerifiedPassphrase(const uint8_t *extHandle, size_t extLen,
            const uint8_t *pass, size_t passLen);
void    MiniAppleCredentialManagerQueryStatsKernel(uint32_t *activeOut,
            uint64_t *polOkOut, uint64_t *polFailOut,
            uint64_t *bioRejOut, uint64_t *sepRejOut);
void    MiniAppleCredentialManagerQuerySepMaskKernel(uint64_t *sepMaskOut);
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

bool
MiniAppleCredentialManagerAttachVerifiedPassphrase(const uint8_t *extHandle, size_t extLen,
    const uint8_t *pass, size_t passLen)
{
	if (gACMLock == NULL) {
		return false;
	}
	IOLockLock(gACMLock);
	bool ok = rw_acm_attach_verified_passphrase(&gACM, extHandle, extLen, pass, passLen);
	IOLockUnlock(gACMLock);
	return ok;
}

void
MiniAppleCredentialManagerQueryStatsKernel(uint32_t *activeOut,
    uint64_t *polOkOut, uint64_t *polFailOut,
    uint64_t *bioRejOut, uint64_t *sepRejOut)
{
	uint32_t act = 0u;
	uint64_t pOk = 0u, pFail = 0u, bRej = 0u, sRej = 0u;

	if (gACMLock != NULL) {
		IOLockLock(gACMLock);
		act = rw_acm_active_count(&gACM);
		pOk = gACM.stats.policyOk;
		pFail = gACM.stats.policyFail;
		bRej = gACM.stats.bioRejected;
		sRej = gACM.stats.sepRejected;
		IOLockUnlock(gACMLock);
	}
	if (activeOut != NULL) *activeOut = act;
	if (polOkOut != NULL) *polOkOut = pOk;
	if (polFailOut != NULL) *polFailOut = pFail;
	if (bioRejOut != NULL) *bioRejOut = bRej;
	if (sepRejOut != NULL) *sepRejOut = sRej;
}

void
MiniAppleCredentialManagerQuerySepMaskKernel(uint64_t *sepMaskOut)
{
	uint64_t mask = 0u;
	if (gACMLock != NULL) {
		IOLockLock(gACMLock);
		mask = gACM.stats.sepCmdMask;
		IOLockUnlock(gACMLock);
	}
	if (sepMaskOut != NULL) *sepMaskOut = mask;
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
	char line[256];

	if (gACMLock == NULL) {
		return ENOENT;
	}
	IOLockLock(gACMLock);
	snprintf(line, sizeof(line),
	    "active=%u created=%llu deleted=%llu expired=%llu pass_creds=%llu pol_ok=%llu pol_fail=%llu bio_rej=%llu sep_rej=%llu aks_ok=%llu aks_miss=%llu sep_mask=0x%llx",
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
	    (unsigned long long)gACM.stats.aksLookupsMiss,
	    (unsigned long long)gACM.stats.sepCmdMask);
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
		size_t outCap = 0u;
		if (args->structureOutputDescriptor != NULL) {
			size_t dlen = (size_t)args->structureOutputDescriptor->getLength();
			outCap = (dlen < RW_ACM_MAX_WIRE_IO) ? dlen : RW_ACM_MAX_WIRE_IO;
		} else if (args->structureOutput != NULL) {
			outCap = (args->structureOutputSize < RW_ACM_MAX_WIRE_IO) ?
			    args->structureOutputSize : RW_ACM_MAX_WIRE_IO;
		}

		if (cmd == RW_ACM_CMD_VERIFY_POLICY) {
			/*
			 * Avoid holding gACMLock while calling MiniAppleKeyStoreVerifyPasscodeKernel
			 * (which runs Argon2id under gKdfLock): parse request, snapshot passphrase
			 * under gACMLock, run AKS query/verify outside gACMLock, commit verified flag
			 * only if the stored passphrase still matches the snapshot, and serialize the
			 * 23G90 [satisfied:4][ACMRequirement] response via shared Core.h helper.
			 */
			uint8_t snapPass[RW_ACM_MAX_SECRET];
			size_t snapLen = 0u;
			struct RwAcmVerifyReq vreq;

			if (rw_acm_parse_verify_policy(inBuf + RW_ACM_DRCS_HDR_SIZE,
			    inLen - RW_ACM_DRCS_HDR_SIZE, &vreq)) {
				if (vreq.kind == RW_ACM_POLICY_SEP_REJECT) {
					IOLockLock(gACMLock);
					rw_acm_record_sep_reject(&gACM, cmd);
					IOLockUnlock(gACMLock);
					acmRet = RW_ACM_ERR_NOT_SUPPORTED;
				} else {
					bool foundCtx = false;
					bool hasCred = false;
					bool alreadyVerified = false;
					bool needVerify = false;

					IOLockLock(gACMLock);
					struct RwAcmContext *c = rw_acm_find_context(&gACM, vreq.handle, acmUptimeNs(NULL));
					if (c != NULL) {
						foundCtx = true;
						if (vreq.kind == RW_ACM_POLICY_PASSCODE) {
							hasCred = c->hasPassphrase;
							alreadyVerified = c->passphraseVerified;
							if (hasCred && !alreadyVerified && !vreq.preflight) {
								snapLen = c->passphraseLen;
								if (snapLen > 0u) {
									memcpy(snapPass, c->passphrase, snapLen);
								}
								needVerify = true;
							}
						} else {
							gACM.stats.policyFail++;
						}
					}
					IOLockUnlock(gACMLock);

					if (!foundCtx) {
						acmRet = RW_ACM_ERR_INVALID_CONTEXT;
					} else if (vreq.kind != RW_ACM_POLICY_PASSCODE) {
						acmRet = rw_acm_encode_verify_response(vreq.kind, false,
						    outBuf, outCap, &outLen);
					} else {
						bool hasPass = false, locked = false;
						uint32_t failed = 0u, blocked = 0u;
						MiniAppleKeyStoreQueryStateKernel(&hasPass, &locked, &failed, &blocked);

						bool satisfied = false;
						if (hasPass && blocked == 0u && hasCred) {
							if (alreadyVerified) {
								satisfied = true;
							} else if (needVerify) {
								int32_t vrc = MiniAppleKeyStoreVerifyPasscodeKernel(snapPass, snapLen);
								if (vrc == 0) {
									IOLockLock(gACMLock);
									struct RwAcmContext *c2 = rw_acm_find_context(&gACM, vreq.handle, acmUptimeNs(NULL));
									if (c2 != NULL && c2->hasPassphrase && c2->passphraseLen == snapLen &&
									    (snapLen == 0u || rw_acm_ct_eq(c2->passphrase, snapPass, snapLen))) {
										c2->passphraseVerified = true;
									}
									IOLockUnlock(gACMLock);
									satisfied = true;
								}
							}
						}

						IOLockLock(gACMLock);
						if (satisfied) {
							gACM.stats.policyOk++;
						} else {
							gACM.stats.policyFail++;
						}
						IOLockUnlock(gACMLock);

						acmRet = rw_acm_encode_verify_response(RW_ACM_POLICY_PASSCODE, satisfied,
						    outBuf, outCap, &outLen);
					}
				}
			}
			rw_acm_wipe(snapPass, sizeof(snapPass));
		} else if (cmd == RW_ACM_CMD_GLOBAL_CRED_PROP || cmd == RW_ACM_CMD_CTX_CRED_PROP) {
			/*
			 * Strictly lock-free AKS query path: never hold gACMLock while calling
			 * MiniAppleKeyStoreQueryStateKernel() so gACMLock and gAKSLock never nest.
			 */
			struct RwAcmCredPropReq preq;
			if (!rw_acm_parse_cred_prop_req(cmd, inBuf + RW_ACM_DRCS_HDR_SIZE,
			    inLen - RW_ACM_DRCS_HDR_SIZE, &preq)) {
				acmRet = RW_ACM_ERR_INVALID_PARAM;
			} else {
				bool ctxOk = true;
				bool passType = rw_acm_is_passcode_cred_type(preq.credType);
				if (preq.hasHandle || !passType) {
					IOLockLock(gACMLock);
					if (preq.hasHandle &&
					    rw_acm_find_context(&gACM, preq.handle, acmUptimeNs(NULL)) == NULL) {
						ctxOk = false;
					} else if (!passType) {
						gACM.stats.bioRejected++;
					}
					IOLockUnlock(gACMLock);
				}

				if (!ctxOk) {
					acmRet = RW_ACM_ERR_INVALID_CONTEXT;
				} else if (!passType) {
					acmRet = RW_ACM_ERR_NOT_SUPPORTED;
				} else if (outCap < 4u) {
					acmRet = RW_ACM_ERR_INVALID_PARAM;
				} else {
					bool hasPass = false, locked = false;
					uint32_t failed = 0u, blocked = 0u;
					MiniAppleKeyStoreQueryStateKernel(&hasPass, &locked, &failed, &blocked);
					uint32_t val = rw_acm_encode_cred_prop_val(preq.propId,
					    hasPass, locked, failed, blocked);
					rw_acm_store32_le(outBuf, val);
					outLen = 4u;
					acmRet = RW_ACM_ERR_SUCCESS;
				}
			}
			rw_acm_wipe(&preq, sizeof(preq));
		} else {
			IOLockLock(gACMLock);
			acmRet = rw_acm_dispatch_drcs(&gACM, inBuf, inLen, outBuf, outCap, &outLen);
			IOLockUnlock(gACMLock);
		}

		if (acmRet == RW_ACM_ERR_NOT_SUPPORTED &&
		    !rw_acm_is_expected_nosep_reject(cmd, inBuf, inLen) &&
		    !(gACMLogged[cmd / 64u] & (1ULL << (cmd % 64u)))) {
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

	/*
	 * Keep verifyPasscode and queryKeystoreState NULL inside gACM.ops:
	 * VERIFY_POLICY, GLOBAL_CRED_PROP, and CTX_CRED_PROP are handled outside
	 * gACMLock above, making gACMLock -> gAKSLock lock nesting impossible.
	 */
	struct RwAcmPlatformOps ops = {
		.ctx                = NULL,
		.randomBytes        = acmRandomBytes,
		.uptimeNs           = acmUptimeNs,
		.verifyPasscode     = NULL,
		.queryKeystoreState = NULL,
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
