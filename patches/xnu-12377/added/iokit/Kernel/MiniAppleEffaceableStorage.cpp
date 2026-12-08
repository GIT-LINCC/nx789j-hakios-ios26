/*
 * MiniAppleEffaceableStorage.cpp
 *
 * Minimal non-encrypting, zero-hardware-risk AppleEffaceableStorage IOKit
 * driver for NX789J (iOS 26.6.2 / 23G90 / XNU-12377).
 *
 * Publishes IOService:/IOResources/AppleEffaceableStorage with user client
 * AppleEffaceableStorageUserClient so stock /usr/libexec/keybagd
 * (storeBlastableBytes / loadBlastableBytes / effaceBlastableBytes for 'BAG1',
 * 'LwVM', etc.) succeeds during passcode setup & keybag validation without
 * enabling any filesystem/volume encryption or touching raw NAND/NOR/UFS LUNs.
 *
 * Hardware & storage safety invariants:
 *   - ZERO filesystem encryption (CONFIG_PROTECT stays disabled; /private/var
 *     is never encrypted or locked out).
 *   - Dual-slot 4 KiB persistence at /private/var/hakios-effaceable with magic
 *     ('RWEF'), monotonic generation, and SHA-256 digest; torn writes recover
 *     from the alternate slot; double corruption falls back cleanly without
 *     blocking passwordless boot or passcode reset.
 *   - Boot-arg passcode_reset=1 clears both slots synchronously to sealed empty
 *     records alongside MiniAppleKeyStore's passcode reset escape hatch.
 *   - Selectors 4 (format), 9 (wipe), and wildcard ('****') efface are ALWAYS
 *     refused (kIOReturnNotPermitted); debug selectors 1/2/11 return
 *     kIOReturnUnsupported.
 *   - Leaf lock discipline: gEffLock never nests with MiniAppleKeyStore or
 *     MiniAppleCredentialManager, and IOMemoryDescriptor prepare/complete plus
 *     IORegistry setProperty always execute outside gEffLock.
 *   - FP_ARITH=0 and 0 ___udivti3 in arm64e kernel object.
 */

#include <IOKit/IOLib.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSSymbol.h>
#include <pexpert/pexpert.h>
#include <kern/task.h>
#include <sys/systm.h>
#include <sys/proc.h>
#include <sys/fcntl.h>
#include <sys/vnode.h>
#include <sys/mount.h>
#include <sys/uio.h>
#include <sys/random.h>
#include <sys/errno.h>
#include <sys/sysctl.h>

#include "MiniDrivers.h"
#include "MiniAppleEffaceableStorageCore.h"

extern "C" {
extern vfs_context_t vfs_context_kernel(void);
void MiniAppleEffaceableStorageStart(void);
}

/* =========================================================================
 * Global State & Leaf Lock (never nests with AKS/ACM; VFS I/O serialized)
 * ========================================================================= */

static IOLock             *gEffLock;
static IOService          *gEffService;
static struct RwEffEngine  gEff;
static uint64_t            gEffLogged[4];
static uint64_t            gEffSyncedGen;
static int                 gEffSyncedSlot = -2;
static bool                gEffWriteErrLogged;
static bool                gEffCorruptLogged;
static bool                gEffLoadLogged;
static bool                gEffTornLogged;

/* =========================================================================
 * XNU Platform Callbacks for RwEffEngine
 * ========================================================================= */

static int
xnuEffReadSlot(__unused void *ctx, uint32_t slotIdx, uint8_t buf[RW_EFF_SLOT_SIZE])
{
	vfs_context_t vctx = vfs_context_kernel();
	vnode_t vp = NULL;
	int resid = 0;

	int err = vnode_open(RW_EFF_STORE_PATH, FREAD, 0, 0, &vp, vctx);
	if (err == ENOENT) {
		return 1;
	}
	if (err != 0 || vp == NULL) {
		return -1;
	}
	err = vn_rdwr(UIO_READ, vp, (caddr_t)buf, (int)RW_EFF_SLOT_SIZE,
	    (off_t)slotIdx * (off_t)RW_EFF_SLOT_SIZE, UIO_SYSSPACE, 0,
	    vfs_context_ucred(vctx), &resid, vfs_context_proc(vctx));
	vnode_close(vp, FREAD, vctx);
	if (err == 0 && resid == 0) {
		return 0;
	}
	if (err == 0 && resid == (int)RW_EFF_SLOT_SIZE) {
		/* Clean EOF at exact slot boundary (e.g. slot 1 not yet written on first save) */
		return 1;
	}
	return -1;
}

static int
xnuEffWriteSlot(__unused void *ctx, uint32_t slotIdx, const uint8_t buf[RW_EFF_SLOT_SIZE])
{
	vfs_context_t vctx = vfs_context_kernel();
	vnode_t vp = NULL;
	int resid = 0;

	int err = vnode_open(RW_EFF_STORE_PATH, O_CREAT | FREAD | FWRITE, 0600, 0, &vp, vctx);
	if (err != 0 || vp == NULL) {
		if (!gEffWriteErrLogged) {
			gEffWriteErrLogged = true;
			IOLog("MiniAppleEffaceableStorage: cannot open %s for write (err=%d)\n",
			    RW_EFF_STORE_PATH, err);
		}
		return -1;
	}
	err = vn_rdwr(UIO_WRITE, vp, (caddr_t)(uintptr_t)buf, (int)RW_EFF_SLOT_SIZE,
	    (off_t)slotIdx * (off_t)RW_EFF_SLOT_SIZE, UIO_SYSSPACE, IO_SYNC,
	    vfs_context_ucred(vctx), &resid, vfs_context_proc(vctx));
	if (err == 0 && resid == 0) {
		(void)VNOP_FSYNC(vp, MNT_WAIT, vctx);
	}
	vnode_close(vp, FREAD | FWRITE, vctx);
	if (err != 0 || resid != 0) {
		if (!gEffWriteErrLogged) {
			gEffWriteErrLogged = true;
			IOLog("MiniAppleEffaceableStorage: write slot %u failed (err=%d resid=%d)\n",
			    slotIdx, err, resid);
		}
		return -1;
	}
	gEffWriteErrLogged = false;
	return 0;
}

static void
xnuEffRandomBytes(__unused void *ctx, uint8_t *buf, size_t len)
{
	read_random(buf, (u_int)len);
}

static void *
xnuEffAllocBuf(__unused void *ctx, size_t len)
{
	if (len == 0u) {
		return NULL;
	}
	return IOMallocData(len);
}

static void
xnuEffFreeBuf(__unused void *ctx, void *ptr, size_t len)
{
	if (ptr != NULL && len > 0u) {
		IOFreeData(ptr, len);
	}
}

static bool
xnuEffIsStorageWritable(__unused void *ctx)
{
	vfs_context_t vctx = vfs_context_kernel();
	vnode_t vp = NULL;
	if (vnode_lookup("/private/var", 0, &vp, vctx) != 0 || vp == NULL) {
		return false;
	}
	mount_t mp = vnode_mount(vp);
	bool writable = (mp != NULL && (vfs_flags(mp) & MNT_RDONLY) == 0u);
	vnode_put(vp);
	return writable;
}

struct EffSyncSnap {
	bool     needSync;
	bool     logCorrupt;
	bool     logLoad;
	bool     logTorn;
	uint64_t generation;
	int      newestSlot;
	uint32_t lockers;
	uint32_t usedPayload;
	uint64_t tornRecoveries;
};

static void
effSyncRegistry(const struct EffSyncSnap *snap)
{
	IOService *svc = gEffService;
	if (svc != NULL && snap->needSync) {
		svc->setProperty("Generation", (unsigned long long)snap->generation, 64u);
		svc->setProperty("GroupIndex", (unsigned long long)(snap->newestSlot >= 0 ? snap->newestSlot : 0), 32u);
	}
	if (snap->logTorn) {
		IOLog("MiniAppleEffaceableStorage: torn-write recovered slot %d (gen=%llu, lockers=%u, used=%uB, torn=%llu)\n",
		    snap->newestSlot, (unsigned long long)snap->generation,
		    snap->lockers, snap->usedPayload, (unsigned long long)snap->tornRecoveries);
	} else if (snap->logLoad) {
		IOLog("MiniAppleEffaceableStorage: loaded store (gen=%llu, slot=%d, lockers=%u, used=%uB, torn=%llu)\n",
		    (unsigned long long)snap->generation, snap->newestSlot,
		    snap->lockers, snap->usedPayload, (unsigned long long)snap->tornRecoveries);
	}
	if (snap->logCorrupt) {
		IOLog("MiniAppleEffaceableStorage: dual-slot corrupt fallback active (serving empty store until next write)\n");
	}
}

static inline void
effSnapshotSyncLocked(struct EffSyncSnap *snap)
{
	uint64_t gen = gEff.record.generation;
	int slot = gEff.newestSlot;
	bool needSync = (gen != gEffSyncedGen || slot != gEffSyncedSlot);
	if (needSync) {
		gEffSyncedGen = gen;
		gEffSyncedSlot = slot;
	}
	bool logCorrupt = false;
	if (gEff.corruptFallback) {
		if (!gEffCorruptLogged) {
			gEffCorruptLogged = true;
			logCorrupt = true;
		}
	} else {
		gEffCorruptLogged = false;
	}
	bool logTorn = false;
	if (gEff.stats.tornRecoveries > 0u && !gEffTornLogged) {
		gEffTornLogged = true;
		gEffLoadLogged = true;
		logTorn = true;
	}
	bool logLoad = false;
	if (gEff.loaded && !gEffLoadLogged &&
	    (gEff.record.generation > 0u || gEff.record.lockerCount > 0u)) {
		gEffLoadLogged = true;
		logLoad = true;
	}
	snap->needSync = needSync;
	snap->logCorrupt = logCorrupt;
	snap->logLoad = logLoad;
	snap->logTorn = logTorn;
	snap->generation = gen;
	snap->newestSlot = slot;
	snap->lockers = gEff.record.lockerCount;
	snap->usedPayload = gEff.record.usedPayload;
	snap->tornRecoveries = gEff.stats.tornRecoveries;
}

/* =========================================================================
 * Read-Only Non-Secret Sysctl Telemetry (hw.nx789j_effaceable)
 * ========================================================================= */

static int
nx789jEffaceableSysctl SYSCTL_HANDLER_ARGS
{
	(void)oidp;
	(void)arg1;
	(void)arg2;
	char line[256];

	if (gEffLock == NULL) {
		return ENOENT;
	}
	struct EffSyncSnap snap;
	IOLockLock(gEffLock);
	rw_eff_engine_autoload_ro(&gEff);
	effSnapshotSyncLocked(&snap);
	const char *state = !gEff.loaded ? (gEff.ephemeralReady ? "ephemeral" : "unloaded") :
	    (gEff.corruptFallback ? "fallback" : "ok");
	snprintf(line, sizeof(line),
	    "state=%s crypto=%s lockers=%u used=%u cap=%u gen=%llu slot=%d reset=%u gets=%llu/%llu sets=%llu eff=%llu torn=%llu fb=%llu werr=%llu",
	    state,
	    gEff.cryptoGood ? "ok" : "FAIL",
	    gEff.record.lockerCount,
	    gEff.record.usedPayload,
	    (unsigned int)RW_EFF_CAPACITY,
	    (unsigned long long)gEff.record.generation,
	    gEff.newestSlot,
	    gEff.resetRequested ? 1u : 0u,
	    (unsigned long long)gEff.stats.getHits,
	    (unsigned long long)gEff.stats.getMisses,
	    (unsigned long long)gEff.stats.setCalls,
	    (unsigned long long)gEff.stats.effaceCalls,
	    (unsigned long long)gEff.stats.tornRecoveries,
	    (unsigned long long)gEff.stats.corruptFallbacks,
	    (unsigned long long)gEff.stats.writeErrors);
	IOLockUnlock(gEffLock);
	effSyncRegistry(&snap);
	return SYSCTL_OUT(req, line, strlen(line) + 1u);
}

static SYSCTL_PROC(_hw, OID_AUTO, nx789j_effaceable,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, nx789jEffaceableSysctl, "A",
    "NX789J AppleEffaceableStorage non-secret telemetry");

/* =========================================================================
 * IOService (AppleEffaceableStorage) with callPlatformFunction support
 * ========================================================================= */

class AppleEffaceableStorage : public IOService
{
	OSDeclareDefaultStructors(AppleEffaceableStorage);

	const OSSymbol *symGetLocker;
	const OSSymbol *symSetLocker;
	const OSSymbol *symSpace;
	const OSSymbol *symEffaceLocker;
	const OSSymbol *symGenerateNonce;

public:
	virtual bool start(IOService *provider) APPLE_KEXT_OVERRIDE;
	virtual void free(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn callPlatformFunction(const OSSymbol *functionName,
	    bool waitForFunction, void *param1, void *param2,
	    void *param3, void *param4) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleEffaceableStorage, IOService);

bool
AppleEffaceableStorage::start(IOService *provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	symGetLocker     = OSSymbol::withCString("GetLocker");
	symSetLocker     = OSSymbol::withCString("SetLocker");
	symSpace         = OSSymbol::withCString("Space");
	symEffaceLocker  = OSSymbol::withCString("EffaceLocker");
	symGenerateNonce = OSSymbol::withCString("GenerateNonce");
	if (symGetLocker == NULL || symSetLocker == NULL || symSpace == NULL ||
	    symEffaceLocker == NULL || symGenerateNonce == NULL) {
		return false;
	}

	setProperty(kIOUserClientClassKey, "AppleEffaceableStorageUserClient");
	setProperty("Capacity", (unsigned long long)RW_EFF_CAPACITY, 32u);
	setProperty("GroupCount", 2ULL, 32u);
	setProperty("UnitsPerGroup", 1ULL, 32u);
	setProperty("UnitSize", (unsigned long long)RW_EFF_SLOT_SIZE, 32u);
	setProperty("CopiesPerUnit", 1ULL, 32u);
	setProperty("CopySize", (unsigned long long)RW_EFF_SLOT_SIZE, 32u);
	setProperty("VersionMajor", (unsigned long long)RW_EFF_VERSION, 32u);
	setProperty("VersionMinor", 1ULL, 32u);
	setProperty("IsFormatted", kOSBooleanTrue);
	setProperty("Generation", 0ULL, 64u);
	setProperty("GroupIndex", 0ULL, 32u);
	setName("AppleEffaceableStorage");
	registerService();
	return true;
}

void
AppleEffaceableStorage::free(void)
{
	OSSafeReleaseNULL(symGetLocker);
	OSSafeReleaseNULL(symSetLocker);
	OSSafeReleaseNULL(symSpace);
	OSSafeReleaseNULL(symEffaceLocker);
	OSSafeReleaseNULL(symGenerateNonce);
	IOService::free();
}

IOReturn
AppleEffaceableStorage::callPlatformFunction(const OSSymbol *functionName,
    bool waitForFunction, void *param1, void *param2, void *param3, void *param4)
{
	if (gEffLock == NULL || functionName == NULL) {
		return kIOReturnNotReady;
	}

	if (functionName == symGetLocker) {
		uint32_t typeId = (uint32_t)(uintptr_t)param1;
		uint8_t *buf = (uint8_t *)param2;
		size_t *sizePtr = (size_t *)param3;
		bool untrusted = (param4 != NULL);
		if (sizePtr == NULL) {
			return kIOReturnBadArgument;
		}
		size_t cap = *sizePtr;
		size_t actual = 0u;
		struct EffSyncSnap snap;
		IOLockLock(gEffLock);
		int32_t rc = rw_eff_get_locker(&gEff, typeId, buf, cap, &actual, false, untrusted);
		effSnapshotSyncLocked(&snap);
		IOLockUnlock(gEffLock);
		if (rc == RW_EFF_RET_SUCCESS) {
			*sizePtr = actual;
		}
		effSyncRegistry(&snap);
		return (IOReturn)rc;
	}

	if (functionName == symSetLocker) {
		uint32_t typeId = (uint32_t)(uintptr_t)param1;
		const uint8_t *buf = (const uint8_t *)param2;
		size_t len = (size_t)(uintptr_t)param3;
		bool untrusted = (param4 != NULL);
		struct EffSyncSnap snap;
		IOLockLock(gEffLock);
		int32_t rc = rw_eff_set_locker(&gEff, typeId, buf, len, false, untrusted);
		effSnapshotSyncLocked(&snap);
		IOLockUnlock(gEffLock);
		effSyncRegistry(&snap);
		return (IOReturn)rc;
	}

	if (functionName == symSpace) {
		uint32_t typeId = (uint32_t)(uintptr_t)param1;
		size_t *spacePtr = (size_t *)param2;
		if (spacePtr == NULL) {
			return kIOReturnBadArgument;
		}
		uint32_t space = 0u;
		IOLockLock(gEffLock);
		int32_t rc = rw_eff_locker_space(&gEff, typeId, &space);
		IOLockUnlock(gEffLock);
		if (rc == RW_EFF_RET_SUCCESS) {
			*spacePtr = (size_t)space;
		}
		return (IOReturn)rc;
	}

	if (functionName == symEffaceLocker) {
		uint32_t typeId = (uint32_t)(uintptr_t)param1;
		bool untrusted = (param2 != NULL);
		struct EffSyncSnap snap;
		IOLockLock(gEffLock);
		int32_t rc = rw_eff_efface_locker(&gEff, typeId, false, untrusted);
		effSnapshotSyncLocked(&snap);
		IOLockUnlock(gEffLock);
		effSyncRegistry(&snap);
		return (IOReturn)rc;
	}

	if (functionName == symGenerateNonce) {
		uint8_t *outNonce = (uint8_t *)param1;
		if (outNonce == NULL) {
			return kIOReturnBadArgument;
		}
		IOLockLock(gEffLock);
		int32_t rc = rw_eff_generate_nonce(&gEff, outNonce);
		IOLockUnlock(gEffLock);
		return (IOReturn)rc;
	}

	return IOService::callPlatformFunction(functionName, waitForFunction, param1, param2, param3, param4);
}

/* =========================================================================
 * IOUserClient (AppleEffaceableStorageUserClient)
 * ========================================================================= */

class AppleEffaceableStorageUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(AppleEffaceableStorageUserClient);

	static size_t   queryInputSize(const IOExternalMethodArguments *args);
	static size_t   queryOutputCap(const IOExternalMethodArguments *args);
	static IOReturn readInput(IOExternalMethodArguments *args, uint8_t *buf, size_t maxLen, size_t *outLen);
	static IOReturn writeOutput(IOExternalMethodArguments *args, const uint8_t *buf, size_t copyLen, size_t actualLen);

public:
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
	    IOExternalMethodDispatch *dispatch, OSObject *target, void *reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleEffaceableStorageUserClient, IOUserClient);

IOReturn
AppleEffaceableStorageUserClient::clientClose(void)
{
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

size_t
AppleEffaceableStorageUserClient::queryInputSize(const IOExternalMethodArguments *args)
{
	if (args->structureInputDescriptor != NULL) {
		return (size_t)args->structureInputDescriptor->getLength();
	}
	if (args->structureInput != NULL) {
		return (size_t)args->structureInputSize;
	}
	return 0u;
}

size_t
AppleEffaceableStorageUserClient::queryOutputCap(const IOExternalMethodArguments *args)
{
	if (args->structureOutputDescriptor != NULL) {
		return (size_t)args->structureOutputDescriptor->getLength();
	}
	if (args->structureOutput != NULL) {
		return (size_t)args->structureOutputSize;
	}
	return 0u;
}

IOReturn
AppleEffaceableStorageUserClient::readInput(IOExternalMethodArguments *args,
    uint8_t *buf, size_t maxLen, size_t *outLen)
{
	if (args->structureInputDescriptor != NULL) {
		IOMemoryDescriptor *in = args->structureInputDescriptor;
		size_t n = (size_t)in->getLength();
		if (n == 0u || n > maxLen) {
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
	if (args->structureInput == NULL || args->structureInputSize == 0u ||
	    args->structureInputSize > maxLen) {
		return kIOReturnBadArgument;
	}
	memcpy(buf, args->structureInput, args->structureInputSize);
	*outLen = args->structureInputSize;
	return kIOReturnSuccess;
}

IOReturn
AppleEffaceableStorageUserClient::writeOutput(IOExternalMethodArguments *args,
    const uint8_t *buf, size_t copyLen, __unused size_t actualLen)
{
	if (args->structureOutputDescriptor != NULL) {
		IOMemoryDescriptor *out = args->structureOutputDescriptor;
		size_t cap = (size_t)out->getLength();
		if (copyLen > cap) {
			return kIOReturnNoSpace;
		}
		if (copyLen > 0u) {
			IOReturn ret = out->prepare();
			if (ret != kIOReturnSuccess) {
				return ret;
			}
			size_t put = (size_t)out->writeBytes(0, buf, copyLen);
			out->complete();
			if (put != copyLen) {
				return kIOReturnIOError;
			}
		}
		args->structureOutputDescriptorSize = (uint32_t)copyLen;
		return kIOReturnSuccess;
	}
	if (args->structureOutput != NULL) {
		if (copyLen > args->structureOutputSize) {
			return kIOReturnNoSpace;
		}
		if (copyLen > 0u) {
			memcpy(args->structureOutput, buf, copyLen);
		}
		args->structureOutputSize = (uint32_t)copyLen;
		return kIOReturnSuccess;
	}
	return (copyLen == 0u) ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn
AppleEffaceableStorageUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
    __unused IOExternalMethodDispatch *dispatch, __unused OSObject *target, __unused void *reference)
{
	if (gEffLock == NULL) {
		return kIOReturnNotReady;
	}
	if (args == NULL) {
		return kIOReturnBadArgument;
	}
	/* Match stock AppleEffaceableStorageUserClient::externalMethod administrator ("root") gate */
	if (IOUserClient::clientHasPrivilege(current_task(), kIOClientPrivilegeAdministrator) != kIOReturnSuccess) {
		return kIOReturnNotPrivileged;
	}

	switch (selector) {
	case RW_EFF_SEL_GET_CAPACITY:
		if (args->scalarOutputCount != 1u || args->scalarOutput == NULL) {
			return kIOReturnBadArgument;
		}
		args->scalarOutput[0] = (uint64_t)rw_eff_get_capacity(&gEff);
		args->scalarOutputCount = 1u;
		return kIOReturnSuccess;

	case RW_EFF_SEL_IS_FORMATTED: {
		if (args->scalarOutputCount != 1u || args->scalarOutput == NULL) {
			return kIOReturnBadArgument;
		}
		struct EffSyncSnap snap;
		IOLockLock(gEffLock);
		uint32_t formatted = rw_eff_is_formatted(&gEff);
		effSnapshotSyncLocked(&snap);
		IOLockUnlock(gEffLock);
		effSyncRegistry(&snap);
		args->scalarOutput[0] = (uint64_t)formatted;
		args->scalarOutputCount = 1u;
		return kIOReturnSuccess;
	}

	case RW_EFF_SEL_GET_LOCKER: {
		if (args->scalarInputCount != 1u || args->scalarInput == NULL ||
		    args->scalarOutputCount != 1u || args->scalarOutput == NULL) {
			return kIOReturnBadArgument;
		}
		uint32_t typeId = (uint32_t)args->scalarInput[0];
		size_t callerCap = queryOutputCap(args);
		size_t copyCap = (callerCap < RW_EFF_MAX_LOCKER_DATA) ? callerCap : RW_EFF_MAX_LOCKER_DATA;

		uint8_t *tmpBuf = NULL;
		if (copyCap > 0u) {
			tmpBuf = (uint8_t *)IOMallocData(copyCap);
			if (tmpBuf == NULL) {
				return kIOReturnNoMemory;
			}
		}

		size_t actualLen = 0u;
		struct EffSyncSnap snap;
		IOLockLock(gEffLock);
		int32_t rc = rw_eff_get_locker(&gEff, typeId, tmpBuf, copyCap, &actualLen, true, false);
		effSnapshotSyncLocked(&snap);
		IOLockUnlock(gEffLock);
		effSyncRegistry(&snap);

		IOReturn ret = (IOReturn)rc;
		if (rc == RW_EFF_RET_SUCCESS) {
			size_t copyLen = (copyCap < actualLen) ? copyCap : actualLen;
			args->scalarOutput[0] = (uint64_t)actualLen;
			args->scalarOutputCount = 1u;
			if (copyLen > 0u || actualLen < callerCap) {
				IOReturn wr = writeOutput(args, tmpBuf, copyLen, actualLen);
				if (wr != kIOReturnSuccess) {
					ret = wr;
				}
			}
		} else {
			args->scalarOutput[0] = 0u;
			args->scalarOutputCount = 1u;
		}

		if (tmpBuf != NULL) {
			rw_eff_wipe(tmpBuf, copyCap);
			IOFreeData(tmpBuf, copyCap);
		}
		return ret;
	}

	case RW_EFF_SEL_SET_LOCKER: {
		if (args->scalarInputCount != 1u || args->scalarInput == NULL) {
			return kIOReturnBadArgument;
		}
		size_t rawLen = queryInputSize(args);
		if (rawLen == 0u || rawLen > RW_EFF_MAX_LOCKER_DATA) {
			return kIOReturnBadArgument;
		}
		uint8_t *inBuf = (uint8_t *)IOMallocData(rawLen);
		if (inBuf == NULL) {
			return kIOReturnNoMemory;
		}
		size_t inLen = 0u;
		IOReturn rd = readInput(args, inBuf, rawLen, &inLen);
		if (rd != kIOReturnSuccess) {
			rw_eff_wipe(inBuf, rawLen);
			IOFreeData(inBuf, rawLen);
			return rd;
		}

		uint32_t typeId = (uint32_t)args->scalarInput[0];
		struct EffSyncSnap snap;
		IOLockLock(gEffLock);
		int32_t rc = rw_eff_set_locker(&gEff, typeId, inBuf, inLen, true, false);
		effSnapshotSyncLocked(&snap);
		IOLockUnlock(gEffLock);

		rw_eff_wipe(inBuf, rawLen);
		IOFreeData(inBuf, rawLen);
		args->scalarOutputCount = 0u;
		effSyncRegistry(&snap);
		return (IOReturn)rc;
	}

	case RW_EFF_SEL_EFFACE_LOCKER: {
		/*
		 * Note: 23G90 keybagd::effaceBlastableBytes reuses scalarOutCount=1 from its
		 * preceding getLocker call; only validate scalarInputCount == 1 here and set
		 * scalarOutputCount = 0 on return.
		 */
		if (args->scalarInputCount != 1u || args->scalarInput == NULL) {
			return kIOReturnBadArgument;
		}
		uint32_t typeId = (uint32_t)args->scalarInput[0];
		struct EffSyncSnap snap;
		IOLockLock(gEffLock);
		int32_t rc = rw_eff_efface_locker(&gEff, typeId, true, false);
		effSnapshotSyncLocked(&snap);
		IOLockUnlock(gEffLock);

		args->scalarOutputCount = 0u;
		effSyncRegistry(&snap);
		return (IOReturn)rc;
	}

	case RW_EFF_SEL_LOCKER_SPACE: {
		if (args->scalarInputCount != 1u || args->scalarInput == NULL ||
		    args->scalarOutputCount != 1u || args->scalarOutput == NULL) {
			return kIOReturnBadArgument;
		}
		uint32_t typeId = (uint32_t)args->scalarInput[0];
		uint32_t space = 0u;
		IOLockLock(gEffLock);
		int32_t rc = rw_eff_locker_space(&gEff, typeId, &space);
		IOLockUnlock(gEffLock);
		args->scalarOutput[0] = (rc == RW_EFF_RET_SUCCESS) ? (uint64_t)space : 0u;
		args->scalarOutputCount = 1u;
		return (IOReturn)rc;
	}

	case RW_EFF_SEL_GENERATE_NONCE: {
		size_t callerCap = queryOutputCap(args);
		if (callerCap != RW_EFF_NONCE_SIZE) {
			return kIOReturnBadArgument;
		}
		uint8_t nonceBuf[RW_EFF_NONCE_SIZE];
		IOLockLock(gEffLock);
		int32_t rc = rw_eff_generate_nonce(&gEff, nonceBuf);
		IOLockUnlock(gEffLock);

		IOReturn ret = (IOReturn)rc;
		if (rc == RW_EFF_RET_SUCCESS) {
			ret = writeOutput(args, nonceBuf, RW_EFF_NONCE_SIZE, RW_EFF_NONCE_SIZE);
		}
		if (ret != kIOReturnSuccess) {
			if (args->structureOutputDescriptor != NULL) {
				args->structureOutputDescriptorSize = 0u;
			} else {
				args->structureOutputSize = 0u;
			}
		}
		rw_eff_wipe(nonceBuf, sizeof(nonceBuf));
		args->scalarOutputCount = 0u;
		return ret;
	}

	case RW_EFF_SEL_FORMAT:
	case RW_EFF_SEL_WIPE:
		/* Hard safety invariant: never allow bulk format/wipe from userland */
		args->scalarOutputCount = 0u;
		return kIOReturnNotPermitted;

	case RW_EFF_SEL_GET_BYTES:
		if (args->scalarInputCount != 1u || queryOutputCap(args) == 0u) {
			return kIOReturnBadArgument;
		}
		args->scalarOutputCount = 0u;
		return kIOReturnUnsupported;

	case RW_EFF_SEL_SET_BYTES:
		if (args->scalarInputCount != 1u || queryInputSize(args) == 0u) {
			return kIOReturnBadArgument;
		}
		args->scalarOutputCount = 0u;
		return kIOReturnUnsupported;

	case RW_EFF_SEL_SET_LOCKER_WITH_ID:
		if (args->scalarInputCount != 2u || queryInputSize(args) == 0u) {
			return kIOReturnBadArgument;
		}
		args->scalarOutputCount = 0u;
		return kIOReturnUnsupported;

	default:
		break;
	}

	if (selector < 256u && !(gEffLogged[selector / 64u] & (1ULL << (selector % 64u)))) {
		char procname[32] = "?";
		gEffLogged[selector / 64u] |= 1ULL << (selector % 64u);
		proc_selfname(procname, sizeof(procname));
		IOLog("MiniAppleEffaceableStorage: %s[%d] selector 0x%x unsupported (scalars %u in, %u out; struct %u in, %u out)\n",
		    procname, proc_selfpid(), selector, args->scalarInputCount, args->scalarOutputCount,
		    args->structureInputSize, args->structureOutputSize);
	}
	args->scalarOutputCount = 0u;
	return kIOReturnUnsupported;
}

/* =========================================================================
 * Driver Entry Point (invoked by GenericARMPE alongside MiniAppleKeyStore)
 * ========================================================================= */

void
MiniAppleEffaceableStorageStart(void)
{
	IOService *resources = IOService::getResourceService();
	AppleEffaceableStorage *svc = OSTypeAlloc(AppleEffaceableStorage);

	gEffLock = IOLockAlloc();
	if (gEffLock == NULL || resources == NULL || svc == NULL ||
	    !svc->init() || !svc->attach(resources)) {
		OSSafeReleaseNULL(svc);
		if (gEffLock != NULL) {
			IOLockFree(gEffLock);
			gEffLock = NULL;
		}
		IOLog("MiniAppleEffaceableStorage: cannot create the service\n");
		return;
	}

	struct RwEffPlatformOps ops = {
		.ctx               = NULL,
		.readSlot          = xnuEffReadSlot,
		.writeSlot         = xnuEffWriteSlot,
		.randomBytes       = xnuEffRandomBytes,
		.allocBuf          = xnuEffAllocBuf,
		.freeBuf           = xnuEffFreeBuf,
		.isStorageWritable = xnuEffIsStorageWritable,
	};
	rw_eff_engine_init(&gEff, &ops);

	uint32_t resetArg = 0u;
	if (PE_parse_boot_argn("passcode_reset", &resetArg, sizeof(resetArg)) && resetArg != 0u) {
		gEff.resetRequested = true;
		IOLog("MiniAppleEffaceableStorage: passcode_reset=1 active (will clear both slots on first load)\n");
	}

	if (!svc->start(resources)) {
		svc->detach(resources);
		svc->release();
		IOLockFree(gEffLock);
		gEffLock = NULL;
		return;
	}
	gEffService = svc;
	IOLog("MiniAppleEffaceableStorage: started (crypto_selftest=%s, cap=%uB, max_lockers=%u, path=%s)\n",
	    gEff.cryptoGood ? "PASS" : "FAIL",
	    (unsigned int)RW_EFF_CAPACITY,
	    (unsigned int)RW_EFF_MAX_LOCKERS,
	    RW_EFF_STORE_PATH);
}
