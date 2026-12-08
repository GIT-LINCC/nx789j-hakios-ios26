/*
 * MiniAppleKeyStore.cpp
 *
 * Native non-encrypting passcode + real RFC 3394 Keychain keybag driver for
 * NX789J (iOS 26.6.2 / XNU-12377), compatible with stock /usr/libexec/keybagd
 * (KBChangeSystemNonSeSecret two-phase protocol), MobileKeyBag, SpringBoard,
 * and securityd (ks_crypt).
 *
 * Hardware & storage safety invariants:
 *   - Zero filesystem encryption (CONFIG_PROTECT stays disabled; /private/var
 *     is never encrypted or locked out).
 *   - Dual-slot 4 KiB persistence at /private/var/hakios-keybag (generation +
 *     SHA-256 integrity digest); boot-arg passcode_reset=1 clears both slots
 *     and restores passwordless boot losslessly.
 *   - Zero-regression default when no keybag / no passcode exists (sls=3, ss=6).
 *   - Pure-integer constant-time AES-256 Key Wrap + Argon2id (16 MiB x 2, max
 *     32 MiB ceiling, lock-free execution outside gAKSLock) + PBKDF2 fallback.
 *   - Strict securityd error codes: 0xe00002e2 (locked/blocked/damaged),
 *     0xe00002f0 (missing class), 0xe00002bc (decode error), 0xe00002ce
 *     (wrong passcode); NEVER 0xe007c008.
 *   - FP_ARITH=0 (zero floating-point / NEON instructions in kernel object).
 */

#include <IOKit/IOLib.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <pexpert/pexpert.h>
#include <kern/clock.h>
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
#include "MiniAppleKeyStoreCore.h"

extern "C" {
extern vfs_context_t vfs_context_kernel(void);
void    MiniAppleCredentialManagerStart(void);
void    MiniAppleEffaceableStorageStart(void);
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

/*
 * Weak default stubs so MiniAppleKeyStore.cpp links cleanly standalone even before
 * MiniAppleCredentialManager.cpp is added to iokit/conf/files; when both objects are
 * linked together, MiniAppleCredentialManager.cpp's strong definitions automatically win.
 */
extern "C" __attribute__((weak)) void
MiniAppleCredentialManagerStart(void)
{
}

extern "C" __attribute__((weak)) void
MiniAppleEffaceableStorageStart(void)
{
}

extern "C" __attribute__((weak)) bool
MiniAppleCredentialManagerCopyPassphrase(__unused const uint8_t *extHandle, __unused size_t extLen,
    __unused uint8_t *outBuf, __unused size_t maxLen, __unused size_t *outLen)
{
	return false;
}

extern "C" __attribute__((weak)) bool
MiniAppleCredentialManagerAttachVerifiedPassphrase(__unused const uint8_t *extHandle,
    __unused size_t extLen, __unused const uint8_t *pass, __unused size_t passLen)
{
	return false;
}

extern "C" __attribute__((weak)) void
MiniAppleCredentialManagerQueryStatsKernel(uint32_t *activeOut,
    uint64_t *polOkOut, uint64_t *polFailOut,
    uint64_t *bioRejOut, uint64_t *sepRejOut)
{
	if (activeOut != NULL) *activeOut = 0u;
	if (polOkOut != NULL) *polOkOut = 0u;
	if (polFailOut != NULL) *polFailOut = 0u;
	if (bioRejOut != NULL) *bioRejOut = 0u;
	if (sepRejOut != NULL) *sepRejOut = 0u;
}

extern "C" __attribute__((weak)) void
MiniAppleCredentialManagerQuerySepMaskKernel(uint64_t *sepMaskOut)
{
	if (sepMaskOut != NULL) *sepMaskOut = 0u;
}

/* =========================================================================
 * AppleKeyStoreUserClient Selectors (verified against 23G90 AppleKeyStore)
 * ========================================================================= */

enum {
	kAKSOpenCheck               = 0x00,
	kAKSSaveBag                 = 0x03, /* in: handle; out: 64B serialized bag (32 KiB desc) */
	kAKSUnloadBag               = 0x04, /* in: handle */
	kAKSSetSystem               = 0x05, /* in: 5 scalars (keeps system handle = 0 for 23G90) */
	kAKSLoadBag                 = 0x06, /* in: struct blob (incl. 4B "0dnh"); out: temp handle */
	kAKSGetLockState            = 0x07, /* in: handle; out: state flags */
	kAKSLockDevice              = 0x08, /* in: handle */
	kAKSUnlockDevice            = 0x09, /* in: handle, ptr, len, isAcm (or structIn) */
	kAKSWrapKey                 = 0x0a, /* in: handle, class, key; out: class, wrapped key */
	kAKSUnwrapKey               = 0x0b, /* in: handle, class, wrapped; out: key */
	kAKSUnlockBag               = 0x0c, /* escrow/backup bag (none when passcode set) */
	kAKSLockBag                 = 0x0d,
	kAKSGetSystem               = 0x0e, /* out: always 0 (system bag handle) */
	kAKSChangeSecretOpts        = 0x0f, /* in: 12 scalars (23G90 Non-SE two-phase); out: handle */
	kAKSGetDeviceState          = 0x11, /* in: handle; out: DER */
	kAKSGetBagUUID              = 0x17, /* out: 16B UUID */
	kAKSAssertHold              = 0x1a, /* refused while locked/damaged */
	kAKSAssertDrop              = 0x1b,
	kAKSSetConfiguration        = 0x1e, /* in: DER (scalar[1..2] copyin or structIn) */
	kAKSGetConfiguration        = 0x1f, /* in: handle; out: DER (32 KiB desc) */
	kAKSLockDeviceNow           = 0x20, /* in: handle */
	kAKSGetExtendedState        = 0x23, /* as kAKSGetDeviceState */
	kAKSGeneration              = 0x28, /* out: generation */
	kAKSVerifyPassword          = 0x2a, /* in: 5 scalars (packed ptr/len) or structIn */
	kAKSOperation               = 0x2b, /* __aks_operation (SEP RefKey/SystemKey/SIK -> unsupported) */
	kAKSRemotePeerGetState      = 0x39, /* _aks_remote_peer_get_state (sharingd Watch Auto Unlock -> kIOReturnNotReady) */
	kAKSSESupportInRM           = 0x5e, /* in: 1 scalar */
	kAKSAssertPromote           = 0x64, /* refused while locked/damaged */
	kAKSAssertConsume           = 0x65, /* refused while locked/damaged */
	kAKSNotifyStateSet          = 0x66, /* first-unlock notification posted */
	kAKSNotifyStateIsSet        = 0x67,
	kAKSChangeSecretEpilogue    = 0x69, /* 23G90 two-phase change-secret epilogue */
	kAKSSESupportInRMIsSet      = 0x6b, /* out: 0 (forces 23G90 keybagd Non-SE path) */
	kAKSPrewarm                 = 0x73,
	kAKSBakGet                  = 0x87, /* _aks_bak_get_{beacon,swizzler}_internal (SEP cmd 0x56 -> unsupported) */
	kAKSMementoGetState         = 0x8b, /* _aks_memento_get_state (1 in, 0 out, 4096B DER -> honest inactive memento) */
	kAKSGetInternalState        = 0x8e, /* _aks_get_internal_state (dasd time windows DER incl. lt=0, cxw=-1) */
	kAKSSEGetPasscodeDerivation = 0x9b, /* _aks_se_get_passcode_derivation (3 in, 0 out, 128B SE -> honest unsupported) */
	kAKSEnableCacheFlow         = 0xa0,
	kRWStatus                   = 0x102, /* non-secret 5-scalar status telemetry */
};

/* =========================================================================
 * Global State & Lock Ordering: gKdfLock -> gAKSLock (strictly acyclic)
 * ========================================================================= */

static IOLock             *gKdfLock;
static IOLock             *gAKSLock;
static IOService          *gAKSService;
static struct RwAksEngine  gKS;
static uint64_t            gAKSLogged[4];
static bool                gAKSWriteErrLogged;
static uint64_t            gAKSFullSyncOk;
static uint64_t            gAKSFullSyncFb;
static uint64_t            gAKSPermRepairs;

/* =========================================================================
 * XNU Platform Callbacks for RwAksEngine
 * ========================================================================= */

static void
xnuAksEnforcePermissions(vnode_t vp, vfs_context_t vctx)
{
	struct vnode_attr va;
	VATTR_INIT(&va);
	VATTR_WANTED(&va, va_mode);
	VATTR_WANTED(&va, va_uid);
	VATTR_WANTED(&va, va_gid);
	if (vnode_getattr(vp, &va, vctx) != 0) {
		return;
	}
	uint16_t curMode = VATTR_IS_SUPPORTED(&va, va_mode) ? (uint16_t)va.va_mode : (uint16_t)RW_AKS_EXPECTED_MODE;
	uint32_t curUid = VATTR_IS_SUPPORTED(&va, va_uid) ? (uint32_t)va.va_uid : RW_AKS_EXPECTED_UID;
	uint32_t curGid = VATTR_IS_SUPPORTED(&va, va_gid) ? (uint32_t)va.va_gid : RW_AKS_EXPECTED_GID;
	if (!rw_aks_perm_needs_repair(curMode, curUid, curGid)) {
		return;
	}

	struct vnode_attr setva;
	VATTR_INIT(&setva);
	VATTR_SET(&setva, va_mode, (mode_t)RW_AKS_EXPECTED_MODE);
	VATTR_SET(&setva, va_uid, (uid_t)RW_AKS_EXPECTED_UID);
	VATTR_SET(&setva, va_gid, (gid_t)RW_AKS_EXPECTED_GID);
	if (vnode_setattr(vp, &setva, vctx) == 0) {
		gAKSPermRepairs++;
	}
}

static int
xnuReadSlot(__unused void *ctx, uint32_t slotIdx, uint8_t buf[RW_AKS_SLOT_SIZE])
{
	vfs_context_t vctx = vfs_context_kernel();
	vnode_t vp = NULL;
	int resid = 0;

	/* Never follow symlinks; require a regular file */
	int err = vnode_open(RW_AKS_BAG_PATH, FREAD, 0, VNODE_LOOKUP_NOFOLLOW, &vp, vctx);
	if (err == ENOENT) {
		return 1;
	}
	if (err != 0 || vp == NULL) {
		return -1;
	}
	if (!vnode_isreg(vp)) {
		vnode_close(vp, FREAD, vctx);
		return -1;
	}
	err = vn_rdwr(UIO_READ, vp, (caddr_t)buf, (int)RW_AKS_SLOT_SIZE,
	    (off_t)slotIdx * (off_t)RW_AKS_SLOT_SIZE, UIO_SYSSPACE, 0,
	    vfs_context_ucred(vctx), &resid, vfs_context_proc(vctx));
	vnode_close(vp, FREAD, vctx);
	if (err == 0 && resid == 0) {
		return 0;
	}
	if (err == 0 && resid == (int)RW_AKS_SLOT_SIZE && slotIdx > 0u) {
		/* Clean EOF at secondary slot boundary (slot 1 not yet written on first save);
		 * slot 0 EOF on an existing 0-byte file still returns -1 (fail-closed damaged!). */
		return 1;
	}
	return -1;
}

static int
xnuWriteSlot(__unused void *ctx, uint32_t slotIdx, const uint8_t buf[RW_AKS_SLOT_SIZE])
{
	vfs_context_t vctx = vfs_context_kernel();
	vnode_t vp = NULL;
	int resid = 0;

	/* Never follow symlinks; enforce 0600 root:wheel on creation & pre-existing upgrade files */
	int err = vnode_open(RW_AKS_BAG_PATH, O_CREAT | FREAD | FWRITE,
	    (int)RW_AKS_EXPECTED_MODE, VNODE_LOOKUP_NOFOLLOW, &vp, vctx);
	if (err != 0 || vp == NULL) {
		if (!gAKSWriteErrLogged) {
			gAKSWriteErrLogged = true;
			IOLog("MiniAppleKeyStore: cannot open %s for write (err=%d)\n", RW_AKS_BAG_PATH, err);
		}
		return -1;
	}
	if (!vnode_isreg(vp)) {
		vnode_close(vp, FREAD | FWRITE, vctx);
		if (!gAKSWriteErrLogged) {
			gAKSWriteErrLogged = true;
			IOLog("MiniAppleKeyStore: refusing non-regular store %s\n", RW_AKS_BAG_PATH);
		}
		return -1;
	}
	xnuAksEnforcePermissions(vp, vctx);

	err = vn_rdwr(UIO_WRITE, vp, (caddr_t)(uintptr_t)buf, (int)RW_AKS_SLOT_SIZE,
	    (off_t)slotIdx * (off_t)RW_AKS_SLOT_SIZE, UIO_SYSSPACE, IO_SYNC,
	    vfs_context_ucred(vctx), &resid, vfs_context_proc(vctx));
	if (err == 0 && resid == 0) {
		/* Issue APFS/UFS media cache flush barrier (F_FULLFSYNC), falling back to VNOP_FSYNC if unsupported */
		int fullErr = VNOP_IOCTL(vp, F_FULLFSYNC, (caddr_t)NULL, 0, vctx);
		int policy = rw_aks_select_sync_policy(fullErr);
		if (policy == RW_AKS_SYNC_FULL_OK) {
			gAKSFullSyncOk++;
		} else {
			int fsErr = VNOP_FSYNC(vp, MNT_WAIT, vctx);
			if (policy == RW_AKS_SYNC_FALLBACK_FSYNC && fsErr == 0) {
				gAKSFullSyncFb++;
			} else if (fsErr != 0) {
				err = fsErr;
			} else if (policy == RW_AKS_SYNC_ERR) {
				err = fullErr;
			}
		}
	}
	vnode_close(vp, FREAD | FWRITE, vctx);
	if (err != 0 || resid != 0) {
		if (!gAKSWriteErrLogged) {
			gAKSWriteErrLogged = true;
			IOLog("MiniAppleKeyStore: write slot %u failed (err=%d resid=%d)\n", slotIdx, err, resid);
		}
		return -1;
	}
	gAKSWriteErrLogged = false;
	return 0;
}

static void
xnuRandomBytes(__unused void *ctx, uint8_t *buf, size_t len)
{
	read_random(buf, (u_int)len);
}

static uint64_t
xnuUptimeNs(__unused void *ctx)
{
	uint64_t abstime = 0u, ns = 0u;
	clock_get_uptime(&abstime);
	absolutetime_to_nanoseconds(abstime, &ns);
	return ns;
}

static uint64_t
xnuCalendarSec(__unused void *ctx)
{
	clock_sec_t secs = 0;
	clock_usec_t usecs = 0;
	clock_get_calendar_microtime(&secs, &usecs);
	return (uint64_t)secs;
}

static void *
xnuAllocBuf(__unused void *ctx, size_t len)
{
	if (len == 0u) {
		return NULL;
	}
	return IOMallocData(len);
}

static void
xnuFreeBuf(__unused void *ctx, void *ptr, size_t len)
{
	if (ptr != NULL && len > 0u) {
		IOFreeData(ptr, len);
	}
}

static bool
xnuIsStorageWritable(__unused void *ctx)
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

static bool
xnuCopyAcmPassphrase(__unused void *ctx, const uint8_t *extHandle, size_t extLen,
    uint8_t *outBuf, size_t maxLen, size_t *outLen)
{
	return MiniAppleCredentialManagerCopyPassphrase(extHandle, extLen, outBuf, maxLen, outLen);
}

static void
aksAnnounce(bool changed, bool first)
{
	IOService *svc = gAKSService;
	if (svc == NULL) {
		return;
	}
	if (changed || first) {
		svc->messageClients(RW_AKS_MSG_STATUS_CHANGED);
	}
	if (first) {
		svc->messageClients(RW_AKS_MSG_FIRST_UNLOCK);
	}
}

/* =========================================================================
 * Kernel-to-Kernel Bridge Exported to MiniAppleCredentialManager
 * ========================================================================= */

extern "C" int32_t
MiniAppleKeyStoreVerifyPasscodeKernel(const uint8_t *passcode, size_t len)
{
	if (gAKSLock == NULL || gKdfLock == NULL || (len > 0u && passcode == NULL) || len > RW_AKS_MAX_SECRET) {
		return RW_AKS_RET_BAD_ARGUMENT;
	}
	bool changed = false, first = false;
	IOLockLock(gKdfLock);

	struct RwAksKdfParams kp;
	uint64_t genSnap = 0u;
	IOLockLock(gAKSLock);
	rw_aks_engine_load(&gKS, &changed);
	int32_t prep = rw_aks_try_prepare(&gKS, &kp, &genSnap);
	IOLockUnlock(gAKSLock);

	int32_t ret;
	if (prep == 1) {
		ret = RW_AKS_RET_SUCCESS;
	} else if (prep < 0) {
		ret = prep;
	} else if (rw_aks_is_empty_passcode_probe(prep, len)) {
		ret = RW_AKS_RET_NOT_READABLE;
	} else {
		uint8_t key[32];
		uint32_t kdfMs = 0u;
		int32_t krc = rw_aks_run_kdf(&gKS.ops, &kp, passcode, len, key, &kdfMs);
		if (krc != RW_AKS_RET_SUCCESS) {
			ret = krc;
		} else {
			IOLockLock(gAKSLock);
			ret = rw_aks_try_commit(&gKS, key, genSnap, kdfMs, false, &changed, &first, NULL);
			IOLockUnlock(gAKSLock);
		}
		rw_aks_wipe(key, sizeof(key));
	}
	IOLockUnlock(gKdfLock);
	rw_aks_wipe(&kp, sizeof(kp));
	aksAnnounce(changed, first);
	return ret;
}

extern "C" void
MiniAppleKeyStoreQueryStateKernel(bool *hasPasscodeOut, bool *lockedOut,
    uint32_t *failedOut, uint32_t *blockedSecOut)
{
	bool changed = false;
	bool hasPass = false, locked = false;
	uint32_t failed = 0u, blocked = 0u;
	if (gAKSLock != NULL) {
		IOLockLock(gAKSLock);
		rw_aks_engine_load(&gKS, &changed);
		hasPass = (!gKS.damaged && gKS.record.hasPasscode != 0u);
		locked = (gKS.damaged || gKS.locked);
		failed = hasPass ? gKS.record.failedAttempts : 0u;
		blocked = hasPass ? rw_aks_seconds_blocked(xnuUptimeNs(NULL), gKS.blockedUntilUptimeNs) : 0u;
		IOLockUnlock(gAKSLock);
		aksAnnounce(changed, false);
	}
	if (hasPasscodeOut != NULL) *hasPasscodeOut = hasPass;
	if (lockedOut != NULL) *lockedOut = locked;
	if (failedOut != NULL) *failedOut = failed;
	if (blockedSecOut != NULL) *blockedSecOut = blocked;
}

/* =========================================================================
 * Read-Only Non-Secret Sysctl Telemetry (hw.nx789j_keystore)
 * ========================================================================= */

static int
nx789jKeystoreSysctl SYSCTL_HANDLER_ARGS
{
	(void)oidp;
	(void)arg1;
	(void)arg2;
	char line[288];

	if (gAKSLock == NULL) {
		return ENOENT;
	}
	IOLockLock(gAKSLock);
	if (!gKS.loaded) {
		snprintf(line, sizeof(line), "state=unloaded crypto=%s reset=%u",
		    gKS.cryptoGood ? "ok" : "FAIL", gKS.resetRequested ? 1u : 0u);
	} else {
		uint32_t sls = rw_aks_lock_state(gKS.record.hasPasscode != 0u, gKS.locked, gKS.damaged);
		uint32_t ss = rw_aks_state_flags(gKS.record.hasPasscode != 0u, gKS.locked, gKS.unlockedOnce, gKS.damaged);
		uint32_t blk = rw_aks_seconds_blocked(xnuUptimeNs(NULL), gKS.blockedUntilUptimeNs);
		const char *kdfName = (gKS.record.kdfAlg == RW_AKS_KDF_ARGON2ID) ? "argon2id" :
		                      (gKS.record.kdfAlg == RW_AKS_KDF_PBKDF2) ? "pbkdf2" : "none";
		snprintf(line, sizeof(line),
		    "bag=%s passcode=%s sls=%u ss=0x%x failed=%u blocked=%u grace=%u gen=%llu kdf=%s(%uKiB,%u) last_ms=%u pending=%u fsync=%llu/%llu wr_us=%llu/%llu perm=%llu",
		    gKS.damaged ? "damaged" : "ok",
		    gKS.record.hasPasscode != 0u ? "set" : "none",
		    sls, ss, gKS.record.failedAttempts, blk, gKS.record.gracePeriod,
		    (unsigned long long)gKS.record.generation,
		    kdfName, gKS.record.kdfMemKiB, gKS.record.kdfPasses, gKS.lastKdfMs,
		    gKS.pendingValid ? gKS.pendingHandle : 0u,
		    (unsigned long long)gAKSFullSyncOk,
		    (unsigned long long)gAKSFullSyncFb,
		    (unsigned long long)gKS.lastWriteUs,
		    (unsigned long long)gKS.maxWriteUs,
		    (unsigned long long)gAKSPermRepairs);
	}
	IOLockUnlock(gAKSLock);
	return SYSCTL_OUT(req, line, strlen(line) + 1u);
}

static SYSCTL_PROC(_hw, OID_AUTO, nx789j_keystore,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, nx789jKeystoreSysctl, "A",
    "NX789J AppleKeyStore non-secret status");

/*
 * Wave 30: Unified fleet telemetry sysctl (hw.nx789j_aks_stats).
 * Acquires gAKSLock to snapshot KeyStore state, releases gAKSLock BEFORE querying
 * MiniAppleCredentialManagerQueryStatsKernel() so gAKSLock and gACMLock NEVER nest.
 */
static int
nx789jAksStatsSysctl SYSCTL_HANDLER_ARGS
{
	(void)oidp;
	(void)arg1;
	(void)arg2;
	char line[512];
	struct RwAksTelemetrySnap snap;

	if (gAKSLock == NULL) {
		return ENOENT;
	}
	memset(&snap, 0, sizeof(snap));

	IOLockLock(gAKSLock);
	snap.loaded = gKS.loaded;
	snap.cryptoGood = gKS.cryptoGood;
	snap.resetRequested = gKS.resetRequested;
	snap.stats = gKS.stats;
	if (gKS.loaded) {
		snap.damaged = gKS.damaged;
		snap.hasPasscode = (gKS.record.hasPasscode != 0u);
		snap.sls = rw_aks_lock_state(snap.hasPasscode, gKS.locked, gKS.damaged);
		snap.ss = rw_aks_state_flags(snap.hasPasscode, gKS.locked, gKS.unlockedOnce, gKS.damaged);
		snap.failedAttempts = gKS.record.failedAttempts;
		snap.blockedSec = rw_aks_seconds_blocked(xnuUptimeNs(NULL), gKS.blockedUntilUptimeNs);
		snap.gracePeriod = gKS.record.gracePeriod;
		snap.generation = gKS.record.generation;
		snap.kdfAlg = gKS.record.kdfAlg;
		snap.kdfMemKiB = gKS.record.kdfMemKiB;
		snap.kdfPasses = gKS.record.kdfPasses;
		snap.lastKdfMs = gKS.lastKdfMs;
		snap.pendingHandle = gKS.pendingValid ? gKS.pendingHandle : 0u;
		snap.fullSyncOk = gAKSFullSyncOk;
		snap.fullSyncFb = gAKSFullSyncFb;
		snap.lastWriteUs = gKS.lastWriteUs;
		snap.maxWriteUs = gKS.maxWriteUs;
		snap.permRepairs = gAKSPermRepairs;
	}
	IOLockUnlock(gAKSLock);

	/* Strictly outside gAKSLock: query ACM non-secret stats with zero lock nesting */
	MiniAppleCredentialManagerQueryStatsKernel(&snap.acmActive,
	    &snap.acmPolOk, &snap.acmPolFail, &snap.acmBioRej, &snap.acmSepRej);
	MiniAppleCredentialManagerQuerySepMaskKernel(&snap.acmSepMask);

	size_t n = rw_aks_format_stats_line(&snap, line, sizeof(line));
	return SYSCTL_OUT(req, line, n + 1u);
}

static SYSCTL_PROC(_hw, OID_AUTO, nx789j_aks_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, nx789jAksStatsSysctl, "A",
    "NX789J AppleKeyStore + ACM unified non-secret fleet telemetry");

/* =========================================================================
 * IOService & IOUserClient
 * ========================================================================= */

class AppleKeyStore : public IOService
{
	OSDeclareDefaultStructors(AppleKeyStore);

public:
	virtual bool start(IOService *provider) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleKeyStore, IOService);

bool
AppleKeyStore::start(IOService *provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	setProperty(kIOUserClientClassKey, "AppleKeyStoreUserClient");
	setName("AppleKeyStore");
	registerService();
	return true;
}

class AppleKeyStoreUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(AppleKeyStoreUserClient);

	static IOReturn answer(IOExternalMethodArguments *args, const uint8_t *bytes, size_t length);
	static IOReturn readStructInput(IOExternalMethodArguments *args, uint8_t *buf, size_t maxLen, size_t *outLen);
	static bool     copyUserBytes(uint64_t userAddr, uint64_t len, uint8_t *buf, size_t maxLen, size_t *outLen);

	static IOReturn handleUnlock(IOExternalMethodArguments *args, bool *changed, bool *first);
	static IOReturn handleVerify(IOExternalMethodArguments *args, bool *changed, bool *first);
	static IOReturn handleChangeSecret(IOExternalMethodArguments *args, bool *changed, bool *first);

public:
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn registerNotificationPort(mach_port_t port, UInt32 type, io_user_reference_t refCon) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
	    IOExternalMethodDispatch *dispatch, OSObject *target, void *reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleKeyStoreUserClient, IOUserClient);

IOReturn
AppleKeyStoreUserClient::clientClose(void)
{
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

IOReturn
AppleKeyStoreUserClient::registerNotificationPort(mach_port_t port, __unused UInt32 type, __unused io_user_reference_t refCon)
{
	releaseNotificationPort(port);
	return kIOReturnSuccess;
}

/* Structure output helper: always wires IOMemoryDescriptor with prepare()/complete() */
IOReturn
AppleKeyStoreUserClient::answer(IOExternalMethodArguments *args, const uint8_t *bytes, size_t length)
{
	if (args->structureOutputDescriptor != NULL) {
		IOMemoryDescriptor *out = args->structureOutputDescriptor;
		if (out->getLength() < length) {
			return kIOReturnNoSpace;
		}
		IOReturn ret = out->prepare();
		if (ret == kIOReturnSuccess) {
			out->writeBytes(0, bytes, length);
			out->complete();
			args->structureOutputDescriptorSize = (uint32_t)length;
		}
		return ret;
	}
	if (args->structureOutput == NULL || args->structureOutputSize < length) {
		return kIOReturnNoSpace;
	}
	memcpy(args->structureOutput, bytes, length);
	args->structureOutputSize = (uint32_t)length;
	return kIOReturnSuccess;
}

/* Structure input helper: handles both in-band and IOMemoryDescriptor inputs safely */
IOReturn
AppleKeyStoreUserClient::readStructInput(IOExternalMethodArguments *args, uint8_t *buf, size_t maxLen, size_t *outLen)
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

bool
AppleKeyStoreUserClient::copyUserBytes(uint64_t userAddr, uint64_t len, uint8_t *buf, size_t maxLen, size_t *outLen)
{
	if (len > (uint64_t)maxLen || (len != 0u && userAddr == 0u)) {
		return false;
	}
	if (len > 0u && copyin((user_addr_t)userAddr, buf, (size_t)len) != 0) {
		return false;
	}
	*outLen = (size_t)len;
	return true;
}

/*
 * Selector 9 (kAKSUnlockDevice):
 *   23G90 libaks passes scalarInput[0]=handle, [1]=userPtr, [2]=len, [3]=isAcm.
 *   Also supports structureInput fallback. Runs KDF outside gAKSLock!
 */
IOReturn
AppleKeyStoreUserClient::handleUnlock(IOExternalMethodArguments *args, bool *changed, bool *first)
{
	uint8_t rawIn[RW_AKS_MAX_SECRET];
	uint8_t passcode[RW_AKS_MAX_SECRET];
	size_t rawLen = 0u;
	size_t passLen = 0u;
	bool isAcm = (args->scalarInputCount >= 4u && args->scalarInput[3] != 0u);
	bool acmResolved = false;

	if (args->scalarInputCount >= 3u) {
		if (!copyUserBytes(args->scalarInput[1], args->scalarInput[2], rawIn, sizeof(rawIn), &rawLen)) {
			rw_aks_wipe(rawIn, sizeof(rawIn));
			rw_aks_wipe(passcode, sizeof(passcode));
			args->scalarOutputCount = 0;
			return isAcm ? kIOReturnNotPermitted : kIOReturnBadArgument;
		}
	} else if (!isAcm && (args->structureInput != NULL || args->structureInputDescriptor != NULL)) {
		IOReturn r = readStructInput(args, rawIn, sizeof(rawIn), &rawLen);
		if (r != kIOReturnSuccess) {
			rw_aks_wipe(rawIn, sizeof(rawIn));
			rw_aks_wipe(passcode, sizeof(passcode));
			args->scalarOutputCount = 0;
			return r;
		}
	}

	/*
	 * Resolve ACM externalized handle strictly BEFORE acquiring gKdfLock / gAKSLock
	 * (preserving strictly acyclic lock hierarchy across BFU/AFU unlock).
	 */
	int32_t resRet = rw_aks_resolve_unlock_secret(isAcm, rawIn, rawLen,
	    xnuCopyAcmPassphrase, NULL, passcode, &passLen, &acmResolved);
	rw_aks_wipe(rawIn, sizeof(rawIn));
	if (resRet != RW_AKS_RET_SUCCESS) {
		rw_aks_wipe(passcode, sizeof(passcode));
		args->scalarOutputCount = 0;
		return (IOReturn)resRet;
	}

	IOLockLock(gKdfLock);

	struct RwAksKdfParams kp;
	uint64_t genSnap = 0u;
	memset(&kp, 0, sizeof(kp));
	IOLockLock(gAKSLock);
	rw_aks_engine_load(&gKS, changed);
	int32_t prep = rw_aks_try_prepare(&gKS, &kp, &genSnap);
	IOLockUnlock(gAKSLock);

	IOReturn ret;
	if (prep == 1) {
		ret = kIOReturnSuccess;
	} else if (prep < 0) {
		ret = (IOReturn)prep;
	} else if (isAcm && !acmResolved) {
		/* Fail closed (0 strikes): NEVER hash unresolved ACM handle bytes as a passcode! */
		ret = kIOReturnNotPermitted;
	} else if (rw_aks_is_empty_passcode_probe(prep, passLen)) {
		ret = kIOReturnNotReadable;
	} else {
		uint8_t key[32];
		uint32_t kdfMs = 0u;
		int32_t krc = rw_aks_run_kdf(&gKS.ops, &kp, passcode, passLen, key, &kdfMs);
		if (krc != RW_AKS_RET_SUCCESS) {
			ret = (IOReturn)krc;
		} else {
			IOLockLock(gAKSLock);
			ret = (IOReturn)rw_aks_try_commit(&gKS, key, genSnap, kdfMs, true, changed, first, NULL);
			IOLockUnlock(gAKSLock);
		}
		rw_aks_wipe(key, sizeof(key));
	}

	IOLockUnlock(gKdfLock);
	rw_aks_wipe(passcode, sizeof(passcode));
	rw_aks_wipe(&kp, sizeof(kp));
	args->scalarOutputCount = 0;
	return ret;
}

/*
 * Selector 42 (kAKSVerifyPassword):
 *   23G90 libaks passes scalarInput[0]=handle, [1]=flags, [2]=packedPtr, [3]=packedLen, [4]=isAcm
 *   with structureInput == NULL. We support BOTH 23G90 scalar copyin AND structureInput!
 */
IOReturn
AppleKeyStoreUserClient::handleVerify(IOExternalMethodArguments *args, bool *changed, bool *first)
{
	bool isAcm = (args->scalarInputCount >= 5u && args->scalarInput[4] != 0u);

	const size_t maxBuf = 8u + RW_AKS_MAX_SECRET + 1024u;
	uint8_t *buf = (uint8_t *)IOMallocData(maxBuf);
	if (buf == NULL) {
		return kIOReturnNoMemory;
	}
	size_t bufLen = 0u;
	IOReturn copyRet = kIOReturnBadArgument;

	if (args->structureInputDescriptor != NULL || (args->structureInput != NULL && args->structureInputSize > 0u)) {
		copyRet = readStructInput(args, buf, maxBuf, &bufLen);
	} else if (args->scalarInputCount >= 4u && args->scalarInput[2] != 0u && args->scalarInput[3] > 0u) {
		copyRet = copyUserBytes(args->scalarInput[2], args->scalarInput[3], buf, maxBuf, &bufLen)
		    ? kIOReturnSuccess : kIOReturnBadArgument;
	}

	size_t passOff = 0u, passLen = 0u;
	size_t acmOff = 0u, acmLen = 0u;
	if (copyRet != kIOReturnSuccess ||
	    !rw_aks_parse_verify_packed_ex(buf, bufLen, &passOff, &passLen, &acmOff, &acmLen)) {
		rw_aks_wipe(buf, maxBuf);
		IOFreeData(buf, maxBuf);
		args->scalarOutputCount = 0;
		return kIOReturnBadArgument;
	}

	uint8_t resolvedPass[RW_AKS_MAX_SECRET];
	size_t secretLen = 0u;
	bool acmResolved = false;
	int32_t vRes = rw_aks_resolve_unlock_secret(isAcm, buf + passOff, passLen,
	    xnuCopyAcmPassphrase, NULL, resolvedPass, &secretLen, &acmResolved);
	if (vRes != RW_AKS_RET_SUCCESS) {
		rw_aks_wipe(resolvedPass, sizeof(resolvedPass));
		rw_aks_wipe(buf, maxBuf);
		IOFreeData(buf, maxBuf);
		args->scalarOutputCount = 0;
		return (IOReturn)vRes;
	}
	const uint8_t *secretPtr = resolvedPass;

	IOLockLock(gKdfLock);

	struct RwAksKdfParams kp;
	uint64_t genSnap = 0u;
	memset(&kp, 0, sizeof(kp));
	IOLockLock(gAKSLock);
	rw_aks_engine_load(&gKS, changed);
	int32_t prep = rw_aks_try_prepare(&gKS, &kp, &genSnap);
	IOLockUnlock(gAKSLock);

	IOReturn ret;
	if (prep == 1) {
		ret = kIOReturnSuccess;
	} else if (prep < 0) {
		ret = (IOReturn)prep;
	} else if (isAcm && !acmResolved) {
		ret = kIOReturnNotPermitted;
	} else if (rw_aks_is_empty_passcode_probe(prep, secretLen)) {
		ret = kIOReturnNotReadable;
	} else {
		uint8_t key[32];
		uint32_t kdfMs = 0u;
		int32_t krc = rw_aks_run_kdf(&gKS.ops, &kp, secretPtr, secretLen, key, &kdfMs);
		if (krc != RW_AKS_RET_SUCCESS) {
			ret = (IOReturn)krc;
		} else {
			IOLockLock(gAKSLock);
			ret = (IOReturn)rw_aks_try_commit(&gKS, key, genSnap, kdfMs, false, changed, first, NULL);
			IOLockUnlock(gAKSLock);
		}
		rw_aks_wipe(key, sizeof(key));
	}

	IOLockUnlock(gKdfLock);

	/*
	 * 23G90 keybagd / Settings Change & Remove Passcode flow:
	 *   aks_verify_password packs [slot0=passcode][slot1=16B acmRef]. On verified
	 *   success, attach the verified passphrase into the referenced ACM context with
	 *   ZERO AKS locks held (preserving acyclic lock order) so subsequent
	 *   ACMContextVerifyPolicy and aks_change_secret_opts(old=acmRef) succeed cleanly.
	 */
	if (ret == kIOReturnSuccess && prep == 0 &&
	    acmLen == RW_AKS_ACM_HANDLE_SIZE && secretLen > 0u) {
		(void)MiniAppleCredentialManagerAttachVerifiedPassphrase(
		    buf + acmOff, acmLen, secretPtr, secretLen);
	}

	rw_aks_wipe(resolvedPass, sizeof(resolvedPass));
	rw_aks_wipe(buf, maxBuf);
	IOFreeData(buf, maxBuf);
	rw_aks_wipe(&kp, sizeof(kp));
	args->scalarOutputCount = 0;
	return ret;
}

/*
 * Selector 15 (kAKSChangeSecretOpts):
 *   23G90 AppleKeyStore.framework::_aks_change_secret_with_kek & keybagd KBChangeSystemNonSeSecret:
 *     scalarInput[0]=handle (0=system bag), [1]=genOpt (4=two-phase, 0=single-phase),
 *     [2]=slot (uint8_t: 0x00 in KBChangeSystemNonSeSecret, 0xff in _aks_change_secret!),
 *     [3..4]=oldPtr/oldLen, [5..6]=newPtr/newLen,
 *     [7..10]=seKekPtr/seKekLen/wrappedKeyPtr/wrappedKeyLen (unused on Non-SE),
 *     [11]=params bitmask (bit 0 / 0x1 = oldSecret is 16B ACM handle / memento,
 *     bit 2 / 0x4 = newSecret is 16B ACM handle & 23G90 keybagd ACM flag,
 *     bit 3 / 0x8 = extraOut != NULL).
 *   CRITICAL 23G90 two-phase safety invariants:
 *     - NEVER read scalarInput[2] (slot) as params! Extract params strictly from
 *       scalarInput[11] when scalarInputCount >= 12 (0 otherwise).
 *     - NEVER hash a 16B ACM handle as a raw passcode: when newIsAcm && newLen > 0,
 *       fail closed with kIOReturnNotPermitted if ACM unwrap fails.
 *     - When genOpt != 0, Stage 1 ONLY stages candidate state in gKS.pending under a
 *       fresh monotonic tempHandle (>= 0x1000) WITHOUT persisting to disk or mutating
 *       live lock state. kAKSSaveBag(tempHandle) serializes gKS.pending.record;
 *       kAKSSetSystem(tempHandle) atomically persists & activates; kAKSUnloadBag(tempHandle)
 *       wipes & discards uncommitted staged state with zero risk of unintended lockout.
 */
IOReturn
AppleKeyStoreUserClient::handleChangeSecret(IOExternalMethodArguments *args, bool *changed, bool *first)
{
	uint8_t rawOld[RW_AKS_MAX_SECRET];
	uint8_t rawNew[RW_AKS_MAX_SECRET];
	uint8_t oldSecret[RW_AKS_MAX_SECRET];
	uint8_t newSecret[RW_AKS_MAX_SECRET];
	size_t rawOldLen = 0u, rawNewLen = 0u;
	size_t oldLen = 0u, newLen = 0u;

	if (args->scalarInputCount < 7u) {
		args->scalarOutputCount = 0;
		return kIOReturnBadArgument;
	}
	uint64_t reqHandle = args->scalarInput[0];
	uint64_t genOpt = args->scalarInput[1];
	uint64_t slot = args->scalarInput[2];
	uint64_t params = rw_aks_change_secret_extract_params(args->scalarInput, args->scalarInputCount);
	bool oldIsAcm = ((params & RW_AKS_CHANGE_PARAM_OLD_ACM) != 0u);
	bool newIsAcm = ((params & RW_AKS_CHANGE_PARAM_NEW_ACM) != 0u);
	bool acmOldResolved = false;

	if (genOpt != 0u && args->scalarOutputCount < 1u) {
		args->scalarOutputCount = 0;
		return kIOReturnBadArgument;
	}

	bool oldCopyOk = copyUserBytes(args->scalarInput[3], args->scalarInput[4], rawOld, sizeof(rawOld), &rawOldLen);
	if (!oldCopyOk) {
		rw_aks_wipe(rawOld, sizeof(rawOld));
		if (!oldIsAcm) {
			args->scalarOutputCount = 0;
			return kIOReturnBadArgument;
		}
		/* Unreadable/oversized old ACM handle stays unresolved; enforced if hadPasscode below */
		rawOldLen = 0u;
	}
	if (!copyUserBytes(args->scalarInput[5], args->scalarInput[6], rawNew, sizeof(rawNew), &rawNewLen)) {
		rw_aks_wipe(rawOld, sizeof(rawOld));
		rw_aks_wipe(rawNew, sizeof(rawNew));
		args->scalarOutputCount = 0;
		return newIsAcm ? kIOReturnNotPermitted : kIOReturnBadArgument;
	}

	/*
	 * Resolve ACM handles strictly BEFORE acquiring gKdfLock / gAKSLock to preserve the
	 * acyclic lock hierarchy (gACMLock is never taken under gKdfLock or gAKSLock).
	 */
	bool resolvedOldIsAcm = false;
	int32_t resRet = rw_aks_resolve_change_secrets(params, rawOld, rawOldLen, rawNew, rawNewLen,
	    xnuCopyAcmPassphrase, NULL, oldSecret, &oldLen, &resolvedOldIsAcm, &acmOldResolved,
	    newSecret, &newLen);
	rw_aks_wipe(rawOld, sizeof(rawOld));
	rw_aks_wipe(rawNew, sizeof(rawNew));
	if (resRet != RW_AKS_RET_SUCCESS) {
		rw_aks_wipe(oldSecret, sizeof(oldSecret));
		rw_aks_wipe(newSecret, sizeof(newSecret));
		args->scalarOutputCount = 0;
		return (IOReturn)resRet;
	}
	oldIsAcm = resolvedOldIsAcm;

	IOLockLock(gKdfLock);

	struct RwAksKdfParams oldKp, newKp;
	uint64_t genSnap = 0u;
	bool hadPasscode = false;
	bool damaged = false;
	bool cryptoGood = false;
	int32_t oldPrep = 1;

	memset(&oldKp, 0, sizeof(oldKp));
	memset(&newKp, 0, sizeof(newKp));

	IOLockLock(gAKSLock);
	rw_aks_engine_load(&gKS, changed);
	cryptoGood = gKS.cryptoGood;
	damaged = gKS.damaged;
	hadPasscode = (gKS.record.hasPasscode != 0u);
	if (cryptoGood && !damaged && hadPasscode) {
		oldPrep = rw_aks_try_prepare(&gKS, &oldKp, &genSnap);
	}
	IOLockUnlock(gAKSLock);

	IOReturn ret = kIOReturnSuccess;
	uint64_t newGen = 0u;
	uint32_t stagedHandle = 0u;
	uint8_t recoveredOldRoots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE];
	uint8_t newKey[32];
	uint32_t newKdfMs = 0u;
	memset(recoveredOldRoots, 0, sizeof(recoveredOldRoots));
	memset(newKey, 0, sizeof(newKey));

	if (!cryptoGood) {
		ret = kIOReturnUnsupported;
	} else if (damaged) {
		ret = kIOReturnNotPermitted;
	} else if (hadPasscode && oldIsAcm && !acmOldResolved) {
		ret = kIOReturnNotPermitted;
	} else if (hadPasscode && oldPrep < 0) {
		ret = (IOReturn)oldPrep;
	} else {
		/* Step 1: Verify old passcode & recover wrapped tier roots (KDF outside gAKSLock) */
		if (hadPasscode) {
			uint8_t oldKey[32];
			uint32_t oldMs = 0u;
			int32_t krc = rw_aks_run_kdf(&gKS.ops, &oldKp, oldSecret, oldLen, oldKey, &oldMs);
			if (krc != RW_AKS_RET_SUCCESS) {
				ret = (IOReturn)krc;
			} else {
				IOLockLock(gAKSLock);
				ret = (IOReturn)rw_aks_try_commit(&gKS, oldKey, genSnap, oldMs, false, NULL, NULL, recoveredOldRoots);
				IOLockUnlock(gAKSLock);
			}
			rw_aks_wipe(oldKey, sizeof(oldKey));
		}

		/* Step 2: Derive new passcode key (KDF outside gAKSLock) */
		if (ret == kIOReturnSuccess && newLen > 0u) {
			ret = (IOReturn)rw_aks_derive_new_secret_key(&gKS, newSecret, newLen, &newKp, newKey, &newKdfMs);
		}

		/* Step 3: Two-phase stage (genOpt != 0) or single-phase atomic commit (genOpt == 0) */
		if (ret == kIOReturnSuccess) {
			IOLockLock(gAKSLock);
			if (genOpt != 0u) {
				ret = (IOReturn)rw_aks_change_secret_stage(&gKS, hadPasscode, recoveredOldRoots,
				    newLen > 0u, &newKp, newKey, newKdfMs, NULL, 0u, &stagedHandle);
				if (ret == kIOReturnSuccess) {
					args->scalarOutput[0] = (uint64_t)stagedHandle;
					args->scalarOutputCount = 1;
				}
			} else {
				ret = (IOReturn)rw_aks_change_secret_commit(&gKS, hadPasscode, recoveredOldRoots,
				    newLen > 0u, &newKp, newKey, newKdfMs, NULL, 0u, changed, first);
				if (ret == kIOReturnSuccess) {
					newGen = gKS.record.generation;
					if (args->scalarOutputCount >= 1u) {
						args->scalarOutput[0] = reqHandle;
						args->scalarOutputCount = 1;
					}
				}
			}
			IOLockUnlock(gAKSLock);
		}
	}

	IOLockUnlock(gKdfLock);

	rw_aks_wipe(oldSecret, sizeof(oldSecret));
	rw_aks_wipe(newSecret, sizeof(newSecret));
	rw_aks_wipe(recoveredOldRoots, sizeof(recoveredOldRoots));
	rw_aks_wipe(newKey, sizeof(newKey));
	rw_aks_wipe(&oldKp, sizeof(oldKp));
	rw_aks_wipe(&newKp, sizeof(newKp));

	if (ret != kIOReturnSuccess) {
		args->scalarOutputCount = 0;
	} else if (genOpt != 0u) {
		IOLog("MiniAppleKeyStore: two-phase passcode %s staged (tempHandle=%u, slot=0x%llx, params=0x%llx, kdf=%ums)\n",
		    newLen == 0u ? (hadPasscode ? "remove" : "unchanged-none") : (hadPasscode ? "change" : "set"),
		    stagedHandle, (unsigned long long)slot, (unsigned long long)params, newKdfMs);
	} else {
		IOLog("MiniAppleKeyStore: passcode %s (gen=%llu, slot=0x%llx, params=0x%llx, kdf=%ums)\n",
		    newLen == 0u ? (hadPasscode ? "removed" : "unchanged-none") : (hadPasscode ? "changed" : "set"),
		    (unsigned long long)newGen, (unsigned long long)slot, (unsigned long long)params, newKdfMs);
	}
	return ret;
}

IOReturn
AppleKeyStoreUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
    __unused IOExternalMethodDispatch *dispatch, __unused OSObject *target, __unused void *reference)
{
	uint64_t *out = args->scalarOutput;
	bool changed = false, first = false;
	IOReturn ret = kIOReturnUnsupported;
	bool handled = true;
	bool expectedNoSep = false;

	if (gAKSLock == NULL || gKdfLock == NULL) {
		return kIOReturnNotReady;
	}

	/* KDF-bearing selectors manage their own lock-free KDF phase with gKdfLock -> gAKSLock */
	if (selector == kAKSUnlockDevice) {
		ret = handleUnlock(args, &changed, &first);
		IOLockLock(gAKSLock);
		if (ret == kIOReturnSuccess) {
			gKS.stats.callsOk++;
			gKS.stats.unlockOk++;
		} else {
			gKS.stats.callsErr++;
			gKS.stats.unlockFail++;
			gKS.stats.lastErrSel = selector;
			gKS.stats.lastErrRet = (uint32_t)ret;
		}
		IOLockUnlock(gAKSLock);
		aksAnnounce(changed, first);
		return ret;
	}
	if (selector == kAKSVerifyPassword) {
		ret = handleVerify(args, &changed, &first);
		IOLockLock(gAKSLock);
		if (ret == kIOReturnSuccess) {
			gKS.stats.callsOk++;
			gKS.stats.verifyOk++;
		} else {
			gKS.stats.callsErr++;
			gKS.stats.verifyFail++;
			gKS.stats.lastErrSel = selector;
			gKS.stats.lastErrRet = (uint32_t)ret;
		}
		IOLockUnlock(gAKSLock);
		aksAnnounce(changed, first);
		return ret;
	}
	if (selector == kAKSChangeSecretOpts) {
		ret = handleChangeSecret(args, &changed, &first);
		IOLockLock(gAKSLock);
		if (ret == kIOReturnSuccess) {
			gKS.stats.callsOk++;
			if (!gKS.pendingValid) {
				gKS.stats.changeOk++;
			}
		} else {
			gKS.stats.callsErr++;
			gKS.stats.lastErrSel = selector;
			gKS.stats.lastErrRet = (uint32_t)ret;
		}
		IOLockUnlock(gAKSLock);
		aksAnnounce(changed, first);
		return ret;
	}

	uint8_t der[256];
	IOLockLock(gAKSLock);
	rw_aks_engine_load(&gKS, &changed);

	switch (selector) {
	case kAKSOpenCheck:
	case kAKSAssertDrop:
	case kAKSLockBag:
	case kAKSSESupportInRM:
	case kAKSChangeSecretEpilogue:
	case kAKSPrewarm:
	case kAKSEnableCacheFlow:
		args->scalarOutputCount = 0;
		ret = kIOReturnSuccess;
		break;

	case kAKSUnlockBag:
		args->scalarOutputCount = 0;
		ret = (gKS.damaged || gKS.record.hasPasscode != 0u) ? kIOReturnNotPermitted : kIOReturnSuccess;
		break;

	case kAKSAssertHold:
	case kAKSAssertPromote:
	case kAKSAssertConsume:
		args->scalarOutputCount = 0;
		ret = (IOReturn)rw_aks_engine_assert_unlocked(&gKS);
		break;

	case kAKSLockDevice:
	case kAKSLockDeviceNow: {
		bool wasLocked = gKS.locked;
		rw_aks_engine_lock(&gKS, &changed);
		if (!wasLocked && gKS.locked) {
			char procname[32] = "?";
			proc_selfname(procname, sizeof(procname));
			IOLog("MiniAppleKeyStore: locked by %s[%d] (%s)\n",
			    procname, proc_selfpid(), selector == kAKSLockDeviceNow ? "now" : "lock");
		}
		args->scalarOutputCount = 0;
		ret = kIOReturnSuccess;
		break;
	}

	case kAKSGetLockState:
		if (args->scalarOutputCount < 1u) {
			ret = kIOReturnBadArgument;
			break;
		}
		out[0] = rw_aks_state_flags(gKS.record.hasPasscode != 0u, gKS.locked, gKS.unlockedOnce, gKS.damaged);
		args->scalarOutputCount = 1;
		ret = kIOReturnSuccess;
		break;

	case kAKSGetSystem:
		if (args->scalarOutputCount < 1u) {
			ret = kIOReturnBadArgument;
			break;
		}
		/* ALWAYS 0 so 23G90 keybagd KBSaveSystemBagHandle always takes the system-bag branch */
		out[0] = RW_AKS_SYSTEM_HANDLE;
		args->scalarOutputCount = 1;
		ret = kIOReturnSuccess;
		break;

	case kAKSSetSystem: {
		args->scalarOutputCount = 0;
		uint32_t matched = rw_aks_set_system_match_pending(&gKS, args->scalarInput, args->scalarInputCount);
		if (matched != 0u) {
			bool hadOld = false, hasNew = false;
			ret = (IOReturn)rw_aks_change_secret_activate(&gKS, matched, &changed, &first, &hadOld, &hasNew);
			if (ret == kIOReturnSuccess) {
				gKS.stats.changeOk++;
				IOLog("MiniAppleKeyStore: two-phase passcode %s committed (handle=%u, gen=%llu, kdf=%ums)\n",
				    hasNew ? (hadOld ? "changed" : "set") : (hadOld ? "removed" : "unchanged-none"),
				    matched, (unsigned long long)gKS.record.generation, gKS.lastKdfMs);
			} else {
				IOLog("MiniAppleKeyStore: two-phase passcode commit failed (handle=%u, ret=0x%x)\n",
				    matched, (unsigned int)ret);
			}
		} else {
			ret = kIOReturnSuccess;
		}
		break;
	}

	case kAKSUnloadBag:
		if (args->scalarInputCount >= 1u && rw_aks_change_secret_abort(&gKS, (uint32_t)args->scalarInput[0])) {
			gKS.stats.changeAbort++;
			IOLog("MiniAppleKeyStore: two-phase passcode aborted & wiped (tempHandle=%u)\n",
			    (uint32_t)args->scalarInput[0]);
		}
		args->scalarOutputCount = 0;
		ret = kIOReturnSuccess;
		break;

	case kAKSSaveBag: {
		if (args->scalarInputCount < 1u) {
			ret = kIOReturnBadArgument;
			break;
		}
		uint8_t blob[64];
		rw_aks_build_save_bag_blob(&gKS, (uint32_t)args->scalarInput[0], blob);
		args->scalarOutputCount = 0;
		ret = answer(args, blob, sizeof(blob));
		rw_aks_wipe(blob, sizeof(blob));
		break;
	}

	case kAKSLoadBag: {
		/* Accepts 23G90 KBSaveSystemBagHandle 4B "0dnh" probe or any serialized bag blob */
		if (args->structureInputDescriptor != NULL) {
			size_t dlen = (size_t)args->structureInputDescriptor->getLength();
			if (dlen == 0u || dlen > 65536u) {
				ret = kIOReturnBadArgument;
				break;
			}
		} else if (args->structureInput == NULL || args->structureInputSize == 0u) {
			ret = kIOReturnBadArgument;
			break;
		}
		if (args->scalarOutputCount >= 1u) {
			out[0] = (uint64_t)rw_aks_alloc_temp_handle(&gKS);
			args->scalarOutputCount = 1;
		}
		ret = kIOReturnSuccess;
		break;
	}

	case kAKSGeneration:
		if (args->scalarOutputCount >= 1u) {
			out[0] = gKS.record.generation;
			args->scalarOutputCount = 1;
		}
		ret = kIOReturnSuccess;
		break;

	case kAKSSESupportInRMIsSet:
		if (args->scalarOutputCount >= 1u) {
			out[0] = 0u; /* Forces 23G90 keybagd Non-SE path */
			args->scalarOutputCount = 1;
		}
		ret = kIOReturnSuccess;
		break;

	case kAKSGetDeviceState:
	case kAKSGetExtendedState:
	case kAKSGetInternalState: {
		uint32_t blk = rw_aks_seconds_blocked(xnuUptimeNs(NULL), gKS.blockedUntilUptimeNs);
		uint32_t flags = rw_aks_state_flags(gKS.record.hasPasscode != 0u, gKS.locked, gKS.unlockedOnce, gKS.damaged);
		uint32_t sls = rw_aks_lock_state(gKS.record.hasPasscode != 0u, gKS.locked, gKS.damaged);
		uint32_t failed = (gKS.record.hasPasscode != 0u && !gKS.damaged) ? gKS.record.failedAttempts : 0u;
		bool graceSet = (gKS.record.hasPasscode != 0u && !gKS.damaged && gKS.record.gracePeriod != 0u);
		size_t n = rw_aks_der_device_state(der, blk, flags, failed, sls, graceSet);
		args->scalarOutputCount = 0;
		ret = answer(args, der, n);
		break;
	}

	case kAKSOperation:
		/*
		 * 23G90 __aks_operation (ctkd TKSEPKey / aks_ref_key_* / aks_system_key_* / SIK):
		 * pure hardware SEP key channel — honestly return kIOReturnUnsupported without spoofing.
		 */
		args->scalarOutputCount = 0;
		ret = kIOReturnUnsupported;
		gKS.stats.nosepOp++;
		expectedNoSep = true;
		break;

	case kAKSRemotePeerGetState:
		/*
		 * 23G90 _aks_remote_peer_get_state (sharingd Apple Watch Auto Unlock):
		 * sharingd explicitly treats kIOReturnNotReady (0xe00002d8) as "no remote peer"
		 * with zero error spam and zero retries. Never fabricate a Watch peer key.
		 */
		args->scalarOutputCount = 0;
		ret = kIOReturnNotReady;
		gKS.stats.nosepPeer++;
		expectedNoSep = true;
		break;

	case kAKSBakGet:
		/*
		 * 23G90 AppleSEPKeyStore case 0x87 (entitlement "com.apple.keystore.bak"):
		 * _aks_bak_get_beacon_internal (scalarIn={1, flags}, 16 KiB OOL structOut -> 44B SEP beacon,
		 * called by SpringBoard/CoverSheet) & _aks_bak_get_swizzler_internal (scalarIn={2, arg0},
		 * 16 KiB OOL structOut -> 196B SEP swizzler). Pure hardware SEP cmd 0x56: validate ABI
		 * counts/sub-op and honestly return kIOReturnUnsupported without spoofing SEP keys.
		 */
		ret = (IOReturn)rw_aks_handle_bak_get(args->scalarInput, args->scalarInputCount,
		    args->scalarOutputCount);
		if (ret == kIOReturnUnsupported) {
			gKS.stats.nosepBak++;
			expectedNoSep = true;
		}
		args->scalarOutputCount = 0;
		args->structureOutputSize = 0;
		break;

	case kAKSMementoGetState: {
		/*
		 * 23G90 AppleSEPKeyStore case 0x8b (entitlement "com.apple.keystore.memento"):
		 * _aks_memento_get_state(handle, &state) invoked by keybagd after passcode change.
		 * Returns exact 23G90 4-key DER {"ses":0, "sfa":0, "mua":0, "ss":0} (no active memento).
		 */
		size_t mLen = 0u;
		ret = (IOReturn)rw_aks_handle_memento_get_state(args->scalarInputCount,
		    args->scalarOutputCount, der, sizeof(der), &mLen);
		args->scalarOutputCount = 0;
		if (ret == kIOReturnSuccess) {
			ret = answer(args, der, mLen);
		} else {
			args->structureOutputSize = 0;
		}
		break;
	}

	case kAKSSEGetPasscodeDerivation:
		/*
		 * 23G90 AppleSEPKeyStore case 0x9b ("com.apple.keystore.se.passcode_derivation"):
		 * _aks_se_get_passcode_derivation (SEP cmd 0x25, 3 scalars in, 128B SE blob out)
		 * invoked by keybagd after passcode set. Pure hardware SE channel on Non-SE device:
		 * validate 23G90 ABI and honestly return kIOReturnUnsupported without spoofing SE keys.
		 */
		ret = (IOReturn)rw_aks_handle_se_passcode_derivation(args->scalarInput,
		    args->scalarInputCount, args->scalarOutputCount);
		if (ret == kIOReturnUnsupported) {
			gKS.stats.nosepSe++;
			expectedNoSep = true;
		}
		args->scalarOutputCount = 0;
		args->structureOutputSize = 0;
		break;

	case kAKSGetConfiguration: {
		size_t n = rw_aks_der_configuration(der, gKS.damaged ? 0u : gKS.record.gracePeriod);
		args->scalarOutputCount = 0;
		ret = answer(args, der, n);
		break;
	}

	case kAKSSetConfiguration: {
		uint8_t cfgDer[256];
		size_t cfgLen = 0u;
		IOReturn r = kIOReturnBadArgument;
		if (args->structureInputDescriptor != NULL || (args->structureInput != NULL && args->structureInputSize > 0u)) {
			r = readStructInput(args, cfgDer, sizeof(cfgDer), &cfgLen);
		} else if (args->scalarInputCount >= 3u && args->scalarInput[1] != 0u && args->scalarInput[2] > 0u) {
			r = copyUserBytes(args->scalarInput[1], args->scalarInput[2], cfgDer, sizeof(cfgDer), &cfgLen)
			    ? kIOReturnSuccess : kIOReturnBadArgument;
		}
		args->scalarOutputCount = 0;
		if (r != kIOReturnSuccess) {
			ret = r;
			break;
		}
		uint32_t grace = 0u;
		if (!gKS.damaged && rw_aks_parse_grace_der(cfgDer, cfgLen, &grace) && gKS.record.gracePeriod != grace) {
			gKS.record.gracePeriod = grace;
			(void)rw_aks_persist_next(&gKS);
			IOLog("MiniAppleKeyStore: grace period updated to %u s\n", grace);
		}
		ret = kIOReturnSuccess;
		break;
	}

	case kAKSGetBagUUID:
		args->scalarOutputCount = 0;
		ret = answer(args, gKS.record.bagUUID, sizeof(gKS.record.bagUUID));
		break;

	case kAKSNotifyStateSet:
		gKS.notifyState = true;
		args->scalarOutputCount = 0;
		ret = kIOReturnSuccess;
		break;

	case kAKSNotifyStateIsSet:
		if (args->scalarOutputCount < 1u) {
			ret = kIOReturnBadArgument;
			break;
		}
		out[0] = gKS.notifyState ? 1u : 0u;
		args->scalarOutputCount = 1;
		ret = kIOReturnSuccess;
		break;

	case kAKSWrapKey: {
		uint8_t plain[RW_AKS_MAX_WRAP_KEY];
		uint8_t wrapped[RW_AKS_MAX_WRAP_KEY + RW_AKS_KW_OVERHEAD];
		size_t plainLen = 0u;
		if (args->scalarInputCount < 2u) {
			ret = kIOReturnBadArgument;
			break;
		}
		ret = readStructInput(args, plain, sizeof(plain), &plainLen);
		if (ret == kIOReturnSuccess) {
			ret = (IOReturn)rw_aks_bag_wrap(&gKS, (uint32_t)args->scalarInput[1], plain, plainLen, wrapped);
			if (ret == kIOReturnSuccess) {
				if (args->scalarOutputCount >= 1u) {
					/* Preserve Sapphire 0293: scalarOutput[0] = keyClass */
					out[0] = args->scalarInput[1];
					args->scalarOutputCount = 1;
				}
				ret = answer(args, wrapped, plainLen + RW_AKS_KW_OVERHEAD);
				if (ret == kIOReturnSuccess) {
					gKS.stats.wrapOk++;
				}
			}
		}
		rw_aks_wipe(plain, sizeof(plain));
		rw_aks_wipe(wrapped, sizeof(wrapped));
		break;
	}

	case kAKSUnwrapKey: {
		uint8_t wrapped[RW_AKS_MAX_WRAP_KEY + RW_AKS_KW_OVERHEAD];
		uint8_t plain[RW_AKS_MAX_WRAP_KEY];
		size_t wrappedLen = 0u;
		args->scalarOutputCount = 0;
		if (args->scalarInputCount < 2u) {
			ret = kIOReturnBadArgument;
			break;
		}
		ret = readStructInput(args, wrapped, sizeof(wrapped), &wrappedLen);
		if (ret == kIOReturnSuccess) {
			ret = (IOReturn)rw_aks_bag_unwrap(&gKS, (uint32_t)args->scalarInput[1], wrapped, wrappedLen, plain);
			if (ret == kIOReturnSuccess) {
				ret = answer(args, plain, wrappedLen - RW_AKS_KW_OVERHEAD);
			}
		}
		if (ret == kIOReturnSuccess) {
			gKS.stats.unwrapOk++;
		} else {
			gKS.stats.unwrapErr++;
		}
		rw_aks_wipe(wrapped, sizeof(wrapped));
		rw_aks_wipe(plain, sizeof(plain));
		break;
	}

	case kRWStatus:
		if (args->scalarOutputCount < 5u) {
			ret = kIOReturnBadArgument;
			break;
		}
		out[0] = gKS.record.hasPasscode;
		out[1] = rw_aks_lock_state(gKS.record.hasPasscode != 0u, gKS.locked, gKS.damaged);
		out[2] = gKS.record.failedAttempts;
		out[3] = rw_aks_seconds_blocked(xnuUptimeNs(NULL), gKS.blockedUntilUptimeNs);
		out[4] = gKS.record.generation;
		args->scalarOutputCount = 5;
		ret = kIOReturnSuccess;
		break;

	default:
		handled = false;
		gKS.stats.selUnsup++;
		gKS.stats.lastUnkSel = selector;
		break;
	}

	if (handled) {
		if (ret == kIOReturnSuccess) {
			gKS.stats.callsOk++;
		} else if (!expectedNoSep) {
			gKS.stats.callsErr++;
			gKS.stats.lastErrSel = selector;
			gKS.stats.lastErrRet = (uint32_t)ret;
		}
	}

	IOLockUnlock(gAKSLock);

	aksAnnounce(changed, first);
	if (handled) {
		return ret;
	}

	if (selector < 256u && !(gAKSLogged[selector / 64u] & (1ULL << (selector % 64u)))) {
		char procname[32] = "?";
		gAKSLogged[selector / 64u] |= 1ULL << (selector % 64u);
		proc_selfname(procname, sizeof(procname));
		IOLog("MiniAppleKeyStore: %s[%d] sel 0x%x unsup (sc=%u/%u st=%u/%u)\n",
		    procname, proc_selfpid(), selector, args->scalarInputCount, args->scalarOutputCount,
		    args->structureInputSize, args->structureOutputSize);
	}
	return kIOReturnUnsupported;
}

/* =========================================================================
 * Driver Entry Point (invoked by GenericARMPE)
 * ========================================================================= */

void
MiniAppleKeyStoreStart(void)
{
	IOService *resources = IOService::getResourceService();
	AppleKeyStore *store = OSTypeAlloc(AppleKeyStore);

	gKdfLock = IOLockAlloc();
	gAKSLock = IOLockAlloc();
	if (gKdfLock == NULL || gAKSLock == NULL || resources == NULL || store == NULL ||
	    !store->init() || !store->attach(resources)) {
		OSSafeReleaseNULL(store);
		IOLog("MiniAppleKeyStore: cannot create the service\n");
		return;
	}

	struct RwAksPlatformOps ops = {
		.ctx               = NULL,
		.readSlot          = xnuReadSlot,
		.writeSlot         = xnuWriteSlot,
		.randomBytes       = xnuRandomBytes,
		.uptimeNs          = xnuUptimeNs,
		.calendarSec       = xnuCalendarSec,
		.allocBuf          = xnuAllocBuf,
		.freeBuf           = xnuFreeBuf,
		.isStorageWritable = xnuIsStorageWritable,
	};
	rw_aks_engine_init(&gKS, &ops);

	uint32_t resetArg = 0u;
	if (PE_parse_boot_argn("passcode_reset", &resetArg, sizeof(resetArg)) && resetArg != 0u) {
		gKS.resetRequested = true;
		IOLog("MiniAppleKeyStore: passcode_reset=1 active (will clear both keybag slots on first load)\n");
	}
	uint32_t noLegacyArg = 0u;
	if (PE_parse_boot_argn("keystore_no_legacy_hkwr", &noLegacyArg, sizeof(noLegacyArg)) && noLegacyArg != 0u) {
		gKS.noLegacyHkwr = true;
	}
	uint32_t kdfKiB = 0u;
	if (PE_parse_boot_argn("keystore_kdf_kib", &kdfKiB, sizeof(kdfKiB)) &&
	    kdfKiB >= RW_AKS_ARGON2_MIN_KIB && kdfKiB <= RW_AKS_ARGON2_MAX_KIB) {
		gKS.cfgArgon2KiB = kdfKiB;
	}
	uint32_t kdfPasses = 0u;
	if (PE_parse_boot_argn("keystore_kdf_passes", &kdfPasses, sizeof(kdfPasses)) &&
	    kdfPasses >= 1u && kdfPasses <= RW_AKS_ARGON2_MAX_PASS) {
		gKS.cfgArgon2Passes = kdfPasses;
	}
	uint32_t pbkdf2Only = 0u;
	if (PE_parse_boot_argn("keystore_kdf_pbkdf2", &pbkdf2Only, sizeof(pbkdf2Only)) && pbkdf2Only != 0u) {
		gKS.preferPbkdf2 = true;
	}

	if (!store->start(resources)) {
		store->detach(resources);
		store->release();
		return;
	}
	gAKSService = store;
	IOLog("MiniAppleKeyStore: started (crypto_selftest=%s, kdf=%s %uKiB x%u, path=%s)\n",
	    gKS.cryptoGood ? "PASS" : "FAIL",
	    gKS.preferPbkdf2 ? "pbkdf2" : "argon2id",
	    gKS.cfgArgon2KiB, gKS.cfgArgon2Passes, RW_AKS_BAG_PATH);
	MiniAppleCredentialManagerStart();
	MiniAppleEffaceableStorageStart();
}
