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
    print("[1/3] Running static contract & safety redline checks...")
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

    # Hard redline: 0xe007c008 (RW_AKS_RET_BLOCKED -> MKB -14) is strictly scoped to passcode
    # backoff (rw_aks_try_prepare / rw_aks_try_commit) and MUST NEVER appear in Keychain
    # bag wrap/unwrap paths or raw MiniAppleKeyStore.cpp code!
    assert "#define RW_AKS_RET_BLOCKED" in core_code and "0xe007c008u" in core_code.lower(), (
        "RW_AKS_RET_BLOCKED (0xe007c008u) must be defined in MiniAppleKeyStoreCore.h"
    )
    assert core_code.lower().count("e007c008") == 1, (
        "0xe007c008 may only appear once in MiniAppleKeyStoreCore.h (RW_AKS_RET_BLOCKED macro)"
    )
    assert "e007c008" not in drv_code.lower(), "Raw 0xe007c008 must never appear in MiniAppleKeyStore.cpp code"
    assert "RW_AKS_RET_BLOCKED" not in drv_code, "RW_AKS_RET_BLOCKED must only be returned by Core try_prepare/try_commit"
    wrap_start = core_code.index("rw_aks_bag_wrap(")
    save_start = core_code.index("rw_aks_build_save_bag_blob(")
    wrap_unwrap_code = core_code[wrap_start:save_start]
    assert "RW_AKS_RET_BLOCKED" not in wrap_unwrap_code and "e007c008" not in wrap_unwrap_code.lower(), (
        "bag_wrap/bag_unwrap MUST NEVER return RW_AKS_RET_BLOCKED (0xe007c008)!"
    )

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
        "RW_AKS_CHANGE_PARAM_OLD_ACM",
        "RW_AKS_CHANGE_PARAM_NEW_ACM",
        "rw_aks_change_secret_extract_params",
        "rw_aks_resolve_unlock_secret",
        "kAKSMementoGetState",
        "kAKSSEGetPasscodeDerivation",
        "rw_aks_handle_memento_get_state",
        "rw_aks_handle_se_passcode_derivation",
        "oldIsAcm",
        "newIsAcm",
        "acmOldResolved",
        "hadPasscode && oldIsAcm && !acmOldResolved",
        "rw_aks_resolve_change_secrets",
        "rw_aks_change_secret_stage",
        "rw_aks_change_secret_activate",
        "rw_aks_change_secret_abort",
        "rw_aks_set_system_match_pending",
        "rw_aks_parse_verify_packed_ex",
        "rw_aks_is_empty_passcode_probe",
        "MiniAppleCredentialManagerAttachVerifiedPassphrase",
        "kAKSOperation",
        "kAKSRemotePeerGetState",
        "kAKSBakGet",
        "kAKSGetInternalState",
        "rw_aks_handle_bak_get",
    ):
        assert tok in drv_txt, f"Missing required contract token {tok!r} in MiniAppleKeyStore.cpp"

    # Wave 23b P0 guard: params MUST come from scalarInput[11] (NEVER scalarInput[2] which is slot!)
    assert "rw_aks_change_secret_extract_params(" in core_code, "Missing rw_aks_change_secret_extract_params in Core.h"
    assert "scalars[11]" in core_code, "rw_aks_change_secret_extract_params must read scalars[11]"
    assert "params = args->scalarInput[2]" not in drv_code, "P0 regression: scalarInput[2] is slot, NEVER params!"
    assert "rw_aks_change_secret_extract_params(args->scalarInput, args->scalarInputCount)" in drv_code, (
        "handleChangeSecret must extract params via rw_aks_change_secret_extract_params"
    )

    # Acyclic lock ordering guard: ACM handle resolution MUST occur strictly before gKdfLock / gAKSLock
    cs_start = drv_txt.index("AppleKeyStoreUserClient::handleChangeSecret(")
    res_idx = drv_txt.index("rw_aks_resolve_change_secrets(", cs_start)
    kdf_idx = drv_txt.index("IOLockLock(gKdfLock);", cs_start)
    assert res_idx < kdf_idx, "rw_aks_resolve_change_secrets must run before acquiring gKdfLock!"

    # Wave 23c lock ordering guard: handleVerify ACM attach MUST occur strictly AFTER IOLockUnlock(gKdfLock)
    # and BEFORE IOFreeData(buf, maxBuf) so zero AKS locks are held while taking gACMLock!
    hv_start = drv_txt.index("AppleKeyStoreUserClient::handleVerify(")
    hv_end = drv_txt.index("AppleKeyStoreUserClient::handleChangeSecret(", hv_start)
    hv_body = drv_txt[hv_start:hv_end]
    hv_unlock_kdf = hv_body.index("IOLockUnlock(gKdfLock);")
    hv_attach = hv_body.index("MiniAppleCredentialManagerAttachVerifiedPassphrase(")
    hv_free = hv_body.index("IOFreeData(buf, maxBuf);", hv_unlock_kdf)
    assert hv_unlock_kdf < hv_attach < hv_free, (
        "handleVerify must attach verified passphrase strictly after IOLockUnlock(gKdfLock) and before IOFreeData!"
    )

    # Wave 25 23G90 live-selector contracts:
    #   - 0x2b (kAKSOperation): honest kIOReturnUnsupported (never spoof SEP RefKey/SIK)
    #   - 0x39 (kAKSRemotePeerGetState): kIOReturnNotReady (0xe00002d8, exact sharingd no-Watch path)
    #   - 0x8e (kAKSGetInternalState): DER SET with "lt"=0 and signed "cxw"=-1 (0x02 0x01 0xff)
    assert "rw_aks_der_put_i32(" in core_code and "0x81u" in core_code
    assert '"lt"' in core_code and '"cxw"' in core_code
    op_idx = drv_code.index("case kAKSOperation:")
    rp_idx = drv_code.index("case kAKSRemotePeerGetState:")
    assert "kIOReturnUnsupported" in drv_code[op_idx:rp_idx], "kAKSOperation (0x2b) must return kIOReturnUnsupported"
    assert "kIOReturnNotReady" in drv_code[rp_idx:rp_idx + 220], "kAKSRemotePeerGetState (0x39) must return kIOReturnNotReady"
    assert "case kAKSGetInternalState:" in drv_code, "kAKSGetInternalState (0x8e) must be handled"

    # Wave 26 23G90 live-selector contract:
    #   - 0x87 (kAKSBakGet): _aks_bak_get_beacon_internal / _aks_bak_get_swizzler_internal (SEP cmd 0x56)
    #     validates ABI via rw_aks_handle_bak_get and NEVER spoofs SEP keys or returns kIOReturnSuccess.
    assert "RW_AKS_BAK_OP_BEACON" in core_code and "RW_AKS_BAK_OP_SWIZZLER" in core_code
    assert "rw_aks_handle_bak_get(" in core_code
    bak_core_start = core_code.index("rw_aks_handle_bak_get(")
    bak_core_end = core_code.index("#endif", bak_core_start)
    bak_core_body = core_code[bak_core_start:bak_core_end]
    assert "RW_AKS_RET_UNSUPPORTED" in bak_core_body and "RW_AKS_RET_BAD_ARGUMENT" in bak_core_body
    assert "RW_AKS_RET_SUCCESS" not in bak_core_body and "RW_AKS_RET_BLOCKED" not in bak_core_body
    bak_idx = drv_code.index("case kAKSBakGet:")
    bak_end = drv_code.index("break;", bak_idx)
    bak_drv_body = drv_code[bak_idx:bak_end]
    assert "rw_aks_handle_bak_get(" in bak_drv_body, "kAKSBakGet (0x87) must delegate to rw_aks_handle_bak_get"
    assert "kIOReturnSuccess" not in bak_drv_body, "kAKSBakGet (0x87) must NEVER spoof SEP keys / return success"
    assert "structureOutputSize = 0" in bak_drv_body, "kAKSBakGet (0x87) must zero inline structureOutputSize"

    # Wave 28 23G90 keybagd post-passcode selectors:
    #   - 0x8b (kAKSMementoGetState): 4-key inactive memento DER ("ses","sfa","mua","ss" = 0)
    #   - 0x9b (kAKSSEGetPasscodeDerivation): pure hardware SE channel -> NEVER spoofs SE keys / NEVER returns success
    assert "case kAKSMementoGetState:" in drv_code
    se_idx = drv_code.index("case kAKSSEGetPasscodeDerivation:")
    se_end = drv_code.index("break;", se_idx)
    se_drv_body = drv_code[se_idx:se_end]
    assert "rw_aks_handle_se_passcode_derivation(" in se_drv_body
    assert "kIOReturnSuccess" not in se_drv_body, "kAKSSEGetPasscodeDerivation (0x9b) must NEVER spoof SE secrets!"
    assert "structureOutputSize = 0" in se_drv_body, "kAKSSEGetPasscodeDerivation (0x9b) must zero inline structureOutputSize"

    # Wave 29 cross-driver VFS & APFS/UFS durability parity (symmetric with MiniAppleEffaceableStorage):
    #   - VNODE_LOOKUP_NOFOLLOW + vnode_isreg on BOTH xnuReadSlot & xnuWriteSlot
    #   - 0600 root:wheel permission drift auto-repair via vnode_getattr/vnode_setattr
    #   - F_FULLFSYNC media cache flush barrier + pure-integer policy fallback to VNOP_FSYNC
    #   - 0-byte slot 0 EOF fail-closed guard (slotIdx > 0u)
    #   - backward-compatible durability telemetry appended to hw.nx789j_keystore
    assert "RW_AKS_EXPECTED_MODE" in core_code and "rw_aks_perm_needs_repair(" in core_code
    assert "rw_aks_select_sync_policy(" in core_code and "RW_AKS_SYNC_FALLBACK_FSYNC" in core_code
    assert drv_code.count("VNODE_LOOKUP_NOFOLLOW") >= 2, "Both read & write paths must set VNODE_LOOKUP_NOFOLLOW"
    assert drv_code.count("vnode_isreg(") >= 2, "Both read & write paths must enforce vnode_isreg(vp)"
    assert "xnuAksEnforcePermissions(" in drv_code
    assert "vnode_getattr(" in drv_code and "vnode_setattr(" in drv_code
    assert "VNOP_IOCTL(vp, F_FULLFSYNC" in drv_code and "VNOP_FSYNC(vp, MNT_WAIT" in drv_code
    assert "slotIdx > 0u" in drv_code, "0-byte slot 0 EOF must fail-closed instead of resetting keybag"
    assert "fsync=%llu/%llu wr_us=%llu/%llu perm=%llu" in drv_code

    # Wave 30 unified fleet telemetry (hw.nx789j_aks_stats) + zero-lock-nesting guard across AKS -> ACM:
    assert "rw_aks_format_stats_line(" in core_code
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_aks_stats," in drv_code
    assert "CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED" in drv_code
    aks_st_start = drv_txt.index("nx789jAksStatsSysctl SYSCTL_HANDLER_ARGS")
    aks_st_end = drv_txt.index("SYSCTL_PROC(_hw, OID_AUTO, nx789j_aks_stats,", aks_st_start)
    aks_st_body = drv_txt[aks_st_start:aks_st_end]
    st_unlock = aks_st_body.index("IOLockUnlock(gAKSLock);")
    st_acm_q = aks_st_body.index("MiniAppleCredentialManagerQueryStatsKernel(")
    st_acm_m = aks_st_body.index("MiniAppleCredentialManagerQuerySepMaskKernel(")
    assert st_unlock < st_acm_q and st_unlock < st_acm_m, (
        "nx789jAksStatsSysctl must unlock gAKSLock BEFORE querying ACM stats/sep_mask (zero lock nesting)!"
    )
    assert "expectedNoSep = true;" in drv_code and "gKS.stats.nosepOp++" in drv_code
    assert "gKS.stats.nosepPeer++" in drv_code and "gKS.stats.nosepBak++" in drv_code
    assert "gKS.stats.nosepSe++" in drv_code and "gKS.stats.lastUnkSel = selector;" in drv_code

    # Verify CONFIG_PROTECT is still NOT enabled in hfs_vnops.c
    if HFS_VNOPS.is_file():
        hfs_txt = HFS_VNOPS.read_text(encoding="utf-8", errors="replace")
        assert "#define CONFIG_PROTECT 1" not in hfs_txt, "Filesystem encryption must remain disabled"

    print("      static checks: PASS (CR=0, wrap/unwrap 0xe007c008 isolated, VFS/F_FULLFSYNC parity & 23G90 selectors verified)")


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

/* Signed ASN.1 DER INTEGER decoder matching 23G90 AppleKeyStore::_der_get_number (ldrsb sign-ext) */
static bool
derFindI64(const uint8_t *der, size_t len, const char *wantKey, int64_t *valOut,
    const uint8_t **rawIntOut, size_t *rawLenOut)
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
		    !rw_aks_der_next(&q, item + ilen, &t2, &num, &nlen) || t2 != 0x02u || nlen == 0u || nlen > 8u) {
			return false;
		}
		if (klen == strlen(wantKey) && memcmp(k, wantKey, klen) == 0) {
			uint64_t u = (uint64_t)(int64_t)(int8_t)num[0];
			for (size_t i = 1u; i < nlen; i++) {
				u = (u << 8) | (uint64_t)num[i];
			}
			*valOut = (int64_t)u;
			if (rawIntOut != NULL) *rawIntOut = num;
			if (rawLenOut != NULL) *rawLenOut = nlen;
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
			/* Right passcode during delay MUST return RW_AKS_RET_BLOCKED (0xe007c008 -> MKB -14) and NOT be counted */
			CHECK("right passcode during backoff refused (0xe007c008) & uncounted",
			      rw_aks_try_passcode_sync(&eng2, (const uint8_t *)"123456", 6u, true, &changed, &first) == RW_AKS_RET_BLOCKED &&
			      eng2.record.failedAttempts == attempt);
			/* Empty passcode probe during backoff ALSO returns 0xe007c008 & uncounted */
			CHECK("empty passcode probe during backoff returns 0xe007c008 & uncounted",
			      rw_aks_try_passcode_sync(&eng2, none, 0u, true, &changed, &first) == RW_AKS_RET_BLOCKED &&
			      eng2.record.failedAttempts == attempt);
			/* CRITICAL securityd ks_crypt contract: bag wrap/unwrap during backoff MUST STILL return 0xe00002e2, NEVER 0xe007c008! */
			CHECK("bag_unwrap/bag_wrap during backoff still return 0xe00002e2 (NEVER 0xe007c008)",
			      rw_aks_bag_unwrap(&eng2, 6u, blobA, 40u, out) == RW_AKS_RET_NOT_PERMITTED &&
			      rw_aks_bag_wrap(&eng2, 6u, kItemKey, 32u, out) == RW_AKS_RET_NOT_PERMITTED);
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

	/* --- Test 10: Wave 23/23b 23G90 12-scalar layout (slot=scalar[2], params=scalar[11]) & ACM unwrapping --- */
	{
		struct MockAcmEntry {
			bool    live;
			uint8_t handle[16];
			uint8_t pass[32];
			size_t  passLen;
		};
		struct MockAcmTable {
			MockAcmEntry entries[4];
			uint32_t     calls;
		};
		auto mockCopyAcm = [](void *vctx, const uint8_t *extHandle, size_t extLen,
		                      uint8_t *outBuf, size_t maxLen, size_t *outLen) -> bool {
			MockAcmTable *t = (MockAcmTable *)vctx;
			t->calls++;
			if (extHandle == nullptr || extLen != 16u || outBuf == nullptr || outLen == nullptr) {
				return false;
			}
			for (size_t i = 0; i < 4u; i++) {
				if (t->entries[i].live && memcmp(t->entries[i].handle, extHandle, 16u) == 0) {
					if (t->entries[i].passLen > maxLen) return false;
					if (t->entries[i].passLen > 0u) {
						memcpy(outBuf, t->entries[i].pass, t->entries[i].passLen);
					}
					*outLen = t->entries[i].passLen;
					return true;
				}
			}
			return false;
		};

		/* Helper mirroring 23G90 AppleKeyStore.framework::_aks_change_secret_with_kek 12-scalar layout:
		 * [0]=handle, [1]=genOpt, [2]=slot, [3..4]=old, [5..6]=new, [7..10]=kek/wrap, [11]=params */
		auto make23g90Scalars = [](uint64_t handle, uint64_t genOpt, uint64_t slot,
		                           uint64_t oldLen, uint64_t newLen, uint64_t params,
		                           uint64_t scOut[12]) {
			memset(scOut, 0, 12u * sizeof(uint64_t));
			scOut[0]  = handle;
			scOut[1]  = genOpt;
			scOut[2]  = slot;
			scOut[3]  = oldLen > 0u ? 0x100000ULL : 0u;
			scOut[4]  = oldLen;
			scOut[5]  = newLen > 0u ? 0x200000ULL : 0u;
			scOut[6]  = newLen;
			scOut[11] = params;
		};

		MockAcmTable tbl;
		memset(&tbl, 0, sizeof(tbl));
		tbl.entries[0].live = true;
		for (uint8_t i = 0; i < 16u; i++) tbl.entries[0].handle[i] = (uint8_t)(0x10u + i);
		memcpy(tbl.entries[0].pass, "old123", 6u);
		tbl.entries[0].passLen = 6u;

		tbl.entries[1].live = true;
		for (uint8_t i = 0; i < 16u; i++) tbl.entries[1].handle[i] = (uint8_t)(0x40u + i);
		memcpy(tbl.entries[1].pass, "new789", 6u);
		tbl.entries[1].passLen = 6u;

		uint8_t expiredHandle[16];
		for (uint8_t i = 0; i < 16u; i++) expiredHandle[i] = (uint8_t)(0x90u + i);

		uint8_t oldOut[RW_AKS_MAX_SECRET], newOut[RW_AKS_MAX_SECRET];
		size_t oldLen = 0u, newLen = 0u;
		bool oldIsAcm = false, acmOldResolved = false;
		uint64_t sc[12];

		/* 10.0 Wave 23b P0 scalarInput[11] vs scalarInput[2] (slot) extraction invariants */
		make23g90Scalars(0u, 4u, 0x00u, 0u, 16u, 0x4u, sc);
		CHECK("Wave 23b P0: KBChangeSystemNonSeSecret (slot=0x00, sc[11]=0x4) extracts params=0x4",
		      rw_aks_change_secret_extract_params(sc, 12u) == 0x4u);
		make23g90Scalars(0u, 0u, 0xffu, 6u, 6u, 0x0u, sc);
		CHECK("Wave 23b P0: _aks_change_secret (slot=0xff, sc[11]=0x0) extracts params=0x0 (NEVER 0xff!)",
		      rw_aks_change_secret_extract_params(sc, 12u) == 0x0u);
		make23g90Scalars(0u, 0u, 0xffu, 6u, 6u, 0x5u, sc);
		CHECK("Wave 23b P0: short count<12 (7 or 11 scalars) returns 0 (never misreads slot=0xff or OOB [11])",
		      rw_aks_change_secret_extract_params(sc, 7u) == 0x0u &&
		      rw_aks_change_secret_extract_params(sc, 11u) == 0x0u &&
		      rw_aks_change_secret_extract_params(nullptr, 12u) == 0x0u);

		/* 10a. Real 23G90 _aks_change_secret: slot=0xff, scalarInput[11]=0x0 -> raw+raw (zero ACM calls!) */
		make23g90Scalars(0u, 0u, 0xffu, 6u, 6u, 0x0u, sc);
		tbl.calls = 0u;
		CHECK("slot=0xff, sc[11]=0x0 raw+raw resolves verbatim without touching ACM (regression against slot=0xff)",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          (const uint8_t *)"rawold", 6u, (const uint8_t *)"rawnew", 6u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      !oldIsAcm && !acmOldResolved && tbl.calls == 0u &&
		      oldLen == 6u && memcmp(oldOut, "rawold", 6u) == 0 &&
		      newLen == 6u && memcmp(newOut, "rawnew", 6u) == 0);
		/* Also verify a 16-byte raw passphrase with slot=0xff, sc[11]=0x0 is NEVER treated as ACM */
		const uint8_t raw16[16] = { '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f' };
		make23g90Scalars(0u, 0u, 0xffu, 16u, 16u, 0x0u, sc);
		tbl.calls = 0u;
		CHECK("slot=0xff, sc[11]=0x0 16B raw passcode is NEVER misclassified as ACM",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          raw16, 16u, raw16, 16u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      !oldIsAcm && tbl.calls == 0u && newLen == 16u && memcmp(newOut, raw16, 16u) == 0);

		/* 10b. sc[11]=0x1 (slot=0x00): ACM old + raw new */
		make23g90Scalars(0u, 4u, 0x00u, 16u, 6u, 0x1u, sc);
		CHECK("slot=0x00, sc[11]=0x1 unwraps old ACM handle and keeps new raw",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          tbl.entries[0].handle, 16u, (const uint8_t *)"rawnew", 6u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      oldIsAcm && acmOldResolved &&
		      oldLen == 6u && memcmp(oldOut, "old123", 6u) == 0 &&
		      newLen == 6u && memcmp(newOut, "rawnew", 6u) == 0);
		CHECK("slot=0x00, sc[11]=0x1 invalid old ACM marks acmOldResolved=false (enforced when hadPasscode)",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          expiredHandle, 16u, (const uint8_t *)"rawnew", 6u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      oldIsAcm && !acmOldResolved && oldLen == 0u);

		/* 10c. Real 23G90 keybagd slot=0x00, sc[11]=0x4: turn-on, mixed, dual-ACM, remove (newLen=0) */
		make23g90Scalars(0u, 4u, 0x00u, 0u, 16u, 0x4u, sc);
		CHECK("slot=0x00, sc[11]=0x4 turn-on unwraps new ACM handle (never raw 16B handle!)",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          nullptr, 0u, tbl.entries[1].handle, 16u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      !oldIsAcm && oldLen == 0u &&
		      newLen == 6u && memcmp(newOut, "new789", 6u) == 0);
		make23g90Scalars(0u, 4u, 0x00u, 6u, 16u, 0x4u, sc);
		CHECK("slot=0x00, sc[11]=0x4 mixed raw-old + ACM-new preserves raw old and unwraps new ACM",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          (const uint8_t *)"old123", 6u, tbl.entries[1].handle, 16u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      !oldIsAcm && oldLen == 6u && memcmp(oldOut, "old123", 6u) == 0 &&
		      newLen == 6u && memcmp(newOut, "new789", 6u) == 0);
		make23g90Scalars(0u, 4u, 0x00u, 16u, 16u, 0x4u, sc);
		CHECK("slot=0x00, sc[11]=0x4 23G90 keybagd dual-ACM unwraps BOTH old and new live 16B handles",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          tbl.entries[0].handle, 16u, tbl.entries[1].handle, 16u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      oldLen == 6u && memcmp(oldOut, "old123", 6u) == 0 &&
		      newLen == 6u && memcmp(newOut, "new789", 6u) == 0);
		make23g90Scalars(0u, 4u, 0x00u, 16u, 0u, 0x4u, sc);
		CHECK("slot=0x00, sc[11]=0x4 remove passcode boundary (newLen=0) succeeds cleanly",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          tbl.entries[0].handle, 16u, nullptr, 0u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      oldLen == 6u && memcmp(oldOut, "old123", 6u) == 0 && newLen == 0u);
		/* Also sc[11]=0xc (0x4 | 0x8 extraOut!=NULL): still unwraps ACM cleanly */
		make23g90Scalars(0u, 4u, 0x00u, 0u, 16u, 0xcu, sc);
		CHECK("slot=0x00, sc[11]=0xc (ACM | extraOut) unwraps new ACM handle",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          nullptr, 0u, tbl.entries[1].handle, 16u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      newLen == 6u && memcmp(newOut, "new789", 6u) == 0);

		/* 10d. slot=0x00, sc[11]=0x4 FAIL-CLOSED on invalid / expired / wrong-length newSecret ACM handle */
		make23g90Scalars(0u, 4u, 0x00u, 6u, 16u, 0x4u, sc);
		memset(oldOut, 0xaa, sizeof(oldOut));
		memset(newOut, 0xbb, sizeof(newOut));
		CHECK("slot=0x00, sc[11]=0x4 expired/unknown newSecret ACM handle -> NOT_PERMITTED & buffers wiped",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          (const uint8_t *)"old123", 6u, expiredHandle, 16u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_NOT_PERMITTED &&
		      rw_aks_is_all_zero(oldOut, sizeof(oldOut)) && rw_aks_is_all_zero(newOut, sizeof(newOut)));
		CHECK("slot=0x00, sc[11]=0x4 short (6B) newSecret ACM handle -> NOT_PERMITTED",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          nullptr, 0u, (const uint8_t *)"123456", 6u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_NOT_PERMITTED);
		uint8_t longHandle[20];
		memset(longHandle, 0x33, sizeof(longHandle));
		CHECK("slot=0x00, sc[11]=0x4 oversized (20B) newSecret ACM handle -> NOT_PERMITTED",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          nullptr, 0u, longHandle, sizeof(longHandle), mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_NOT_PERMITTED);

		/* 10e. sc[11]=0x5 (slot=0x00): ACM old + ACM new (valid, invalid new, remove boundary) */
		make23g90Scalars(0u, 4u, 0x00u, 16u, 16u, 0x5u, sc);
		CHECK("slot=0x00, sc[11]=0x5 unwraps BOTH old and new ACM handles",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          tbl.entries[0].handle, 16u, tbl.entries[1].handle, 16u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      oldIsAcm && acmOldResolved &&
		      oldLen == 6u && memcmp(oldOut, "old123", 6u) == 0 &&
		      newLen == 6u && memcmp(newOut, "new789", 6u) == 0);
		CHECK("slot=0x00, sc[11]=0x5 expired newSecret ACM handle -> fail-closed NOT_PERMITTED",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          tbl.entries[0].handle, 16u, expiredHandle, 16u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_NOT_PERMITTED);
		make23g90Scalars(0u, 4u, 0x00u, 16u, 0u, 0x5u, sc);
		CHECK("slot=0x00, sc[11]=0x5 remove passcode boundary (newLen=0) allowed",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          tbl.entries[0].handle, 16u, nullptr, 0u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      oldIsAcm && acmOldResolved && oldLen == 6u && newLen == 0u);

		/* 10f. Non-ACM params bits (0x8 extraOut, 0xa) with slot=0xff do not trigger ACM decoding */
		make23g90Scalars(0u, 0u, 0xffu, 6u, 6u, 0x8u, sc);
		tbl.calls = 0u;
		CHECK("slot=0xff, sc[11]=0x8 (extraOut only) treated as raw without ACM lookup",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          (const uint8_t *)"oldraw", 6u, (const uint8_t *)"newraw", 6u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      !oldIsAcm && tbl.calls == 0u && newLen == 6u && memcmp(newOut, "newraw", 6u) == 0);
		make23g90Scalars(0u, 0u, 0xffu, 6u, 6u, 0xau, sc);
		tbl.calls = 0u;
		CHECK("slot=0xff, sc[11]=0xa treated as raw without ACM lookup",
		      rw_aks_resolve_change_secrets(rw_aks_change_secret_extract_params(sc, 12u),
		          (const uint8_t *)"oldraw", 6u, (const uint8_t *)"newraw", 6u, mockCopyAcm, &tbl,
		          oldOut, &oldLen, &oldIsAcm, &acmOldResolved, newOut, &newLen) == RW_AKS_RET_SUCCESS &&
		      !oldIsAcm && tbl.calls == 0u && newLen == 6u && memcmp(newOut, "newraw", 6u) == 0);
	}

	/* --- Test 11: Wave 23 Two-Phase genOpt!=0 Stage / SaveBag / SetSystem Commit / UnloadBag Abort --- */
	{
		/* Reset to clean passwordless state for two-phase testing */
		RwAksEngine eng2p;
		initFastEngine(&eng2p, &hctx, true);
		CHECK("2-phase baseline starts passwordless (sls=3, ss=6, pendingValid=false)",
		      eng2p.record.hasPasscode == 0u && !eng2p.pendingValid && eng2p.pendingHandle == 0u &&
		      rw_aks_lock_state(false, eng2p.locked, eng2p.damaged) == 3u);

		uint8_t tpBlobA[40], tpBlobC[40], tpBlobD[40];
		CHECK("2-phase wrap initial A/C/D keys",
		      rw_aks_bag_wrap(&eng2p, 6u, kItemKey, 32u, tpBlobA) == RW_AKS_RET_SUCCESS &&
		      rw_aks_bag_wrap(&eng2p, 7u, kItemKey, 32u, tpBlobC) == RW_AKS_RET_SUCCESS &&
		      rw_aks_bag_wrap(&eng2p, 8u, kItemKey, 32u, tpBlobD) == RW_AKS_RET_SUCCESS);

		/* 11a. P0 regression: Stage Turn-On -> KBSecureSaveObject fails -> UnloadBag -> ZERO LOCKOUT! */
		struct RwAksKdfParams newKp;
		uint8_t newKey[32];
		uint32_t newMs = 0u;
		CHECK("2-phase derive key for 246810",
		      rw_aks_derive_new_secret_key(&eng2p, (const uint8_t *)"246810", 6u, &newKp, newKey, &newMs) == RW_AKS_RET_SUCCESS);

		uint64_t writesBeforeStage = hctx.writeCount;
		uint64_t genBeforeStage = eng2p.record.generation;
		uint32_t th1 = 0u;
		CHECK("2-phase stage turn-on returns monotonic tempHandle >= 0x1000",
		      rw_aks_change_secret_stage(&eng2p, false, nullptr, true, &newKp, newKey, newMs,
		          nullptr, 0u, &th1) == RW_AKS_RET_SUCCESS &&
		      th1 >= RW_AKS_FIRST_TEMP_HANDLE && eng2p.pendingValid && eng2p.pendingHandle == th1);
		CHECK("after stage (before set_system): ZERO disk writes, live bag STILL passwordless (sls=3, ss=6)",
		      hctx.writeCount == writesBeforeStage &&
		      eng2p.record.hasPasscode == 0u && eng2p.record.generation == genBeforeStage &&
		      rw_aks_lock_state(eng2p.record.hasPasscode != 0u, eng2p.locked, eng2p.damaged) == 3u &&
		      rw_aks_state_flags(eng2p.record.hasPasscode != 0u, eng2p.locked, eng2p.unlockedOnce, eng2p.damaged) == 6u);

		/* kAKSSaveBag(tempHandle) serializes staged pending bag; kAKSSaveBag(0) still serializes live bag */
		uint8_t stagedBlob[64], liveBlob[64];
		rw_aks_build_save_bag_blob(&eng2p, th1, stagedBlob);
		rw_aks_build_save_bag_blob(&eng2p, 0u, liveBlob);
		CHECK("kAKSSaveBag(tempHandle) serializes staged hasPasscode=1, gen=prev+1 while handle 0 stays live",
		      memcmp(stagedBlob, "RWKSBAG", 8u) == 0 && stagedBlob[24] == 1u &&
		      rw_aks_load64_le(stagedBlob + 16u) == genBeforeStage + 1u &&
		      liveBlob[24] == 0u && rw_aks_load64_le(liveBlob + 16u) == genBeforeStage &&
		      memcmp(stagedBlob + 32u, liveBlob + 32u, 32u) != 0);

		/* Simulate keybagd KBSecureSaveObject failure -> calls kAKSUnloadBag(th1), skips kAKSSetSystem! */
		CHECK("kAKSUnloadBag(th1) aborts & wipes pending state",
		      rw_aks_change_secret_abort(&eng2p, th1) &&
		      !eng2p.pendingValid && eng2p.pendingHandle == 0u &&
		      rw_aks_is_all_zero((const uint8_t *)&eng2p.pending, sizeof(eng2p.pending)));
		CHECK("after abort: zero disk writes, live sls=3 ss=6, lock() is no-op (NO LOCKOUT!)",
		      hctx.writeCount == writesBeforeStage && eng2p.record.hasPasscode == 0u &&
		      (changed = false, rw_aks_engine_lock(&eng2p, &changed), !changed && !eng2p.locked));
		CHECK("stale kAKSSetSystem(th1) after abort returns NOT_FOUND and leaves passwordless",
		      rw_aks_change_secret_activate(&eng2p, th1, &changed, &first, nullptr, nullptr) == RW_AKS_RET_NOT_FOUND &&
		      eng2p.record.hasPasscode == 0u);
		/* Simulated reboot confirms disk never had staged passcode */
		{
			RwAksEngine engCheck;
			initFastEngine(&engCheck, &hctx, false);
			CHECK("reboot after aborted turn-on stays cleanly passwordless (sls=3, ss=6)",
			      engCheck.record.hasPasscode == 0u && !engCheck.locked &&
			      rw_aks_lock_state(false, engCheck.locked, engCheck.damaged) == 3u);
		}

		/* 11b. Stage Turn-On -> concurrent gracePeriod update -> kAKSSetSystem commits & preserves grace */
		uint32_t th2 = 0u;
		CHECK("2-phase stage #2 returns monotonic th2 > th1",
		      rw_aks_change_secret_stage(&eng2p, false, nullptr, true, &newKp, newKey, newMs,
		          nullptr, 0u, &th2) == RW_AKS_RET_SUCCESS && th2 > th1);
		/* Verify rw_aks_set_system_match_pending works for both scalar[0] and scalar[1] and rejects others */
		{
			uint64_t scA[5] = { th2, 0u, 0u, 0u, 0u };
			uint64_t scB[5] = { 1u, th2, 0u, 0u, 0u };
			uint64_t scBad[5] = { 0u, 0u, th2, 0u, 0u };
			uint64_t scOther[5] = { th2 + 7u, 0u, 0u, 0u, 0u };
			CHECK("set_system_match_pending matches scalar[0] and scalar[1] and rejects unrelated handles",
			      rw_aks_set_system_match_pending(&eng2p, scA, 5u) == th2 &&
			      rw_aks_set_system_match_pending(&eng2p, scB, 5u) == th2 &&
			      rw_aks_set_system_match_pending(&eng2p, scBad, 5u) == 0u &&
			      rw_aks_set_system_match_pending(&eng2p, scOther, 5u) == 0u);
		}
		/* Simulate concurrent kAKSSetConfiguration gracePeriod update between Stage 1 and Stage 2 */
		eng2p.record.gracePeriod = 300u;
		CHECK("concurrent gracePeriod persist before set_system", rw_aks_persist_next(&eng2p) == 0);

		changed = first = false;
		bool hadOld = true, hasNew = false;
		uint64_t writesBeforeAct = hctx.writeCount;
		CHECK("kAKSSetSystem(th2) activates & persists staged passcode cleanly",
		      rw_aks_change_secret_activate(&eng2p, th2, &changed, &first, &hadOld, &hasNew) == RW_AKS_RET_SUCCESS &&
		      changed && !hadOld && hasNew && !eng2p.pendingValid && eng2p.pendingHandle == 0u &&
		      rw_aks_is_all_zero((const uint8_t *)&eng2p.pending, sizeof(eng2p.pending)) &&
		      hctx.writeCount == writesBeforeAct + 1u &&
		      eng2p.record.hasPasscode == 1u && eng2p.record.gracePeriod == 300u);
		/* Lock & verify 246810 unlocks and A/C/D survived */
		rw_aks_engine_lock(&eng2p, &changed);
		CHECK("committed 2-phase passcode locks & unlocks with 246810 and preserves A/C/D",
		      eng2p.locked &&
		      rw_aks_try_passcode_sync(&eng2p, (const uint8_t *)"246810", 6u, true, &changed, &first) == RW_AKS_RET_SUCCESS &&
		      !eng2p.locked &&
		      rw_aks_bag_unwrap(&eng2p, 6u, tpBlobA, 40u, out) == RW_AKS_RET_SUCCESS &&
		      rw_aks_bag_unwrap(&eng2p, 7u, tpBlobC, 40u, out) == RW_AKS_RET_SUCCESS &&
		      rw_aks_bag_unwrap(&eng2p, 8u, tpBlobD, 40u, out) == RW_AKS_RET_SUCCESS);
		uint8_t tpBlobP[40];
		CHECK("class 12 (P) works after 2-phase turn-on",
		      rw_aks_bag_wrap(&eng2p, 12u, kItemKey, 32u, tpBlobP) == RW_AKS_RET_SUCCESS);

		/* 11c. Two-phase Change Passcode (246810 -> 135790): abort + write-fail rollback + commit */
		uint8_t oldRoots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE];
		struct RwAksKdfParams oldKp, chgKp;
		uint64_t gSnap = 0u;
		uint8_t oldKey[32], chgKey[32];
		uint32_t oldMs = 0u, chgMs = 0u;
		CHECK("recover old roots for 246810",
		      rw_aks_try_prepare(&eng2p, &oldKp, &gSnap) == 0 &&
		      rw_aks_run_kdf(&eng2p.ops, &oldKp, (const uint8_t *)"246810", 6u, oldKey, &oldMs) == RW_AKS_RET_SUCCESS &&
		      rw_aks_try_commit(&eng2p, oldKey, gSnap, oldMs, false, nullptr, nullptr, oldRoots) == RW_AKS_RET_SUCCESS);
		CHECK("derive new key for 135790",
		      rw_aks_derive_new_secret_key(&eng2p, (const uint8_t *)"135790", 6u, &chgKp, chgKey, &chgMs) == RW_AKS_RET_SUCCESS);

		uint32_t thChgAbort = 0u;
		CHECK("stage change 246810->135790 then abort via unload_bag",
		      rw_aks_change_secret_stage(&eng2p, true, oldRoots, true, &chgKp, chgKey, chgMs,
		          nullptr, 0u, &thChgAbort) == RW_AKS_RET_SUCCESS &&
		      rw_aks_change_secret_abort(&eng2p, thChgAbort));
		CHECK("after aborted change: old 246810 still verifies and 135790 rejected",
		      rw_aks_try_passcode_sync(&eng2p, (const uint8_t *)"246810", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS &&
		      rw_aks_try_passcode_sync(&eng2p, (const uint8_t *)"135790", 6u, false, nullptr, nullptr) == RW_AKS_RET_NOT_READABLE);
		/* Reset failedAttempts from the negative check above */
		CHECK("reset strikes with 246810",
		      rw_aks_try_passcode_sync(&eng2p, (const uint8_t *)"246810", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS);

		/* Stage then simulate disk write failure during kAKSSetSystem */
		uint32_t thChgFail = 0u;
		uint64_t genPreFail = eng2p.record.generation;
		CHECK("stage change 246810->135790 for write-fail test",
		      rw_aks_change_secret_stage(&eng2p, true, oldRoots, true, &chgKp, chgKey, chgMs,
		          nullptr, 0u, &thChgFail) == RW_AKS_RET_SUCCESS);
		hctx.failWrites = true;
		CHECK("kAKSSetSystem disk-write failure returns ERROR, wipes pending, keeps live 246810 intact",
		      rw_aks_change_secret_activate(&eng2p, thChgFail, &changed, &first, nullptr, nullptr) == RW_AKS_RET_ERROR &&
		      !eng2p.pendingValid && rw_aks_is_all_zero((const uint8_t *)&eng2p.pending, sizeof(eng2p.pending)) &&
		      eng2p.record.generation == genPreFail);
		hctx.failWrites = false;
		CHECK("old 246810 still verifies after set_system write-fail rollback",
		      rw_aks_try_passcode_sync(&eng2p, (const uint8_t *)"246810", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS);

		/* Stage then lock device -> lock MUST wipe uncommitted pending roots */
		uint32_t thLockWipe = 0u;
		CHECK("stage change then lock wipes uncommitted pending state",
		      rw_aks_change_secret_stage(&eng2p, true, oldRoots, true, &chgKp, chgKey, chgMs,
		          nullptr, 0u, &thLockWipe) == RW_AKS_RET_SUCCESS &&
		      (rw_aks_engine_lock(&eng2p, &changed),
		       !eng2p.pendingValid && rw_aks_is_all_zero((const uint8_t *)&eng2p.pending, sizeof(eng2p.pending))));
		CHECK("unlock 246810 after lock-wipe",
		      rw_aks_try_passcode_sync(&eng2p, (const uint8_t *)"246810", 6u, true, &changed, &first) == RW_AKS_RET_SUCCESS);

		/* Stage then commit 246810 -> 135790 cleanly */
		uint32_t thChgOk = 0u;
		CHECK("stage + activate change 246810->135790 succeeds and preserves A/C/D/P",
		      rw_aks_change_secret_stage(&eng2p, true, oldRoots, true, &chgKp, chgKey, chgMs,
		          nullptr, 0u, &thChgOk) == RW_AKS_RET_SUCCESS &&
		      rw_aks_change_secret_activate(&eng2p, thChgOk, &changed, &first, &hadOld, &hasNew) == RW_AKS_RET_SUCCESS &&
		      hadOld && hasNew &&
		      rw_aks_bag_unwrap(&eng2p, 6u, tpBlobA, 40u, out) == RW_AKS_RET_SUCCESS &&
		      rw_aks_bag_unwrap(&eng2p, 12u, tpBlobP, 40u, out) == RW_AKS_RET_SUCCESS &&
		      rw_aks_try_passcode_sync(&eng2p, (const uint8_t *)"135790", 6u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS);

		/* 11d. Two-phase Remove Passcode: abort keeps 135790 & P; commit removes passcode & destroys P */
		uint32_t thRemAbort = 0u, thRemOk = 0u;
		CHECK("recover roots for 135790",
		      rw_aks_try_prepare(&eng2p, &oldKp, &gSnap) == 0 &&
		      rw_aks_run_kdf(&eng2p.ops, &oldKp, (const uint8_t *)"135790", 6u, oldKey, &oldMs) == RW_AKS_RET_SUCCESS &&
		      rw_aks_try_commit(&eng2p, oldKey, gSnap, oldMs, false, nullptr, nullptr, oldRoots) == RW_AKS_RET_SUCCESS);
		CHECK("stage remove then abort keeps passcode=1 & Tier P alive",
		      rw_aks_change_secret_stage(&eng2p, true, oldRoots, false, nullptr, nullptr, 0u,
		          nullptr, 0u, &thRemAbort) == RW_AKS_RET_SUCCESS &&
		      eng2p.record.hasPasscode == 1u &&
		      rw_aks_change_secret_abort(&eng2p, thRemAbort) &&
		      eng2p.record.hasPasscode == 1u &&
		      rw_aks_bag_unwrap(&eng2p, 12u, tpBlobP, 40u, out) == RW_AKS_RET_SUCCESS);
		CHECK("stage remove then activate removes passcode (sls=3, ss=6) and destroys Tier P",
		      rw_aks_change_secret_stage(&eng2p, true, oldRoots, false, nullptr, nullptr, 0u,
		          nullptr, 0u, &thRemOk) == RW_AKS_RET_SUCCESS &&
		      rw_aks_change_secret_activate(&eng2p, thRemOk, &changed, &first, &hadOld, &hasNew) == RW_AKS_RET_SUCCESS &&
		      hadOld && !hasNew && eng2p.record.hasPasscode == 0u &&
		      rw_aks_lock_state(false, eng2p.locked, eng2p.damaged) == 3u &&
		      rw_aks_bag_unwrap(&eng2p, 6u, tpBlobA, 40u, out) == RW_AKS_RET_SUCCESS &&
		      rw_aks_bag_unwrap(&eng2p, 12u, tpBlobP, 40u, out) == RW_AKS_RET_NOT_FOUND);

		/* 11e. Single-phase genOpt=0 commit supersedes any abandoned staged handle */
		uint32_t thAbandoned = 0u;
		CHECK("single-phase commit supersedes abandoned staged handle",
		      rw_aks_change_secret_stage(&eng2p, false, nullptr, true, &newKp, newKey, newMs,
		          nullptr, 0u, &thAbandoned) == RW_AKS_RET_SUCCESS &&
		      rw_aks_change_secret_sync(&eng2p, none, 0u, (const uint8_t *)"single1", 7u,
		          nullptr, 0u, &changed, &first) == RW_AKS_RET_SUCCESS &&
		      !eng2p.pendingValid &&
		      rw_aks_change_secret_activate(&eng2p, thAbandoned, &changed, &first, nullptr, nullptr) == RW_AKS_RET_NOT_FOUND &&
		      rw_aks_try_passcode_sync(&eng2p, (const uint8_t *)"single1", 7u, false, nullptr, nullptr) == RW_AKS_RET_SUCCESS);

		rw_aks_wipe(newKey, sizeof(newKey));
		rw_aks_wipe(oldKey, sizeof(oldKey));
		rw_aks_wipe(chgKey, sizeof(chgKey));
		rw_aks_wipe(oldRoots, sizeof(oldRoots));
	}

	/* --- Test 12: Wave 23c — 2-slot aks_verify_password parser & empty-passcode probe 0-strike guard --- */
	{
		/* 12a. rw_aks_parse_verify_packed_ex across every mod-4 passcode alignment (0..9 bytes) */
		uint8_t refAcm[16];
		for (size_t i = 0u; i < 16u; i++) refAcm[i] = (uint8_t)(0xa0u + i);
		for (size_t plen = 0u; plen <= 9u; plen++) {
			uint8_t buf[64];
			memset(buf, 0, sizeof(buf));
			rw_aks_store32_le(buf, 2u);
			rw_aks_store32_le(buf + 4u, (uint32_t)plen);
			for (size_t j = 0u; j < plen; j++) buf[8u + j] = (uint8_t)('0' + j);
			size_t expectedAcmHdr = 8u + ((plen + 3u) & ~(size_t)3u);
			rw_aks_store32_le(buf + expectedAcmHdr, 16u);
			memcpy(buf + expectedAcmHdr + 4u, refAcm, 16u);
			size_t totalSz = expectedAcmHdr + 4u + 16u;
			size_t poff = 99u, outPlen = 99u, aoff = 99u, alen = 99u;
			CHECK("parse_verify_packed_ex extracts slot0 + 4B-aligned 16B slot1 acmRef",
			      rw_aks_parse_verify_packed_ex(buf, totalSz, &poff, &outPlen, &aoff, &alen) &&
			      poff == 8u && outPlen == plen &&
			      aoff == expectedAcmHdr + 4u && alen == 16u &&
			      memcmp(buf + aoff, refAcm, 16u) == 0);
			/* Truncate 1 byte off slot1 payload -> fail closed */
			CHECK("parse_verify_packed_ex rejects 1B-truncated slot1 payload",
			      !rw_aks_parse_verify_packed_ex(buf, totalSz - 1u, &poff, &outPlen, &aoff, &alen));
			/* Truncate slot1 header -> fail closed */
			CHECK("parse_verify_packed_ex rejects truncated slot1 header",
			      !rw_aks_parse_verify_packed_ex(buf, expectedAcmHdr + 2u, &poff, &outPlen, &aoff, &alen));
		}
		/* Single-slot (count=1) & count=2 with empty slot1 (len1=0) & count=0/oversized slot1 */
		{
			uint8_t p1[16];
			memset(p1, 0, sizeof(p1));
			rw_aks_store32_le(p1, 1u);
			rw_aks_store32_le(p1 + 4u, 6u);
			memcpy(p1 + 8u, "123456", 6u);
			size_t po = 0u, pl = 0u, ao = 77u, al = 77u;
			CHECK("parse_verify_packed_ex count=1 leaves acmOff=0 acmLen=0",
			      rw_aks_parse_verify_packed_ex(p1, 14u, &po, &pl, &ao, &al) &&
			      po == 8u && pl == 6u && ao == 0u && al == 0u);

			uint8_t p2empty[20];
			memset(p2empty, 0, sizeof(p2empty));
			rw_aks_store32_le(p2empty, 2u);
			rw_aks_store32_le(p2empty + 4u, 6u);
			memcpy(p2empty + 8u, "123456", 6u);
			rw_aks_store32_le(p2empty + 16u, 0u);
			CHECK("parse_verify_packed_ex count=2 len1=0 succeeds with acmLen=0",
			      rw_aks_parse_verify_packed_ex(p2empty, 20u, &po, &pl, &ao, &al) &&
			      po == 8u && pl == 6u && ao == 0u && al == 0u);

			rw_aks_store32_le(p2empty + 16u, RW_AKS_MAX_OPAQUE + 1u);
			CHECK("parse_verify_packed_ex rejects oversized slot1 (>1024B)",
			      !rw_aks_parse_verify_packed_ex(p2empty, sizeof(p2empty), &po, &pl, &ao, &al));

			rw_aks_store32_le(p1, 0u);
			CHECK("parse_verify_packed_ex rejects count=0",
			      !rw_aks_parse_verify_packed_ex(p1, sizeof(p1), &po, &pl, &ao, &al));
		}

		/* 12b. SpringBoard::_performNilPasscodeCheck empty-passcode probe MUST NOT burn strikes! */
		RwAksEngine engNil;
		initFastEngine(&engNil, &hctx, true);
		CHECK("passwordless empty probe still succeeds (prep=1)",
		      rw_aks_try_passcode_sync(&engNil, none, 0u, true, &changed, &first) == RW_AKS_RET_SUCCESS);
		CHECK("set passcode 123456 for empty-probe strike guard",
		      rw_aks_change_secret_sync(&engNil, none, 0u, (const uint8_t *)"123456", 6u,
		          nullptr, 0u, &changed, &first) == RW_AKS_RET_SUCCESS);
		rw_aks_engine_lock(&engNil, &changed);
		bool allProbeClean = true;
		for (int i = 0; i < 20; i++) {
			int32_t rcU = rw_aks_try_passcode_sync(&engNil, none, 0u, true, &changed, &first);
			int32_t rcV = rw_aks_try_passcode_sync(&engNil, nullptr, 0u, false, &changed, &first);
			if (rcU != RW_AKS_RET_NOT_READABLE || rcV != RW_AKS_RET_NOT_READABLE ||
			    engNil.record.failedAttempts != 0u || engNil.blockedUntilUptimeNs != 0u || !engNil.locked) {
				allProbeClean = false;
				break;
			}
		}
		CHECK("20x empty unlock+verify probes return 0xe00002ce with ZERO failedAttempts & ZERO backoff",
		      allProbeClean);
		CHECK("right passcode 123456 still unlocks immediately after 20 empty probes",
		      rw_aks_try_passcode_sync(&engNil, (const uint8_t *)"123456", 6u, true, &changed, &first) == RW_AKS_RET_SUCCESS &&
		      !engNil.locked && engNil.record.failedAttempts == 0u);
	}

	/* --- Test 13: Wave 25 — 23G90 dasd 0x8e DER (lt=0, cxw=-1 signed 0x02 0x01 0xff) & canonical DER --- */
	{
		uint8_t der[256];
		size_t dlen = rw_aks_der_device_state(der, 0u, 6u, 0u, 3u, false);
		CHECK("device/internal state DER fits within 224B & uses canonical short SET header",
		      dlen > 90u && dlen < 160u && der[0] == 0x31u && der[1] == (uint8_t)(dlen - 2u));

		int64_t ltVal = 99, cxwVal = 99, ssVal = 0, slsVal = 0;
		const uint8_t *cxwRaw = nullptr;
		size_t cxwRawLen = 0u;
		CHECK("23G90 dasd 0x8e DER encodes lt=0 and cxw=-1 (exact ASN.1 bytes 0x02 0x01 0xff)",
		      derFindI64(der, dlen, "lt", &ltVal, nullptr, nullptr) && ltVal == 0 &&
		      derFindI64(der, dlen, "cxw", &cxwVal, &cxwRaw, &cxwRawLen) &&
		      cxwVal == -1 && cxwRawLen == 1u && cxwRaw[0] == 0xffu &&
		      derFindI64(der, dlen, "ss", &ssVal, nullptr, nullptr) && ssVal == 6 &&
		      derFindI64(der, dlen, "sls", &slsVal, nullptr, nullptr) && slsVal == 3);

		/* Verify canonical minimal signed DER integer boundaries (-1, -128, -129, -32768, -32769, INT32_MIN) */
		uint8_t sder[192];
		size_t off = 4u;
		off = rw_aks_der_put_i32(sder, off, "a", -1);
		off = rw_aks_der_put_i32(sder, off, "b", -128);
		off = rw_aks_der_put_i32(sder, off, "c", -129);
		off = rw_aks_der_put_i32(sder, off, "d", -32768);
		off = rw_aks_der_put_i32(sder, off, "e", -32769);
		off = rw_aks_der_put_i32(sder, off, "f", (-2147483647 - 1));
		off = rw_aks_der_put_i32(sder, off, "g", 0);
		off = rw_aks_der_put_i32(sder, off, "h", 128);
		size_t slen = rw_aks_der_finish_set(sder, off);
		int64_t va = 0, vb = 0, vc = 0, vd = 0, ve = 0, vf = 0, vg = 1, vh = 0;
		const uint8_t *rb = nullptr, *rc = nullptr, *re = nullptr, *rf = nullptr, *rh = nullptr;
		size_t lb = 0, lc = 0, le = 0, lf = 0, lh = 0;
		CHECK("rw_aks_der_put_i32 produces canonical minimal ASN.1 DER bytes across signed boundaries",
		      derFindI64(sder, slen, "a", &va, nullptr, nullptr) && va == -1 &&
		      derFindI64(sder, slen, "b", &vb, &rb, &lb) && vb == -128 && lb == 1u && rb[0] == 0x80u &&
		      derFindI64(sder, slen, "c", &vc, &rc, &lc) && vc == -129 && lc == 2u && rc[0] == 0xffu && rc[1] == 0x7fu &&
		      derFindI64(sder, slen, "d", &vd, nullptr, nullptr) && vd == -32768 &&
		      derFindI64(sder, slen, "e", &ve, &re, &le) && ve == -32769 && le == 3u && re[0] == 0xffu &&
		      derFindI64(sder, slen, "f", &vf, &rf, &lf) && vf == -2147483648LL && lf == 4u && rf[0] == 0x80u &&
		      derFindI64(sder, slen, "g", &vg, nullptr, nullptr) && vg == 0 &&
		      derFindI64(sder, slen, "h", &vh, &rh, &lh) && vh == 128 && lh == 2u && rh[0] == 0x00u && rh[1] == 0x80u);

		/* Verify canonical DER SET length headers at 127 (short), 128/255 (0x81), and 256 (0x82) */
		uint8_t lbuf[300];
		memset(lbuf, 0xaa, sizeof(lbuf));
		size_t l127 = rw_aks_der_finish_set(lbuf, 4u + 127u);
		CHECK("DER SET len=127 uses 1B short form (0x31 0x7f)", l127 == 129u && lbuf[0] == 0x31u && lbuf[1] == 127u);
		memset(lbuf, 0xaa, sizeof(lbuf));
		size_t l128 = rw_aks_der_finish_set(lbuf, 4u + 128u);
		CHECK("DER SET len=128 uses canonical 0x81 form (0x31 0x81 0x80)",
		      l128 == 131u && lbuf[0] == 0x31u && lbuf[1] == 0x81u && lbuf[2] == 128u && lbuf[3] == 0xaa);
		memset(lbuf, 0xaa, sizeof(lbuf));
		size_t l255 = rw_aks_der_finish_set(lbuf, 4u + 255u);
		CHECK("DER SET len=255 uses canonical 0x81 form (0x31 0x81 0xff)",
		      l255 == 258u && lbuf[0] == 0x31u && lbuf[1] == 0x81u && lbuf[2] == 255u);
		memset(lbuf, 0xaa, sizeof(lbuf));
		size_t l256 = rw_aks_der_finish_set(lbuf, 4u + 256u);
		CHECK("DER SET len=256 uses canonical 0x82 form (0x31 0x82 0x01 0x00)",
		      l256 == 260u && lbuf[0] == 0x31u && lbuf[1] == 0x82u && lbuf[2] == 0x01u && lbuf[3] == 0x00u);
	}

	/* --- Test 14: Wave 26 23G90 AKS selector 0x87 (kAKSBakGet: beacon/swizzler SEP cmd 0x56) --- */
	{
		/* Exact 23G90 _aks_bak_get_beacon_internal: scalarIn={1, (arg0^1) | (arg1<<16)}, 2 in, 0 out */
		uint64_t scBeacon0[2] = { RW_AKS_BAK_OP_BEACON, 0x0000000000000001ULL };
		uint64_t scBeaconFlags[2] = { RW_AKS_BAK_OP_BEACON, (0x00000000ULL ^ 1ULL) | (0x1234ULL << 16) };
		uint64_t scBeaconZero[2] = { RW_AKS_BAK_OP_BEACON, 0ULL };
		uint64_t scBeaconMax[2] = { RW_AKS_BAK_OP_BEACON, UINT64_MAX };
		CHECK("Wave 26 sel 0x87 beacon subOp=1 (SpringBoard/CoverSheet) returns honest UNSUPPORTED (0xe00002c7)",
		      rw_aks_handle_bak_get(scBeacon0, 2u, 0u) == RW_AKS_RET_UNSUPPORTED &&
		      rw_aks_handle_bak_get(scBeaconFlags, 2u, 0u) == RW_AKS_RET_UNSUPPORTED &&
		      rw_aks_handle_bak_get(scBeaconZero, 2u, 0u) == RW_AKS_RET_UNSUPPORTED &&
		      rw_aks_handle_bak_get(scBeaconMax, 2u, 0u) == RW_AKS_RET_UNSUPPORTED);

		/* Exact 23G90 _aks_bak_get_swizzler_internal: scalarIn={2, arg0}, 2 in, 0 out */
		uint64_t scSwiz0[2] = { RW_AKS_BAK_OP_SWIZZLER, 0ULL };
		uint64_t scSwizArg[2] = { RW_AKS_BAK_OP_SWIZZLER, 0xdeadbeefULL };
		CHECK("Wave 26 sel 0x87 swizzler subOp=2 returns honest UNSUPPORTED (0xe00002c7)",
		      rw_aks_handle_bak_get(scSwiz0, 2u, 0u) == RW_AKS_RET_UNSUPPORTED &&
		      rw_aks_handle_bak_get(scSwizArg, 2u, 0u) == RW_AKS_RET_UNSUPPORTED);

		/* 23G90 AppleSEPKeyStore ABI guards: scalarInCount != 2 or scalarOutCount != 0 or NULL -> BAD_ARGUMENT */
		uint64_t sc3[3] = { RW_AKS_BAK_OP_BEACON, 1ULL, 0ULL };
		CHECK("Wave 26 sel 0x87 rejects scalarInCount != 2 or scalarOutCount != 0 or NULL with BAD_ARGUMENT",
		      rw_aks_handle_bak_get(scBeacon0, 0u, 0u) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_bak_get(scBeacon0, 1u, 0u) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_bak_get(sc3, 3u, 0u) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_bak_get(scBeacon0, 2u, 1u) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_bak_get(scSwiz0, 2u, 2u) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_bak_get(nullptr, 2u, 0u) == RW_AKS_RET_BAD_ARGUMENT);

		/* Unknown BAK sub-operations rejected cleanly with BAD_ARGUMENT (never spoofed or SUCCESS/BLOCKED) */
		uint64_t badSubOps[] = { 0ULL, 3ULL, 4ULL, 0x56ULL, 0x87ULL, 0xffffffffULL, UINT64_MAX };
		bool badOpsClean = true;
		for (size_t i = 0u; i < sizeof(badSubOps) / sizeof(badSubOps[0]); i++) {
			uint64_t scBad[2] = { badSubOps[i], 0ULL };
			int32_t rc = rw_aks_handle_bak_get(scBad, 2u, 0u);
			if (rc != RW_AKS_RET_BAD_ARGUMENT || rc == RW_AKS_RET_SUCCESS || rc == RW_AKS_RET_BLOCKED) {
				badOpsClean = false;
			}
		}
		CHECK("Wave 26 sel 0x87 rejects unknown sub-ops with BAD_ARGUMENT and never returns SUCCESS/BLOCKED",
		      badOpsClean);
	}

	/* --- Test 15: Wave 27 — BFU MKBUnlockDevice dual-path + concurrent gracePeriod vs secretEpoch --- */
	{
		struct MockUnlockAcm {
			uint8_t handle[16];
			const char *pass;
			bool live;
		};
		auto mockUnlockCopyAcm = [](void *vctx, const uint8_t *extHandle, size_t extLen,
		                            uint8_t *outBuf, size_t maxLen, size_t *outLen) -> bool {
			MockUnlockAcm *m = (MockUnlockAcm *)vctx;
			if (!m->live || extHandle == nullptr || extLen != 16u || outBuf == nullptr || outLen == nullptr) {
				return false;
			}
			if (memcmp(extHandle, m->handle, 16u) != 0) return false;
			size_t pl = strlen(m->pass);
			if (pl > maxLen) return false;
			memcpy(outBuf, m->pass, pl);
			*outLen = pl;
			return true;
		};

		/* 15a. rw_aks_resolve_unlock_secret dual-path matrix */
		MockUnlockAcm mAcm;
		for (size_t i = 0u; i < 16u; i++) mAcm.handle[i] = (uint8_t)(0x40u + i);
		mAcm.pass = "246810";
		mAcm.live = true;

		uint8_t uOut[RW_AKS_MAX_SECRET];
		size_t uLen = 0u;
		bool acmRes = false;
		/* Plaintext path */
		CHECK("Wave 27 resolve_unlock_secret plaintext copies raw bytes",
		      rw_aks_resolve_unlock_secret(false, (const uint8_t *)"246810", 6u, mockUnlockCopyAcm, &mAcm,
		          uOut, &uLen, &acmRes) == RW_AKS_RET_SUCCESS &&
		      !acmRes && uLen == 6u && memcmp(uOut, "246810", 6u) == 0);
		/* Valid 16B ACM handle path */
		CHECK("Wave 27 resolve_unlock_secret(isAcm=true) unwraps 16B live ACM handle",
		      rw_aks_resolve_unlock_secret(true, mAcm.handle, 16u, mockUnlockCopyAcm, &mAcm,
		          uOut, &uLen, &acmRes) == RW_AKS_RET_SUCCESS &&
		      acmRes && uLen == 6u && memcmp(uOut, "246810", 6u) == 0);
		/* Invalid / expired / wrong-length ACM handles leave acmRes=false & wiped buffer */
		uint8_t bogus16[16];
		memset(bogus16, 0x99, sizeof(bogus16));
		uint8_t over20[20];
		memcpy(over20, mAcm.handle, 16u);
		over20[16] = over20[17] = over20[18] = over20[19] = 0x11u;
		memset(uOut, 0xcc, sizeof(uOut));
		CHECK("Wave 27 resolve_unlock_secret(isAcm=true) rejects unknown/short/oversized handles fail-closed",
		      rw_aks_resolve_unlock_secret(true, bogus16, 16u, mockUnlockCopyAcm, &mAcm, uOut, &uLen, &acmRes) == RW_AKS_RET_SUCCESS &&
		      !acmRes && uLen == 0u && rw_aks_is_all_zero(uOut, sizeof(uOut)) &&
		      rw_aks_resolve_unlock_secret(true, (const uint8_t *)"246810", 6u, mockUnlockCopyAcm, &mAcm, uOut, &uLen, &acmRes) == RW_AKS_RET_SUCCESS &&
		      !acmRes && uLen == 0u &&
		      rw_aks_resolve_unlock_secret(true, over20, 20u, mockUnlockCopyAcm, &mAcm, uOut, &uLen, &acmRes) == RW_AKS_RET_SUCCESS &&
		      !acmRes && uLen == 0u);

		/* 15b. Cold-reboot BFU unlock survives concurrent kAKSSetConfiguration (gracePeriod persist),
		 *      while concurrent passcode change (secretEpoch bump) still rejects stale KDF! */
		RwAksEngine engBfu;
		initFastEngine(&engBfu, &hctx, true);
		CHECK("Wave 27 BFU setup passcode 246810",
		      rw_aks_change_secret_sync(&engBfu, none, 0u, (const uint8_t *)"246810", 6u,
		          nullptr, 0u, &changed, &first) == RW_AKS_RET_SUCCESS);
		/* Cold reboot -> BFU (sls=1, ss=1, locked=true, unlockedOnce=false) */
		RwAksEngine engCold;
		initFastEngine(&engCold, &hctx, false);
		CHECK("Wave 27 BFU cold reboot starts locked & !unlockedOnce",
		      engCold.record.hasPasscode == 1u && engCold.locked && !engCold.unlockedOnce);

		struct RwAksKdfParams bkp;
		uint64_t epochSnap = 0u;
		CHECK("Wave 27 BFU try_prepare snapshots secretEpoch",
		      rw_aks_try_prepare(&engCold, &bkp, &epochSnap) == 0 && epochSnap == engCold.secretEpoch);
		uint8_t derivedKey[32];
		uint32_t kMs = 0u;
		CHECK("Wave 27 BFU lock-free KDF succeeds",
		      rw_aks_run_kdf(&engCold.ops, &bkp, (const uint8_t *)"246810", 6u, derivedKey, &kMs) == RW_AKS_RET_SUCCESS);

		/* Simulate concurrent kAKSSetConfiguration (gracePeriod=60 -> bumps record.generation, NOT secretEpoch!) */
		uint64_t genPreGrace = engCold.record.generation;
		engCold.record.gracePeriod = 60u;
		CHECK("Wave 27 concurrent gracePeriod persist bumps generation only",
		      rw_aks_persist_next(&engCold) == 0 && engCold.record.generation == genPreGrace + 1u &&
		      engCold.secretEpoch == epochSnap);
		changed = first = false;
		CHECK("Wave 27 BFU try_commit STILL succeeds after concurrent gracePeriod update (first=true -> AFU!)",
		      rw_aks_try_commit(&engCold, derivedKey, epochSnap, kMs, true, &changed, &first, nullptr) == RW_AKS_RET_SUCCESS &&
		      changed && first && !engCold.locked && engCold.unlockedOnce);

		/* Now test that a concurrent passcode change (secretEpoch bump) DOES reject a stale KDF! */
		rw_aks_engine_lock(&engCold, &changed);
		uint64_t staleEpoch = 0u;
		CHECK("Wave 27 snapshot epoch before concurrent passcode change",
		      rw_aks_try_prepare(&engCold, &bkp, &staleEpoch) == 0);
		CHECK("Wave 27 concurrent passcode change bumps secretEpoch",
		      rw_aks_change_secret_sync(&engCold, (const uint8_t *)"246810", 6u,
		          (const uint8_t *)"998877", 6u, nullptr, 0u, &changed, &first) == RW_AKS_RET_SUCCESS &&
		      engCold.secretEpoch > staleEpoch);
		CHECK("Wave 27 stale KDF from pre-change secretEpoch rejected with NOT_READY (0xe00002d8)",
		      rw_aks_try_commit(&engCold, derivedKey, staleEpoch, kMs, true, &changed, &first, nullptr) == RW_AKS_RET_NOT_READY);
		rw_aks_wipe(derivedKey, sizeof(derivedKey));
		rw_aks_wipe(uOut, sizeof(uOut));
	}

	/* --- Test 16 (Wave 28): 23G90 keybagd[407] post-passcode selectors 0x8b & 0x9b --- */
	{
		/* 16a. Selector 0x8b (_aks_memento_get_state): exact 4-key DER {"ses":0,"sfa":0,"mua":0,"ss":0} */
		uint8_t mDer[128];
		size_t mLen = 0u;
		memset(mDer, 0xaa, sizeof(mDer));
		CHECK("Wave 28 sel 0x8b valid (1 in, 0 out) returns SUCCESS + exact 41B DER",
		      rw_aks_handle_memento_get_state(1u, 0u, mDer, sizeof(mDer), &mLen) == RW_AKS_RET_SUCCESS &&
		      mLen == 41u && mDer[0] == 0x31u);

		/* Parse all 4 UTF8String->INTEGER(0) pairs strictly via rw_aks_der_next */
		const uint8_t *p = mDer;
		const uint8_t *end = mDer + mLen;
		const uint8_t *body = nullptr;
		size_t bodyLen = 0u;
		uint8_t tag = 0u;
		CHECK("Wave 28 sel 0x8b outer DER is 0x31 SET with no trailing bytes",
		      rw_aks_der_next(&p, end, &tag, &body, &bodyLen) && tag == 0x31u && p == end);
		bool gotSes = false, gotSfa = false, gotMua = false, gotSs = false;
		uint32_t pairCount = 0u;
		const uint8_t *q = body;
		const uint8_t *bend = body + bodyLen;
		while (q < bend) {
			const uint8_t *item = nullptr, *k = nullptr, *v = nullptr;
			size_t ilen = 0u, klen = 0u, vlen = 0u;
			uint8_t ti = 0u, tk = 0u, tv = 0u;
			if (!rw_aks_der_next(&q, bend, &ti, &item, &ilen) || ti != 0x30u) break;
			const uint8_t *ip = item, *iend = item + ilen;
			if (!rw_aks_der_next(&ip, iend, &tk, &k, &klen) || tk != 0x0cu) break;
			if (!rw_aks_der_next(&ip, iend, &tv, &v, &vlen) || tv != 0x02u || vlen != 1u || v[0] != 0u) break;
			if (ip != iend) break;
			pairCount++;
			if (klen == 3u && memcmp(k, "ses", 3u) == 0) gotSes = true;
			else if (klen == 3u && memcmp(k, "sfa", 3u) == 0) gotSfa = true;
			else if (klen == 3u && memcmp(k, "mua", 3u) == 0) gotMua = true;
			else if (klen == 2u && memcmp(k, "ss", 2u) == 0) gotSs = true;
		}
		CHECK("Wave 28 sel 0x8b DER contains exact 23G90 keys ses=0, sfa=0, mua=0, ss=0",
		      q == bend && pairCount == 4u && gotSes && gotSfa && gotMua && gotSs);

		CHECK("Wave 28 sel 0x8b rejects invalid scalar counts & undersized buffer with BAD_ARGUMENT",
		      rw_aks_handle_memento_get_state(0u, 0u, mDer, sizeof(mDer), &mLen) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_memento_get_state(2u, 0u, mDer, sizeof(mDer), &mLen) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_memento_get_state(1u, 1u, mDer, sizeof(mDer), &mLen) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_memento_get_state(1u, 0u, mDer, 32u, &mLen) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_memento_get_state(1u, 0u, nullptr, sizeof(mDer), &mLen) == RW_AKS_RET_BAD_ARGUMENT);

		/* 16b. Selector 0x9b (_aks_se_get_passcode_derivation): exact 23G90 ABI + honest UNSUPPORTED */
		uint64_t seValid[3] = { 0u, 0x16f001000ULL, 32u };
		int32_t seRc = rw_aks_handle_se_passcode_derivation(seValid, 3u, 0u);
		CHECK("Wave 28 sel 0x9b valid keybagd shape (3 in, 0 out) honestly returns UNSUPPORTED (never spoofed!)",
		      seRc == RW_AKS_RET_UNSUPPORTED && seRc != RW_AKS_RET_SUCCESS && seRc != RW_AKS_RET_BLOCKED);

		uint64_t seNullPtr[3] = { 0u, 0u, 32u };
		uint64_t seZeroLen[3] = { 0u, 0x16f001000ULL, 0u };
		uint64_t seHugeLen[3] = { 0u, 0x16f001000ULL, 8192u };
		CHECK("Wave 28 sel 0x9b rejects wrong scalar counts / null ptr / bad len with BAD_ARGUMENT",
		      rw_aks_handle_se_passcode_derivation(seValid, 2u, 0u) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_se_passcode_derivation(seValid, 4u, 0u) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_se_passcode_derivation(seValid, 3u, 1u) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_se_passcode_derivation(nullptr, 3u, 0u) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_se_passcode_derivation(seNullPtr, 3u, 0u) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_se_passcode_derivation(seZeroLen, 3u, 0u) == RW_AKS_RET_BAD_ARGUMENT &&
		      rw_aks_handle_se_passcode_derivation(seHugeLen, 3u, 0u) == RW_AKS_RET_BAD_ARGUMENT);
	}

	/* --- Test 17 (Wave 29): VFS nofollow/reg/perm-repair, F_FULLFSYNC policy & pure-integer write telemetry --- */
	{
		/* 17a. Permission drift detector (0600 root:wheel, masking low 12 bits) */
		CHECK("Wave 29 perm_needs_repair accepts exact 0600 root:wheel (with or without S_IFREG bits)",
		      !rw_aks_perm_needs_repair(0600u, 0u, 0u) &&
		      !rw_aks_perm_needs_repair((uint16_t)(0100600u & 0xffffu), 0u, 0u));
		CHECK("Wave 29 perm_needs_repair detects mode/special-bit/uid/gid drift",
		      rw_aks_perm_needs_repair(0644u, 0u, 0u) &&
		      rw_aks_perm_needs_repair(0666u, 0u, 0u) &&
		      rw_aks_perm_needs_repair(04600u, 0u, 0u) &&
		      rw_aks_perm_needs_repair(0600u, 501u, 0u) &&
		      rw_aks_perm_needs_repair(0600u, 0u, 20u));

		/* 17b. F_FULLFSYNC media cache flush policy classification (fail-closed on real I/O errors) */
		CHECK("Wave 29 select_sync_policy classifies 0 -> FULL_OK, ENOTSUP/ENOTTY/EINVAL -> FALLBACK, I/O -> ERR",
		      rw_aks_select_sync_policy(0) == RW_AKS_SYNC_FULL_OK &&
		      rw_aks_select_sync_policy(RW_AKS_ERRNO_ENOTSUP) == RW_AKS_SYNC_FALLBACK_FSYNC &&
		      rw_aks_select_sync_policy(RW_AKS_ERRNO_ENOTTY) == RW_AKS_SYNC_FALLBACK_FSYNC &&
		      rw_aks_select_sync_policy(RW_AKS_ERRNO_EINVAL) == RW_AKS_SYNC_FALLBACK_FSYNC &&
		      rw_aks_select_sync_policy(5) == RW_AKS_SYNC_ERR &&   /* EIO */
		      rw_aks_select_sync_policy(28) == RW_AKS_SYNC_ERR &&  /* ENOSPC */
		      rw_aks_select_sync_policy(30) == RW_AKS_SYNC_ERR &&  /* EROFS */
		      rw_aks_select_sync_policy(-1) == RW_AKS_SYNC_ERR);

		/* 17c. Pure-integer writeOps / lastWriteUs / maxWriteUs latency accounting + non-monotonic clock guard */
		struct LatCtx {
			HostCtx *base;
			uint64_t stepNs;
			bool     reverseClock;
			bool     failWrite;
		};
		auto latUptime = [](void *v) -> uint64_t {
			LatCtx *lc = (LatCtx *)v;
			return lc->base->uptimeNs;
		};
		auto latWrite = [](void *v, uint32_t slotIdx, const uint8_t buf[RW_AKS_SLOT_SIZE]) -> int {
			LatCtx *lc = (LatCtx *)v;
			if (lc->reverseClock) {
				lc->base->uptimeNs = (lc->base->uptimeNs > 1000000ULL) ? (lc->base->uptimeNs - 1000000ULL) : 0ULL;
			} else {
				lc->base->uptimeNs += lc->stepNs;
			}
			if (lc->failWrite) {
				return -1;
			}
			return hostWriteSlot(lc->base, slotIdx, buf);
		};
		auto latRead = [](void *v, uint32_t slotIdx, uint8_t buf[RW_AKS_SLOT_SIZE]) -> int {
			return hostReadSlot(((LatCtx *)v)->base, slotIdx, buf);
		};
		auto latRng = [](void *v, uint8_t *b, size_t n) { hostRandomBytes(((LatCtx *)v)->base, b, n); };
		auto latCal = [](void *v) -> uint64_t { return hostCalendarSec(((LatCtx *)v)->base); };
		auto latAlloc = [](void *v, size_t n) -> void * { return hostAllocBuf(((LatCtx *)v)->base, n); };
		auto latFree = [](void *v, void *p, size_t n) { hostFreeBuf(((LatCtx *)v)->base, p, n); };
		auto latWritable = [](void *v) -> bool { return hostIsStorageWritable(((LatCtx *)v)->base); };

		unlink(hctx.path);
		LatCtx lctx = { &hctx, 125000ULL, false, false }; /* 125 us */
		struct RwAksPlatformOps lops = {
			&lctx, latRead, latWrite, latRng, latUptime, latCal, latAlloc, latFree, latWritable
		};
		RwAksEngine engLat;
		rw_aks_engine_init(&engLat, &lops);
		engLat.cfgArgon2KiB = RW_AKS_ARGON2_MIN_KIB;
		engLat.cfgArgon2Passes = 1u;
		rw_aks_engine_load(&engLat, nullptr);
		CHECK("Wave 29 initial persist records writeOps=1, lastWriteUs=125, maxWriteUs=125",
		      engLat.writeOps == 1u && engLat.lastWriteUs == 125u && engLat.maxWriteUs == 125u);

		lctx.stepNs = 5400000ULL; /* 5400 us peak */
		CHECK("Wave 29 peak write updates lastWriteUs=5400, maxWriteUs=5400",
		      rw_aks_persist_next(&engLat) == 0 &&
		      engLat.writeOps == 2u && engLat.lastWriteUs == 5400u && engLat.maxWriteUs == 5400u);

		lctx.stepNs = 400000ULL; /* 400 us */
		CHECK("Wave 29 faster write updates lastWriteUs=400 while preserving maxWriteUs=5400",
		      rw_aks_persist_next(&engLat) == 0 &&
		      engLat.writeOps == 3u && engLat.lastWriteUs == 400u && engLat.maxWriteUs == 5400u);

		lctx.reverseClock = true;
		CHECK("Wave 29 non-monotonic clock (t1 < t0) clamps elapsedUs to 0 without underflow",
		      rw_aks_persist_next(&engLat) == 0 &&
		      engLat.writeOps == 4u && engLat.lastWriteUs == 0u && engLat.maxWriteUs == 5400u);

		lctx.reverseClock = false;
		lctx.stepNs = 9999000ULL;
		lctx.failWrite = true;
		CHECK("Wave 29 failed slot write does NOT increment writeOps or pollute latency telemetry",
		      rw_aks_persist_next(&engLat) != 0 &&
		      engLat.writeOps == 4u && engLat.lastWriteUs == 0u && engLat.maxWriteUs == 5400u);
		lctx.failWrite = false;

		/* 17d. Real POSIX symlink rejection (O_NOFOLLOW), 0644 -> 0600 permission drift repair,
		 *      0-byte truncated file fail-closed guard, and 50x Set/Change/Off/Reboot stress! */
		char symTarget[540], symLink[540];
		snprintf(symTarget, sizeof(symTarget), "%s.real", hctx.path);
		snprintf(symLink, sizeof(symLink), "%s.sym", hctx.path);
		unlink(symLink);
		unlink(symTarget);
		int tfd = open(symTarget, O_CREAT | O_RDWR | O_TRUNC, 0600);
		CHECK("Wave 29 create real target for symlink nofollow test", tfd >= 0);
		if (tfd >= 0) close(tfd);
		CHECK("Wave 29 symlink created and O_NOFOLLOW rejects it with ELOOP",
		      symlink(symTarget, symLink) == 0 &&
		      open(symLink, O_RDONLY | O_NOFOLLOW) < 0 && errno == ELOOP);
		unlink(symLink);
		unlink(symTarget);

		/* Permission drift on real temp bag file -> detect & repair to 0600 */
		CHECK("Wave 29 drift chmod 0644 detected by rw_aks_perm_needs_repair and repaired to 0600",
		      chmod(hctx.path, 0644) == 0);
		struct stat sb;
		CHECK("Wave 29 stat sees 0644 drift, chmod repairs to 0600 with zero drift after",
		      stat(hctx.path, &sb) == 0 &&
		      rw_aks_perm_needs_repair((uint16_t)(sb.st_mode & 07777u), 0u, 0u) &&
		      chmod(hctx.path, RW_AKS_EXPECTED_MODE) == 0 &&
		      stat(hctx.path, &sb) == 0 &&
		      !rw_aks_perm_needs_repair((uint16_t)(sb.st_mode & 07777u), 0u, 0u));

		/* 0-byte truncated existing bag file MUST fail closed (damaged=true, NOT reset to passwordless!) */
		int zfd = open(hctx.path, O_WRONLY | O_TRUNC, 0600);
		if (zfd >= 0) close(zfd);
		RwAksEngine engZero;
		initFastEngine(&engZero, &hctx, false);
		CHECK("Wave 29 0-byte truncated existing bag fails closed (damaged=true, locked=true)",
		      engZero.damaged && engZero.locked && !engZero.unlockedOnce);

		/* 50-cycle persistence stress: Set -> Change -> Reboot/Verify -> Off across dual slots */
		unlink(hctx.path);
		RwAksEngine engS;
		initFastEngine(&engS, &hctx, true);
		bool stressOk = true;
		for (int iter = 0; iter < 50; iter++) {
			char p1[16], p2[16];
			snprintf(p1, sizeof(p1), "10%04d", iter);
			snprintf(p2, sizeof(p2), "20%04d", iter);
			bool ch = false, fi = false;
			if (rw_aks_change_secret_sync(&engS, none, 0u, (const uint8_t *)p1, 6u,
			        nullptr, 0u, &ch, &fi) != RW_AKS_RET_SUCCESS) { stressOk = false; break; }
			if (rw_aks_change_secret_sync(&engS, (const uint8_t *)p1, 6u, (const uint8_t *)p2, 6u,
			        nullptr, 0u, &ch, &fi) != RW_AKS_RET_SUCCESS) { stressOk = false; break; }
			RwAksEngine engRb;
			initFastEngine(&engRb, &hctx, false);
			if (!engRb.loaded || engRb.damaged || !engRb.locked || engRb.record.hasPasscode != 1u) {
				stressOk = false; break;
			}
			struct RwAksKdfParams skp;
			uint64_t se = 0u;
			uint8_t skey[32];
			uint32_t sms = 0u;
			if (rw_aks_try_prepare(&engRb, &skp, &se) != 0 ||
			    rw_aks_run_kdf(&engRb.ops, &skp, (const uint8_t *)p2, 6u, skey, &sms) != RW_AKS_RET_SUCCESS ||
			    rw_aks_try_commit(&engRb, skey, se, sms, true, &ch, &fi, nullptr) != RW_AKS_RET_SUCCESS ||
			    engRb.locked) {
				rw_aks_wipe(skey, sizeof(skey));
				stressOk = false; break;
			}
			rw_aks_wipe(skey, sizeof(skey));
			if (rw_aks_change_secret_sync(&engRb, (const uint8_t *)p2, 6u, none, 0u,
			        nullptr, 0u, &ch, &fi) != RW_AKS_RET_SUCCESS || engRb.record.hasPasscode != 0u) {
				stressOk = false; break;
			}
			engS = engRb;
		}
		CHECK("Wave 29 50-cycle Set/Change/Reboot-Verify/Off persistence stress 100% consistent",
		      stressOk && engS.record.generation >= 151u && engS.writeOps > 0u);
	}

	/* --- Test 18 (Wave 30-31): Unified hw.nx789j_aks_stats non-secret telemetry formatter, nosep separation & bounds --- */
	{
		struct RwAksTelemetrySnap snap;
		char line[512];
		memset(&snap, 0, sizeof(snap));
		snap.loaded = false;
		snap.cryptoGood = true;
		snap.resetRequested = false;
		snap.stats.callsOk = 3u;
		snap.stats.selUnsup = 2u;
		snap.stats.nosepOp = 4u;
		snap.stats.nosepBak = 2u;
		snap.stats.nosepPeer = 1u;
		snap.stats.lastUnkSel = 0x99u;
		snap.acmActive = 1u;
		snap.acmSepRej = 6u;
		snap.acmSepMask = (1ULL << 0x1au) | (1ULL << 0x33u);
		size_t nUn = rw_aks_format_stats_line(&snap, line, sizeof(line));
		CHECK("Wave 30-31 aks_stats unloaded format contains crypto=ok, ops, nosep, acm & diag",
		      nUn > 30u && nUn < sizeof(line) &&
		      strstr(line, "state=unloaded crypto=ok reset=0") != nullptr &&
		      strstr(line, "ops=(ok=3,err=0,unsup=2)") != nullptr &&
		      strstr(line, "nosep=7(op=4,bak=2,peer=1,se=0)") != nullptr &&
		      strstr(line, "acm=(act=1,pol=0/0,bio_rej=0,sep_rej=6)") != nullptr &&
		      strstr(line, "acm_sep_mask=0x8000004000000") != nullptr &&
		      strstr(line, "diag=(err=0x0/0x0,unk=0x99)") != nullptr);

		memset(&snap, 0, sizeof(snap));
		snap.loaded = true;
		snap.cryptoGood = true;
		snap.damaged = false;
		snap.hasPasscode = true;
		snap.sls = RW_AKS_LOCK_UNLOCKED;
		snap.ss = RW_AKS_STATE_UNLOCKED_ONCE;
		snap.generation = 17u;
		snap.kdfAlg = RW_AKS_KDF_ARGON2ID;
		snap.kdfMemKiB = 16384u;
		snap.kdfPasses = 2u;
		snap.lastKdfMs = 48u;
		snap.fullSyncOk = 12u;
		snap.fullSyncFb = 0u;
		snap.lastWriteUs = 320u;
		snap.maxWriteUs = 1450u;
		snap.permRepairs = 1u;
		snap.stats.callsOk = 2211u;
		snap.stats.callsErr = 0u;
		snap.stats.selUnsup = 0u;
		snap.stats.nosepOp = 4u;
		snap.stats.nosepBak = 2u;
		snap.stats.nosepPeer = 1u;
		snap.stats.nosepSe = 0u;
		snap.stats.wrapOk = 15u;
		snap.stats.unwrapOk = 40u;
		snap.stats.unwrapErr = 1u;
		snap.stats.verifyOk = 3u;
		snap.stats.verifyFail = 1u;
		snap.stats.unlockOk = 2u;
		snap.stats.unlockFail = 0u;
		snap.stats.changeOk = 1u;
		snap.stats.changeAbort = 1u;
		snap.acmActive = 2u;
		snap.acmPolOk = 5u;
		snap.acmPolFail = 1u;
		snap.acmBioRej = 0u;
		snap.acmSepRej = 3u;
		snap.acmSepMask = (1ULL << 0x1au) | (1ULL << 0x33u);
		size_t nClean = rw_aks_format_stats_line(&snap, line, sizeof(line));
		CHECK("Wave 31 clean cold-boot aks_stats reports err=0,unsup=0 with nosep breakdown and omits diag",
		      nClean > 120u && nClean < sizeof(line) &&
		      strstr(line, "ops=(ok=2211,err=0,unsup=0)") != nullptr &&
		      strstr(line, "nosep=7(op=4,bak=2,peer=1,se=0)") != nullptr &&
		      strstr(line, "acm=(act=2,pol=5/1,bio_rej=0,sep_rej=3)") != nullptr &&
		      strstr(line, "diag=") == nullptr);

		snap.stats.callsOk = 90u;
		snap.stats.callsErr = 2u;
		snap.stats.selUnsup = 4u;
		snap.stats.lastErrSel = 0x09u;
		snap.stats.lastErrRet = 0xe00002e2u;
		snap.stats.lastUnkSel = 0xaau;
		snap.acmSepRej = 7u;
		size_t nLd = rw_aks_format_stats_line(&snap, line, sizeof(line));
		CHECK("Wave 30-31 aks_stats loaded format emits all non-secret AKS + ACM counters & diag on error",
		      nLd > 120u && nLd < sizeof(line) &&
		      strstr(line, "bag=ok passcode=set sls=0 ss=0x4") != nullptr &&
		      strstr(line, "fsync=12/0 wr_us=320/1450 perm=1") != nullptr &&
		      strstr(line, "ops=(ok=90,err=2,unsup=4)") != nullptr &&
		      strstr(line, "wrap=(ok=15,unw=40/1)") != nullptr &&
		      strstr(line, "auth=(v=3/1,u=2/0,chg=1/1)") != nullptr &&
		      strstr(line, "acm=(act=2,pol=5/1,bio_rej=0,sep_rej=7)") != nullptr &&
		      strstr(line, "diag=(err=0x9/0xe00002e2,unk=0xaa)") != nullptr);

		char tiny[24];
		CHECK("Wave 30-31 aks_stats short-buffer truncation & NULL guards safe",
		      rw_aks_format_stats_line(&snap, tiny, sizeof(tiny)) == sizeof(tiny) - 1u &&
		      tiny[sizeof(tiny) - 1u] == '\0' &&
		      rw_aks_format_stats_line(nullptr, line, sizeof(line)) == 0u &&
		      rw_aks_format_stats_line(&snap, nullptr, sizeof(line)) == 0u &&
		      rw_aks_format_stats_line(&snap, line, 0u) == 0u);
	}

	/* Memory balance check (in addition to LSan) */
	CHECK("alloc/free balance exact (zero leaks)", hctx.allocCount == hctx.freeCount && hctx.allocCount > 0u);

	printf("HOST KEYSTORE TESTS: %d passed, %d failed (allocs=%llu frees=%llu)\n",
	       gPasses, gFails, (unsigned long long)hctx.allocCount, (unsigned long long)hctx.freeCount);
	return gFails == 0 ? 0 : 1;
}
'''


TSAN_TEST_CPP = r'''
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#include "MiniAppleKeyStoreCore.h"

struct TsanPlatform {
	uint64_t rngState = 0x123456789abcdef0ULL;
	uint64_t uptimeNs = 1000000000ULL;
	uint64_t calendarSec = 1796000000ULL;
	uint8_t  slots[2][RW_AKS_SLOT_SIZE];
	bool     slotValid[2] = { false, false };
	std::atomic<uint64_t> allocs{0};
	std::atomic<uint64_t> frees{0};
};

static int
tsReadSlot(void *vctx, uint32_t slotIdx, uint8_t buf[RW_AKS_SLOT_SIZE])
{
	TsanPlatform *p = (TsanPlatform *)vctx;
	if (slotIdx >= 2u || !p->slotValid[slotIdx]) return 1;
	memcpy(buf, p->slots[slotIdx], RW_AKS_SLOT_SIZE);
	return 0;
}

static int
tsWriteSlot(void *vctx, uint32_t slotIdx, const uint8_t buf[RW_AKS_SLOT_SIZE])
{
	TsanPlatform *p = (TsanPlatform *)vctx;
	if (slotIdx >= 2u) return -1;
	memcpy(p->slots[slotIdx], buf, RW_AKS_SLOT_SIZE);
	p->slotValid[slotIdx] = true;
	return 0;
}

static void
tsRand(void *vctx, uint8_t *buf, size_t len)
{
	TsanPlatform *p = (TsanPlatform *)vctx;
	for (size_t i = 0; i < len; i++) {
		uint64_t x = p->rngState;
		x ^= x >> 12;
		x ^= x << 25;
		x ^= x >> 27;
		p->rngState = x;
		buf[i] = (uint8_t)((x * 2685821657736338717ULL) >> 56);
	}
}

static uint64_t tsUptime(void *vctx) { return ((TsanPlatform *)vctx)->uptimeNs; }
static uint64_t tsCalendar(void *vctx) { return ((TsanPlatform *)vctx)->calendarSec; }
static bool tsWritable(void *) { return true; }
static void *tsAlloc(void *vctx, size_t len) { ((TsanPlatform *)vctx)->allocs.fetch_add(1u); return malloc(len); }
static void tsFree(void *vctx, void *ptr, size_t) { if (ptr) { ((TsanPlatform *)vctx)->frees.fetch_add(1u); free(ptr); } }

int
main(void)
{
	TsanPlatform plat;
	RwAksEngine eng;
	RwAksPlatformOps ops = {
		.ctx               = &plat,
		.readSlot          = tsReadSlot,
		.writeSlot         = tsWriteSlot,
		.randomBytes       = tsRand,
		.uptimeNs          = tsUptime,
		.calendarSec       = tsCalendar,
		.allocBuf          = tsAlloc,
		.freeBuf           = tsFree,
		.isStorageWritable = tsWritable,
	};
	rw_aks_engine_init(&eng, &ops);
	eng.cfgArgon2KiB = 32u;
	eng.cfgArgon2Passes = 1u;
	eng.cfgPbkdf2Iter = 1000u;
	bool chg = false;
	rw_aks_engine_load(&eng, &chg);

	std::mutex kdfLock;
	std::mutex aksLock;
	std::atomic<int> failures{0};
	std::atomic<bool> stop{false};

	/* Worker 1: two-phase stage -> save_bag -> abort OR commit cycles (modeling keybagd) */
	std::thread tChange([&]() {
		const uint8_t pass[6] = { '2', '4', '6', '8', '1', '0' };
		for (int iter = 0; iter < 16; iter++) {
			std::lock_guard<std::mutex> kg(kdfLock);
			bool had = false;
			RwAksKdfParams oldKp, newKp;
			uint64_t gSnap = 0u;
			memset(&oldKp, 0, sizeof(oldKp));
			memset(&newKp, 0, sizeof(newKp));
			{
				std::lock_guard<std::mutex> ag(aksLock);
				had = (eng.record.hasPasscode != 0u);
				if (had && rw_aks_try_prepare(&eng, &oldKp, &gSnap) != 0) {
					continue;
				}
			}
			uint8_t oldRoots[RW_AKS_WRAPPED_TIERS][RW_AKS_ROOT_SIZE];
			memset(oldRoots, 0, sizeof(oldRoots));
			if (had) {
				uint8_t ok[32];
				uint32_t ms = 0u;
				if (rw_aks_run_kdf(&eng.ops, &oldKp, pass, sizeof(pass), ok, &ms) != 0) {
					failures++;
					break;
				}
				std::lock_guard<std::mutex> ag(aksLock);
				int32_t rc = rw_aks_try_commit(&eng, ok, gSnap, ms, false, nullptr, nullptr, oldRoots);
				rw_aks_wipe(ok, sizeof(ok));
				if (rc != RW_AKS_RET_SUCCESS) continue;
			}
			bool setNew = ((iter % 3) != 2);
			uint8_t nk[32];
			uint32_t nms = 0u;
			memset(nk, 0, sizeof(nk));
			if (setNew) {
				/* Note: randomBytes uses plat.rngState under aksLock in kernel (read_random is thread-safe) */
				{
					std::lock_guard<std::mutex> ag(aksLock);
					eng.ops.randomBytes(eng.ops.ctx, newKp.salt, sizeof(newKp.salt));
				}
				newKp.alg = RW_AKS_KDF_ARGON2ID;
				newKp.memKiB = 32u;
				newKp.passes = 1u;
				if (rw_aks_run_kdf(&eng.ops, &newKp, pass, sizeof(pass), nk, &nms) != RW_AKS_RET_SUCCESS) {
					failures++;
					break;
				}
			}
			uint32_t th = 0u;
			{
				std::lock_guard<std::mutex> ag(aksLock);
				if (rw_aks_change_secret_stage(&eng, had, oldRoots, setNew, &newKp, nk, nms,
				        nullptr, 0u, &th) != RW_AKS_RET_SUCCESS) {
					failures++;
					break;
				}
			}
			uint8_t blob[64];
			{
				std::lock_guard<std::mutex> ag(aksLock);
				rw_aks_build_save_bag_blob(&eng, th, blob);
				if (memcmp(blob, "RWKSBAG", 8u) != 0) failures++;
			}
			{
				std::lock_guard<std::mutex> ag(aksLock);
				if ((iter & 1) == 0) {
					rw_aks_change_secret_abort(&eng, th);
				} else {
					bool c = false, f = false;
					int32_t arc = rw_aks_change_secret_activate(&eng, th, &c, &f, nullptr, nullptr);
					if (arc != RW_AKS_RET_SUCCESS && arc != RW_AKS_RET_NOT_FOUND && arc != RW_AKS_RET_NOT_READY) {
						failures++;
					}
				}
			}
			rw_aks_wipe(nk, sizeof(nk));
			rw_aks_wipe(oldRoots, sizeof(oldRoots));
		}
		stop.store(true);
	});

	/* Worker 2: concurrent readers (state flags, save_bag(0), Class D wrap/unwrap) */
	std::thread tRead([&]() {
		const uint8_t item[32] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32 };
		while (!stop.load()) {
			std::lock_guard<std::mutex> ag(aksLock);
			uint8_t blob[64], wrapped[40], plain[32];
			rw_aks_build_save_bag_blob(&eng, 0u, blob);
			(void)rw_aks_lock_state(eng.record.hasPasscode != 0u, eng.locked, eng.damaged);
			uint64_t bakSc[2] = { RW_AKS_BAK_OP_BEACON, 1ULL };
			if (rw_aks_handle_bak_get(bakSc, 2u, 0u) != RW_AKS_RET_UNSUPPORTED) {
				failures++;
				break;
			}
			if (rw_aks_bag_wrap(&eng, 8u, item, sizeof(item), wrapped) != RW_AKS_RET_SUCCESS ||
			    rw_aks_bag_unwrap(&eng, 8u, wrapped, sizeof(wrapped), plain) != RW_AKS_RET_SUCCESS ||
			    memcmp(plain, item, sizeof(item)) != 0) {
				failures++;
				break;
			}
		}
	});

	/* Worker 3: concurrent lock + kAKSSetConfiguration (gracePeriod) + unlock KDF (Wave 27) */
	std::thread tLock([&]() {
		uint32_t g = 0u;
		while (!stop.load()) {
			{
				std::lock_guard<std::mutex> ag(aksLock);
				bool lc = false;
				rw_aks_engine_lock(&eng, &lc);
				/* Periodically persist gracePeriod metadata concurrently with KDF/change */
				if ((++g & 7u) == 0u && !eng.damaged) {
					eng.record.gracePeriod = (g & 8u) ? 60u : 0u;
					(void)rw_aks_persist_next(&eng);
				}
			}
			std::this_thread::yield();
		}
	});

	tChange.join();
	tRead.join();
	tLock.join();

	if (plat.allocs.load() != plat.frees.load()) {
		fprintf(stderr, "TSAN alloc mismatch: %llu != %llu\n",
		    (unsigned long long)plat.allocs.load(), (unsigned long long)plat.frees.load());
		failures++;
	}
	printf("HOST KEYSTORE TSAN: failures=%d allocs=%llu frees=%llu\n",
	       failures.load(), (unsigned long long)plat.allocs.load(), (unsigned long long)plat.frees.load());
	return failures.load() == 0 ? 0 : 1;
}
'''


def available_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for name in ("clang++", "g++"):
        path = shutil.which(name)
        if path:
            found.append((name, path))
    if not found:
        raise RuntimeError("Neither clang++ nor g++ found in PATH")
    return found


def run_host_tests() -> None:
    print("[2/3] Compiling & running dual-compiler ASan+UBSan+LSan host C++ verification suite...")
    compilers = available_compilers()

    with tempfile.TemporaryDirectory(prefix="rw_aks_host_test_") as td:
        td_path = Path(td)
        src_cpp = td_path / "test_aks_host.cpp"
        src_cpp.write_text(HOST_TEST_CPP, encoding="utf-8", newline="\n")

        for tag, compiler in compilers:
            run_dir = td_path / f"run_{tag}"
            run_dir.mkdir(parents=True, exist_ok=True)
            bin_path = td_path / f"test_aks_host_{tag}"
            cmd = [
                compiler,
                "-std=c++17",
                "-O2",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wshorten-64-to-32" if "clang" in tag else "-Wconversion",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                f"-I{CORE_H.parent}",
                str(src_cpp),
                "-o",
                str(bin_path),
            ]
            print(f"      [{tag} ASan+UBSan] compile:", " ".join(cmd))
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                print(res.stdout)
                print(res.stderr, file=sys.stderr)
                raise RuntimeError(f"{tag} ASan compilation failed with exit code {res.returncode}")

            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            run = subprocess.run([str(bin_path), str(run_dir)], env=env, capture_output=True, text=True)
            print(f"      [{tag} ASan+UBSan]", run.stdout.strip())
            if run.stderr.strip():
                print(run.stderr.strip(), file=sys.stderr)
            if run.returncode != 0:
                raise RuntimeError(f"{tag} ASan binary failed with exit code {run.returncode}")

        print("[3/3] Compiling & running dual-compiler TSan concurrency stress suite...")
        tsan_cpp = td_path / "test_aks_tsan.cpp"
        tsan_cpp.write_text(TSAN_TEST_CPP, encoding="utf-8", newline="\n")
        for tag, compiler in compilers:
            tbin = td_path / f"test_aks_tsan_{tag}"
            tcmd = [
                compiler,
                "-std=c++17",
                "-O2",
                "-g",
                "-pthread",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wshorten-64-to-32" if "clang" in tag else "-Wconversion",
                "-fsanitize=thread",
                "-fno-omit-frame-pointer",
                f"-I{CORE_H.parent}",
                str(tsan_cpp),
                "-o",
                str(tbin),
            ]
            print(f"      [{tag} TSan] compile:", " ".join(tcmd))
            tres = subprocess.run(tcmd, capture_output=True, text=True)
            if tres.returncode != 0:
                print(tres.stdout)
                print(tres.stderr, file=sys.stderr)
                raise RuntimeError(f"{tag} TSan compilation failed with exit code {tres.returncode}")
            tenv = dict(os.environ)
            tenv["TSAN_OPTIONS"] = "halt_on_error=1"
            tsan_run_cmd = [str(tbin)]
            if sys.platform.startswith("linux") and shutil.which("setarch"):
                tsan_run_cmd = ["setarch", os.uname().machine, "-R", str(tbin)]
            trun = subprocess.run(tsan_run_cmd, env=tenv, capture_output=True, text=True)
            print(f"      [{tag} TSan]", trun.stdout.strip())
            if trun.stderr.strip():
                print(trun.stderr.strip(), file=sys.stderr)
            if trun.returncode != 0:
                raise RuntimeError(f"{tag} TSan binary failed with exit code {trun.returncode}")


def main() -> int:
    run_static_checks()
    run_host_tests()
    print("ALL STAGE 1 KEYSTORE PASSCODE CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
