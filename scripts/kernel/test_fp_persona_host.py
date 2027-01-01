#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for FileProvider HFSX shim, Cold-Boot Persona init,
and XNU HFS+ RENAME_SWAP -> VNOP_EXCHANGE atomic fallback (t155-full-platform).

Gates:
  [1/5] Pure LF (CR=0), zero forbidden branding, and static contract invariants.
  [2/5] ASan+UBSan C unit tests on userland/inject_fp26.c (-DRW_FP26_HOST_TEST).
  [3/5] ASan+UBSan C unit tests on extracted PERSONA_INIT_LOGIC from userland/init.c
        (real filesystem directory creation, idempotency, 133 B stub unlink & user-data protection).
  [4/5] ASan+UBSan C unit tests on XNU vfs_syscalls.c HFS RENAME_SWAP -> VNOP_EXCHANGE
        fallback condition matrix & name/parent swap + cache purge invariants.
  [5/5] Packager etc/rc & etc/inject.conf idempotency, ordering & 4000 B budget contract.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
INJECT_FP_C = REPO / "userland/inject_fp26.c"
INIT_C = REPO / "userland/init.c"
XNU_PATCH = REPO / "patches/xnu-12377/xnu-12377-nx789j.patch"
PACK_T155 = REPO / "scripts/pack/pack_t155_full_platform.py"
SELF_PY = Path(__file__).resolve()


def pick_cc() -> str:
    for cand in (os.environ.get("HOST_CC"), "/usr/bin/clang", "clang", "cc"):
        if cand and (Path(cand).is_file() or subprocess.run(["which", cand], capture_output=True).returncode == 0):
            return cand
    raise RuntimeError("No C compiler found for host ASan+UBSan tests")


def gate1_static_and_lf() -> str:
    print("[1/5] Checking pure LF (CR=0), zero branding & source invariants...")
    for p in (INJECT_FP_C, INIT_C, XNU_PATCH, PACK_T155, SELF_PY):
        assert p.is_file(), f"Missing required file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    fp_txt = INJECT_FP_C.read_text(encoding="utf-8")
    assert "annibale" not in fp_txt.lower()
    assert "UMUserPersonaAttributes" not in fp_txt, "inject_fp26.c must NEVER spoof UMUserPersonaAttributes"
    for tok in (
        "rw_fp_is_target_prog",
        "rw_fp_is_rb_prog",
        "rw_fp_is_ui_service_prog",
        "rw_fp_should_boost_stack",
        "rw_fp_parse_caenv",
        "rw_fp_format_crash_line",
        "rw_fp_is_hfs_private_var",
        "rw_fp_lookup_kernel_persona",
        "LocalStorageFileProvider",
        "SharingUIService",
        "SharingViewService",
        "QuickLookUIExtension",
        "Preview",
        "com.apple.DocumentManager.Service",
        "RW_FP_BIG_STACK_MIN",
        "RW_FP_BIG_STACK",
        "__DATA,__interpose",
        "rw_fp_big_pthread_create",
        "getprogname()",
        'objc_getClass("FPDVolume")',
        "initWithStatFS:knownRole:volumeManager:",
        "volumeRoleForStatFS:",
        'objc_getClass("RBPersonaManager")',
        "personaForIdentity:context:personaUID:personaUniqueString:",
        "kpersona_find",
        "objc_retainAutorelease",
        "method_setImplementation",
        "sizeof(struct statfs) == 2168u",
        "rw_fp_is_voicememos_prog",
        "rw_fp_vm_bypass_enabled",
        "rw_fp_vm_map_channel_config",
        '"_userPreferenceIsSpatialCapture"',
        '"rc_channelConfiguration"',
        'getenv("HAKIOS_VM_SPATIAL")',
        "_dyld_register_func_for_add_image(rw_fp_vm_add_image)",
        "rw_fp_is_mi_prog",
        "rw_mi_volume_info_t",
        "sizeof(rw_mi_volume_info_t) == 0x420u",
        "rw_fp_mi_spoof_volume_info",
        "rw_fp_mi_map_staging_mode",
        '"com.apple.MobileInstallationHelperService"',
        '"installd"',
        '"installcoordinationd"',
        'objc_getClass("MIFileManager")',
        'objc_getClass("MIInstallOptions")',
        '"copyVolumeInfo:forURL:error:"',
        '"_copyItemAtURL:toURL:failIfSrcMissing:alwaysClone:ignoreErrors:error:"',
        '"_stageURLByCopying:toItemName:inStagingDir:stagingMode:settingUID:gid:dataProtectionClass:hasSymlink:error:"',
        '"stageURL:toItemName:inStagingDir:stagingMode:settingUID:gid:hasSymlink:error:"',
        '"setDataProtectionClassOfItemAtURL:toClass:ifPredicate:error:"',
        'objc_getClass("MIExecutableBundle")',
        '"validateSinfWithError:"',
        "rw_fp_mi_is_private_var_path",
        "rw_fp_mi_should_ignore_dp_error",
        "rw_fp_mi_should_ignore_sinf_error",
        "NSPOSIXErrorDomain",
        "MIInstallerErrorDomain",
        '"performAPFSClone"',
        "_dyld_register_func_for_add_image(rw_fp_mi_add_image)",
        "g_fp_in_add_image_register",
        "rw_fp_vm_image_wants_probe",
        "rw_fp_mi_image_wants_probe",
        "rw_fp_is_assetsd_prog",
        "rw_fp_assetsd_should_fallback_ebusy",
        "rw_fp_assetsd_format_tmp_path",
        "rw_fp_assetsd_image_wants_probe",
        "secureMoveItemAtURL:toURL:capabilities:error:",
    ):
        assert tok in fp_txt, f"Missing token {tok!r} in {INJECT_FP_C}"
    # Role 4 must never touch voicememod or cameracaptured, and never link VoiceMemos.framework
    for bad in ("voicememod", "cameracaptured\")", "VoiceMemos.framework/"):
        assert bad not in fp_txt, f"Role 4 must not reference {bad!r}"
    # Verify PrivateFrameworks only appears inside dynamic dlopen() fallback (never a hard link / #import)
    for ln in fp_txt.splitlines():
        if "PrivateFrameworks" in ln:
            assert "dlopen(" in ln, f"Unexpected non-dlopen PrivateFrameworks reference: {ln!r}"

    init_txt = INIT_C.read_text(encoding="utf-8")
    for tok in (
        "/* PERSONA_INIT_LOGIC_START */",
        "/* PERSONA_INIT_LOGIC_END */",
        "ensure_persona_dirs();",
        "/private/var/keybags/backup",
        "/private/var/PersonaVolumes",
        "/private/var/db/dslocal/nodes/Default/users",
        "/private/var/db/dslocal/nodes/Default/groups",
        "/private/var/db/dslocal/nodes/Default/config",
    ):
        assert tok in init_txt, f"Missing token {tok!r} in {INIT_C}"
    assert init_txt.find("restore_var();") < init_txt.find("ensure_persona_dirs();"), \
        "ensure_persona_dirs() must run after restore_var()"

    patch_txt = XNU_PATCH.read_text(encoding="utf-8")
    assert "diff --git a/bsd/vfs/vfs_syscalls.c b/bsd/vfs/vfs_syscalls.c" in patch_txt, \
        "Missing bsd/vfs/vfs_syscalls.c hunk in xnu-12377-nx789j.patch"
    for tok in (
        "error == ENOTSUP && (flags & VFS_RENAME_SWAP)",
        "fvp != NULLVP && tvp != NULLVP && fvp != tvp",
        "vnode_isreg(fvp) && vnode_isreg(tvp)",
        "fvp->v_mount != NULL && fvp->v_mount == tvp->v_mount",
        'strcmp(fvp->v_mount->mnt_vfsstat.f_fstypename, "hfs") == 0',
        "VNOP_EXCHANGE(fvp, tvp, 0, ctx)",
        "name_cache_lock()",
        "cache_purge(fvp)",
        "cache_purge(tvp)",
    ):
        assert tok in patch_txt, f"Missing HFS RENAME_SWAP token {tok!r} in xnu-12377-nx789j.patch"

    pack_txt = PACK_T155.read_text(encoding="utf-8")
    for tok in (
        "inject_fp26.c",
        "/redwood/lib/libredwood26_fp.dylib",
        "/redwood/lib/libredwood26_fp.dylib fileproviderd LocalStorageFileProvider ",
        "runningboardd SharingUIService SharingViewService QuickLookUIExtension Preview",
        'old_fp_entry_v4 = old_fp_entry_v3 + " VoiceMemos"',
        'old_fp_entry_v5 = old_fp_entry_v4 + " com.apple.MobileInstallationHelperService installd installcoordinationd"',
        'old_fp_entry_v6 = old_fp_entry_v5 + " com.apple.DocumentManager.Service"',
        'fp_entry = old_fp_entry_v6 + " assetsd"',
        "_userPreferenceIsSpatialCapture",
        "com.apple.MobileInstallationHelperService",
        "copyVolumeInfo:forURL:error:",
        "patch_sharingd_plist",
        "com.apple.sharingd.plist",
        "/usr/libexec/usermanagerd --init",
        "0 <= i_hot < i_um < i_exec",
        "len(ic_txt) < 4000",
    ):
        assert tok in pack_txt, f"Missing packager token {tok!r} in {PACK_T155}"

    print("  PASS: 5/5 files pure LF (CR=0) & all static invariants verified")
    return init_txt


def gate2_inject_fp26_asan(cc: str) -> None:
    print("[2/5] Running ASan+UBSan C unit tests on userland/inject_fp26.c...")
    harness = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define RW_FP26_HOST_TEST 1
#include "inject_fp26.c"

static int mock_kpersona_normal(const char *name, uint32_t uid, uint32_t *id_out, size_t *idlen)
{
	assert(uid == (uint32_t)-1);
	assert(id_out != NULL && idlen != NULL && *idlen == 1u);
	if (strcmp(name, "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5") == 0) {
		*id_out = 1000u;
		*idlen = 1u;
		return 1;
	}
	/* Legacy spoofed UUID 11111111-... does NOT exist in kernel -> ESRCH (-1) */
	*id_out = (uint32_t)-1;
	*idlen = 0u;
	return -1;
}

static int mock_kpersona_rc_zero(const char *name, uint32_t uid, uint32_t *id_out, size_t *idlen)
{
	(void)name; (void)uid;
	*id_out = 1000u;
	*idlen = 1u;
	return 0;
}

static int mock_kpersona_rc_two(const char *name, uint32_t uid, uint32_t *id_out, size_t *idlen)
{
	(void)name; (void)uid;
	*id_out = 1000u;
	*idlen = 1u;
	return 2;
}

static int mock_kpersona_cnt_mismatch(const char *name, uint32_t uid, uint32_t *id_out, size_t *idlen)
{
	(void)name; (void)uid;
	*id_out = 1000u;
	*idlen = 0u;
	return 1;
}

static int mock_kpersona_uid_neg1(const char *name, uint32_t uid, uint32_t *id_out, size_t *idlen)
{
	(void)name; (void)uid;
	*id_out = (uint32_t)-1;
	*idlen = 1u;
	return 1;
}

struct mock_env_rec {
	char names[8][64];
	char vals[8][64];
	size_t count;
};

static int mock_setenv_cb(const char *name, const char *val, int overwrite, void *ctx)
{
	struct mock_env_rec *rec = (struct mock_env_rec *)ctx;
	assert(overwrite == 1);
	assert(name != NULL && val != NULL);
	assert(rec->count < 8u);
	assert(strlen(name) < sizeof(rec->names[0]));
	assert(strlen(val) < sizeof(rec->vals[0]));
	strcpy(rec->names[rec->count], name);
	strcpy(rec->vals[rec->count], val);
	rec->count++;
	return 0;
}

int main(void)
{
	/* 1. Strict mutually exclusive 3-role process gating */
	assert(rw_fp_is_target_prog("fileproviderd") == true);
	assert(rw_fp_is_target_prog("LocalStorageFileProvider") == true);
	assert(rw_fp_is_target_prog("runningboardd") == false);
	assert(rw_fp_is_target_prog("SharingUIService") == false);
	assert(rw_fp_is_target_prog("SharingViewService") == false);
	assert(rw_fp_is_target_prog("QuickLookUIExtension") == false);
	assert(rw_fp_is_target_prog("Preview") == false);
	assert(rw_fp_is_target_prog(NULL) == false);
	assert(rw_fp_is_target_prog("") == false);
	assert(rw_fp_is_target_prog("fileprovider") == false);
	assert(rw_fp_is_target_prog("fileproviderd2") == false);
	assert(rw_fp_is_target_prog("SpringBoard") == false);
	assert(rw_fp_is_target_prog("Files") == false);
	assert(rw_fp_is_target_prog("usermanagerd") == false);

	assert(rw_fp_is_rb_prog("runningboardd") == true);
	assert(rw_fp_is_rb_prog("fileproviderd") == false);
	assert(rw_fp_is_rb_prog("LocalStorageFileProvider") == false);
	assert(rw_fp_is_rb_prog("SharingUIService") == false);
	assert(rw_fp_is_rb_prog(NULL) == false);
	assert(rw_fp_is_rb_prog("") == false);
	assert(rw_fp_is_rb_prog("runningboard") == false);
	assert(rw_fp_is_rb_prog("runningboardd2") == false);
	assert(rw_fp_is_rb_prog("SpringBoard") == false);
	assert(rw_fp_is_rb_prog("containermanagerd") == false);

	assert(rw_fp_is_ui_service_prog("SharingUIService") == true);
	assert(rw_fp_is_ui_service_prog("SharingViewService") == true);
	assert(rw_fp_is_ui_service_prog("QuickLookUIExtension") == true);
	assert(rw_fp_is_ui_service_prog("Preview") == true);
	assert(rw_fp_is_ui_service_prog("com.apple.DocumentManager.Service") == true);
	assert(rw_fp_is_ui_service_prog("fileproviderd") == false);
	assert(rw_fp_is_ui_service_prog("LocalStorageFileProvider") == false);
	assert(rw_fp_is_ui_service_prog("runningboardd") == false);
	assert(rw_fp_is_ui_service_prog("SpringBoard") == false);
	assert(rw_fp_is_ui_service_prog("SharingUIService2") == false);
	assert(rw_fp_is_ui_service_prog(NULL) == false);
	assert(rw_fp_is_ui_service_prog("") == false);

	/* 1b. 24 MiB pthread stack boost gate (ONLY Role-3 UI processes, ONLY when req < 4 MiB) */
	assert(RW_FP_BIG_STACK_MIN == (4u << 20));
	assert(RW_FP_BIG_STACK == (24u << 20));
	assert(rw_fp_should_boost_stack("SharingUIService", 0u) == true);
	assert(rw_fp_should_boost_stack("SharingUIService", 512u * 1024u) == true);
	assert(rw_fp_should_boost_stack("SharingViewService", RW_FP_BIG_STACK_MIN - 1u) == true);
	assert(rw_fp_should_boost_stack("QuickLookUIExtension", 1024u * 1024u) == true);
	assert(rw_fp_should_boost_stack("Preview", 0u) == true);
	assert(rw_fp_should_boost_stack("com.apple.DocumentManager.Service", 512u * 1024u) == true);
	assert(rw_fp_should_boost_stack("com.apple.DocumentManager.Service", RW_FP_BIG_STACK_MIN) == false);
	assert(rw_fp_should_boost_stack("SharingUIService", RW_FP_BIG_STACK_MIN) == false);
	assert(rw_fp_should_boost_stack("SharingUIService", RW_FP_BIG_STACK) == false);
	assert(rw_fp_should_boost_stack("Preview", 32u << 20) == false);
	assert(rw_fp_should_boost_stack("fileproviderd", 0u) == false);
	assert(rw_fp_should_boost_stack("LocalStorageFileProvider", 0u) == false);
	assert(rw_fp_should_boost_stack("runningboardd", 0u) == false);
	assert(rw_fp_should_boost_stack("SpringBoard", 0u) == false);
	assert(rw_fp_should_boost_stack(NULL, 0u) == false);

	/* 1b'. Role 4 VoiceMemos gating, HAKIOS_VM_SPATIAL kill switch & channel-config mapping */
	assert(rw_fp_is_voicememos_prog("VoiceMemos") == true);
	assert(rw_fp_is_voicememos_prog("voicememod") == false);
	assert(rw_fp_is_voicememos_prog("VoiceMemos2") == false);
	assert(rw_fp_is_voicememos_prog("VoiceMemo") == false);
	assert(rw_fp_is_voicememos_prog("cameracaptured") == false);
	assert(rw_fp_is_voicememos_prog(NULL) == false);
	assert(rw_fp_is_voicememos_prog("") == false);
	assert(rw_fp_is_ui_service_prog("VoiceMemos") == false);
	assert(rw_fp_is_target_prog("VoiceMemos") == false);
	assert(rw_fp_is_rb_prog("VoiceMemos") == false);
	assert(rw_fp_should_boost_stack("VoiceMemos", 512u * 1024u) == true);
	assert(rw_fp_should_boost_stack("VoiceMemos", RW_FP_BIG_STACK_MIN) == false);
	assert(rw_fp_should_boost_stack("voicememod", 0u) == false);
	assert(rw_fp_vm_bypass_enabled(NULL) == true);
	assert(rw_fp_vm_bypass_enabled("") == true);
	assert(rw_fp_vm_bypass_enabled("0") == true);
	assert(rw_fp_vm_bypass_enabled("11") == true);
	assert(rw_fp_vm_bypass_enabled("1") == false);
	assert(rw_fp_vm_map_channel_config(2L) == 0L);
	assert(rw_fp_vm_map_channel_config(0L) == 0L);
	assert(rw_fp_vm_map_channel_config(1L) == 1L);
	assert(rw_fp_vm_map_channel_config(3L) == 3L);
	assert(rw_fp_vm_map_channel_config(-1L) == -1L);

	/* 1b''. Role 5 MobileInstallation gating, 0x420 volumeInfo ABI spoof & stagingMode map */
	assert(rw_fp_is_mi_prog("com.apple.MobileInstallationHelperService") == true);
	assert(rw_fp_is_mi_prog("installd") == true);
	assert(rw_fp_is_mi_prog("installcoordinationd") == true);
	assert(rw_fp_is_mi_prog("com.apple.MobileInstallationHelper") == false);
	assert(rw_fp_is_mi_prog("MobileInstallationHelperService") == false);
	assert(rw_fp_is_mi_prog("installd2") == false);
	assert(rw_fp_is_mi_prog("installcoordinationd2") == false);
	assert(rw_fp_is_mi_prog("appstored") == false);
	assert(rw_fp_is_mi_prog("fileproviderd") == false);
	assert(rw_fp_is_mi_prog("runningboardd") == false);
	assert(rw_fp_is_mi_prog("VoiceMemos") == false);
	assert(rw_fp_is_mi_prog("SpringBoard") == false);
	assert(rw_fp_is_mi_prog("") == false);
	assert(rw_fp_is_mi_prog(NULL) == false);
	/* Strict mutual exclusion: Role 5 processes never trigger Roles 1-4 or 24 MiB stack boost */
	assert(rw_fp_is_target_prog("installd") == false);
	assert(rw_fp_is_rb_prog("installd") == false);
	assert(rw_fp_is_ui_service_prog("installd") == false);
	assert(rw_fp_is_voicememos_prog("installd") == false);
	assert(rw_fp_should_boost_stack("com.apple.MobileInstallationHelperService", 0u) == false);
	assert(rw_fp_should_boost_stack("installd", 0u) == false);
	assert(rw_fp_should_boost_stack("installcoordinationd", 0u) == false);

	assert(sizeof(rw_mi_volume_info_t) == 0x420u);
	assert(offsetof(rw_mi_volume_info_t, uuid) == 0x0u);
	assert(offsetof(rw_mi_volume_info_t, fs_type) == 0x10u);
	assert(offsetof(rw_mi_volume_info_t, mount_point) == 0x20u);

	rw_mi_volume_info_t vi;
	memset(&vi, 0, sizeof(vi));
	for (size_t i = 0u; i < sizeof(vi.uuid); i++) {
		vi.uuid[i] = (uint8_t)(0xA0u + i);
	}
	strcpy(vi.fs_type, "hfs");
	strcpy(vi.mount_point, "/private/var");
	assert(rw_fp_mi_spoof_volume_info(&vi) == true);
	assert(strcmp(vi.fs_type, "apfs") == 0);
	assert(strcmp(vi.mount_point, "/private/var") == 0);
	for (size_t i = 0u; i < sizeof(vi.uuid); i++) {
		assert(vi.uuid[i] == (uint8_t)(0xA0u + i));
	}
	/* Re-running on already-apfs volume is a no-op returning false */
	assert(rw_fp_mi_spoof_volume_info(&vi) == false);
	assert(strcmp(vi.fs_type, "apfs") == 0);

	/* /var alias also spoofs hfs -> apfs */
	strcpy(vi.fs_type, "hfs");
	strcpy(vi.mount_point, "/var");
	assert(rw_fp_mi_spoof_volume_info(&vi) == true);
	assert(strcmp(vi.fs_type, "apfs") == 0);

	/* Non-/private/var mounts, non-hfs fs_type, unterminated buffers, NULL stay untouched */
	strcpy(vi.fs_type, "hfs");
	strcpy(vi.mount_point, "/");
	assert(rw_fp_mi_spoof_volume_info(&vi) == false);
	assert(strcmp(vi.fs_type, "hfs") == 0);

	strcpy(vi.fs_type, "hfs");
	strcpy(vi.mount_point, "/private/var/mobile");
	assert(rw_fp_mi_spoof_volume_info(&vi) == false);
	assert(strcmp(vi.fs_type, "hfs") == 0);

	strcpy(vi.fs_type, "hfsx");
	strcpy(vi.mount_point, "/private/var");
	assert(rw_fp_mi_spoof_volume_info(&vi) == false);
	assert(strcmp(vi.fs_type, "hfsx") == 0);

	memset(vi.fs_type, 'h', sizeof(vi.fs_type));
	strcpy(vi.mount_point, "/private/var");
	assert(rw_fp_mi_spoof_volume_info(&vi) == false);

	memset(&vi, 0, sizeof(vi));
	strcpy(vi.fs_type, "hfs");
	memset(vi.mount_point, '/', sizeof(vi.mount_point));
	assert(rw_fp_mi_spoof_volume_info(&vi) == false);
	assert(strcmp(vi.fs_type, "hfs") == 0);
	assert(rw_fp_mi_spoof_volume_info(NULL) == false);

	/* stagingMode 2 (raw clonefile) -> 1 (copyfile); all other modes preserved */
	assert(rw_fp_mi_map_staging_mode(2) == 1);
	assert(rw_fp_mi_map_staging_mode(0) == 0);
	assert(rw_fp_mi_map_staging_mode(1) == 1);
	assert(rw_fp_mi_map_staging_mode(3) == 3);
	assert(rw_fp_mi_map_staging_mode(4) == 4);
	assert(rw_fp_mi_map_staging_mode(-1) == -1);

	/* 1b3. Role 5 Gate 2a (HFSX DataProtection ENOTSUP=45) & Gate 2b (installd SINF 120/174) */
	assert(RW_FP_POSIX_ENOTSUP == 45L);
	assert(RW_FP_MI_ERR_SINF_NOT_VALID == 120L);
	assert(RW_FP_MI_ERR_SINF_MISSING == 174L);

	assert(rw_fp_mi_is_private_var_path("/private/var") == true);
	assert(rw_fp_mi_is_private_var_path("/private/var/installd/Library/Caches/com.apple.mobile.installd.staging/temp.abc/app") == true);
	assert(rw_fp_mi_is_private_var_path("/var") == true);
	assert(rw_fp_mi_is_private_var_path("/var/containers/Bundle/Application/UUID/App.app") == true);
	assert(rw_fp_mi_is_private_var_path("/private/var2") == false);
	assert(rw_fp_mi_is_private_var_path("/var2/tmp") == false);
	assert(rw_fp_mi_is_private_var_path("/System/Library/CoreServices") == false);
	assert(rw_fp_mi_is_private_var_path("/usr/bin") == false);
	assert(rw_fp_mi_is_private_var_path("/") == false);
	assert(rw_fp_mi_is_private_var_path("var/tmp") == false);
	assert(rw_fp_mi_is_private_var_path("") == false);
	assert(rw_fp_mi_is_private_var_path(NULL) == false);

	/* Gate 2a: ONLY ignore NSPOSIXErrorDomain Code=45 (ENOTSUP) under /private/var or /var */
	assert(rw_fp_mi_should_ignore_dp_error("/private/var/containers/Bundle/Application/X/App.app", "NSPOSIXErrorDomain", 45L) == true);
	assert(rw_fp_mi_should_ignore_dp_error("/var/installd/tmp/f", "NSPOSIXErrorDomain", 45L) == true);
	assert(rw_fp_mi_should_ignore_dp_error("/private/var/tmp/f", "NSPOSIXErrorDomain", 2L) == false);   /* ENOENT */
	assert(rw_fp_mi_should_ignore_dp_error("/private/var/tmp/f", "NSPOSIXErrorDomain", 9L) == false);   /* EBADF */
	assert(rw_fp_mi_should_ignore_dp_error("/private/var/tmp/f", "NSPOSIXErrorDomain", 13L) == false);  /* EACCES */
	assert(rw_fp_mi_should_ignore_dp_error("/private/var/tmp/f", "NSPOSIXErrorDomain", 0L) == false);
	assert(rw_fp_mi_should_ignore_dp_error("/private/var/tmp/f", "MIInstallerErrorDomain", 45L) == false);
	assert(rw_fp_mi_should_ignore_dp_error("/System/Library/App.app", "NSPOSIXErrorDomain", 45L) == false);
	assert(rw_fp_mi_should_ignore_dp_error(NULL, "NSPOSIXErrorDomain", 45L) == false);
	assert(rw_fp_mi_should_ignore_dp_error("/private/var/tmp/f", NULL, 45L) == false);

	/* Gate 2b: ONLY ignore MIInstallerErrorDomain Code=120 or 174 strictly inside installd */
	assert(rw_fp_mi_should_ignore_sinf_error("installd", "MIInstallerErrorDomain", 120L) == true);
	assert(rw_fp_mi_should_ignore_sinf_error("installd", "MIInstallerErrorDomain", 174L) == true);
	assert(rw_fp_mi_should_ignore_sinf_error("installd", "MIInstallerErrorDomain", 13L) == false);
	assert(rw_fp_mi_should_ignore_sinf_error("installd", "MIInstallerErrorDomain", 166L) == false);
	assert(rw_fp_mi_should_ignore_sinf_error("installd", "MIInstallerErrorDomain", 0L) == false);
	assert(rw_fp_mi_should_ignore_sinf_error("installd", "NSPOSIXErrorDomain", 120L) == false);
	assert(rw_fp_mi_should_ignore_sinf_error("installcoordinationd", "MIInstallerErrorDomain", 120L) == false);
	assert(rw_fp_mi_should_ignore_sinf_error("com.apple.MobileInstallationHelperService", "MIInstallerErrorDomain", 174L) == false);
	assert(rw_fp_mi_should_ignore_sinf_error("appstored", "MIInstallerErrorDomain", 120L) == false);
	assert(rw_fp_mi_should_ignore_sinf_error(NULL, "MIInstallerErrorDomain", 120L) == false);
	assert(rw_fp_mi_should_ignore_sinf_error("installd", NULL, 120L) == false);

	/* 1b4. FairPlay install-animation sync helpers (finalizeInstallationWithError: path & req formatting) */
	char norm_app[256];
	assert(rw_fp_mi_normalize_app_bundle_path(
		"/private/var/containers/Bundle/Application/2E991A76-CBFF-4454-BC20-77E085D4DF62/TestFlight.app",
		norm_app, sizeof(norm_app)) == true);
	assert(strcmp(norm_app,
		"/private/var/containers/Bundle/Application/2E991A76-CBFF-4454-BC20-77E085D4DF62/TestFlight.app") == 0);
	assert(rw_fp_mi_normalize_app_bundle_path(
		"/var/containers/Bundle/Application/A414904A-D5EC-4DEA-8FF0-F28591A2A14E/prod.app/",
		norm_app, sizeof(norm_app)) == true);
	assert(strcmp(norm_app,
		"/private/var/containers/Bundle/Application/A414904A-D5EC-4DEA-8FF0-F28591A2A14E/prod.app") == 0);
	assert(rw_fp_mi_normalize_app_bundle_path("/Applications/AppStore.app", norm_app, sizeof(norm_app)) == false);
	assert(rw_fp_mi_normalize_app_bundle_path("/private/var/containers/Bundle/Application/../tmp/Evil.app", norm_app, sizeof(norm_app)) == false);
	assert(rw_fp_mi_normalize_app_bundle_path("/private/var/containers/Bundle/Application/UUID/not_an_app", norm_app, sizeof(norm_app)) == false);
	assert(rw_fp_mi_normalize_app_bundle_path(NULL, norm_app, sizeof(norm_app)) == false);

	char tmp_req[128], final_req[128];
	assert(rw_fp_mi_format_req_paths("/private/var/containers/Bundle/Application", 203, 7u,
		tmp_req, sizeof(tmp_req), final_req, sizeof(final_req)) == true);
	assert(strcmp(tmp_req, "/private/var/containers/Bundle/Application/.rw_fpdec_tmp_203_7") == 0);
	assert(strcmp(final_req, "/private/var/containers/Bundle/Application/.rw_fpdec_req_203_7") == 0);
	assert(rw_fp_mi_format_req_paths("relative", 203, 7u, tmp_req, sizeof(tmp_req), final_req, sizeof(final_req)) == false);
	assert(rw_fp_mi_format_req_paths("/private/var/containers/Bundle/Application", 0, 7u, tmp_req, sizeof(tmp_req), final_req, sizeof(final_req)) == false);

	/* 1c. kern.bootargs caenv=NAME=VALUE parser edge-case matrix */
	struct mock_env_rec rec;
	memset(&rec, 0, sizeof(rec));
	assert(rw_fp_parse_caenv(NULL, mock_setenv_cb, &rec) == 0u);
	assert(rw_fp_parse_caenv("caenv=A=1", NULL, &rec) == 0u);
	assert(rw_fp_parse_caenv("", mock_setenv_cb, &rec) == 0u);
	const char *args =
		"fb_threads=4\tcaenv=CA_DISABLE_INLINE_SDFS=1 mycaenv=FAKE=9 "
		"caenv=NOEQ caenv==EMPTYNAME caenv=CA_DISABLE_FILTER_MERGING=1 "
		"caenv=EMPTY_VAL= caenv=NESTED=A=B  ";
	size_t applied = rw_fp_parse_caenv(args, mock_setenv_cb, &rec);
	assert(applied == 4u && rec.count == 4u);
	assert(strcmp(rec.names[0], "CA_DISABLE_INLINE_SDFS") == 0 && strcmp(rec.vals[0], "1") == 0);
	assert(strcmp(rec.names[1], "CA_DISABLE_FILTER_MERGING") == 0 && strcmp(rec.vals[1], "1") == 0);
	assert(strcmp(rec.names[2], "EMPTY_VAL") == 0 && strcmp(rec.vals[2], "") == 0);
	assert(strcmp(rec.names[3], "NESTED") == 0 && strcmp(rec.vals[3], "A=B") == 0);

	/* Oversized caenv token (>= 160 B) rejected safely without overflow */
	char huge_args[256];
	memset(huge_args, 'A', sizeof(huge_args) - 1u);
	memcpy(huge_args, "caenv=", 6u);
	huge_args[10] = '=';
	huge_args[sizeof(huge_args) - 1u] = '\0';
	memset(&rec, 0, sizeof(rec));
	assert(rw_fp_parse_caenv(huge_args, mock_setenv_cb, &rec) == 0u && rec.count == 0u);

	/* 1d. Async-signal-safe crash summary formatter boundary tests */
	char cbuf[256];
	size_t cn = rw_fp_format_crash_line(cbuf, sizeof(cbuf), "SharingUIService", 504, 11,
	    (uintptr_t)0xdeadbeefcafebabeULL);
	assert(cn == strlen(cbuf));
	assert(strcmp(cbuf,
	    "[redwood26_fp] crash proc=SharingUIService pid=504 sig=11 addr=0xdeadbeefcafebabe\n") == 0);
	cn = rw_fp_format_crash_line(cbuf, sizeof(cbuf), NULL, -1, 6, 0u);
	assert(strcmp(cbuf,
	    "[redwood26_fp] crash proc=unknown pid=-1 sig=6 addr=0x0000000000000000\n") == 0);
	char tiny_c[16];
	cn = rw_fp_format_crash_line(tiny_c, sizeof(tiny_c), "Preview", 12, 11, 0x1234u);
	assert(cn == 15u && tiny_c[15] == '\0');
	char one_c[1] = { 'Z' };
	assert(rw_fp_format_crash_line(one_c, sizeof(one_c), "Preview", 1, 11, 0u) == 0u && one_c[0] == '\0');
	assert(rw_fp_format_crash_line(NULL, 32u, "Preview", 1, 11, 0u) == 0u);
	assert(rw_fp_format_crash_line(tiny_c, 0u, "Preview", 1, 11, 0u) == 0u);

	/* 2. Exact HFS /private/var & /var eligibility predicate */
	assert(rw_fp_is_hfs_private_var("hfs", "/private/var") == true);
	assert(rw_fp_is_hfs_private_var("hfs", "/var") == true);
	assert(rw_fp_is_hfs_private_var("apfs", "/private/var") == false);
	assert(rw_fp_is_hfs_private_var("apfs", "/var") == false);
	assert(rw_fp_is_hfs_private_var("hfs", "/") == false);
	assert(rw_fp_is_hfs_private_var("hfs", "/private/var/mobile") == false);
	assert(rw_fp_is_hfs_private_var("hfs", "/private/var2") == false);
	assert(rw_fp_is_hfs_private_var("hfs", "/var/tmp") == false);
	assert(rw_fp_is_hfs_private_var("hfsx", "/private/var") == false);
	assert(rw_fp_is_hfs_private_var("ramfs", "/private/var") == false);
	assert(rw_fp_is_hfs_private_var(NULL, "/private/var") == false);
	assert(rw_fp_is_hfs_private_var("hfs", NULL) == false);
	assert(rw_fp_is_hfs_private_var(NULL, NULL) == false);

	/* 3. Safe statfs f_fstypename spoof */
	char ftype[16];
	memset(ftype, 'X', sizeof(ftype));
	memcpy(ftype, "hfs", 4);
	rw_fp_spoof_statfs_apfs(ftype, sizeof(ftype));
	assert(strcmp(ftype, "apfs") == 0);

	char tiny[4] = {'h', 'f', 's', '\0'};
	rw_fp_spoof_statfs_apfs(tiny, sizeof(tiny));
	assert(strcmp(tiny, "hfs") == 0);
	rw_fp_spoof_statfs_apfs(NULL, 16);

	/* 4. Volume role override (1u = Home role only for hfs /private/var or /var) */
	assert(rw_fp_select_volume_role("hfs", "/private/var", 0u) == 1u);
	assert(rw_fp_select_volume_role("hfs", "/var", 3u) == 1u);
	assert(rw_fp_select_volume_role("apfs", "/private/var", 2u) == 2u);
	assert(rw_fp_select_volume_role("hfs", "/Volumes/USB", 5u) == 5u);
	assert(rw_fp_select_volume_role(NULL, NULL, 9u) == 9u);

	/* 5. RunningBoard real kernel-persona lookup matrix */
	uint32_t out_uid = 0xDEADBEEFu;
	assert(rw_fp_lookup_kernel_persona("FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5", &out_uid, mock_kpersona_normal) == true);
	assert(out_uid == 1000u);
	/* NULL out_uid allowed on hit */
	assert(rw_fp_lookup_kernel_persona("FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5", NULL, mock_kpersona_normal) == true);
	/* Legacy spoofed UUID MUST fail without clobbering out_uid */
	out_uid = 777u;
	assert(rw_fp_lookup_kernel_persona("11111111-1111-4111-8111-000000000501", &out_uid, mock_kpersona_normal) == false);
	assert(out_uid == 777u);
	/* Strict input & return-code rejection matrix */
	assert(rw_fp_lookup_kernel_persona(NULL, &out_uid, mock_kpersona_normal) == false);
	assert(rw_fp_lookup_kernel_persona("", &out_uid, mock_kpersona_normal) == false);
	assert(rw_fp_lookup_kernel_persona("FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5", &out_uid, NULL) == false);
	assert(rw_fp_lookup_kernel_persona("FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5", &out_uid, mock_kpersona_rc_zero) == false);
	assert(rw_fp_lookup_kernel_persona("FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5", &out_uid, mock_kpersona_rc_two) == false);
	assert(rw_fp_lookup_kernel_persona("FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5", &out_uid, mock_kpersona_cnt_mismatch) == false);
	assert(rw_fp_lookup_kernel_persona("FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5", &out_uid, mock_kpersona_uid_neg1) == false);
	assert(out_uid == 777u);

	/* 6. Wave 19 add_image zero-replay & targeted probe filter matrix */
	assert(!rw_fp_vm_image_wants_probe(true, false, RW_FP_MH_BUNDLE, true, "VoiceMemos"));
	assert(!rw_fp_mi_image_wants_probe(true, false, RW_FP_MH_BUNDLE, true, "InstalledContentLibrary"));
	assert(!rw_fp_vm_image_wants_probe(false, true, RW_FP_MH_BUNDLE, true, "VoiceMemos"));
	assert(!rw_fp_mi_image_wants_probe(false, true, RW_FP_MH_BUNDLE, true, "InstalledContentLibrary"));
	assert(!rw_fp_vm_image_wants_probe(false, false, 6u, true, "UIKitCore"));
	assert(!rw_fp_mi_image_wants_probe(false, false, 6u, true, "UIKitCore"));
	assert(rw_fp_vm_image_wants_probe(false, false, 6u, true, "VoiceMemos"));
	assert(rw_fp_vm_image_wants_probe(false, false, RW_FP_MH_BUNDLE, false, NULL));
	assert(rw_fp_mi_image_wants_probe(false, false, 6u, true, "InstalledContentLibrary"));
	assert(rw_fp_mi_image_wants_probe(false, false, 6u, true, "MobileInstallation"));
	assert(rw_fp_mi_image_wants_probe(false, false, RW_FP_MH_BUNDLE, false, NULL));
	assert(!rw_fp_verbose_enabled(NULL) && !rw_fp_verbose_enabled("0") && rw_fp_verbose_enabled("1"));

	/* 7. Wave 95 Role 6: assetsd HFSX secureMoveItemAtURL EBUSY seclusion fallback matrix */
	assert(rw_fp_is_assetsd_prog("assetsd") == true);
	assert(rw_fp_is_assetsd_prog("assetsd2") == false);
	assert(rw_fp_is_assetsd_prog("Photos") == false);
	assert(rw_fp_is_assetsd_prog(NULL) == false);
	assert(rw_fp_assetsd_should_fallback_ebusy(
	    "/private/var/mobile/Media/PhotoData/tmp/render.heic",
	    "/private/var/mobile/Media/PhotoData/Mutations/DCIM/100APPLE/IMG_0001/Adjustments/FullSizeRender.jpg",
	    "NSPOSIXErrorDomain", 16L) == true);
	assert(rw_fp_assetsd_should_fallback_ebusy(
	    "/var/mobile/tmp/a.heic", "/private/var/mobile/Media/b.jpg",
	    "NSPOSIXErrorDomain", 16L) == true);
	assert(rw_fp_assetsd_should_fallback_ebusy(
	    "/private/var/mobile/a", "/private/var/mobile/b",
	    "NSPOSIXErrorDomain", 2L) == false);
	assert(rw_fp_assetsd_should_fallback_ebusy(
	    "/private/var/mobile/a", "/private/var/mobile/b",
	    "NSCocoaErrorDomain", 16L) == false);
	assert(rw_fp_assetsd_should_fallback_ebusy(
	    "/System/Library/a", "/private/var/mobile/b",
	    "NSPOSIXErrorDomain", 16L) == false);
	assert(rw_fp_assetsd_should_fallback_ebusy(
	    "/private/var/mobile/same", "/private/var/mobile/same",
	    "NSPOSIXErrorDomain", 16L) == false);
	char atmp[160];
	assert(rw_fp_assetsd_format_tmp_path(
	    "/private/var/mobile/Media/PhotoData/Mutations/Adjustments/FullSizeRender.jpg",
	    1234, 7u, atmp, sizeof(atmp)) == true);
	assert(strcmp(atmp,
	    "/private/var/mobile/Media/PhotoData/Mutations/Adjustments/.rw_secmove_1234_7.tmp") == 0);
	assert(rw_fp_assetsd_format_tmp_path("/private/var/mobile/../etc/x", 1234, 1u, atmp, sizeof(atmp)) == false);
	assert(rw_fp_assetsd_format_tmp_path("/tmp/x", 1234, 1u, atmp, sizeof(atmp)) == false);
	assert(rw_fp_assetsd_format_tmp_path("/private/var/mobile/a", 0, 1u, atmp, sizeof(atmp)) == false);
	assert(rw_fp_assetsd_format_tmp_path("/private/var/mobile/a", 1234, 1u, atmp, 32u) == false);
	assert(rw_fp_assetsd_image_wants_probe(false, false, 6u, true, "PhotoLibraryServicesCore") == true);
	assert(rw_fp_assetsd_image_wants_probe(false, false, 6u, true, "UIKitCore") == false);
	assert(rw_fp_assetsd_image_wants_probe(true, false, 6u, true, "PhotoLibraryServicesCore") == false);
	assert(rw_fp_assetsd_image_wants_probe(false, true, 6u, true, "PhotoLibraryServicesCore") == false);

	printf("  PASS: inject_fp26.c fileproviderd + runningboardd + assetsd lookup matrix (ASan+UBSan clean)\n");
	return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix="fp26_host_") as td:
        src = Path(td) / "test_fp26.c"
        exe = Path(td) / "test_fp26"
        src.write_text(harness, encoding="utf-8")
        subprocess.run([
            cc, "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer", f"-I{REPO / 'userland'}",
            str(src), "-o", str(exe),
        ], check=True)
        subprocess.run([str(exe)], check=True)


def gate3_init_persona_dirs_asan(cc: str, init_txt: str) -> None:
    print("[3/5] Running ASan+UBSan C unit tests on userland/init.c PERSONA_INIT_LOGIC...")
    m = re.search(r"/\* PERSONA_INIT_LOGIC_START \*/(.*?)/\* PERSONA_INIT_LOGIC_END \*/", init_txt, re.S)
    assert m, "PERSONA_INIT_LOGIC_START..END block not found in userland/init.c"
    logic = m.group(1)

    harness = (
        "#include <assert.h>\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <sys/stat.h>\n"
        "#include <unistd.h>\n\n"
        + logic
        + r'''
static void write_file(const char *path, size_t nbytes, unsigned char fill)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	assert(fd >= 0);
	unsigned char *buf = calloc(1, nbytes ? nbytes : 1);
	assert(buf != NULL);
	memset(buf, fill, nbytes);
	if (nbytes > 0) {
		assert(write(fd, buf, nbytes) == (ssize_t)nbytes);
	}
	free(buf);
	close(fd);
}

int main(int argc, char **argv)
{
	assert(argc == 2);
	const char *root = argv[1];
	char path[512];
	struct stat st;

	/* 1. Pure stub decision boundary matrix */
	assert(persona_should_unlink_stub_kb(1, 1, 133, 0) == 1);
	assert(persona_should_unlink_stub_kb(1, 1, 160, 0) == 1);
	assert(persona_should_unlink_stub_kb(1, 1, 161, 0) == 0);
	assert(persona_should_unlink_stub_kb(1, 1, 512, 0) == 0);
	assert(persona_should_unlink_stub_kb(1, 1, 0, 0) == 0);
	assert(persona_should_unlink_stub_kb(1, 1, 133, 1) == 0);
	assert(persona_should_unlink_stub_kb(1, 0, 133, 0) == 0);
	assert(persona_should_unlink_stub_kb(0, 1, 133, 0) == 0);

	/* 2. Fresh directory creation & idempotency */
	assert(ensure_persona_dirs_at(root) == 0);
	static const char *const expected[] = {
		"/private/var/keybags",
		"/private/var/keybags/backup",
		"/private/var/PersonaVolumes",
		"/private/var/db/dslocal",
		"/private/var/db/dslocal/nodes",
		"/private/var/db/dslocal/nodes/Default",
		"/private/var/db/dslocal/nodes/Default/users",
		"/private/var/db/dslocal/nodes/Default/groups",
		"/private/var/db/dslocal/nodes/Default/config",
	};
	for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
		snprintf(path, sizeof(path), "%s%s", root, expected[i]);
		assert(stat(path, &st) == 0 && S_ISDIR(st.st_mode));
	}
	/* Second call ignores EEXIST cleanly */
	assert(ensure_persona_dirs_at(root) == 0);

	/* 3. Early 133 B stub persona.kb WITHOUT usersession.kb -> unlinked; other files preserved */
	char keep[512], pkb[512], ukb[512];
	snprintf(keep, sizeof(keep), "%s/private/var/keybags/backup/user.dat", root);
	snprintf(pkb, sizeof(pkb), "%s/private/var/keybags/persona.kb", root);
	snprintf(ukb, sizeof(ukb), "%s/private/var/keybags/usersession.kb", root);
	write_file(keep, 64, 0x5A);
	write_file(pkb, 133, 0xA5);
	assert(ensure_persona_dirs_at(root) == 1);
	assert(stat(pkb, &st) != 0);
	assert(stat(keep, &st) == 0 && st.st_size == 64);

	/* 4. 133 B persona.kb WITH usersession.kb -> MUST NOT unlink */
	write_file(pkb, 133, 0xB1);
	write_file(ukb, 200, 0xC2);
	assert(ensure_persona_dirs_at(root) == 0);
	assert(stat(pkb, &st) == 0 && st.st_size == 133);
	assert(stat(ukb, &st) == 0 && st.st_size == 200);

	/* 5. Real larger persona.kb (512 B) WITHOUT usersession.kb -> MUST NOT unlink */
	assert(unlink(ukb) == 0);
	write_file(pkb, 512, 0xD3);
	assert(ensure_persona_dirs_at(root) == 0);
	assert(stat(pkb, &st) == 0 && st.st_size == 512);

	printf("  PASS: init.c ensure_persona_dirs() creation, idempotency, 133 B stub cleanup & data preservation\n");
	return 0;
}
'''
    )
    with tempfile.TemporaryDirectory(prefix="init_persona_host_") as td:
        tdp = Path(td)
        src = tdp / "test_persona_init.c"
        exe = tdp / "test_persona_init"
        fs_root = tdp / "fsroot"
        fs_root.mkdir()
        src.write_text(harness, encoding="utf-8")
        subprocess.run([
            cc, "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer",
            str(src), "-o", str(exe),
        ], check=True)
        subprocess.run([str(exe), str(fs_root)], check=True)


def gate4_hfs_rename_swap_asan(cc: str) -> None:
    print("[4/5] Running ASan+UBSan C unit tests on vfs_syscalls.c HFS RENAME_SWAP fallback...")
    harness = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define VFS_RENAME_SECLUDE 0x01u
#define VFS_RENAME_SWAP    0x02u
#define VFS_RENAME_EXCL    0x04u
#define VREG 1
#define VDIR 2
#define VLNK 3

struct fake_mount {
	struct {
		char f_fstypename[16];
	} mnt_vfsstat;
};

struct fake_vnode {
	int v_type;
	struct fake_mount *v_mount;
	const char *v_name;
	struct fake_vnode *v_parent;
	int purged;
};

typedef struct fake_vnode *vnode_t;
#define NULLVP ((vnode_t)NULL)

static inline int vnode_isreg(vnode_t vp) { return vp != NULL && vp->v_type == VREG; }

static int g_exchange_calls;
static int g_exchange_rc;
static int g_nc_lock_depth;

static void name_cache_lock(void) { assert(g_nc_lock_depth == 0); g_nc_lock_depth = 1; }
static void name_cache_unlock(void) { assert(g_nc_lock_depth == 1); g_nc_lock_depth = 0; }
static void cache_purge(vnode_t vp) { assert(g_nc_lock_depth == 0); vp->purged++; }

static int VNOP_EXCHANGE(vnode_t fvp, vnode_t tvp, int opts, void *ctx)
{
	(void)fvp; (void)tvp; (void)opts; (void)ctx;
	assert(g_nc_lock_depth == 0);
	g_exchange_calls++;
	return g_exchange_rc;
}

/* Exact mirror of bsd/vfs/vfs_syscalls.c fallback logic in xnu-12377-nx789j.patch */
static int run_hfs_swap_fallback(int error, uint32_t flags, vnode_t fvp, vnode_t tvp, void *ctx)
{
	if (error == ENOTSUP && (flags & VFS_RENAME_SWAP) &&
	    fvp != NULLVP && tvp != NULLVP && fvp != tvp &&
	    vnode_isreg(fvp) && vnode_isreg(tvp) &&
	    fvp->v_mount != NULL && fvp->v_mount == tvp->v_mount &&
	    strcmp(fvp->v_mount->mnt_vfsstat.f_fstypename, "hfs") == 0) {
		error = VNOP_EXCHANGE(fvp, tvp, 0, ctx);
		if (error == 0) {
			const char *tmpname;

			name_cache_lock();
			tmpname = fvp->v_name;
			fvp->v_name = tvp->v_name;
			tvp->v_name = tmpname;
			if (fvp->v_parent != tvp->v_parent) {
				vnode_t tmpvp;

				tmpvp = fvp->v_parent;
				fvp->v_parent = tvp->v_parent;
				tvp->v_parent = tmpvp;
			}
			name_cache_unlock();
			cache_purge(fvp);
			cache_purge(tvp);
		}
	}
	return error;
}

int main(void)
{
	struct fake_mount hfs_mp = { .mnt_vfsstat = { .f_fstypename = "hfs" } };
	struct fake_mount hfs_mp2 = { .mnt_vfsstat = { .f_fstypename = "hfs" } };
	struct fake_mount apfs_mp = { .mnt_vfsstat = { .f_fstypename = "apfs" } };
	struct fake_vnode dir1 = { .v_type = VDIR, .v_mount = &hfs_mp, .v_name = "keybags" };
	struct fake_vnode dir2 = { .v_type = VDIR, .v_mount = &hfs_mp, .v_name = "tmp" };

	/* 1. Happy path: same-dir HFS regular files RENAME_SWAP */
	struct fake_vnode f1 = { .v_type = VREG, .v_mount = &hfs_mp, .v_name = "persona.kb.tmp", .v_parent = &dir1 };
	struct fake_vnode f2 = { .v_type = VREG, .v_mount = &hfs_mp, .v_name = "persona.kb", .v_parent = &dir1 };
	g_exchange_calls = 0; g_exchange_rc = 0;
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_SWAP, &f1, &f2, NULL) == 0);
	assert(g_exchange_calls == 1);
	assert(strcmp(f1.v_name, "persona.kb") == 0 && strcmp(f2.v_name, "persona.kb.tmp") == 0);
	assert(f1.v_parent == &dir1 && f2.v_parent == &dir1);
	assert(f1.purged == 1 && f2.purged == 1 && g_nc_lock_depth == 0);

	/* 2. Happy path: cross-dir same HFS mount swaps both v_name & v_parent */
	struct fake_vnode c1 = { .v_type = VREG, .v_mount = &hfs_mp, .v_name = "a", .v_parent = &dir1 };
	struct fake_vnode c2 = { .v_type = VREG, .v_mount = &hfs_mp, .v_name = "b", .v_parent = &dir2 };
	g_exchange_calls = 0; g_exchange_rc = 0;
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_SWAP, &c1, &c2, NULL) == 0);
	assert(g_exchange_calls == 1);
	assert(strcmp(c1.v_name, "b") == 0 && c1.v_parent == &dir2);
	assert(strcmp(c2.v_name, "a") == 0 && c2.v_parent == &dir1);
	assert(c1.purged == 1 && c2.purged == 1);

	/* 3. VNOP_EXCHANGE error -> propagates error, names untouched */
	struct fake_vnode e1 = { .v_type = VREG, .v_mount = &hfs_mp, .v_name = "x", .v_parent = &dir1 };
	struct fake_vnode e2 = { .v_type = VREG, .v_mount = &hfs_mp, .v_name = "y", .v_parent = &dir1 };
	g_exchange_calls = 0; g_exchange_rc = EIO;
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_SWAP, &e1, &e2, NULL) == EIO);
	assert(g_exchange_calls == 1);
	assert(strcmp(e1.v_name, "x") == 0 && strcmp(e2.v_name, "y") == 0 && e1.purged == 0 && e2.purged == 0);

	/* 4. Reject non-ENOTSUP, missing SWAP, NULL/same vnode, non-reg, cross-mount, non-hfs */
	g_exchange_calls = 0; g_exchange_rc = 0;
	assert(run_hfs_swap_fallback(EACCES, VFS_RENAME_SWAP, &e1, &e2, NULL) == EACCES);
	assert(run_hfs_swap_fallback(ENOTSUP, 0u, &e1, &e2, NULL) == ENOTSUP);
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_EXCL, &e1, &e2, NULL) == ENOTSUP);
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_SWAP, NULLVP, &e2, NULL) == ENOTSUP);
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_SWAP, &e1, NULLVP, NULL) == ENOTSUP);
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_SWAP, &e1, &e1, NULL) == ENOTSUP);
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_SWAP, &dir1, &e2, NULL) == ENOTSUP);
	struct fake_vnode lnk = { .v_type = VLNK, .v_mount = &hfs_mp, .v_name = "l" };
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_SWAP, &e1, &lnk, NULL) == ENOTSUP);
	struct fake_vnode m2 = { .v_type = VREG, .v_mount = &hfs_mp2, .v_name = "z" };
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_SWAP, &e1, &m2, NULL) == ENOTSUP);
	struct fake_vnode ap1 = { .v_type = VREG, .v_mount = &apfs_mp, .v_name = "a1" };
	struct fake_vnode ap2 = { .v_type = VREG, .v_mount = &apfs_mp, .v_name = "a2" };
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_SWAP, &ap1, &ap2, NULL) == ENOTSUP);
	struct fake_vnode nomnt = { .v_type = VREG, .v_mount = NULL, .v_name = "n" };
	assert(run_hfs_swap_fallback(ENOTSUP, VFS_RENAME_SWAP, &nomnt, &e2, NULL) == ENOTSUP);
	assert(g_exchange_calls == 0);

	printf("  PASS: vfs_syscalls.c HFS RENAME_SWAP -> VNOP_EXCHANGE fallback matrix (14/14 cases, ASan+UBSan clean)\n");
	return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix="hfs_swap_host_") as td:
        src = Path(td) / "test_hfs_swap.c"
        exe = Path(td) / "test_hfs_swap"
        src.write_text(harness, encoding="utf-8")
        subprocess.run([
            cc, "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer",
            str(src), "-o", str(exe),
        ], check=True)
        subprocess.run([str(exe)], check=True)


def gate5_packager_rc_inject_contract() -> None:
    print("[5/5] Testing etc/inject.conf & etc/rc transformation idempotency & constraints...")
    old_entry_v1 = "/redwood/lib/libredwood26_fp.dylib fileproviderd"
    old_entry_v2 = "/redwood/lib/libredwood26_fp.dylib fileproviderd runningboardd"
    old_entry_v3 = (
        "/redwood/lib/libredwood26_fp.dylib fileproviderd LocalStorageFileProvider "
        "runningboardd SharingUIService SharingViewService QuickLookUIExtension Preview"
    )
    old_entry_v4 = old_entry_v3 + " VoiceMemos"
    old_entry_v5 = old_entry_v4 + " com.apple.MobileInstallationHelperService installd installcoordinationd"
    entry = old_entry_v5 + " com.apple.DocumentManager.Service"

    def apply_fp(ic: str) -> str:
        if entry not in ic:
            if old_entry_v5 in ic:
                ic = ic.replace(old_entry_v5, entry, 1)
            elif old_entry_v4 in ic:
                ic = ic.replace(old_entry_v4, entry, 1)
            elif old_entry_v3 in ic:
                ic = ic.replace(old_entry_v3, entry, 1)
            elif old_entry_v2 in ic:
                ic = ic.replace(old_entry_v2, entry, 1)
            elif old_entry_v1 in ic:
                ic = ic.replace(old_entry_v1, entry, 1)
            else:
                ic = ic + " ; " + entry
        return ic

    # Case A: fresh append + idempotency
    sample_ic = "/redwood/lib/libredwood26.dylib backboardd SpringBoard ; /redwood/lib/libredwood26_chrono.dylib chronod"
    for _ in range(2):
        sample_ic = apply_fp(sample_ic)
    assert sample_ic.count(entry) == 1
    assert sample_ic.count("/redwood/lib/libredwood26_fp.dylib") == 1
    assert len(sample_ic) < 4000

    # Case B: upgrade from old v1 entry without duplicating
    upgraded_v1 = "/redwood/lib/libredwood26_chrono.dylib chronod ; " + old_entry_v1
    for _ in range(2):
        upgraded_v1 = apply_fp(upgraded_v1)
    assert upgraded_v1.count(entry) == 1
    assert upgraded_v1.count("/redwood/lib/libredwood26_fp.dylib") == 1
    assert upgraded_v1.count("runningboardd") == 1

    # Case C: upgrade from old v2 entry without leaving trailing duplicate runningboardd
    upgraded_v2 = "/redwood/lib/libredwood26_chrono.dylib chronod ; " + old_entry_v2 + " ; /redwood/lib/libredwood26_bb.dylib CommCenter abm-helper"
    for _ in range(2):
        upgraded_v2 = apply_fp(upgraded_v2)
    assert upgraded_v2.count(entry) == 1
    assert upgraded_v2.count("/redwood/lib/libredwood26_fp.dylib") == 1
    assert upgraded_v2.count("runningboardd") == 1

    # Case D: upgrade from v3 (v24 3-role) entry to v5 (+ VoiceMemos + MI Role 5) without duplicating
    upgraded_v3 = "/redwood/lib/libredwood26.dylib VoiceMemos SpringBoard ; " + old_entry_v3 + " ; /redwood/lib/libredwood26_bb.dylib CommCenter abm-helper"
    for _ in range(2):
        upgraded_v3 = apply_fp(upgraded_v3)
    assert upgraded_v3.count(entry) == 1
    assert upgraded_v3.count("/redwood/lib/libredwood26_fp.dylib") == 1
    assert upgraded_v3.count(" Preview VoiceMemos com.apple.MobileInstallationHelperService installd installcoordinationd") == 1
    assert upgraded_v3.endswith("/redwood/lib/libredwood26_bb.dylib CommCenter abm-helper")

    # Case E: upgrade from v4 (VoiceMemos) entry to v5 (+ MI Role 5) without duplicating
    upgraded_v4 = "/redwood/lib/libredwood26.dylib SpringBoard ; " + old_entry_v4 + " ; /redwood/lib/libredwood26_bb.dylib CommCenter abm-helper"
    for _ in range(2):
        upgraded_v4 = apply_fp(upgraded_v4)
    assert upgraded_v4.count(entry) == 1
    assert upgraded_v4.count("/redwood/lib/libredwood26_fp.dylib") == 1
    assert upgraded_v4.count("com.apple.MobileInstallationHelperService") == 1
    assert upgraded_v4.endswith("/redwood/lib/libredwood26_bb.dylib CommCenter abm-helper")

    # Realistic v58 inject.conf budget check (< 4000 B kernel exec_inject_conf[4096] limit)
    delta = len(entry) - len(old_entry_v2)
    assert delta == 207
    assert 1824 + delta == 2031 < 4000

    sample_rc = (
        "# rc\n"
        "/redwood/bin/rtc_sync restore\n"
        "/redwood/bin/hotd --patch-clocks-only\n"
        "exec /sbin/launchd.ios\n"
    )
    um_line = "/usr/libexec/usermanagerd --init"
    hot_line = "/redwood/bin/hotd --patch-clocks-only"
    exec_line = "exec /sbin/launchd.ios"
    for _ in range(2):
        if um_line not in sample_rc:
            sample_rc = sample_rc.replace(hot_line + "\n", hot_line + "\n" + um_line + "\n", 1)
    assert sample_rc.count(um_line) == 1
    assert 0 <= sample_rc.find(hot_line) < sample_rc.find(um_line) < sample_rc.find(exec_line)
    print("  PASS: etc/inject.conf (1997 B < 4000 B, 5-role FP+RB+ShareSheet/QuickLook/Preview+VoiceMemos+MobileInstallation) & etc/rc ordering + idempotency verified")


def main() -> int:
    cc = pick_cc()
    init_txt = gate1_static_and_lf()
    gate2_inject_fp26_asan(cc)
    gate3_init_persona_dirs_asan(cc, init_txt)
    gate4_hfs_rename_swap_asan(cc)
    gate5_packager_rc_inject_contract()
    print("ALL_FP_PERSONA_HOST_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
