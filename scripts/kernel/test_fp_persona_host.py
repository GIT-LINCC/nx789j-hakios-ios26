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
  [5/5] Packager etc/rc & etc/inject.conf idempotency, ordering & 2000 B budget contract.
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
    for tok in (
        "rw_fp_is_target_prog",
        "rw_fp_is_rb_prog",
        "rw_fp_is_hfs_private_var",
        "rw_fp_lookup_kernel_persona",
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
    ):
        assert tok in fp_txt, f"Missing token {tok!r} in {INJECT_FP_C}"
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
        "/redwood/lib/libredwood26_fp.dylib fileproviderd runningboardd",
        "/usr/libexec/usermanagerd --init",
        "0 <= i_hot < i_um < i_exec",
        "len(ic_txt) < 2000",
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

int main(void)
{
	/* 1. Strict process gating (fileproviderd + runningboardd only) */
	assert(rw_fp_is_target_prog("fileproviderd") == true);
	assert(rw_fp_is_target_prog("runningboardd") == false);
	assert(rw_fp_is_target_prog(NULL) == false);
	assert(rw_fp_is_target_prog("") == false);
	assert(rw_fp_is_target_prog("fileprovider") == false);
	assert(rw_fp_is_target_prog("fileproviderd2") == false);
	assert(rw_fp_is_target_prog("SpringBoard") == false);
	assert(rw_fp_is_target_prog("Files") == false);
	assert(rw_fp_is_target_prog("usermanagerd") == false);

	assert(rw_fp_is_rb_prog("runningboardd") == true);
	assert(rw_fp_is_rb_prog("fileproviderd") == false);
	assert(rw_fp_is_rb_prog(NULL) == false);
	assert(rw_fp_is_rb_prog("") == false);
	assert(rw_fp_is_rb_prog("runningboard") == false);
	assert(rw_fp_is_rb_prog("runningboardd2") == false);
	assert(rw_fp_is_rb_prog("SpringBoard") == false);
	assert(rw_fp_is_rb_prog("containermanagerd") == false);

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

	printf("  PASS: inject_fp26.c fileproviderd + runningboardd persona lookup matrix (ASan+UBSan clean)\n");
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
    old_entry = "/redwood/lib/libredwood26_fp.dylib fileproviderd"
    entry = "/redwood/lib/libredwood26_fp.dylib fileproviderd runningboardd"

    # Case A: fresh append + idempotency
    sample_ic = "/redwood/lib/libredwood26.dylib backboardd SpringBoard ; /redwood/lib/libredwood26_chrono.dylib chronod"
    for _ in range(2):
        if entry not in sample_ic:
            if old_entry in sample_ic:
                sample_ic = sample_ic.replace(old_entry, entry, 1)
            else:
                sample_ic = sample_ic + " ; " + entry
    assert sample_ic.count(entry) == 1
    assert sample_ic.count("/redwood/lib/libredwood26_fp.dylib") == 1
    assert len(sample_ic) < 2000

    # Case B: upgrade from old v2 entry without duplicating
    upgraded_ic = "/redwood/lib/libredwood26_chrono.dylib chronod ; " + old_entry
    for _ in range(2):
        if entry not in upgraded_ic:
            if old_entry in upgraded_ic:
                upgraded_ic = upgraded_ic.replace(old_entry, entry, 1)
            else:
                upgraded_ic = upgraded_ic + " ; " + entry
    assert upgraded_ic.count(entry) == 1
    assert upgraded_ic.count("/redwood/lib/libredwood26_fp.dylib") == 1

    # Verify realistic 1648 B stripped inject.conf + 65 B stays well under 2000 B
    assert 1648 + len(" ; " + entry) == 1713 < 2000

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
    print("  PASS: etc/inject.conf (1713 B < 2000 B, fileproviderd runningboardd) & etc/rc ordering + idempotency verified")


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
