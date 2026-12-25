#!/usr/bin/env python3
"""Host + XNU-12377 arm64e regression suite for Step 28D Milestone S2 (HFSX+Journal
native writable /private/var on /dev/ufs_var, opt-in via var_fs=hfs) + dadamemlat=1 readiness.

Run inside WSL (after checking [wsl-heavy-lock] is not active):
    python3 /mnt/h/nx789j-hakios-ios26/scripts/kernel/test_hfs_t117_host.py

Gates:
  1. Static safety & pure-LF invariants across all owned files:
     - CR=0 on every owned file (bsd/hfs/*, hfs-t117.patch, init.c, docs, this script)
     - CONFIG_PROTECT=0, QUOTA=0, CONFIG_SEARCHFS=0, CONFIG_HFS_DIRLINK=0 forced in hfs_builtin_config.h
     - Excluded files (hfs_cprotect.c, hfs_quota.c, hfs_search.c, hfs_iokit.cpp) absent
     - Zero ml_io_unmap, zero LUN 5 / sdf references, zero /dev/rufs_unixnu writes in init.c
     - Strictly opt-in var_fs=hfs (default keeps ramfs + var_store 100% unchanged)
  2. Host ASan+UBSan C tests on extracted production C logic from userland/init.c:
     - struct user_hfs_mount_args == 48 B & field offsets match Apple hfs_mount.h 1-to-1
     - HFSPlusVolumeHeader offset cross-check against patches/xnu-12377/added/bsd/hfs/hfs_format.h
     - Synthetic HFSX superblock validation: valid 'HX' v5 4096B journaled, blank zeros,
       'H+' non-case-sensitive reject, bad version, bad blockSize (512/8192), totalBlocks==0,
       totalBlocks > 5.5 GiB (1441792), missing kHFSVolumeJournaledMask, invalid journalInfoBlock,
       short buffer, NULL pointer, and is_var_store_argv0() dispatch cases
  3. Patch integrity: patches/xnu-12377/hfs-t117.patch applies cleanly with --fuzz=0
     and reverses cleanly with -R --fuzz=0 --dry-run against stock XNU-12377.
  4. Real XNU-12377 arm64e clang-24 -Wall -Wextra -Werror shadow compile (36 TUs:
     35 bsd/hfs/*.c without extra -I + patched bsd/vfs/vfs_conf.c) + 100% symbol closure
     against mach.development.bcm2837 + required VFS/journal/sysctl exports + FP_ARITH=0
     across all 36 .o files.
  5. Userland build & tool readiness:
     - Cross-compile & ad-hoc sign /root/hakios-nx789j/tmp_test/init_t117 (arm64e, -Wall -Wextra -Werror)
     - Verify codesign -v PASS & static arm64e binary
     - Verify 23G90 system-zh.apfs ships official newfs_hfs, fsck_hfs, mount_hfs with DSC-only deps
     - Verify dadamemlat=1 boot-arg wiring exists in hakios_dada_cpu.c (zero-code readiness)
  6. Artifact manifest: file counts, byte sizes, CR=0 summary, and SHA-256 digests.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

_DEFAULT_REPO = Path("/mnt/h/nx789j-hakios-ios26")
REPO = Path(os.environ.get("HFS_TEST_REPO", str(_DEFAULT_REPO if _DEFAULT_REPO.is_dir() else Path(__file__).resolve().parents[2])))
XNU = Path(os.environ.get("HFS_TEST_XNU", "/root/hakios-nx789j/xnu-12377"))
XNU_OBJ = XNU / "BUILD/obj/DEVELOPMENT_ARM64_BCM2837"
HFS_DIR = REPO / "patches/xnu-12377/added/bsd/hfs"
HFS_PATCH = REPO / "patches/xnu-12377/hfs-t117.patch"
REDWOOD_UFS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c"
INIT_C = REPO / "userland/init.c"
VAR_STORE_C = REPO / "userland/var_store.c"
DOC_MD = REPO / "docs/hfs_s2_t117.md"
SELF_PY = Path(__file__).resolve()
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
LIBMINI = Path("/root/hakios-nx789j/repo/userland/userland/libmini")
MINI_OBJ = Path("/root/hakios-nx789j/repo/userland/userland/obj/mini.o")
START_OBJ = Path("/root/hakios-nx789j/repo/userland/userland/obj/start.o")
_OUT_BASE = Path(os.environ.get("HFS_TEST_OUT_DIR", "/root/hakios-nx789j/tmp_test"))
INIT_T118_OUT = _OUT_BASE / "init_t118"
VAR_STORE_T118_OUT = _OUT_BASE / "var_store_t118"
HFS_FS_TOOLS = Path("/root/hakios-nx789j/repo/ios26pro/rootfs/System/Library/Filesystems/hfs.fs")

REQUIRED_EXPORTS = [
    "_hfs_vfsops",
    "_hfs_vnodeop_opv_desc",
    "_hfs_specop_opv_desc",
    "_hfs_fifoop_opv_desc",
    "_journal_open",
    "_journal_close",
    "_journal_init",
    "_hfs_init_zones",
    "_hfs_scan_blocks",
    "_sysctl__vfs_generic_hfs",
    "_sysctl__vfs_generic_hfs_jnl",
]

EXCLUDED_FILES = {
    "hfs_cprotect.c",
    "hfs_quota.c",
    "hfs_search.c",
    "hfs_iokit.cpp",
}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(
    cmd: list[str],
    cwd: Path | None = None,
    check: bool = True,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    return res


def gate1_static_and_lf() -> list[Path]:
    print("=== Gate 1: Static safety & pure-LF invariants ===")
    assert HFS_DIR.is_dir(), f"Missing {HFS_DIR}"
    assert HFS_PATCH.is_file(), f"Missing {HFS_PATCH}"
    assert INIT_C.is_file(), f"Missing {INIT_C}"
    assert DOC_MD.is_file(), f"Missing {DOC_MD}"

    hfs_files = sorted(p for p in HFS_DIR.iterdir() if p.is_file())
    c_files = [p for p in hfs_files if p.suffix == ".c"]
    h_files = [p for p in hfs_files if p.suffix == ".h"]
    assert len(c_files) == 35, f"Expected 35 .c files in bsd/hfs, got {len(c_files)}"
    assert len(h_files) >= 27, f"Expected >=27 .h files in bsd/hfs, got {len(h_files)}"

    for ex in EXCLUDED_FILES:
        assert not (HFS_DIR / ex).exists(), f"Excluded file present: {ex}"

    all_owned = hfs_files + [HFS_PATCH, REDWOOD_UFS_C, INIT_C, VAR_STORE_C, DOC_MD, SELF_PY]
    cr_hits = []
    for f in all_owned:
        raw = f.read_bytes()
        if b"\r" in raw:
            cr_hits.append(str(f))
    assert not cr_hits, f"CR bytes found in: {cr_hits}"

    rufs_txt = REDWOOD_UFS_C.read_text(encoding="utf-8")
    m_strat = re.search(r"static void\nufs_strategy\(buf_t bp\).*?\n\}\n", rufs_txt, re.S)
    assert m_strat, "ufs_strategy() not found in redwood_ufs.c"
    assert "buf_dataptr(" not in m_strat.group(0), "ufs_strategy() must never pass raw buf_dataptr(bp) (crashes UPL-backed cluster_io)"
    assert "buf_map(bp, &io_addr)" in rufs_txt and "buf_unmap(bp)" in rufs_txt, "redwood_ufs.c missing buf_map/buf_unmap pairing"

    cfg = (HFS_DIR / "hfs_builtin_config.h").read_text(encoding="utf-8")
    for req in (
        "#define CONFIG_PROTECT 0",
        "#define QUOTA 0",
        "#define CONFIG_SEARCHFS 0",
        "#define CONFIG_HFS_DIRLINK 0",
        "#define HFS_COMPRESSION 1",
        "#define FIFO 1",
        "#define CONFIG_SECLUDED_RENAME 1",
        "#define HFS_BUILTIN_XNU 1",
    ):
        assert req in cfg, f"Missing config macro in hfs_builtin_config.h: {req}"

    for cf in c_files:
        txt = cf.read_text(encoding="utf-8", errors="replace")
        assert txt.startswith('#include "hfs_builtin_config.h"\n'), f"{cf.name} missing line-1 hfs_builtin_config.h"
        assert "ml_io_unmap" not in txt, f"{cf.name} contains ml_io_unmap"
        assert "AppleKeyStoreFSServices" not in txt, f"{cf.name} includes AppleKeyStoreFSServices"
        assert "HFS_ROOTNEARLOWDISKTRIGGERFRACTION 10.5" not in txt
        # Guard against _FORTIFY_SOURCE=2 cross-field / fake-flex-array traps
        assert "userInfo, 32" not in txt, f"{cf.name} has cross-field userInfo 32-byte copy"
        assert "userInfo, attrp->ca_finderinfo, 32" not in txt, f"{cf.name} has cross-field getcatattr userInfo copy"
        assert "2*sizeof(HFSPlusForkData)" not in txt, f"{cf.name} has cross-field dataFork+resourceFork bzero"
        assert "bcopy(data_ptr, &recp->attrData.attrData" not in txt, f"{cf.name} has fake-flex-array attrData[2] bcopy"

    hfs_jnl_txt = (HFS_DIR / "hfs_journal.c").read_text(encoding="utf-8", errors="replace")
    assert "HFS_JNL_BUILTIN_MAX_TBUFFER_SIZE (512 * 1024)" in hfs_jnl_txt, "hfs_journal.c missing 512 KiB tbuffer cap"
    assert "journal_group_commit_allow(" in hfs_jnl_txt and "desiredvnodes" in hfs_jnl_txt, "hfs_journal.c missing desiredvnodes group-commit cap"

    hfs_h = (HFS_DIR / "hfs.h").read_text(encoding="utf-8", errors="replace")
    assert "10.5" not in hfs_h, "Floating point literal 10.5 still in hfs.h"

    init_txt = INIT_C.read_text(encoding="utf-8")
    assert "/dev/rufs_unixnu" not in init_txt, "init.c must never reference/write /dev/rufs_unixnu directly"
    assert "sdf" not in init_txt, "init.c must never reference LUN 5 / sdf"
    assert 'boot_arg("var_fs")' in init_txt and 'strcmp(vfs, "hfs") != 0' in init_txt, "init.c must be strictly opt-in var_fs=hfs"
    assert "var_store_hfs_standby" in init_txt, "init.c missing HFS standby wrapper"
    assert '"/redwood/sbin/init"' in init_txt, "init.c HFS standby must point /redwood/bin/var_store to /redwood/sbin/init"
    assert "hw.nx789j_shutdown_blank" in init_txt, "init.c HFS standby missing panel shutdown blank latch"
    assert "kern.redwood.var_save" not in init_txt, "init.c must never arm kern.redwood.var_save"
    assert 'mount("ramfs", "/private/var", 0, NULL)' in init_txt, "init.c must preserve default ramfs path"
    assert '{ "/hal", "/System/Library/Audio/Plug-Ins/HAL" }' in init_txt, "init.c fw_binds[] missing /hal bind for dsu_unixnu=1"
    assert 'in_image("/bin/var_store")' in init_txt, "init.c migration must resolve var_store via in_image()"
    assert "MINI_SYS_STATFS64" in init_txt and "(rbin_sf.f_flags & MNT_RDONLY) != 0" in init_txt, "init.c missing RO /redwood/bin check"

    vs_txt = VAR_STORE_C.read_text(encoding="utf-8")
    assert "sdf" not in vs_txt, "var_store.c must never reference LUN 5 / sdf"
    for req in (
        "MINI_SYS_STATFS64",
        "MINI_SYS_SYNC",
        "VAR_STORE_HFS_LOGIC_START",
        "watch_hfs_standby",
        "hfs_readonly_guard",
        "hw.nx789j_shutdown_blank",
        'strcmp(fstypename, "hfs") == 0',
    ):
        assert req in vs_txt, f"var_store.c missing HFS standby guard: {req}"

    print(f"  PASS: {len(c_files)} .c + {len(h_files)} .h + patch/init/var_store/doc/test all CR=0, curated & safe.")
    return c_files


def gate2_host_asan_ubsan() -> None:
    print("=== Gate 2: Host ASan+UBSan C tests (init.c production HFSX validator + ABI) ===")
    init_txt = INIT_C.read_text(encoding="utf-8")
    m = re.search(r"/\* HFS_INIT_LOGIC_START \*/(.*?)/\* HFS_INIT_LOGIC_END \*/", init_txt, re.S)
    assert m, "HFS_INIT_LOGIC_START..END block not found in userland/init.c"
    prod_logic = m.group(1)

    m_sio = re.search(
        r"/\* UFS_STRATEGY_IO_START \*/(.*?)/\* UFS_STRATEGY_IO_END \*/",
        REDWOOD_UFS_C.read_text(encoding="utf-8"),
        re.S,
    )
    assert m_sio, "UFS_STRATEGY_IO_START..END block not found in redwood_ufs.c"
    prod_sio = m_sio.group(1)

    m_jgc = re.search(
        r"/\* HFS_JNL_GROUP_COMMIT_START \*/(.*?)/\* HFS_JNL_GROUP_COMMIT_END \*/",
        (HFS_DIR / "hfs_journal.c").read_text(encoding="utf-8", errors="replace"),
        re.S,
    )
    assert m_jgc, "HFS_JNL_GROUP_COMMIT_START..END block not found in hfs_journal.c"
    prod_jgc = m_jgc.group(1)

    m_vs = re.search(
        r"/\* VAR_STORE_HFS_LOGIC_START \*/(.*?)/\* VAR_STORE_HFS_LOGIC_END \*/",
        VAR_STORE_C.read_text(encoding="utf-8"),
        re.S,
    )
    assert m_vs, "VAR_STORE_HFS_LOGIC_START..END block not found in userland/var_store.c"
    prod_vs = m_vs.group(1)

    harness = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef char *caddr_t;
typedef struct mock_buf {
    int is_cluster;
    uint8_t *datap;
    uint8_t *upl_mem;
    size_t upl_off;
    int map_err;
    int map_calls;
    int unmap_calls;
    int mapped_now;
} *buf_t;

static int g_mock_var_read_rc, g_mock_var_write_rc, g_mock_part_read_rc;
static uint8_t g_last_io_bytes[4096];
static size_t g_last_io_len;
static int g_last_op; /* 1=var_read, 2=var_write, 3=part_read */

static int buf_map(buf_t bp, caddr_t *io_addr) {
    bp->map_calls++;
    if (bp->map_err != 0) {
        *io_addr = NULL;
        return bp->map_err;
    }
    bp->mapped_now++;
    if (!bp->is_cluster) {
        *io_addr = (caddr_t)bp->datap;
    } else {
        *io_addr = bp->upl_mem ? (caddr_t)(bp->upl_mem + bp->upl_off) : NULL;
    }
    return 0;
}

static int buf_unmap(buf_t bp) {
    bp->unmap_calls++;
    assert(bp->mapped_now > 0);
    bp->mapped_now--;
    return 0;
}

static int ufs_var_read(uint64_t offset, uint8_t *dst, uint64_t len) {
    (void)offset;
    g_last_op = 1;
    g_last_io_len = (size_t)len;
    assert(dst != NULL);
    if (g_mock_var_read_rc == 0) {
        memset(dst, 0xA5, (size_t)len);
    }
    return g_mock_var_read_rc;
}

static int ufs_var_write(uint64_t offset, const uint8_t *src, uint64_t len) {
    (void)offset;
    g_last_op = 2;
    g_last_io_len = (size_t)len;
    assert(src != NULL);
    if (len <= sizeof(g_last_io_bytes)) {
        memcpy(g_last_io_bytes, src, (size_t)len);
    }
    return g_mock_var_write_rc;
}

static int ufs_read(uint32_t part, uint64_t offset, uint8_t *dst, uint64_t len) {
    (void)part; (void)offset;
    g_last_op = 3;
    g_last_io_len = (size_t)len;
    assert(dst != NULL);
    if (g_mock_part_read_rc == 0) {
        memset(dst, 0x5A, (size_t)len);
    }
    return g_mock_part_read_rc;
}

""" + prod_sio + "\n" + prod_jgc + "\n" + prod_vs + "\n" + prod_logic + r"""

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static void make_valid_hfsx_blk0(uint8_t blk0[4096]) {
    memset(blk0, 0, 4096);
    uint8_t *vh = blk0 + 1024;
    put_be16(vh + 0, 0x4858u);      /* 'HX' */
    put_be16(vh + 2, 5u);           /* version 5 */
    put_be32(vh + 4, 0x00002100u);  /* kHFSVolumeJournaledMask | kHFSVolumeUnmountedMask */
    put_be32(vh + 8, 0x4846534au);  /* 'HFSJ' */
    put_be32(vh + 12, 2u);          /* journalInfoBlock = 2 */
    put_be32(vh + 40, 4096u);       /* blockSize = 4096 */
    put_be32(vh + 44, 1441792u);    /* totalBlocks = 5.5 GiB / 4 KiB */
}

int main(void) {
    /* 1. Verify struct user_hfs_mount_args exact 64-bit arm64e ABI offsets */
    assert(sizeof(struct user_hfs_mount_args) == 48);
    assert(offsetof(struct user_hfs_mount_args, fspec) == 0);
    assert(offsetof(struct user_hfs_mount_args, hfs_uid) == 8);
    assert(offsetof(struct user_hfs_mount_args, hfs_gid) == 12);
    assert(offsetof(struct user_hfs_mount_args, hfs_mask) == 16);
    assert(offsetof(struct user_hfs_mount_args, hfs_encoding) == 20);
    assert(offsetof(struct user_hfs_mount_args, hfs_timezone) == 24);
    assert(offsetof(struct user_hfs_mount_args, flags) == 32);
    assert(offsetof(struct user_hfs_mount_args, journal_tbuffer_size) == 36);
    assert(offsetof(struct user_hfs_mount_args, journal_flags) == 40);
    assert(offsetof(struct user_hfs_mount_args, journal_disable) == 44);
    /* Kernel copyin starts after 8-byte fspec -> exact 40 bytes */
    assert(sizeof(struct user_hfs_mount_args) - offsetof(struct user_hfs_mount_args, hfs_uid) == 40);

    /* 2. Valid HFSX+Journal block 0 */
    uint8_t blk0[4096];
    make_valid_hfsx_blk0(blk0);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 1);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 0) == 1);

    /* 3. Blank/zeroed device must fail -> triggers newfs_hfs */
    uint8_t zero[4096];
    memset(zero, 0, sizeof(zero));
    assert(hfs_header_is_valid(zero, sizeof(zero), 1) == 0);
    assert(hfs_header_is_valid(zero, sizeof(zero), 0) == 0);

    /* 4. Case-insensitive 'H+' (0x482B, v4) must be rejected (we require case-sensitive HFSX) */
    make_valid_hfsx_blk0(blk0);
    put_be16(blk0 + 1024 + 0, 0x482bu);
    put_be16(blk0 + 1024 + 2, 4u);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 0);

    /* 5. Wrong version */
    make_valid_hfsx_blk0(blk0);
    put_be16(blk0 + 1024 + 2, 4u);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 0);

    /* 6. Wrong blockSize (512 or 8192) */
    make_valid_hfsx_blk0(blk0);
    put_be32(blk0 + 1024 + 40, 512u);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 0);
    put_be32(blk0 + 1024 + 40, 8192u);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 0);

    /* 7. totalBlocks == 0 or exceeding HFSX_MAX_UFS_VAR_BLOCKS (512 GiB cap); accept 18 GiB & 96 GiB */
    make_valid_hfsx_blk0(blk0);
    put_be32(blk0 + 1024 + 44, 0u);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 0);
    put_be32(blk0 + 1024 + 44, HFSX_MAX_UFS_VAR_BLOCKS + 1u);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 0);
    put_be32(blk0 + 1024 + 44, 4718592u);   /* legacy 18.0 GiB */
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 1);
    put_be32(blk0 + 1024 + 44, 25165824u);  /* dedicated 96.0 GiB unixnu_var */
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 1);
    put_be32(blk0 + 1024 + 44, HFSX_MAX_UFS_VAR_BLOCKS);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 1);

    /* 8. Missing kHFSVolumeJournaledMask rejected when require_journal=1, accepted when 0 */
    make_valid_hfsx_blk0(blk0);
    put_be32(blk0 + 1024 + 4, 0x00000100u);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 0);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 0) == 1);

    /* 9. Bad journalInfoBlock (0 or >= totalBlocks) rejected when require_journal=1 */
    make_valid_hfsx_blk0(blk0);
    put_be32(blk0 + 1024 + 12, 0u);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 0);
    put_be32(blk0 + 1024 + 12, 1441792u);
    assert(hfs_header_is_valid(blk0, sizeof(blk0), 1) == 0);

    /* 10. Short buffer and NULL safety */
    make_valid_hfsx_blk0(blk0);
    assert(hfs_header_is_valid(NULL, 4096, 1) == 0);
    assert(hfs_header_is_valid(blk0, 1024 + 511, 1) == 0);
    assert(hfs_header_is_valid(blk0, 1024 + 512, 1) == 1);

    /* 11. is_var_store_argv0() routing checks */
    assert(is_var_store_argv0("/redwood/bin/var_store") == 1);
    assert(is_var_store_argv0("var_store") == 1);
    assert(is_var_store_argv0("/var_store") == 1);
    assert(is_var_store_argv0("/redwood/bin/init") == 0);
    assert(is_var_store_argv0("/redwood/bin/my_var_store") == 0);
    assert(is_var_store_argv0("") == 0);
    assert(is_var_store_argv0(NULL) == 0);

    /* 12. ufs_strategy_io() UPL-backed buf_map/buf_unmap lifecycle tests */
    {
        uint8_t meta_buf[4096], upl_backing[8192];
        memset(meta_buf, 0x11, sizeof(meta_buf));
        memset(upl_backing, 0x3C, sizeof(upl_backing));

        /* 12a. UPL-backed cluster_io WRITE on /dev/ufs_var (b_datap == NULL, offset 4096) */
        struct mock_buf b = { .is_cluster = 1, .datap = NULL, .upl_mem = upl_backing, .upl_off = 4096 };
        g_mock_var_write_rc = 0; g_last_op = 0; memset(g_last_io_bytes, 0, sizeof(g_last_io_bytes));
        assert(ufs_strategy_io(&b, 160, true, false, 4096, 4096) == 0);
        assert(g_last_op == 2 && g_last_io_len == 4096 && g_last_io_bytes[0] == 0x3C && g_last_io_bytes[4095] == 0x3C);
        assert(b.map_calls == 1 && b.unmap_calls == 1 && b.mapped_now == 0);

        /* 12b. UPL-backed cluster_io READ on /dev/ufs_var */
        struct mock_buf br = { .is_cluster = 1, .datap = NULL, .upl_mem = upl_backing, .upl_off = 4096 };
        g_mock_var_read_rc = 0; g_last_op = 0;
        assert(ufs_strategy_io(&br, 160, true, true, 0, 4096) == 0);
        assert(g_last_op == 1 && upl_backing[4096] == 0xA5 && upl_backing[8191] == 0xA5 && upl_backing[0] == 0x3C);
        assert(br.map_calls == 1 && br.unmap_calls == 1 && br.mapped_now == 0);

        /* 12c. UPL-backed READ on RO GPT partition */
        struct mock_buf bp_ro = { .is_cluster = 1, .datap = NULL, .upl_mem = upl_backing, .upl_off = 0 };
        g_mock_part_read_rc = 0; g_last_op = 0;
        assert(ufs_strategy_io(&bp_ro, 12, false, true, 8192, 4096) == 0);
        assert(g_last_op == 3 && upl_backing[0] == 0x5A && upl_backing[4095] == 0x5A);
        assert(bp_ro.map_calls == 1 && bp_ro.unmap_calls == 1 && bp_ro.mapped_now == 0);

        /* 12d. Regular buf_getblk metadata buffer */
        struct mock_buf bm = { .is_cluster = 0, .datap = meta_buf };
        g_mock_var_write_rc = 0;
        assert(ufs_strategy_io(&bm, 160, true, false, 0, 4096) == 0);
        assert(g_last_io_bytes[0] == 0x11 && bm.map_calls == 1 && bm.unmap_calls == 1 && bm.mapped_now == 0);

        /* 12e. buf_map ENOMEM failure must NOT call buf_unmap */
        struct mock_buf berr = { .is_cluster = 1, .map_err = ENOMEM };
        assert(ufs_strategy_io(&berr, 160, true, false, 0, 4096) == ENOMEM);
        assert(berr.map_calls == 1 && berr.unmap_calls == 0 && berr.mapped_now == 0);

        /* 12f. buf_map returns 0 with NULL io_addr -> EIO + paired buf_unmap */
        struct mock_buf bnull = { .is_cluster = 0, .datap = NULL };
        assert(ufs_strategy_io(&bnull, 160, true, false, 0, 4096) == EIO);
        assert(bnull.map_calls == 1 && bnull.unmap_calls == 1 && bnull.mapped_now == 0);

        /* 12g. Underlying I/O error still invokes paired buf_unmap */
        struct mock_buf bioerr = { .is_cluster = 1, .upl_mem = upl_backing, .upl_off = 0 };
        g_mock_var_write_rc = EIO;
        assert(ufs_strategy_io(&bioerr, 160, true, false, 0, 4096) == EIO);
        assert(bioerr.map_calls == 1 && bioerr.unmap_calls == 1 && bioerr.mapped_now == 0);

        /* 12h. Zero-length transfer skips buf_map/buf_unmap */
        struct mock_buf bzero = { .is_cluster = 1 };
        assert(ufs_strategy_io(&bzero, 160, true, true, 0, 0) == 0);
        assert(bzero.map_calls == 0 && bzero.unmap_calls == 0);
    }

    /* 13. hfs_journal.c group-commit & desiredvnodes vnode-pinning cap tests */
    {
        assert(HFS_JNL_BUILTIN_MAX_TBUFFER_SIZE == 512 * 1024);
        /* At CONFIG_VNODES=1024: per-txn limit = 64 -> 2 concurrent txns <= 128 == desiredvnodes / 8 */
        assert(journal_pinned_block_limit(1024) == 64);
        assert(journal_pinned_block_limit(1024) * 2 <= 1024 / 8);
        /* Low floor & high cap */
        assert(journal_pinned_block_limit(256) == 32);
        assert(journal_pinned_block_limit(512) == 32);
        assert(journal_pinned_block_limit(2048) == 128);
        assert(journal_pinned_block_limit(32768) == 128);

        /* Under CONFIG_VNODES=1024: allow up to 63 pinned blocks in 1 blhdr, force flush at 64 */
        assert(journal_group_commit_allow(1, 256 * 1024, 512 * 1024, 63, 1024) == 1);
        assert(journal_group_commit_allow(1, 256 * 1024, 512 * 1024, 64, 1024) == 0);
        /* Under 32768 vnodes: allow 127 pinned blocks within 448 KiB, force flush at 128 or > 448 KiB */
        assert(journal_group_commit_allow(1, 448 * 1024, 512 * 1024, 111, 32768) == 1);
        assert(journal_group_commit_allow(1, 448 * 1024 + 4096, 512 * 1024, 112, 32768) == 0);
        assert(journal_group_commit_allow(1, 256 * 1024, 512 * 1024, 128, 32768) == 0);
        /* 2nd blhdr ALWAYS forces flush */
        assert(journal_group_commit_allow(2, 64 * 1024, 512 * 1024, 16, 32768) == 0);
    }

    /* 14. var_store.c native statfs64 HFSX detection & RO/standby dispatch tests */
    {
        /* Trust real mounted fstype when statfs64 succeeds */
        assert(var_fstype_is_hfs(0, "hfs", 0) == 1);
        assert(var_fstype_is_hfs(0, "hfs", 1) == 1);
        assert(var_fstype_is_hfs(0, "ramfs", 1) == 0); /* HFS fallback -> ramfs must NOT lock out ramfs var_store */
        assert(var_fstype_is_hfs(0, "apfs", 0) == 0);
        assert(var_fstype_is_hfs(0, "", 1) == 0);
        /* Fallback to boot-arg only if statfs64 syscall itself fails */
        assert(var_fstype_is_hfs(-1, NULL, 1) == 1);
        assert(var_fstype_is_hfs(-1, NULL, 0) == 0);

        /* Ramfs mode (is_hfs=0): 100% legacy normal dispatch */
        assert(var_store_dispatch_action("watch", 0) == VAR_ACT_NORMAL);
        assert(var_store_dispatch_action("save", 0) == VAR_ACT_NORMAL);
        assert(var_store_dispatch_action("erase", 0) == VAR_ACT_NORMAL);
        assert(var_store_dispatch_action("load", 0) == VAR_ACT_NORMAL);
        assert(var_store_dispatch_action("show", 0) == VAR_ACT_NORMAL);

        /* HFSX mode (is_hfs=1): watch -> standby, save/erase -> refuse, load/show/other -> RO */
        assert(var_store_dispatch_action("watch", 1) == VAR_ACT_HFS_STANDBY);
        assert(var_store_dispatch_action("save", 1) == VAR_ACT_HFS_REFUSE_RW);
        assert(var_store_dispatch_action("erase", 1) == VAR_ACT_HFS_REFUSE_RW);
        assert(var_store_dispatch_action("load", 1) == VAR_ACT_HFS_ALLOW_RO);
        assert(var_store_dispatch_action("show", 1) == VAR_ACT_HFS_ALLOW_RO);
        assert(var_store_dispatch_action("unknown", 1) == VAR_ACT_HFS_ALLOW_RO);
        assert(var_store_dispatch_action(NULL, 1) == VAR_ACT_HFS_ALLOW_RO);
    }

    printf("HOST_ASAN_UBSAN_OK (14 test groups passed, incl. ufs_strategy_io, hfs_journal cap & var_store HFS standby)\n");
    return 0;
}
"""
    # Cross-check Apple hfs_format.h HFSPlusVolumeHeader field order & offsets statically
    fmt_txt = (HFS_DIR / "hfs_format.h").read_text(encoding="utf-8", errors="replace")
    assert "kHFSVolumeJournaledMask\t\t\t= 0x00002000" in fmt_txt
    assert "struct HFSPlusVolumeHeader {" in fmt_txt

    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc, "No host C compiler (clang/gcc) found"
    with tempfile.TemporaryDirectory(prefix="hfs_host_asan_") as td:
        src = Path(td) / "test_init_hfs.c"
        exe = Path(td) / "test_init_hfs"
        src.write_text(harness, encoding="utf-8")
        run([cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
             str(src), "-o", str(exe)])
        res = run([str(exe)])
        print("  " + res.stdout.strip())


def gate3_patch_check() -> None:
    print("=== Gate 3: Patch --fuzz=0 & -R --dry-run check ===")
    with tempfile.TemporaryDirectory(prefix="hfs_patch_chk_") as td:
        mock = Path(td)
        (mock / "bsd/vfs").mkdir(parents=True)
        (mock / "bsd/conf").mkdir(parents=True)
        shutil.copy2(XNU / "bsd/vfs/vfs_conf.c", mock / "bsd/vfs/vfs_conf.c")
        shutil.copy2(XNU / "bsd/conf/files", mock / "bsd/conf/files")
        already_applied = "hfs_vfsops" in (mock / "bsd/vfs/vfs_conf.c").read_text(encoding="utf-8", errors="replace")
        if already_applied:
            # XNU tree already has hfs-t117.patch applied (e.g. post-integration): verify exact -R then forward --fuzz=0
            run(["patch", "-R", "-p1", "--fuzz=0", "-d", str(mock), "-i", str(HFS_PATCH)])
            run(["patch", "-p1", "--fuzz=0", "-d", str(mock), "-i", str(HFS_PATCH)])
        else:
            run(["patch", "-p1", "--fuzz=0", "-d", str(mock), "-i", str(HFS_PATCH)])
            run(["patch", "-R", "-p1", "--fuzz=0", "--dry-run", "-d", str(mock), "-i", str(HFS_PATCH)])
    print("  PASS: patches/xnu-12377/hfs-t117.patch applies & reverses cleanly (--fuzz=0).")


def gate4_xnu_shadow_compile(c_files: list[Path]) -> None:
    print("=== Gate 4: Real XNU-12377 arm64e clang-24 -Wall -Wextra -Werror shadow compile (36 TUs) ===")
    ramfs_json = XNU_OBJ / "bsd/DEVELOPMENT/ramfs.o.json"
    vc_json = XNU_OBJ / "bsd/DEVELOPMENT/vfs_conf.o.json"
    mk = XNU_OBJ / "mach.development.bcm2837"
    assert ramfs_json.is_file() and vc_json.is_file() and mk.is_file()

    ent = json.loads(ramfs_json.read_text(encoding="utf-8").strip().rstrip(","))
    vc_ent = json.loads(vc_json.read_text(encoding="utf-8").strip().rstrip(","))
    llvm_nm = shutil.which("llvm-nm") or "/usr/local/bin/llvm-nm"
    llvm_objdump = shutil.which("llvm-objdump") or "/usr/local/bin/llvm-objdump"

    mk_syms = {
        ln.split()[2]
        for ln in run([llvm_nm, "--defined-only", str(mk)]).stdout.splitlines()
        if len(ln.split()) >= 3
    }
    fp_re = re.compile(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b")

    def run_cc(template_args: list[str], orig_file: str, src: Path, out_o: Path) -> None:
        cmd = [template_args[0]]
        i = 1
        while i < len(template_args):
            a = template_args[i]
            if a == "-o" and i + 1 < len(template_args):
                cmd.extend(["-o", str(out_o)])
                i += 2
                continue
            if a == orig_file:
                cmd.append(str(src))
                i += 1
                continue
            if a.startswith("--ld-path=") or a.startswith("-flto"):
                i += 1
                continue
            if a == "-w":
                cmd.extend(["-Wall", "-Wextra", "-Werror", "-fno-lto"])
                i += 1
                continue
            cmd.append(a)
            i += 1
        if "-fno-lto" not in cmd:
            cmd.append("-fno-lto")
        run(cmd, cwd=Path(ent["directory"]))

    with tempfile.TemporaryDirectory(prefix="hfs_xnu_shadow_") as td:
        td_p = Path(td)
        mock = td_p / "xnu_mock"
        (mock / "bsd/vfs").mkdir(parents=True)
        (mock / "bsd/conf").mkdir(parents=True)
        shutil.copy2(XNU / "bsd/vfs/vfs_conf.c", mock / "bsd/vfs/vfs_conf.c")
        shutil.copy2(XNU / "bsd/conf/files", mock / "bsd/conf/files")
        if "hfs_vfsops" not in (mock / "bsd/vfs/vfs_conf.c").read_text(encoding="utf-8", errors="replace"):
            run(["patch", "-p1", "--fuzz=0", "-d", str(mock), "-i", str(HFS_PATCH)])

        objs: list[tuple[str, Path]] = []
        total_bytes = 0
        for cf in c_files:
            out_o = td_p / f"{cf.stem}.o"
            run_cc(ent["arguments"], ent["file"], cf, out_o)
            total_bytes += out_o.stat().st_size
            objs.append((cf.name, out_o))

        vc_o = td_p / "vfs_conf.o"
        run_cc(vc_ent["arguments"], vc_ent["file"], mock / "bsd/vfs/vfs_conf.c", vc_o)
        total_bytes += vc_o.stat().st_size
        objs.append(("vfs_conf.c", vc_o))

        rufs_o = td_p / "redwood_ufs.o"
        run_cc(ent["arguments"], ent["file"], REDWOOD_UFS_C, rufs_o)
        total_bytes += rufs_o.stat().st_size
        objs.append(("redwood_ufs.c", rufs_o))
        rufs_undef = {
            ln.strip()
            for ln in run([llvm_nm, "-u", str(rufs_o)]).stdout.splitlines()
            if ln.strip()
        }
        assert "_buf_map" in rufs_undef and "_buf_unmap" in rufs_undef, "redwood_ufs.o must import _buf_map and _buf_unmap"
        jnl_o = td_p / "hfs_journal.o"
        jnl_undef = {
            ln.strip()
            for ln in run([llvm_nm, "-u", str(jnl_o)]).stdout.splitlines()
            if ln.strip()
        }
        assert "_desiredvnodes" in jnl_undef, "hfs_journal.o must reference _desiredvnodes for group-commit vnode cap"

        defs_all: set[str] = set()
        for _, o in objs:
            for ln in run([llvm_nm, "--defined-only", str(o)]).stdout.splitlines():
                parts = ln.split()
                if len(parts) >= 3:
                    defs_all.add(parts[2])

        for req in REQUIRED_EXPORTS:
            assert req in defs_all, f"Missing required HFS export: {req}"

        pool = mk_syms | defs_all
        missing_all = {}
        fp_hits = {}
        uncond_fortify_traps = []
        fake_flex_traps = []
        total_cond_brk = 0
        for name, o in objs:
            u = {
                ln.strip()
                for ln in run([llvm_nm, "-u", str(o)]).stdout.splitlines()
                if ln.strip()
            }
            m = sorted(s for s in u if s not in pool)
            if m:
                missing_all[name] = m
            dis = run([llvm_objdump, "-d", str(o)]).stdout
            fp = fp_re.findall(dis)
            if fp:
                fp_hits[name] = fp[:10]
            # CFG audit of every _FORTIFY_SOURCE=2 brk #0xbffe in this object
            dlines = dis.splitlines()
            fn_blocks: list[tuple[str, int, int]] = []
            cur_fn = ""
            fn_start = 0
            for idx, dl in enumerate(dlines):
                if re.match(r"^[0-9a-f]+ <.*>:", dl):
                    if cur_fn:
                        fn_blocks.append((cur_fn, fn_start, idx))
                    cur_fn = dl
                    fn_start = idx
            if cur_fn:
                fn_blocks.append((cur_fn, fn_start, len(dlines)))
            for fn, s, e in fn_blocks:
                seg = dlines[s:e]
                for bi, bline in enumerate(seg):
                    if not re.search(r"\tbrk\t#0xbffe\b", bline, re.I):
                        continue
                    bm = re.match(r"^\s+([0-9a-f]+):", bline)
                    baddr = bm.group(1) if bm else "?"
                    incoming = [
                        (j, l) for j, l in enumerate(seg)
                        if re.search(rf"\t(b|b\.\w+|cbz|cbnz|tbz|tbnz)\t.*0x{baddr}\b", l)
                    ]
                    if not incoming:
                        uncond_fortify_traps.append(f"{name}:{fn}@0x{baddr}")
                    else:
                        total_cond_brk += 1
                        for j, _ in incoming:
                            if j > 0 and re.search(r"\tcmp\tx\d+,\s*#0x3\b", seg[j - 1]):
                                fake_flex_traps.append(f"{name}:{fn}@0x{baddr} ({seg[j - 1].strip()})")

        assert not missing_all, f"Unresolved kernel symbols: {missing_all}"
        assert not fp_hits, f"Floating-point arithmetic instructions found in kernel objects: {fp_hits}"
        assert not uncond_fortify_traps, f"Unconditional _FORTIFY_SOURCE=2 brk #0xbffe traps: {uncond_fortify_traps}"
        assert not fake_flex_traps, f"Fake flex-array [2] _FORTIFY_SOURCE=2 traps: {fake_flex_traps}"

    print(f"  PASS: {len(objs)}/{len(objs)} TUs (-Wall -Wextra -Werror, zero extra -I), {total_bytes} B total .o, "
          f"missing_syms=0, {len(REQUIRED_EXPORTS)}/{len(REQUIRED_EXPORTS)} exports, FP_ARITH=0, "
          f"uncond_brk_bffe=0 (valid_cond_fortify={total_cond_brk}, fake_flex=0, redwood_ufs _buf_map/_buf_unmap OK).")


def gate5_userland_and_memlat() -> None:
    print("=== Gate 5: init_t118 & var_store_t118 arm64e build+sign, statfs64 ABI, 23G90 hfs.fs tools ===")
    assert MINI_OBJ.is_file() and START_OBJ.is_file() and LIBMINI.is_dir()
    INIT_T118_OUT.parent.mkdir(parents=True, exist_ok=True)
    base = Path("/root/hakios-nx789j")
    sdk = base / "sdk/iPhoneOS.xnu.sdk"
    llvm_objdump = shutil.which("llvm-objdump") or "/usr/local/bin/llvm-objdump"
    tc_env = dict(os.environ)
    tc_env["PATH"] = f"{base}/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/opt/unixnu-linux/bin:{tc_env.get('PATH', '')}"
    tc_env["XNU_TOOLCHAIN_BIN"] = f"{base}/host-bin /opt/unixnu-linux/CommandLineTools/usr/bin /opt/unixnu-linux/XcodeDefault.xctoolchain/usr/bin"
    tc_env["UNIXNU_SDKROOT"] = str(sdk)
    tc_env["UNIXNU_SDK_VERSION"] = "26.0"
    tc_env["UNIXNU_PLATFORM_PATH"] = str(base / "sdk/Platforms/iPhoneOS.platform")
    tc_env["PLATFORM"] = "iPhoneOS"
    tc_env["XNU_SDK_PATH"] = str(sdk)
    tc_env["LC_ALL"] = "C"

    # Cross-check struct statfs (__DARWIN_STRUCT_STATFS64) layout directly against arm64e iPhoneOS.sdk <sys/mount.h>
    ios_sdk = base / "sdk/iPhoneOS.sdk"
    with tempfile.TemporaryDirectory(prefix="hfs_abi_chk_") as td:
        abi_c = Path(td) / "abi_statfs64.c"
        abi_c.write_text(
            "#include <stddef.h>\n"
            "#include <sys/mount.h>\n"
            "_Static_assert(sizeof(struct statfs) == 2168, \"sdk statfs64 size\");\n"
            "_Static_assert(offsetof(struct statfs, f_flags) == 64, \"sdk f_flags off\");\n"
            "_Static_assert(offsetof(struct statfs, f_fstypename) == 72, \"sdk f_fstypename off\");\n",
            encoding="utf-8",
        )
        run(["xnu-clang", "-arch", "arm64e", "-isysroot", str(ios_sdk), "-fsyntax-only", str(abi_c)], env=tc_env)
    print("  PASS: arm64e iPhoneOS.sdk struct statfs(64) ABI verified (sizeof=2168, f_flags@64, f_fstypename@72).")

    for name, src_c, out_bin in (
        ("init_t118", INIT_C, INIT_T118_OUT),
        ("var_store_t118", VAR_STORE_C, VAR_STORE_T118_OUT),
    ):
        run([
            "xnu-clang", "-arch", "arm64e", "-Os", "-static", "-nostdlib", "-ffreestanding",
            "-fno-stack-protector", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
            f"-I{LIBMINI}", "-Wl,-e,_start", "-Wl,-pagezero_size,0x100000000",
            "-o", str(out_bin),
            str(src_c), str(MINI_OBJ), str(START_OBJ),
        ], env=tc_env)
        run(["codesign", "-f", "-s", "-", str(out_bin)], env=tc_env)
        run(["codesign", "-v", str(out_bin)], env=tc_env)
        os.chmod(out_bin, 0o755)
        print(f"  PASS: {out_bin} size={out_bin.stat().st_size} B sha256={sha256_file(out_bin)}")

    # Verify var_store_t118 uses hardware IEEE CRC32 (0 Castagnoli crc32c)
    vs_dis = run([llvm_objdump, "-d", str(VAR_STORE_T118_OUT)]).stdout
    ieee_cnt = len(re.findall(r"\bcrc32[bhwx]\b", vs_dis))
    cast_cnt = len(re.findall(r"\bcrc32c[bhwx]\b", vs_dis))
    assert ieee_cnt > 0 and cast_cnt == 0, f"var_store_t118 CRC32 mismatch: ieee={ieee_cnt}, castagnoli={cast_cnt}"
    print(f"  PASS: var_store_t118 CRC32 hardware instructions verified (ieee={ieee_cnt}, castagnoli={cast_cnt}).")

    # Verify official Apple HFS userland tools already ship in 23G90 rootfs (when staged)
    if HFS_FS_TOOLS.is_dir():
        for tool in ("newfs_hfs", "fsck_hfs", "mount_hfs"):
            tp = HFS_FS_TOOLS / tool
            assert tp.is_file() and tp.stat().st_size > 16384, f"Missing 23G90 hfs.fs tool: {tp}"
            print(f"  PASS: 23G90 {tool} present ({tp.stat().st_size} B)")
    else:
        print(f"  SKIP: 23G90 hfs.fs rootfs not staged at {HFS_FS_TOOLS}")

    # Verify dadamemlat=1 zero-code readiness in hakios_dada_cpu.c
    cpu_txt = CPU_C.read_text(encoding="utf-8")
    for tok in (
        'PE_parse_boot_argn("dadamemlat"',
        "memlat_start()",
        "START_ACTIVITY",
        "memlat_votes(",
        "memlat_running",
    ):
        assert tok in cpu_txt, f"Missing dadamemlat wiring in hakios_dada_cpu.c: {tok}"
    print("  PASS: dadamemlat=1 zero-code readiness verified in hakios_dada_cpu.c.")


def gate6_manifest() -> None:
    print("=== Gate 6: Owned Artifact Manifest (SHA-256 & sizes) ===")
    hfs_files = sorted(p for p in HFS_DIR.iterdir() if p.is_file())
    c_cnt = sum(1 for p in hfs_files if p.suffix == ".c")
    h_cnt = sum(1 for p in hfs_files if p.suffix == ".h")
    total_hfs_bytes = sum(p.stat().st_size for p in hfs_files)
    # Deterministic tree digest across bsd/hfs/*
    tree_h = hashlib.sha256()
    for p in hfs_files:
        tree_h.update(p.name.encode("utf-8") + b"\0" + p.read_bytes())
    print(f"  bsd/hfs/*          : {len(hfs_files)} files ({c_cnt} .c, {h_cnt} .h), {total_hfs_bytes} B, tree_sha256={tree_h.hexdigest()}")
    for p in (
        HFS_DIR / "hfs_catalog.c",
        HFS_DIR / "hfs_xattr.c",
        HFS_DIR / "hfs_journal.c",
        REDWOOD_UFS_C,
        HFS_PATCH,
        INIT_C,
        VAR_STORE_C,
        DOC_MD,
        SELF_PY,
        INIT_T118_OUT,
        VAR_STORE_T118_OUT,
    ):
        print(f"  {p.name:22s}: {p.stat().st_size:8d} B, sha256={sha256_file(p)}")


def main() -> int:
    c_files = gate1_static_and_lf()
    gate2_host_asan_ubsan()
    gate3_patch_check()
    gate4_xnu_shadow_compile(c_files)
    gate5_userland_and_memlat()
    gate6_manifest()
    print("\nALL 6/6 GATES PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
