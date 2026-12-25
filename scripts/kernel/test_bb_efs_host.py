#!/usr/bin/env python3
"""Host ASan+UBSan, XNU-12377 arm64e clang-24 (-fsyntax-only + -Werror obj + FP_ARITH=0 + symbols),
and UEFI loader clang-18 (-Wall -Wextra -Werror) verification suite for Baseband M0 EFS Hardware Safety Gate:
  - patches/xnu-12377/added/bsd/sys/hakios_bb_efs.h
  - patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c
  - patches/xnu-12377/added/bsd/dev/redwood_ufs.c
  - loader/loader.c

Runs offline on Linux (xiaoxin) using only temporary directories under /tmp or the script workspace.
NEVER writes to /root/hakios-nx789j and NEVER touches COM6/COM7/ADB/physical UFS.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
EFS_H = REPO / "patches/xnu-12377/added/bsd/sys/hakios_bb_efs.h"
EFS_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c"
UFS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c"
LOADER_C = REPO / "loader/loader.c"
THIS_PY = Path(__file__).resolve()

XNU_BASE = Path("/root/hakios-nx789j")
_SYSOPT_XNU_OBJ = Path("/root/hakios-nx789j-sysopt/build/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837")
_LEGACY_XNU_OBJ = XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"


def _select_xnu_obj() -> Path:
    env_override = os.environ.get("HAKIOS_XNU_OBJ")
    if env_override:
        p = Path(env_override)
        if p.is_dir():
            return p
    for cand in (_SYSOPT_XNU_OBJ, _LEGACY_XNU_OBJ):
        if (cand / "mach.development.bcm2837").is_file() and (
            cand / "bsd/DEVELOPMENT/redwood_ufs.o.json"
        ).is_file():
            return cand
    return _LEGACY_XNU_OBJ


XNU_OBJ = _select_xnu_obj()
IS_LINUX_XNU = XNU_OBJ.is_dir()

OWNED_FILES = (EFS_H, EFS_C, UFS_C, LOADER_C, THIS_PY)


def strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    src = re.sub(r"//[^\n]*", " ", src)
    return src


def pick_tool(*candidates: str) -> str | None:
    for cand in candidates:
        if os.path.isabs(cand):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
        else:
            found = shutil.which(cand)
            if found:
                return found
    return None


def extract_between(src: str, start_marker: str, end_marker: str) -> str:
    i = src.index(start_marker)
    j = src.index(end_marker, i)
    return src[i:j]


def gate1_lf_and_static_invariants() -> None:
    print("[1/5] Checking pure LF (CR=0), API signatures & static safety invariants...")
    for p in OWNED_FILES:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    efs_h = EFS_H.read_text(encoding="utf-8")
    efs_c = EFS_C.read_text(encoding="utf-8")
    ufs_c = UFS_C.read_text(encoding="utf-8")
    loader_c = LOADER_C.read_text(encoding="utf-8")

    # 1. Exact required C interface in hakios_bb_efs.h
    for token in (
        "enum hakios_efs_part",
        "HAKIOS_EFS_FS1",
        "HAKIOS_EFS_FS2",
        "HAKIOS_EFS_FSG",
        "HAKIOS_EFS_FSC",
        "HAKIOS_EFS_COUNT",
        "hakios_bb_efs_load(void);",
        "hakios_bb_efs_ready(void);",
        "hakios_bb_efs_size(enum hakios_efs_part p);",
        "hakios_bb_efs_read(enum hakios_efs_part p, uint64_t off, void *buf, size_t len);",
        "hakios_bb_efs_write(enum hakios_efs_part p, uint64_t off, const void *buf, size_t len);",
        "hakios_bb_efs_read_iovec(enum hakios_efs_part p, const struct hakios_efs_iovec *iov, size_t niov);",
        "hakios_bb_efs_write_iovec(enum hakios_efs_part p, const struct hakios_efs_const_iovec *iov, size_t niov);",
        "hakios_bb_efs_verify(void);",
        "hakios_bb_efs_reset_shadow(uint32_t part_mask);",
        "hakios_bb_efs_set_fsg_readonly(bool ro);",
        "hakios_bb_efs_tamper_latched(void);",
        "hakios_bb_efs_get_status(struct hakios_efs_status *out);",
        "hakios_bb_efs_format_status(char *out, size_t cap);",
    ):
        assert token in efs_h, f"Missing required interface token {token!r} in hakios_bb_efs.h"

    # 2. Sysctl (ALL strictly CTLFLAG_RD) & boot-arg bb_efs (default 0) in hakios_bb_efs.c
    efs_c_code = strip_c_comments(efs_c)
    assert "SYSCTL_NODE(_kern, OID_AUTO, hakios_bb_efs" in efs_c
    assert "SYSCTL_QUAD(_kern_hakios_bb_efs, OID_AUTO, denied" in efs_c
    assert "SYSCTL_PROC(_kern_hakios_bb_efs, OID_AUTO, status," in efs_c
    for m in re.finditer(r"SYSCTL_(?:NODE|UINT|QUAD|PROC)\([^;]+\);", efs_c_code, flags=re.S):
        assert "CTLFLAG_RD" in m.group(0) and "CTLFLAG_RW" not in m.group(0), (
            f"Non-RO sysctl in hakios_bb_efs.c: {m.group(0)}"
        )
    assert 'PE_parse_boot_argn("bb_efs"' in efs_c
    assert "efs_secure_zero(" in efs_c_code, "Missing volatile efs_secure_zero() heap scrubber"
    # hakios_bb_efs.c must NEVER call any UFS write function
    for bad_w in ("ufs_write(", "ufs_var_write(", "ufshc_write(", "redwood_ufs_write(", "ufs_request("):
        assert bad_w not in efs_c_code, f"Forbidden UFS write reference {bad_w!r} in hakios_bb_efs.c"
    fmt_m = re.search(r"hakios_bb_efs_format_status\(.*?\n\}\n", efs_c_code, flags=re.S)
    assert fmt_m is not None, "hakios_bb_efs_format_status() not found"
    for lit in re.findall(r'"[^"]*"', fmt_m.group(0)):
        for pii_tok in ("imei", "imsi", "iccid", "msisdn", "aid="):
            assert pii_tok not in lit.lower(), f"Privacy violation in hakios_bb_efs_format_status: {lit}"

    # 3. Zero ml_io_unmap anywhere in owned C files
    for p, txt in ((EFS_H, efs_h), (EFS_C, efs_c), (UFS_C, ufs_c), (LOADER_C, loader_c)):
        assert "ml_io_unmap(" not in strip_c_comments(txt), f"Forbidden ml_io_unmap() in {p.name}"

    # 4. Preserve existing redwood_ufs.c & loader.c regression redlines
    for bad in ("/dev/block/sdf", "modemst1", "modemst2", "fsg"):
        assert bad not in strip_c_comments(ufs_c), f"Unexpected token {bad!r} in redwood_ufs.c"
    for bad in ("/dev/block/sdf", "modemst1", "modemst2"):
        assert bad not in loader_c, f"Unexpected token {bad!r} in loader.c"
    assert "hakios_bb_efs_gate_check" in ufs_c
    assert "hakios_bb_efs_init();" in ufs_c
    assert "redwood_ufs_read_lun(" in ufs_c
    assert "BB_EFS_LOADER_GATE_START" in loader_c and "BB_EFS_LOADER_GATE_END" in loader_c
    assert "bb_efs_gate_check(" in loader_c and "bb_efs_scsi_gate_eval(" in loader_c

    # 5. ufs_ioctl regression guard: gate-allowed UNMAP/FORMAT/SYNCHRONIZE must return legacy ENOTTY (never 0 or EROFS)
    ioctl_src = extract_between(ufs_c, "static int\nufs_ioctl(", "static int\nufs_psize(")
    for op_tok in ("HAKIOS_UFS_OP_UNMAP", "HAKIOS_UFS_OP_FORMAT", "HAKIOS_UFS_OP_FLUSH"):
        assert op_tok in ioctl_src, f"Missing {op_tok} in ufs_ioctl()"
    assert "return gate_err != 0 ? gate_err : ENOTTY;" in ioctl_src
    assert "return gate_err != 0 ? gate_err : EROFS;" not in ioctl_src

    # 6. D1-1 + D1-2 defense-in-depth static invariants
    assert "HAKIOS_EFS_DENY_UNKNOWN_TARGET = 8" in efs_h
    assert "case HAKIOS_EFS_DENY_UNKNOWN_TARGET:" in efs_c
    assert "BB_EFS_DENY_UNKNOWN_TARGET 8" in loader_c
    assert "case BB_EFS_DENY_UNKNOWN_TARGET:" in loader_c
    assert "BB_EFS_UFS_BLOCKS_START" in ufs_c and "BB_EFS_UFS_BLOCKS_END" in ufs_c
    ufs_write_src = extract_between(ufs_c, "static int\nufs_write(", "static int\nufs_var_write(")
    assert "ufs_efs_gate_blocks(len)" in ufs_write_src, "ufs_write must use ceiling ufs_efs_gate_blocks(len)"
    assert 'offset / 4096ULL, len / 4096ULL, "ufs_write"' not in ufs_write_src
    # Wave 6: ALL write-gate call sites in redwood_ufs.c must use ceiling ufs_efs_gate_blocks() (zero truncating /4096 or /nbs)
    ufs_var_mb_src = extract_between(ufs_c, "static int\nufs_var_write_mailbox(", "static int\nufs_var_write(")
    assert "ufs_efs_gate_blocks(len)" in ufs_var_mb_src, "ufs_var_write_mailbox must use ufs_efs_gate_blocks(len)"
    assert "len / nbs, \"ufs_var_write_mailbox\"" not in ufs_var_mb_src
    ufs_var_w_src = extract_between(ufs_c, "static int\nufs_var_write(", "static int\nufs_var_sync(")
    assert "ufs_efs_gate_blocks(len)" in ufs_var_w_src, "ufs_var_write must use ufs_efs_gate_blocks(len)"
    assert "len / 4096ULL, \"ufs_var_write\"" not in ufs_var_w_src
    ufs_strat_src = extract_between(ufs_c, "static void\nufs_strategy(", "static int\nufs_ioctl(")
    assert "ufs_efs_gate_blocks((uint64_t)buf_count(bp))" in ufs_strat_src, "ufs_strategy must use ufs_efs_gate_blocks()"
    assert "(uint64_t)buf_count(bp) / 4096ULL" not in ufs_strat_src
    # Wave 6: 0x9E SERVICE ACTION IN(16) restricted strictly to SA=0x10 (READ CAPACITY 16) in both kernel & loader
    assert "(cdb[1] & 0x1fu) == 0x10u" in efs_c_code and "(cdb[1] & 0x1fu) == 0x10u" in strip_c_comments(loader_c)
    assert "BB_EFS_LOADER_SCSI_EX_GUARD_START" in loader_c and "BB_EFS_LOADER_SCSI_EX_GUARD_END" in loader_c
    scsi_guard_src = extract_between(loader_c, "/* BB_EFS_LOADER_SCSI_EX_GUARD_START */", "/* BB_EFS_LOADER_SCSI_EX_GUARD_END */")
    assert "if (direction == 1U || cdb[0] == 0x35U)" in scsi_guard_src
    assert "nx_ufshc_scsi_write_guard(" in scsi_guard_src
    scsi_ex_src = extract_between(loader_c, "static int\nnx_ufshc_scsi_ex(", "static int\nnx_ufshc_scsi(")
    assert "nx_ufshc_scsi_write_guard_win(" in scsi_ex_src and "block_write_requested && nx_unixnu_bio != NULL" in scsi_ex_src

    print("  PASS: 5/5 files pure LF (CR=0), exact API/sysctl/boot-arg, ioctl ENOTTY parity & D1-1/D1-2 static redlines OK")


def gate2_asan_ubsan_host_tests() -> None:
    print("[2/5] Compiling & running ASan+UBSan host test suite (hakios_bb_efs.c + loader.c gate)...")
    cc = pick_tool("/usr/bin/clang", "/usr/bin/gcc", "clang", "gcc", "cc")
    assert cc, "No host C compiler found"

    loader_txt = LOADER_C.read_text(encoding="utf-8")
    ufs_txt = UFS_C.read_text(encoding="utf-8")
    loader_gate_src = extract_between(
        loader_txt,
        "/* BB_EFS_LOADER_GATE_START */",
        "/* BB_EFS_LOADER_GATE_END */",
    )
    ufs_blocks_src = extract_between(
        ufs_txt,
        "/* BB_EFS_UFS_BLOCKS_START */",
        "/* BB_EFS_UFS_BLOCKS_END */",
    )
    loader_range_src = extract_between(
        loader_txt,
        "static int\nnx_write_range_ok(",
        "\n}\n",
    ) + "\n}\n"
    loader_scsi_guard_src = extract_between(
        loader_txt,
        "/* BB_EFS_LOADER_SCSI_EX_GUARD_START */",
        "/* BB_EFS_LOADER_SCSI_EX_GUARD_END */",
    )

    harness = f"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hakios_bb_efs.h"

#define BLOCK_OP_READ          0u
#define BLOCK_OP_WRITE         1u
#define BLOCK_OP_UNMAP         2u
#define BLOCK_OP_FORMAT        3u
#define BLOCK_OP_WRITE_BUFFER  4u
#define BLOCK_OP_FLUSH         5u

#define BLOCK_NX_UNIXNU_FIRST     115482368ULL
#define BLOCK_NX_WRITE_FIRST      3670016ULL
#define BLOCK_NX_WRITE_END        8388608ULL
#define BLOCK_NX_ABS_WRITE_FIRST  (BLOCK_NX_UNIXNU_FIRST + BLOCK_NX_WRITE_FIRST)
#define BLOCK_NX_ABS_WRITE_END    (BLOCK_NX_UNIXNU_FIRST + BLOCK_NX_WRITE_END)

/* Verbatim loader.c core0 gate logic extracted directly from loader/loader.c */
{loader_gate_src}

/* Verbatim redwood_ufs.c D1-2a ceiling block helper extracted directly from redwood_ufs.c */
{ufs_blocks_src}

/* Verbatim loader.c D1-2b range & SCSI write/sync guard extracted directly from loader/loader.c */
{loader_range_src}
{loader_scsi_guard_src}

static unsigned g_checks = 0;

/* ---- Helper: IEEE 802.3 CRC32 for building authentic NX789J LUN5 GPT image ---- */
static uint32_t
test_crc32(const uint8_t *data, size_t len, bool zero_hdr_crc)
{{
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++) {{
        uint8_t b = (zero_hdr_crc && i >= 16u && i < 20u) ? 0u : data[i];
        crc ^= b;
        for (unsigned bit = 0; bit < 8u; bit++) {{
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
        }}
    }}
    return ~crc;
}}

static void
put_le32(uint8_t *p, uint32_t v)
{{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}}

static void
put_le64(uint8_t *p, uint64_t v)
{{
    put_le32(p, (uint32_t)(v & 0xffffffffu));
    put_le32(p + 4, (uint32_t)(v >> 32));
}}

static void
put_utf16_ascii(uint8_t *dst, const char *s)
{{
    memset(dst, 0, 72);
    for (size_t i = 0; i < 36u && s[i] != '\\0'; i++) {{
        dst[2u * i] = (uint8_t)s[i];
        dst[2u * i + 1u] = 0u;
    }}
}}

/* ---- Suite 1: Standard NIST FIPS 180-4 SHA-256 test vectors ---- */
static void
sha256_hex(const uint8_t digest[32], char out[65])
{{
    static const char hex[] = "0123456789abcdef";
    for (unsigned i = 0; i < 32u; i++) {{
        out[2u * i] = hex[digest[i] >> 4];
        out[2u * i + 1u] = hex[digest[i] & 0xfu];
    }}
    out[64] = '\\0';
}}

static void
check_sha256_vec(const char *msg, const char *want_hex, const char *label)
{{
    struct hakios_sha256_ctx ctx;
    uint8_t out[32];
    char got[65];

    hakios_sha256_init(&ctx);
    hakios_sha256_update(&ctx, (const uint8_t *)msg, strlen(msg));
    hakios_sha256_final(&ctx, out);
    sha256_hex(out, got);
    if (strcmp(got, want_hex) != 0) {{
        fprintf(stderr, "SHA256 FAIL (%s): got=%s want=%s\\n", label, got, want_hex);
        abort();
    }}
    g_checks++;
}}

static void
suite1_sha256_vectors(void)
{{
    check_sha256_vec("",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "empty");
    check_sha256_vec("abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "abc");
    check_sha256_vec("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", "56B_boundary");
    check_sha256_vec(
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1", "112B_two_block");

    /* 55-byte boundary & 64-byte single block */
    char a55[56], a64[65];
    memset(a55, 'a', 55); a55[55] = '\\0';
    memset(a64, 'a', 64); a64[64] = '\\0';
    check_sha256_vec(a55,
        "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318", "55B_a");
    check_sha256_vec(a64,
        "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb", "64B_a");

    /* 1,000,000 'a's streamed with irregular chunk sizes */
    {{
        struct hakios_sha256_ctx ctx;
        uint8_t chunk[4096], out[32];
        char got[65];
        size_t rem = 1000000u;
        const size_t steps[] = {{ 1, 7, 55, 63, 64, 65, 127, 513, 4096 }};
        unsigned sidx = 0;

        memset(chunk, 'a', sizeof(chunk));
        hakios_sha256_init(&ctx);
        while (rem > 0u) {{
            size_t take = steps[sidx++ % (sizeof(steps) / sizeof(steps[0]))];
            if (take > rem) take = rem;
            hakios_sha256_update(&ctx, chunk, take);
            rem -= take;
        }}
        hakios_sha256_final(&ctx, out);
        sha256_hex(out, got);
        assert(strcmp(got, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0);
        g_checks++;
    }}
}}

/* ---- Suite 2: Dual-layer write gate equivalence (kernel hakios_bb_efs.c == loader.c) ---- */
static void
expect_gate_both(bool want_allow, uint8_t lun, uint16_t unit, const char *name,
    const uint8_t *tguid, uint64_t start_lba, uint64_t lba, uint64_t count,
    enum hakios_bb_efs_op op, const char *label)
{{
    struct hakios_efs_gate_target t = {{
        .lun = lun,
        .unit = unit,
        .name = name,
        .type_guid = tguid,
        .unique_guid = NULL,
        .start_lba = start_lba,
        .lba = lba,
        .count = count,
    }};
    enum hakios_efs_deny_reason kr = hakios_bb_efs_gate_eval(&t, op);
    int lr = bb_efs_gate_eval(lun, unit, name, tguid, start_lba, lba, count, (uint32_t)op);
    uint64_t before = hakios_bb_efs_denied_count();
    int rc = hakios_bb_efs_gate_check(&t, op, label);
    uint64_t after = hakios_bb_efs_denied_count();

    if ((int)kr != lr || strcmp(hakios_bb_efs_deny_str(kr), bb_efs_reason_str(lr)) != 0) {{
        fprintf(stderr, "GATE DIVERGENCE [%s]: kernel=%d(%s) loader=%d(%s)\\n",
            label, (int)kr, hakios_bb_efs_deny_str(kr), lr, bb_efs_reason_str(lr));
        abort();
    }}
    if (want_allow) {{
        if (kr != HAKIOS_EFS_ALLOW || rc != 0 || after != before) {{
            fprintf(stderr, "GATE FALSE-DENY [%s]: kr=%d rc=%d\\n", label, (int)kr, rc);
            abort();
        }}
    }} else {{
        if (kr == HAKIOS_EFS_ALLOW || rc != EPERM || after != before + 1ULL) {{
            fprintf(stderr, "GATE MISSED-DENY [%s]: kr=%d rc=%d delta=%llu\\n",
                label, (int)kr, rc, (unsigned long long)(after - before));
            abort();
        }}
    }}
    g_checks++;
}}

static void
expect_gate_reason_both(enum hakios_efs_deny_reason want_reason, uint8_t lun, uint16_t unit,
    const char *name, const uint8_t *tguid, uint64_t start_lba, uint64_t lba, uint64_t count,
    enum hakios_bb_efs_op op, const char *label)
{{
    struct hakios_efs_gate_target t = {{
        .lun = lun,
        .unit = unit,
        .name = name,
        .type_guid = tguid,
        .unique_guid = NULL,
        .start_lba = start_lba,
        .lba = lba,
        .count = count,
    }};
    enum hakios_efs_deny_reason kr = hakios_bb_efs_gate_eval(&t, op);
    int lr = bb_efs_gate_eval(lun, unit, name, tguid, start_lba, lba, count, (uint32_t)op);
    uint64_t before = hakios_bb_efs_denied_count();
    int rc = hakios_bb_efs_gate_check(&t, op, label);
    uint64_t after = hakios_bb_efs_denied_count();

    if ((int)kr != lr || strcmp(hakios_bb_efs_deny_str(kr), bb_efs_reason_str(lr)) != 0) {{
        fprintf(stderr, "GATE DIVERGENCE [%s]: kernel=%d(%s) loader=%d(%s)\\n",
            label, (int)kr, hakios_bb_efs_deny_str(kr), lr, bb_efs_reason_str(lr));
        abort();
    }}
    if (kr != want_reason) {{
        fprintf(stderr, "GATE REASON MISMATCH [%s]: got=%d(%s) want=%d(%s)\\n",
            label, (int)kr, hakios_bb_efs_deny_str(kr),
            (int)want_reason, hakios_bb_efs_deny_str(want_reason));
        abort();
    }}
    if (want_reason == HAKIOS_EFS_ALLOW) {{
        assert(rc == 0 && after == before);
    }} else {{
        assert(rc == EPERM && after == before + 1ULL);
    }}
    g_checks++;
}}

static void
expect_scsi_both(bool want_allow, uint8_t lun, uint32_t dir, const uint8_t *cdb, unsigned len, const char *label)
{{
    enum hakios_efs_deny_reason kr = hakios_bb_efs_scsi_gate_eval(lun, dir, cdb, len);
    int lr = bb_efs_scsi_gate_eval(lun, dir, cdb, len);
    if ((int)kr != lr) {{
        fprintf(stderr, "SCSI GATE DIVERGENCE [%s]: kernel=%d loader=%d\\n", label, (int)kr, lr);
        abort();
    }}
    if (want_allow != (kr == HAKIOS_EFS_ALLOW)) {{
        fprintf(stderr, "SCSI GATE FAIL [%s]: want_allow=%d got_reason=%d\\n", label, (int)want_allow, (int)kr);
        abort();
    }}
    g_checks++;
}}

static void
suite2_dual_write_gate(void)
{{
    /* Real GUIDs from NX789J gpt_sdf.bin, gpt_sde.bin, gpt_head.bin, and darwin/unixnu */
    static const uint8_t guid_darwin[16]  = BB_GUID_BYTES(0x7c3457efu, 0x0000u, 0x11aau, 0xaau, 0x11u, 0x00u, 0x30u, 0x65u, 0x43u, 0xecu, 0xacu);
    static const uint8_t guid_unixnu[16]  = BB_GUID_BYTES(0x0fc63dafu, 0x8483u, 0x4772u, 0x8eu, 0x79u, 0x3du, 0x69u, 0xd8u, 0x47u, 0x7du, 0xe4u);
    static const uint8_t guid_fs1[16]     = BB_GUID_BYTES(0xebbeadafu, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu);
    static const uint8_t guid_fs2[16]     = BB_GUID_BYTES(0x0a288b1fu, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu);
    static const uint8_t guid_fsg[16]     = BB_GUID_BYTES(0x638ff8e2u, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu);
    static const uint8_t guid_fsc[16]     = BB_GUID_BYTES(0x57b90a16u, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu);
    static const uint8_t guid_ztecfg[16]  = BB_GUID_BYTES(0xd0271ee3u, 0x60f5u, 0x571fu, 0xb9u, 0x2au, 0x9du, 0x9cu, 0x6bu, 0x00u, 0x90u, 0x7cu);
    static const uint8_t guid_modema[16]  = BB_GUID_BYTES(0x77036cd4u, 0x03d5u, 0x42bbu, 0x8eu, 0xd1u, 0x37u, 0xe5u, 0xa8u, 0x8bu, 0xaau, 0x34u);
    static const uint8_t guid_modemb[16]  = BB_GUID_BYTES(0xebd0a0a2u, 0xb9e5u, 0x4433u, 0x87u, 0xc0u, 0x68u, 0xb6u, 0xb7u, 0x26u, 0x99u, 0xc7u);
    static const uint8_t guid_bootb[16]   = BB_GUID_BYTES(0x20117f86u, 0xe985u, 0x4357u, 0xb9u, 0xeeu, 0x37u, 0x4bu, 0xc1u, 0xd8u, 0x48u, 0x7du);
    static const uint8_t guid_vbootb[16]  = BB_GUID_BYTES(0x6d286a7fu, 0x9f1eu, 0x46b3u, 0xacu, 0xf4u, 0x96u, 0xa0u, 0x59u, 0x1fu, 0xe6u, 0x6fu);
    static const uint8_t guid_vbsysb[16]  = BB_GUID_BYTES(0x1344859du, 0x3a6au, 0x4c14u, 0xa3u, 0x16u, 0x9eu, 0x69u, 0x6bu, 0x3au, 0x54u, 0x00u);

    hakios_bb_efs_test_reset(NULL, NULL, false);

    /* 2A. LUN 5: ALL write-class ops denied by LUN, unit, name, and GUID */
    const enum hakios_bb_efs_op wops[] = {{
        HAKIOS_UFS_OP_WRITE, HAKIOS_UFS_OP_UNMAP, HAKIOS_UFS_OP_FORMAT,
        HAKIOS_UFS_OP_WRITE_BUFFER, HAKIOS_UFS_OP_FLUSH, (enum hakios_bb_efs_op)99
    }};
    for (unsigned i = 0; i < sizeof(wops) / sizeof(wops[0]); i++) {{
        expect_gate_both(false, 5, 5, "unit5", NULL, 0, 32, 1, wops[i], "lun5_unit5");
        expect_gate_both(false, 5, 0xffff, "anything", NULL, 0, 0, 1, wops[i], "lun5_by_lun");
        expect_gate_both(false, 0xff, 5, "anything", NULL, 0, 0, 1, wops[i], "lun5_by_unit");
        expect_gate_both(false, 0xff, 0xffff, "sdf", NULL, 0, 0, 1, wops[i], "lun5_by_sdf");
        expect_gate_both(false, 0xff, 0xffff, "modemst1", NULL, 32, 0, 1, wops[i], "efs_modemst1");
        expect_gate_both(false, 0xff, 0xffff, "modemst2", NULL, 1056, 0, 1, wops[i], "efs_modemst2");
        expect_gate_both(false, 0xff, 0xffff, "MODEMST1", NULL, 32, 0, 1, wops[i], "efs_MODEMST1_ci");
        expect_gate_both(false, 0xff, 0xffff, "fsg", NULL, 2080, 0, 1, wops[i], "efs_fsg");
        expect_gate_both(false, 0xff, 0xffff, "fsc", NULL, 3104, 0, 1, wops[i], "efs_fsc");
        expect_gate_both(false, 0xff, 0xffff, "modem_fs1", NULL, 32, 0, 1, wops[i], "efs_modem_fs1");
        expect_gate_both(false, 0xff, 0xffff, "modem_fs2", NULL, 1056, 0, 1, wops[i], "efs_modem_fs2");
        expect_gate_both(false, 0xff, 0xffff, "modem_fsg", NULL, 2080, 0, 1, wops[i], "efs_modem_fsg");
        expect_gate_both(false, 0xff, 0xffff, "modem_fsc", NULL, 3104, 0, 1, wops[i], "efs_modem_fsc");
        expect_gate_both(false, 0xff, 0xffff, "fsg_a", NULL, 2080, 0, 1, wops[i], "efs_fsg_a");
        expect_gate_both(false, 0xff, 0xffff, "fsc_a", NULL, 3104, 0, 1, wops[i], "efs_fsc_a");
        expect_gate_both(false, 0xff, 0xffff, "ztecfg", NULL, 3136, 0, 1, wops[i], "efs_ztecfg");
        expect_gate_both(false, 0xff, 0xffff, "ALIGN_TO_128K_2", NULL, 6, 0, 1, wops[i], "efs_align");
    }}
    /* Disguised as "darwin" on LUN 0, caught by LUN 5 EFS Type GUIDs */
    expect_gate_both(false, 0, 0, "darwin", guid_fs1, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "disguised_fs1_guid");
    expect_gate_both(false, 0, 0, "darwin", guid_fs2, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "disguised_fs2_guid");
    expect_gate_both(false, 0, 0, "darwin", guid_fsg, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "disguised_fsg_guid");
    expect_gate_both(false, 0, 0, "darwin", guid_fsc, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "disguised_fsc_guid");
    expect_gate_both(false, 0, 0, "darwin", guid_ztecfg, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "disguised_ztecfg_guid");

    /* 2B. LUN 4 modem_a / modem_b & Slot B (_b) partitions denied */
    expect_gate_both(false, 4, 4, "modem_a", guid_modema, 4870, 0, 1, HAKIOS_UFS_OP_WRITE, "modem_a");
    expect_gate_both(false, 4, 4, "modem_b", guid_modemb, 357184, 0, 1, HAKIOS_UFS_OP_WRITE, "modem_b");
    expect_gate_both(false, 0xff, 0xffff, "MODEM_A", NULL, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "modem_a_no_lun");
    expect_gate_both(false, 0xff, 0xffff, "Modem_B", NULL, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "modem_b_no_lun");
    expect_gate_both(false, 0, 0, "darwin", guid_modema, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "disguised_modema_guid");
    expect_gate_both(false, 0, 0, "darwin", guid_modemb, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "disguised_modemb_guid");
    expect_gate_both(false, 4, 4, "unit4", NULL, 0, 4870, 1, HAKIOS_UFS_OP_WRITE, "lun4_raw_modema");
    expect_gate_both(false, 4, 4, "unit4", NULL, 0, 357184, 1, HAKIOS_UFS_OP_WRITE, "lun4_raw_modemb");
    expect_gate_both(false, 4, 4, "unit4", NULL, 0, UINT64_MAX, 2, HAKIOS_UFS_OP_WRITE, "lun4_raw_overflow");
    /* Slot B across LUN 0, LUN 2, LUN 4 */
    expect_gate_both(false, 0, 0, "vbmeta_system_b", guid_vbsysb, 4203288, 0, 1, HAKIOS_UFS_OP_WRITE, "lun0_vbmeta_b");
    expect_gate_both(false, 0, 0, "darwin", guid_vbsysb, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "disguised_vbsysb_guid");
    expect_gate_both(false, 4, 4, "boot_b", guid_bootb, 465632, 0, 1, HAKIOS_UFS_OP_WRITE, "boot_b");
    expect_gate_both(false, 4, 4, "vendor_boot_b", guid_vbootb, 635296, 0, 1, HAKIOS_UFS_OP_WRITE, "vendor_boot_b");
    expect_gate_both(false, 0xff, 0xffff, "uefi_b", NULL, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "uefi_b_nolun");
    expect_gate_both(false, 0xff, 0xffff, "dsp_b", NULL, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "dsp_b_nolun");
    expect_gate_both(false, 0xff, 0xffff, "XBL_B", NULL, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "xbl_b_ci");
    expect_gate_both(false, 0xff, 0xffff, "apdpb", NULL, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "apdpb");
    expect_gate_both(false, 2, 2, "unit2", NULL, 0, 6, 1, HAKIOS_UFS_OP_WRITE, "lun2_sdc");
    expect_gate_both(false, 0, 0, "darwin", guid_bootb, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "disguised_bootb_guid");
    expect_gate_both(false, 0, 0, "darwin", guid_vbootb, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "disguised_vbootb_guid");
    expect_gate_both(false, 4, 4, "unit4", NULL, 0, 465632, 1, HAKIOS_UFS_OP_WRITE, "lun4_raw_slotb");
    /* Non-LUN0 writes */
    expect_gate_both(false, 1, 1, "xbl_a", NULL, 6, 0, 1, HAKIOS_UFS_OP_WRITE, "lun1_xbl_a");
    expect_gate_both(false, 3, 3, "cdt", NULL, 32, 0, 1, HAKIOS_UFS_OP_WRITE, "lun3_cdt");
    expect_gate_both(false, 0xc4, 0xffff, "rpmb", NULL, 0, 0, 1, HAKIOS_UFS_OP_WRITE, "wlun_rpmb");

    /* 2C. Destructive ops (UNMAP, FORMAT, WRITE_BUFFER) denied EVEN on darwin / unixnu */
    expect_gate_both(false, 0, 0, "darwin", guid_darwin, 25374720, 2042368, 1, HAKIOS_UFS_OP_UNMAP, "darwin_unmap");
    expect_gate_both(false, 0, 0, "darwin", guid_darwin, 25374720, 2042368, 1, HAKIOS_UFS_OP_FORMAT, "darwin_format");
    expect_gate_both(false, 0, 0, "darwin", guid_darwin, 25374720, 2042368, 1, HAKIOS_UFS_OP_WRITE_BUFFER, "darwin_wbuf");
    expect_gate_both(false, 0, 0xffff, "unixnu", guid_unixnu, 115482368, 3670016, 1, HAKIOS_UFS_OP_UNMAP, "unixnu_unmap");
    expect_gate_both(false, 0, 0xffff, "unixnu", guid_unixnu, 115482368, 3670016, 1, HAKIOS_UFS_OP_FORMAT, "unixnu_format");
    expect_gate_both(false, 0, 0xffff, "unixnu", guid_unixnu, 115482368, 3670016, 1, HAKIOS_UFS_OP_WRITE_BUFFER, "unixnu_wbuf");

    /* 2D. Legitimate darwin & unixnu writes PASS through EFS gate (handled by existing whitelists) */
    expect_gate_both(true, 0, 0, "darwin", guid_darwin, 25374720, 2042368, 16, HAKIOS_UFS_OP_WRITE, "darwin_write_ok");
    expect_gate_both(true, 0xff, 0, "darwin", guid_darwin, 25374720, 2042368, 16, HAKIOS_UFS_OP_WRITE, "darwin_write_nolun_ok");
    expect_gate_both(true, 0, 0, "darwin", guid_darwin, 25374720, 2042368, 0, HAKIOS_UFS_OP_FLUSH, "darwin_flush_ok");
    expect_gate_both(true, 0, 0xffff, "unixnu", guid_unixnu, 115482368, 3670016, 16, HAKIOS_UFS_OP_WRITE, "unixnu_write_ok");
    expect_gate_both(true, 0, 0xffff, "unixnu", guid_unixnu, 115482368, 3670016, 0, HAKIOS_UFS_OP_FLUSH, "unixnu_flush_ok");

    /* 2E. Pure reads ALWAYS allowed by write gate (even on LUN 5 / modem_b / boot_b) */
    expect_gate_both(true, 5, 5, "unit5", NULL, 0, 1, 1, HAKIOS_UFS_OP_READ, "lun5_read_ok");
    expect_gate_both(true, 5, 5, "modemst1", guid_fs1, 32, 0, 16, HAKIOS_UFS_OP_READ, "modemst1_read_ok");
    expect_gate_both(true, 4, 4, "modem_b", guid_modemb, 357184, 0, 16, HAKIOS_UFS_OP_READ, "modem_b_read_ok");
    expect_gate_both(true, 4, 4, "boot_b", guid_bootb, 465632, 0, 16, HAKIOS_UFS_OP_READ, "boot_b_read_ok");

    /* 2F. Raw SCSI CDB gate equivalence (loader nx_ufshc_scsi_ex + kernel mirror) */
    const uint8_t cdb_read10[10]  = {{ 0x28, 0, 0, 0, 0, 32, 0, 0, 1, 0 }};
    const uint8_t cdb_write10[10] = {{ 0x2a, 0, 0, 0, 0, 32, 0, 0, 1, 0 }};
    const uint8_t cdb_write16[16] = {{ 0x8a, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0, 0, 1, 0, 0 }};
    const uint8_t cdb_unmap[10]   = {{ 0x42, 0, 0, 0, 0, 0, 0, 0, 24, 0 }};
    const uint8_t cdb_format[6]   = {{ 0x04, 0, 0, 0, 0, 0 }};
    const uint8_t cdb_wbuf[10]    = {{ 0x3b, 0, 0, 0, 0, 0, 0, 0x10, 0, 0 }};
    const uint8_t cdb_sync[10]    = {{ 0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0 }};
    const uint8_t cdb_ssu[6]      = {{ 0x1b, 0, 0, 0, 0x10, 0 }};
    const uint8_t cdb_tur[6]      = {{ 0x00, 0, 0, 0, 0, 0 }};
    const uint8_t cdb_m_a[10]     = {{ 0x2a, 0, 0, 0, 0x13, 0x06, 0, 0, 1, 0 }}; /* LBA 4870 */

    expect_scsi_both(true,  5, 2, cdb_read10, 10, "scsi_lun5_read10_ok");
    expect_scsi_both(true,  5, 0, cdb_tur, 6, "scsi_lun5_tur_ok");
    expect_scsi_both(true,  0xd0, 0, cdb_ssu, 6, "scsi_wlun_d0_ssu_ok");
    expect_scsi_both(false, 5, 0, cdb_ssu, 6, "scsi_lun5_ssu_deny");
    expect_scsi_both(false, 5, 1, cdb_write10, 10, "scsi_lun5_write10_deny");
    expect_scsi_both(false, 5, 1, cdb_write16, 16, "scsi_lun5_write16_deny");
    expect_scsi_both(false, 5, 1, cdb_unmap, 10, "scsi_lun5_unmap_dir1_deny");
    expect_scsi_both(false, 5, 0, cdb_unmap, 10, "scsi_lun5_unmap_dir0_deny");
    expect_scsi_both(false, 5, 0, cdb_format, 6, "scsi_lun5_format_deny");
    expect_scsi_both(false, 5, 1, cdb_wbuf, 10, "scsi_lun5_wbuf_deny");
    expect_scsi_both(false, 5, 0, cdb_sync, 10, "scsi_lun5_sync_deny");
    expect_scsi_both(false, 4, 1, cdb_m_a, 10, "scsi_lun4_modema_write10_deny");
    expect_scsi_both(false, 2, 1, cdb_write10, 10, "scsi_lun2_slotb_write10_deny");
    expect_scsi_both(false, 0, 1, cdb_unmap, 10, "scsi_lun0_unmap_deny");
    expect_scsi_both(false, 0, 0, cdb_format, 6, "scsi_lun0_format_deny");
    expect_scsi_both(false, 0, 1, cdb_wbuf, 10, "scsi_lun0_wbuf_deny");
    expect_scsi_both(false, 0, 1, cdb_write16, 16, "scsi_lun0_write16_deny");
    expect_scsi_both(true,  0, 1, cdb_write10, 10, "scsi_lun0_write10_pass_to_window");
    expect_scsi_both(true,  0, 0, cdb_sync, 10, "scsi_lun0_sync_pass_to_window");
    /* 0x9E SERVICE ACTION IN(16): strictly READ CAPACITY(16) SA=0x10 allowed; all other SA denied */
    const uint8_t cdb_rcap16[16]     = {{ 0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0 }};
    const uint8_t cdb_9e_other[16]   = {{ 0x9e, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0 }};
    const uint8_t cdb_9e_trunc[1]    = {{ 0x9e }};
    expect_scsi_both(true,  5, 2, cdb_rcap16, 16, "scsi_lun5_rcap16_sa10_ok");
    expect_scsi_both(false, 5, 2, cdb_9e_other, 16, "scsi_lun5_9e_sa12_deny");
    expect_scsi_both(false, 5, 2, cdb_9e_trunc, 1, "scsi_lun5_9e_trunc_deny");
    expect_scsi_both(false, 0, 2, cdb_9e_other, 16, "scsi_lun0_9e_sa12_deny");
    expect_scsi_both(false, 0, 1, cdb_rcap16, 16, "scsi_lun0_rcap16_dir1_deny");

    /* 2G. loader.c core0 behavioral equivalence + D1-1 fail-closed unknown target guard */
    {{
        static const uint8_t guid_logdump[16] = BB_GUID_BYTES(0x5af80809u, 0xaabbu, 0x4943u,
            0x91u, 0x68u, 0xcdu, 0xfcu, 0x38u, 0x74u, 0x25u, 0x98u);
        static const uint8_t guid_userdata[16] = BB_GUID_BYTES(0x1b81e7e6u, 0xf50du, 0x419bu,
            0xa7u, 0x39u, 0x2au, 0xeeu, 0xf8u, 0xdau, 0x33u, 0x35u);

        assert((int)HAKIOS_EFS_DENY_UNKNOWN_TARGET == 8 && BB_EFS_DENY_UNKNOWN_TARGET == 8);
        assert(strcmp(hakios_bb_efs_deny_str(HAKIOS_EFS_DENY_UNKNOWN_TARGET), "UNKNOWN_TARGET_FORBIDDEN") == 0);
        assert(strcmp(bb_efs_reason_str(BB_EFS_DENY_UNKNOWN_TARGET), "UNKNOWN_TARGET_FORBIDDEN") == 0);
        g_checks += 3;

        /* DSU partition read allowed; write now fails closed at EFS gate (D1-1) before block_dsu_part RO check */
        expect_gate_reason_both(HAKIOS_EFS_ALLOW, 0xff, 0xffff, "dsu", NULL, 0, 0, 16, HAKIOS_UFS_OP_READ, "dsu_read_ok");
        expect_gate_reason_both(HAKIOS_EFS_DENY_UNKNOWN_TARGET, 0xff, 0xffff, "dsu", NULL, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "dsu_write_deny_unknown");
        /* fastboot oem dsu patch (dsu_write on userdata) & var explicitly whitelisted under D1-1 */
        expect_gate_reason_both(HAKIOS_EFS_ALLOW, 0xff, 0xffff, "userdata", guid_userdata, 4350760, 0, 16, HAKIOS_UFS_OP_WRITE, "oem_dsu_userdata_ok");
        expect_gate_reason_both(HAKIOS_EFS_ALLOW, 0xff, 0xffff, "USERDATA", guid_userdata, 4350760, 0, 16, HAKIOS_UFS_OP_FLUSH, "userdata_ci_flush_ok");
        expect_gate_reason_both(HAKIOS_EFS_ALLOW, 0xff, 0xffff, "var", NULL, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "var_whitelist_write_ok");
        expect_gate_reason_both(HAKIOS_EFS_ALLOW, 0xff, 0xffff, "VAR", NULL, 0, 0, 0, HAKIOS_UFS_OP_FLUSH, "var_ci_whitelist_flush_ok");
        /* Unknown LUN/unit (0xff/0xffff) with non-whitelisted or NULL/empty names MUST fail closed */
        expect_gate_reason_both(HAKIOS_EFS_DENY_UNKNOWN_TARGET, 0xff, 0xffff, "custom_part", NULL, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_custom_part_write_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_UNKNOWN_TARGET, 0xff, 0xffff, "custom_part", NULL, 0, 0, 0, HAKIOS_UFS_OP_FLUSH, "d1_1_custom_part_flush_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_UNKNOWN_TARGET, 0xff, 0xffff, NULL, NULL, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_null_name_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_UNKNOWN_TARGET, 0xff, 0xffff, "", NULL, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_empty_name_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_UNKNOWN_TARGET, 0xff, 0xffff, "logdump", guid_logdump, 699259, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_logdump_unknown_lun_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_UNKNOWN_TARGET, 0xff, 0xffff, "darwin", guid_darwin, 25374720, 2042368, 16, HAKIOS_UFS_OP_WRITE, "d1_1_darwin_unknown_lun_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_UNKNOWN_TARGET, 0xff, 0xffff, "unixnu", guid_unixnu, 115482368, 3670016, 16, HAKIOS_UFS_OP_WRITE, "d1_1_unixnu_unknown_lun_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_UNKNOWN_TARGET, 0xff, 0xffff, "userdata2", NULL, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_userdata_suffix_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_UNKNOWN_TARGET, 0xff, 0xffff, "var2", NULL, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_var_suffix_deny");
        /* Pure reads on unknown target remain allowed; resolved LUN 0 non-whitelisted still passes to downstream whitelists */
        expect_gate_reason_both(HAKIOS_EFS_ALLOW, 0xff, 0xffff, "custom_part", NULL, 0, 0, 16, HAKIOS_UFS_OP_READ, "d1_1_custom_part_read_ok");
        expect_gate_reason_both(HAKIOS_EFS_ALLOW, 0xff, 0xffff, NULL, NULL, 0, 0, 16, HAKIOS_UFS_OP_READ, "d1_1_null_name_read_ok");
        expect_gate_reason_both(HAKIOS_EFS_ALLOW, 0, 0xffff, "logdump", guid_logdump, 699259, 0, 16, HAKIOS_UFS_OP_WRITE, "logdump_lun0_ok");
        /* Whitelist names MUST NOT bypass destructive-op, EFS/modem/Slot-B GUID, or non-LUN0 rules */
        expect_gate_reason_both(HAKIOS_EFS_DENY_DESTRUCTIVE_OP, 0xff, 0xffff, "userdata", guid_userdata, 0, 0, 16, HAKIOS_UFS_OP_UNMAP, "d1_1_userdata_unmap_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_DESTRUCTIVE_OP, 0xff, 0xffff, "var", NULL, 0, 0, 16, HAKIOS_UFS_OP_FORMAT, "d1_1_var_format_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_DESTRUCTIVE_OP, 0xff, 0xffff, "var", NULL, 0, 0, 16, HAKIOS_UFS_OP_WRITE_BUFFER, "d1_1_var_wbuf_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_EFS_GUID, 0xff, 0xffff, "userdata", guid_fs1, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_userdata_fs1_guid_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_MODEM, 0xff, 0xffff, "var", guid_modema, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_var_modema_guid_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_SLOT_B, 0xff, 0xffff, "var", guid_bootb, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_var_slotb_guid_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_LUN5, 5, 0xffff, "var", NULL, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_var_lun5_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_NON_LUN0, 4, 0xffff, "var", NULL, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_var_lun4_deny");
        expect_gate_reason_both(HAKIOS_EFS_DENY_NON_LUN0, 0xff, 3, "userdata", NULL, 0, 0, 16, HAKIOS_UFS_OP_WRITE, "d1_1_userdata_unit3_deny");
    }}

    /* 2I. D1-2a ceiling block count helper (redwood_ufs.c ufs_efs_gate_blocks == loader.c bb_efs_gate_blocks) */
    {{
        static const struct {{ uint64_t len; uint64_t want; }} cases[] = {{
            {{ 0ULL, 0ULL }},
            {{ 1ULL, 1ULL }},
            {{ 7ULL, 1ULL }},
            {{ 512ULL, 1ULL }},
            {{ 4095ULL, 1ULL }},
            {{ 4096ULL, 1ULL }},
            {{ 4097ULL, 2ULL }},
            {{ 8191ULL, 2ULL }},
            {{ 8192ULL, 2ULL }},
            {{ 8193ULL, 3ULL }},
            {{ UINT64_MAX - 4095ULL, 0x000fffffffffffffULL }},
            {{ UINT64_MAX - 4094ULL, 0x0010000000000000ULL }},
            {{ UINT64_MAX,           0x0010000000000000ULL }},
        }};
        for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {{
            uint64_t kb = ufs_efs_gate_blocks(cases[i].len);
            uint64_t lb = bb_efs_gate_blocks(cases[i].len);
            assert(kb == cases[i].want && lb == cases[i].want);
            if (cases[i].len > 0ULL) {{
                assert(kb >= 1ULL && lb >= 1ULL);
            }}
            g_checks++;
        }}
        /* Small-length (512 B) LUN 4 write passes count=1 (never 0) and hits modem_a LBA overlap */
        expect_gate_reason_both(HAKIOS_EFS_DENY_MODEM, 4, 4, "unit4", NULL, 0, 4870,
            ufs_efs_gate_blocks(512ULL), HAKIOS_UFS_OP_WRITE, "d1_2a_small_len_512_modem_overlap");
    }}

    /* 2J. D1-2b loader.c nx_ufshc_scsi_write_guard: 0x35 SYNC CACHE & 0x2A WRITE(10) armed/LUN0/window checks */
    {{
        const uint64_t F = BLOCK_NX_ABS_WRITE_FIRST;
        const uint64_t E = BLOCK_NX_ABS_WRITE_END;
        uint8_t cdb_w_ok[10] = {{
            0x2a, 0,
            (uint8_t)(F >> 24), (uint8_t)(F >> 16), (uint8_t)(F >> 8), (uint8_t)F,
            0, 0, 1, 0
        }};
        uint8_t cdb_w_oob[10] = {{
            0x2a, 0,
            (uint8_t)((F - 1ULL) >> 24), (uint8_t)((F - 1ULL) >> 16),
            (uint8_t)((F - 1ULL) >> 8), (uint8_t)(F - 1ULL),
            0, 0, 1, 0
        }};
        uint8_t cdb_sync_full[10] = {{ 0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0 }};
        uint8_t cdb_sync_win[10] = {{
            0x35, 0,
            (uint8_t)(F >> 24), (uint8_t)(F >> 16), (uint8_t)(F >> 8), (uint8_t)F,
            0, 0, 16, 0
        }};
        uint8_t cdb_sync_oob[10] = {{
            0x35, 0,
            (uint8_t)((E - 1ULL) >> 24), (uint8_t)((E - 1ULL) >> 16),
            (uint8_t)((E - 1ULL) >> 8), (uint8_t)(E - 1ULL),
            0, 0, 2, 0
        }};
        uint8_t cdb_sync_immed[10] = {{ 0x35, 0x02, 0, 0, 0, 0, 0, 0, 0, 0 }};

        /* 0x35 SYNCHRONIZE CACHE(10) MUST be blocked when disarmed */
        assert(nx_ufshc_scsi_write_guard(0, 0, cdb_sync_full, 10, 0, 0) == -1);
        assert(nx_ufshc_scsi_write_guard(0, 0, cdb_sync_win, 10, 0, 0) == -1);
        /* 0x35 MUST be blocked on any non-LUN 0 even when armed */
        for (uint8_t lun = 1; lun <= 5; lun++) {{
            assert(nx_ufshc_scsi_write_guard(lun, 0, cdb_sync_full, 10, 0, 1) == -1);
            g_checks++;
        }}
        /* 0x35 armed on LUN 0: valid full-LUN0 & in-window allowed; bad dir/data/len/flags/OOB denied */
        assert(nx_ufshc_scsi_write_guard(0, 0, cdb_sync_full, 10, 0, 1) == 0);
        assert(nx_ufshc_scsi_write_guard(0, 0, cdb_sync_win, 10, 0, 1) == 0);
        assert(nx_ufshc_scsi_write_guard(0, 1, cdb_sync_full, 10, 0, 1) == -1);
        assert(nx_ufshc_scsi_write_guard(0, 2, cdb_sync_full, 10, 0, 1) == -1);
        assert(nx_ufshc_scsi_write_guard(0, 0, cdb_sync_full, 10, 4096, 1) == -1);
        assert(nx_ufshc_scsi_write_guard(0, 0, cdb_sync_full, 6, 0, 1) == -1);
        assert(nx_ufshc_scsi_write_guard(0, 0, cdb_sync_immed, 10, 0, 1) == -1);
        assert(nx_ufshc_scsi_write_guard(0, 0, cdb_sync_oob, 10, 0, 1) == -1);
        /* 0x2A WRITE(10) armed/unarmed/LUN/window/size checks preserved */
        assert(nx_ufshc_scsi_write_guard(0, 1, cdb_w_ok, 10, 4096, 0) == -1);
        assert(nx_ufshc_scsi_write_guard(0, 1, cdb_w_ok, 10, 4096, 1) == 0);
        assert(nx_ufshc_scsi_write_guard(5, 1, cdb_w_ok, 10, 4096, 1) == -1);
        assert(nx_ufshc_scsi_write_guard(0, 1, cdb_w_oob, 10, 4096, 1) == -1);
        assert(nx_ufshc_scsi_write_guard(0, 1, cdb_w_ok, 10, 8192, 1) == -1);
        /* Read-only commands remain unaffected when disarmed */
        assert(nx_ufshc_scsi_write_guard(5, 2, cdb_read10, 10, 4096, 0) == 0);
        assert(nx_ufshc_scsi_write_guard(5, 0, cdb_tur, 6, 0, 0) == 0);
        /* Dedicated 96 GiB unixnu_var [90316544, 115482368) positive & negative window checks */
        {{
            const uint64_t DF = 90316544ULL;
            const uint64_t DE = 115482368ULL;
            uint8_t cdb_dw_first[10] = {{
                0x2a, 0, (uint8_t)(DF >> 24), (uint8_t)(DF >> 16), (uint8_t)(DF >> 8), (uint8_t)DF, 0, 0, 1, 0
            }};
            uint8_t cdb_dw_last[10] = {{
                0x2a, 0, (uint8_t)((DE - 1ULL) >> 24), (uint8_t)((DE - 1ULL) >> 16),
                (uint8_t)((DE - 1ULL) >> 8), (uint8_t)(DE - 1ULL), 0, 0, 1, 0
            }};
            uint8_t cdb_dw_udata[10] = {{
                0x2a, 0, (uint8_t)((DF - 1ULL) >> 24), (uint8_t)((DF - 1ULL) >> 16),
                (uint8_t)((DF - 1ULL) >> 8), (uint8_t)(DF - 1ULL), 0, 0, 1, 0
            }};
            uint8_t cdb_dw_apfs[10] = {{
                0x2a, 0, (uint8_t)(DE >> 24), (uint8_t)(DE >> 16), (uint8_t)(DE >> 8), (uint8_t)DE, 0, 0, 1, 0
            }};
            assert(nx_ufshc_scsi_write_guard_win(0, 1, cdb_dw_first, 10, 4096, 1, DF, DE) == 0);
            assert(nx_ufshc_scsi_write_guard_win(0, 1, cdb_dw_last, 10, 4096, 1, DF, DE) == 0);
            assert(nx_ufshc_scsi_write_guard_win(0, 0, cdb_sync_full, 10, 0, 1, DF, DE) == 0);
            assert(nx_ufshc_scsi_write_guard_win(0, 1, cdb_dw_first, 10, 4096, 0, DF, DE) == -1);
            assert(nx_ufshc_scsi_write_guard_win(0, 1, cdb_dw_udata, 10, 4096, 1, DF, DE) == -1);
            assert(nx_ufshc_scsi_write_guard_win(0, 1, cdb_dw_apfs, 10, 4096, 1, DF, DE) == -1);
            assert(nx_ufshc_scsi_write_guard_win(5, 1, cdb_dw_first, 10, 4096, 1, DF, DE) == -1);
            assert(nx_ufshc_scsi_write_guard_win(0, 1, cdb_dw_first, 10, 4096, 1, DF, DF + 134217729ULL) == -1);
            assert(nx_ufshc_scsi_write_guard_win(0, 1, cdb_dw_first, 10, 4096, 1, 4350759ULL, DE) == -1);
            /* Route A (14G+114G) & Route B (128G single unixnu [14G,128G)) dynamic windows */
            assert(nx_ufshc_scsi_write_guard_win(0, 1, cdb_dw_first, 10, 4096, 1, DF, 120200960ULL) == 0);
            assert(nx_ufshc_scsi_write_guard_win(0, 1, cdb_dw_apfs, 10, 4096, 1, 93986560ULL, 123870976ULL) == 0);
        }}
        g_checks += 28;
    }}

    /* 2H. redwood_ufs.c ufs_ioctl return code parity (legacy ENOTTY on allow, EPERM on deny, NEVER 0) */
    {{
        struct hakios_efs_gate_target t_unixnu = {{ 0, 0xffff, "unixnu", guid_unixnu, NULL, 115482368, 0, 0 }};
        struct hakios_efs_gate_target t_darwin = {{ 0, 0, "darwin", guid_darwin, NULL, 25374720, 0, 0 }};
        struct hakios_efs_gate_target t_lun5   = {{ 5, 5, "modemst1", guid_fs1, NULL, 32, 0, 0 }};
        struct hakios_efs_gate_target t_modemb = {{ 4, 4, "modem_b", guid_modemb, NULL, 357184, 0, 0 }};
        struct hakios_efs_gate_target t_bootb  = {{ 4, 4, "boot_b", guid_bootb, NULL, 465632, 0, 0 }};
        int g, ret;

        /* RO APFS/HFS on /dev/ufs_unixnu or /dev/ufs_darwin issuing DKIOCSYNCHRONIZE* -> ENOTTY (legacy parity!) */
        g = hakios_bb_efs_gate_check(&t_unixnu, HAKIOS_UFS_OP_FLUSH, "ioctl_sync_unixnu");
        ret = (g != 0) ? g : ENOTTY;
        assert(g == 0 && ret == ENOTTY); g_checks++;

        g = hakios_bb_efs_gate_check(&t_darwin, HAKIOS_UFS_OP_FLUSH, "ioctl_sync_darwin");
        ret = (g != 0) ? g : ENOTTY;
        assert(g == 0 && ret == ENOTTY); g_checks++;

        /* Protected targets issuing DKIOCSYNCHRONIZE* -> EPERM */
        g = hakios_bb_efs_gate_check(&t_lun5, HAKIOS_UFS_OP_FLUSH, "ioctl_sync_lun5");
        ret = (g != 0) ? g : ENOTTY;
        assert(ret == EPERM); g_checks++;

        g = hakios_bb_efs_gate_check(&t_modemb, HAKIOS_UFS_OP_FLUSH, "ioctl_sync_modemb");
        ret = (g != 0) ? g : ENOTTY;
        assert(ret == EPERM); g_checks++;

        g = hakios_bb_efs_gate_check(&t_bootb, HAKIOS_UFS_OP_FLUSH, "ioctl_sync_bootb");
        ret = (g != 0) ? g : ENOTTY;
        assert(ret == EPERM); g_checks++;

        /* DKIOCUNMAP & DKIOCFORMAT -> EPERM (never 0, fallback ENOTTY) */
        const enum hakios_bb_efs_op dops[2] = {{ HAKIOS_UFS_OP_UNMAP, HAKIOS_UFS_OP_FORMAT }};
        const struct hakios_efs_gate_target *ts[3] = {{ &t_unixnu, &t_darwin, &t_lun5 }};
        for (unsigned oi = 0; oi < 2u; oi++) {{
            for (unsigned ti = 0; ti < 3u; ti++) {{
                g = hakios_bb_efs_gate_check(ts[ti], dops[oi], "ioctl_destructive");
                ret = (g != 0) ? g : ENOTTY;
                assert(ret == EPERM && ret != 0);
                g_checks++;
            }}
        }}
    }}
}}

/* ---- Synthetic Authentic NX789J LUN 5 Mock Backing Store (with ztecfg trap!) ---- */
#define MOCK_LUN5_SECTORS 8192ULL
#define MOCK_LUN5_BYTES   (MOCK_LUN5_SECTORS * 4096ULL)
#define ZTECFG_FIRST_LBA  3136ULL
#define ZTECFG_LAST_LBA   3263ULL

struct mock_lun5 {{
    uint8_t *img;
    uint64_t read_calls;
    uint64_t read_bytes;
    uint64_t ztecfg_touches;
    bool     trap_ztecfg;
    bool     fail_reads;
}};

static int
mock_lun5_reader(uint8_t lun, uint64_t offset, void *buf, uint64_t len, void *ctx)
{{
    struct mock_lun5 *m = (struct mock_lun5 *)ctx;
    uint64_t z0 = ZTECFG_FIRST_LBA * 4096ULL;
    uint64_t z1 = (ZTECFG_LAST_LBA + 1ULL) * 4096ULL;

    assert(lun == 5u);
    if (m->fail_reads) {{
        return EIO;
    }}
    if (offset > MOCK_LUN5_BYTES || len > MOCK_LUN5_BYTES - offset) {{
        return EINVAL;
    }}
    if (len > 0ULL && offset < z1 && (offset + len) > z0) {{
        __atomic_add_fetch(&m->ztecfg_touches, 1ULL, __ATOMIC_RELAXED);
        if (m->trap_ztecfg) {{
            fprintf(stderr, "FATAL: ztecfg LBA range was READ (off=%llu len=%llu)!\\n",
                (unsigned long long)offset, (unsigned long long)len);
            abort();
        }}
    }}
    if (len > 0ULL) {{
        memcpy(buf, m->img + offset, (size_t)len);
    }}
    __atomic_add_fetch(&m->read_calls, 1ULL, __ATOMIC_RELAXED);
    __atomic_add_fetch(&m->read_bytes, len, __ATOMIC_RELAXED);
    return 0;
}}

static void
build_nx789j_lun5_image(uint8_t *img)
{{
    static const struct {{
        const char *name;
        uint64_t first_lba, last_lba;
        uint8_t tguid[16];
    }} parts[] = {{
        {{ "ALIGN_TO_128K_2", 6, 31,
           BB_GUID_BYTES(0x6891a3b7u, 0x0cccu, 0x4705u, 0xbbu, 0x53u, 0x26u, 0x73u, 0xcau, 0xc1u, 0x93u, 0xbdu) }},
        {{ "modemst1", 32, 1055,
           BB_GUID_BYTES(0xebbeadafu, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu) }},
        {{ "modemst2", 1056, 2079,
           BB_GUID_BYTES(0x0a288b1fu, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu) }},
        {{ "fsg", 2080, 3103,
           BB_GUID_BYTES(0x638ff8e2u, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu) }},
        {{ "fsc", 3104, 3135,
           BB_GUID_BYTES(0x57b90a16u, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu) }},
        {{ "ztecfg", 3136, 3263,
           BB_GUID_BYTES(0xd0271ee3u, 0x60f5u, 0x571fu, 0xb9u, 0x2au, 0x9du, 0x9cu, 0x6bu, 0x00u, 0x90u, 0x7cu) }},
    }};
    uint8_t *hdr = img + 4096;
    uint8_t *ents = img + 2 * 4096;

    memset(img, 0, MOCK_LUN5_BYTES);

    /* Fill deterministic synthetic EFS payloads + canary in ztecfg */
    for (unsigned p = 1; p <= 4; p++) {{
        uint64_t off = parts[p].first_lba * 4096ULL;
        uint64_t sz = (parts[p].last_lba - parts[p].first_lba + 1ULL) * 4096ULL;
        for (uint64_t i = 0; i < sz; i++) {{
            img[off + i] = (uint8_t)((i * 31u + p * 17u) ^ (i >> 8));
        }}
    }}
    memset(img + ZTECFG_FIRST_LBA * 4096ULL, 0xDE, (ZTECFG_LAST_LBA - ZTECFG_FIRST_LBA + 1ULL) * 4096ULL);

    /* Populate 32 GPT entries at LBA 2 */
    for (unsigned i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {{
        uint8_t *e = ents + i * 128u;
        memcpy(e + 0, parts[i].tguid, 16);
        put_le32(e + 16, i + 1u);
        put_le64(e + 32, parts[i].first_lba);
        put_le64(e + 40, parts[i].last_lba);
        put_utf16_ascii(e + 56, parts[i].name);
    }}

    /* Populate GPT header at LBA 1 (matches partition-table.md LUN5 header exactly) */
    memcpy(hdr + 0, "EFI PART", 8);
    put_le32(hdr + 8, 0x00010000u);
    put_le32(hdr + 12, 92u);
    put_le64(hdr + 24, 1ULL);
    put_le64(hdr + 32, 8191ULL);
    put_le64(hdr + 40, 6ULL);
    put_le64(hdr + 48, 8186ULL);
    put_le64(hdr + 72, 2ULL);
    put_le32(hdr + 80, 32u);
    put_le32(hdr + 84, 128u);
    put_le32(hdr + 88, test_crc32(ents, 32u * 128u, false));
    put_le32(hdr + 16, test_crc32(hdr, 92u, true));
}}

static void
suite3_4_5_6_snapshot_shadow_verify(void)
{{
    struct mock_lun5 m = {{ 0 }};
    uint8_t buf[256], wbuf[256];

    m.img = (uint8_t *)malloc(MOCK_LUN5_BYTES);
    assert(m.img != NULL);
    build_nx789j_lun5_image(m.img);
    m.trap_ztecfg = true;

    /* === Suite 3: bb_efs=0 default -> zero LUN5 reads, zero overhead === */
    hakios_bb_efs_test_reset(mock_lun5_reader, &m, false);
    hakios_bb_efs_init();
    assert(!hakios_bb_efs_ready());
    assert(m.read_calls == 0ULL);
    assert(hakios_bb_efs_load() == ENODEV);
    assert(m.read_calls == 0ULL);
    assert(hakios_bb_efs_size(HAKIOS_EFS_FS1) == 0ULL);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FS1, 0, buf, 16) == ENXIO);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FS1, 0, buf, 16) == ENXIO);
    assert(hakios_bb_efs_verify() == -1);
    g_checks += 8;

    /* === Suite 4: Negative GPT checks (bad CRC, shifted geometry, bad GUID) === */
    hakios_bb_efs_test_reset(mock_lun5_reader, &m, true);
    /* Corrupt GPT header CRC */
    m.img[4096 + 16] ^= 0x01u;
    assert(hakios_bb_efs_load() == EINVAL);
    assert(!hakios_bb_efs_ready());
    m.img[4096 + 16] ^= 0x01u;
    g_checks++;

    /* Shift fsc LBA by +1 into ztecfg and re-sign GPT CRCs -> MUST be rejected */
    put_le64(m.img + 2 * 4096 + 4 * 128 + 32, 3105ULL);
    put_le64(m.img + 2 * 4096 + 4 * 128 + 40, 3136ULL);
    put_le32(m.img + 4096 + 88, test_crc32(m.img + 2 * 4096, 32u * 128u, false));
    put_le32(m.img + 4096 + 16, test_crc32(m.img + 4096, 92u, true));
    assert(hakios_bb_efs_load() == EINVAL);
    assert(!hakios_bb_efs_ready());
    assert(m.ztecfg_touches == 0ULL);
    g_checks++;

    /* Restore authentic NX789J LUN5 GPT image */
    build_nx789j_lun5_image(m.img);
    m.read_calls = 0ULL;

    /* === Suite 5: Authentic load, idempotency, bounds, integer overflow, zero-length === */
    assert(hakios_bb_efs_load() == 0);
    assert(hakios_bb_efs_ready());
    assert(m.ztecfg_touches == 0ULL);
    assert(hakios_bb_efs_size(HAKIOS_EFS_FS1) == 4194304ULL);
    assert(hakios_bb_efs_size(HAKIOS_EFS_FS2) == 4194304ULL);
    assert(hakios_bb_efs_size(HAKIOS_EFS_FSG) == 4194304ULL);
    assert(hakios_bb_efs_size(HAKIOS_EFS_FSC) == 131072ULL);
    assert(hakios_bb_efs_size(HAKIOS_EFS_COUNT) == 0ULL);
    assert(hakios_bb_efs_size((enum hakios_efs_part)-1) == 0ULL);
    g_checks += 8;

    /* Idempotency: second load performs ZERO additional LUN5 reads */
    uint64_t reads_after_first = m.read_calls;
    assert(hakios_bb_efs_load() == 0);
    assert(m.read_calls == reads_after_first);
    g_checks += 2;

    /* Boundary, integer overflow, NULL, and zero-length tests */
    const uint64_t fsc_sz = hakios_bb_efs_size(HAKIOS_EFS_FSC);
    assert(hakios_bb_efs_read(HAKIOS_EFS_COUNT, 0, buf, 1) == EINVAL);
    assert(hakios_bb_efs_write(HAKIOS_EFS_COUNT, 0, buf, 1) == EINVAL);
    assert(hakios_bb_efs_read((enum hakios_efs_part)-1, 0, buf, 1) == EINVAL);
    assert(hakios_bb_efs_write((enum hakios_efs_part)99, 0, buf, 1) == EINVAL);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FSC, UINT64_MAX, buf, 1) == EINVAL);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSC, UINT64_MAX, buf, 1) == EINVAL);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FSC, UINT64_MAX - 8ULL, buf, 16) == EINVAL);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSC, UINT64_MAX - 8ULL, buf, 16) == EINVAL);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FSC, 1ULL, buf, SIZE_MAX) == EINVAL);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSC, 1ULL, buf, SIZE_MAX) == EINVAL);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FSC, fsc_sz, buf, 1) == EINVAL);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSC, fsc_sz, buf, 1) == EINVAL);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FSC, fsc_sz - 1ULL, buf, 2) == EINVAL);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSC, fsc_sz - 1ULL, buf, 2) == EINVAL);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FSC, fsc_sz + 1ULL, buf, 0) == EINVAL);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSC, fsc_sz + 1ULL, buf, 0) == EINVAL);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FSC, 0, NULL, 1) == EINVAL);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSC, 0, NULL, 1) == EINVAL);
    /* Zero-length within [0, size] succeeds safely */
    assert(hakios_bb_efs_read(HAKIOS_EFS_FSC, 0, NULL, 0) == 0);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSC, 0, NULL, 0) == 0);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FSC, fsc_sz, NULL, 0) == 0);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSC, fsc_sz, NULL, 0) == 0);
    g_checks += 22;

    /* === Suite 6: RAM shadow isolation + verify() == 0 + tamper verify() == -1 === */
    /* Initial read matches LUN 5 source */
    assert(hakios_bb_efs_read(HAKIOS_EFS_FS1, 0, buf, sizeof(buf)) == 0);
    assert(memcmp(buf, m.img + 32ULL * 4096ULL, sizeof(buf)) == 0);
    assert(hakios_bb_efs_verify() == 0);
    assert(m.ztecfg_touches == 0ULL);
    g_checks += 3;

    /* Mutate ALL 4 RAM shadows heavily, including exact last byte of each partition */
    memset(wbuf, 0x5A, sizeof(wbuf));
    assert(hakios_bb_efs_write(HAKIOS_EFS_FS1, 0, wbuf, sizeof(wbuf)) == 0);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FS1, 4194304ULL - 1ULL, wbuf, 1) == 0);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FS2, 12345ULL, wbuf, 64) == 0);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSG, 4194304ULL - sizeof(wbuf), wbuf, sizeof(wbuf)) == 0);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSC, 0, wbuf, sizeof(wbuf)) == 0);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSC, fsc_sz - 1ULL, wbuf, 1) == 0);

    /* Shadow reads reflect writes; LUN 5 image untouched; verify() MUST still be 0! */
    assert(hakios_bb_efs_read(HAKIOS_EFS_FS1, 0, buf, sizeof(buf)) == 0);
    assert(memcmp(buf, wbuf, sizeof(buf)) == 0);
    assert(memcmp(m.img + 32ULL * 4096ULL, wbuf, sizeof(buf)) != 0);
    assert(hakios_bb_efs_verify() == 0);
    assert(m.ztecfg_touches == 0ULL);

    /* Re-calling load() keeps shadow edits intact (idempotent!) */
    assert(hakios_bb_efs_load() == 0);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FS1, 0, buf, sizeof(buf)) == 0);
    assert(memcmp(buf, wbuf, sizeof(buf)) == 0);
    g_checks += 12;

    /* Tamper simulation: flip 1 bit in underlying LUN 5 source of EACH partition -> verify() == -1 */
    const uint64_t tamper_offs[4] = {{
        32ULL * 4096ULL + 777ULL,                  /* modemst1 */
        1056ULL * 4096ULL + 4194303ULL,            /* modemst2 last byte */
        2080ULL * 4096ULL + 0ULL,                  /* fsg first byte */
        3104ULL * 4096ULL + 131071ULL,             /* fsc last byte */
    }};
    for (unsigned p = 0; p < 4u; p++) {{
        m.img[tamper_offs[p]] ^= 0x01u;
        assert(hakios_bb_efs_verify() == -1);
        m.img[tamper_offs[p]] ^= 0x01u;
        assert(hakios_bb_efs_verify() == 0);
        g_checks += 2;
    }}

    /* Tamper simulation: corrupt LUN 5 GPT header -> verify() == -1 */
    m.img[4096 + 16] ^= 0x80u;
    assert(hakios_bb_efs_verify() == -1);
    m.img[4096 + 16] ^= 0x80u;
    assert(hakios_bb_efs_verify() == 0);

    /* I/O read failure during verify() -> returns -1 */
    m.fail_reads = true;
    assert(hakios_bb_efs_verify() == -1);
    m.fail_reads = false;
    assert(hakios_bb_efs_verify() == 0);
    assert(m.ztecfg_touches == 0ULL);
    g_checks += 5;

    /* Clean teardown so ASan LeakSanitizer verifies 0 leaks */
    hakios_bb_efs_test_reset(NULL, NULL, false);
    free(m.img);
}}

/* ---- Suite 7: rmtfs EFS crash/restart isolation, atomic multi-iovec, FSG RO guard & zero-PII status ---- */
static void
suite7_rmtfs_crash_restart_isolation(void)
{{
    struct mock_lun5 m = {{ 0 }};
    uint8_t orig_fs1[256], orig_fs2[256], orig_fsg[128], rd0[64], rd1[64], rd2[64];
    uint8_t patA[64], patB[64], patC[64];
    struct hakios_efs_status st;
    char sbuf[320];

    m.img = (uint8_t *)malloc(MOCK_LUN5_BYTES);
    assert(m.img != NULL);
    build_nx789j_lun5_image(m.img);
    m.trap_ztecfg = true;

    hakios_bb_efs_test_reset(mock_lun5_reader, &m, true);
    /* Reset before load -> ENXIO */
    assert(hakios_bb_efs_reset_shadow(0u) == ENXIO);
    assert(hakios_bb_efs_load() == 0);
    assert(hakios_bb_efs_dirty_mask() == 0u);
    assert(hakios_bb_efs_epoch() == 0u);
    assert(!hakios_bb_efs_tamper_latched());
    assert(!hakios_bb_efs_is_fsg_readonly());
    assert(hakios_bb_efs_read(HAKIOS_EFS_FS1, 0, orig_fs1, sizeof(orig_fs1)) == 0);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FS2, 4096, orig_fs2, sizeof(orig_fs2)) == 0);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FSG, 0, orig_fsg, sizeof(orig_fsg)) == 0);
    g_checks += 9;

    /* 7A. Clean no-op rollback performs ZERO LUN 5 reads and advances epoch
     * (rollback_errs == 1 because the pre-load reset_shadow() above returned ENXIO). */
    uint64_t reads_before_noop = m.read_calls;
    assert(hakios_bb_efs_reset_shadow(0u) == 0);
    assert(m.read_calls == reads_before_noop);
    assert(hakios_bb_efs_epoch() == 1u);
    hakios_bb_efs_get_status(&st);
    assert(st.rollbacks == 1ULL && st.rollback_errs == 1ULL && st.dirty_mask == 0u);
    g_checks += 4;

    /* 7B. Atomic multi-iovec write: valid 3-entry batch succeeds; fault on entry 2 leaves 0 & 1 untouched */
    memset(patA, 0xA1, sizeof(patA));
    memset(patB, 0xB2, sizeof(patB));
    memset(patC, 0xC3, sizeof(patC));
    struct hakios_efs_const_iovec good_w[3] = {{
        {{ 0ULL, patA, sizeof(patA) }},
        {{ 128ULL, patB, sizeof(patB) }},
        {{ 4194304ULL - sizeof(patC), patC, sizeof(patC) }},
    }};
    assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FS1, good_w, 3u) == 0);
    assert(hakios_bb_efs_dirty_mask() == (1u << HAKIOS_EFS_FS1));

    struct hakios_efs_iovec good_r[3] = {{
        {{ 0ULL, rd0, sizeof(rd0) }},
        {{ 128ULL, rd1, sizeof(rd1) }},
        {{ 4194304ULL - sizeof(rd2), rd2, sizeof(rd2) }},
    }};
    assert(hakios_bb_efs_read_iovec(HAKIOS_EFS_FS1, good_r, 3u) == 0);
    assert(memcmp(rd0, patA, sizeof(patA)) == 0);
    assert(memcmp(rd1, patB, sizeof(patB)) == 0);
    assert(memcmp(rd2, patC, sizeof(patC)) == 0);

    /* Fault-injected batch: entry 0 & 1 valid (trying to overwrite with 0xEE), entry 2 OOB -> ZERO bytes changed! */
    uint8_t poison[64];
    memset(poison, 0xEE, sizeof(poison));
    struct hakios_efs_const_iovec bad_oob[3] = {{
        {{ 0ULL, poison, sizeof(poison) }},
        {{ 128ULL, poison, sizeof(poison) }},
        {{ 4194304ULL - 32ULL, poison, 64u }}, /* OOB by 32 B */
    }};
    assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FS1, bad_oob, 3u) == EINVAL);
    /* Overflow on entry 1 */
    struct hakios_efs_const_iovec bad_ovf[2] = {{
        {{ 0ULL, poison, sizeof(poison) }},
        {{ UINT64_MAX - 8ULL, poison, 16u }},
    }};
    assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FS1, bad_ovf, 2u) == EINVAL);
    /* NULL buf with len>0 on entry 1 */
    struct hakios_efs_const_iovec bad_null[2] = {{
        {{ 0ULL, poison, sizeof(poison) }},
        {{ 64ULL, NULL, 16u }},
    }};
    assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FS1, bad_null, 2u) == EINVAL);
    /* Excess niov (> HAKIOS_EFS_MAX_IOVEC) */
    assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FS1, bad_null, HAKIOS_EFS_MAX_IOVEC + 1u) == EINVAL);
    assert(hakios_bb_efs_read_iovec(HAKIOS_EFS_FS1, good_r, HAKIOS_EFS_MAX_IOVEC + 1u) == EINVAL);
    /* Verify ZERO torn writes: FS1 entries 0 & 1 STILL equal patA & patB! */
    assert(hakios_bb_efs_read_iovec(HAKIOS_EFS_FS1, good_r, 3u) == 0);
    assert(memcmp(rd0, patA, sizeof(patA)) == 0 && memcmp(rd1, patB, sizeof(patB)) == 0);
    hakios_bb_efs_get_status(&st);
    assert(st.iovec_rejected == 5ULL);
    g_checks += 14;

    /* 7C. Golden FSG read-only guard: blocks write & write_iovec with EROFS, leaves FS1/FS2 writable */
    hakios_bb_efs_set_fsg_readonly(true);
    assert(hakios_bb_efs_is_fsg_readonly());
    assert(hakios_bb_efs_write(HAKIOS_EFS_FSG, 0, poison, sizeof(poison)) == EROFS);
    assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FSG, good_w, 1u) == EROFS);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FSG, 0, rd0, sizeof(rd0)) == 0);
    assert(memcmp(rd0, orig_fsg, sizeof(rd0)) == 0);
    assert(hakios_bb_efs_write(HAKIOS_EFS_FS2, 4096, poison, sizeof(poison)) == 0);
    assert(hakios_bb_efs_dirty_mask() == ((1u << HAKIOS_EFS_FS1) | (1u << HAKIOS_EFS_FS2)));
    hakios_bb_efs_get_status(&st);
    assert(st.fsg_readonly == 1u && st.fsg_ro_blocked == 2ULL);
    g_checks += 8;

    /* 7D. MPSS crash/SSR clean rollback: restores dirty FS1+FS2 to exact RO LUN 5 factory bytes */
    assert(hakios_bb_efs_reset_shadow(0u) == 0);
    assert(hakios_bb_efs_dirty_mask() == 0u);
    assert(hakios_bb_efs_epoch() == 2u);
    assert(m.ztecfg_touches == 0ULL);
    uint8_t chk1[256], chk2[256];
    assert(hakios_bb_efs_read(HAKIOS_EFS_FS1, 0, chk1, sizeof(chk1)) == 0);
    assert(hakios_bb_efs_read(HAKIOS_EFS_FS2, 4096, chk2, sizeof(chk2)) == 0);
    assert(memcmp(chk1, orig_fs1, sizeof(orig_fs1)) == 0);
    assert(memcmp(chk2, orig_fs2, sizeof(orig_fs2)) == 0);
    g_checks += 8;

    /* 7E. Tamper-during-rollback fail-closed: flip 1 bit in LUN 5 modemst1 -> abort swap & latch tamper! */
    assert(hakios_bb_efs_write(HAKIOS_EFS_FS1, 0, patA, sizeof(patA)) == 0);
    m.img[32ULL * 4096ULL + 123ULL] ^= 0x04u;
    assert(hakios_bb_efs_reset_shadow(1u << HAKIOS_EFS_FS1) == -1);
    assert(hakios_bb_efs_tamper_latched());
    /* Existing shadow MUST NOT have been overwritten with tampered LUN 5 data */
    assert(hakios_bb_efs_read(HAKIOS_EFS_FS1, 0, rd0, sizeof(rd0)) == 0);
    assert(memcmp(rd0, patA, sizeof(patA)) == 0);
    assert(hakios_bb_efs_dirty_mask() == (1u << HAKIOS_EFS_FS1));
    /* Restore LUN 5 bit -> rollback succeeds again, tamper_latched stays sticky 1 for forensic visibility! */
    m.img[32ULL * 4096ULL + 123ULL] ^= 0x04u;
    assert(hakios_bb_efs_reset_shadow(0u) == 0);
    assert(hakios_bb_efs_tamper_latched());
    assert(hakios_bb_efs_dirty_mask() == 0u);
    assert(m.ztecfg_touches == 0ULL);
    g_checks += 9;

    /* 7F. Zero-PII status formatter */
    size_t slen = hakios_bb_efs_format_status(sbuf, sizeof(sbuf));
    assert(slen > 30u && slen < sizeof(sbuf));
    assert(strstr(sbuf, "en=1 rdy=1 epoch=3 dirty=0x0 tamper=1 fsg_ro=1") != NULL);
    assert(strstr(sbuf, "rb=3/2") != NULL);
    assert(strstr(sbuf, "fsg_blk=2") != NULL);
    assert(strstr(sbuf, "imei") == NULL && strstr(sbuf, "imsi") == NULL &&
           strstr(sbuf, "iccid") == NULL && strstr(sbuf, "msisdn") == NULL);
    g_checks += 5;

    hakios_bb_efs_test_reset(NULL, NULL, false);
    free(m.img);
}}

/* ---- Suite 8: 20,000-step deterministic ASan+LSan+UBSan EFS SSR + iovec + write-gate fuzz ---- */
static uint64_t
fuzz_next_u64(uint64_t *st)
{{
    uint64_t x = *st;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *st = x;
    return x * 2685821657736338717ULL;
}}

static void
suite8_fuzz_20000_ssr_iovec_gate(void)
{{
    static const char *const danger_names[10] = {{
        "modemst1", "modemst2", "fsg", "fsc", "ztecfg",
        "modem_fs1", "modem_fs2", "fsg_a", "fsc_a", "boot_b",
    }};
    struct mock_lun5 m = {{ 0 }};
    uint8_t *ref_boot[HAKIOS_EFS_COUNT];
    uint8_t *ref_shadow[HAKIOS_EFS_COUNT];
    uint64_t psizes[HAKIOS_EFS_COUNT];
    uint64_t rng = 0x51a7f00dcafe1234ULL;
    uint32_t exp_dirty = 0u;
    uint32_t exp_epoch = 0u;
    uint64_t exp_rb_ok = 0ULL;
    uint64_t exp_rb_err = 0ULL;
    uint64_t exp_iov_rej = 0ULL;
    uint64_t exp_fsg_blk = 0ULL;
    bool exp_fsg_ro = false;
    bool exp_tamper = false;
    uint8_t *wpool = NULL;
    uint8_t *rpool = NULL;

    m.img = (uint8_t *)malloc(MOCK_LUN5_BYTES);
    wpool = (uint8_t *)malloc(4096u);
    rpool = (uint8_t *)malloc(4096u);
    assert(m.img != NULL && wpool != NULL && rpool != NULL);
    build_nx789j_lun5_image(m.img);
    m.trap_ztecfg = true;

    hakios_bb_efs_test_reset(mock_lun5_reader, &m, true);
    assert(hakios_bb_efs_load() == 0);

    for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {{
        psizes[p] = hakios_bb_efs_size((enum hakios_efs_part)p);
        assert(psizes[p] > 0ULL);
        ref_boot[p] = (uint8_t *)malloc((size_t)psizes[p]);
        ref_shadow[p] = (uint8_t *)malloc((size_t)psizes[p]);
        assert(ref_boot[p] != NULL && ref_shadow[p] != NULL);
        assert(hakios_bb_efs_read((enum hakios_efs_part)p, 0ULL, ref_boot[p], (size_t)psizes[p]) == 0);
        memcpy(ref_shadow[p], ref_boot[p], (size_t)psizes[p]);
    }}

    /* Pre-check: exhaustive 32-SA SCSI 0x9E x 8 LUNs x READ(dir=2)/WRITE(dir=1) kernel == loader parity */
    for (uint8_t lun = 0u; lun < 8u; lun++) {{
        for (uint8_t sa = 0u; sa < 32u; sa++) {{
            uint8_t cdb[16];
            memset(cdb, 0, sizeof(cdb));
            cdb[0] = 0x9Eu;
            cdb[1] = sa;
            /* dir=2 (DATA-IN): strictly SA=0x10 (READ CAPACITY 16) allowed; all other 31 SAs denied */
            enum hakios_efs_deny_reason kr_rd = hakios_bb_efs_scsi_gate_eval(lun, 2u, cdb, 16u);
            int lr_rd = bb_efs_scsi_gate_eval(lun, 2u, cdb, 16u);
            assert((int)kr_rd == lr_rd);
            if (sa == 0x10u) {{
                assert(kr_rd == HAKIOS_EFS_ALLOW);
            }} else {{
                assert(kr_rd != HAKIOS_EFS_ALLOW);
            }}
            /* dir=1 (DATA-OUT / WRITE): ALL 32 SAs denied on every LUN */
            enum hakios_efs_deny_reason kr_wr = hakios_bb_efs_scsi_gate_eval(lun, 1u, cdb, 16u);
            int lr_wr = bb_efs_scsi_gate_eval(lun, 1u, cdb, 16u);
            assert((int)kr_wr == lr_wr && kr_wr != HAKIOS_EFS_ALLOW);
        }}
    }}

    for (uint32_t step = 0u; step < 20000u; step++) {{
        uint64_t r0 = fuzz_next_u64(&rng);
        uint32_t action = (uint32_t)(r0 % 100u);

        if (action < 38u) {{
            /* Atomic multi-iovec write (valid, OOB, overflow, NULL, or FSG-RO) */
            enum hakios_efs_part p = (enum hakios_efs_part)((r0 >> 8) & 3u);
            size_t niov = (size_t)(((r0 >> 12) % 8u) + 1u);
            struct hakios_efs_const_iovec iov[8];
            uint32_t fault_kind = (uint32_t)((r0 >> 20) % 10u); /* 0..6 valid, 7 OOB, 8 ovf, 9 NULL */
            size_t cur_off = 0u;
            bool should_fail_param = false;

            for (size_t k = 0u; k < niov; k++) {{
                uint64_t rk = fuzz_next_u64(&rng);
                size_t len = (size_t)((rk % 256u) + 1u);
                uint64_t off = (rk >> 16) % (psizes[p] - len);
                for (size_t b = 0u; b < len; b++) {{
                    wpool[cur_off + b] = (uint8_t)((rk + b * 13u + step) & 0xffu);
                }}
                iov[k].off = off;
                iov[k].buf = wpool + cur_off;
                iov[k].len = len;
                cur_off += len;
            }}
            if (fault_kind == 7u) {{
                size_t bad_i = niov - 1u;
                iov[bad_i].off = psizes[p] - 4u;
                iov[bad_i].len = 16u;
                should_fail_param = true;
            }} else if (fault_kind == 8u) {{
                size_t bad_i = niov - 1u;
                iov[bad_i].off = UINT64_MAX - 8u;
                iov[bad_i].len = 32u;
                should_fail_param = true;
            }} else if (fault_kind == 9u) {{
                size_t bad_i = niov - 1u;
                iov[bad_i].buf = NULL;
                iov[bad_i].len = 16u;
                should_fail_param = true;
            }}

            int rc = hakios_bb_efs_write_iovec(p, iov, niov);
            if (p == HAKIOS_EFS_FSG && exp_fsg_ro) {{
                assert(rc == EROFS);
                exp_fsg_blk++;
                exp_iov_rej++;
            }} else if (should_fail_param) {{
                assert(rc == EINVAL);
                exp_iov_rej++;
                /* Verify ZERO torn writes on valid preceding entry 0 (when niov > 1; when niov == 1, entry 0 itself is the invalid entry) */
                if (niov > 1u) {{
                    assert(hakios_bb_efs_read(p, iov[0].off, rpool, iov[0].len) == 0);
                    assert(memcmp(rpool, ref_shadow[p] + iov[0].off, iov[0].len) == 0);
                }}
            }} else {{
                assert(rc == 0);
                for (size_t k = 0u; k < niov; k++) {{
                    memcpy(ref_shadow[p] + iov[k].off, iov[k].buf, iov[k].len);
                }}
                exp_dirty |= (1u << (unsigned)p);
            }}
        }} else if (action < 66u) {{
            /* Atomic multi-iovec read & exact byte comparison against ref_shadow */
            enum hakios_efs_part p = (enum hakios_efs_part)((r0 >> 8) & 3u);
            size_t niov = (size_t)(((r0 >> 12) % 6u) + 1u);
            struct hakios_efs_iovec iov[6];
            size_t cur_off = 0u;
            for (size_t k = 0u; k < niov; k++) {{
                uint64_t rk = fuzz_next_u64(&rng);
                size_t len = (size_t)((rk % 256u) + 1u);
                uint64_t off = (rk >> 16) % (psizes[p] - len);
                iov[k].off = off;
                iov[k].buf = rpool + cur_off;
                iov[k].len = len;
                cur_off += len;
            }}
            assert(hakios_bb_efs_read_iovec(p, iov, niov) == 0);
            for (size_t k = 0u; k < niov; k++) {{
                assert(memcmp(iov[k].buf, ref_shadow[p] + iov[k].off, iov[k].len) == 0);
            }}
        }} else if (action < 78u) {{
            /* Single write / read / FSG-RO toggle */
            if ((r0 & 0x300ULL) == 0ULL) {{
                exp_fsg_ro = !exp_fsg_ro;
                hakios_bb_efs_set_fsg_readonly(exp_fsg_ro);
                assert(hakios_bb_efs_is_fsg_readonly() == exp_fsg_ro);
            }} else {{
                enum hakios_efs_part p = (enum hakios_efs_part)((r0 >> 10) & 3u);
                size_t len = (size_t)(((r0 >> 16) % 128u) + 1u);
                uint64_t off = (fuzz_next_u64(&rng)) % (psizes[p] - len);
                for (size_t b = 0u; b < len; b++) {{
                    wpool[b] = (uint8_t)((step + b * 7u) & 0xffu);
                }}
                int rc = hakios_bb_efs_write(p, off, wpool, len);
                if (p == HAKIOS_EFS_FSG && exp_fsg_ro) {{
                    assert(rc == EROFS);
                    exp_fsg_blk++;
                }} else {{
                    assert(rc == 0);
                    memcpy(ref_shadow[p] + off, wpool, len);
                    exp_dirty |= (1u << (unsigned)p);
                }}
            }}
        }} else if (action < 94u) {{
            /* Dual-layer hardware write-gate kernel == loader fuzz (NEVER allow LUN 5 / Slot B / danger names) */
            struct hakios_efs_gate_target kt;
            memset(&kt, 0, sizeof(kt));
            kt.lun = (uint8_t)((r0 >> 8) & 7u);
            kt.unit = 0xffffu;
            kt.name = danger_names[(r0 >> 16) % 10u];
            kt.lba = (r0 >> 24) & 0xffffULL;
            kt.count = ((r0 >> 40) & 0xffULL) + 1ULL;
            enum hakios_bb_efs_op op = (enum hakios_bb_efs_op)(((r0 >> 48) % 5u) + 1u); /* WRITE..FLUSH */
            enum hakios_efs_deny_reason kr = hakios_bb_efs_gate_eval(&kt, op);
            int lr = bb_efs_gate_eval(kt.lun, kt.unit, kt.name, NULL, 0ULL, kt.lba, kt.count, (uint32_t)op);
            assert(kr != HAKIOS_EFS_ALLOW && (int)kr == lr);
        }} else {{
            /* Crash/SSR rollback (fast FSC subset or periodic full dirty reset + clean no-op + rare 1-bit tamper) */
            if (exp_dirty == 0u) {{
                uint64_t r_before = m.read_calls;
                assert(hakios_bb_efs_reset_shadow(0u) == 0);
                assert(m.read_calls == r_before); /* Zero LUN 5 I/O when clean! */
                exp_epoch++;
                exp_rb_ok++;
            }} else if ((step % 500u) == 0u) {{
                /* Full dirty SSR rollback */
                assert(hakios_bb_efs_reset_shadow(0u) == 0);
                for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {{
                    if (exp_dirty & (1u << p)) {{
                        memcpy(ref_shadow[p], ref_boot[p], (size_t)psizes[p]);
                    }}
                }}
                exp_dirty = 0u;
                exp_epoch++;
                exp_rb_ok++;
            }} else if ((exp_dirty & (1u << HAKIOS_EFS_FSC)) != 0u && (step % 40u) == 0u) {{
                /* Fast 128 KiB FSC subset SSR rollback */
                assert(hakios_bb_efs_reset_shadow(1u << HAKIOS_EFS_FSC) == 0);
                memcpy(ref_shadow[HAKIOS_EFS_FSC], ref_boot[HAKIOS_EFS_FSC], (size_t)psizes[HAKIOS_EFS_FSC]);
                exp_dirty &= ~(1u << HAKIOS_EFS_FSC);
                exp_epoch++;
                exp_rb_ok++;
            }} else if ((step % 4000u) == 2000u) {{
                /* Inject transient 1-bit tamper on FSC (LBA 3104) -> fail-closed rollback + sticky tamper_latched */
                uint64_t flip_off = 3104ULL * 4096ULL + (step & 0xfffu);
                m.img[flip_off] ^= 0x01u;
                assert(hakios_bb_efs_reset_shadow(1u << HAKIOS_EFS_FSC) == -1);
                exp_rb_err++;
                exp_tamper = true;
                assert(hakios_bb_efs_tamper_latched());
                /* Live FSC shadow must remain untouched */
                assert(hakios_bb_efs_read(HAKIOS_EFS_FSC, 0ULL, rpool, 256u) == 0);
                assert(memcmp(rpool, ref_shadow[HAKIOS_EFS_FSC], 256u) == 0);
                /* Restore LUN 5 bit -> rollback succeeds cleanly, tamper remains sticky */
                m.img[flip_off] ^= 0x01u;
                assert(hakios_bb_efs_reset_shadow(1u << HAKIOS_EFS_FSC) == 0);
                memcpy(ref_shadow[HAKIOS_EFS_FSC], ref_boot[HAKIOS_EFS_FSC], (size_t)psizes[HAKIOS_EFS_FSC]);
                exp_dirty &= ~(1u << HAKIOS_EFS_FSC);
                exp_epoch++;
                exp_rb_ok++;
            }}
        }}

        if ((step & 0x3ffu) == 0u) {{
            struct hakios_efs_status st;
            hakios_bb_efs_get_status(&st);
            assert(st.dirty_mask == exp_dirty);
            assert(st.epoch == exp_epoch);
            assert(st.rollbacks == exp_rb_ok);
            assert(st.rollback_errs == exp_rb_err);
            assert(st.iovec_rejected == exp_iov_rej);
            assert(st.fsg_ro_blocked == exp_fsg_blk);
            assert(st.tamper_latched == (exp_tamper ? 1u : 0u));
            assert(m.ztecfg_touches == 0ULL);
        }}
    }}

    /* Final full rollback + full byte-for-byte reconciliation across all 4 partitions */
    assert(hakios_bb_efs_reset_shadow(HAKIOS_EFS_PART_MASK_ALL) == 0);
    exp_dirty = 0u;
    exp_epoch++;
    exp_rb_ok++;
    assert(hakios_bb_efs_verify() == 0);
    for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {{
        uint8_t *chk = (uint8_t *)malloc((size_t)psizes[p]);
        assert(chk != NULL);
        assert(hakios_bb_efs_read((enum hakios_efs_part)p, 0ULL, chk, (size_t)psizes[p]) == 0);
        assert(memcmp(chk, ref_boot[p], (size_t)psizes[p]) == 0);
        free(chk);
        free(ref_shadow[p]);
        free(ref_boot[p]);
    }}
    assert(m.ztecfg_touches == 0ULL);
    assert(hakios_bb_efs_dirty_mask() == 0u);
    assert(hakios_bb_efs_epoch() == exp_epoch);
    g_checks += 20000u;

    hakios_bb_efs_test_reset(NULL, NULL, false);
    free(rpool);
    free(wpool);
    free(m.img);
}}

/* ---- Suite 9: 4-Thread Concurrent RO Status Snapshot, Atomic iovec, FSG-RO & SSR Stress (32,000 ops) ---- */
struct s9_ctx {{
    unsigned tid;
    uint32_t iters;
    uint64_t psizes[HAKIOS_EFS_COUNT];
    struct mock_lun5 *m;
    uint32_t ops_done;
}};

static uint64_t
s9_rng(uint64_t *st)
{{
    uint64_t x = *st;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *st = x;
    return x * 2685821657736338717ULL;
}}

static void *
s9_worker(void *arg)
{{
    struct s9_ctx *c = (struct s9_ctx *)arg;
    uint64_t rng = 0x5741564531325430ULL ^ ((uint64_t)(c->tid + 1u) * 0x9e3779b97f4a7c15ULL);
    uint8_t *wbuf = (uint8_t *)malloc(4u * 128u);
    uint8_t *rbuf = (uint8_t *)malloc(4u * 128u);
    assert(wbuf != NULL && rbuf != NULL);

    for (uint32_t i = 0u; i < c->iters; i++) {{
        uint64_t r = s9_rng(&rng);
        if (c->tid == 0u) {{
            /* T0: Atomic multi-iovec writes (FS1/FS2/FSC) + adversarial OOB/NULL/FSG-RO faults */
            if ((r & 3u) != 0u) {{
                static const enum hakios_efs_part wr_parts[3] = {{
                    HAKIOS_EFS_FS1, HAKIOS_EFS_FS2, HAKIOS_EFS_FSC
                }};
                enum hakios_efs_part p = wr_parts[(r >> 8) % 3u];
                size_t niov = (size_t)(((r >> 16) % 4u) + 1u);
                struct hakios_efs_const_iovec wiov[4];
                for (size_t k = 0; k < niov; k++) {{
                    uint64_t rk = s9_rng(&rng);
                    size_t len = (size_t)((rk % 96u) + 1u);
                    uint64_t off = (rk >> 16) % (c->psizes[p] - len);
                    uint8_t *seg = wbuf + k * 128u;
                    memset(seg, (int)((i + k * 19u) & 0xffu), len);
                    wiov[k].off = off;
                    wiov[k].buf = seg;
                    wiov[k].len = len;
                }}
                assert(hakios_bb_efs_write_iovec(p, wiov, niov) == 0);
            }} else {{
                struct hakios_efs_const_iovec bad[2];
                memset(wbuf, 0x5a, 32u);
                bad[0].off = 0u;
                bad[0].buf = wbuf;
                bad[0].len = 16u;
                if ((r >> 24) & 1u) {{
                    bad[1].off = c->psizes[HAKIOS_EFS_FS1] - 4u;
                    bad[1].buf = wbuf;
                    bad[1].len = 16u;
                    assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FS1, bad, 2u) == EINVAL);
                }} else {{
                    assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FSG, bad, 1u) == EROFS);
                }}
            }}
        }} else if (c->tid == 1u) {{
            /* T1: Concurrent scatter reads across all 4 partitions + FSG-RO rejection checks */
            enum hakios_efs_part p = (enum hakios_efs_part)((r >> 8) % HAKIOS_EFS_COUNT);
            assert(hakios_bb_efs_size(p) == c->psizes[p]);
            size_t niov = (size_t)(((r >> 16) % 3u) + 1u);
            struct hakios_efs_iovec riov[3];
            for (size_t k = 0; k < niov; k++) {{
                uint64_t rk = s9_rng(&rng);
                size_t len = (size_t)((rk % 64u) + 1u);
                uint64_t off = (rk >> 16) % (c->psizes[p] - len);
                riov[k].off = off;
                riov[k].buf = rbuf + k * 128u;
                riov[k].len = len;
            }}
            assert(hakios_bb_efs_read_iovec(p, riov, niov) == 0);
            if ((i & 7u) == 0u) {{
                uint8_t b = 0xeeu;
                assert(hakios_bb_efs_is_fsg_readonly());
                assert(hakios_bb_efs_write(HAKIOS_EFS_FSG, 0u, &b, 1u) == EROFS);
            }}
        }} else if (c->tid == 2u) {{
            /* T2: Concurrent RO status snapshot, format_status zero-PII & dual-layer SCSI 0x9E gate */
            struct hakios_efs_status st;
            hakios_bb_efs_get_status(&st);
            assert(st.enabled == 1u && st.ready == 1u);
            assert(st.tamper_latched == 0u && st.verify_fail == 0ULL && st.rollback_errs == 0ULL);
            assert(st.fsg_readonly == 1u && (st.dirty_mask & (1u << HAKIOS_EFS_FSG)) == 0u);
            assert(st.dirty_mask <= HAKIOS_EFS_PART_MASK_ALL);
            if ((i & 3u) == 0u) {{
                char sbuf[256];
                size_t slen = hakios_bb_efs_format_status(sbuf, sizeof(sbuf));
                assert(slen > 20u && slen < sizeof(sbuf));
                assert(strstr(sbuf, "tamper=0") != NULL && strstr(sbuf, "fsg_ro=1") != NULL);
                assert(strstr(sbuf, "iccid") == NULL && strstr(sbuf, "imsi") == NULL && strstr(sbuf, "imei") == NULL);
            }}
            uint8_t sa = (uint8_t)(i & 0x1fu);
            uint8_t cdb[16];
            memset(cdb, 0, sizeof(cdb));
            cdb[0] = 0x9eu;
            cdb[1] = sa;
            assert(hakios_bb_efs_scsi_gate_eval(5u, 2u, cdb, 16u) ==
                   (sa == 0x10u ? HAKIOS_EFS_ALLOW : HAKIOS_EFS_DENY_LUN5));
            assert(hakios_bb_efs_scsi_gate_eval(5u, 1u, cdb, 16u) == HAKIOS_EFS_DENY_LUN5);
        }} else {{
            /* T3: Periodic concurrent clean SSR shadow rollbacks & LUN 5 SHA-256 verification */
            if ((i % 800u) == 799u) {{
                assert(hakios_bb_efs_reset_shadow(0u) == 0);
                assert(hakios_bb_efs_verify() == 0);
            }} else if ((i % 40u) == 39u) {{
                assert(hakios_bb_efs_reset_shadow(1u << HAKIOS_EFS_FSC) == 0);
            }} else {{
                assert(!hakios_bb_efs_tamper_latched());
                assert(__atomic_load_n(&c->m->ztecfg_touches, __ATOMIC_RELAXED) == 0ULL);
            }}
        }}
        c->ops_done++;
    }}

    free(rbuf);
    free(wbuf);
    return NULL;
}}

static void
suite9_concurrent_4thread_ro_snapshot_and_iovec_32k(void)
{{
    struct mock_lun5 m;
    memset(&m, 0, sizeof(m));
    m.img = (uint8_t *)malloc(MOCK_LUN5_BYTES);
    assert(m.img != NULL);
    m.trap_ztecfg = true;
    build_nx789j_lun5_image(m.img);

    hakios_bb_efs_test_reset(mock_lun5_reader, &m, true);
    assert(hakios_bb_efs_load() == 0);
    assert(hakios_bb_efs_ready());
    hakios_bb_efs_set_fsg_readonly(true);

    uint64_t psizes[HAKIOS_EFS_COUNT];
    uint8_t *ref_boot[HAKIOS_EFS_COUNT];
    for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {{
        psizes[p] = hakios_bb_efs_size((enum hakios_efs_part)p);
        ref_boot[p] = (uint8_t *)malloc((size_t)psizes[p]);
        assert(ref_boot[p] != NULL);
        assert(hakios_bb_efs_read((enum hakios_efs_part)p, 0ULL, ref_boot[p], (size_t)psizes[p]) == 0);
    }}

    pthread_t th[4];
    struct s9_ctx ctx[4];
    for (unsigned t = 0u; t < 4u; t++) {{
        memset(&ctx[t], 0, sizeof(ctx[t]));
        ctx[t].tid = t;
        ctx[t].iters = 8000u;
        memcpy(ctx[t].psizes, psizes, sizeof(psizes));
        ctx[t].m = &m;
        assert(pthread_create(&th[t], NULL, s9_worker, &ctx[t]) == 0);
    }}
    for (unsigned t = 0u; t < 4u; t++) {{
        assert(pthread_join(th[t], NULL) == 0);
        assert(ctx[t].ops_done == 8000u);
    }}

    /* Final full rollback + byte-for-byte reconciliation across all 4 partitions */
    assert(hakios_bb_efs_reset_shadow(HAKIOS_EFS_PART_MASK_ALL) == 0);
    assert(hakios_bb_efs_verify() == 0);
    struct hakios_efs_status st;
    hakios_bb_efs_get_status(&st);
    assert(st.dirty_mask == 0u && st.tamper_latched == 0u && st.verify_fail == 0ULL && st.rollback_errs == 0ULL);
    assert(st.fsg_readonly == 1u && st.fsg_ro_blocked > 0ULL && st.iovec_rejected > 0ULL);
    assert(st.shadow_reads > 0ULL && st.shadow_writes > 0ULL && st.rollbacks > 0ULL);
    assert(__atomic_load_n(&m.ztecfg_touches, __ATOMIC_RELAXED) == 0ULL);

    for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {{
        uint8_t *chk = (uint8_t *)malloc((size_t)psizes[p]);
        assert(chk != NULL);
        assert(hakios_bb_efs_read((enum hakios_efs_part)p, 0ULL, chk, (size_t)psizes[p]) == 0);
        assert(memcmp(chk, ref_boot[p], (size_t)psizes[p]) == 0);
        free(chk);
        free(ref_boot[p]);
    }}
    g_checks += 32000u;

    hakios_bb_efs_test_reset(NULL, NULL, false);
    free(m.img);
}}

/* ---- Suite 10: 25,000-step Adversarial Malformed LUN 5 GPT/CRC32/LBA Fuzz + 8-Thread 25,000-op Stress (50,000 steps) ---- */
static void
suite10a_malformed_gpt_crc32_lba_fuzz_25k(void)
{{
    uint8_t *good_img = (uint8_t *)malloc(MOCK_LUN5_BYTES);
    uint8_t *mut_img = (uint8_t *)malloc(MOCK_LUN5_BYTES);
    assert(good_img != NULL && mut_img != NULL);
    build_nx789j_lun5_image(good_img);

    struct mock_lun5 m;
    memset(&m, 0, sizeof(m));
    m.img = mut_img;
    m.trap_ztecfg = true;

    uint64_t rng = 0x5741564531334750ULL; /* "WAVE13GP" */
    uint32_t bad_rejected = 0u;
    uint32_t good_loaded = 0u;
    uint32_t lba_checked = 0u;

    /* Copy full 32 MiB once; mutations only touch GPT LBA 1..33 (first 140 KiB) so each step is O(1) fast */
    memcpy(mut_img, good_img, MOCK_LUN5_BYTES);

    for (uint32_t step = 0u; step < 25000u; step++) {{
        uint64_t r = s9_rng(&rng);

        if ((step % 500u) == 0u) {{
            /* Restore clean GPT header+entries and verify clean boot load + SHA-256 verify */
            memcpy(mut_img, good_img, 40ULL * 4096ULL);
            m.fail_reads = false;
            hakios_bb_efs_test_reset(mock_lun5_reader, &m, true);
            assert(hakios_bb_efs_load() == 0);
            assert(hakios_bb_efs_ready());
            assert(hakios_bb_efs_verify() == 0);
            assert(__atomic_load_n(&m.ztecfg_touches, __ATOMIC_RELAXED) == 0ULL);
            hakios_bb_efs_test_reset(NULL, NULL, false);
            good_loaded++;
            continue;
        }}

        if ((step & 1u) == 0u) {{
            /* 12,500 adversarial GPT/CRC32/geometry/ztecfg-overlap mutations -> MUST fail closed, ZERO ztecfg touches */
            memcpy(mut_img, good_img, 6ULL * 4096ULL);
            uint8_t *hdr = mut_img + 4096u;
            uint8_t *ent = mut_img + 2u * 4096u;
            m.fail_reads = false;
            uint32_t kind = (uint32_t)(r % 12u);

            if (kind == 0u) {{
                hdr[0] ^= (uint8_t)(1u + ((r >> 8) & 0x7fu)); /* corrupt "EFI PART" magic */
            }} else if (kind == 1u) {{
                put_le32(hdr + 12u, (uint32_t)((r >> 8) & 1u ? 64u : 8192u)); /* invalid header size */
            }} else if (kind == 2u) {{
                hdr[16u + ((r >> 8) & 3u)] ^= 0xffu; /* corrupt header CRC32 */
            }} else if (kind == 3u) {{
                hdr[88u + ((r >> 8) & 3u)] ^= 0x55u; /* corrupt entries CRC32 */
            }} else if (kind == 4u) {{
                put_le32(hdr + 80u, (r >> 8) & 1u ? 0u : 512u); /* num_entries=0 or >256 */
                put_le32(hdr + 16u, test_crc32(hdr, 92u, true));
            }} else if (kind == 5u) {{
                put_le32(hdr + 84u, 64u); /* entry_size != 128 */
                put_le32(hdr + 16u, test_crc32(hdr, 92u, true));
            }} else if (kind == 6u) {{
                /* Attacker shifts modemst1 into ztecfg LBA 3136..3263 with valid CRCs! */
                uint8_t *e1 = ent + 128u;
                put_le64(e1 + 32u, ZTECFG_FIRST_LBA);
                put_le64(e1 + 40u, ZTECFG_LAST_LBA);
                put_le32(hdr + 88u, test_crc32(ent, 32u * 128u, false));
                put_le32(hdr + 16u, test_crc32(hdr, 92u, true));
            }} else if (kind == 7u) {{
                /* Inverted range first_lba > last_lba with valid CRCs */
                uint8_t *e1 = ent + 128u;
                put_le64(e1 + 32u, 2000ULL);
                put_le64(e1 + 40u, 1000ULL);
                put_le32(hdr + 88u, test_crc32(ent, 32u * 128u, false));
                put_le32(hdr + 16u, test_crc32(hdr, 92u, true));
            }} else if (kind == 8u) {{
                /* Truncate fsg partition to oversized (>8 MiB) with valid CRCs */
                uint8_t *e3 = ent + 3u * 128u;
                put_le64(e3 + 32u, 2080ULL);
                put_le64(e3 + 40u, 2080ULL + 4096ULL);
                put_le32(hdr + 88u, test_crc32(ent, 32u * 128u, false));
                put_le32(hdr + 16u, test_crc32(hdr, 92u, true));
            }} else if (kind == 9u) {{
                /* Wipe partition name for modemst2 with valid CRCs */
                memset(ent + 2u * 128u + 56u, 0, 72u);
                put_le32(hdr + 88u, test_crc32(ent, 32u * 128u, false));
                put_le32(hdr + 16u, test_crc32(hdr, 92u, true));
            }} else if (kind == 10u) {{
                /* Point entries_lba past LUN 5 capacity */
                put_le64(hdr + 72u, MOCK_LUN5_SECTORS + 16ULL);
                put_le32(hdr + 16u, test_crc32(hdr, 92u, true));
            }} else {{
                /* Simulated UFS read I/O error */
                m.fail_reads = true;
            }}

            hakios_bb_efs_test_reset(mock_lun5_reader, &m, true);
            assert(hakios_bb_efs_load() != 0);
            assert(!hakios_bb_efs_ready());
            assert(__atomic_load_n(&m.ztecfg_touches, __ATOMIC_RELAXED) == 0ULL);
            bad_rejected++;
        }} else {{
            /* 12,500 extreme 64-bit boundary LBA / ceiling block count / write-gate parity checks */
            static const uint64_t edge_lbas[8] = {{
                0ULL, 1ULL, BLOCK_NX_ABS_WRITE_FIRST - 1ULL, BLOCK_NX_ABS_WRITE_FIRST,
                BLOCK_NX_ABS_WRITE_END - 1ULL, BLOCK_NX_ABS_WRITE_END,
                UINT64_MAX - 1ULL, UINT64_MAX
            }};
            uint64_t lba = edge_lbas[(r >> 8) & 7u];
            uint64_t cnt = ((r >> 16) & 1u) ? (1ULL + ((r >> 20) & 0xffu)) : (UINT64_MAX - ((r >> 20) & 7u));
            int ok_range = nx_write_range_ok(lba, cnt, BLOCK_NX_ABS_WRITE_FIRST, BLOCK_NX_ABS_WRITE_END);
            bool expect_ok = (cnt > 0ULL && lba >= BLOCK_NX_ABS_WRITE_FIRST &&
                              lba < BLOCK_NX_ABS_WRITE_END &&
                              cnt <= (BLOCK_NX_ABS_WRITE_END - lba));
            assert((ok_range != 0) == expect_ok);

            uint64_t byte_len = ((r >> 24) & 7u) == 0u
                ? (UINT64_MAX - ((r >> 28) & 0x1fffULL))
                : (r & 0x1ffffULL);
            uint64_t kblks = ufs_efs_gate_blocks(byte_len);
            uint64_t lblks = bb_efs_gate_blocks(byte_len);
            assert(kblks == lblks);
            if (byte_len == 0ULL) {{
                assert(kblks == 0ULL);
            }} else if (byte_len <= UINT64_MAX - 4096ULL) {{
                assert(kblks >= 1ULL && kblks * 4096ULL >= byte_len);
                assert((kblks - 1ULL) * 4096ULL < byte_len);
            }} else {{
                assert(kblks == 0x0010000000000000ULL);
            }}

            struct hakios_efs_gate_target tgt;
            memset(&tgt, 0, sizeof(tgt));
            tgt.lun = 5u;
            tgt.unit = 5u;
            tgt.name = "ztecfg";
            tgt.lba = lba;
            tgt.count = cnt;
            assert(hakios_bb_efs_gate_eval(&tgt, HAKIOS_UFS_OP_WRITE) == HAKIOS_EFS_DENY_LUN5);
            lba_checked++;
        }}
    }}

    assert(good_loaded == 50u && bad_rejected > 12000u && lba_checked > 12000u);
    assert(__atomic_load_n(&m.ztecfg_touches, __ATOMIC_RELAXED) == 0ULL);
    hakios_bb_efs_test_reset(NULL, NULL, false);
    free(mut_img);
    free(good_img);
    g_checks += 25000u;
}}

static void
suite10b_concurrent_8thread_high_contention_25k(void)
{{
    struct mock_lun5 m;
    memset(&m, 0, sizeof(m));
    m.img = (uint8_t *)malloc(MOCK_LUN5_BYTES);
    assert(m.img != NULL);
    m.trap_ztecfg = true;
    build_nx789j_lun5_image(m.img);

    hakios_bb_efs_test_reset(mock_lun5_reader, &m, true);
    assert(hakios_bb_efs_load() == 0);
    assert(hakios_bb_efs_ready());
    hakios_bb_efs_set_fsg_readonly(true);

    uint64_t psizes[HAKIOS_EFS_COUNT];
    uint8_t *ref_boot[HAKIOS_EFS_COUNT];
    for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {{
        psizes[p] = hakios_bb_efs_size((enum hakios_efs_part)p);
        ref_boot[p] = (uint8_t *)malloc((size_t)psizes[p]);
        assert(ref_boot[p] != NULL);
        assert(hakios_bb_efs_read((enum hakios_efs_part)p, 0ULL, ref_boot[p], (size_t)psizes[p]) == 0);
    }}

    /* 8 POSIX threads (2 writers, 2 readers, 2 RO status/gate auditors, 2 SSR rollback/verifiers) x 3,125 = 25,000 ops */
    pthread_t th[8];
    struct s9_ctx ctx[8];
    for (unsigned t = 0u; t < 8u; t++) {{
        memset(&ctx[t], 0, sizeof(ctx[t]));
        ctx[t].tid = t % 4u;
        ctx[t].iters = 3125u;
        memcpy(ctx[t].psizes, psizes, sizeof(psizes));
        ctx[t].m = &m;
        assert(pthread_create(&th[t], NULL, s9_worker, &ctx[t]) == 0);
    }}
    for (unsigned t = 0u; t < 8u; t++) {{
        assert(pthread_join(th[t], NULL) == 0);
        assert(ctx[t].ops_done == 3125u);
    }}

    assert(hakios_bb_efs_reset_shadow(HAKIOS_EFS_PART_MASK_ALL) == 0);
    assert(hakios_bb_efs_verify() == 0);
    struct hakios_efs_status st;
    hakios_bb_efs_get_status(&st);
    assert(st.dirty_mask == 0u && st.tamper_latched == 0u && st.verify_fail == 0ULL && st.rollback_errs == 0ULL);
    assert(st.fsg_readonly == 1u && st.fsg_ro_blocked > 0ULL && st.iovec_rejected > 0ULL);
    assert(__atomic_load_n(&m.ztecfg_touches, __ATOMIC_RELAXED) == 0ULL);

    for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {{
        uint8_t *chk = (uint8_t *)malloc((size_t)psizes[p]);
        assert(chk != NULL);
        assert(hakios_bb_efs_read((enum hakios_efs_part)p, 0ULL, chk, (size_t)psizes[p]) == 0);
        assert(memcmp(chk, ref_boot[p], (size_t)psizes[p]) == 0);
        free(chk);
        free(ref_boot[p]);
    }}
    g_checks += 25000u;

    hakios_bb_efs_test_reset(NULL, NULL, false);
    free(m.img);
}}

int
main(void)
{{
#ifdef HAKIOS_BB_EFS_HOST_TSAN_ONLY
    suite9_concurrent_4thread_ro_snapshot_and_iovec_32k();
    suite10b_concurrent_8thread_high_contention_25k();
    assert(g_checks == 57000u);
    printf("BB_EFS_HOST_TSAN_UBSAN_PASS tsan_checks=%u\\n", g_checks);
#else
    suite1_sha256_vectors();
    suite2_dual_write_gate();
    suite3_4_5_6_snapshot_shadow_verify();
    suite7_rmtfs_crash_restart_isolation();
    suite8_fuzz_20000_ssr_iovec_gate();
    suite9_concurrent_4thread_ro_snapshot_and_iovec_32k();
    suite10a_malformed_gpt_crc32_lba_fuzz_25k();
    suite10b_concurrent_8thread_high_contention_25k();
    assert(g_checks >= 102380u);
    printf("BB_EFS_HOST_ASAN_UBSAN_PASS checks=%u\\n", g_checks);
#endif
    return 0;
}}
"""

    clang_cc = pick_tool("/usr/bin/clang-18", "/usr/bin/clang", "clang-18", "clang")
    gcc_cc = pick_tool("/usr/bin/gcc", "gcc")
    asan_compilers: list[tuple[str, str]] = []
    if clang_cc:
        asan_compilers.append(("clang", clang_cc))
    if gcc_cc and gcc_cc != clang_cc:
        asan_compilers.append(("gcc", gcc_cc))
    if not asan_compilers:
        asan_compilers.append(("cc", cc))

    with tempfile.TemporaryDirectory(prefix="bb_efs_host_asan_") as td:
        td_p = Path(td)
        harness_c = td_p / "bb_efs_harness.c"
        harness_c.write_text(harness, encoding="utf-8")

        pass_summaries: list[str] = []
        env_asan = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:abort_on_error=1",
                        UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
        for tag, comp in asan_compilers:
            exe = td_p / f"bb_efs_harness_{tag}"
            cmd = [
                comp, "-std=c11", "-O2", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-DHAKIOS_BB_EFS_HOST_TEST=1",
                "-DHAKIOS_BB_EFS_HOST_PTHREAD=1",
                "-pthread",
                "-I", str(EFS_H.parent),
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                str(EFS_C), str(harness_c), "-o", str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                print(f"HOST COMPILE ({tag}) STDERR:\n" + res.stderr)
                raise AssertionError(f"Host ASan+UBSan compile ({tag}) failed (rc={res.returncode})")
            run = subprocess.run([str(exe)], capture_output=True, text=True, env=env_asan)
            if run.returncode != 0 or "BB_EFS_HOST_ASAN_UBSAN_PASS" not in run.stdout:
                print(f"HOST RUN ({tag}) STDOUT:\n" + run.stdout)
                print(f"HOST RUN ({tag}) STDERR:\n" + run.stderr)
                raise AssertionError(f"Host ASan+UBSan run ({tag}) failed (rc={run.returncode})")
            pass_summaries.append(f"{tag}:{run.stdout.strip()}")

        # Wave 15: Real 4-thread + 8-thread ThreadSanitizer + strict UBSan zero-data-race verification
        tsan_cc = clang_cc or gcc_cc
        if tsan_cc:
            tsan_exe = td_p / "bb_efs_harness_tsan"
            tsan_cmd = [
                tsan_cc, "-std=c11", "-O1", "-g",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-DHAKIOS_BB_EFS_HOST_TEST=1",
                "-DHAKIOS_BB_EFS_HOST_PTHREAD=1",
                "-DHAKIOS_BB_EFS_HOST_TSAN_ONLY=1",
                "-pthread",
                "-I", str(EFS_H.parent),
                "-fsanitize=thread,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                str(EFS_C), str(harness_c), "-o", str(tsan_exe),
            ]
            tres = subprocess.run(tsan_cmd, capture_output=True, text=True)
            if tres.returncode != 0:
                print("HOST TSAN COMPILE STDERR:\n" + tres.stderr)
                raise AssertionError(f"Host TSan+UBSan compile failed (rc={tres.returncode})")
            env_tsan = dict(os.environ, TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1",
                            UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
            trun = subprocess.run([str(tsan_exe)], capture_output=True, text=True, env=env_tsan)
            if trun.returncode != 0 and "unexpected memory mapping" in trun.stderr and shutil.which("setarch"):
                trun = subprocess.run(
                    ["setarch", os.uname().machine, "-R", str(tsan_exe)],
                    capture_output=True, text=True, env=env_tsan,
                )
            if trun.returncode != 0 or "BB_EFS_HOST_TSAN_UBSAN_PASS" not in trun.stdout:
                print("HOST TSAN RUN STDOUT:\n" + trun.stdout)
                print("HOST TSAN RUN STDERR:\n" + trun.stderr)
                raise AssertionError(f"Host TSan+UBSan run failed (rc={trun.returncode})")
            pass_summaries.append("tsan:" + trun.stdout.strip())

        print("  PASS: " + " | ".join(pass_summaries) + " (dual-compiler ASan+LSan+strict-UBSan + 4T/8T TSan 0 races / 0 leaks)")


def _build_xnu_cmd(jpath: Path, src: Path, out_o: Path | None, syntax_only: bool, frame_lim: int) -> tuple[list[str], str]:
    ent = json.loads(jpath.read_text(encoding="utf-8").strip().rstrip(","))
    args = list(ent["arguments"])
    cmd: list[str] = [args[0]]
    i = 1
    while i < len(args):
        a = args[i]
        if a == "-o" and i + 1 < len(args):
            if not syntax_only and out_o is not None:
                cmd.extend(["-o", str(out_o)])
            i += 2
            continue
        if a == ent["file"]:
            cmd.append(str(src))
            i += 1
            continue
        if a.startswith("--ld-path=") or a.startswith("-flto"):
            i += 1
            continue
        if a == "-c" and syntax_only:
            cmd.append("-fsyntax-only")
            i += 1
            continue
        if a == "-w":
            cmd.extend(["-Wall", "-Wextra", "-Werror", f"-Wframe-larger-than={frame_lim}", "-fno-lto"])
            i += 1
            continue
        if a in ("-Wno-frame-larger-than", "-Wframe-larger-than=0"):
            i += 1
            continue
        cmd.append(a)
        i += 1
    # Inject our repo's bsd/ and bsd/dev/ include dirs ahead of XNU tree so new <sys/hakios_bb_efs.h> resolves
    first_inc = next((idx for idx, x in enumerate(cmd) if x == "-I"), len(cmd))
    extra_inc = [
        "-I", str(REPO / "patches/xnu-12377/added/bsd"),
        "-I", str(REPO / "patches/xnu-12377/added/bsd/dev"),
    ]
    cmd[first_inc:first_inc] = extra_inc
    if "-fno-lto" not in cmd:
        cmd.append("-fno-lto")
    return cmd, ent["directory"]


def gate3_xnu_syntax_and_shadow_compile() -> None:
    print("[3/5] Running XNU-12377 arm64e clang-24 -fsyntax-only + -Werror shadow compile + FP_ARITH=0 + symbol check...")
    if not IS_LINUX_XNU:
        print("  SKIP (XNU-12377 build tree not present on this host)")
        return

    jpath = XNU_OBJ / "bsd/DEVELOPMENT/redwood_ufs.o.json"
    mk = XNU_OBJ / "mach.development.bcm2837"
    assert jpath.is_file(), f"Missing compile JSON: {jpath}"
    assert mk.is_file(), f"Missing XNU kernel binary for symbol pool: {mk}"

    llvm_nm = pick_tool("/opt/unixnu-linux/llvm/bin/llvm-nm", "llvm-nm-18", "llvm-nm",
                        "/opt/unixnu-linux/CommandLineTools/usr/bin/nm")
    llvm_objdump = pick_tool("/opt/unixnu-linux/llvm/bin/llvm-objdump", "llvm-objdump-18", "llvm-objdump")
    assert llvm_nm and llvm_objdump, f"Missing llvm-nm ({llvm_nm}) or llvm-objdump ({llvm_objdump})"

    mk_syms = {
        ln.split()[2]
        for ln in subprocess.run([llvm_nm, "--defined-only", str(mk)],
                                 capture_output=True, text=True, check=True).stdout.splitlines()
        if len(ln.split()) >= 3
    }

    ufshc_c = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"
    targets = [
        ("hakios_bb_efs.c", EFS_C, 1024),
        ("redwood_ufs.c", UFS_C, 6656),
        ("redwood_ufshc.c", ufshc_c, 2048),
    ]

    with tempfile.TemporaryDirectory(prefix="xnu_bb_efs_shadow_") as td:
        td_p = Path(td)
        objs: dict[str, Path] = {}
        defs_all: set[str] = set()

        for name, src, frame_lim in targets:
            # 3a. -fsyntax-only check
            syn_cmd, cwd = _build_xnu_cmd(jpath, src, None, syntax_only=True, frame_lim=frame_lim)
            r_syn = subprocess.run(syn_cmd, cwd=cwd, capture_output=True, text=True)
            if r_syn.returncode != 0:
                print(f"SYNTAX ERROR ({name}):\n{r_syn.stderr}")
                raise AssertionError(f"XNU -fsyntax-only failed for {name}")

            # 3b. Full arm64e object compilation (-Wall -Wextra -Werror)
            out_o = td_p / f"{Path(name).stem}.o"
            obj_cmd, cwd = _build_xnu_cmd(jpath, src, out_o, syntax_only=False, frame_lim=frame_lim)
            r_obj = subprocess.run(obj_cmd, cwd=cwd, capture_output=True, text=True)
            if r_obj.returncode != 0:
                print(f"COMPILE ERROR ({name}):\n{r_obj.stderr}")
                raise AssertionError(f"XNU shadow compile failed for {name}")
            assert out_o.is_file() and out_o.stat().st_size > 2048
            objs[name] = out_o

            d = {
                ln.split()[2]
                for ln in subprocess.run([llvm_nm, "--defined-only", str(out_o)],
                                         capture_output=True, text=True, check=True).stdout.splitlines()
                if len(ln.split()) >= 3
            }
            defs_all |= d
            print(f"  PASS: {name:16s} -fsyntax-only + arm64e .o ({out_o.stat().st_size:6d} B, 0 warn / 0 err)")

        # 3c. Full symbol resolution against mach.development.bcm2837 + new TUs
        pool = mk_syms | defs_all
        for name, out_o in objs.items():
            undef = {
                ln.strip()
                for ln in subprocess.run([llvm_nm, "-u", str(out_o)],
                                         capture_output=True, text=True, check=True).stdout.splitlines()
                if ln.strip()
            }
            missing = sorted(s for s in undef if s not in pool)
            assert not missing, f"Unresolved symbols in {name}: {missing}"
            print(f"  PASS: {name:16s} {len(undef)}/{len(undef)} undefined symbols resolved")

        required_exports = (
            "_hakios_bb_efs_init",
            "_hakios_bb_efs_load",
            "_hakios_bb_efs_ready",
            "_hakios_bb_efs_size",
            "_hakios_bb_efs_read",
            "_hakios_bb_efs_write",
            "_hakios_bb_efs_read_iovec",
            "_hakios_bb_efs_write_iovec",
            "_hakios_bb_efs_verify",
            "_hakios_bb_efs_reset_shadow",
            "_hakios_bb_efs_set_fsg_readonly",
            "_hakios_bb_efs_is_fsg_readonly",
            "_hakios_bb_efs_tamper_latched",
            "_hakios_bb_efs_dirty_mask",
            "_hakios_bb_efs_epoch",
            "_hakios_bb_efs_get_status",
            "_hakios_bb_efs_format_status",
            "_hakios_bb_efs_gate_eval",
            "_hakios_bb_efs_gate_check",
            "_hakios_bb_efs_scsi_gate_eval",
            "_hakios_bb_efs_denied_count",
            "_redwood_ufs_read_lun",
            "_sysctl__kern_hakios_bb_efs",
            "_sysctl__kern_hakios_bb_efs_denied",
            "_sysctl__kern_hakios_bb_efs_epoch",
            "_sysctl__kern_hakios_bb_efs_dirty_mask",
            "_sysctl__kern_hakios_bb_efs_tamper_latched",
            "_sysctl__kern_hakios_bb_efs_rollbacks",
            "_sysctl__kern_hakios_bb_efs_iovec_rejected",
            "_sysctl__kern_hakios_bb_efs_status",
        )
        missing_exp = [s for s in required_exports if s not in defs_all]
        assert not missing_exp, f"Missing required exports: {missing_exp}"
        print(f"  PASS: {len(required_exports)}/{len(required_exports)} required kernel/sysctl exports verified")

        # 3d. FP_ARITH=0 check on arm64e disassembly
        fp_re = re.compile(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b")
        for name, out_o in objs.items():
            dis = subprocess.run([llvm_objdump, "-d", str(out_o)],
                                 capture_output=True, text=True, check=True).stdout
            hits = fp_re.findall(dis)
            assert not hits, f"Unexpected FP instructions in {name}: {hits[:10]}"
            print(f"  PASS: {name:16s} FP_ARITH=0")


def gate4_uefi_loader_compile() -> None:
    print("[4/5] Compiling UEFI loader/loader.c (aarch64-unknown-windows -Wall -Wextra -Werror)...")
    clang18 = pick_tool("/usr/bin/clang-18", "clang-18")
    lld = pick_tool("/usr/bin/lld-link-18", "/root/hakios-nx789j/clang-bin/lld-link", "/usr/local/bin/lld-link", "lld-link")
    readobj = pick_tool("/usr/bin/llvm-readobj-18", "llvm-readobj-18", "llvm-readobj")
    if not clang18 or not lld:
        print(f"  SKIP (clang-18={clang18}, lld-link={lld} not present)")
        return

    with tempfile.TemporaryDirectory(prefix="bb_efs_loader_") as td:
        td_p = Path(td)
        for fn in ("loader.c", "efi.h", "identity.h"):
            shutil.copy2(REPO / "loader" / fn, td_p / fn)
        out_obj = td_p / "loader.obj"
        out_efi = td_p / "loader-nx789j-bb-efs.efi"
        r1 = subprocess.run([
            clang18, "--target=aarch64-unknown-windows", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-fshort-wchar", "-mgeneral-regs-only", "-O1",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
            "-DPAYLOAD_BASE=0xA8000000ULL", "-DPAYLOAD_MAX_SIZE=0x10000000ULL",
            "-c", "loader.c", "-o", str(out_obj),
        ], cwd=td_p, capture_output=True, text=True)
        if r1.returncode != 0:
            print("LOADER COMPILE STDERR:\n" + r1.stderr)
            raise AssertionError(f"loader.c UEFI compile failed (rc={r1.returncode})")
        r2 = subprocess.run([
            lld, "/subsystem:efi_application", "/entry:efi_main",
            "/nodefaultlib", "/base:0xA1000000", f"/out:{out_efi}", str(out_obj),
        ], capture_output=True, text=True)
        if r2.returncode != 0:
            print("LOADER LINK STDERR:\n" + r2.stderr)
            raise AssertionError(f"loader.c UEFI link failed (rc={r2.returncode})")
        if readobj:
            hdr = subprocess.run([readobj, "--file-headers", str(out_efi)], capture_output=True, text=True, check=True).stdout
            assert "IMAGE_FILE_MACHINE_ARM64" in hdr and "IMAGE_SUBSYSTEM_EFI_APPLICATION" in hdr
        print(f"  PASS: loader.c -> {out_efi.stat().st_size} B PE/COFF ARM64 EFI (0 warn / 0 err)")


def gate5_digests() -> None:
    print("[5/5] Verifying final byte sizes, CR=0 & SHA-256 digests...")
    for p in OWNED_FILES:
        data = p.read_bytes()
        assert b"\r" not in data, f"CR found in {p}"
        h = hashlib.sha256(data).hexdigest()
        print(f"  {p.name:24s} {len(data):7d} B  CR=0  sha256={h}")


def main() -> int:
    gate1_lf_and_static_invariants()
    gate2_asan_ubsan_host_tests()
    gate3_xnu_syntax_and_shadow_compile()
    gate4_uefi_loader_compile()
    gate5_digests()
    print("ALL_BB_EFS_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
