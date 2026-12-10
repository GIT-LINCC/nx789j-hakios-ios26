#!/usr/bin/env python3
"""Wave 15 host ASan+strict-UBSan + 8-thread TSan + arm64e cross-compile hardening gate for redwood_fpdec.{c,h}."""
from __future__ import annotations

import hashlib
import os
import platform
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FPDEC_C = REPO / "userland/redwood_fpdec.c"
FPDEC_H = REPO / "userland/redwood_fpdec.h"

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_fairplay_fpdec_host as fp_oracle  # noqa: E402


def pick_ccs() -> list[str]:
    out: list[str] = []
    for cand in ("clang", "gcc"):
        p = shutil.which(cand)
        if p and p not in out:
            out.append(p)
    if not out:
        p = shutil.which("cc")
        if p:
            out.append(p)
    if not out:
        raise RuntimeError("No host C compiler found")
    return out


def c_arr(name: str, data: bytes) -> str:
    body = ",".join(f"0x{b:02x}u" for b in data)
    return f"static const uint8_t {name}[{len(data)}] = {{ {body} }};\n"


def build_embedded_vectors() -> str:
    cred = bytes.fromhex("4142434445464748494a4b4c4d4e4f50")
    work16 = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
    sinf = fp_oracle.build_synthetic_sinf(cred, work16, 0x11223344, 0x55667788, 88)

    # 1. Valid encrypted Mach-O WITH LC_CODE_SIGNATURE + matching SUPF v3
    plain_sig, sig_payload = fp_oracle.build_synthetic_thin_macho(2, 4096, 2, cryptid=1, include_codesig=True, seed_tag=b"W15SIG")
    enc_sig, supf_v3_sig, _ = fp_oracle.encrypt_macho_slices(
        plain_sig, [(0, 2, 4096, 2, sig_payload)], work16, b"w15_sig"
    )
    plain_sig_clear, _ = fp_oracle.build_synthetic_thin_macho(2, 4096, 2, cryptid=0, include_codesig=True, seed_tag=b"W15SIG")

    # 2. Encrypted Mach-O WITHOUT LC_CODE_SIGNATURE paired with SUPF v3 carrying non-zero sig_sha1 -> must FAIL CLOSED
    plain_nosig, _ = fp_oracle.build_synthetic_thin_macho(2, 4096, 1, cryptid=1, include_codesig=False, seed_tag=b"W15NOSIG")
    enc_nosig, _, _ = fp_oracle.encrypt_macho_slices(
        plain_nosig, [(0, 2, 4096, 1, b"")], work16, b"w15_nosig"
    )
    fake_rec = hashlib.sha256(b"w15_nosig_rec").digest()
    supf_v3_req_sig = fp_oracle.build_synthetic_supf(3, [(fp_oracle.ARM64_CPU, 2, [fake_rec], b"\x77" * 20)])

    # 3. CodeDirectory identifier extraction vectors: Thin arm64e, Alternate slot (0x1000), FAT32, FAT64, polluted CD, bplist00
    thin_cd, _ = fp_oracle.build_synthetic_thin_macho(2, 4096, 1, cryptid=0, include_codesig=True, seed_tag=b"CD1", cd_ident="com.tencent.xin")
    thin_polluted, _ = fp_oracle.build_synthetic_thin_macho(2, 4096, 1, cryptid=0, include_codesig=True, seed_tag=b"CD2", cd_ident="WeChat.fpdec.889.1.tmp")
    thin_badchar, _ = fp_oracle.build_synthetic_thin_macho(2, 4096, 1, cryptid=0, include_codesig=True, seed_tag=b"CD3", cd_ident="com.evil/slash")
    # Alternate CodeDirectory slot (0x1000) only
    alt_sig = fp_oracle.build_synthetic_codesig("com.alt.slot", slot_type=0x1000)
    thin_alt = bytearray(fp_oracle.build_synthetic_thin_macho(0, 4096, 1, cryptid=0, include_codesig=False, seed_tag=b"CDALT")[0])
    alt_off = len(thin_alt)
    struct.pack_into("<IIII", thin_alt, 16, 2, 40, 0, 0)
    struct.pack_into("<IIII", thin_alt, 32 + 24, 0x1D, 16, alt_off, len(alt_sig))
    thin_alt_bytes = bytes(thin_alt) + alt_sig

    # FAT32 (arm64 + arm64e) and FAT64 (arm64 + arm64e)
    f32_0, _ = fp_oracle.build_synthetic_thin_macho(0, 4096, 1, cryptid=0, include_codesig=True, seed_tag=b"F32A", cd_ident="com.fat32.arm64")
    f32_2, _ = fp_oracle.build_synthetic_thin_macho(2, 4096, 1, cryptid=0, include_codesig=True, seed_tag=b"F32B", cd_ident="com.fat32.arm64e")
    fat32_cd, _ = fp_oracle.wrap_fat32([(fp_oracle.ARM64_CPU, 0, f32_0), (fp_oracle.ARM64_CPU, 2, f32_2)])
    f64_0, _ = fp_oracle.build_synthetic_thin_macho(0, 4096, 1, cryptid=0, include_codesig=True, seed_tag=b"F64A", cd_ident="com.fat64.arm64")
    f64_2, _ = fp_oracle.build_synthetic_thin_macho(2, 4096, 1, cryptid=0, include_codesig=True, seed_tag=b"F64B", cd_ident="com.fat64.arm64e")
    fat64_cd, _ = fp_oracle.wrap_fat64([(fp_oracle.ARM64_CPU, 0, f64_0), (fp_oracle.ARM64_CPU, 2, f64_2)])

    bplist_valid = plistlib.dumps(
        {
            "CFBundleName": "WeChatNotificationServiceExtension",
            "CFBundleShortVersionString": "8.0.81",
            "CFBundleIdentifier": "com.tencent.xin.NotificationService",
            "MinimumOSVersion": "15.0",
        },
        fmt=plistlib.FMT_BINARY,
    )

    return (
        c_arr("k_cred", cred)
        + c_arr("k_sinf", sinf)
        + c_arr("k_enc_sig", enc_sig)
        + c_arr("k_plain_sig", plain_sig_clear)
        + c_arr("k_supf_v3_sig", supf_v3_sig)
        + c_arr("k_enc_nosig", enc_nosig)
        + c_arr("k_supf_v3_req_sig", supf_v3_req_sig)
        + c_arr("k_thin_cd", thin_cd)
        + c_arr("k_thin_polluted", thin_polluted)
        + c_arr("k_thin_badchar", thin_badchar)
        + c_arr("k_thin_alt", thin_alt_bytes)
        + c_arr("k_fat32_cd", fat32_cd)
        + c_arr("k_fat64_cd", fat64_cd)
        + c_arr("k_bplist_valid", bplist_valid)
    )


def gate1_static_and_lf() -> None:
    print("[1/4] Checking pure LF, zero PrivateFrameworks, and Wave 15 fpdec hardening invariants...")
    for p in (FPDEC_C, FPDEC_H):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert b"annibale" not in raw.lower(), f"Forbidden string in {p}"
    htxt = FPDEC_H.read_text(encoding="utf-8")
    ctxt = FPDEC_C.read_text(encoding="utf-8")
    assert "RW_FPDEC_MAX_SIG_BYTES" in htxt
    assert "/PrivateFrameworks/" not in ctxt and "/PrivateFrameworks/" not in htxt
    assert "g_fpdec_tmp_seq" in ctxt and "O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC" in ctxt
    assert "O_NONBLOCK" in ctxt and "ends_with_ci" in ctxt
    assert "st.st_mode & (mode_t)0777u" in ctxt
    assert "RW_FPDEC_SPAWN_TIMEOUT_MS" in ctxt and "rw_fpdec_monotonic_ms" in ctxt
    assert "malloc(copy_cap)" in ctxt
    # Wave 18 hardening invariants: POSIX_SPAWN_CLOEXEC_DEFAULT, opendir_nofollow_cloexec, fail-closed extract abort
    assert "POSIX_SPAWN_CLOEXEC_DEFAULT" in ctxt
    assert "opendir_nofollow_cloexec" in ctxt
    assert "open_retry" in ctxt and "fsync_retry" in ctxt
    assert "rw_fpdec_spawn_deadline_ms" in htxt and "rw_fpdec_spawn_deadline_ms" in ctxt
    assert "rw_fpdec_spawn_next_nap_ms" in htxt and "rw_fpdec_spawn_next_nap_ms" in ctxt
    assert "rw_fpdec_resign_should_abort_on_extract" in htxt and "rw_fpdec_resign_should_abort_on_extract" in ctxt
    assert "rw_fpdec_extract_cd_ident_fd" in htxt and "rw_fpdec_resolve_resign_ident" in htxt
    assert '"-I%s"' in ctxt, "ldid -I<ident> flag missing from redwood_fpdec.c"
    assert re.search(r"\bopendir\s*\(", ctxt) is None, "Raw opendir() found in redwood_fpdec.c; must use opendir_nofollow_cloexec()"
    print("  PASS: static & LF invariants verified (Wave 15-18)")


def gate2_asan_ubsan_boundaries(cc: str, vec_c: str) -> None:
    print(f"[2/4] ASan+strict-UBSan ({Path(cc).name}) malformed Mach-O/FAT, sig-binding, perms & FIFO gate...")
    c_code = (
        "#define _POSIX_C_SOURCE 200809L\n"
        "#define _DEFAULT_SOURCE 1\n"
        "#include <assert.h>\n"
        "#include <dirent.h>\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <limits.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <sys/stat.h>\n"
        "#include <unistd.h>\n"
        '#include "redwood_fpdec.h"\n\n'
        + vec_c
        + r"""
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)(v);
}
static void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)(v & 0xffffffffu));
}
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);       p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

int main(void) {
    /* 1. API NULL & struct bounds guards */
    uint8_t b16[16] = {0};
    assert(rw_fpdec_aes128_ecb_encrypt(NULL, b16, b16) != 0);
    assert(rw_fpdec_aes128_cbc_decrypt(b16, b16, b16, b16, 15u) != 0);
    assert(rw_fpdec_aes128_cbc_decrypt(NULL, b16, b16, b16, 16u) != 0);
    rw_fpdec_md5(NULL, 10u, NULL);
    rw_fpdec_sha1(NULL, 10u, NULL);
    rw_fpdec_page_fold(NULL, NULL);
    rw_fpdec_cred_t bad_c;
    rw_fpdec_sinf_t bad_s;
    memset(&bad_c, 0, sizeof(bad_c));
    memset(&bad_s, 0, sizeof(bad_s));
    bad_c.kind = RW_FPDEC_CRED_RAW16;
    bad_s.priv_len = 64u;
    bad_s.name_trim_len = 999u;
    assert(rw_fpdec_derive_work16(&bad_c, &bad_s, b16) == RW_FPDEC_ERR_INVALID_ARG);
    bad_s.name_trim_len = 4u;
    bad_s.righ_len = 999u;
    assert(rw_fpdec_derive_work16(&bad_c, &bad_s, b16) == RW_FPDEC_ERR_INVALID_ARG);

    /* 2. Malformed Thin Mach-O rejection matrix */
    uint8_t m[8256];
    rw_fpdec_macho_t parsed;

    /* 2a. cryptoff < 32 + sizeofcmds (overlaps load commands) */
    memset(m, 0, sizeof(m));
    put_le32(m + 0, 0xFEEDFACFu);
    put_le32(m + 4, RW_FPDEC_CPU_TYPE_ARM64);
    put_le32(m + 16, 1u);
    put_le32(m + 20, 24u);
    put_le32(m + 32, 0x2cu);
    put_le32(m + 36, 24u);
    put_le32(m + 40, 32u); /* overlaps [32, 56) */
    put_le32(m + 44, 4096u);
    put_le32(m + 48, 1u);
    assert(rw_fpdec_parse_macho_buf(m, sizeof(m), &parsed) == RW_FPDEC_ERR_BOUNDS);

    /* 2b. Unaligned cmdsize */
    memset(m, 0, sizeof(m));
    put_le32(m + 0, 0xFEEDFACFu);
    put_le32(m + 4, RW_FPDEC_CPU_TYPE_ARM64);
    put_le32(m + 16, 1u);
    put_le32(m + 20, 25u);
    put_le32(m + 32, 0x2cu);
    put_le32(m + 36, 25u);
    assert(rw_fpdec_parse_macho_buf(m, sizeof(m), &parsed) == RW_FPDEC_ERR_FORMAT);

    /* 2c. Truncated LC_CODE_SIGNATURE (csz < 16) */
    memset(m, 0, sizeof(m));
    put_le32(m + 0, 0xFEEDFACFu);
    put_le32(m + 4, RW_FPDEC_CPU_TYPE_ARM64);
    put_le32(m + 16, 1u);
    put_le32(m + 20, 12u);
    put_le32(m + 32, 0x1du);
    put_le32(m + 36, 12u);
    assert(rw_fpdec_parse_macho_buf(m, sizeof(m), &parsed) == RW_FPDEC_ERR_FORMAT);

    /* 2d. Duplicate LC_CODE_SIGNATURE */
    memset(m, 0, sizeof(m));
    put_le32(m + 0, 0xFEEDFACFu);
    put_le32(m + 4, RW_FPDEC_CPU_TYPE_ARM64);
    put_le32(m + 16, 2u);
    put_le32(m + 20, 32u);
    put_le32(m + 32, 0x1du); put_le32(m + 36, 16u); put_le32(m + 40, 8192u); put_le32(m + 44, 32u);
    put_le32(m + 48, 0x1du); put_le32(m + 52, 16u); put_le32(m + 56, 8192u); put_le32(m + 60, 32u);
    assert(rw_fpdec_parse_macho_buf(m, sizeof(m), &parsed) == RW_FPDEC_ERR_FORMAT);

    /* 2e. Encrypted region overlapping LC_CODE_SIGNATURE */
    memset(m, 0, sizeof(m));
    put_le32(m + 0, 0xFEEDFACFu);
    put_le32(m + 4, RW_FPDEC_CPU_TYPE_ARM64);
    put_le32(m + 16, 2u);
    put_le32(m + 20, 40u);
    put_le32(m + 32, 0x2cu); put_le32(m + 36, 24u); put_le32(m + 40, 4096u); put_le32(m + 44, 4096u); put_le32(m + 48, 1u);
    put_le32(m + 56, 0x1du); put_le32(m + 60, 16u); put_le32(m + 64, 8000u); put_le32(m + 68, 128u);
    assert(rw_fpdec_parse_macho_buf(m, sizeof(m), &parsed) == RW_FPDEC_ERR_BOUNDS);

    /* 2f. LC_CODE_SIGNATURE OOB beyond slice size */
    memset(m, 0, sizeof(m));
    put_le32(m + 0, 0xFEEDFACFu);
    put_le32(m + 4, RW_FPDEC_CPU_TYPE_ARM64);
    put_le32(m + 16, 1u);
    put_le32(m + 20, 16u);
    put_le32(m + 32, 0x1du); put_le32(m + 36, 16u); put_le32(m + 40, 8192u); put_le32(m + 44, 1024u);
    assert(rw_fpdec_parse_macho_buf(m, sizeof(m), &parsed) == RW_FPDEC_ERR_BOUNDS);

    /* 3. Malformed FAT32 & FAT64 rejection matrix */
    uint8_t fat[16384];

    /* 3a. FAT32 slice overlapping FAT header (off = 8 < 28) */
    memset(fat, 0, sizeof(fat));
    put_be32(fat + 0, 0xCAFEBABEu);
    put_be32(fat + 4, 1u);
    put_be32(fat + 8, RW_FPDEC_CPU_TYPE_ARM64);
    put_be32(fat + 16, 8u);
    put_be32(fat + 20, 4096u);
    assert(rw_fpdec_parse_macho_buf(fat, sizeof(fat), &parsed) == RW_FPDEC_ERR_BOUNDS);

    /* 3b. FAT32 mutually overlapping slices */
    memset(fat, 0, sizeof(fat));
    put_be32(fat + 0, 0xCAFEBABEu);
    put_be32(fat + 4, 2u);
    put_be32(fat + 8, RW_FPDEC_CPU_TYPE_ARM64); put_be32(fat + 12, 0u); put_be32(fat + 16, 4096u); put_be32(fat + 20, 4096u);
    put_be32(fat + 28, RW_FPDEC_CPU_TYPE_ARM64); put_be32(fat + 32, 2u); put_be32(fat + 36, 6144u); put_be32(fat + 40, 4096u);
    put_le32(fat + 4096, 0xFEEDFACFu); put_le32(fat + 4100, RW_FPDEC_CPU_TYPE_ARM64); put_le32(fat + 4104, 0u);
    assert(rw_fpdec_parse_macho_buf(fat, sizeof(fat), &parsed) == RW_FPDEC_ERR_BOUNDS);

    /* 3c. FAT32 duplicate (cpu_type, cpu_subtype) arm64 slices */
    memset(fat, 0, sizeof(fat));
    put_be32(fat + 0, 0xCAFEBABEu);
    put_be32(fat + 4, 2u);
    put_be32(fat + 8, RW_FPDEC_CPU_TYPE_ARM64); put_be32(fat + 12, 2u); put_be32(fat + 16, 4096u); put_be32(fat + 20, 4096u);
    put_be32(fat + 28, RW_FPDEC_CPU_TYPE_ARM64); put_be32(fat + 32, 2u); put_be32(fat + 36, 8192u); put_be32(fat + 40, 4096u);
    put_le32(fat + 4096, 0xFEEDFACFu); put_le32(fat + 4100, RW_FPDEC_CPU_TYPE_ARM64); put_le32(fat + 4104, 2u);
    put_le32(fat + 8192, 0xFEEDFACFu); put_le32(fat + 8196, RW_FPDEC_CPU_TYPE_ARM64); put_le32(fat + 8200, 2u);
    assert(rw_fpdec_parse_macho_buf(fat, sizeof(fat), &parsed) == RW_FPDEC_ERR_FORMAT);

    /* 3d. FAT64 overlapping slices */
    memset(fat, 0, sizeof(fat));
    put_be32(fat + 0, 0xCAFEBABFu);
    put_be32(fat + 4, 2u);
    put_be32(fat + 8, RW_FPDEC_CPU_TYPE_ARM64); put_be32(fat + 12, 0u); put_be64(fat + 16, 4096ULL); put_be64(fat + 24, 4096ULL);
    put_be32(fat + 40, RW_FPDEC_CPU_TYPE_ARM64); put_be32(fat + 44, 2u); put_be64(fat + 48, 8000ULL); put_be64(fat + 56, 4096ULL);
    put_le32(fat + 4096, 0xFEEDFACFu); put_le32(fat + 4100, RW_FPDEC_CPU_TYPE_ARM64); put_le32(fat + 4104, 0u);
    assert(rw_fpdec_parse_macho_buf(fat, sizeof(fat), &parsed) == RW_FPDEC_ERR_BOUNDS);

    /* 4. SUPF v3 fail-closed sig_binding when Mach-O lacks LC_CODE_SIGNATURE */
    rw_fpdec_cred_t cred;
    assert(rw_fpdec_parse_cred(k_cred, sizeof(k_cred), &cred) == RW_FPDEC_OK);
    uint8_t *nosig_copy = (uint8_t *)malloc(sizeof(k_enc_nosig));
    assert(nosig_copy != NULL);
    memcpy(nosig_copy, k_enc_nosig, sizeof(k_enc_nosig));
    uint64_t pages = 0ULL;
    assert(rw_fpdec_decrypt_buffer(nosig_copy, sizeof(k_enc_nosig),
        k_sinf, sizeof(k_sinf), k_supf_v3_req_sig, sizeof(k_supf_v3_req_sig),
        &cred, &pages) == RW_FPDEC_ERR_SIG_BINDING);
    free(nosig_copy);

    /* 5. Positive buffer decrypt WITH matching LC_CODE_SIGNATURE + SUPF v3 */
    uint8_t *sig_copy = (uint8_t *)malloc(sizeof(k_enc_sig));
    assert(sig_copy != NULL);
    memcpy(sig_copy, k_enc_sig, sizeof(k_enc_sig));
    assert(rw_fpdec_decrypt_buffer(sig_copy, sizeof(k_enc_sig),
        k_sinf, sizeof(k_sinf), k_supf_v3_sig, sizeof(k_supf_v3_sig),
        &cred, &pages) == RW_FPDEC_OK);
    assert(pages == 2ULL);
    assert(memcmp(sig_copy, k_plain_sig, sizeof(k_plain_sig)) == 0);
    free(sig_copy);

    /* 6. Read-only (0444) file atomic decrypt + mock ldid resign + mode restoration + FIFO non-hang + truncated file */
    char dir[] = "/tmp/rw_fpdec_w15_XXXXXX";
    assert(mkdtemp(dir) != NULL);

    char ro_path[256], fifo_path[256], trunc_path[256], ldid_path[256], ldid_mark[256];
    snprintf(ro_path, sizeof(ro_path), "%s/readonly_app", dir);
    snprintf(fifo_path, sizeof(fifo_path), "%s/trap_fifo", dir);
    snprintf(trunc_path, sizeof(trunc_path), "%s/trunc_bin", dir);
    snprintf(ldid_path, sizeof(ldid_path), "%s/mock_ldid.sh", dir);
    snprintf(ldid_mark, sizeof(ldid_mark), "%s/ldid_ran.txt", dir);

    {
        int lfd = open(ldid_path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
        assert(lfd >= 0);
        char script[512];
        int sn = snprintf(script, sizeof(script),
            "#!/bin/sh\n"
            "tgt=\"\"\n"
            "for a in \"$@\"; do tgt=\"$a\"; done\n"
            "test -w \"$tgt\" || exit 99\n"
            "echo ok > \"%s\"\n"
            "exit 0\n",
            ldid_mark);
        assert(sn > 0 && write(lfd, script, (size_t)sn) == sn);
        close(lfd);
    }

    {
        int mfd = open(ro_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        assert(mfd >= 0 && write(mfd, k_enc_sig, sizeof(k_enc_sig)) == (ssize_t)sizeof(k_enc_sig));
        assert(fchmod(mfd, 0444) == 0);
        close(mfd);
    }
    bool unmatched = false;
    pages = 0ULL;
    assert(rw_fpdec_decrypt_file_atomic(ro_path, k_sinf, sizeof(k_sinf),
        k_supf_v3_sig, sizeof(k_supf_v3_sig), NULL, 0u,
        &cred, 1u, ldid_path, false, &pages, &unmatched) == RW_FPDEC_OK);
    assert(pages == 2ULL && !unmatched);
    assert(access(ldid_mark, F_OK) == 0);
    struct stat rst;
    assert(stat(ro_path, &rst) == 0 && (rst.st_mode & 07777u) == 0444u);
    {
        uint8_t *vbuf = (uint8_t *)malloc(sizeof(k_plain_sig));
        assert(vbuf != NULL);
        int vfd = open(ro_path, O_RDONLY);
        assert(vfd >= 0 && read(vfd, vbuf, sizeof(k_plain_sig)) == (ssize_t)sizeof(k_plain_sig));
        close(vfd);
        assert(memcmp(vbuf, k_plain_sig, sizeof(k_plain_sig)) == 0);
        free(vbuf);
    }

    /* 6a. Wave 43 RW_FPDEC_BACKEND_KERNEL fail-closed when /dev/hakios_fp absent (0 disk mutation) */
    {
        char konly_path[256];
        snprintf(konly_path, sizeof(konly_path), "%s/kernel_only_bin", dir);
        int kfd = open(konly_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        assert(kfd >= 0 && write(kfd, k_enc_sig, sizeof(k_enc_sig)) == (ssize_t)sizeof(k_enc_sig));
        close(kfd);
        bool kreg = true;
        pages = 99ULL;
        rw_fpdec_err_t kerr = rw_fpdec_decrypt_file_atomic_ex(
            konly_path, k_sinf, sizeof(k_sinf),
            k_supf_v3_sig, sizeof(k_supf_v3_sig), NULL, 0u,
            &cred, 1u, NULL, false,
            RW_FPDEC_BACKEND_KERNEL, "/nonexistent/hakios_fp",
            &pages, &unmatched, &kreg);
        assert(kerr == RW_FPDEC_ERR_IO && !kreg && pages == 0ULL);
        uint8_t *chk = (uint8_t *)malloc(sizeof(k_enc_sig));
        assert(chk != NULL);
        int cfd = open(konly_path, O_RDONLY);
        assert(cfd >= 0 && read(cfd, chk, sizeof(k_enc_sig)) == (ssize_t)sizeof(k_enc_sig));
        close(cfd);
        assert(memcmp(chk, k_enc_sig, sizeof(k_enc_sig)) == 0);
        free(chk);
        unlink(konly_path);
    }

    /* FIFO non-hang check (O_NONBLOCK prevents indefinite hang) */
    assert(mkfifo(fifo_path, 0600) == 0);
    rw_fpdec_err_t ferr = rw_fpdec_decrypt_file_atomic(fifo_path, k_sinf, sizeof(k_sinf),
        k_supf_v3_sig, sizeof(k_supf_v3_sig), NULL, 0u,
        &cred, 1u, NULL, true, &pages, &unmatched);
    assert(ferr == RW_FPDEC_ERR_UNSAFE_PATH || ferr == RW_FPDEC_ERR_IO);

    /* Truncated file (< 32 B) check */
    {
        int tfd = open(trunc_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        assert(tfd >= 0 && write(tfd, "\xcf\xfa\xed\xfe", 4) == 4);
        close(tfd);
    }
    rw_fpdec_err_t terr = rw_fpdec_decrypt_file_atomic(trunc_path, k_sinf, sizeof(k_sinf),
        k_supf_v3_sig, sizeof(k_supf_v3_sig), NULL, 0u,
        &cred, 1u, NULL, true, &pages, &unmatched);
    assert(terr == RW_FPDEC_ERR_IO || terr == RW_FPDEC_ERR_FORMAT);

    /* 6b. Wave 16+18 hung ldid timeout + SIGKILL + single-invocation abort (NO 2x timeout) + zero orphan temp files */
    assert(rw_fpdec_spawn_deadline_ms(1000LL, 30000LL) == 31000LL);
    assert(rw_fpdec_spawn_deadline_ms(1000LL, 0LL) == 1000LL);
    assert(rw_fpdec_spawn_deadline_ms(1000LL, -50LL) == 1000LL);
    assert(rw_fpdec_spawn_deadline_ms(INT64_MAX - 10LL, 30000LL) == INT64_MAX);
    assert(rw_fpdec_spawn_deadline_ms(INT64_MAX, 30000LL) == INT64_MAX);
    assert(rw_fpdec_spawn_next_nap_ms(0L) == 1L);
    assert(rw_fpdec_spawn_next_nap_ms(1L) == 5L);
    assert(rw_fpdec_spawn_next_nap_ms(4L) == 5L);
    assert(rw_fpdec_spawn_next_nap_ms(5L) == 20L);
    assert(rw_fpdec_spawn_next_nap_ms(20L) == 20L);
    assert(rw_fpdec_resign_should_abort_on_extract(-1) == true);
    assert(rw_fpdec_resign_should_abort_on_extract(INT_MIN) == true);
    assert(rw_fpdec_resign_should_abort_on_extract(0) == false);
    assert(rw_fpdec_resign_should_abort_on_extract(1) == false);
    assert(rw_fpdec_resign_should_abort_on_extract(99) == false);

    char hung_bin[256], hung_ldid[256], hung_cnt[256];
    snprintf(hung_bin, sizeof(hung_bin), "%s/hung_target", dir);
    snprintf(hung_ldid, sizeof(hung_ldid), "%s/hung_ldid.sh", dir);
    snprintf(hung_cnt, sizeof(hung_cnt), "%s/hung_invocations.log", dir);
    {
        int hfd = open(hung_ldid, O_WRONLY | O_CREAT | O_TRUNC, 0755);
        assert(hfd >= 0);
        char hscr[512];
        int hsn = snprintf(hscr, sizeof(hscr),
            "#!/bin/sh\n"
            "printf x >> \"%s\"\n"
            "exec sleep 30\n",
            hung_cnt);
        assert(hsn > 0 && write(hfd, hscr, (size_t)hsn) == hsn);
        close(hfd);
    }
    {
        int bfd = open(hung_bin, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        assert(bfd >= 0 && write(bfd, k_enc_sig, sizeof(k_enc_sig)) == (ssize_t)sizeof(k_enc_sig));
        close(bfd);
    }
    rw_fpdec_err_t herr = rw_fpdec_decrypt_file_atomic(hung_bin, k_sinf, sizeof(k_sinf),
        k_supf_v3_sig, sizeof(k_supf_v3_sig), NULL, 0u,
        &cred, 1u, hung_ldid, false, &pages, &unmatched);
    assert(herr == RW_FPDEC_ERR_RESIGN);
    {
        /* Wave 18: hung ldid -e must abort fail-closed after exactly 1 invocation (never run ldid -S) */
        struct stat cst;
        assert(stat(hung_cnt, &cst) == 0 && cst.st_size == 1);
        uint8_t *orig_chk = (uint8_t *)malloc(sizeof(k_enc_sig));
        assert(orig_chk != NULL);
        int cfd = open(hung_bin, O_RDONLY);
        assert(cfd >= 0 && read(cfd, orig_chk, sizeof(k_enc_sig)) == (ssize_t)sizeof(k_enc_sig));
        close(cfd);
        assert(memcmp(orig_chk, k_enc_sig, sizeof(k_enc_sig)) == 0);
        free(orig_chk);
        DIR *dd = opendir(dir);
        assert(dd != NULL);
        struct dirent *dde;
        while ((dde = readdir(dd)) != NULL) {
            assert(strstr(dde->d_name, ".fpdec.") == NULL);
            assert(strstr(dde->d_name, ".ent.plist") == NULL);
        }
        closedir(dd);
    }
    unlink(hung_cnt);

    /* 6c. Wave 18 signal-killed ldid -e fails closed after 1 invocation (never strips entitlements via ldid -S) */
    {
        int kfd = open(hung_ldid, O_WRONLY | O_CREAT | O_TRUNC, 0755);
        assert(kfd >= 0);
        char kscr[512];
        int ksn = snprintf(kscr, sizeof(kscr),
            "#!/bin/sh\n"
            "printf x >> \"%s\"\n"
            "kill -9 $$\n",
            hung_cnt);
        assert(ksn > 0 && write(kfd, kscr, (size_t)ksn) == ksn);
        close(kfd);
    }
    rw_fpdec_err_t kerr = rw_fpdec_decrypt_file_atomic(hung_bin, k_sinf, sizeof(k_sinf),
        k_supf_v3_sig, sizeof(k_supf_v3_sig), NULL, 0u,
        &cred, 1u, hung_ldid, false, &pages, &unmatched);
    assert(kerr == RW_FPDEC_ERR_RESIGN);
    {
        struct stat cst;
        assert(stat(hung_cnt, &cst) == 0 && cst.st_size == 1);
    }
    unlink(hung_cnt); unlink(hung_bin); unlink(hung_ldid);

    /* 7. CodeDirectory identifier extraction, validation & XML/bplist00/basename fallback matrix */
    assert(rw_fpdec_ident_is_valid("com.tencent.xin") == true);
    assert(rw_fpdec_ident_is_valid("com.tencent.xin.WidgetExtension") == true);
    assert(rw_fpdec_ident_is_valid(NULL) == false);
    assert(rw_fpdec_ident_is_valid("") == false);
    assert(rw_fpdec_ident_is_valid(".") == false);
    assert(rw_fpdec_ident_is_valid("..") == false);
    assert(rw_fpdec_ident_is_valid("-leading-dash") == false);
    assert(rw_fpdec_ident_is_valid(" leadspace") == false);
    assert(rw_fpdec_ident_is_valid("trailspace ") == false);
    assert(rw_fpdec_ident_is_valid("bad/slash") == false);
    assert(rw_fpdec_ident_is_valid("bad\\backslash") == false);
    assert(rw_fpdec_ident_is_valid("bad\nnewline") == false);
    assert(rw_fpdec_ident_is_valid("bad\x7f" "del") == false);
    assert(rw_fpdec_ident_is_valid("WeChat.fpdec.889.1.tmp") == false);
    assert(rw_fpdec_ident_is_valid("App.fpdec.42.9.tmp") == false);
    {
        char max255[256];
        memset(max255, 'a', 255);
        max255[255] = '\0';
        assert(rw_fpdec_ident_is_valid(max255) == true);
        char over256[257];
        memset(over256, 'a', 256);
        over256[256] = '\0';
        assert(rw_fpdec_ident_is_valid(over256) == false);
    }

    char id_buf[RW_FPDEC_MAX_IDENT_BYTES];
    assert(rw_fpdec_extract_cd_ident_buf(NULL, 100u, id_buf, sizeof(id_buf)) == RW_FPDEC_ERR_INVALID_ARG);
    assert(rw_fpdec_extract_cd_ident_buf(k_thin_cd, sizeof(k_thin_cd), NULL, sizeof(id_buf)) == RW_FPDEC_ERR_INVALID_ARG);
    assert(rw_fpdec_extract_cd_ident_buf(k_thin_cd, sizeof(k_thin_cd), id_buf, 1u) == RW_FPDEC_ERR_INVALID_ARG);
    assert(rw_fpdec_extract_cd_ident_buf(k_thin_cd, sizeof(k_thin_cd), id_buf, sizeof(id_buf)) == RW_FPDEC_OK);
    assert(strcmp(id_buf, "com.tencent.xin") == 0);
    assert(rw_fpdec_extract_cd_ident_buf(k_thin_cd, sizeof(k_thin_cd), id_buf, 8u) == RW_FPDEC_ERR_BOUNDS);
    assert(rw_fpdec_extract_cd_ident_buf(k_thin_alt, sizeof(k_thin_alt), id_buf, sizeof(id_buf)) == RW_FPDEC_OK);
    assert(strcmp(id_buf, "com.alt.slot") == 0);
    assert(rw_fpdec_extract_cd_ident_buf(k_fat32_cd, sizeof(k_fat32_cd), id_buf, sizeof(id_buf)) == RW_FPDEC_OK);
    assert(strcmp(id_buf, "com.fat32.arm64e") == 0);
    assert(rw_fpdec_extract_cd_ident_buf(k_fat64_cd, sizeof(k_fat64_cd), id_buf, sizeof(id_buf)) == RW_FPDEC_OK);
    assert(strcmp(id_buf, "com.fat64.arm64e") == 0);
    assert(rw_fpdec_extract_cd_ident_buf(k_thin_polluted, sizeof(k_thin_polluted), id_buf, sizeof(id_buf)) == RW_FPDEC_ERR_FORMAT);
    assert(rw_fpdec_extract_cd_ident_buf(k_thin_badchar, sizeof(k_thin_badchar), id_buf, sizeof(id_buf)) == RW_FPDEC_ERR_FORMAT);
    assert(rw_fpdec_extract_cd_ident_buf(k_enc_nosig, sizeof(k_enc_nosig), id_buf, sizeof(id_buf)) == RW_FPDEC_ERR_FORMAT);
    /* Corrupt SuperBlob / CodeDirectory header edge cases */
    {
        uint8_t *corrupt = (uint8_t *)malloc(sizeof(k_thin_cd));
        assert(corrupt != NULL);
        /* Bad SuperBlob magic */
        memcpy(corrupt, k_thin_cd, sizeof(k_thin_cd));
        put_be32(corrupt + 8192u, 0xDEADBEEFu);
        assert(rw_fpdec_extract_cd_ident_buf(corrupt, sizeof(k_thin_cd), id_buf, sizeof(id_buf)) == RW_FPDEC_ERR_FORMAT);
        /* Excessive blob count (> 64) */
        memcpy(corrupt, k_thin_cd, sizeof(k_thin_cd));
        put_be32(corrupt + 8192u + 8u, 99u);
        assert(rw_fpdec_extract_cd_ident_buf(corrupt, sizeof(k_thin_cd), id_buf, sizeof(id_buf)) == RW_FPDEC_ERR_FORMAT);
        /* Bad CodeDirectory magic */
        memcpy(corrupt, k_thin_cd, sizeof(k_thin_cd));
        put_be32(corrupt + 8192u + 20u, 0xFADE0C99u);
        assert(rw_fpdec_extract_cd_ident_buf(corrupt, sizeof(k_thin_cd), id_buf, sizeof(id_buf)) == RW_FPDEC_ERR_FORMAT);
        /* OOB identOffset >= cd_len */
        memcpy(corrupt, k_thin_cd, sizeof(k_thin_cd));
        put_be32(corrupt + 8192u + 20u + 20u, 9999u);
        assert(rw_fpdec_extract_cd_ident_buf(corrupt, sizeof(k_thin_cd), id_buf, sizeof(id_buf)) == RW_FPDEC_ERR_FORMAT);
        /* Unterminated identifier (overwrite NUL and trailing hash bytes with non-zero) */
        memcpy(corrupt, k_thin_cd, sizeof(k_thin_cd));
        memset(corrupt + 8192u + 20u + 44u, 'Z', sizeof(k_thin_cd) - (8192u + 20u + 44u));
        assert(rw_fpdec_extract_cd_ident_buf(corrupt, sizeof(k_thin_cd), id_buf, sizeof(id_buf)) == RW_FPDEC_ERR_FORMAT);
        free(corrupt);
    }

    /* XML & bplist00 Info.plist extraction + malformed bplist00 boundary guards */
    {
        const char *xml_ok =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<plist version=\"1.0\"><dict>\n"
            "  <key>CFBundleIdentifier</key>\n"
            "  <string>com.tencent.xin</string>\n"
            "</dict></plist>\n";
        assert(rw_fpdec_extract_plist_bundle_id((const uint8_t *)xml_ok, strlen(xml_ok), id_buf, sizeof(id_buf)) == RW_FPDEC_OK);
        assert(strcmp(id_buf, "com.tencent.xin") == 0);
        assert(rw_fpdec_extract_plist_bundle_id(k_bplist_valid, sizeof(k_bplist_valid), id_buf, sizeof(id_buf)) == RW_FPDEC_OK);
        assert(strcmp(id_buf, "com.tencent.xin.NotificationService") == 0);
        /* Truncated & mutated bplist00 must fail safely without UB/OOB */
        assert(rw_fpdec_extract_plist_bundle_id(k_bplist_valid, 20u, id_buf, sizeof(id_buf)) == RW_FPDEC_ERR_FORMAT);
        uint8_t bad_bp[64];
        memset(bad_bp, 0xFF, sizeof(bad_bp));
        memcpy(bad_bp, "bplist00", 8u);
        assert(rw_fpdec_extract_plist_bundle_id(bad_bp, sizeof(bad_bp), id_buf, sizeof(id_buf)) == RW_FPDEC_ERR_FORMAT);
    }

    /* Full resolve priority chain: CD > XML/bplist Info.plist > original basename */
    {
        char rdir[256], bin_p[300], pl_p[300];
        snprintf(rdir, sizeof(rdir), "%s/res_test", dir);
        assert(mkdir(rdir, 0700) == 0);
        snprintf(bin_p, sizeof(bin_p), "%s/WeChat", rdir);
        snprintf(pl_p, sizeof(pl_p), "%s/Info.plist", rdir);

        /* Priority 1: Signed Mach-O CD wins over Info.plist */
        {
            int fd = open(bin_p, O_WRONLY | O_CREAT | O_TRUNC, 0755);
            assert(fd >= 0 && write(fd, k_thin_cd, sizeof(k_thin_cd)) == (ssize_t)sizeof(k_thin_cd));
            close(fd);
            const char *other_xml = "<plist><dict><key>CFBundleIdentifier</key><string>com.other.plist</string></dict></plist>";
            int pfd = open(pl_p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            assert(pfd >= 0 && write(pfd, other_xml, strlen(other_xml)) == (ssize_t)strlen(other_xml));
            close(pfd);
        }
        assert(rw_fpdec_resolve_resign_ident(bin_p, id_buf, sizeof(id_buf)) == RW_FPDEC_OK);
        assert(strcmp(id_buf, "com.tencent.xin") == 0);

        /* Priority 2: Polluted CD falls back to bplist00 Info.plist */
        {
            int fd = open(bin_p, O_WRONLY | O_CREAT | O_TRUNC, 0755);
            assert(fd >= 0 && write(fd, k_thin_polluted, sizeof(k_thin_polluted)) == (ssize_t)sizeof(k_thin_polluted));
            close(fd);
            int pfd = open(pl_p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            assert(pfd >= 0 && write(pfd, k_bplist_valid, sizeof(k_bplist_valid)) == (ssize_t)sizeof(k_bplist_valid));
            close(pfd);
        }
        assert(rw_fpdec_resolve_resign_ident(bin_p, id_buf, sizeof(id_buf)) == RW_FPDEC_OK);
        assert(strcmp(id_buf, "com.tencent.xin.NotificationService") == 0);

        /* Priority 3: Polluted CD + no Info.plist falls back to original basename (NEVER *.fpdec.*.tmp) */
        unlink(pl_p);
        assert(rw_fpdec_resolve_resign_ident(bin_p, id_buf, sizeof(id_buf)) == RW_FPDEC_OK);
        assert(strcmp(id_buf, "WeChat") == 0);
        unlink(bin_p);
        rmdir(rdir);
    }

    unlink(ro_path); unlink(fifo_path); unlink(trunc_path); unlink(ldid_path); unlink(ldid_mark);
    rmdir(dir);

    puts("WAVE15_FPDEC_ASAN_PASS");
    return 0;
}
"""
    )
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "t_fpdec_w15.c"
        exe = Path(td) / "t_fpdec_w15"
        src.write_text(c_code, encoding="utf-8")
        flags = [
            "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-DRW_FPDEC_LIBRARY_ONLY", "-DRW_FPDEC_FORCE_PORTABLE_CRYPTO",
            "-DRW_FPDEC_SPAWN_TIMEOUT_MS=250LL",
            f"-I{REPO / 'userland'}",
        ]
        if os.name != "nt":
            flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
        subprocess.run([cc, *flags, str(src), str(FPDEC_C), "-o", str(exe)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True)
        assert r.returncode == 0, f"t_fpdec_w15 ({cc}) failed:\n{r.stdout}\n{r.stderr}"
        assert "WAVE15_FPDEC_ASAN_PASS" in r.stdout

        # Also compile real CLI binary under ASan+UBSan and verify uppercase .CRED + Manifest.plist cross-<key> guard
        cli_exe = Path(td) / "redwood_fpdec_cli"
        cli_flags = [
            "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-DRW_FPDEC_FORCE_PORTABLE_CRYPTO", f"-I{REPO / 'userland'}",
        ]
        if os.name != "nt":
            cli_flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
        subprocess.run([cc, *cli_flags, str(FPDEC_C), "-o", str(cli_exe)], check=True)

        cred_dir = Path(td) / "creds"
        cred_dir.mkdir(mode=0o700)
        (cred_dir / "11223344_55667788.CRED").write_bytes(bytes(range(0x41, 0x51)))
        apps_root = Path(td) / "apps"
        app_bundle = apps_root / "UUID-1" / "Demo.app"
        sc_info = app_bundle / "SC_Info"
        sc_info.mkdir(parents=True)
        (sc_info / "Manifest.plist").write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<plist version="1.0"><dict>\n'
            '<key>SinfPaths</key><string>not-an-array</string>\n'
            '<key>UnrelatedPaths</key><array><string>SC_Info/Bogus.sinf</string></array>\n'
            '</dict></plist>\n',
            encoding="utf-8",
        )
        r_cli = subprocess.run(
            [str(cli_exe), "--scan-installed", "--apps-root", str(apps_root), "--cred-dir", str(cred_dir), "--dry-run", "--json"],
            capture_output=True, text=True, check=True,
        )
        assert '"creds_loaded":1' in r_cli.stdout and '"bundles_scanned":1' in r_cli.stdout
        assert '"binaries_inspected":0' in r_cli.stdout and '"errors":0' in r_cli.stdout

        # Wave 18: symlink directory rejection via opendir_nofollow_cloexec & cmd_import O_NOFOLLOW|O_DIRECTORY
        outside_dir = Path(td) / "outside_escape"
        outside_dir.mkdir(mode=0o700)
        (outside_dir / "Evil.sinf").write_bytes(b"X" * 32)
        sym_app = apps_root / "UUID-2" / "SymEscape.app"
        sym_app.mkdir(parents=True)
        (sym_app / "SC_Info").symlink_to(outside_dir)
        sym_cred_dir = Path(td) / "sym_creds"
        sym_cred_dir.symlink_to(cred_dir)
        r_sym = subprocess.run(
            [str(cli_exe), "--scan-installed", "--apps-root", str(apps_root), "--cred-dir", str(sym_cred_dir), "--dry-run", "--json"],
            capture_output=True, text=True, check=True,
        )
        assert '"creds_loaded":0' in r_sym.stdout and '"errors":0' in r_sym.stdout
        src_cred = Path(td) / "in.cred"
        src_cred.write_bytes(bytes(range(0x41, 0x51)))
        r_imp_sym = subprocess.run(
            [str(cli_exe), "--import", str(src_cred), "--dir", str(sym_cred_dir), "--json"],
            capture_output=True, text=True,
        )
        assert r_imp_sym.returncode != 0 and '"unsafe_cred_dir"' in r_imp_sym.stdout

        # Wave 42 Route 2: On-disk CodeDirectory TeamIdentifier stamping + Page-0 SHA-256 recomputation
        page_sz = 4096
        body = bytearray(page_sz * 2)
        ident_b = b"com.tencent.xin\x00"
        ent_xml = b"<plist><dict><key>com.apple.developer.team-identifier</key><string>88L2Q4487U</string></dict></plist>"
        ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(ent_xml)) + ent_xml
        # Mach-O 64 header (32B) + LC_SEGMENT_64 __LINKEDIT (72B) + LC_CODE_SIGNATURE (16B) = 120B
        sig_off = len(body)
        # Build ldid-style v=0x20400 CodeDirectory (88B header + ident + 1 special slot + 2 code slots)
        cd_hdr_len = 88
        ident_off = cd_hdr_len
        n_spec = 1
        n_code = 2
        hash_off = ident_off + len(ident_b) + n_spec * 32
        cd_len = hash_off + n_code * 32
        sb_hdr_len = 12 + 2 * 8
        sb_len = sb_hdr_len + cd_len + len(ent_blob)
        struct.pack_into("<IIIIIIII", body, 0, 0xFEEDFACF, 0x0100000C, 2, 2, 2, 72 + 16, 0, 0)
        struct.pack_into("<II16sQQQQIIII", body, 32,
            0x19, 72, b"__LINKEDIT".ljust(16, b"\x00"),
            0x100008000, 0x4000, page_sz, page_sz + sb_len, 1, 1, 0, 0)
        struct.pack_into("<IIII", body, 32 + 72, 0x1D, 16, sig_off, sb_len)
        body[page_sz:page_sz + 8] = b"CODEPAGE"
        p0_hash = hashlib.sha256(bytes(body[0:page_sz])).digest()
        p1_hash = hashlib.sha256(bytes(body[page_sz:page_sz * 2])).digest()
        spec_hash = hashlib.sha256(ent_blob).digest()
        cd_hdr = struct.pack(">IIIIIIIIIBBBBIIIIQQQQ",
            0xFADE0C02, cd_len, 0x20400, 0, hash_off, ident_off, n_spec, n_code,
            sig_off, 32, 2, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0)
        assert len(cd_hdr) == 88
        cd_blob = cd_hdr + ident_b + spec_hash + p0_hash + p1_hash
        assert len(cd_blob) == cd_len
        sb_blob = (
            struct.pack(">III", 0xFADE0CC0, sb_len, 2)
            + struct.pack(">II", 0, sb_hdr_len)
            + struct.pack(">II", 5, sb_hdr_len + cd_len)
            + cd_blob + ent_blob
        )
        stamp_macho = Path(td) / "WeChat_synth"
        stamp_macho.write_bytes(bytes(body) + sb_blob)

        # Negative guard: invalid teamid rejected without mutating file
        r_bad_tid = subprocess.run([str(cli_exe), "--stamp-teamid", "BAD-TEAM!", str(stamp_macho)], capture_output=True, text=True)
        assert r_bad_tid.returncode != 0
        assert stamp_macho.read_bytes() == bytes(body) + sb_blob

        # Positive: stamp 88L2Q4487U & cryptographically verify every field + Page-0 SHA-256
        r_tid = subprocess.run([str(cli_exe), "--stamp-teamid", "88L2Q4487U", str(stamp_macho)], capture_output=True, text=True, check=True)
        assert "stamped teamid=88L2Q4487U" in r_tid.stdout
        stamped = stamp_macho.read_bytes()
        add = len(b"88L2Q4487U\x00")
        assert len(stamped) == len(body) + sb_len + add
        got_cs_sz = struct.unpack_from("<I", stamped, 32 + 72 + 12)[0]
        got_le_fsz = struct.unpack_from("<Q", stamped, 32 + 48)[0]
        assert got_cs_sz == sb_len + add and got_le_fsz == page_sz + sb_len + add
        got_sb_magic, got_sb_len, got_sb_cnt = struct.unpack_from(">III", stamped, sig_off)
        assert got_sb_magic == 0xFADE0CC0 and got_sb_len == sb_len + add and got_sb_cnt == 2
        got_cd_off = struct.unpack_from(">I", stamped, sig_off + 12 + 4)[0]
        got_ent_off = struct.unpack_from(">I", stamped, sig_off + 12 + 8 + 4)[0]
        assert stamped[sig_off + got_ent_off : sig_off + got_ent_off + len(ent_blob)] == ent_blob
        cd_base = sig_off + got_cd_off
        got_hash_off, got_ident_off = struct.unpack_from(">II", stamped, cd_base + 16)
        got_team_off = struct.unpack_from(">I", stamped, cd_base + 48)[0]
        assert stamped[cd_base + got_ident_off : cd_base + got_ident_off + len(ident_b)] == ident_b
        assert stamped[cd_base + got_team_off : cd_base + got_team_off + add] == b"88L2Q4487U\x00"
        assert stamped[cd_base + got_hash_off - 32 : cd_base + got_hash_off] == spec_hash
        assert stamped[cd_base + got_hash_off : cd_base + got_hash_off + 32] == hashlib.sha256(stamped[0:page_sz]).digest()
        assert stamped[cd_base + got_hash_off + 32 : cd_base + got_hash_off + 64] == p1_hash

        # Idempotency: second stamp leaves bytes identical
        subprocess.run([str(cli_exe), "--stamp-teamid", "88L2Q4487U", str(stamp_macho)], capture_output=True, text=True, check=True)
        assert stamp_macho.read_bytes() == stamped

        # Wave 43: --kernel-status and --kernel-register fail closed cleanly when /dev/hakios_fp is absent (0 disk writes)
        r_kst = subprocess.run([str(cli_exe), "--kernel-status", "--json"], capture_output=True, text=True)
        assert r_kst.returncode != 0 and "kernel_dev_unavailable" in r_kst.stdout

        kreg_app = Path(td) / "KernelRegTest.app"
        (kreg_app / "SC_Info").mkdir(parents=True)
        kreg_bin = kreg_app / "KernelRegTest"
        # Reuse valid encrypted binary + sinf/supf via library-level RW_FPDEC_BACKEND_KERNEL check below
        kreg_bin.write_bytes(bytes(body) + sb_blob)
        orig_kreg = kreg_bin.read_bytes()
        r_kfl = subprocess.run([str(cli_exe), "--kernel-flush", "--json"], capture_output=True, text=True)
        assert r_kfl.returncode != 0 and "kernel_dev_unavailable" in r_kfl.stdout
        assert kreg_bin.read_bytes() == orig_kreg

        # Wave 43: Compile-time UAPI layout parity check between redwood_fpdec.c and HakiosFairPlayCore.h
        core_h = REPO / "patches/xnu-12377/added/bsd/dev/HakiosFairPlayCore.h"
        if core_h.is_file():
            abi_c = Path(td) / "t_uapi_abi.c"
            abi_exe = Path(td) / "t_uapi_abi"
            abi_c.write_text(
                "#define HAKIOS_FP_USERSPACE 1\n"
                "#include <assert.h>\n"
                "#include <stddef.h>\n"
                "#include <stdint.h>\n"
                "#include <stdio.h>\n"
                '#include "HakiosFairPlayCore.h"\n'
                "int main(void) {\n"
                "  assert(sizeof(struct hakios_fp_reg_req) == 96u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, dev) == 12u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, ino) == 16u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, file_size) == 24u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, slice_offset) == 32u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, cpu_type) == 40u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, cpu_subtype) == 44u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, cryptoff) == 48u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, cryptsize) == 52u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, page_count) == 56u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, work16) == 64u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, records_user_addr) == 80u);\n"
                "  assert(offsetof(struct hakios_fp_reg_req, records_bytes) == 88u);\n"
                "  assert(sizeof(struct hakios_fp_unreg_req) == 32u);\n"
                "  assert(sizeof(struct hakios_fp_stats) == 80u);\n"
                '  puts("UAPI_ABI_OK");\n'
                "  return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.run([cc, "-O2", "-Wall", "-Wextra", "-Werror", f"-I{core_h.parent}", str(abi_c), "-o", str(abi_exe)], check=True)
            r_abi = subprocess.run([str(abi_exe)], capture_output=True, text=True, check=True)
            assert "UAPI_ABI_OK" in r_abi.stdout
    print(f"  PASS: ASan+strict-UBSan ({Path(cc).name}) malformed Mach-O/FAT, sig-binding, 0444 resign, FIFO, single-shot hung/killed ldid, symlink-dir, TeamID stamping & Wave 43 UAPI/kernel-register verified")


def gate3_tsan_concurrent_atomic_decrypt(cc: str, vec_c: str) -> None:
    if os.name == "nt":
        return
    print(f"[3/4] TSan ({Path(cc).name}) 8-thread same-PID concurrent atomic decrypt stress gate...")
    c_code = (
        "#define _POSIX_C_SOURCE 200809L\n"
        "#define _DEFAULT_SOURCE 1\n"
        "#include <assert.h>\n"
        "#include <fcntl.h>\n"
        "#include <pthread.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <sys/stat.h>\n"
        "#include <unistd.h>\n"
        '#include "redwood_fpdec.h"\n\n'
        + vec_c
        + r"""
static char g_tsan_dir[256];
static rw_fpdec_cred_t g_cred;

static void *tsan_worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    char path[320];
    snprintf(path, sizeof(path), "%s/bin_%d", g_tsan_dir, tid);
    uint8_t *buf = (uint8_t *)malloc(sizeof(k_enc_sig));
    assert(buf != NULL);
    for (int round = 0; round < 20; round++) {
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
        assert(fd >= 0 && write(fd, k_enc_sig, sizeof(k_enc_sig)) == (ssize_t)sizeof(k_enc_sig));
        close(fd);

        uint64_t pages = 0ULL;
        bool unmatched = false;
        assert(rw_fpdec_decrypt_file_atomic(path, k_sinf, sizeof(k_sinf),
            k_supf_v3_sig, sizeof(k_supf_v3_sig), NULL, 0u,
            &g_cred, 1u, NULL, false, &pages, &unmatched) == RW_FPDEC_OK);
        assert(pages == 2ULL && !unmatched);

        int rfd = open(path, O_RDONLY);
        assert(rfd >= 0 && read(rfd, buf, sizeof(k_plain_sig)) == (ssize_t)sizeof(k_plain_sig));
        close(rfd);
        assert(memcmp(buf, k_plain_sig, sizeof(k_plain_sig)) == 0);

        memcpy(buf, k_enc_sig, sizeof(k_enc_sig));
        pages = 0ULL;
        assert(rw_fpdec_decrypt_buffer(buf, sizeof(k_enc_sig), k_sinf, sizeof(k_sinf),
            k_supf_v3_sig, sizeof(k_supf_v3_sig), &g_cred, &pages) == RW_FPDEC_OK);
        assert(pages == 2ULL && memcmp(buf, k_plain_sig, sizeof(k_plain_sig)) == 0);

        char id[RW_FPDEC_MAX_IDENT_BYTES];
        assert(rw_fpdec_extract_cd_ident_buf(k_thin_cd, sizeof(k_thin_cd), id, sizeof(id)) == RW_FPDEC_OK);
        assert(strcmp(id, "com.tencent.xin") == 0);
        assert(rw_fpdec_extract_cd_ident_buf(k_fat32_cd, sizeof(k_fat32_cd), id, sizeof(id)) == RW_FPDEC_OK);
        assert(strcmp(id, "com.fat32.arm64e") == 0);
        assert(rw_fpdec_extract_cd_ident_buf(k_fat64_cd, sizeof(k_fat64_cd), id, sizeof(id)) == RW_FPDEC_OK);
        assert(strcmp(id, "com.fat64.arm64e") == 0);
        assert(rw_fpdec_extract_plist_bundle_id(k_bplist_valid, sizeof(k_bplist_valid), id, sizeof(id)) == RW_FPDEC_OK);
        assert(strcmp(id, "com.tencent.xin.NotificationService") == 0);
    }
    free(buf);
    unlink(path);
    return NULL;
}

int main(void) {
    (void)k_enc_nosig;
    (void)k_supf_v3_req_sig;
    (void)k_thin_polluted;
    (void)k_thin_badchar;
    (void)k_thin_alt;
    assert(rw_fpdec_parse_cred(k_cred, sizeof(k_cred), &g_cred) == RW_FPDEC_OK);
    strcpy(g_tsan_dir, "/tmp/rw_fpdec_tsan_XXXXXX");
    assert(mkdtemp(g_tsan_dir) != NULL);

    pthread_t th[8];
    for (int i = 0; i < 8; i++) {
        assert(pthread_create(&th[i], NULL, tsan_worker, (void *)(intptr_t)i) == 0);
    }
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    rmdir(g_tsan_dir);
    puts("WAVE15_FPDEC_TSAN_PASS");
    return 0;
}
"""
    )
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "t_fpdec_tsan.c"
        exe = Path(td) / "t_fpdec_tsan"
        src.write_text(c_code, encoding="utf-8")
        flags = [
            "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-DRW_FPDEC_LIBRARY_ONLY", "-DRW_FPDEC_FORCE_PORTABLE_CRYPTO",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            f"-I{REPO / 'userland'}",
        ]
        subprocess.run([cc, *flags, str(src), str(FPDEC_C), "-o", str(exe)], check=True)
        tsan_cmd = ["setarch", platform.machine(), "-R", str(exe)] if shutil.which("setarch") else [str(exe)]
        r = subprocess.run(tsan_cmd, capture_output=True, text=True)
        assert r.returncode == 0, f"t_fpdec_tsan ({cc}) failed ({r.returncode}):\n{r.stdout}\n{r.stderr}"
        assert "WAVE15_FPDEC_TSAN_PASS" in r.stdout
    print(f"  PASS: TSan ({Path(cc).name}) 8-thread concurrent atomic decrypt verified (0 collisions, 0 races)")


def gate4_optional_arm64e_cross_verify() -> None:
    xnu_clang = Path("/root/hakios-nx789j/host-bin/xnu-clang")
    ios_sdk = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    codesign = Path("/root/hakios-nx789j/host-bin/codesign")
    otool = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/otool")
    if not (xnu_clang.exists() and ios_sdk.is_dir() and codesign.exists() and otool.exists()):
        print("[4/4] Skipping arm64e cross-build gate (iOS SDK/xnu-clang not present on this host)")
        return
    print("[4/4] Cross-compiling arm64e PAC00 redwood_fpdec & auditing otool -L / codesign...")
    with tempfile.TemporaryDirectory() as td:
        out_bin = Path(td) / "redwood_fpdec"
        env = dict(os.environ, PATH=f"/root/hakios-nx789j/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:{os.environ.get('PATH', '')}")
        subprocess.run([
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(ios_sdk),
            "-miphoneos-version-min=26.0", "-Os",
            "-Wall", "-Wextra", "-Werror",
            f"-I{REPO / 'userland'}",
            str(FPDEC_C), "-o", str(out_bin),
        ], env=env, check=True)
        subprocess.run([str(codesign), "-f", "-s", "-", str(out_bin)], env=env, check=True)
        subprocess.run([str(codesign), "-v", str(out_bin)], env=env, check=True)
        f_out = subprocess.check_output(["file", str(out_bin)], text=True)
        assert "arm64e (caps: PAC00)" in f_out, f"Unexpected file output: {f_out}"
        ot_out = subprocess.check_output([str(otool), "-L", str(out_bin)], text=True)
        assert "PrivateFrameworks" not in ot_out, f"Forbidden PrivateFrameworks in otool -L:\n{ot_out}"
        st_out = subprocess.check_output(["strings", str(out_bin)], text=True)
        assert "annibale" not in st_out.lower()
        print(f"  PASS: arm64e PAC00 redwood_fpdec verified ({out_bin.stat().st_size} B, 0 PrivateFrameworks)")


def main() -> int:
    gate1_static_and_lf()
    vec_c = build_embedded_vectors()
    for cc in pick_ccs():
        gate2_asan_ubsan_boundaries(cc, vec_c)
        gate3_tsan_concurrent_atomic_decrypt(cc, vec_c)
    gate4_optional_arm64e_cross_verify()
    print("TEST_FPDEC_HARDENING_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
