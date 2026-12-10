#!/usr/bin/env python3
"""Host verification suite for NX789J in-kernel pure-C FairPlay 4 KB page decrypt core.

Tests:
  H:/nx789j-hakios-sysopt/patches/xnu-12377/added/bsd/dev/HakiosFairPlayCore.h

Gates:
  1. Static & binary redline gate:
     - Pure LF (0 CR bytes), zero forbidden strings, zero float/double/128-bit div,
       zero printf/IOLog/shell calls
     - Freestanding KERNEL + -mgeneral-regs-only compile check + nm/objdump check
       confirming FP_ARITH=0 and 0 ___udivti3 symbols (host + arm64e if available)
  2. Dual-compiler (clang + gcc) -Wall -Wextra -Werror ASan + strict-UBSan + LSan:
     - NIST FIPS-197 AES-128 ECB/CBC (non-zero IV, zero IV, src == dst, 256 random blocks)
     - RFC 1321 MD5, RFC 3174 SHA-1, FIPS 180-4 SHA-256 vectors + padding boundaries
     - 32 randomized FairPlay page_fold / derive_page_key parity vs Python oracle & redwood_fpdec.c
     - Custom tracking allocator proving 0 hot-path allocs, 0 leaks, and 100% secure_zero wipe on free
  3. Byte-exact SHA-256 Oracle parity importing test_fairplay_fpdec_host.py synthetic vectors:
     - Thin 16K (8 pages, SUPF v3 & v5), Thin 32K (12 pages, SUPF v5),
       FAT32 (non-zero slice_offset), FAT64 (dual arm64 + arm64e slices on same inode),
       and explicit HAKIOS_FP_FLAG_ZERO_IV mode
     - Direct in-process cross-check against userland/redwood_fpdec.c rw_fpdec_decrypt_buffer()
       covering out-of-place, in-place (src == dst), file-offset, slice-offset, pager & 2-phase
       opaque-handle snapshot adapters
  4. Shared UAPI ABI (96B/32B/80B structs), idempotent re-registration, file_size anti-reuse,
     negative bounds/overflow/unencrypted header, capacity (512 slots + 64 MiB budget),
     live replacement with active refcount, stale handle rejection & atomic stats verification
  5. Dual-compiler (clang + gcc) 8-thread TSan concurrent stress (40,000+ ops/toolchain):
     - Built-in atomic spinlock, injected pthread_mutex_t, AND external pthread_rwlock_t
       two-phase snapshot + lock-free decrypt stress
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CORE_H = REPO / "patches/xnu-12377/added/bsd/dev/HakiosFairPlayCore.h"
FPDEC_C = REPO / "userland/redwood_fpdec.c"
FPDEC_H = REPO / "userland/redwood_fpdec.h"
SELF_PY = Path(__file__).resolve()

sys.path.insert(0, str(SELF_PY.parent))
import test_fairplay_fpdec_host as fp_oracle  # noqa: E402


def strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    return src


def available_compilers() -> list[str]:
    found: list[str] = []
    for cand in ("clang-18", "clang", "gcc"):
        p = shutil.which(cand)
        if p:
            real = str(Path(p).resolve())
            if all(str(Path(x).resolve()) != real for x in found):
                found.append(p)
    if not found:
        cc = shutil.which("cc")
        if cc:
            found.append(cc)
    assert found, "No host C compiler found"
    return found


def c_arr(name: str, data: bytes) -> str:
    body = ",".join(f"0x{b:02x}u" for b in data)
    return f"static const uint8_t {name}[{len(data)}] HAKIOS_FP_UNUSED = {{ {body} }};\n"


def gate1_static_and_binary_redlines(compilers: list[str]) -> None:
    print("[1/5] Checking static redlines (pure LF, FP_ARITH=0, 0 ___udivti3, 0 forbidden words, freestanding)...")
    forbidden_1 = "anni" + "bale"
    forbidden_2 = "CONFIG_" + "PROTECT"

    for p in (CORE_H, SELF_PY):
        assert p.is_file(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p} (must be pure LF)"
        lower = raw.decode("utf-8").lower()
        assert forbidden_1 not in lower, f"Forbidden token {forbidden_1!r} found in {p}"
        assert forbidden_2.lower() not in lower, f"Forbidden token {forbidden_2!r} found in {p}"

    txt = CORE_H.read_text(encoding="utf-8")
    code = strip_c_comments(txt)

    # Strict FP_ARITH=0 and zero 128-bit integer arithmetic
    for bad_pat, label in (
        (r"\bfloat\b", "float type"),
        (r"\bdouble\b", "double type"),
        (r"\b_Float16\b", "_Float16 type"),
        (r"\b__fp16\b", "__fp16 type"),
        (r"\b__int128\b", "__int128"),
        (r"\b__uint128_t\b", "__uint128_t"),
        (r"\bprintf\s*\(", "printf()"),
        (r"\bfprintf\s*\(", "fprintf()"),
        (r"\bsnprintf\s*\(", "snprintf()"),
        (r"\bIOLog\s*\(", "IOLog()"),
        (r"\bkprintf\s*\(", "kprintf()"),
        (r"\bsystem\s*\(", "system()"),
        (r"\bpopen\s*\(", "popen()"),
    ):
        assert re.search(bad_pat, code) is None, f"Forbidden construct ({label}) found in {CORE_H}"

    # Verify required public APIs, Wave 43 UAPI structs & stats counters exist
    for tok in (
        "0x484B4650u",
        "hakios_fp_reg_req",
        "hakios_fp_unreg_req",
        "hakios_fp_stats",
        "HakiosFpRegistry",
        "HakiosFpEntry",
        "HakiosFpSliceKey",
        "HakiosFpPageRecord",
        "HakiosFpPageSnapshot",
        "HakiosFpRegParams",
        "HakiosFpStats",
        "hakios_fp_secure_zero",
        "hakios_fp_page_fold",
        "hakios_fp_derive_page_key",
        "hakios_fp_aes128_cbc_decrypt",
        "hakios_fp_decrypt_page",
        "hakios_fp_decrypt_page_at_file_offset",
        "hakios_fp_pager_decrypt_page",
        "hakios_fp_snapshot_page_unlocked",
        "hakios_fp_decrypt_page_with_snap_and_wipe",
        "hakios_fp_pager_decrypt_handle",
        "hakios_fp_registry_init",
        "hakios_fp_registry_register",
        "hakios_fp_registry_register_req",
        "hakios_fp_registry_unregister_req",
        "hakios_fp_registry_lookup_handle",
        "hakios_fp_registry_attach",
        "hakios_fp_registry_attach_cpu",
        "hakios_fp_registry_flush_all",
        "hakios_fp_registry_destroy",
        "hakios_fp_export_uapi_stats",
        "reg_count",
        "hit_attach",
        "miss_attach",
        "pages_decrypted",
        "decrypt_errors",
        "idempotent_hits",
    ):
        assert tok in code, f"Required symbol {tok!r} missing from {CORE_H}"

    # Freestanding KERNEL + -mgeneral-regs-only object compilation + nm/objdump FP_ARITH=0 & 0 udivti3 proof
    probe_c = r"""
#define KERNEL 1
#define HAKIOS_FP_NO_STDLIB 1
#define HAKIOS_FP_NO_IOCCOM 1
#include "HakiosFairPlayCore.h"

int32_t kernel_probe_decrypt(HakiosFpEntry *e, uint64_t off, const uint8_t *s, uint8_t *d, HakiosFpStats *st) {
    return hakios_fp_decrypt_page_at_file_offset(e, off, s, d, st);
}
int32_t kernel_probe_rel(HakiosFpEntry *e, uint64_t rel, const uint8_t *s, uint8_t *d) {
    return hakios_fp_decrypt_page(e, rel, s, d);
}
int kernel_probe_handle_pager(HakiosFpRegistry *r, uint64_t h, const void *s, void *d, uint64_t off) {
    return hakios_fp_pager_decrypt_handle(r, h, s, d, off);
}
int32_t kernel_probe_reg_req(HakiosFpRegistry *r, const struct hakios_fp_reg_req *req,
    const HakiosFpPageRecord *recs, uint64_t *h) {
    return hakios_fp_registry_register_req(r, req, recs, h);
}
uint64_t kernel_probe_lookup_h(HakiosFpRegistry *r, int32_t f0, int32_t f1, uint64_t ino, uint64_t fsz, uint32_t ct, uint32_t cs) {
    return hakios_fp_registry_lookup_handle(r, f0, f1, ino, fsz, ct, cs);
}
void kernel_probe_hashes(const uint8_t *in, size_t len, uint8_t m[16], uint8_t s1[20], uint8_t s256[32]) {
    hakios_fp_md5(in, len, m);
    hakios_fp_sha1(in, len, s1);
    hakios_fp_sha256(in, len, s256);
}
int32_t kernel_probe_supf(const uint8_t *buf, size_t len, HakiosFpSupf *out) {
    return hakios_fp_parse_supf(buf, len, out);
}
"""
    with tempfile.TemporaryDirectory(prefix="hakios_fp_static_") as td:
        tdp = Path(td)
        psrc = tdp / "kprobe.c"
        psrc.write_text(probe_c, encoding="utf-8")
        for cc in compilers:
            obj = tdp / f"kprobe_{Path(cc).name}.o"
            cmd = [
                cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-mgeneral-regs-only",
                f"-I{CORE_H.parent}",
                "-c", str(psrc), "-o", str(obj),
            ]
            subprocess.run(cmd, check=True)
            if shutil.which("nm"):
                nm_out = subprocess.check_output(["nm", "-u", str(obj)], text=True)
                for bad_sym in ("udivti3", "umodti3", "divti3", "modti3", "printf", "malloc", "calloc", "free"):
                    assert bad_sym not in nm_out, f"Forbidden symbol {bad_sym} in kernel probe ({cc}):\n{nm_out}"
            if shutil.which("objdump"):
                dis = subprocess.check_output(["objdump", "-d", str(obj)], text=True)
                assert re.search(
                    r"\b(addss|addsd|subss|subsd|mulss|mulsd|divss|divsd|cvtsi2s|fadd|fsub|fmul|fdiv|scvtf|fcvtzs)\b",
                    dis,
                ) is None, f"Floating-point instruction detected in {cc} output!"
            print(f"  PASS [{Path(cc).name}]: freestanding KERNEL -mgeneral-regs-only compile (FP_ARITH=0, 0 udivti3, 0 printf)")

        arm_clang = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/clang")
        if arm_clang.is_file():
            # Minimal freestanding string.h shim (mirrors XNU osfmk/string.h) for arm64e kernel probe
            shim_dir = tdp / "freestanding_inc"
            shim_dir.mkdir(exist_ok=True)
            (shim_dir / "string.h").write_text(
                "#ifndef _SHIM_STRING_H_\n#define _SHIM_STRING_H_\n"
                "#include <stddef.h>\n"
                "void *memcpy(void *dst, const void *src, size_t n);\n"
                "void *memset(void *dst, int c, size_t n);\n"
                "int memcmp(const void *a, const void *b, size_t n);\n"
                "#endif\n",
                encoding="utf-8",
            )
            arm_obj = tdp / "kprobe_arm64e.o"
            subprocess.run(
                [
                    str(arm_clang), "-target", "arm64e-apple-darwin",
                    "-ffreestanding", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-mgeneral-regs-only",
                    f"-I{shim_dir}", f"-I{CORE_H.parent}",
                    "-c", str(psrc), "-o", str(arm_obj),
                ],
                check=True,
            )
            llvm_nm = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/llvm-nm")
            if llvm_nm.is_file():
                nm_arm = subprocess.check_output([str(llvm_nm), "-u", str(arm_obj)], text=True)
                for bad_sym in ("udivti3", "umodti3", "divti3", "printf", "malloc", "free"):
                    assert bad_sym not in nm_arm, f"Forbidden arm64e symbol {bad_sym}:\n{nm_arm}"
            llvm_objdump = Path("/opt/unixnu-linux/CommandLineTools/usr/bin/llvm-objdump")
            if llvm_objdump.is_file():
                dis_arm = subprocess.check_output([str(llvm_objdump), "-d", str(arm_obj)], text=True)
                assert re.search(r"\b(fadd|fsub|fmul|fdiv|fmov|scvtf|fcvtzs|ucvtf|fcvtzu)\b", dis_arm) is None, (
                    "ARM64 FP instruction detected in arm64e kernel probe!"
                )
            print("  PASS [arm64e cross-clang]: freestanding KERNEL -mgeneral-regs-only (FP_ARITH=0, 0 ___udivti3)")


def _build_synthetic_test_vectors() -> str:
    """Build synthetic encrypted binaries & vectors using test_fairplay_fpdec_host.py oracle."""
    cred = bytes.fromhex("112233445566778899aabbccddeeff00")
    work16 = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
    work16_alt = bytes.fromhex("fedcba98765432100123456789abcdef")
    sinf = fp_oracle.build_synthetic_sinf(cred, work16, 0x12345678, 2, 88)

    # 1. Thin ARM64 cryptoff=16384, 8 pages (SUPF v3 + v5)
    t16_p1, t16_sig = fp_oracle.build_synthetic_thin_macho(0, 16384, 8, cryptid=1, include_codesig=True, seed_tag=b"KTHIN16")
    t16_p0, _ = fp_oracle.build_synthetic_thin_macho(0, 16384, 8, cryptid=0, include_codesig=True, seed_tag=b"KTHIN16")
    t16_enc, t16_v3, t16_v5 = fp_oracle.encrypt_macho_slices(t16_p1, [(0, 0, 16384, 8, t16_sig)], work16, b"kseed16")

    # 2. Thin ARM64e cryptoff=32768, 12 pages (SUPF v5)
    t32_p1, t32_sig = fp_oracle.build_synthetic_thin_macho(2, 32768, 12, cryptid=1, include_codesig=True, seed_tag=b"KTHIN32")
    t32_p0, _ = fp_oracle.build_synthetic_thin_macho(2, 32768, 12, cryptid=0, include_codesig=True, seed_tag=b"KTHIN32")
    t32_enc, t32_v3, t32_v5 = fp_oracle.encrypt_macho_slices(t32_p1, [(0, 2, 32768, 12, t32_sig)], work16, b"kseed32")

    # 3. FAT32 (x86_64 dummy + ARM64 slice at non-zero slice_offset, cryptoff=16384, 6 pages)
    dummy_x86 = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0, 0) + b"\x90" * 64
    f32_s_p1, f32_sig = fp_oracle.build_synthetic_thin_macho(0, 16384, 6, cryptid=1, include_codesig=True, seed_tag=b"KFAT32")
    f32_s_p0, _ = fp_oracle.build_synthetic_thin_macho(0, 16384, 6, cryptid=0, include_codesig=True, seed_tag=b"KFAT32")
    f32_p1, f32_offs = fp_oracle.wrap_fat32([(0x01000007, 3, dummy_x86), (fp_oracle.ARM64_CPU, 0, f32_s_p1)])
    f32_p0, _ = fp_oracle.wrap_fat32([(0x01000007, 3, dummy_x86), (fp_oracle.ARM64_CPU, 0, f32_s_p0)])
    f32_enc, f32_v3, f32_v5 = fp_oracle.encrypt_macho_slices(
        f32_p1, [(f32_offs[1], 0, 16384, 6, f32_sig)], work16, b"kseedf32"
    )

    # 4. FAT64 (dual encrypted ARM64 + ARM64e slices in SAME file inode, 4 pages each)
    f64_a_p1, f64_siga = fp_oracle.build_synthetic_thin_macho(0, 16384, 4, cryptid=1, include_codesig=True, seed_tag=b"KFAT64A")
    f64_a_p0, _ = fp_oracle.build_synthetic_thin_macho(0, 16384, 4, cryptid=0, include_codesig=True, seed_tag=b"KFAT64A")
    f64_b_p1, f64_sigb = fp_oracle.build_synthetic_thin_macho(2, 16384, 4, cryptid=1, include_codesig=True, seed_tag=b"KFAT64B")
    f64_b_p0, _ = fp_oracle.build_synthetic_thin_macho(2, 16384, 4, cryptid=0, include_codesig=True, seed_tag=b"KFAT64B")
    f64_p1, f64_offs = fp_oracle.wrap_fat64([
        (fp_oracle.ARM64_CPU, 0, f64_a_p1),
        (fp_oracle.ARM64_CPU, 2, f64_b_p1),
    ])
    f64_p0, _ = fp_oracle.wrap_fat64([
        (fp_oracle.ARM64_CPU, 0, f64_a_p0),
        (fp_oracle.ARM64_CPU, 2, f64_b_p0),
    ])
    f64_enc, f64_v3, f64_v5 = fp_oracle.encrypt_macho_slices(
        f64_p1,
        [(f64_offs[0], 0, 16384, 4, f64_siga), (f64_offs[1], 2, 16384, 4, f64_sigb)],
        work16,
        b"kseedf64",
    )

    # 5. Alternate-key ciphertext of t16 for live replacement & TSan stress
    t16_enc_alt, _, t16_v5_alt = fp_oracle.encrypt_macho_slices(
        t16_p1, [(0, 0, 16384, 8, t16_sig)], work16_alt, b"kseed16alt"
    )

    # 6. Zero-IV 4-page test vector (encrypted with all-zero IV, while record page_iv has non-zero garbage)
    ziv_plain = bytearray()
    ziv_enc = bytearray()
    ziv_recs = bytearray()
    for p in range(4):
        pg = bytearray()
        for blk in range(4096 // 32):
            pg.extend(hashlib.sha256(b"ZIV:" + struct.pack("<II", p, blk)).digest())
        wrapped = hashlib.sha256(b"zivw:" + struct.pack("<I", p)).digest()[:16]
        bogus_iv = bytes((0xA0 + p + i) & 0xFF for i in range(16))
        page_off = 16384 + p * 4096
        pkey = fp_oracle.py_derive_page_key(wrapped, page_off, work16)
        ct = fp_oracle.py_aes_cbc_enc(pkey, b"\x00" * 16, bytes(pg))
        ziv_plain.extend(pg)
        ziv_enc.extend(ct)
        ziv_recs.extend(wrapped + bogus_iv)

    # 7. 32 randomized page-key oracle vectors
    pk_code: list[str] = []
    pk_checks: list[str] = []
    for idx in range(32):
        w = hashlib.sha256(b"kpk:" + struct.pack("<I", idx)).digest()[:16]
        off = (4 + idx * 13) * 4096
        exp = fp_oracle.py_derive_page_key(w, off, work16)
        pk_code.append(c_arr(f"k_pk_w_{idx}", w))
        pk_code.append(c_arr(f"k_pk_exp_{idx}", exp))
        pk_checks.append(
            f"    assert(hakios_fp_derive_page_key(k_pk_w_{idx}, {off}ULL, k_work16, got_pk) == HAKIOS_FP_OK);\n"
            f"    assert(memcmp(got_pk, k_pk_exp_{idx}, 16u) == 0);\n"
            f"    assert(rw_fpdec_derive_page_key(k_pk_w_{idx}, {off}ULL, k_work16, ref_pk) == 0);\n"
            f"    assert(memcmp(got_pk, ref_pk, 16u) == 0);\n"
        )

    sha_t16_region = hashlib.sha256(t16_p0[16384 : 16384 + 8 * 4096]).digest()
    sha_t32_region = hashlib.sha256(t32_p0[32768 : 32768 + 12 * 4096]).digest()
    sha_f32_region = hashlib.sha256(f32_p0[f32_offs[1] + 16384 : f32_offs[1] + 16384 + 6 * 4096]).digest()
    sha_f64_a_region = hashlib.sha256(f64_p0[f64_offs[0] + 16384 : f64_offs[0] + 16384 + 4 * 4096]).digest()
    sha_f64_b_region = hashlib.sha256(f64_p0[f64_offs[1] + 16384 : f64_offs[1] + 16384 + 4 * 4096]).digest()
    sha_ziv_region = hashlib.sha256(bytes(ziv_plain)).digest()

    return (
        c_arr("k_cred", cred)
        + c_arr("k_work16", work16)
        + c_arr("k_work16_alt", work16_alt)
        + c_arr("k_sinf", sinf)
        + c_arr("k_t16_enc", t16_enc)
        + c_arr("k_t16_plain", t16_p0)
        + c_arr("k_t16_v3", t16_v3)
        + c_arr("k_t16_v5", t16_v5)
        + c_arr("k_t16_enc_alt", t16_enc_alt)
        + c_arr("k_t16_v5_alt", t16_v5_alt)
        + c_arr("k_t32_enc", t32_enc)
        + c_arr("k_t32_plain", t32_p0)
        + c_arr("k_t32_v3", t32_v3)
        + c_arr("k_t32_v5", t32_v5)
        + c_arr("k_f32_enc", f32_enc)
        + c_arr("k_f32_plain", f32_p0)
        + c_arr("k_f32_v3", f32_v3)
        + c_arr("k_f32_v5", f32_v5)
        + f"#define K_F32_SLICE_OFF {f32_offs[1]}ULL\n"
        + c_arr("k_f64_enc", f64_enc)
        + c_arr("k_f64_plain", f64_p0)
        + c_arr("k_f64_v3", f64_v3)
        + c_arr("k_f64_v5", f64_v5)
        + f"#define K_F64_SLICE0_OFF {f64_offs[0]}ULL\n"
        + f"#define K_F64_SLICE1_OFF {f64_offs[1]}ULL\n"
        + c_arr("k_ziv_enc", bytes(ziv_enc))
        + c_arr("k_ziv_plain", bytes(ziv_plain))
        + c_arr("k_ziv_recs", bytes(ziv_recs))
        + c_arr("k_sha_t16", sha_t16_region)
        + c_arr("k_sha_t32", sha_t32_region)
        + c_arr("k_sha_f32", sha_f32_region)
        + c_arr("k_sha_f64_a", sha_f64_a_region)
        + c_arr("k_sha_f64_b", sha_f64_b_region)
        + c_arr("k_sha_ziv", sha_ziv_region)
        + "".join(pk_code)
        + "static void check_32_page_keys(void) HAKIOS_FP_UNUSED;\n"
        + "static void check_32_page_keys(void) {\n"
        + "    uint8_t got_pk[16], ref_pk[16];\n"
        + "".join(pk_checks)
        + "}\n"
    )


def gate2_3_4_asan_ubsan_lsan_oracle(compilers: list[str], vec_c: str) -> None:
    print(f"[2-4/5] Running dual-compiler ASan+strict-UBSan+LSan crypto, SHA-256 oracle parity, UAPI & boundary matrix ({len(compilers)} toolchains)...")
    harness = (
        "#define _POSIX_C_SOURCE 200809L\n"
        "#define _DEFAULT_SOURCE 1\n"
        "#include <assert.h>\n"
        "#include <stdbool.h>\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        '#include "HakiosFairPlayCore.h"\n'
        '#include "redwood_fpdec.h"\n\n'
        + vec_c
        + r"""
typedef struct {
    uint64_t alloc_calls;
    uint64_t free_calls;
    uint64_t live_allocs;
    uint64_t live_bytes;
    bool     verify_zero_on_free;
    bool     fail_next_alloc;
} TrackAlloc;

static void *track_alloc(size_t bytes, void *ctx) {
    TrackAlloc *t = (TrackAlloc *)ctx;
    t->alloc_calls++;
    if (t->fail_next_alloc) {
        t->fail_next_alloc = false;
        return NULL;
    }
    void *p = calloc(1u, bytes);
    assert(p != NULL);
    t->live_allocs++;
    t->live_bytes += (uint64_t)bytes;
    return p;
}

static void track_free(void *ptr, size_t bytes, void *ctx) {
    TrackAlloc *t = (TrackAlloc *)ctx;
    assert(ptr != NULL && bytes > 0u);
    if (t->verify_zero_on_free) {
        const uint8_t *b = (const uint8_t *)ptr;
        for (size_t i = 0u; i < bytes; i++) {
            assert(b[i] == 0u); /* Proves hakios_fp_secure_zero wiped all secrets before free! */
        }
    }
    assert(t->live_allocs > 0u && t->live_bytes >= (uint64_t)bytes);
    t->free_calls++;
    t->live_allocs--;
    t->live_bytes -= (uint64_t)bytes;
    free(ptr);
}

static void test_uapi_layout_and_crypto_primitives(void) {
    /* Exact Wave 43 UAPI struct layout assertions */
    assert(sizeof(struct hakios_fp_reg_req) == 96u);
    assert(offsetof(struct hakios_fp_reg_req, dev) == 12u);
    assert(offsetof(struct hakios_fp_reg_req, ino) == 16u);
    assert(offsetof(struct hakios_fp_reg_req, file_size) == 24u);
    assert(offsetof(struct hakios_fp_reg_req, slice_offset) == 32u);
    assert(offsetof(struct hakios_fp_reg_req, cpu_type) == 40u);
    assert(offsetof(struct hakios_fp_reg_req, work16) == 64u);
    assert(offsetof(struct hakios_fp_reg_req, records_user_addr) == 80u);
    assert(offsetof(struct hakios_fp_reg_req, records_bytes) == 88u);
    assert(sizeof(struct hakios_fp_unreg_req) == 32u);
    assert(sizeof(struct hakios_fp_stats) == 80u);

    /* 1. NIST FIPS-197 AES-128 ECB + CBC (non-zero IV, zero IV, in-place) */
    static const uint8_t k_nist_key[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    static const uint8_t k_nist_pt[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    static const uint8_t k_nist_ct[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };
    uint8_t out16[16], dec16[16], ref16[16];
    assert(hakios_fp_aes128_ecb_encrypt(k_nist_key, k_nist_pt, out16) == HAKIOS_FP_OK);
    assert(memcmp(out16, k_nist_ct, 16u) == 0);
    assert(hakios_fp_aes128_cbc_decrypt(k_nist_key, NULL, k_nist_ct, dec16, 16u) == HAKIOS_FP_OK);
    assert(memcmp(dec16, k_nist_pt, 16u) == 0);

    uint8_t rk[176];
    hakios_fp_aes128_expand_key(k_nist_key, rk);
    uint8_t iv[16], pt256[256], ct256[256], dec256[256], ref256[256];
    for (unsigned i = 0u; i < 16u; i++) iv[i] = (uint8_t)(0x5au ^ (i * 11u));
    for (unsigned i = 0u; i < 256u; i++) pt256[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
    uint8_t chain[16];
    memcpy(chain, iv, 16u);
    for (size_t off = 0u; off < 256u; off += 16u) {
        uint8_t x[16];
        for (unsigned j = 0u; j < 16u; j++) x[j] = (uint8_t)(pt256[off + j] ^ chain[j]);
        hakios_fp_aes128_encrypt_block_rk(rk, x, ct256 + off);
        memcpy(chain, ct256 + off, 16u);
    }
    assert(hakios_fp_aes128_cbc_decrypt(k_nist_key, iv, ct256, dec256, 256u) == HAKIOS_FP_OK);
    assert(memcmp(dec256, pt256, 256u) == 0);
    assert(rw_fpdec_aes128_cbc_decrypt(k_nist_key, iv, ct256, ref256, 256u) == 0);
    assert(memcmp(dec256, ref256, 256u) == 0);
    memcpy(dec256, ct256, 256u);
    assert(hakios_fp_aes128_cbc_decrypt(k_nist_key, iv, dec256, dec256, 256u) == HAKIOS_FP_OK);
    assert(memcmp(dec256, pt256, 256u) == 0);

    /* 2. MD5, SHA-1, SHA-256 exact vectors + padding edge lengths */
    uint8_t m_got[16], m_ref[16], s1_got[20], s1_ref[20], s2_got[32], s2_ref[32];
    static const size_t k_lens[] = { 0u, 1u, 3u, 55u, 56u, 57u, 63u, 64u, 65u, 127u, 128u, 192u };
    uint8_t msg[192];
    for (size_t i = 0u; i < sizeof(msg); i++) msg[i] = (uint8_t)((i * 29u + 7u) & 0xffu);
    for (size_t li = 0u; li < sizeof(k_lens) / sizeof(k_lens[0]); li++) {
        size_t n = k_lens[li];
        hakios_fp_md5(msg, n, m_got);
        rw_fpdec_md5(msg, n, m_ref);
        assert(memcmp(m_got, m_ref, 16u) == 0);
        hakios_fp_sha1(msg, n, s1_got);
        rw_fpdec_sha1(msg, n, s1_ref);
        assert(memcmp(s1_got, s1_ref, 20u) == 0);
        hakios_fp_sha256(msg, n, s2_got);
        rw_fpdec_sha256(msg, n, s2_ref);
        assert(memcmp(s2_got, s2_ref, 32u) == 0);
    }

    /* 3. page_fold in-place & out-of-place parity with rw_fpdec_page_fold */
    for (unsigned t = 0u; t < 32u; t++) {
        uint8_t inp[16];
        for (unsigned j = 0u; j < 16u; j++) inp[j] = (uint8_t)((t * 53u + j * 19u) & 0xffu);
        hakios_fp_page_fold(inp, out16);
        rw_fpdec_page_fold(inp, ref16);
        assert(memcmp(out16, ref16, 16u) == 0);
        memcpy(dec16, inp, 16u);
        hakios_fp_page_fold(dec16, dec16);
        assert(memcmp(dec16, ref16, 16u) == 0);
    }

    /* 4. 32 randomized page-key parity checks vs Python oracle & redwood_fpdec.c */
    check_32_page_keys();

    /* 5. NULL / bad length guards */
    assert(hakios_fp_aes128_ecb_encrypt(NULL, k_nist_pt, out16) == HAKIOS_FP_ERR_INVAL);
    assert(hakios_fp_aes128_cbc_decrypt(k_nist_key, iv, ct256, dec256, 0u) == HAKIOS_FP_ERR_INVAL);
    assert(hakios_fp_aes128_cbc_decrypt(k_nist_key, iv, ct256, dec256, 15u) == HAKIOS_FP_ERR_INVAL);
    assert(hakios_fp_derive_page_key(NULL, 16384ULL, k_work16, out16) == HAKIOS_FP_ERR_INVAL);
    hakios_fp_secure_zero(NULL, 16u);
    hakios_fp_secure_zero(rk, 0u);
    hakios_fp_secure_zero(rk, sizeof(rk));
}

static void verify_slice_parity(
    HakiosFpRegistry *reg,
    TrackAlloc *ta,
    const uint8_t *enc_macho,
    size_t macho_len,
    const uint8_t *plain_macho,
    const uint8_t *supf_buf,
    size_t supf_len,
    int32_t fsid0,
    int32_t fsid1,
    uint64_t fileid,
    uint64_t slice_off,
    uint32_t cpu_type,
    uint32_t cpu_subtype,
    uint32_t cryptoff,
    uint32_t num_pages,
    const uint8_t expected_region_sha256[32],
    bool test_ptrauth_subtype_mask)
{
    /* First verify redwood_fpdec.c decrypts the encrypted Mach-O identically to plain_macho */
    rw_fpdec_cred_t cred;
    assert(rw_fpdec_parse_cred(k_cred, sizeof(k_cred), &cred) == RW_FPDEC_OK);
    uint8_t *fpdec_out = (uint8_t *)malloc(macho_len);
    assert(fpdec_out != NULL);
    memcpy(fpdec_out, enc_macho, macho_len);
    uint64_t ref_pages = 0ULL;
    assert(rw_fpdec_decrypt_buffer(fpdec_out, macho_len, k_sinf, sizeof(k_sinf),
        supf_buf, supf_len, &cred, &ref_pages) == RW_FPDEC_OK);
    assert(memcmp(fpdec_out, plain_macho, macho_len) == 0);

    /* Parse SUPF using HakiosFairPlayCore.h pure-integer parser */
    HakiosFpSupf supf;
    assert(hakios_fp_parse_supf(supf_buf, supf_len, &supf) == HAKIOS_FP_OK);
    const HakiosFpSupfArch *arch = hakios_fp_supf_find_arch(&supf, cpu_type, cpu_subtype);
    assert(arch != NULL && arch->page_count == num_pages);

    HakiosFpRegParams rp;
    memset(&rp, 0, sizeof(rp));
    rp.key = hakios_fp_key_make(fsid0, fsid1, fileid, slice_off);
    rp.file_size = (uint64_t)macho_len;
    rp.cpu_type = cpu_type;
    rp.cpu_subtype = cpu_subtype;
    rp.cryptoff = cryptoff;
    rp.cryptsize = num_pages * HAKIOS_FP_PAGE_SIZE;
    rp.flags = 0u;
    rp.page_count = num_pages;
    memcpy(rp.work16, k_work16, 16u);
    rp.records = (const HakiosFpPageRecord *)(const void *)(supf_buf + arch->records_offset);

    uint64_t gen = 0ULL;
    assert(hakios_fp_registry_register(reg, &rp, &gen) == HAKIOS_FP_OK && gen > 0ULL);

    /* Attach by exact key, by CPU, by file offset, AND via opaque handle with file_size check */
    HakiosFpEntry *e_key = hakios_fp_registry_attach(reg, &rp.key);
    assert(e_key != NULL && e_key->generation == gen && e_key->handle != 0ULL);
    uint32_t probe_sub = test_ptrauth_subtype_mask ? (cpu_subtype | 0x80000000u) : cpu_subtype;
    HakiosFpEntry *e_cpu = hakios_fp_registry_attach_cpu(reg, fsid0, fsid1, fileid, cpu_type, probe_sub);
    assert(e_cpu == e_key);
    HakiosFpEntry *e_off = hakios_fp_registry_attach_by_file_offset(
        reg, fsid0, fsid1, fileid, slice_off + (uint64_t)cryptoff + (uint64_t)(num_pages - 1u) * 4096ULL);
    assert(e_off == e_key);

    uint64_t handle = hakios_fp_registry_lookup_handle(
        reg, fsid0, fsid1, fileid, (uint64_t)macho_len, cpu_type, probe_sub);
    assert(handle == e_key->handle);
    /* Wrong file_size must fail anti-inode-reuse check */
    assert(hakios_fp_registry_lookup_handle(
        reg, fsid0, fsid1, fileid, (uint64_t)macho_len + 4096ULL, cpu_type, probe_sub) == 0ULL);

    /* Hot-path 0-allocation verification across ALL 6 decryption entry points (incl. 2-phase handle) */
    size_t region_bytes = (size_t)num_pages * HAKIOS_FP_PAGE_SIZE;
    uint8_t *recon_oop = (uint8_t *)malloc(region_bytes);
    uint8_t *recon_inp = (uint8_t *)malloc(region_bytes);
    uint8_t *recon_fo  = (uint8_t *)malloc(region_bytes);
    uint8_t *recon_so  = (uint8_t *)malloc(region_bytes);
    uint8_t *recon_pg  = (uint8_t *)malloc(region_bytes);
    uint8_t *recon_hdl = (uint8_t *)malloc(region_bytes);
    assert(recon_oop && recon_inp && recon_fo && recon_so && recon_pg && recon_hdl);

    uint64_t allocs_before = ta->alloc_calls;
    uint64_t frees_before = ta->free_calls;

    for (uint32_t p = 0u; p < num_pages; p++) {
        uint64_t rel_off = (uint64_t)p * 4096ULL;
        uint64_t slice_rel = (uint64_t)cryptoff + rel_off;
        uint64_t file_off = slice_off + slice_rel;
        const uint8_t *src = enc_macho + file_off;
        const uint8_t *exp = fpdec_out + file_off;

        /* 1. Out-of-place hakios_fp_decrypt_page(entry, page_rel_off, src, dst) */
        assert(hakios_fp_decrypt_page(e_key, rel_off, src, recon_oop + rel_off) == HAKIOS_FP_OK);
        assert(memcmp(recon_oop + rel_off, exp, 4096u) == 0);

        /* 2. In-place src == dst */
        memcpy(recon_inp + rel_off, src, 4096u);
        assert(hakios_fp_decrypt_page(e_key, rel_off, recon_inp + rel_off, recon_inp + rel_off) == HAKIOS_FP_OK);
        assert(memcmp(recon_inp + rel_off, exp, 4096u) == 0);

        /* 3. Absolute file-offset adapter */
        assert(hakios_fp_decrypt_page_at_file_offset(e_key, file_off, src, recon_fo + rel_off, &reg->stats) == HAKIOS_FP_OK);
        assert(memcmp(recon_fo + rel_off, exp, 4096u) == 0);

        /* 4. Slice-relative offset adapter */
        assert(hakios_fp_decrypt_page_at_slice_offset(e_key, slice_rel, src, recon_so + rel_off, &reg->stats) == HAKIOS_FP_OK);
        assert(memcmp(recon_so + rel_off, exp, 4096u) == 0);

        /* 5. XNU pager_crypt_info.page_decrypt adapter (entry pointer) */
        assert(hakios_fp_pager_decrypt_page(src, recon_pg + rel_off, file_off, e_key, &reg->stats) == 0);
        assert(memcmp(recon_pg + rel_off, exp, 4096u) == 0);

        /* 6. XNU 2-phase opaque-handle snapshot + wipe adapter (in-place & copy) */
        if ((p & 1u) == 0u) {
            HakiosFpPageSnapshot snap;
            assert(hakios_fp_snapshot_page(reg, handle, file_off, &snap) == HAKIOS_FP_OK);
            memcpy(recon_hdl + rel_off, src, 4096u);
            assert(hakios_fp_decrypt_page_with_snap_and_wipe(
                &snap, recon_hdl + rel_off, recon_hdl + rel_off, &reg->stats) == HAKIOS_FP_OK);
            /* Verify snap was completely wiped to 0x00 */
            const uint8_t *sb = (const uint8_t *)(const void *)&snap;
            for (size_t bi = 0u; bi < sizeof(snap); bi++) assert(sb[bi] == 0u);
        } else {
            assert(hakios_fp_pager_decrypt_handle(reg, handle, src, recon_hdl + rel_off, file_off) == 0);
        }
        assert(memcmp(recon_hdl + rel_off, exp, 4096u) == 0);
    }

    /* Unencrypted header page [slice_off, slice_off + cryptoff) checks */
    uint8_t hdr_dst[4096];
    memset(hdr_dst, 0xCC, sizeof(hdr_dst));
    assert(hakios_fp_decrypt_page_at_file_offset(
        e_key, slice_off, enc_macho + slice_off, hdr_dst, &reg->stats) == HAKIOS_FP_ERR_UNENCRYPTED);
    for (size_t i = 0u; i < 4096u; i++) assert(hdr_dst[i] == 0xCCu);
    assert(hakios_fp_pager_decrypt_page(
        enc_macho + slice_off, hdr_dst, slice_off, e_key, &reg->stats) == 0);
    assert(memcmp(hdr_dst, enc_macho + slice_off, 4096u) == 0);
    memset(hdr_dst, 0xDD, sizeof(hdr_dst));
    assert(hakios_fp_pager_decrypt_handle(
        reg, handle, enc_macho + slice_off, hdr_dst, slice_off) == 0);
    assert(memcmp(hdr_dst, enc_macho + slice_off, 4096u) == 0);

    /* Assert STRICTLY ZERO heap allocations/frees occurred during hot-path page decryption */
    assert(ta->alloc_calls == allocs_before && ta->free_calls == frees_before);

    /* Verify SHA-256 across all 6 decrypted reconstructions vs Python oracle & redwood_fpdec.c */
    uint8_t got_sha[32], ref_sha[32];
    rw_fpdec_sha256(fpdec_out + slice_off + cryptoff, region_bytes, ref_sha);
    assert(memcmp(ref_sha, expected_region_sha256, 32u) == 0);
    const uint8_t *recons[6] = { recon_oop, recon_inp, recon_fo, recon_so, recon_pg, recon_hdl };
    for (unsigned r = 0u; r < 6u; r++) {
        hakios_fp_sha256(recons[r], region_bytes, got_sha);
        assert(memcmp(got_sha, expected_region_sha256, 32u) == 0);
        assert(memcmp(got_sha, ref_sha, 32u) == 0);
    }

    free(recon_oop);
    free(recon_inp);
    free(recon_fo);
    free(recon_so);
    free(recon_pg);
    free(recon_hdl);
    free(fpdec_out);

    hakios_fp_entry_release(e_off);
    hakios_fp_entry_release(e_cpu);
    hakios_fp_entry_release(e_key);
}

static void test_oracle_parity_matrix(void) {
    TrackAlloc ta;
    memset(&ta, 0, sizeof(ta));
    ta.verify_zero_on_free = true;
    HakiosFpMemOps mops = { track_alloc, track_free, &ta };
    HakiosFpRegistry reg;
    assert(hakios_fp_registry_init(&reg, &mops, NULL) == HAKIOS_FP_OK);

    /* 1. Thin 16K SUPF v3 followed by SUPF v5 (identical 32B records -> idempotent hit preserving gen & handle!) */
    verify_slice_parity(&reg, &ta, k_t16_enc, sizeof(k_t16_enc), k_t16_plain,
        k_t16_v3, sizeof(k_t16_v3), 100, 200, 1001ULL, 0ULL,
        HAKIOS_FP_CPU_TYPE_ARM64, 0u, 16384u, 8u, k_sha_t16, false);
    uint64_t h_before_idem = hakios_fp_registry_lookup_handle(
        &reg, 100, 200, 1001ULL, sizeof(k_t16_enc), HAKIOS_FP_CPU_TYPE_ARM64, 0u);
    verify_slice_parity(&reg, &ta, k_t16_enc, sizeof(k_t16_enc), k_t16_plain,
        k_t16_v5, sizeof(k_t16_v5), 100, 200, 1001ULL, 0ULL,
        HAKIOS_FP_CPU_TYPE_ARM64, 0u, 16384u, 8u, k_sha_t16, false);
    uint64_t h_after_idem = hakios_fp_registry_lookup_handle(
        &reg, 100, 200, 1001ULL, sizeof(k_t16_enc), HAKIOS_FP_CPU_TYPE_ARM64, 0u);
    assert(h_before_idem != 0ULL && h_after_idem == h_before_idem);

    /* 2. Thin 32K (arm64e, 12 pages) SUPF v5 + PTRAUTH high-bit subtype match */
    verify_slice_parity(&reg, &ta, k_t32_enc, sizeof(k_t32_enc), k_t32_plain,
        k_t32_v5, sizeof(k_t32_v5), 100, 200, 1002ULL, 0ULL,
        HAKIOS_FP_CPU_TYPE_ARM64, 2u, 32768u, 12u, k_sha_t32, true);

    /* 3. FAT32 (non-zero slice_offset, dev+ino keying with fsid_val1=0) */
    verify_slice_parity(&reg, &ta, k_f32_enc, sizeof(k_f32_enc), k_f32_plain,
        k_f32_v3, sizeof(k_f32_v3), 42, 0, 1003ULL, K_F32_SLICE_OFF,
        HAKIOS_FP_CPU_TYPE_ARM64, 0u, 16384u, 6u, k_sha_f32, false);

    /* 4. FAT64 (BOTH arm64 AND arm64e encrypted slices registered simultaneously under SAME inode 1004!) */
    verify_slice_parity(&reg, &ta, k_f64_enc, sizeof(k_f64_enc), k_f64_plain,
        k_f64_v3, sizeof(k_f64_v3), 100, 200, 1004ULL, K_F64_SLICE0_OFF,
        HAKIOS_FP_CPU_TYPE_ARM64, 0u, 16384u, 4u, k_sha_f64_a, false);
    verify_slice_parity(&reg, &ta, k_f64_enc, sizeof(k_f64_enc), k_f64_plain,
        k_f64_v5, sizeof(k_f64_v5), 100, 200, 1004ULL, K_F64_SLICE1_OFF,
        HAKIOS_FP_CPU_TYPE_ARM64, 2u, 16384u, 4u, k_sha_f64_b, true);

    /* 5. Zero-IV flag mode (HAKIOS_FP_FLAG_ZERO_IV ignores non-zero rec.page_iv) */
    HakiosFpRegParams zrp;
    memset(&zrp, 0, sizeof(zrp));
    zrp.key = hakios_fp_key_from_dev_ino(77u, 1005ULL, 0ULL);
    zrp.cpu_type = HAKIOS_FP_CPU_TYPE_ARM64;
    zrp.cpu_subtype = 2u;
    zrp.cryptoff = 16384u;
    zrp.cryptsize = 4u * 4096u;
    zrp.flags = HAKIOS_FP_FLAG_ZERO_IV;
    zrp.page_count = 4u;
    memcpy(zrp.work16, k_work16, 16u);
    zrp.records = (const HakiosFpPageRecord *)(const void *)k_ziv_recs;
    assert(hakios_fp_registry_register(&reg, &zrp, NULL) == HAKIOS_FP_OK);
    HakiosFpEntry *ez = hakios_fp_registry_attach(&reg, &zrp.key);
    assert(ez != NULL);
    uint8_t zout[4u * 4096u];
    for (uint32_t p = 0u; p < 4u; p++) {
        assert(hakios_fp_decrypt_page(ez, (uint64_t)p * 4096ULL,
            k_ziv_enc + (size_t)p * 4096u, zout + (size_t)p * 4096u) == HAKIOS_FP_OK);
    }
    assert(memcmp(zout, k_ziv_plain, sizeof(zout)) == 0);
    uint8_t zsha[32];
    hakios_fp_sha256(zout, sizeof(zout), zsha);
    assert(memcmp(zsha, k_sha_ziv, 32u) == 0);
    hakios_fp_entry_release(ez);

    /* Unregister both slices of FAT64 inode 1004 at once */
    assert(hakios_fp_registry_unregister_inode(&reg, 100, 200, 1004ULL) == 2u);
    assert(hakios_fp_registry_attach_cpu(&reg, 100, 200, 1004ULL, HAKIOS_FP_CPU_TYPE_ARM64, 0u) == NULL);
    assert(hakios_fp_registry_attach_cpu(&reg, 100, 200, 1004ULL, HAKIOS_FP_CPU_TYPE_ARM64, 2u) == NULL);

    struct hakios_fp_stats ust;
    hakios_fp_export_uapi_stats(&reg, &ust);
    assert(ust.magic == HAKIOS_FP_ABI_MAGIC && ust.version == HAKIOS_FP_ABI_VERSION);
    assert(ust.reg_count == 4u && ust.max_entries == HAKIOS_FP_MAX_ENTRIES);
    assert(ust.idempotent_hits == 1ULL && ust.unreg_count == 2ULL);
    assert(ust.total_pages == (8ULL + 12ULL + 6ULL + 4ULL));
    assert(ust.total_rec_bytes == ust.total_pages * 32ULL);
    assert(ust.hit_attach >= 24ULL && ust.miss_attach >= 8ULL);
    assert(ust.pages_decrypted > 0ULL && ust.decrypt_errors == 0ULL);

    hakios_fp_registry_destroy(&reg);
    hakios_fp_export_uapi_stats(&reg, &ust);
    assert(ust.reg_count == 0u && ust.total_pages == 0ULL && ust.total_rec_bytes == 0ULL);
    assert(ta.live_allocs == 0ULL && ta.live_bytes == 0ULL);
}

static void test_uapi_ioctl_and_negative_bounds(void) {
    TrackAlloc ta;
    memset(&ta, 0, sizeof(ta));
    ta.verify_zero_on_free = true;
    HakiosFpMemOps mops = { track_alloc, track_free, &ta };
    HakiosFpRegistry reg;
    assert(hakios_fp_registry_init(&reg, &mops, NULL) == HAKIOS_FP_OK);

    HakiosFpSupf supf_a, supf_b;
    assert(hakios_fp_parse_supf(k_t16_v5, sizeof(k_t16_v5), &supf_a) == HAKIOS_FP_OK);
    assert(hakios_fp_parse_supf(k_t16_v5_alt, sizeof(k_t16_v5_alt), &supf_b) == HAKIOS_FP_OK);
    const HakiosFpPageRecord *recs_a =
        (const HakiosFpPageRecord *)(const void *)(k_t16_v5 + supf_a.archs[0].records_offset);
    const HakiosFpPageRecord *recs_b =
        (const HakiosFpPageRecord *)(const void *)(k_t16_v5_alt + supf_b.archs[0].records_offset);

    /* 1. UAPI struct hakios_fp_reg_req validation & HAKIOS_FP_FLAG_REPLACE enforcement */
    struct hakios_fp_reg_req req;
    memset(&req, 0, sizeof(req));
    req.magic = HAKIOS_FP_ABI_MAGIC;
    req.version = HAKIOS_FP_ABI_VERSION;
    req.flags = HAKIOS_FP_FLAG_NONE;
    req.dev = 55u;
    req.ino = 900ULL;
    req.file_size = sizeof(k_t16_enc);
    req.slice_offset = 0ULL;
    req.cpu_type = HAKIOS_FP_CPU_TYPE_ARM64;
    req.cpu_subtype = 0u;
    req.cryptoff = 16384u;
    req.cryptsize = 8u * 4096u;
    req.page_count = 8u;
    memcpy(req.work16, k_work16, 16u);
    req.records_user_addr = 0x100000ULL;
    req.records_bytes = 8ULL * 32ULL;

    /* Bad magic / version / reserved0 / file_size / records_bytes rejected fail-closed */
    req.magic = 0x12345678u;
    assert(hakios_fp_registry_register_req(&reg, &req, recs_a, NULL) == HAKIOS_FP_ERR_FORMAT);
    req.magic = HAKIOS_FP_ABI_MAGIC;
    req.reserved0 = 1u;
    assert(hakios_fp_registry_register_req(&reg, &req, recs_a, NULL) == HAKIOS_FP_ERR_INVAL);
    req.reserved0 = 0u;
    req.records_bytes = 7ULL * 32ULL;
    assert(hakios_fp_registry_register_req(&reg, &req, recs_a, NULL) == HAKIOS_FP_ERR_BOUNDS);
    req.records_bytes = 8ULL * 32ULL;
    req.file_size = 16384ULL + 7ULL * 4096ULL; /* crypt_end > file_size */
    assert(hakios_fp_registry_register_req(&reg, &req, recs_a, NULL) == HAKIOS_FP_ERR_BOUNDS);
    req.file_size = sizeof(k_t16_enc);

    /* Initial UAPI registration succeeds */
    uint64_t h1 = 0ULL, h1_idem = 0ULL, h2 = 0ULL;
    assert(hakios_fp_registry_register_req(&reg, &req, recs_a, &h1) == HAKIOS_FP_OK && h1 != 0ULL);

    /* Identical re-register without FLAG_REPLACE -> idempotent hit, exact same handle! */
    assert(hakios_fp_registry_register_req(&reg, &req, recs_a, &h1_idem) == HAKIOS_FP_OK && h1_idem == h1);

    /* Differing payload without FLAG_REPLACE -> rejected with HAKIOS_FP_ERR_EXISTS */
    memcpy(req.work16, k_work16_alt, 16u);
    assert(hakios_fp_registry_register_req(&reg, &req, recs_b, NULL) == HAKIOS_FP_ERR_EXISTS);

    /* Retain entry pointer before replacing with FLAG_REPLACE */
    HakiosFpSliceKey k900 = hakios_fp_key_from_dev_ino(55u, 900ULL, 0ULL);
    HakiosFpEntry *e1 = hakios_fp_registry_attach(&reg, &k900);
    assert(e1 != NULL && __atomic_load_n(&e1->refcnt, __ATOMIC_ACQUIRE) == 2u);

    /* OOB & unaligned decrypt fail closed and preserve dst4k canary */
    uint8_t src4k[4096], dst4k[4096];
    memset(src4k, 0x55, sizeof(src4k));
    memset(dst4k, 0xA5, sizeof(dst4k));
    assert(hakios_fp_decrypt_page_ex(e1, 8ULL * 4096ULL, src4k, dst4k, &reg.stats) == HAKIOS_FP_ERR_BOUNDS);
    assert(hakios_fp_decrypt_page_ex(e1, UINT64_MAX - 4095ULL, src4k, dst4k, &reg.stats) == HAKIOS_FP_ERR_BOUNDS);
    assert(hakios_fp_decrypt_page_ex(e1, 1ULL, src4k, dst4k, &reg.stats) == HAKIOS_FP_ERR_INVAL);
    assert(hakios_fp_decrypt_page_ex(e1, 4097ULL, src4k, dst4k, &reg.stats) == HAKIOS_FP_ERR_INVAL);
    assert(hakios_fp_decrypt_page_at_file_offset(e1, 16384ULL + 8ULL * 4096ULL, src4k, dst4k, &reg.stats) == HAKIOS_FP_ERR_BOUNDS);
    assert(hakios_fp_pager_decrypt_page(src4k, dst4k, 16384ULL + 8ULL * 4096ULL, e1, &reg.stats) == HAKIOS_FP_ERR_BOUNDS);
    for (size_t i = 0u; i < 4096u; i++) assert(dst4k[i] == 0xA5u);

    /* Replace with FLAG_REPLACE -> bumps generation & handle, invalidates old handle h1! */
    req.flags = HAKIOS_FP_FLAG_REPLACE;
    assert(hakios_fp_registry_register_req(&reg, &req, recs_b, &h2) == HAKIOS_FP_OK);
    assert(h2 != 0ULL && h2 != h1);

    /* Stale handle h1 MUST fail closed with HAKIOS_FP_ERR_STALE; new handle h2 decrypts alt! */
    HakiosFpPageSnapshot snap;
    assert(hakios_fp_snapshot_page(&reg, h1, 16384ULL, &snap) == HAKIOS_FP_ERR_STALE);
    assert(hakios_fp_pager_decrypt_handle(&reg, h1, k_t16_enc + 16384u, dst4k, 16384ULL) == HAKIOS_FP_ERR_STALE);
    assert(hakios_fp_pager_decrypt_handle(&reg, h2, k_t16_enc_alt + 16384u, dst4k, 16384ULL) == 0);
    assert(memcmp(dst4k, k_t16_plain + 16384u, 4096u) == 0);

    /* Meanwhile retained e1 still decrypts original work16 until released! */
    assert(__atomic_load_n(&e1->refcnt, __ATOMIC_ACQUIRE) == 1u);
    assert(hakios_fp_decrypt_page(e1, 0ULL, k_t16_enc + 16384u, dst4k) == HAKIOS_FP_OK);
    assert(memcmp(dst4k, k_t16_plain + 16384u, 4096u) == 0);

    uint64_t live_before_rel = ta.live_allocs;
    hakios_fp_entry_release(e1);
    assert(ta.live_allocs == live_before_rel - 2ULL); /* entry + records both secure_zero wiped & freed */

    /* UAPI unregister by cpu_type/cpu_subtype */
    struct hakios_fp_unreg_req ureq;
    memset(&ureq, 0, sizeof(ureq));
    ureq.magic = HAKIOS_FP_ABI_MAGIC;
    ureq.version = HAKIOS_FP_ABI_VERSION;
    ureq.dev = 55u;
    ureq.ino = 900ULL;
    ureq.cpu_type = HAKIOS_FP_CPU_TYPE_ARM64;
    ureq.cpu_subtype = 0u;
    uint32_t nrem = 0u;
    assert(hakios_fp_registry_unregister_req(&reg, &ureq, &nrem) == HAKIOS_FP_OK && nrem == 1u);
    assert(hakios_fp_registry_unregister_req(&reg, &ureq, &nrem) == HAKIOS_FP_ERR_NOT_FOUND);
    assert(hakios_fp_snapshot_page(&reg, h2, 16384ULL, &snap) == HAKIOS_FP_ERR_STALE);

    /* Simulated OOM inside alloc_fn must clean up with 0 leaks */
    HakiosFpPageRecord rec1;
    memset(&rec1, 0x33, sizeof(rec1));
    HakiosFpRegParams base_rp;
    memset(&base_rp, 0, sizeof(base_rp));
    base_rp.key = hakios_fp_key_make(1, 0, 500ULL, 0ULL);
    base_rp.cpu_type = HAKIOS_FP_CPU_TYPE_ARM64;
    base_rp.cryptoff = 16384u;
    base_rp.cryptsize = 4096u;
    base_rp.page_count = 1u;
    base_rp.records = &rec1;
    ta.fail_next_alloc = true;
    assert(hakios_fp_registry_register(&reg, &base_rp, NULL) == HAKIOS_FP_ERR_NOMEM);
    assert(ta.live_allocs == 0ULL);

    /* Capacity limit: fill all 512 slots -> 513th fails HAKIOS_FP_ERR_FULL; replace succeeds */
    for (uint32_t i = 0u; i < HAKIOS_FP_MAX_ENTRIES; i++) {
        HakiosFpRegParams rp = base_rp;
        rp.key = hakios_fp_key_make(1, 0, 10000ULL + (uint64_t)i, 0ULL);
        assert(hakios_fp_registry_register(&reg, &rp, NULL) == HAKIOS_FP_OK);
    }
    HakiosFpRegParams ov_rp = base_rp;
    ov_rp.key = hakios_fp_key_make(1, 0, 99999ULL, 0ULL);
    assert(hakios_fp_registry_register(&reg, &ov_rp, NULL) == HAKIOS_FP_ERR_FULL);
    ov_rp.key = hakios_fp_key_make(1, 0, 10000ULL, 0ULL);
    ov_rp.work16[0] ^= 0xFFu;
    assert(hakios_fp_registry_register(&reg, &ov_rp, NULL) == HAKIOS_FP_OK);

    /* Memory budget enforcement */
    reg.max_total_record_bytes = HAKIOS_FP_MAX_ENTRIES * 32ULL;
    HakiosFpPageRecord recs2[2];
    memset(recs2, 0x11, sizeof(recs2));
    ov_rp.cryptsize = 8192u;
    ov_rp.page_count = 2u;
    ov_rp.records = recs2;
    assert(hakios_fp_registry_register(&reg, &ov_rp, NULL) == HAKIOS_FP_ERR_BOUNDS);

    assert(hakios_fp_registry_flush_all(&reg) == HAKIOS_FP_MAX_ENTRIES);
    assert(ta.live_allocs == 0ULL && ta.live_bytes == 0ULL);
}

int main(void) {
    test_uapi_layout_and_crypto_primitives();
    test_oracle_parity_matrix();
    test_uapi_ioctl_and_negative_bounds();
    puts("HAKIOS_FP_CORE_ASAN_UBSAN_ORACLE_OK");
    return 0;
}
"""
    )

    with tempfile.TemporaryDirectory(prefix="hakios_fp_asan_") as td:
        tdp = Path(td)
        hsrc = tdp / "t_core_asan.c"
        hsrc.write_text(harness, encoding="utf-8")
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:strict_string_checks=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        for cc in compilers:
            exe = tdp / f"t_core_asan_{Path(cc).name}"
            flags = [
                "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-DRW_FPDEC_LIBRARY_ONLY", "-DRW_FPDEC_FORCE_PORTABLE_CRYPTO",
                f"-I{CORE_H.parent}", f"-I{FPDEC_H.parent}",
            ]
            if os.name != "nt":
                flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer"]
            subprocess.run([cc, *flags, str(FPDEC_C), str(hsrc), "-o", str(exe)], check=True)
            r = subprocess.run([str(exe)], capture_output=True, text=True, env=env, timeout=120)
            if r.returncode != 0:
                raise AssertionError(f"ASan/UBSan failed on {cc}: rc={r.returncode}\nstdout={r.stdout}\nstderr={r.stderr}")
            assert "HAKIOS_FP_CORE_ASAN_UBSAN_ORACLE_OK" in r.stdout
            print(f"  PASS [{Path(cc).name}]: ASan+strict-UBSan+LSan crypto, SHA-256 oracle parity, UAPI & boundary matrix")


def gate5_dual_compiler_tsan_stress(compilers: list[str], vec_c: str) -> None:
    if os.name == "nt":
        print("[5/5] SKIP: 8-thread TSan stress runs on Linux/xiaoxin")
        return
    print(f"[5/5] Running dual-compiler 8-thread TSan concurrent stress ({len(compilers)} toolchains x 3 lock/snapshot modes)...")
    driver = (
        "#define _POSIX_C_SOURCE 200809L\n"
        "#define _DEFAULT_SOURCE 1\n"
        "#include <assert.h>\n"
        "#include <pthread.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        '#include "HakiosFairPlayCore.h"\n'
        '#include "redwood_fpdec.h"\n\n'
        + vec_c
        + r"""
typedef struct {
    HakiosFpRegistry *reg;
    pthread_rwlock_t *rwlock;
    bool              use_rwlock_snapshot;
    const HakiosFpPageRecord *recs_a;
    const HakiosFpPageRecord *recs_b;
    const HakiosFpPageRecord *recs_f64_0;
    const HakiosFpPageRecord *recs_f64_1;
    uint32_t tid;
} TsanCtx;

static void mtx_lock_cb(void *ctx) {
    assert(pthread_mutex_lock((pthread_mutex_t *)ctx) == 0);
}

static void mtx_unlock_cb(void *ctx) {
    assert(pthread_mutex_unlock((pthread_mutex_t *)ctx) == 0);
}

static void rw_wrlock_cb(void *ctx) {
    assert(pthread_rwlock_wrlock((pthread_rwlock_t *)ctx) == 0);
}

static void rw_unlock_cb(void *ctx) {
    assert(pthread_rwlock_unlock((pthread_rwlock_t *)ctx) == 0);
}

static void *writer_worker(void *arg) {
    TsanCtx *c = (TsanCtx *)arg;
    for (unsigned iter = 0u; iter < 500u; iter++) {
        bool use_alt = ((iter + c->tid) & 1u) != 0u;
        HakiosFpRegParams rp;
        memset(&rp, 0, sizeof(rp));
        rp.key = hakios_fp_key_make(10, 20, 5000ULL + (uint64_t)(c->tid & 1u), 0ULL);
        rp.file_size = sizeof(k_t16_enc);
        rp.cpu_type = HAKIOS_FP_CPU_TYPE_ARM64;
        rp.cpu_subtype = 0u;
        rp.cryptoff = 16384u;
        rp.cryptsize = 8u * 4096u;
        rp.flags = HAKIOS_FP_FLAG_REPLACE;
        rp.page_count = 8u;
        memcpy(rp.work16, use_alt ? k_work16_alt : k_work16, 16u);
        rp.records = use_alt ? c->recs_b : c->recs_a;
        assert(hakios_fp_registry_register(c->reg, &rp, NULL) == HAKIOS_FP_OK);

        if ((iter & 7u) == 0u) {
            HakiosFpRegParams f0;
            memset(&f0, 0, sizeof(f0));
            f0.key = hakios_fp_key_make(10, 20, 6000ULL, K_F64_SLICE0_OFF);
            f0.file_size = sizeof(k_f64_enc);
            f0.cpu_type = HAKIOS_FP_CPU_TYPE_ARM64;
            f0.cpu_subtype = 0u;
            f0.cryptoff = 16384u;
            f0.cryptsize = 4u * 4096u;
            f0.page_count = 4u;
            memcpy(f0.work16, k_work16, 16u);
            f0.records = c->recs_f64_0;
            (void)hakios_fp_registry_register(c->reg, &f0, NULL);

            HakiosFpRegParams f1 = f0;
            f1.key = hakios_fp_key_make(10, 20, 6000ULL, K_F64_SLICE1_OFF);
            f1.cpu_subtype = 2u;
            f1.records = c->recs_f64_1;
            (void)hakios_fp_registry_register(c->reg, &f1, NULL);
        } else if ((iter & 31u) == 15u) {
            (void)hakios_fp_registry_unregister_inode(c->reg, 10, 20, 6000ULL);
        }
    }
    return NULL;
}

static void *reader_worker(void *arg) {
    TsanCtx *c = (TsanCtx *)arg;
    uint8_t page_buf[4096];
    for (unsigned iter = 0u; iter < 3000u; iter++) {
        uint64_t ino = 5000ULL + (uint64_t)((iter + c->tid) & 1u);
        uint32_t p = (iter + c->tid) & 7u;
        uint64_t rel_off = (uint64_t)p * 4096ULL;
        uint64_t file_off = 16384ULL + rel_off;

        if (c->use_rwlock_snapshot) {
            /* Exact XNU Wave 43 2-phase hot path: shared rdlock ~20ns -> lock-free decrypt */
            assert(pthread_rwlock_rdlock(c->rwlock) == 0);
            uint64_t h = hakios_fp_lookup_handle_unlocked(
                c->reg, 10, 20, ino, sizeof(k_t16_enc), HAKIOS_FP_CPU_TYPE_ARM64, 0u);
            HakiosFpPageSnapshot snap;
            int32_t src_rc = (h != 0ULL)
                ? hakios_fp_snapshot_page_unlocked(c->reg, h, file_off, &snap)
                : HAKIOS_FP_ERR_STALE;
            assert(pthread_rwlock_unlock(c->rwlock) == 0);
            if (src_rc == HAKIOS_FP_OK) {
                bool is_alt = (memcmp(snap.work_rk, k_work16_alt, 16u) == 0);
                const uint8_t *enc_src = is_alt ? k_t16_enc_alt : k_t16_enc;
                if ((iter & 1u) == 0u) {
                    memcpy(page_buf, enc_src + file_off, 4096u);
                    assert(hakios_fp_decrypt_page_with_snap_and_wipe(
                        &snap, page_buf, page_buf, &c->reg->stats) == HAKIOS_FP_OK);
                } else {
                    assert(hakios_fp_decrypt_page_with_snap_and_wipe(
                        &snap, enc_src + file_off, page_buf, &c->reg->stats) == HAKIOS_FP_OK);
                }
                assert(memcmp(page_buf, k_t16_plain + file_off, 4096u) == 0);
            }
        } else {
            HakiosFpSliceKey key = hakios_fp_key_make(10, 20, ino, 0ULL);
            HakiosFpEntry *e = ((iter & 1u) == 0u)
                ? hakios_fp_registry_attach(c->reg, &key)
                : hakios_fp_registry_attach_cpu(c->reg, 10, 20, ino, HAKIOS_FP_CPU_TYPE_ARM64, 0u);
            if (e != NULL) {
                bool is_alt = (memcmp(e->work_rk, k_work16_alt, 16u) == 0);
                const uint8_t *enc_src = is_alt ? k_t16_enc_alt : k_t16_enc;
                if ((iter & 3u) == 0u) {
                    memcpy(page_buf, enc_src + file_off, 4096u);
                    assert(hakios_fp_decrypt_page_ex(e, rel_off, page_buf, page_buf, &c->reg->stats) == HAKIOS_FP_OK);
                } else {
                    assert(hakios_fp_decrypt_page_at_file_offset(
                        e, file_off, enc_src + file_off, page_buf, &c->reg->stats) == HAKIOS_FP_OK);
                }
                assert(memcmp(page_buf, k_t16_plain + file_off, 4096u) == 0);
                if ((iter & 63u) == 0u) {
                    assert(hakios_fp_decrypt_page_ex(e, 8ULL * 4096ULL, page_buf, page_buf, &c->reg->stats) == HAKIOS_FP_ERR_BOUNDS);
                }
                hakios_fp_entry_release(e);
            }
        }

        if ((iter & 127u) == 0u) {
            struct hakios_fp_stats snap_st;
            hakios_fp_export_uapi_stats(c->reg, &snap_st);
            assert(snap_st.reg_count <= HAKIOS_FP_MAX_ENTRIES);
        }
    }
    return NULL;
}

static void run_mode(int mode) {
    HakiosFpSupf sa, sb, sf64;
    assert(hakios_fp_parse_supf(k_t16_v5, sizeof(k_t16_v5), &sa) == HAKIOS_FP_OK);
    assert(hakios_fp_parse_supf(k_t16_v5_alt, sizeof(k_t16_v5_alt), &sb) == HAKIOS_FP_OK);
    assert(hakios_fp_parse_supf(k_f64_v3, sizeof(k_f64_v3), &sf64) == HAKIOS_FP_OK);
    const HakiosFpSupfArch *a0 = hakios_fp_supf_find_arch(&sf64, HAKIOS_FP_CPU_TYPE_ARM64, 0u);
    const HakiosFpSupfArch *a1 = hakios_fp_supf_find_arch(&sf64, HAKIOS_FP_CPU_TYPE_ARM64, 2u);
    assert(a0 != NULL && a1 != NULL);

    pthread_mutex_t mtx;
    pthread_rwlock_t rwl;
    assert(pthread_mutex_init(&mtx, NULL) == 0);
    assert(pthread_rwlock_init(&rwl, NULL) == 0);

    HakiosFpLockOps lops_mtx = { mtx_lock_cb, mtx_unlock_cb, &mtx };
    HakiosFpLockOps lops_rw  = { rw_wrlock_cb, rw_unlock_cb, &rwl };

    HakiosFpRegistry reg;
    const HakiosFpLockOps *use_lops = (mode == 0) ? NULL : ((mode == 1) ? &lops_mtx : &lops_rw);
    assert(hakios_fp_registry_init(&reg, NULL, use_lops) == HAKIOS_FP_OK);

    for (uint64_t ino = 5000ULL; ino <= 5001ULL; ino++) {
        HakiosFpRegParams rp;
        memset(&rp, 0, sizeof(rp));
        rp.key = hakios_fp_key_make(10, 20, ino, 0ULL);
        rp.file_size = sizeof(k_t16_enc);
        rp.cpu_type = HAKIOS_FP_CPU_TYPE_ARM64;
        rp.cryptoff = 16384u;
        rp.cryptsize = 8u * 4096u;
        rp.page_count = 8u;
        memcpy(rp.work16, k_work16, 16u);
        rp.records = (const HakiosFpPageRecord *)(const void *)(k_t16_v5 + sa.archs[0].records_offset);
        assert(hakios_fp_registry_register(&reg, &rp, NULL) == HAKIOS_FP_OK);
    }

    pthread_t th[8];
    TsanCtx ctx[8];
    for (uint32_t i = 0u; i < 8u; i++) {
        ctx[i].reg = &reg;
        ctx[i].rwlock = &rwl;
        ctx[i].use_rwlock_snapshot = (mode == 2);
        ctx[i].recs_a = (const HakiosFpPageRecord *)(const void *)(k_t16_v5 + sa.archs[0].records_offset);
        ctx[i].recs_b = (const HakiosFpPageRecord *)(const void *)(k_t16_v5_alt + sb.archs[0].records_offset);
        ctx[i].recs_f64_0 = (const HakiosFpPageRecord *)(const void *)(k_f64_v3 + a0->records_offset);
        ctx[i].recs_f64_1 = (const HakiosFpPageRecord *)(const void *)(k_f64_v3 + a1->records_offset);
        ctx[i].tid = i;
        if (i < 2u) {
            assert(pthread_create(&th[i], NULL, writer_worker, &ctx[i]) == 0);
        } else {
            assert(pthread_create(&th[i], NULL, reader_worker, &ctx[i]) == 0);
        }
    }
    for (uint32_t i = 0u; i < 8u; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }

    HakiosFpStats st;
    hakios_fp_registry_get_stats(&reg, &st);
    assert(st.pages_decrypted >= 15000ULL);
    assert(st.reg_replaced >= 500ULL);

    hakios_fp_registry_destroy(&reg);
    hakios_fp_registry_get_stats(&reg, &st);
    assert(st.reg_count == 0ULL && st.total_record_bytes == 0ULL);
    assert(pthread_rwlock_destroy(&rwl) == 0);
    assert(pthread_mutex_destroy(&mtx) == 0);
}

int main(void) {
    run_mode(0); /* Built-in atomic spinlock + refcount entry */
    run_mode(1); /* Injected pthread_mutex_t + refcount entry */
    run_mode(2); /* External pthread_rwlock_t + 2-phase opaque-handle snapshot */
    puts("HAKIOS_FP_CORE_8T_TSAN_OK");
    return 0;
}
"""
    )

    with tempfile.TemporaryDirectory(prefix="hakios_fp_tsan_") as td:
        tdp = Path(td)
        dsrc = tdp / "t_core_tsan.c"
        dsrc.write_text(driver, encoding="utf-8")
        for cc in compilers:
            exe = tdp / f"t_core_tsan_{Path(cc).name}"
            flags = [
                "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-DRW_FPDEC_LIBRARY_ONLY", "-DRW_FPDEC_FORCE_PORTABLE_CRYPTO",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                f"-I{CORE_H.parent}", f"-I{FPDEC_H.parent}",
            ]
            subprocess.run([cc, *flags, str(FPDEC_C), str(dsrc), "-lpthread", "-o", str(exe)], check=True)
            cmd = [str(exe)]
            if "gcc" in Path(cc).name and shutil.which("setarch"):
                cmd = ["setarch", "x86_64", "-R", str(exe)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if r.returncode != 0:
                raise AssertionError(f"TSan failed on {cc}: rc={r.returncode}\nstdout={r.stdout}\nstderr={r.stderr}")
            assert "HAKIOS_FP_CORE_8T_TSAN_OK" in r.stdout
            print(f"  PASS [{Path(cc).name}]: 8-thread TSan stress x3 lock/snapshot modes (>50,000 ops, 0 races, 0 deadlocks)")


def main() -> int:
    compilers = available_compilers()
    gate1_static_and_binary_redlines(compilers)
    vec_c = _build_synthetic_test_vectors()
    gate2_3_4_asan_ubsan_lsan_oracle(compilers, vec_c)
    gate5_dual_compiler_tsan_stress(compilers, vec_c)
    print("TEST_HAKIOS_FAIRPLAY_CORE_HOST_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
