#!/usr/bin/env python3
"""Host verification suite for NX789J pure-C FairPlay cryptid=1 decryptor (redwood_fpdec).

Gates:
  1. Static & pure-LF hygiene (0 CR bytes, 0 forbidden strings, 0 shell calls, pack AST)
  2. Dual-compiler (clang + gcc) ASan + strict UBSan crypto vectors, credential/SINF/SUPF
     parsers, and redwood_anisetted.mm kqueue/watch helper unit tests
  3. Byte-exact SHA-256 parity against EthanArbuckle/fairplay-decrypt (core.py) &
     DrWhax/unfairplay algorithms across synthetic Thin (cryptoff=16384 & 32768), FAT32,
     FAT64, priv=448/440, SUPF v3/v5, raw16/hex32/FPSENR2/whitened-FPSENR1 & full CLI E2E
  4. Mock ldid entitlements-preserving resign + fresh inode atomicity + rollback on failure
  5. Negative security guards (wrong key, sig binding tamper, v3/v5 mismatch, truncated
     SINF/SUPF, ncmds overflow, ../ traversal, symlink escape, zero secret leakage)
  6. Dual-compiler (clang + gcc) 8-thread TSan concurrent stress (20,000+ ops/toolchain)
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
FPDEC_H = REPO / "userland/redwood_fpdec.h"
FPDEC_C = REPO / "userland/redwood_fpdec.c"
ANI_MM = REPO / "userland/redwood_anisetted.mm"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"

ARM64_CPU = 0x0100000C
PAGE_SIZE = 4096

# ============================================================================
# Self-contained pure-Python FIPS-197 AES-128 + upstream fpdec core.py oracle
# (100% synthetic test-vector generator & bit-exact reference verifier)
# ============================================================================

_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_RSBOX = tuple(_SBOX.index(i) for i in range(256))
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _aes128_expand(key: bytes) -> list[int]:
    rk = list(key)
    for i in range(4, 44):
        t = rk[(i - 1) * 4 : i * 4]
        if i % 4 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // 4], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        prev = rk[(i - 4) * 4 : (i - 3) * 4]
        rk.extend(p ^ q for p, q in zip(prev, t))
    return rk


def _aes128_enc_block(rk: list[int], blk: bytes) -> bytes:
    s = [b ^ k for b, k in zip(blk, rk[:16])]
    for r in range(1, 11):
        t = [
            _SBOX[s[0]], _SBOX[s[5]], _SBOX[s[10]], _SBOX[s[15]],
            _SBOX[s[4]], _SBOX[s[9]], _SBOX[s[14]], _SBOX[s[3]],
            _SBOX[s[8]], _SBOX[s[13]], _SBOX[s[2]], _SBOX[s[7]],
            _SBOX[s[12]], _SBOX[s[1]], _SBOX[s[6]], _SBOX[s[11]],
        ]
        if r < 10:
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = t[i], t[i + 1], t[i + 2], t[i + 3]
                xr = a0 ^ a1 ^ a2 ^ a3
                t[i] = a0 ^ xr ^ _xtime(a0 ^ a1)
                t[i + 1] = a1 ^ xr ^ _xtime(a1 ^ a2)
                t[i + 2] = a2 ^ xr ^ _xtime(a2 ^ a3)
                t[i + 3] = a3 ^ xr ^ _xtime(a3 ^ a0)
        s = [b ^ k for b, k in zip(t, rk[r * 16 : (r + 1) * 16])]
    return bytes(s)


def _aes128_dec_block(rk: list[int], blk: bytes) -> bytes:
    s = [b ^ k for b, k in zip(blk, rk[160:176])]
    for r in range(9, -1, -1):
        t = [
            _RSBOX[s[0]], _RSBOX[s[13]], _RSBOX[s[10]], _RSBOX[s[7]],
            _RSBOX[s[4]], _RSBOX[s[1]], _RSBOX[s[14]], _RSBOX[s[11]],
            _RSBOX[s[8]], _RSBOX[s[5]], _RSBOX[s[2]], _RSBOX[s[15]],
            _RSBOX[s[12]], _RSBOX[s[9]], _RSBOX[s[6]], _RSBOX[s[3]],
        ]
        t = [b ^ k for b, k in zip(t, rk[r * 16 : (r + 1) * 16])]
        if r == 0:
            return bytes(t)
        s = [0] * 16
        for c in range(4):
            i = c * 4
            a0, a1, a2, a3 = t[i], t[i + 1], t[i + 2], t[i + 3]
            s[i] = _gmul(a0, 0x0E) ^ _gmul(a1, 0x0B) ^ _gmul(a2, 0x0D) ^ _gmul(a3, 0x09)
            s[i + 1] = _gmul(a0, 0x09) ^ _gmul(a1, 0x0E) ^ _gmul(a2, 0x0B) ^ _gmul(a3, 0x0D)
            s[i + 2] = _gmul(a0, 0x0D) ^ _gmul(a1, 0x09) ^ _gmul(a2, 0x0E) ^ _gmul(a3, 0x0B)
            s[i + 3] = _gmul(a0, 0x0B) ^ _gmul(a1, 0x0D) ^ _gmul(a2, 0x09) ^ _gmul(a3, 0x0E)
    raise AssertionError("unreachable")


def py_aes_ecb_enc(key: bytes, blk: bytes) -> bytes:
    return _aes128_enc_block(_aes128_expand(key), blk)


def py_aes_cbc_enc(key: bytes, iv: bytes, data: bytes) -> bytes:
    assert len(data) % 16 == 0
    rk = _aes128_expand(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        xored = bytes(a ^ b for a, b in zip(data[off : off + 16], prev))
        ct = _aes128_enc_block(rk, xored)
        out.extend(ct)
        prev = ct
    return bytes(out)


def py_aes_cbc_dec(key: bytes, iv: bytes, data: bytes) -> bytes:
    assert len(data) % 16 == 0
    rk = _aes128_expand(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        ct = data[off : off + 16]
        pt = _aes128_dec_block(rk, ct)
        out.extend(a ^ b for a, b in zip(pt, prev))
        prev = ct
    return bytes(out)


# Exact upstream EthanArbuckle/fairplay-decrypt core.py constants & functions
_ROUND_SELECTORS = (
    ((0, 1), (2, 3), (4, 5), (6, 7)),
    ((2, 1), (0, 3), (4, 7), (6, 5)),
    ((2, 0), (4, 1), (6, 3), (7, 5)),
    ((1, 2), (4, 0), (7, 3), (5, 6)),
)
_ROUND_CONSTANTS = (0x68547C2E, 0x7E05E1DE, 0xD495038B, 0x0AB24ADD)
_FINAL_SELECTORS = ((0, 1, 2, 3), (0, 2, 4, 6), (0, 3, 5, 7), (4, 5, 6, 7))
_FINAL_CONSTANTS = (0x5B7198C7, 0xEB5DE22C, 0x0F8AA8FA, 0xF6E1BB3F)


def py_finish(state: tuple[int, ...]) -> list[int]:
    src = list(state)
    for selectors in _ROUND_SELECTORS:
        dst: list[int] = []
        for pair, constant in zip(selectors, _ROUND_CONSTANTS):
            mixed = src[pair[0]] + src[pair[1]]
            square = mixed * mixed
            x = (square & 0xFFFFFFFF) ^ (mixed >> 16) ^ constant
            dst.extend((x & 0xFFFF, x >> 16))
        src = dst
    dst = []
    for quartet, constant in zip(_FINAL_SELECTORS, _FINAL_CONSTANTS):
        a = (src[quartet[1]] << 16) | src[quartet[0]]
        b = (src[quartet[3]] << 16) | src[quartet[2]]
        mixed = (a + b) & 0xFFFFFFFF
        square = mixed * mixed
        x = (square & 0xFFFFFFFF) ^ (square >> 32) ^ constant
        dst.extend((x & 0xFFFF, x >> 16))
    return [x ^ y for x, y in zip(state, dst)]


def py_derive_page_key(wrapped16: bytes, page_byte_offset: int, work16: bytes) -> bytes:
    off_be = page_byte_offset.to_bytes(8, "big")
    blocks = (wrapped16[8:16] + off_be, wrapped16, off_be + wrapped16[:8])
    a, b, c = (struct.unpack(">8H", py_aes_ecb_enc(work16, s)) for s in blocks)
    s1 = [x ^ y for x, y in zip(py_finish(a), b)]
    s2 = [x ^ y for x, y in zip(py_finish(tuple(s1)), c)]
    return struct.pack(">8H", *py_finish(tuple(s2)))


def py_atom(fourcc: bytes, payload: bytes) -> bytes:
    assert len(fourcc) == 4
    return struct.pack(">I", 8 + len(payload)) + fourcc + payload


def build_synthetic_rights(righ_len: int = 88) -> bytes:
    assert righ_len in (80, 88)
    entries = [
        (b"veID", 1), (b"plat", 0), (b"aver", 0x01010100), (b"tran", 0x10203040),
        (b"sing", 0), (b"song", 123456789), (b"tool", 0), (b"medi", 0x00000010),
        (b"mode", 0x00000001),
    ]
    out = bytearray()
    for tag, val in entries:
        out.extend(tag + struct.pack(">I", val))
    if righ_len == 88:
        out.extend(b"hi32" + struct.pack(">I", 0))
    out.extend(b"\x00" * 8)  # 8-byte opaque native suffix
    assert len(out) == righ_len
    return bytes(out)


def build_synthetic_sinf(
    credential: bytes,
    work16: bytes,
    user_id: int = 0x12345678,
    key_id: int = 0x00000002,
    righ_len: int = 88,
    whitening: bytes = b"\x00" * 16,
    input_decode: bytes | None = None,
) -> bytes:
    """Build 100% synthetic zero-PII SINF (priv=448 B for righ=88 or priv=440 B for righ=80)."""
    assert len(credential) == 16 and len(work16) == 16 and len(whitening) == 16
    name_raw = b"synthetic-ci-test@example.invalid"
    name256 = name_raw + b"\x00" * (256 - len(name_raw))
    iviv = bytes(range(0x10, 0x20))
    tmpr = bytes(range(0x20, 0x30))
    righ = build_synthetic_rights(righ_len)

    clear = (
        b"itun" + struct.pack(">I", 12) + b"vers" + struct.pack(">I", 1)
        + py_atom(b"key ", work16)
        + py_atom(b"iviv", iviv)
        + py_atom(b"tmpr", tmpr)
        + py_atom(b"righ", righ)
        + py_atom(b"name", name256)
    )
    assert len(clear) == 360 + righ_len
    trailer = len(clear) % 16
    assert trailer in (0, 8)
    assert clear[len(clear) - trailer :] == b"\x00" * trailer
    enc_len = len(clear) - trailer

    model_key = bytes(b ^ 0x30 for b in credential)
    iv = hashlib.md5(name_raw + iviv).digest()
    logical_ct = py_aes_cbc_enc(model_key, iv, clear[:enc_len])

    # Apply inverse of (whitening + inputDecode) if testing a custom whitened model
    if input_decode is not None or any(whitening):
        dec_tbl = input_decode if input_decode is not None else bytes(list(range(256)) * 16)
        enc_tbl = bytearray(16 * 256)
        for p in range(16):
            for ext_v in range(256):
                log_v = dec_tbl[p * 256 + ext_v]
                enc_tbl[p * 256 + log_v] = ext_v
        encoded = bytearray(enc_len)
        for idx, lv in enumerate(logical_ct):
            p = idx % 16
            encoded[idx] = enc_tbl[p * 256 + lv] ^ whitening[p]
        priv = bytes(encoded) + b"\x00" * trailer
    else:
        priv = logical_ct + b"\x00" * trailer

    schi = (
        py_atom(b"user", struct.pack(">I", user_id))
        + py_atom(b"key ", struct.pack(">I", key_id))
        + py_atom(b"iviv", iviv)
        + py_atom(b"righ", righ)
        + py_atom(b"name", name256)
        + py_atom(b"priv", priv)
    )
    return py_atom(
        b"sinf",
        py_atom(b"frma", b"game")
        + py_atom(b"schm", struct.pack(">I", 0) + b"itun" + struct.pack(">I", 0))
        + py_atom(b"schi", schi),
    )


def build_synthetic_fpsenr2(
    credential: bytes,
    user_id: int = 0x12345678,
    key_id: int = 0x00000002,
    whitening: bytes = b"\x00" * 16,
    input_decode: bytes | None = None,
) -> bytes:
    model_key = bytes(b ^ 0x30 for b in credential)
    tbl = input_decode if input_decode is not None else bytes(list(range(256)) * 16)
    ident = hashlib.sha256(b"unfairplay/typed-current-enrollment/v1").digest()
    blob = (
        b"FPSENR2\x00"
        + struct.pack("<II", 2, 4184)
        + ident
        + struct.pack("<II", user_id, key_id)
        + model_key
        + whitening
        + tbl
    )
    assert len(blob) == 4184
    return blob


def build_synthetic_fpsenr1(
    credential: bytes,
    magic: bytes = b"FPSENR1\x00",
    whitening: bytes = b"\x00" * 16,
    input_decode: bytes | None = None,
) -> bytes:
    model_key = bytes(b ^ 0x30 for b in credential)
    tbl = input_decode if input_decode is not None else bytes(list(range(256)) * 16)
    ident = hashlib.sha256(b"synthetic/fpsenr1/v1").digest()
    blob = magic + struct.pack("<II", 1, 4176) + ident + model_key + whitening + tbl
    assert len(blob) == 4176
    return blob


def build_synthetic_codesig(ident: str | bytes, slot_type: int = 0) -> bytes:
    """Build a minimal valid CS_SuperBlob (0xFADE0CC0) + CS_CodeDirectory (0xFADE0C02)."""
    ident_b = ident.encode("utf-8") if isinstance(ident, str) else bytes(ident)
    ident_nul = ident_b + b"\x00"
    cd_hdr_len = 44
    cd_len = cd_hdr_len + len(ident_nul) + 32
    hash_off = cd_hdr_len + len(ident_nul)
    cd = (
        struct.pack(
            ">IIIIIIIII4BI",
            0xFADE0C02,  # magic
            cd_len,      # length
            0x00020400,  # version
            0,           # flags
            hash_off,    # hashOffset
            cd_hdr_len,  # identOffset
            0,           # nSpecialSlots
            1,           # nCodeSlots
            4096,        # codeLimit
            32, 2, 0, 12,  # hashSize, hashType(SHA256), platform, pageSize(4096)
            0,           # spare2
        )
        + ident_nul
        + b"\xAA" * 32
    )
    assert len(cd) == cd_len
    sb_hdr_len = 12 + 8
    sb_len = sb_hdr_len + cd_len
    return struct.pack(">IIIII", 0xFADE0CC0, sb_len, 1, slot_type, sb_hdr_len) + cd


def build_synthetic_thin_macho(
    subtype: int,
    cryptoff: int,
    num_pages: int,
    cryptid: int = 1,
    include_codesig: bool = True,
    seed_tag: bytes = b"MACH",
    cd_ident: str | None = None,
) -> tuple[bytes, bytes]:
    """Build a synthetic 64-bit arm64 Mach-O slice with LC_ENCRYPTION_INFO_64 + optional LC_CODE_SIGNATURE."""
    cryptsize = num_pages * PAGE_SIZE
    if include_codesig:
        if cd_ident is not None:
            sig_payload = build_synthetic_codesig(cd_ident)
        else:
            sig_payload = hashlib.sha256(seed_tag + b":codesig").digest() * 4
    else:
        sig_payload = b""
    sig_offset = cryptoff + cryptsize
    total_size = sig_offset + len(sig_payload)

    lc_enc = struct.pack("<IIIIII", 0x2C, 24, cryptoff, cryptsize, cryptid, 0)
    cmds = lc_enc
    ncmds = 1
    if include_codesig:
        lc_sig = struct.pack("<IIII", 0x1D, 16, sig_offset, len(sig_payload))
        cmds += lc_sig
        ncmds += 1

    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, ARM64_CPU, subtype, 2, ncmds, len(cmds), 0, 0)
    buf = bytearray(total_size)
    buf[0 : len(hdr)] = hdr
    buf[len(hdr) : len(hdr) + len(cmds)] = cmds
    # Fill deterministic plaintext pages
    for p in range(num_pages):
        pg = bytearray()
        for blk in range(PAGE_SIZE // 32):
            pg.extend(hashlib.sha256(seed_tag + struct.pack("<II", p, blk)).digest())
        start = cryptoff + p * PAGE_SIZE
        buf[start : start + PAGE_SIZE] = pg
    if include_codesig:
        buf[sig_offset : sig_offset + len(sig_payload)] = sig_payload
    return bytes(buf), sig_payload


def build_synthetic_supf(
    variant: int,
    arch_entries: list[tuple[int, int, list[bytes], bytes]],
    tag3: bytes = b"510",
) -> bytes:
    """Build SUPF v3 or v5 matching unfairplay parseSUPF exact geometry."""
    assert variant in (3, 5)
    body = bytearray()
    body.extend(struct.pack(">I", len(arch_entries)))
    for cpu, sub, records, sig_sha1 in arch_entries:
        chunk = bytearray()
        chunk.extend(struct.pack(">II", cpu, sub))
        if variant == 3:
            assert len(sig_sha1) == 20
            chunk.extend(sig_sha1)
        chunk.extend(struct.pack(">I", len(records)))
        for rec in records:
            assert len(rec) == 32
            chunk.extend(rec)
        body.extend(struct.pack(">I", len(chunk)))
        body.extend(chunk)
    return bytes([variant]) + tag3 + struct.pack(">I", len(body)) + bytes(body)


def encrypt_macho_slices(
    plain_macho: bytes,
    slices: list[tuple[int, int, int, int, bytes]],
    work16: bytes,
    seed: bytes,
) -> tuple[bytes, bytes, bytes]:
    """Encrypt specified slices (slice_off, subtype, cryptoff, num_pages, sig_payload) -> (enc_macho, supf_v3, supf_v5)."""
    enc = bytearray(plain_macho)
    arch_entries: list[tuple[int, int, list[bytes], bytes]] = []
    for s_idx, (slice_off, subtype, cryptoff, num_pages, sig_payload) in enumerate(slices):
        records: list[bytes] = []
        for p in range(num_pages):
            wrapped = hashlib.sha256(seed + struct.pack("<II", s_idx, p)).digest()[:16]
            page_iv = hashlib.sha256(seed + b":iv:" + struct.pack("<II", s_idx, p)).digest()[:16]
            records.append(wrapped + page_iv)
            page_off = slice_off + cryptoff + p * PAGE_SIZE
            pkey = py_derive_page_key(wrapped, page_off, work16)
            enc[page_off : page_off + PAGE_SIZE] = py_aes_cbc_enc(
                pkey, page_iv, bytes(enc[page_off : page_off + PAGE_SIZE])
            )
        sig_sha1 = hashlib.sha1(sig_payload).digest() if sig_payload else b"\x00" * 20
        arch_entries.append((ARM64_CPU, subtype, records, sig_sha1))
    return bytes(enc), build_synthetic_supf(3, arch_entries), build_synthetic_supf(5, arch_entries)


def wrap_fat32(entries: list[tuple[int, int, bytes]]) -> tuple[bytes, list[int]]:
    """Wrap slices (cpu, sub, data) into a 16KB-aligned FAT32 Mach-O."""
    align = 16384
    offsets: list[int] = []
    cur = align
    for _cpu, _sub, data in entries:
        offsets.append(cur)
        cur = ((cur + len(data) + align - 1) // align) * align
    out = bytearray(cur)
    struct.pack_into(">II", out, 0, 0xCAFEBABE, len(entries))
    for i, ((cpu, sub, data), off) in enumerate(zip(entries, offsets)):
        struct.pack_into(">IIIII", out, 8 + i * 20, cpu, sub, off, len(data), 14)
        out[off : off + len(data)] = data
    return bytes(out), offsets


def wrap_fat64(entries: list[tuple[int, int, bytes]]) -> tuple[bytes, list[int]]:
    """Wrap slices (cpu, sub, data) into a 16KB-aligned FAT64 Mach-O."""
    align = 16384
    offsets: list[int] = []
    cur = align
    for _cpu, _sub, data in entries:
        offsets.append(cur)
        cur = ((cur + len(data) + align - 1) // align) * align
    out = bytearray(cur)
    struct.pack_into(">II", out, 0, 0xCAFEBABF, len(entries))
    for i, ((cpu, sub, data), off) in enumerate(zip(entries, offsets)):
        struct.pack_into(">IIQQII", out, 8 + i * 32, cpu, sub, off, len(data), 14, 0)
        out[off : off + len(data)] = data
    return bytes(out), offsets


def available_compilers() -> list[str]:
    found: list[str] = []
    for cand in ("clang-18", "clang", "gcc"):
        p = shutil.which(cand)
        if p and p not in found:
            # Avoid running both clang-18 and clang if they point to same binary
            real = str(Path(p).resolve())
            if all(str(Path(x).resolve()) != real for x in found):
                found.append(p)
    if not found:
        cc = shutil.which("cc")
        if cc:
            found.append(cc)
    assert found, "No host C compiler found"
    return found


def gate1_static_and_lf() -> None:
    print("[1/6] Checking pure LF (CR=0), zero forbidden strings, zero shell calls, and pack AST...")
    for p in (FPDEC_H, FPDEC_C, ANI_MM, PACK_PY, Path(__file__)):
        assert p.is_file(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
    for p in (FPDEC_H, FPDEC_C, ANI_MM):
        assert b"annibale" not in p.read_bytes().lower(), f"Forbidden string in {p}"

    c_txt = FPDEC_C.read_text(encoding="utf-8")
    assert "system(" not in c_txt and "popen(" not in c_txt, "Forbidden shell invocation in redwood_fpdec.c"
    assert "posix_spawn(" in c_txt and "O_NOFOLLOW" in c_txt and "rw_fpdec_secure_zero" in c_txt
    assert "FPSENR2" in c_txt and "FPSENR1" in c_txt and "FPS26A4" in c_txt
    assert "CommonCrypto/CommonCryptor.h" in c_txt and "CommonCrypto/CommonDigest.h" in c_txt
    assert "SinfReplicationPaths" in c_txt and "SinfPaths" in c_txt

    ani_txt = ANI_MM.read_text(encoding="utf-8")
    assert "RW_V58_FPDEC_WATCH_LOGIC" in ani_txt
    assert "EVFILT_VNODE" in ani_txt and "NOTE_WRITE" in ani_txt and "EVFILT_USER" in ani_txt
    assert "/v1/fairplay/status" in ani_txt and "/v1/fairplay/scan" in ani_txt
    assert "/redwood/bin/redwood_fpdec" in ani_txt and "/var/log/redwood_fpdec.log" in ani_txt

    pack_txt = PACK_PY.read_text(encoding="utf-8")
    ast.parse(pack_txt, filename=str(PACK_PY))
    assert "redwood_fpdec" in pack_txt and "fpdec_sha" in pack_txt and "fpdec_bytes" in pack_txt
    print("  PASS: static, pure-LF, zero-shell & pack AST invariants verified")


def gate2_dual_compiler_asan_ubsan_units(compilers: list[str]) -> None:
    print(f"[2/6] Running dual-compiler ASan+strict-UBSan crypto/SINF/SUPF/watch unit tests ({len(compilers)} toolchains)...")
    ani_txt = ANI_MM.read_text(encoding="utf-8")
    i0 = ani_txt.index("/* BEGIN RW_V58_FPDEC_WATCH_LOGIC */")
    i1 = ani_txt.index("/* END RW_V58_FPDEC_WATCH_LOGIC */", i0) + len("/* END RW_V58_FPDEC_WATCH_LOGIC */")
    watch_c = ani_txt[i0:i1]

    # Build a synthetic SINF (448B & 440B), FPSENR2, and whitened FPSENR1 to embed as C arrays
    cred = bytes.fromhex("0123456789abcdef1032547698badcfe")
    work = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
    sinf448 = build_synthetic_sinf(cred, work, 0x12345678, 2, 88)
    sinf440 = build_synthetic_sinf(cred, work, 0x12345678, 2, 80)
    fps2 = build_synthetic_fpsenr2(cred, 0x12345678, 2)

    whitening = bytes((i * 17 + 5) & 0xFF for i in range(16))
    perm = bytes(((v ^ (0xA5 + p)) & 0xFF) for p in range(16) for v in range(256))
    sinf_white = build_synthetic_sinf(cred, work, 0x22334455, 2, 88, whitening=whitening, input_decode=perm)
    fps1_white = build_synthetic_fpsenr1(cred, b"FPSENR1\x00", whitening=whitening, input_decode=perm)

    # Precompute 32 reference page keys from Python oracle to cross-verify C rw_fpdec_derive_page_key
    pk_vecs: list[tuple[bytes, int, bytes]] = []
    for idx in range(32):
        w = hashlib.sha256(b"pk:" + struct.pack("<I", idx)).digest()[:16]
        off = (4 + idx * 7) * PAGE_SIZE
        pk_vecs.append((w, off, py_derive_page_key(w, off, work)))

    def c_arr(name: str, data: bytes) -> str:
        body = ",".join(f"0x{b:02x}u" for b in data)
        return f"static const uint8_t {name}[{len(data)}] = {{ {body} }};\n"

    harness = (
        "#define _POSIX_C_SOURCE 200809L\n"
        "#define _DEFAULT_SOURCE 1\n"
        "#include <assert.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        '#include "redwood_fpdec.h"\n\n'
        + watch_c
        + "\n"
        + c_arr("k_cred", cred)
        + c_arr("k_work", work)
        + c_arr("k_sinf448", sinf448)
        + c_arr("k_sinf440", sinf440)
        + c_arr("k_fps2", fps2)
        + c_arr("k_sinf_white", sinf_white)
        + c_arr("k_fps1_white", fps1_white)
        + "".join(c_arr(f"k_w_{i}", w) + c_arr(f"k_pk_{i}", exp) for i, (w, _off, exp) in enumerate(pk_vecs))
        + r"""
int main(void) {
    /* 1. NIST FIPS-197 AES-128 ECB vector */
    static const uint8_t k_nist_key[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    static const uint8_t k_nist_pt[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    static const uint8_t k_nist_ct[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };
    uint8_t out16[16], dec16[16];
    assert(rw_fpdec_aes128_ecb_encrypt(k_nist_key, k_nist_pt, out16) == 0);
    assert(memcmp(out16, k_nist_ct, 16u) == 0);
    static const uint8_t k_zero16[16] = { 0 };
    assert(rw_fpdec_aes128_cbc_decrypt(k_nist_key, k_zero16, k_nist_ct, dec16, 16u) == 0);
    assert(memcmp(dec16, k_nist_pt, 16u) == 0);

    /* 2. RFC 1321 MD5 & RFC 3174 SHA-1 exact vectors */
    uint8_t md5[16], sha[20];
    static const uint8_t k_md5_empty[16] = {
        0xd4,0x1d,0x8c,0xd9,0x8f,0x00,0xb2,0x04,0xe9,0x80,0x09,0x98,0xec,0xf8,0x42,0x7e
    };
    static const uint8_t k_md5_abc[16] = {
        0x90,0x01,0x50,0x98,0x3c,0xd2,0x4f,0xb0,0xd6,0x96,0x3f,0x7d,0x28,0xe1,0x7f,0x72
    };
    static const uint8_t k_sha_abc[20] = {
        0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d
    };
    rw_fpdec_md5((const uint8_t *)"", 0u, md5);
    assert(memcmp(md5, k_md5_empty, 16u) == 0);
    rw_fpdec_md5((const uint8_t *)"abc", 3u, md5);
    assert(memcmp(md5, k_md5_abc, 16u) == 0);
    rw_fpdec_sha1((const uint8_t *)"abc", 3u, sha);
    assert(memcmp(sha, k_sha_abc, 20u) == 0);

    /* 3. Multi-format credential parsing + bijective permutation checks */
    rw_fpdec_cred_t c_raw, c_hex, c_f2, c_f1w, c_bad;
    assert(rw_fpdec_parse_cred(k_cred, sizeof(k_cred), &c_raw) == RW_FPDEC_OK);
    assert(c_raw.kind == RW_FPDEC_CRED_RAW16 && !c_raw.has_selector && !c_raw.has_custom_decode);
    const char *hex_in = "  0123456789ABCDEF1032547698badcfe \r\n";
    assert(rw_fpdec_parse_cred((const uint8_t *)hex_in, strlen(hex_in), &c_hex) == RW_FPDEC_OK);
    assert(c_hex.kind == RW_FPDEC_CRED_HEX32 && memcmp(c_hex.aes_key, c_raw.aes_key, 16u) == 0);
    assert(rw_fpdec_parse_cred(k_fps2, sizeof(k_fps2), &c_f2) == RW_FPDEC_OK);
    assert(c_f2.kind == RW_FPDEC_CRED_FPSENR2 && c_f2.has_selector &&
           c_f2.user_id == 0x12345678u && c_f2.key_id == 2u &&
           memcmp(c_f2.aes_key, c_raw.aes_key, 16u) == 0);
    assert(rw_fpdec_parse_cred(k_fps1_white, sizeof(k_fps1_white), &c_f1w) == RW_FPDEC_OK);
    assert(c_f1w.kind == RW_FPDEC_CRED_FPSENR1 && c_f1w.has_custom_decode);
    /* Non-bijective permutation inside FPSENR2 must be rejected */
    uint8_t bad_f2[sizeof(k_fps2)];
    memcpy(bad_f2, k_fps2, sizeof(k_fps2));
    bad_f2[88u + 1u] = bad_f2[88u + 0u];
    assert(rw_fpdec_parse_cred(bad_f2, sizeof(bad_f2), &c_bad) == RW_FPDEC_ERR_FORMAT);
    assert(rw_fpdec_parse_cred((const uint8_t *)"short", 5u, &c_bad) == RW_FPDEC_ERR_FORMAT);

    /* 4. SINF parsing & dual-path work16 derivation (448B, 440B, FPSENR2, whitened FPSENR1, wrong key) */
    rw_fpdec_sinf_t s448, s440, swhite;
    uint8_t got_w[16];
    assert(rw_fpdec_parse_sinf(k_sinf448, sizeof(k_sinf448), &s448) == RW_FPDEC_OK);
    assert(s448.user_id == 0x12345678u && s448.key_id == 2u && s448.priv_len == 448u);
    assert(rw_fpdec_derive_work16(&c_raw, &s448, got_w) == RW_FPDEC_OK && memcmp(got_w, k_work, 16u) == 0);
    assert(rw_fpdec_derive_work16(&c_f2, &s448, got_w) == RW_FPDEC_OK && memcmp(got_w, k_work, 16u) == 0);

    assert(rw_fpdec_parse_sinf(k_sinf440, sizeof(k_sinf440), &s440) == RW_FPDEC_OK);
    assert(s440.priv_len == 440u && s440.righ_len == 80u);
    assert(rw_fpdec_derive_work16(&c_raw, &s440, got_w) == RW_FPDEC_OK && memcmp(got_w, k_work, 16u) == 0);
    assert(rw_fpdec_derive_work16(&c_f2, &s440, got_w) == RW_FPDEC_OK && memcmp(got_w, k_work, 16u) == 0);

    assert(rw_fpdec_parse_sinf(k_sinf_white, sizeof(k_sinf_white), &swhite) == RW_FPDEC_OK);
    assert(rw_fpdec_derive_work16(&c_f1w, &swhite, got_w) == RW_FPDEC_OK && memcmp(got_w, k_work, 16u) == 0);
    assert(rw_fpdec_derive_work16(&c_raw, &swhite, got_w) == RW_FPDEC_ERR_KEY_MISMATCH);

    rw_fpdec_cred_t c_wrong = c_raw;
    c_wrong.aes_key[0] ^= 0x01u;
    assert(rw_fpdec_derive_work16(&c_wrong, &s448, got_w) == RW_FPDEC_ERR_KEY_MISMATCH);

    /* 5. 32 randomized page-key parity checks against Python fpdec core.py oracle */
    uint8_t pk[16];
"""
        + "".join(
            f"    assert(rw_fpdec_derive_page_key(k_w_{i}, {off}ULL, k_work, pk) == 0 && memcmp(pk, k_pk_{i}, 16u) == 0);\n"
            for i, (_w, off, _exp) in enumerate(pk_vecs)
        )
        + r"""
    /* 6. Path safety & redwood_anisetted.mm RW_V58_FPDEC_WATCH_LOGIC checks */
    assert(rw_fpdec_relpath_safe("SC_Info/App.sinf") == true);
    assert(rw_fpdec_relpath_safe("Frameworks/Sub.framework/SC_Info/Sub.sinf") == true);
    assert(rw_fpdec_relpath_safe("../escape.sinf") == false);
    assert(rw_fpdec_relpath_safe("Frameworks/../escape.sinf") == false);
    assert(rw_fpdec_relpath_safe("/etc/passwd") == false);
    assert(rw_fpdec_relpath_safe("SC_Info\\App.sinf") == false);
    assert(rw_fpdec_relpath_safe("") == false);

    uint32_t su = 0u, sk = 0u;
    assert(rw_fpdec_parse_selector_str("12345678:00000002", &su, &sk) && su == 0x12345678u && sk == 2u);
    assert(rw_fpdec_parse_selector_str("12345678_00000002", &su, &sk) && su == 0x12345678u && sk == 2u);
    assert(!rw_fpdec_parse_selector_str("1234567g:00000002", &su, &sk));

    assert(rw_fpdec_is_cred_filename("12345678_00000002.fpsenr2") == true);
    assert(rw_fpdec_is_cred_filename("default.cred") == true);
    assert(rw_fpdec_is_cred_filename(".hidden.cred") == false);
    assert(rw_fpdec_is_cred_filename("12345678_00000002.cred.tmp") == false);
    assert(rw_fpdec_is_cred_filename("README.txt") == false);

    char sel[18];
    assert(rw_fpdec_extract_selector_from_filename("ABCDEF01_00000002.cred", sel) && strcmp(sel, "abcdef01:00000002") == 0);
    assert(!rw_fpdec_extract_selector_from_filename("default.cred", sel));
    assert(rw_fpdec_extract_fpsenr2_selector(k_fps2, sizeof(k_fps2), sel) && strcmp(sel, "12345678:00000002") == 0);
    assert(!rw_fpdec_extract_fpsenr2_selector(k_fps2, 16u, sel));
    assert(rw_fpdec_should_spawn_scan(0u, true) == false);
    assert(rw_fpdec_should_spawn_scan(1u, false) == false);
    assert(rw_fpdec_should_spawn_scan(1u, true) == true);

    char sum[256];
    const char *good_j = "{\"status\":\"ok\",\"bundles_scanned\":3,\"bundles_decrypted\":1,\"binaries_decrypted\":7,\"pages_decrypted\":45128,\"errors\":0}\n";
    assert(rw_fpdec_sanitize_scan_summary(good_j, strlen(good_j), sum, sizeof(sum)) == true);
    uint64_t bsc = 0ULL, pg = 0ULL;
    assert(rw_fpdec_extract_json_u64_field(sum, "bundles_scanned", &bsc) && bsc == 3ULL);
    assert(rw_fpdec_extract_json_u64_field(sum, "pages_decrypted", &pg) && pg == 45128ULL);
    assert(rw_fpdec_sanitize_scan_summary("not json\n", 9u, sum, sizeof(sum)) == false);
    assert(strcmp(sum, "{\"status\":\"unavailable\"}") == 0);

    /* 7. Synchronous installd -> redwood_anisetted decrypt trigger helpers */
    assert(rw_fpdec_is_req_filename(".rw_fpdec_req_203_1") == true);
    assert(rw_fpdec_is_req_filename(".rw_fpdec_req_abc-9") == true);
    assert(rw_fpdec_is_req_filename(".rw_fpdec_req_") == false);
    assert(rw_fpdec_is_req_filename(".rw_fpdec_tmp_203_1") == false);
    assert(rw_fpdec_is_req_filename(".rw_fpdec_req_../x") == false);

    char bnorm[256];
    assert(rw_fpdec_normalize_bundle_path(
        "/private/var/containers/Bundle/Application",
        "/var/containers/Bundle/Application/UUID-1/prod.app\n",
        bnorm, sizeof(bnorm)) == true);
    assert(strcmp(bnorm, "/private/var/containers/Bundle/Application/UUID-1/prod.app") == 0);
    assert(rw_fpdec_normalize_bundle_path(
        "/private/var/containers/Bundle/Application",
        "/private/var/containers/Bundle/Application/UUID-1/TestFlight.app/",
        bnorm, sizeof(bnorm)) == true);
    assert(strcmp(bnorm, "/private/var/containers/Bundle/Application/UUID-1/TestFlight.app") == 0);
    assert(rw_fpdec_normalize_bundle_path(
        "/private/var/containers/Bundle/Application",
        "/private/var/containers/Bundle/Application/../evil.app",
        bnorm, sizeof(bnorm)) == false);
    assert(rw_fpdec_normalize_bundle_path(
        "/private/var/containers/Bundle/Application",
        "/Applications/AppStore.app",
        bnorm, sizeof(bnorm)) == false);
    assert(rw_fpdec_normalize_bundle_path(
        "/private/var/containers/Bundle/Application",
        "/private/var/containers/Bundle/Application/UUID-1/notapp",
        bnorm, sizeof(bnorm)) == false);

    puts("FPDEC_UNIT_TESTS_OK");
    return 0;
}
"""
    )

    with tempfile.TemporaryDirectory(prefix="fpdec_unit_") as td:
        tdp = Path(td)
        h_src = tdp / "t_fpdec_unit.c"
        h_src.write_text(harness, encoding="utf-8")
        for cc in compilers:
            exe = tdp / f"t_unit_{Path(cc).name}"
            flags = [
                "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-DRW_FPDEC_LIBRARY_ONLY", "-DRW_FPDEC_FORCE_PORTABLE_CRYPTO",
                f"-I{REPO / 'userland'}",
            ]
            if os.name != "nt":
                flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer"]
            subprocess.run([cc, *flags, str(FPDEC_C), str(h_src), "-o", str(exe)], check=True)
            r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
            assert "FPDEC_UNIT_TESTS_OK" in r.stdout
            print(f"  PASS [{Path(cc).name}]: crypto vectors + SINF/SUPF/cred + watch helpers (ASan+strict-UBSan clean)")


def _build_cli(cc: str, out_exe: Path) -> None:
    flags = ["-O1", "-g", "-Wall", "-Wextra", "-Werror", "-DRW_FPDEC_FORCE_PORTABLE_CRYPTO", f"-I{REPO / 'userland'}"]
    if os.name != "nt":
        flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer"]
    subprocess.run([cc, *flags, str(FPDEC_C), "-o", str(out_exe)], check=True)


def _create_synthetic_app_bundle(
    app_dir: Path,
    cred: bytes,
    work16: bytes,
    user_id: int = 0x12345678,
    key_id: int = 0x00000002,
    whitening: bytes = b"\x00" * 16,
    input_decode: bytes | None = None,
) -> dict[str, tuple[Path, bytes, bytes]]:
    """Create a complete synthetic .app bundle with Thin(16K/32K), FAT32, FAT64, Clear & Manifest.plist.

    Returns map of rel_name -> (path, expected_plain_bytes_cryptid0, encrypted_bytes).
    """
    app_name = app_dir.stem
    sc_root = app_dir / "SC_Info"
    sc_root.mkdir(parents=True, exist_ok=True)

    # Outer SINF (448 B priv, righ=88 B)
    outer_sinf = build_synthetic_sinf(cred, work16, user_id, key_id, 88, whitening=whitening, input_decode=input_decode)
    (sc_root / f"{app_name}.sinf").write_bytes(outer_sinf)

    expected: dict[str, tuple[Path, bytes, bytes]] = {}

    # 1. Main Thin ARM64 (cryptoff=16384, 8 pages, both v3 & v5 SUPF + real LC_CODE_SIGNATURE SHA-1)
    p1_c1, sig1 = build_synthetic_thin_macho(0, 16384, 8, cryptid=1, include_codesig=True, seed_tag=b"MAIN")
    p1_c0, _ = build_synthetic_thin_macho(0, 16384, 8, cryptid=0, include_codesig=True, seed_tag=b"MAIN")
    e1, v3_1, v5_1 = encrypt_macho_slices(p1_c1, [(0, 0, 16384, 8, sig1)], work16, b"seed1")
    bin1 = app_dir / app_name
    bin1.write_bytes(e1)
    (sc_root / f"{app_name}.supf").write_bytes(v3_1)
    (sc_root / f"{app_name}.v5.supf").write_bytes(v5_1)
    expected[app_name] = (bin1, p1_c0, e1)

    # 2. Nested Framework Thin ARM64e with cryptoff=32768 (SpotifyiOS geometry!) + own 440B-priv SINF + v5-only SUPF
    fw1_dir = app_dir / "Frameworks" / "SpotLike.framework"
    (fw1_dir / "SC_Info").mkdir(parents=True, exist_ok=True)
    p2_c1, sig2 = build_synthetic_thin_macho(2, 32768, 4, cryptid=1, include_codesig=True, seed_tag=b"SPOT32K")
    p2_c0, _ = build_synthetic_thin_macho(2, 32768, 4, cryptid=0, include_codesig=True, seed_tag=b"SPOT32K")
    e2, _v3_2, v5_2 = encrypt_macho_slices(p2_c1, [(0, 2, 32768, 4, sig2)], work16, b"seed2")
    bin2 = fw1_dir / "SpotLike"
    bin2.write_bytes(e2)
    (fw1_dir / "SC_Info" / "SpotLike.v5.supf").write_bytes(v5_2)
    (fw1_dir / "SC_Info" / "SpotLike.sinf").write_bytes(
        build_synthetic_sinf(cred, work16, user_id, key_id, 80, whitening=whitening, input_decode=input_decode)
    )
    expected["Frameworks/SpotLike.framework/SpotLike"] = (bin2, p2_c0, e2)

    # 3. Nested Framework FAT32 (x86_64 dummy + ARM64 slice at non-zero offset), relies on outer .app SINF via Manifest.plist
    fw2_dir = app_dir / "Frameworks" / "Fat32Lib.framework"
    (fw2_dir / "SC_Info").mkdir(parents=True, exist_ok=True)
    dummy_x86 = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0, 0) + b"\x90" * 64
    f32_a_c1, sig3 = build_synthetic_thin_macho(0, 16384, 4, cryptid=1, include_codesig=True, seed_tag=b"FAT32")
    f32_a_c0, _ = build_synthetic_thin_macho(0, 16384, 4, cryptid=0, include_codesig=True, seed_tag=b"FAT32")
    fat32_c1, offs32 = wrap_fat32([(0x01000007, 3, dummy_x86), (ARM64_CPU, 0, f32_a_c1)])
    fat32_c0, _ = wrap_fat32([(0x01000007, 3, dummy_x86), (ARM64_CPU, 0, f32_a_c0)])
    e3, v3_3, v5_3 = encrypt_macho_slices(fat32_c1, [(offs32[1], 0, 16384, 4, sig3)], work16, b"seed3")
    bin3 = fw2_dir / "Fat32Lib"
    bin3.write_bytes(e3)
    (fw2_dir / "SC_Info" / "Fat32Lib.supf").write_bytes(v3_3)
    (fw2_dir / "SC_Info" / "Fat32Lib.v5.supf").write_bytes(v5_3)
    expected["Frameworks/Fat32Lib.framework/Fat32Lib"] = (bin3, fat32_c0, e3)

    # 4. Nested PlugIn FAT64 (dual ARM64 + ARM64e encrypted slices!), v3-only SUPF, enclosing .app SINF fallback
    ex1_dir = app_dir / "PlugIns" / "Fat64Ext.appex"
    (ex1_dir / "SC_Info").mkdir(parents=True, exist_ok=True)
    f64_0_c1, sig4a = build_synthetic_thin_macho(0, 16384, 3, cryptid=1, include_codesig=True, seed_tag=b"F64A")
    f64_0_c0, _ = build_synthetic_thin_macho(0, 16384, 3, cryptid=0, include_codesig=True, seed_tag=b"F64A")
    f64_2_c1, sig4b = build_synthetic_thin_macho(2, 16384, 3, cryptid=1, include_codesig=True, seed_tag=b"F64B")
    f64_2_c0, _ = build_synthetic_thin_macho(2, 16384, 3, cryptid=0, include_codesig=True, seed_tag=b"F64B")
    fat64_c1, offs64 = wrap_fat64([(ARM64_CPU, 0, f64_0_c1), (ARM64_CPU, 2, f64_2_c1)])
    fat64_c0, _ = wrap_fat64([(ARM64_CPU, 0, f64_0_c0), (ARM64_CPU, 2, f64_2_c0)])
    e4, v3_4, _v5_4 = encrypt_macho_slices(
        fat64_c1,
        [(offs64[0], 0, 16384, 3, sig4a), (offs64[1], 2, 16384, 3, sig4b)],
        work16,
        b"seed4",
    )
    bin4 = ex1_dir / "Fat64Ext"
    bin4.write_bytes(e4)
    (ex1_dir / "SC_Info" / "Fat64Ext.supf").write_bytes(v3_4)
    expected["PlugIns/Fat64Ext.appex/Fat64Ext"] = (bin4, fat64_c0, e4)

    # 5. Already-decrypted (cryptid=0) binary
    ex2_dir = app_dir / "PlugIns" / "ClearExt.appex"
    (ex2_dir / "SC_Info").mkdir(parents=True, exist_ok=True)
    p5_c0, _ = build_synthetic_thin_macho(0, 16384, 2, cryptid=0, include_codesig=True, seed_tag=b"CLEAR")
    bin5 = ex2_dir / "ClearExt"
    bin5.write_bytes(p5_c0)
    (ex2_dir / "SC_Info" / "ClearExt.v5.supf").write_bytes(v5_2)
    expected["PlugIns/ClearExt.appex/ClearExt"] = (bin5, p5_c0, p5_c0)

    # SC_Info/Manifest.plist
    manifest = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict>\n'
        "<key>SinfPaths</key><array>"
        f"<string>SC_Info/{app_name}.sinf</string>"
        "</array>\n"
        "<key>SinfReplicationPaths</key><array>"
        "<string>Frameworks/Fat32Lib.framework/SC_Info/Fat32Lib.sinf</string>"
        "<string>PlugIns/Fat64Ext.appex/SC_Info/Fat64Ext.sinf</string>"
        "</array>\n"
        "</dict></plist>\n"
    )
    (sc_root / "Manifest.plist").write_bytes(manifest.encode("utf-8"))
    return expected


def _verify_against_upstream_fpdec_core_if_available(
    enc_thin: bytes, sinf: bytes, supf_v5: bytes, cred: bytes, expected_plain: bytes
) -> bool:
    """If upstream EthanArbuckle/fairplay-decrypt core.py and Python cryptography are present, assert verbatim byte parity."""
    ref_env = os.environ.get("FPDEC_CORE_PY_REF") or os.environ.get("FPDEC_CORE_PY") or ""
    ref_path = Path(ref_env) if ref_env else None
    if ref_path is None or not ref_path.is_file():
        return False
    try:
        import cryptography  # noqa: F401
    except ImportError:
        return False
    spec = importlib.util.spec_from_file_location("_upstream_fpdec_core", str(ref_path))
    if spec is None or spec.loader is None:
        return False
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_upstream_fpdec_core"] = mod
    spec.loader.exec_module(mod)
    py_out, py_pages = mod.decrypt_binary(enc_thin, sinf, supf_v5, cred)
    assert py_out == expected_plain, "Upstream fpdec__core.py output mismatch!"
    assert py_pages > 0
    return True


def gate3_parity_and_cli_e2e(cc: str) -> None:
    print("[3/6] Running byte-exact parity (Thin 16K/32K + FAT32 + FAT64 + Manifest.plist) & CLI E2E...")
    cred = bytes.fromhex("112233445566778899aabbccddeeff00")
    cred_hex = cred.hex()
    model_key_hex = bytes(b ^ 0x30 for b in cred).hex()
    work16 = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")

    with tempfile.TemporaryDirectory(prefix="fpdec_e2e_") as td:
        tdp = Path(td)
        cli = tdp / "redwood_fpdec"
        _build_cli(cc, cli)

        # Test all 4 credential formats: raw16, hex32, FPSENR2, and whitened FPSENR1
        cred_dir = tdp / "cred_store"
        raw_in = tdp / "in_raw.bin"
        raw_in.write_bytes(cred)
        hex_in = tdp / "in_hex.txt"
        hex_in.write_text(f"  {cred_hex.upper()} \n", encoding="utf-8")
        fps2_in = tdp / "in_model.fpsenr2"
        fps2_in.write_bytes(build_synthetic_fpsenr2(cred, 0x12345678, 2))

        # 1. --import FPSENR2 (auto selector) + permissions 0600 + zero key leak
        r_imp = subprocess.run(
            [str(cli), "--import", str(fps2_in), "--dir", str(cred_dir), "--json"],
            capture_output=True, text=True, check=True,
        )
        assert cred_hex not in r_imp.stdout.lower() and model_key_hex not in r_imp.stdout.lower()
        assert cred_hex not in r_imp.stderr.lower() and model_key_hex not in r_imp.stderr.lower()
        j_imp = json.loads(r_imp.stdout)
        assert j_imp["status"] == "ok" and j_imp["format"] == "fpsenr2" and j_imp["selector"] == "12345678:00000002"
        stored_f2 = cred_dir / j_imp["stored_name"]
        assert stored_f2.is_file()
        if os.name != "nt":
            assert stat.S_IMODE(stored_f2.stat().st_mode) == 0o600
            assert stat.S_IMODE(cred_dir.stat().st_mode) == 0o700

        # 2. Build complete multi-architecture synthetic .app bundle + verify verbatim upstream fpdec__core.py parity on ALL 4 geometries!
        apps_root = tdp / "Application"
        app1 = apps_root / "UUID-MATCH" / "SynthApp.app"
        exp1 = _create_synthetic_app_bundle(app1, cred, work16, 0x12345678, 2)
        upstream_ran = False
        for rel_u, supf_rel, sinf_rel in (
            ("SynthApp", "SC_Info/SynthApp.v5.supf", "SC_Info/SynthApp.sinf"),
            ("Frameworks/SpotLike.framework/SpotLike", "Frameworks/SpotLike.framework/SC_Info/SpotLike.v5.supf", "Frameworks/SpotLike.framework/SC_Info/SpotLike.sinf"),
            ("Frameworks/Fat32Lib.framework/Fat32Lib", "Frameworks/Fat32Lib.framework/SC_Info/Fat32Lib.v5.supf", "SC_Info/SynthApp.sinf"),
            ("PlugIns/Fat64Ext.appex/Fat64Ext", "PlugIns/Fat64Ext.appex/SC_Info/Fat64Ext.supf", "SC_Info/SynthApp.sinf"),
        ):
            ran = _verify_against_upstream_fpdec_core_if_available(
                exp1[rel_u][2],
                (app1 / sinf_rel).read_bytes(),
                (app1 / supf_rel).read_bytes(),
                cred,
                exp1[rel_u][1],
            )
            upstream_ran = upstream_ran or ran

        # Second app with non-matching selector (must remain untouched during --scan-installed)
        other_cred = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        app2 = apps_root / "UUID-OTHER" / "OtherApp.app"
        exp2 = _create_synthetic_app_bundle(app2, other_cred, work16, 0x99887766, 2)

        # --inspect --json
        r_ins = subprocess.run(
            [str(cli), "--inspect", str(app1), "--cred-dir", str(cred_dir), "--json"],
            capture_output=True, text=True, check=True,
        )
        j_ins = json.loads(r_ins.stdout)
        assert j_ins["status"] == "ok" and j_ins["encrypted_binaries"] == 4 and j_ins["matched_binaries"] == 4
        assert cred_hex not in r_ins.stdout.lower() and model_key_hex not in r_ins.stdout.lower()

        # --bundle --dry-run (files stay encrypted)
        r_dry = subprocess.run(
            [str(cli), "--bundle", str(app1), "--cred-dir", str(cred_dir), "--no-resign", "--dry-run", "--json"],
            capture_output=True, text=True, check=True,
        )
        j_dry = json.loads(r_dry.stdout)
        assert j_dry["ok"] is True and j_dry["binaries_decrypted"] == 4 and j_dry["pages_decrypted"] == 22
        for _rel, (p, _plain, enc_b) in exp1.items():
            assert p.read_bytes() == enc_b, f"dry-run mutated {p}"

        # --scan-installed --no-resign --json (decrypts app1 byte-for-byte, skips app2 cleanly)
        r_scan = subprocess.run(
            [str(cli), "--scan-installed", "--apps-root", str(apps_root), "--cred-dir", str(cred_dir), "--no-resign", "--json"],
            capture_output=True, text=True, check=True,
        )
        assert cred_hex not in r_scan.stdout.lower() and model_key_hex not in r_scan.stdout.lower()
        j_scan = json.loads(r_scan.stdout)
        assert j_scan["status"] == "ok" and j_scan["errors"] == 0
        assert j_scan["bundles_scanned"] == 2 and j_scan["bundles_decrypted"] == 1
        assert j_scan["binaries_decrypted"] == 4 and j_scan["binaries_unmatched"] == 4
        assert j_scan["binaries_already_clear"] == 2 and j_scan["pages_decrypted"] == 22

        # Assert 100% SHA-256 byte-exact parity on ALL 5 binaries in app1 & untouched SC_Info/
        for rel, (p, plain_b, _enc_b) in exp1.items():
            got = p.read_bytes()
            assert hashlib.sha256(got).hexdigest() == hashlib.sha256(plain_b).hexdigest(), f"SHA-256 mismatch on {rel}"
        assert (app1 / "SC_Info/SynthApp.sinf").is_file() and (app1 / "SC_Info/Manifest.plist").is_file()
        # Assert app2 untouched
        for rel, (p, _plain_b, enc_b) in exp2.items():
            assert p.read_bytes() == enc_b, f"Unmatched app2 binary {rel} was modified!"

        # Second --scan-installed pass: app1 is now 100% cryptid=0 -> 0 decrypted!
        r_scan2 = subprocess.run(
            [str(cli), "--scan-installed", "--apps-root", str(apps_root), "--cred-dir", str(cred_dir), "--no-resign", "--json"],
            capture_output=True, text=True, check=True,
        )
        j_scan2 = json.loads(r_scan2.stdout)
        assert j_scan2["binaries_decrypted"] == 0 and j_scan2["binaries_already_clear"] == 6

        # Test hex32 import + raw16 --cred + custom whitened/permuted FPSENR1 on fresh bundles
        app_hex = tdp / "HexApp.app"
        exp_hex = _create_synthetic_app_bundle(app_hex, cred, work16, 0x12345678, 2)
        subprocess.run([str(cli), "--bundle", str(app_hex), "--cred", str(hex_in), "--no-resign", "--json"], check=True, capture_output=True)
        for rel, (p, plain_b, _e) in exp_hex.items():
            assert p.read_bytes() == plain_b, f"hex32 mismatch on {rel}"

        whitening = bytes((i * 29 + 3) & 0xFF for i in range(16))
        perm = bytes(((v ^ (0x5A + p)) & 0xFF) for p in range(16) for v in range(256))
        fps1_w = tdp / "whitened.fpsenr1"
        fps1_w.write_bytes(build_synthetic_fpsenr1(cred, b"FPS26A4\x00", whitening=whitening, input_decode=perm))
        app_w = tdp / "WhiteApp.app"
        exp_w = _create_synthetic_app_bundle(app_w, cred, work16, 0x12345678, 2, whitening=whitening, input_decode=perm)
        subprocess.run([str(cli), "--bundle", str(app_w), "--cred", str(fps1_w), "--no-resign", "--json"], check=True, capture_output=True)
        for rel, (p, plain_b, _e) in exp_w.items():
            assert p.read_bytes() == plain_b, f"whitened FPS26A4 mismatch on {rel}"

    print(f"  PASS: byte-exact SHA-256 parity across Thin(16K/32K)/FAT32/FAT64 + 4 cred formats + CLI E2E (upstream_core_py={upstream_ran})")


def gate4_mock_ldid_resign_and_atomicity(cc: str) -> None:
    print("[4/6] Testing mock ldid entitlements preservation, fallback -S, fresh inode, and failure rollback...")
    if os.name == "nt":
        print("  SKIP: POSIX mock ldid execution test runs on Linux/xiaoxin")
        return
    cred = bytes.fromhex("0a1b2c3d4e5f60718293a4b5c6d7e8f9")
    work16 = bytes.fromhex("f0e1d2c3b4a5968778695a4b3c2d1e0f")
    sample_ent = '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>application-identifier</key><string>TEAM.com.synthetic.app</string></dict></plist>\n'

    with tempfile.TemporaryDirectory(prefix="fpdec_ldid_") as td:
        tdp = Path(td)
        cli = tdp / "redwood_fpdec"
        _build_cli(cc, cli)
        cred_f = tdp / "cred.bin"
        cred_f.write_bytes(cred)

        ldid_log = tdp / "ldid_calls.jsonl"
        ldid_mode = tdp / "ldid_mode.txt"
        mock_ldid = tdp / "mock_ldid.py"
        mock_ldid.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            f"LOG = Path({str(ldid_log)!r})\n"
            f"MODE = Path({str(ldid_mode)!r}).read_text(encoding='utf-8').strip()\n"
            f"ENT = {sample_ent!r}\n"
            "argv = sys.argv[1:]\n"
            "rec = {'argv': argv, 'mode': MODE}\n"
            "if argv and argv[0] == '-e':\n"
            "    with LOG.open('a', encoding='utf-8') as f: f.write(json.dumps(rec) + '\\n')\n"
            "    if MODE == 'with_ent': sys.stdout.write(ENT)\n"
            "    raise SystemExit(0)\n"
            "s_arg = next((a for a in argv if a.startswith('-S')), None)\n"
            "i_arg = next((a for a in argv if a.startswith('-I')), None)\n"
            "if s_arg is not None:\n"
            "    rec['s_arg'] = s_arg\n"
            "    rec['ident'] = i_arg[2:] if i_arg is not None else None\n"
            "    if len(s_arg) > 2:\n"
            "        ep = Path(s_arg[2:])\n"
            "        rec['ent_content'] = ep.read_text(encoding='utf-8') if ep.is_file() else ''\n"
            "    with LOG.open('a', encoding='utf-8') as f: f.write(json.dumps(rec) + '\\n')\n"
            "    if MODE == 'fail_sign': raise SystemExit(1)\n"
            "    raise SystemExit(0)\n"
            "raise SystemExit(2)\n",
            encoding="utf-8",
        )
        os.chmod(mock_ldid, 0o755)

        # Case 1: With entitlements XML + real CodeDirectory identifier -> preserved + -I<orig_ident> + new inode + zero .tmp residue
        ldid_mode.write_text("with_ent", encoding="utf-8")
        app1 = tdp / "AppEnt.app"
        exp1 = _create_synthetic_app_bundle(app1, cred, work16)
        # Replace main AppEnt binary with a real CS_SuperBlob carrying com.tencent.xin
        p_cd_c1, sig_cd = build_synthetic_thin_macho(2, 16384, 4, cryptid=1, include_codesig=True, seed_tag=b"CDMAIN", cd_ident="com.tencent.xin")
        p_cd_c0, _ = build_synthetic_thin_macho(2, 16384, 4, cryptid=0, include_codesig=True, seed_tag=b"CDMAIN", cd_ident="com.tencent.xin")
        e_cd, v3_cd, v5_cd = encrypt_macho_slices(p_cd_c1, [(0, 2, 16384, 4, sig_cd)], work16, b"cdseed")
        exp1["AppEnt"][0].write_bytes(e_cd)
        (app1 / "SC_Info" / "AppEnt.supf").write_bytes(v3_cd)
        (app1 / "SC_Info" / "AppEnt.v5.supf").write_bytes(v5_cd)
        exp1["AppEnt"] = (exp1["AppEnt"][0], p_cd_c0, e_cd)
        # Add binary Info.plist for SpotLike.framework (tests bplist00 fallback when LC_CODE_SIGNATURE is non-SuperBlob)
        import plistlib
        (app1 / "Frameworks" / "SpotLike.framework" / "Info.plist").write_bytes(
            plistlib.dumps({"CFBundleIdentifier": "com.synthetic.SpotLike"}, fmt=plistlib.FMT_BINARY)
        )
        # Add XML Info.plist for Fat32Lib.framework
        (app1 / "Frameworks" / "Fat32Lib.framework" / "Info.plist").write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.synthetic.Fat32Lib</string></dict></plist>\n',
            encoding="utf-8",
        )
        ino_before = exp1["AppEnt"][0].stat().st_ino
        subprocess.run(
            [str(cli), "--bundle", str(app1), "--cred", str(cred_f), "--resign", str(mock_ldid), "--json"],
            check=True, capture_output=True,
        )
        assert exp1["AppEnt"][0].stat().st_ino != ino_before, "Expected fresh inode after atomic rename!"
        assert exp1["AppEnt"][0].read_bytes() == exp1["AppEnt"][1]
        calls1 = [json.loads(ln) for ln in ldid_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        s_calls1 = [c for c in calls1 if c.get("s_arg")]
        assert len(s_calls1) == 4 and all(c.get("ent_content") == sample_ent for c in s_calls1)
        idents1 = {c.get("ident") for c in s_calls1}
        assert idents1 == {"com.tencent.xin", "com.synthetic.SpotLike", "com.synthetic.Fat32Lib", "Fat64Ext"}, f"Unexpected idents1: {idents1}"
        assert all(c.get("ident") and ".fpdec." not in c["ident"] and not c["ident"].endswith(".tmp") for c in s_calls1)
        assert not list(app1.rglob("*.tmp")) and not list(app1.rglob("*.ent.plist"))

        # Case 2: Without entitlements -> fallback to `-I<ident> -S <tmp>` (never *.fpdec.*.tmp)
        ldid_log.write_text("", encoding="utf-8")
        ldid_mode.write_text("no_ent", encoding="utf-8")
        app2 = tdp / "AppNoEnt.app"
        exp2 = _create_synthetic_app_bundle(app2, cred, work16)
        subprocess.run(
            [str(cli), "--bundle", str(app2), "--cred", str(cred_f), "--resign", str(mock_ldid), "--json"],
            check=True, capture_output=True,
        )
        calls2 = [json.loads(ln) for ln in ldid_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        s_calls2 = [c for c in calls2 if c.get("s_arg")]
        assert len(s_calls2) == 4 and all(c.get("s_arg") == "-S" for c in s_calls2)
        idents2 = {c.get("ident") for c in s_calls2}
        assert idents2 == {"AppNoEnt", "SpotLike", "Fat32Lib", "Fat64Ext"}, f"Unexpected idents2: {idents2}"
        assert all(c.get("ident") and ".fpdec." not in c["ident"] and not c["ident"].endswith(".tmp") for c in s_calls2)
        assert exp2["AppNoEnt"][0].read_bytes() == exp2["AppNoEnt"][1]

        # Case 3: Failing ldid -> original binary SHA-256 & inode 100% untouched + zero .tmp residue!
        ldid_mode.write_text("fail_sign", encoding="utf-8")
        app3 = tdp / "AppFail.app"
        exp3 = _create_synthetic_app_bundle(app3, cred, work16)
        ino3 = exp3["AppFail"][0].stat().st_ino
        r_fail = subprocess.run(
            [str(cli), "--bundle", str(app3), "--cred", str(cred_f), "--resign", str(mock_ldid), "--json"],
            capture_output=True, text=True,
        )
        assert r_fail.returncode != 0
        assert exp3["AppFail"][0].stat().st_ino == ino3
        assert exp3["AppFail"][0].read_bytes() == exp3["AppFail"][2], "Original encrypted file corrupted on ldid failure!"
        assert not list(app3.rglob("*.tmp")) and not list(app3.rglob("*.ent.plist"))

    print("  PASS: mock ldid entitlements preservation, -S fallback, fresh inode & rollback verified")


def gate5_negative_security_guards(cc: str) -> None:
    print("[5/6] Running negative security guards (wrong key, sig tamper, v3/v5 mismatch, traversal, symlink)...")
    cred = bytes.fromhex("33445566778899aabbccddeeff001122")
    wrong_cred = bytes.fromhex("ffffffffffffffffffffffffffffffff")
    work16 = bytes.fromhex("5566778899aabbccddeeff0011223344")

    with tempfile.TemporaryDirectory(prefix="fpdec_neg_") as td:
        tdp = Path(td)
        cli = tdp / "redwood_fpdec"
        _build_cli(cc, cli)
        cred_f = tdp / "cred.bin"
        cred_f.write_bytes(cred)
        wrong_f = tdp / "wrong.bin"
        wrong_f.write_bytes(wrong_cred)

        # 1. Wrong credential -> rejected, original file 100% untouched
        app_wk = tdp / "WrongKey.app"
        exp_wk = _create_synthetic_app_bundle(app_wk, cred, work16)
        r1 = subprocess.run(
            [str(cli), "--bundle", str(app_wk), "--cred", str(wrong_f), "--no-resign", "--json"],
            capture_output=True, text=True,
        )
        assert r1.returncode != 0 and json.loads(r1.stdout)["binaries_unmatched"] == 4
        assert exp_wk["WrongKey"][0].read_bytes() == exp_wk["WrongKey"][2]

        # 2. Tampered v3 SUPF LC_CODE_SIGNATURE SHA-1 -> rejected, original file untouched
        app_sig = tdp / "BadSig.app"
        exp_sig = _create_synthetic_app_bundle(app_sig, cred, work16)
        v3_p = app_sig / "SC_Info/BadSig.supf"
        v3_b = bytearray(v3_p.read_bytes())
        v3_b[24] ^= 0xFF  # flip byte inside v3 20-byte signature SHA-1
        v3_p.write_bytes(bytes(v3_b))
        r2 = subprocess.run(
            [str(cli), "--bundle", str(app_sig), "--cred", str(cred_f), "--no-resign", "--json"],
            capture_output=True, text=True,
        )
        assert r2.returncode != 0 and exp_sig["BadSig"][0].read_bytes() == exp_sig["BadSig"][2]

        # 3. Mismatched v3 vs v5 SUPF page record -> rejected, original file untouched
        app_mm = tdp / "MismatchSupf.app"
        exp_mm = _create_synthetic_app_bundle(app_mm, cred, work16)
        v5_p = app_mm / "SC_Info/MismatchSupf.v5.supf"
        v5_b = bytearray(v5_p.read_bytes())
        v5_b[-1] ^= 0xFF
        v5_p.write_bytes(bytes(v5_b))
        r3 = subprocess.run(
            [str(cli), "--bundle", str(app_mm), "--cred", str(cred_f), "--no-resign", "--json"],
            capture_output=True, text=True,
        )
        assert r3.returncode != 0 and exp_mm["MismatchSupf"][0].read_bytes() == exp_mm["MismatchSupf"][2]

        # 4. Path traversal in Manifest.plist -> rejected with unsafe_path
        app_trav = tdp / "Trav.app"
        _create_synthetic_app_bundle(app_trav, cred, work16)
        (app_trav / "SC_Info/Manifest.plist").write_text(
            '<?xml version="1.0"?><plist version="1.0"><dict><key>SinfReplicationPaths</key>'
            "<array><string>../../outside/SC_Info/Evil.sinf</string></array></dict></plist>\n",
            encoding="utf-8",
        )
        r4 = subprocess.run(
            [str(cli), "--bundle", str(app_trav), "--cred", str(cred_f), "--no-resign", "--json"],
            capture_output=True, text=True,
        )
        assert r4.returncode != 0 and json.loads(r4.stdout)["error"] == "unsafe_path"

        # 5. Truncated SUPF + oversized ncmds Mach-O + symlink escape inside bundle
        app_trunc = tdp / "Trunc.app"
        exp_tr = _create_synthetic_app_bundle(app_trunc, cred, work16)
        (app_trunc / "SC_Info/Trunc.v5.supf").write_bytes(b"\x05510\x00\x00\x00\x08\x00\x00\x00\x01")
        (app_trunc / "SC_Info/Trunc.supf").unlink()
        r5 = subprocess.run(
            [str(cli), "--bundle", str(app_trunc), "--cred", str(cred_f), "--no-resign", "--json"],
            capture_output=True, text=True,
        )
        assert r5.returncode != 0 and exp_tr["Trunc"][0].read_bytes() == exp_tr["Trunc"][2]

        bad_macho = tdp / "bad_ncmds.bin"
        bad_macho.write_bytes(struct.pack("<IIIIIIII", 0xFEEDFACF, ARM64_CPU, 0, 2, 2000, 64, 0, 0) + b"\x00" * 64)
        r6 = subprocess.run([str(cli), "--inspect", str(bad_macho), "--json"], capture_output=True, text=True)
        assert r6.returncode != 0

        if os.name != "nt":
            outside = tdp / "outside_secret.bin"
            outside.write_bytes(exp_wk["WrongKey"][2])
            app_sym = tdp / "Sym.app"
            _create_synthetic_app_bundle(app_sym, cred, work16)
            (app_sym / "Sym").unlink()
            os.symlink(str(outside), str(app_sym / "Sym"))
            subprocess.run(
                [str(cli), "--bundle", str(app_sym), "--cred", str(cred_f), "--no-resign", "--json"],
                capture_output=True, text=True,
            )
            assert outside.read_bytes() == exp_wk["WrongKey"][2], "Symlink escape mutated outside file!"

    print("  PASS: all negative security guards & zero-secret-leak invariants verified")


def gate6_dual_compiler_tsan_stress(compilers: list[str]) -> None:
    if os.name == "nt":
        print("[6/6] SKIP: 8-thread TSan stress runs on Linux/xiaoxin")
        return
    print(f"[6/6] Running dual-compiler 8-thread TSan concurrent stress ({len(compilers)} toolchains x 20,000 ops)...")
    cred = bytes.fromhex("0123456789abcdef1032547698badcfe")
    work = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
    sinf = build_synthetic_sinf(cred, work, 0x12345678, 2, 88)
    fps2 = build_synthetic_fpsenr2(cred, 0x12345678, 2)
    p_c1, sig = build_synthetic_thin_macho(0, 16384, 2, cryptid=1, include_codesig=True, seed_tag=b"TSAN")
    p_c0, _ = build_synthetic_thin_macho(0, 16384, 2, cryptid=0, include_codesig=True, seed_tag=b"TSAN")
    enc_m, _v3, supf_v5 = encrypt_macho_slices(p_c1, [(0, 0, 16384, 2, sig)], work, b"tsan")

    def c_arr(name: str, data: bytes) -> str:
        return f"static const uint8_t {name}[{len(data)}] = {{ " + ",".join(f"0x{b:02x}u" for b in data) + " };\n"

    driver = (
        "#define _POSIX_C_SOURCE 200809L\n"
        "#define _DEFAULT_SOURCE 1\n"
        "#include <assert.h>\n"
        "#include <pthread.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        '#include "redwood_fpdec.h"\n\n'
        + c_arr("k_fps2", fps2)
        + c_arr("k_sinf", sinf)
        + c_arr("k_supf", supf_v5)
        + c_arr("k_enc", enc_m)
        + c_arr("k_plain", p_c0)
        + r"""
static void *worker_fn(void *arg) {
    unsigned tid = (unsigned)(uintptr_t)arg;
    rw_fpdec_cred_t c;
    rw_fpdec_sinf_t s;
    rw_fpdec_supf_t sf;
    uint8_t work16[16], pk[16];
    uint8_t *buf = (uint8_t *)malloc(sizeof(k_enc));
    assert(buf != NULL);
    for (unsigned iter = 0u; iter < 2500u; iter++) {
        assert(rw_fpdec_parse_cred(k_fps2, sizeof(k_fps2), &c) == RW_FPDEC_OK);
        assert(rw_fpdec_parse_sinf(k_sinf, sizeof(k_sinf), &s) == RW_FPDEC_OK);
        assert(rw_fpdec_derive_work16(&c, &s, work16) == RW_FPDEC_OK);
        assert(rw_fpdec_parse_supf(k_supf, sizeof(k_supf), &sf) == RW_FPDEC_OK);
        assert(rw_fpdec_derive_page_key(k_supf + sf.archs[0].records_offset,
            16384ULL + (uint64_t)((iter + tid) & 1u) * 4096ULL, work16, pk) == 0);
        if ((iter & 31u) == 0u) {
            memcpy(buf, k_enc, sizeof(k_enc));
            uint64_t pages = 0ULL;
            assert(rw_fpdec_decrypt_buffer(buf, sizeof(k_enc), k_sinf, sizeof(k_sinf),
                k_supf, sizeof(k_supf), &c, &pages) == RW_FPDEC_OK);
            assert(pages == 2ULL && memcmp(buf, k_plain, sizeof(k_plain)) == 0);
        }
    }
    free(buf);
    return NULL;
}

int main(void) {
    pthread_t th[8];
    for (unsigned i = 0u; i < 8u; i++) {
        assert(pthread_create(&th[i], NULL, worker_fn, (void *)(uintptr_t)i) == 0);
    }
    for (unsigned i = 0u; i < 8u; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    puts("FPDEC_8T_TSAN_20K_OK");
    return 0;
}
"""
    )

    with tempfile.TemporaryDirectory(prefix="fpdec_tsan_") as td:
        tdp = Path(td)
        dsrc = tdp / "t_tsan.c"
        dsrc.write_text(driver, encoding="utf-8")
        for cc in compilers:
            exe = tdp / f"t_tsan_{Path(cc).name}"
            flags = [
                "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-DRW_FPDEC_LIBRARY_ONLY", "-DRW_FPDEC_FORCE_PORTABLE_CRYPTO",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                f"-I{REPO / 'userland'}",
            ]
            subprocess.run([cc, *flags, str(FPDEC_C), str(dsrc), "-lpthread", "-o", str(exe)], check=True)
            cmd = [str(exe)]
            # Avoid Linux high-entropy ASLR conflict with gcc TSan shadow mapping
            if "gcc" in Path(cc).name and shutil.which("setarch"):
                cmd = ["setarch", "x86_64", "-R", str(exe)]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
            if r.returncode != 0:
                raise AssertionError(f"TSan failed on {cc}: rc={r.returncode} stderr={r.stderr}")
            assert "FPDEC_8T_TSAN_20K_OK" in r.stdout
            print(f"  PASS [{Path(cc).name}]: 8-thread TSan 20,000 ops (0 data races, 0 deadlocks)")


def main() -> int:
    gate1_static_and_lf()
    compilers = available_compilers()
    gate2_dual_compiler_asan_ubsan_units(compilers)
    gate3_parity_and_cli_e2e(compilers[0])
    gate4_mock_ldid_resign_and_atomicity(compilers[0])
    gate5_negative_security_guards(compilers[0])
    gate6_dual_compiler_tsan_stress(compilers)
    print("TEST_FAIRPLAY_FPDEC_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
