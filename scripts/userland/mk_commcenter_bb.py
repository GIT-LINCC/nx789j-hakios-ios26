#!/usr/bin/env python3
"""Offline iOS 26.6.2 (23G90) CommCenter postponement patcher, signer, and TrustCache generator.

Patches ONLY the two verified Internet PDP postponement guard branches in 23G90 CommCenter
(file offsets 0x8c444 and 0x8f4d0), preserves all 568 lines / 18,030 B of original entitlements
and identifier (com.apple.coretelephony), re-signs via host-bin/codesign (or ldid), double-checks
exact byte diff + llvm-objdump-18 disassembly, and emits CDHash + TrustCache v1 + JSON manifest.

CRITICAL ARM64 SEMANTICS NOTE (verified against 23G90 disassembly):
  At both sites (0x10008c444 and 0x10008f4d0), the preceding call `blraa x8, x16` executes
  `requiresPostponement()` returning `w0 = 1` on an unactivated device.
  - Patching `cbz w0, +0x10` (`80000034`) to `b +0x10` (`04000014`) would jump straight to the
    epilogue with `w0` STILL equal to 1 (blocking PDP activation while leaving `*outReason` unset!).
  - Instead, both functions have an identical "return 0" block at `site - 0x30`
    (`0x10008c414` and `0x10008f4a0`):
        52800000  mov w0, #0x0
        1400000f  b   <epilogue>
  - Patching both sites to `b -0x30` (`f4ffff17`, ARM64 word `0x17fffff4`) skips `*outReason = -2`
    AND unconditionally sets `w0 = 0` before returning through the function's own epilogue.

Outputs MUST live outside git (default: /root/hakios-nx789j-bb/userland-bb/out/).
Never commit any Apple binary into git.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Expected 23G90 (iPhone18,1 / iOS 26.6.2) CommCenter invariants
EXPECTED_COMMCENTER_SHA256 = "c76326e730aa4c4f027ea160782e20f4ba1f26385e614b9585fc62d859c2a058"
EXPECTED_COMMCENTER_UUID = "C5695BA3-FAC9-30CD-A8C6-E77343544A13"
EXPECTED_COMMCENTER_IDENTIFIER = "com.apple.coretelephony"

# Unique 20-byte postponement guard signature (hits exactly 2 sites in 23G90 CommCenter):
#   d73f0910  blraa x8, x16          (LE: 10 09 3f d7)
#   34000080  cbz   w0, +0x10        (LE: 80 00 00 34)  <-- patch site (+4)
#   12800028  mov   w8, #-2          (LE: 28 00 80 12)
#   b9000268  str   w8, [x19]        (LE: 68 02 00 b9)
#   52800020  mov   w0, #1           (LE: 20 00 80 52)
POSTPONE_PATTERN_20B = bytes.fromhex("10093fd78000003428008012680200b920008052")
EXPECTED_PATTERN_OFFSETS = (0x8C440, 0x8F4CC)
EXPECTED_PATCH_OFFSETS = (0x8C444, 0x8F4D0)

ORIG_INSN_BYTES = bytes.fromhex("80000034")        # cbz w0, +0x10 (0x34000080)
PATCH_INSN_BYTES = bytes.fromhex("f4ffff17")       # b   -0x30     (0x17fffff4)
TARGET_REL_DELTA = -0x30                           # target = patch_off - 0x30
EXPECTED_TARGET_8B = bytes.fromhex("000080520f000014")  # mov w0, #0; b +0x3c

# Mach-O & CodeSignature constants
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 2
MH_EXECUTE = 2

LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D

CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSSLOT_CODEDIRECTORY = 0
CSSLOT_ENTITLEMENTS = 5
CS_HASHTYPE_SHA256 = 2
CS_CDHASH_LEN = 20

DEFAULT_INPUT = Path("/root/hakios-nx789j-bb/re/extracted/CommCenter")
DEFAULT_OUT_DIR = Path("/root/hakios-nx789j-bb/userland-bb/out")
DEFAULT_HOST_BIN = Path("/root/hakios-nx789j/host-bin")
DEFAULT_IOS_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[2]

# Exact 23G90 CommCenter __DATA_CONST,__auth_got chained-fixup bindings for D4-1 AP media stack interpose
CARRIER_BUNDLE_UTILS_INSTALL_NAME = "/usr/lib/CarrierBundleUtilities.dylib"
CARRIER_BUNDLE_UTILS_MERGE_SYM = (
    "__Z28dictAfterMergingPlistsAtPathRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEERKNS_6vectorIS5_NS3_IS5_EEEE"
)
CARRIER_BUNDLE_UTILS_VERIFY_SYM = (
    "__Z28VerifyCarrierBundleSignatureRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE15CBSignatureType16SignatureKeyType"
)
CARRIER_BUNDLE_UTILS_VERIFY_TYPE_SYM = (
    "__Z35VerifyCarrierBundleSignatureForTypeRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE15CBSignatureType"
)
COMMCENTER_BASE_INSTALL_NAME = "/System/Library/Frameworks/CoreTelephony.framework/Support/libCommCenterBase.dylib"
COMMCENTER_BASE_SHOULD_AP_SYM = "__ZN2sd28IMSSubscriberConfigInterface21shouldUseAPMediaStackEbbb"
COMMCENTER_BASE_WRITE_PHONE_SYM = "__ZN4rest16write_rest_valueERKNS_11PhoneNumberE"
COMMCENTER_BASE_SIMSLOT_STR_SYM = "__ZN10subscriber8asStringENS_7SimSlotE"
INJECT_BB26_INSTALL_NAME = "/redwood/lib/libredwood26_bb.dylib"
INJECT_BB26_EXPECTED_INTERPOSE_ENTRIES = 9
INJECT_BB26_EXPECTED_INTERPOSE_BYTES = INJECT_BB26_EXPECTED_INTERPOSE_ENTRIES * 16


@dataclass(frozen=True)
class MachOSegment:
    name: str
    cmd_off: int
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    sections: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class MachOLayout:
    cputype: int
    cpusubtype: int
    filetype: int
    ncmds: int
    sizeofcmds: int
    uuid_str: str
    segments: dict[str, MachOSegment]
    code_sig_cmd_off: int | None
    code_sig_dataoff: int | None
    code_sig_datasize: int | None

    @property
    def header_end(self) -> int:
        return 32 + self.sizeofcmds

    @property
    def text_section(self) -> dict[str, Any]:
        seg = self.segments.get("__TEXT")
        if seg is None:
            raise ValueError("Mach-O missing __TEXT segment")
        for sect in seg.sections:
            if sect["sectname"] == "__text":
                return sect
        raise ValueError("Mach-O missing __TEXT,__text section")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_macho_64(data: bytes) -> MachOLayout:
    """Strictly parse a 64-bit arm64e Mach-O binary header, segments, LC_UUID, and LC_CODE_SIGNATURE."""
    if len(data) < 32:
        raise ValueError("Input shorter than 32-byte Mach-O header")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from("<8I", data, 0)
    if magic != MH_MAGIC_64:
        raise ValueError(f"Unexpected Mach-O magic 0x{magic:08x} (expected 0x{MH_MAGIC_64:08x})")
    if cputype != CPU_TYPE_ARM64 or (cpusubtype & 0xFF) != CPU_SUBTYPE_ARM64E:
        raise ValueError(
            f"Unsupported Mach-O architecture cputype=0x{cputype:x} cpusubtype=0x{cpusubtype:x} (expected arm64e)"
        )
    if filetype != MH_EXECUTE:
        raise ValueError(f"Unexpected Mach-O filetype {filetype} (expected MH_EXECUTE={MH_EXECUTE})")
    if 32 + sizeofcmds > len(data):
        raise ValueError("Mach-O load commands exceed file length")

    cursor = 32
    end_cmds = 32 + sizeofcmds
    uuid_str: str | None = None
    segments: dict[str, MachOSegment] = {}
    cs_cmd_off: int | None = None
    cs_dataoff: int | None = None
    cs_datasize: int | None = None

    for _ in range(ncmds):
        if cursor + 8 > end_cmds:
            raise ValueError("Truncated Mach-O load command")
        cmd, cmdsize = struct.unpack_from("<2I", data, cursor)
        if cmdsize < 8 or cursor + cmdsize > end_cmds:
            raise ValueError(f"Invalid Mach-O load command size {cmdsize} at offset 0x{cursor:x}")

        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise ValueError(f"Truncated LC_SEGMENT_64 at 0x{cursor:x}")
            segname = data[cursor + 8 : cursor + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<4Q", data, cursor + 24)
            _maxprot, _initprot, nsects, _sflags = struct.unpack_from("<4I", data, cursor + 56)
            if 72 + nsects * 80 > cmdsize:
                raise ValueError(f"LC_SEGMENT_64 {segname} nsects={nsects} exceeds cmdsize={cmdsize}")
            sects = []
            for sidx in range(nsects):
                soff = cursor + 72 + sidx * 80
                sectname = data[soff : soff + 16].split(b"\x00", 1)[0].decode("ascii", "replace")
                s_segname = data[soff + 16 : soff + 32].split(b"\x00", 1)[0].decode("ascii", "replace")
                addr, size = struct.unpack_from("<2Q", data, soff + 32)
                offset, align, reloff, nreloc, flags = struct.unpack_from("<5I", data, soff + 48)
                sects.append(
                    {
                        "sectname": sectname,
                        "segname": s_segname,
                        "addr": addr,
                        "size": size,
                        "offset": offset,
                        "align": align,
                        "flags": flags,
                    }
                )
            segments[segname] = MachOSegment(
                name=segname,
                cmd_off=cursor,
                vmaddr=vmaddr,
                vmsize=vmsize,
                fileoff=fileoff,
                filesize=filesize,
                sections=tuple(sects),
            )
        elif cmd == LC_UUID:
            if cmdsize != 24:
                raise ValueError(f"Invalid LC_UUID cmdsize {cmdsize}")
            uuid_str = str(uuid.UUID(bytes=data[cursor + 8 : cursor + 24])).upper()
        elif cmd == LC_CODE_SIGNATURE:
            if cmdsize != 16:
                raise ValueError(f"Invalid LC_CODE_SIGNATURE cmdsize {cmdsize}")
            cs_cmd_off = cursor
            cs_dataoff, cs_datasize = struct.unpack_from("<2I", data, cursor + 8)

        cursor += cmdsize

    if uuid_str is None:
        raise ValueError("Mach-O missing LC_UUID")
    if "__TEXT" not in segments or "__LINKEDIT" not in segments:
        raise ValueError("Mach-O missing required __TEXT or __LINKEDIT segment")

    return MachOLayout(
        cputype=cputype,
        cpusubtype=cpusubtype,
        filetype=filetype,
        ncmds=ncmds,
        sizeofcmds=sizeofcmds,
        uuid_str=uuid_str,
        segments=segments,
        code_sig_cmd_off=cs_cmd_off,
        code_sig_dataoff=cs_dataoff,
        code_sig_datasize=cs_datasize,
    )


def parse_code_signature(data: bytes, layout: MachOLayout) -> dict[str, Any]:
    """Parse CS_SuperBlob, CodeDirectory, CDHash (20B & 32B), identifier, page size, and entitlements."""
    if layout.code_sig_dataoff is None or layout.code_sig_datasize is None:
        raise ValueError("Mach-O missing LC_CODE_SIGNATURE")
    off = layout.code_sig_dataoff
    size = layout.code_sig_datasize
    if size < 12 or off + size > len(data):
        raise ValueError(f"LC_CODE_SIGNATURE out of bounds: off={off} size={size} len={len(data)}")

    sb = data[off : off + size]
    smagic, slen, scount = struct.unpack_from(">3I", sb, 0)
    if smagic != CSMAGIC_EMBEDDED_SIGNATURE or slen > size or scount < 1:
        raise ValueError(f"Invalid CS_SuperBlob header: magic=0x{smagic:08x} len={slen} count={scount}")

    slots: dict[int, bytes] = {}
    for idx in range(scount):
        slot_type, slot_off = struct.unpack_from(">2I", sb, 12 + idx * 8)
        if slot_off + 8 > slen:
            raise ValueError(f"CS slot {slot_type} offset 0x{slot_off:x} out of range")
        _bmagic, blen = struct.unpack_from(">2I", sb, slot_off)
        if blen < 8 or slot_off + blen > slen:
            raise ValueError(f"CS slot {slot_type} length {blen} out of range")
        slots[slot_type] = sb[slot_off : slot_off + blen]

    cd = slots.get(CSSLOT_CODEDIRECTORY)
    if cd is None or len(cd) < 44:
        raise ValueError("CS_SuperBlob missing CodeDirectory (slot 0)")
    cd_magic, cd_len, cd_ver, cd_flags, hash_off, ident_off, n_special, n_code, code_limit = struct.unpack_from(
        ">9I", cd, 0
    )
    hash_size, hash_type, _platform, page_shift = struct.unpack_from(">4B", cd, 36)
    if cd_magic != CSMAGIC_CODEDIRECTORY or cd_len != len(cd):
        raise ValueError(f"Invalid CodeDirectory header magic=0x{cd_magic:08x} len={cd_len} actual={len(cd)}")
    if ident_off >= len(cd):
        raise ValueError("CodeDirectory identOffset out of bounds")
    identifier = cd[ident_off:].split(b"\x00", 1)[0].decode("utf-8", "replace")

    cd_sha256 = hashlib.sha256(cd).digest()
    cdhash_20 = cd_sha256[:CS_CDHASH_LEN]

    ent_xml: bytes | None = None
    ent_blob = slots.get(CSSLOT_ENTITLEMENTS)
    if ent_blob is not None:
        emagic, elen = struct.unpack_from(">2I", ent_blob, 0)
        if emagic != CSMAGIC_EMBEDDED_ENTITLEMENTS or elen != len(ent_blob):
            raise ValueError(f"Invalid embedded entitlements blob magic=0x{emagic:08x}")
        ent_xml = ent_blob[8:]

    return {
        "identifier": identifier,
        "version": cd_ver,
        "flags": cd_flags,
        "hash_type": hash_type,
        "hash_size": hash_size,
        "page_size": 1 << page_shift,
        "page_shift": page_shift,
        "n_special_slots": n_special,
        "n_code_slots": n_code,
        "code_limit": code_limit,
        "cdhash_sha256": cd_sha256.hex(),
        "cdhash": cdhash_20.hex(),
        "entitlements_xml": ent_xml,
    }


def build_trustcache_v1(cdhash_hex_list: list[str], tc_uuid: uuid.UUID | None = None) -> bytes:
    """Build a standard Apple TrustCache v1 binary (struct trust_cache_module1 + sorted 22B entries)."""
    entries: list[bytes] = []
    for h in cdhash_hex_list:
        raw = bytes.fromhex(h)
        if len(raw) != CS_CDHASH_LEN:
            raise ValueError(f"CDHash must be {CS_CDHASH_LEN} bytes, got {len(raw)}")
        entries.append(raw)
    entries = sorted(set(entries))
    if not entries:
        raise ValueError("TrustCache requires at least one CDHash entry")

    if tc_uuid is None:
        seed = hashlib.sha256(b"hakios-bb-trustcache-v1:" + b"".join(entries)).digest()[:16]
        tc_uuid = uuid.UUID(bytes=seed)

    header = struct.pack("<I16sI", 1, tc_uuid.bytes, len(entries))
    body = b"".join(struct.pack("<20sBB", e, CS_HASHTYPE_SHA256, 0) for e in entries)
    return header + body


def parse_trustcache_v1(blob: bytes) -> dict[str, Any]:
    """Parse & validate an Apple TrustCache v1 binary."""
    if len(blob) < 24:
        raise ValueError("TrustCache v1 blob shorter than 24-byte header")
    version, uuid_bytes, num_entries = struct.unpack_from("<I16sI", blob, 0)
    if version != 1:
        raise ValueError(f"Unsupported TrustCache version {version} (expected 1)")
    expected_len = 24 + num_entries * 22
    if len(blob) != expected_len:
        raise ValueError(f"TrustCache length mismatch: got {len(blob)}, expected {expected_len}")
    entries = []
    prev: bytes | None = None
    for idx in range(num_entries):
        cdhash, hash_type, flags = struct.unpack_from("<20sBB", blob, 24 + idx * 22)
        if prev is not None and cdhash <= prev:
            raise ValueError("TrustCache entries are not strictly sorted")
        prev = cdhash
        entries.append({"cdhash": cdhash.hex(), "hash_type": hash_type, "flags": flags})
    return {
        "version": version,
        "uuid": str(uuid.UUID(bytes=uuid_bytes)).upper(),
        "num_entries": num_entries,
        "entries": entries,
    }


def find_postponement_sites(data: bytes, layout: MachOLayout, *, strict_offsets: bool = True) -> list[dict[str, Any]]:
    """Locate & strictly validate the two 23G90 postponement guard sites."""
    hits: list[int] = []
    start = 0
    while True:
        idx = data.find(POSTPONE_PATTERN_20B, start)
        if idx < 0:
            break
        hits.append(idx)
        start = idx + 1

    if len(hits) != 2:
        raise ValueError(
            f"20B postponement signature matched {len(hits)} site(s) ({[hex(h) for h in hits]}); expected exactly 2"
        )

    text_seg = layout.segments["__TEXT"]
    text_sect = layout.text_section
    sect_start = text_sect["offset"]
    sect_end = sect_start + text_sect["size"]

    sites: list[dict[str, Any]] = []
    for i, pat_off in enumerate(hits):
        patch_off = pat_off + 4
        target_off = patch_off + TARGET_REL_DELTA
        if strict_offsets:
            if pat_off != EXPECTED_PATTERN_OFFSETS[i] or patch_off != EXPECTED_PATCH_OFFSETS[i]:
                raise ValueError(
                    f"Pattern hit #{i + 1} at 0x{pat_off:x} (patch 0x{patch_off:x}) != "
                    f"expected 0x{EXPECTED_PATTERN_OFFSETS[i]:x} (patch 0x{EXPECTED_PATCH_OFFSETS[i]:x})"
                )
        if not (sect_start <= target_off and patch_off + 4 <= sect_end):
            raise ValueError(
                f"Patch site 0x{patch_off:x} / target 0x{target_off:x} outside __TEXT,__text "
                f"[0x{sect_start:x}, 0x{sect_end:x})"
            )

        orig_insn = data[patch_off : patch_off + 4]
        if orig_insn != ORIG_INSN_BYTES:
            raise ValueError(
                f"Original instruction at 0x{patch_off:x} is {orig_insn.hex()}, expected {ORIG_INSN_BYTES.hex()}"
            )
        target_8b = data[target_off : target_off + 8]
        if target_8b != EXPECTED_TARGET_8B:
            raise ValueError(
                f"Target block at 0x{target_off:x} is {target_8b.hex()}, expected {EXPECTED_TARGET_8B.hex()} "
                "(mov w0, #0; b epilogue)"
            )

        va_delta = text_seg.vmaddr - text_seg.fileoff
        sites.append(
            {
                "index": i + 1,
                "pattern_offset": pat_off,
                "patch_offset": patch_off,
                "patch_va": patch_off + va_delta,
                "target_offset": target_off,
                "target_va": target_off + va_delta,
                "orig_hex": orig_insn.hex(),
                "patched_hex": PATCH_INSN_BYTES.hex(),
                "target_insns_hex": target_8b.hex(),
            }
        )
    return sites


def verify_byte_level_diff(
    orig_bytes: bytes,
    orig_layout: MachOLayout,
    patched_bytes: bytes,
    patched_layout: MachOLayout,
    patch_offsets: tuple[int, ...],
) -> dict[str, Any]:
    """Verify ONLY the 2x4B instructions changed outside header size fields and LC_CODE_SIGNATURE."""
    if orig_layout.header_end != patched_layout.header_end:
        raise ValueError(
            f"Mach-O header_end changed: 0x{orig_layout.header_end:x} -> 0x{patched_layout.header_end:x}"
        )
    if orig_layout.uuid_str != patched_layout.uuid_str:
        raise ValueError(f"LC_UUID changed: {orig_layout.uuid_str} -> {patched_layout.uuid_str}")
    if orig_layout.code_sig_dataoff is None or patched_layout.code_sig_dataoff is None:
        raise ValueError("Missing LC_CODE_SIGNATURE during diff verification")
    if orig_layout.code_sig_dataoff != patched_layout.code_sig_dataoff:
        raise ValueError(
            f"LC_CODE_SIGNATURE dataoff shifted: 0x{orig_layout.code_sig_dataoff:x} -> "
            f"0x{patched_layout.code_sig_dataoff:x}"
        )

    # Allowed header mutations caused strictly by codesign_allocate resizing __LINKEDIT + LC_CODE_SIGNATURE
    allowed_header_offsets: set[int] = set()
    linkedit = orig_layout.segments["__LINKEDIT"]
    # LC_SEGMENT_64 layout: +24 vmaddr(8), +32 vmsize(8), +40 fileoff(8), +48 filesize(8)
    for field_off in (linkedit.cmd_off + 32, linkedit.cmd_off + 48):
        allowed_header_offsets.update(range(field_off, field_off + 8))
    if orig_layout.code_sig_cmd_off is not None:
        # LC_CODE_SIGNATURE: +8 dataoff(4), +12 datasize(4)
        allowed_header_offsets.update(range(orig_layout.code_sig_cmd_off + 8, orig_layout.code_sig_cmd_off + 16))

    header_diffs: list[int] = []
    for off in range(orig_layout.header_end):
        if orig_bytes[off] != patched_bytes[off]:
            if off not in allowed_header_offsets:
                raise ValueError(
                    f"Unexpected Mach-O header mutation at 0x{off:x}: "
                    f"0x{orig_bytes[off]:02x} -> 0x{patched_bytes[off]:02x}"
                )
            header_diffs.append(off)

    # Verify body [header_end .. code_sig_dataoff) has ONLY the 2 x 4B patch sites modified
    expected_body_diffs: set[int] = set()
    for po in patch_offsets:
        expected_body_diffs.update(range(po, po + 4))

    body_diffs: list[int] = []
    pre_sig_end = orig_layout.code_sig_dataoff
    orig_body = memoryview(orig_bytes)[orig_layout.header_end : pre_sig_end]
    patched_body = memoryview(patched_bytes)[orig_layout.header_end : pre_sig_end]
    if orig_body != patched_body:
        # Chunk-scan 4 KiB blocks for fast exact diff over 35 MiB
        base = orig_layout.header_end
        chunk = 4096
        for rel in range(0, len(orig_body), chunk):
            end = min(rel + chunk, len(orig_body))
            if orig_body[rel:end] != patched_body[rel:end]:
                for sub in range(rel, end):
                    if orig_body[sub] != patched_body[sub]:
                        body_diffs.append(base + sub)

    if set(body_diffs) != expected_body_diffs:
        unexpected = sorted(set(body_diffs) - expected_body_diffs)
        missing = sorted(expected_body_diffs - set(body_diffs))
        raise ValueError(
            f"Pre-signature body diff mismatch: total={len(body_diffs)} "
            f"unexpected={[hex(x) for x in unexpected[:16]]} missing={[hex(x) for x in missing[:16]]}"
        )

    return {
        "pre_codesig_span_bytes": pre_sig_end - orig_layout.header_end,
        "body_diff_bytes": len(body_diffs),
        "body_diff_offsets": [hex(x) for x in body_diffs],
        "header_codesig_size_diff_bytes": len(header_diffs),
    }


def find_objdump(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit if os.path.isfile(explicit) else None
    for cand in ("llvm-objdump-18", "llvm-objdump", "/opt/unixnu-linux/CommandLineTools/usr/bin/objdump", "objdump"):
        p = shutil.which(cand) if "/" not in cand else (cand if os.path.isfile(cand) else None)
        if p:
            return p
    return None


def verify_disassembly(bin_path: Path, sites: list[dict[str, Any]], objdump_bin: str) -> list[dict[str, Any]]:
    """Double-check patched binary via llvm-objdump disassembly at both sites and their -0x30 targets."""
    results: list[dict[str, Any]] = []
    for s in sites:
        patch_va = s["patch_va"]
        target_va = s["target_va"]
        start_va = target_va - 4
        stop_va = patch_va + 0x18
        proc = subprocess.run(
            [
                objdump_bin,
                "-d",
                f"--start-address=0x{start_va:x}",
                f"--stop-address=0x{stop_va:x}",
                str(bin_path),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        lines = proc.stdout.splitlines()

        patch_re = re.compile(rf"^\s*{patch_va:x}:\s+17fffff4\s+b\s+0x{target_va:x}\b")
        target_mov_re = re.compile(rf"^\s*{target_va:x}:\s+52800000\s+mov\s+w0,\s+#0x0\b")
        target_b_re = re.compile(rf"^\s*{target_va + 4:x}:\s+1400000f\s+b\s+0x{patch_va + 0x10:x}\b")

        matched_patch = [ln.strip() for ln in lines if patch_re.search(ln)]
        matched_mov = [ln.strip() for ln in lines if target_mov_re.search(ln)]
        matched_b = [ln.strip() for ln in lines if target_b_re.search(ln)]
        if not (matched_patch and matched_mov and matched_b):
            raise RuntimeError(
                f"Disassembly verification failed at site #{s['index']} (VA 0x{patch_va:x}):\n{proc.stdout}"
            )
        results.append(
            {
                "site": s["index"],
                "patch_insn": matched_patch[0],
                "target_mov": matched_mov[0],
                "target_branch": matched_b[0],
            }
        )
    return results


def build_mav25_staging_manifest(
    patched_sha256: str,
    cdhash: str,
    inject_dylib_path: str = "/redwood/lib/libredwood26_bb.dylib",
) -> dict[str, Any]:
    """Generate zero-system-rebuild M3 staging & optional Mav25 preboot symlink manifest."""
    return {
        "schema": "hakios.bb.m3.staging.v1",
        "zero_system_rebuild": True,
        "notes": [
            "Stock CommCenter is excluded from read-only system-full-t119.apfs; stage patched binary in root-*.apfs.",
            "userland/init.c unconditionally bind-mounts /redwood/hal onto /System/Library/Audio/Plug-Ins/HAL, "
            "isolating BasebandVoice.driver from audiomxd at runtime.",
            "miniamfi.c validates Mach-O embedded LC_CODE_SIGNATURE entitlements directly without runtime TrustCache.",
        ],
        "root_apfs_files": [
            {
                "dst": "/redwood/bin/CommCenter",
                "mode": "0755",
                "sha256": patched_sha256,
                "cdhash": cdhash,
            },
            {
                "dst": inject_dylib_path,
                "mode": "0755",
                "role": "Fake Boot (shouldBoot=0) + UseAPMediaStack=true + reset-panic guard",
            },
        ],
        "launchd_plists": {
            "com.apple.CommCenter.plist": {
                "Label": "com.apple.CommCenter",
                "ProgramArguments": ["/redwood/bin/CommCenter"],
                "UserName": "_wireless",
                "_LimitLoadToDeviceTree": "baseband",
                "KeepAlive": True,
            },
            "com.apple.abm-helper.plist": {
                "Label": "com.apple.abm-helper",
                "Program": "/System/Library/PrivateFrameworks/ABMHelper.framework/Support/abm-helper",
                "UserName": "_wireless",
            },
        },
        "inject_conf_append": f"; {inject_dylib_path} CommCenter abm-helper",
        "optional_mav25_preboot_symlinks": [
            {
                "link": "/private/var/wireless/Library/Preferences/com.apple.commcenter.plist",
                "purpose": "Writable cellular preferences store under /private/var (RW)",
            },
            {
                "link": "/private/var/wireless/Library/Carrier Bundles/Overlay",
                "purpose": "Writable _wireless CarrierBundleOverlay cache (populated & verified with EnableAPOnlyMode=true / UseAPMediaStack=true via libredwood26_bb.dylib)",
            },
            {
                "link": "/private/preboot/bb-mav25-fw",
                "target": "/fw/modem",
                "purpose": "Optional Mav25 firmware directory symlink if testing full Sahara instead of Fake Boot",
            },
        ],
        "baseband_voice_hal_isolation": {
            "runtime_bind_mount": "/redwood/hal -> /System/Library/Audio/Plug-Ins/HAL (userland/init.c:538)",
            "expected_hal_contents": ["BTAudioHALPlugin.driver", "RedwoodAudio.driver"],
            "forbidden_hal": "BasebandVoice.driver",
            "reason": "Prevents AudioSession_ErrorTimerExpiry -> AudioSession_ResetModem when IOAppleConvergedIPCBBUserClient is absent",
        },
    }


def patch_commcenter(
    input_path: Path,
    out_dir: Path,
    *,
    host_bin: Path = DEFAULT_HOST_BIN,
    signer: str = "codesign",
    expected_sha256: str | None = EXPECTED_COMMCENTER_SHA256,
    expected_uuid: str | None = EXPECTED_COMMCENTER_UUID,
    strict_offsets: bool = True,
    objdump_bin: str | None = None,
    emit_mav25_manifest: bool = False,
) -> dict[str, Any]:
    """Run the full fail-closed patch, re-sign, diff-check, disasm-check, and TrustCache pipeline."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Input CommCenter not found: {input_path}")

    orig_bytes = input_path.read_bytes()
    orig_sha = sha256_bytes(orig_bytes)
    if expected_sha256 is not None and orig_sha != expected_sha256:
        raise ValueError(f"Input SHA-256 mismatch: got {orig_sha}, expected {expected_sha256}")

    orig_layout = parse_macho_64(orig_bytes)
    if expected_uuid is not None and orig_layout.uuid_str != expected_uuid.upper():
        raise ValueError(f"Input LC_UUID mismatch: got {orig_layout.uuid_str}, expected {expected_uuid.upper()}")

    orig_cs = parse_code_signature(orig_bytes, orig_layout)
    if orig_cs["entitlements_xml"] is None or len(orig_cs["entitlements_xml"]) == 0:
        raise ValueError("Input CommCenter has no embedded entitlements")
    orig_ent_xml: bytes = orig_cs["entitlements_xml"]
    orig_ent_dict = plistlib.loads(orig_ent_xml)
    if not isinstance(orig_ent_dict, dict) or len(orig_ent_dict) == 0:
        raise ValueError("Original entitlements plist is empty or not a dictionary")

    sites = find_postponement_sites(orig_bytes, orig_layout, strict_offsets=strict_offsets)

    out_dir.mkdir(parents=True, exist_ok=True)
    out_bin = out_dir / "CommCenter"
    ent_path = out_dir / "commcenter_entitlements.plist"
    tc_path = out_dir / "commcenter_bb.trustcache"
    manifest_path = out_dir / "commcenter_bb_manifest.json"
    mav25_path = out_dir / "mav25_staging_manifest.json"

    # Write extracted entitlements XML and cross-check via host-bin/ldid -e if present
    ent_path.write_bytes(orig_ent_xml)
    ldid_bin = host_bin / "ldid"
    codesign_bin = host_bin / "codesign"
    if not codesign_bin.is_file():
        raise FileNotFoundError(f"host-bin/codesign not found: {codesign_bin}")

    if ldid_bin.is_file():
        ldid_ent = subprocess.run([str(ldid_bin), "-e", str(input_path)], capture_output=True, check=True).stdout
        if ldid_ent != orig_ent_xml:
            raise ValueError("ldid -e entitlements output diverged from Mach-O CSSLOT_ENTITLEMENTS")

    # Apply the 2 x 4-byte patches to a fresh copy
    patched_buf = bytearray(orig_bytes)
    for s in sites:
        po = s["patch_offset"]
        patched_buf[po : po + 4] = PATCH_INSN_BYTES

    tmp_out = out_dir / f".CommCenter.tmp.{os.getpid()}"
    tmp_out.write_bytes(bytes(patched_buf))
    os.chmod(tmp_out, 0o755)
    os.replace(tmp_out, out_bin)

    # Re-sign preserving ALL entitlements, original identifier, and original page size
    if signer == "codesign":
        subprocess.run(
            [
                str(codesign_bin),
                "-f",
                "-s",
                "-",
                "-i",
                orig_cs["identifier"],
                "--pagesize",
                str(orig_cs["page_size"]),
                "--entitlements",
                str(ent_path),
                str(out_bin),
            ],
            check=True,
        )
    elif signer == "ldid":
        if not ldid_bin.is_file():
            raise FileNotFoundError(f"host-bin/ldid not found: {ldid_bin}")
        subprocess.run([str(ldid_bin), f"-S{ent_path}", str(out_bin)], check=True)
    else:
        raise ValueError(f"Unsupported signer {signer!r} (expected 'codesign' or 'ldid')")

    # Verify signature via codesign -v
    subprocess.run([str(codesign_bin), "-v", str(out_bin)], check=True)

    # Parse signed output & verify invariants
    final_bytes = out_bin.read_bytes()
    final_sha = sha256_bytes(final_bytes)
    final_layout = parse_macho_64(final_bytes)
    final_cs = parse_code_signature(final_bytes, final_layout)

    if final_cs["entitlements_xml"] != orig_ent_xml:
        raise ValueError("Post-sign embedded entitlements are NOT byte-identical to original")
    if plistlib.loads(final_cs["entitlements_xml"]) != orig_ent_dict:
        raise ValueError("Post-sign parsed entitlements dict differs from original")
    if signer == "codesign" and final_cs["identifier"] != orig_cs["identifier"]:
        raise ValueError(
            f"Post-sign identifier mismatch: got {final_cs['identifier']!r}, expected {orig_cs['identifier']!r}"
        )
    if ldid_bin.is_file():
        final_ldid_ent = subprocess.run([str(ldid_bin), "-e", str(out_bin)], capture_output=True, check=True).stdout
        if final_ldid_ent != orig_ent_xml:
            raise ValueError("Post-sign ldid -e output differs from original entitlements")

    diff_summary = verify_byte_level_diff(
        orig_bytes,
        orig_layout,
        final_bytes,
        final_layout,
        tuple(s["patch_offset"] for s in sites),
    )

    resolved_objdump = find_objdump(objdump_bin)
    if resolved_objdump is None:
        raise FileNotFoundError("llvm-objdump-18 / objdump not found for post-patch disassembly verification")
    disasm_checks = verify_disassembly(out_bin, sites, resolved_objdump)

    # Build & validate TrustCache v1
    tc_blob = build_trustcache_v1([final_cs["cdhash"]])
    tc_path.write_bytes(tc_blob)
    tc_parsed = parse_trustcache_v1(tc_blob)

    manifest: dict[str, Any] = {
        "schema": "hakios.bb.commcenter_patch.v1",
        "input": {
            "path": str(input_path),
            "size": len(orig_bytes),
            "sha256": orig_sha,
            "uuid": orig_layout.uuid_str,
            "identifier": orig_cs["identifier"],
            "page_size": orig_cs["page_size"],
            "cdhash": orig_cs["cdhash"],
        },
        "output": {
            "path": str(out_bin),
            "size": len(final_bytes),
            "sha256": final_sha,
            "uuid": final_layout.uuid_str,
            "signer": signer,
            "identifier": final_cs["identifier"],
            "flags": hex(final_cs["flags"]),
            "page_size": final_cs["page_size"],
            "cdhash": final_cs["cdhash"],
            "cdhash_sha256": final_cs["cdhash_sha256"],
        },
        "entitlements": {
            "path": str(ent_path),
            "bytes": len(orig_ent_xml),
            "lines": orig_ent_xml.count(b"\n"),
            "key_count": len(orig_ent_dict),
            "sha256": sha256_bytes(orig_ent_xml),
            "byte_identical_after_resign": True,
        },
        "patches": sites,
        "byte_diff_verification": diff_summary,
        "disassembly_verification": disasm_checks,
        "trustcache_v1": {
            "path": str(tc_path),
            "size": len(tc_blob),
            "sha256": sha256_bytes(tc_blob),
            "parsed": tc_parsed,
            "kernel_amfi_note": (
                "miniamfi.c enforces no runtime TrustCache list and consumes embedded "
                "LC_CODE_SIGNATURE entitlements directly; TrustCache v1 is emitted for completeness."
            ),
        },
    }

    if emit_mav25_manifest:
        mav25 = build_mav25_staging_manifest(final_sha, final_cs["cdhash"])
        mav25_path.write_text(json.dumps(mav25, indent=2) + "\n", encoding="utf-8", newline="\n")
        manifest["mav25_staging_manifest"] = str(mav25_path)

    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return manifest


def _render_tapi_tbd_v4(install_name: str, symbols: list[str]) -> str:
    sym_list = ", ".join(symbols)
    return (
        "--- !tapi-tbd\n"
        "tbd-version:     4\n"
        "targets:         [ arm64-ios, arm64e-ios ]\n"
        f"install-name:    '{install_name}'\n"
        "current-version: 1.0.0\n"
        "exports:\n"
        "  - targets:         [ arm64-ios, arm64e-ios ]\n"
        f"    symbols:         [ {sym_list} ]\n"
        "...\n"
    )


def verify_x8_sret_disassembly(cxx_obj_path: Path, objdump_bin: str) -> list[str]:
    """Verify rw_dictAfterMergingPlistsAtPath uses ARM64e x8 indirect sret ABI (NOT x0 return)."""
    proc = subprocess.run(
        [objdump_bin, "-d", "-r", str(cxx_obj_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    disasm = proc.stdout
    fn_lines = [ln.strip() for ln in disasm.splitlines() if ln.strip()]
    body = "\n".join(fn_lines)

    # ARM64e sret ABI: function saves incoming x8 (e.g. `mov x19, x8`) and loads/stores
    # the CFDictionaryRef through that saved sret slot (never returning CFDictionaryRef in x0).
    uses_x8 = bool(re.search(r"\b(?:mov|str)\s+x\d+,\s*x8\b|\bmov\s+x8,\s*x\d+\b|\b(?:ldr|str)\s+x\d+,\s*\[x8\b", body))
    stores_back = bool(re.search(r"\bstr\s+x0,\s*\[x(?:8|19|20|21|22|23|24|25|26|27|28)\b", body))
    calls_patcher = "_rw_bb26_patch_ims_config_plist" in body
    calls_orig = CARRIER_BUNDLE_UTILS_MERGE_SYM in body
    calls_phone_patcher = "_rw_bb26_patch_rest_phone_number" in body
    calls_phone_orig = COMMCENTER_BASE_WRITE_PHONE_SYM in body
    if not (uses_x8 and stores_back):
        raise RuntimeError(
            f"x8 sret ABI check FAILED for rw_dictAfterMergingPlistsAtPath "
            f"(uses_x8={uses_x8}, stores_back={stores_back}):\n{body}"
        )
    if not (calls_patcher and calls_orig and calls_phone_patcher and calls_phone_orig):
        raise RuntimeError(
            f"inject_bb26_cxx.o missing expected relocations "
            f"(orig={calls_orig} patcher={calls_patcher} phone_orig={calls_phone_orig} phone_patcher={calls_phone_patcher}):\n{body}"
        )
    return fn_lines


def _build_link_stub_dylib(
    tdir: Path,
    stub_name: str,
    install_name: str,
    symbols: list[str],
    *,
    host_bin: Path,
    ios_sdk: Path,
    ios_env: dict[str, str],
) -> Path:
    """Emit a tapi-tbd v4 spec and compile a tiny arm64e stub dylib (works on ld64 without libtapi)."""
    tbd_path = tdir / f"{stub_name}.tbd"
    tbd_path.write_text(_render_tapi_tbd_v4(install_name, symbols), encoding="utf-8", newline="\n")

    src_lines = []
    for idx, sym in enumerate(symbols):
        src_lines.append(f'void _rw_stub_{idx}(void) __asm__("{sym}");')
        src_lines.append(f"void _rw_stub_{idx}(void) {{}}")
    stub_c = tdir / f"{stub_name}_stub.c"
    stub_c.write_text("\n".join(src_lines) + "\n", encoding="utf-8", newline="\n")

    stub_dylib = tdir / f"{stub_name}.dylib"
    subprocess.run(
        [
            str(host_bin / "xnu-clang"),
            "-arch", "arm64e",
            "-isysroot", str(ios_sdk),
            "-miphoneos-version-min=17.0",
            "-dynamiclib",
            "-install_name", install_name,
            "-compatibility_version", "1.0.0",
            "-current_version", "1.0.0",
            str(stub_c),
            "-o", str(stub_dylib),
        ],
        env=ios_env,
        check=True,
    )
    return stub_dylib


def build_inject_bb26(
    repo_root: Path,
    out_dir: Path,
    *,
    host_bin: Path = DEFAULT_HOST_BIN,
    ios_sdk: Path = DEFAULT_IOS_SDK,
    objdump_bin: str | None = None,
) -> dict[str, Any]:
    """Compile, link against exact install-name private stubs, sign, and audit libredwood26_bb.dylib."""
    src_c = repo_root / "userland/inject_bb26.c"
    src_cxx = repo_root / "userland/inject_bb26_cxx.cpp"
    for req in (src_c, src_cxx, host_bin / "xnu-clang", host_bin / "xnu-clang++", host_bin / "codesign"):
        if not req.is_file():
            raise FileNotFoundError(f"Missing required build input/tool: {req}")
    if not ios_sdk.is_dir():
        raise FileNotFoundError(f"Missing iOS SDK directory: {ios_sdk}")

    resolved_objdump = find_objdump(objdump_bin)
    if resolved_objdump is None:
        raise FileNotFoundError("llvm-objdump-18 / objdump not found for libredwood26_bb.dylib audit")

    out_dir.mkdir(parents=True, exist_ok=True)
    out_dylib = out_dir / "libredwood26_bb.dylib"

    ios_env = dict(os.environ)
    ios_env["PATH"] = f"{host_bin}:/opt/unixnu-linux/CommandLineTools/usr/bin:/usr/bin:/bin"

    with tempfile.TemporaryDirectory(prefix="bb26_build_", dir=str(out_dir)) as td:
        tdir = Path(td)
        stub_cbu = _build_link_stub_dylib(
            tdir,
            "CarrierBundleUtilities",
            CARRIER_BUNDLE_UTILS_INSTALL_NAME,
            [
                CARRIER_BUNDLE_UTILS_MERGE_SYM,
                CARRIER_BUNDLE_UTILS_VERIFY_SYM,
                CARRIER_BUNDLE_UTILS_VERIFY_TYPE_SYM,
            ],
            host_bin=host_bin,
            ios_sdk=ios_sdk,
            ios_env=ios_env,
        )
        stub_ccb = _build_link_stub_dylib(
            tdir,
            "libCommCenterBase",
            COMMCENTER_BASE_INSTALL_NAME,
            [
                COMMCENTER_BASE_SHOULD_AP_SYM,
                COMMCENTER_BASE_WRITE_PHONE_SYM,
                COMMCENTER_BASE_SIMSLOT_STR_SYM,
            ],
            host_bin=host_bin,
            ios_sdk=ios_sdk,
            ios_env=ios_env,
        )

        obj_c = tdir / "inject_bb26.o"
        obj_cxx = tdir / "inject_bb26_cxx.o"

        # Compile C unit (-fblocks uses libSystem.B.dylib's built-in libsystem_blocks, zero new dylibs)
        subprocess.run(
            [
                str(host_bin / "xnu-clang"),
                "-arch", "arm64e",
                "-isysroot", str(ios_sdk),
                "-miphoneos-version-min=17.0",
                "-Os",
                "-fblocks",
                "-Wall", "-Wextra", "-Wformat=2", "-Werror",
                "-c", str(src_c),
                "-o", str(obj_c),
            ],
            env=ios_env,
            check=True,
        )

        # Compile C++ x8-sret unit (-fno-exceptions -fno-rtti -> ZERO libc++/libc++abi dependency)
        subprocess.run(
            [
                str(host_bin / "xnu-clang++"),
                "-arch", "arm64e",
                "-isysroot", str(ios_sdk),
                "-miphoneos-version-min=17.0",
                "-std=c++17",
                "-Os",
                "-fno-exceptions",
                "-fno-rtti",
                "-Wall", "-Wextra", "-Wformat=2", "-Werror",
                "-c", str(src_cxx),
                "-o", str(obj_cxx),
            ],
            env=ios_env,
            check=True,
        )

        # Hard-verify x8 indirect sret ABI in compiled C++ object before linking
        x8_disasm = verify_x8_sret_disassembly(obj_cxx, resolved_objdump)

        # Link arm64e dylib with exact install-name stubs
        tmp_dylib = tdir / "libredwood26_bb.dylib"
        subprocess.run(
            [
                str(host_bin / "xnu-clang"),
                "-arch", "arm64e",
                "-isysroot", str(ios_sdk),
                "-miphoneos-version-min=17.0",
                "-Os",
                "-dynamiclib",
                "-install_name", INJECT_BB26_INSTALL_NAME,
                "-framework", "CoreFoundation",
                str(obj_c),
                str(obj_cxx),
                str(stub_cbu),
                str(stub_ccb),
                "-o", str(tmp_dylib),
            ],
            env=ios_env,
            check=True,
        )
        os.chmod(tmp_dylib, 0o755)
        os.replace(tmp_dylib, out_dylib)

    # Ad-hoc sign & verify
    subprocess.run(
        [str(host_bin / "codesign"), "-f", "-s", "-", "-i", "com.hakios.bb26", str(out_dylib)],
        env=ios_env,
        check=True,
    )
    subprocess.run([str(host_bin / "codesign"), "-v", str(out_dylib)], env=ios_env, check=True)
    dvv = subprocess.run(
        [str(host_bin / "codesign"), "-dvv", str(out_dylib)],
        env=ios_env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    if "identifier=com.hakios.bb26" not in dvv:
        raise RuntimeError(f"Unexpected codesign -dvv on libredwood26_bb.dylib:\n{dvv}")

    # Audit 1: Exact --dylibs-used install_name whitelist
    dylibs_out = subprocess.run(
        [resolved_objdump, "--macho", "--dylibs-used", str(out_dylib)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    allowed_dylibs = {
        INJECT_BB26_INSTALL_NAME,
        "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
        "/usr/lib/libSystem.B.dylib",
        CARRIER_BUNDLE_UTILS_INSTALL_NAME,
        COMMCENTER_BASE_INSTALL_NAME,
    }
    found_dylibs: set[str] = set()
    for ln in dylibs_out.splitlines()[1:]:
        s = ln.strip()
        if not s:
            continue
        dep = s.split(" (", 1)[0].strip()
        found_dylibs.add(dep)
        if dep not in allowed_dylibs:
            raise RuntimeError(f"Unexpected dependency linked into libredwood26_bb.dylib: {dep!r}\n{dylibs_out}")
    missing_deps = allowed_dylibs - found_dylibs
    if missing_deps:
        raise RuntimeError(f"Missing required dylib install_name(s) in libredwood26_bb.dylib: {sorted(missing_deps)}\n{dylibs_out}")

    # Audit 2: Exact --chained-fixups / --bind symbols
    fixups_out = subprocess.run(
        [resolved_objdump, "--macho", "--chained-fixups", "--bind", str(out_dylib)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    required_syms = (
        CARRIER_BUNDLE_UTILS_MERGE_SYM,
        CARRIER_BUNDLE_UTILS_VERIFY_SYM,
        CARRIER_BUNDLE_UTILS_VERIFY_TYPE_SYM,
        COMMCENTER_BASE_SHOULD_AP_SYM,
        COMMCENTER_BASE_WRITE_PHONE_SYM,
        COMMCENTER_BASE_SIMSLOT_STR_SYM,
        "_CFPropertyListCreateWithData",
        "_CFPropertyListCreateWithStream",
        "__os_feature_enabled_impl",
    )
    for sym in required_syms:
        if sym not in fixups_out:
            raise RuntimeError(f"Missing required chained-fixup/bind symbol {sym!r} in libredwood26_bb.dylib:\n{fixups_out}")

    # Audit 3: __DATA,__interpose section present with exact 6 entries (96 B on arm64e)
    hdrs_out = subprocess.run(
        [resolved_objdump, "--macho", "--private-headers", str(out_dylib)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    m_ip = re.search(
        r"sectname\s+__interpose\s*\n\s*segname\s+__DATA\s*\n\s*addr\s+0x[0-9a-fA-F]+\s*\n\s*size\s+(0x[0-9a-fA-F]+)",
        hdrs_out,
    )
    if not m_ip:
        raise RuntimeError(f"Missing __DATA,__interpose section in libredwood26_bb.dylib:\n{hdrs_out}")
    interpose_bytes = int(m_ip.group(1), 16)
    if interpose_bytes != INJECT_BB26_EXPECTED_INTERPOSE_BYTES:
        raise RuntimeError(
            f"Unexpected __DATA,__interpose size: {interpose_bytes} B "
            f"(expected {INJECT_BB26_EXPECTED_INTERPOSE_BYTES} B for {INJECT_BB26_EXPECTED_INTERPOSE_ENTRIES} entries)"
        )

    dylib_bytes = out_dylib.read_bytes()
    return {
        "path": str(out_dylib),
        "size": len(dylib_bytes),
        "sha256": sha256_bytes(dylib_bytes),
        "install_name": INJECT_BB26_INSTALL_NAME,
        "linked_dylibs": sorted(found_dylibs),
        "interpose_entries": INJECT_BB26_EXPECTED_INTERPOSE_ENTRIES,
        "interpose_bytes": interpose_bytes,
        "x8_sret_verified": True,
        "x8_sret_disasm_lines": len(x8_disasm),
        "codesign_valid": True,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Patch 23G90 CommCenter postponement guards, preserve entitlements, re-sign, and emit TrustCache v1."
    )
    ap.add_argument("--input", type=Path, default=DEFAULT_INPUT, help="Read-only 23G90 CommCenter binary path")
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Output directory (MUST be outside git)")
    ap.add_argument("--host-bin", type=Path, default=DEFAULT_HOST_BIN, help="Path to host-bin containing codesign/ldid")
    ap.add_argument("--ios-sdk", type=Path, default=DEFAULT_IOS_SDK, help="Path to iPhoneOS.sdk for building libredwood26_bb.dylib")
    ap.add_argument("--repo-root", type=Path, default=DEFAULT_REPO_ROOT, help="Repository root holding userland/inject_bb26*")
    ap.add_argument("--signer", choices=("codesign", "ldid"), default="codesign", help="Mach-O ad-hoc signer to invoke")
    ap.add_argument("--expected-sha256", default=EXPECTED_COMMCENTER_SHA256, help="Expected input SHA-256")
    ap.add_argument("--expected-uuid", default=EXPECTED_COMMCENTER_UUID, help="Expected input LC_UUID")
    ap.add_argument("--objdump", default=None, help="Explicit path to llvm-objdump-18 / objdump")
    ap.add_argument("--emit-mav25-manifest", action="store_true", help="Also write mav25_staging_manifest.json")
    ap.add_argument("--build-inject-dylib", action="store_true", help="Also compile, sign, and audit libredwood26_bb.dylib")
    args = ap.parse_args(argv)

    manifest = patch_commcenter(
        args.input,
        args.out_dir,
        host_bin=args.host_bin,
        signer=args.signer,
        expected_sha256=args.expected_sha256,
        expected_uuid=args.expected_uuid,
        objdump_bin=args.objdump,
        emit_mav25_manifest=args.emit_mav25_manifest,
    )
    print(
        f"[OK] Patched CommCenter -> {manifest['output']['path']}\n"
        f"     sha256={manifest['output']['sha256']}\n"
        f"     cdhash={manifest['output']['cdhash']} identifier={manifest['output']['identifier']}\n"
        f"     entitlements={manifest['entitlements']['lines']} lines / {manifest['entitlements']['bytes']} B "
        f"({manifest['entitlements']['key_count']} keys, byte-identical)\n"
        f"     body_diff={manifest['byte_diff_verification']['body_diff_bytes']} B at "
        f"{[hex(s['patch_offset']) for s in manifest['patches']]}\n"
        f"     trustcache_v1={manifest['trustcache_v1']['path']} ({manifest['trustcache_v1']['size']} B)"
    )
    if args.build_inject_dylib:
        inj = build_inject_bb26(
            args.repo_root,
            args.out_dir,
            host_bin=args.host_bin,
            ios_sdk=args.ios_sdk,
            objdump_bin=args.objdump,
        )
        print(
            f"[OK] Built libredwood26_bb.dylib -> {inj['path']}\n"
            f"     size={inj['size']} B sha256={inj['sha256']}\n"
            f"     interpose={inj['interpose_entries']} entries ({inj['interpose_bytes']} B) "
            f"x8_sret={inj['x8_sret_verified']} dylibs={len(inj['linked_dylibs'])}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
