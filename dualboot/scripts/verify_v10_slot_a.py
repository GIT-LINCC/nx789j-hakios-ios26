#!/usr/bin/env python3
"""Automated Slot-A trial validation script for NX789J DualBoot v10.

Two operating modes:
  1. --offline (DEFAULT, zero ADB / zero device / CI & host-testable):
     - Audits a built dualboot_v10_boot.img (+ optional --uefi-fd & --stock-boot):
       Android v3/v4 header, gzip payload, BootShim <= 4096 B & NXDBHFV9 handoff
       signature, embedded 3 MiB SILICIUM_UEFI.fd (_FVH + free tail), embedded
       ARM64 Linux GKI kernel header (booting.rst) & byte-for-byte match against
       --stock-boot, ramdisk & AVB0/AVBf integrity, and <= 96 MiB boot_a bound.
     - Audits captured serial / RAMOOPS logs (--serial-log and/or --ramoops-bin,
       supporting raw 0xE4A00000 DBGC persistent_ram rings or linearized
       /sys/fs/pstore/console-ramoops-0 text) for DualBoot v10 boot markers,
       zero-write pre-boot [DualBoot-Diag] summaries, direct-Android handoff
       markers, iOS lowdma handoff markers, and XNU panic detection.
     - Verifies hardware safety invariants statically on deploy_dualboot.py and
       slot_retry.py (zero boot_b/vendor_boot_b/LUN 5 writes in slot-a mode,
       plus live in-memory LUN 4 4096B-sector GPT single-trial retries=1 &
       negative boot_b-unsuccessful refusal tests).

  2. --live --confirm-slot-a-live (real-device Slot-A trial orchestrator):
     - Runs the full --offline image & safety preflight FIRST (aborts on any
       failure before touching ADB).
     - Verifies NX789J is in Android _b with golden backup intact and hashes
       boot_b + vendor_boot_b before flashing.
     - Delegates strictly to dualboot/scripts/deploy_dualboot.py --mode slot-a
       (writes ONLY boot_a + LUN 4 retries=1; NEVER touches boot_b,
       vendor_boot_b, or LUN 5).
     - Optionally waits for Android _b return, collects read-only
       /sys/fs/pstore/console-ramoops-0, re-verifies boot_b + vendor_boot_b
       SHA-256 unchanged, runs the log analyzer, and writes JSON evidence.

SPDX-License-Identifier: BSD-2-Clause-Patent
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shlex
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ANDROID_MAGIC = b"ANDROID!"
VNDRBOOT_MAGIC = b"VNDRBOOT"
XNUP_MAGIC = 0x50554E58  # "XNUP" LE
XNUP_MAX_SIZE = 0x10000000
ARM64_IMAGE_MAGIC = b"ARM\x64"
DBGC_MAGIC = b"DBGC"
HANDOFF_MAGIC_U64 = 0x395646484244584E  # "NXDBHFV9"
HANDOFF_SEED_U64 = 0x9E3779B97F4A7C15
HANDOFF_MUL_U64 = 0xBF58476D1CE4E5B9
HANDOFF_MAGIC_BYTES = struct.pack("<Q", HANDOFF_MAGIC_U64)
TRAMPOLINE_PA = 0xA75FE000
TRAMPOLINE_SIZE = 0x1000
PAGE_SIZE = 4096
FD_OFFSET = 0x1000
FD_SIZE = 0x300000
ANDROID_KERNEL_OFFSET = 0x400000
ANDROID_TARGET_PA = 0xA8000000
KERNEL_WIN_END = 0xB8000000
BOOT_A_MAX_BYTES = 96 * 1024 * 1024
GPT_SECTOR = 4096

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_arm64_kernel_from_raw(raw: bytes) -> bytes:
    if len(raw) >= 0x40 and raw[0x38:0x3C] == ARM64_IMAGE_MAGIC:
        return raw
    if raw[:2] == b"\x1f\x8b":
        dec = gzip.decompress(raw)
        if len(dec) >= 0x40 and dec[0x38:0x3C] == ARM64_IMAGE_MAGIC:
            return dec
        raise ValueError("Decompressed gzip kernel lacks ARM64 Image magic @ 0x38")
    raise ValueError(f"Unsupported kernel payload format (magic={raw[:8].hex()})")


def parse_android_boot_header(img: bytes) -> Dict[str, Any]:
    if len(img) < PAGE_SIZE or img[:8] != ANDROID_MAGIC:
        raise ValueError("Missing ANDROID! magic or image < 4096 B")
    (
        _magic,
        kernel_size,
        ramdisk_size,
        os_version,
        header_size,
        _r0,
        _r1,
        _r2,
        _r3,
        header_version,
    ) = struct.unpack_from("<8s9I", img, 0)
    if header_version not in (3, 4):
        raise ValueError(f"Unsupported Android boot header_version={header_version} (expected 3 or 4)")
    if kernel_size == 0:
        raise ValueError("Android boot image kernel_size == 0")
    kernel_off = PAGE_SIZE
    ramdisk_off = kernel_off + align_up(kernel_size, PAGE_SIZE)
    if ramdisk_off + ramdisk_size > len(img):
        raise ValueError("Truncated Android boot image (kernel/ramdisk exceeds file length)")

    avb_info: Optional[Dict[str, Any]] = None
    if len(img) >= 64 and img[-64:-60] == b"AVBf":
        ver_maj, ver_min, orig_sz, vbmeta_off, vbmeta_sz, _res = struct.unpack_from(
            ">IIQQQQ", img, len(img) - 60
        )
        if vbmeta_off + 4 > len(img) or img[vbmeta_off : vbmeta_off + 4] != b"AVB0":
            raise ValueError(f"Corrupt AVBf footer: AVB0 magic missing at {vbmeta_off:#x}")
        avb_info = {
            "version": f"{ver_maj}.{ver_min}",
            "orig_size": orig_sz,
            "vbmeta_offset": vbmeta_off,
            "vbmeta_size": vbmeta_sz,
            "footer_sha256": sha256_bytes(img[vbmeta_off:]),
        }

    return {
        "header_version": header_version,
        "header_size": header_size,
        "os_version": os_version,
        "cmdline": img[44 : 44 + 1536],
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
        "kernel_raw": img[kernel_off : kernel_off + kernel_size],
        "ramdisk_raw": img[ramdisk_off : ramdisk_off + ramdisk_size] if ramdisk_size > 0 else b"",
        "avb": avb_info,
        "total_size": len(img),
    }


def verify_boot_image(
    image_path: Path,
    uefi_fd_path: Optional[Path] = None,
    stock_boot_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Perform strict offline structural & cryptographic verification of dualboot_v10_boot.img."""
    errors: List[str] = []
    if not image_path.is_file():
        return {"ok": False, "errors": [f"Image file not found: {image_path}"]}

    img_bytes = image_path.read_bytes()
    res: Dict[str, Any] = {
        "ok": False,
        "image_path": str(image_path),
        "image_bytes": len(img_bytes),
        "image_sha256": sha256_bytes(img_bytes),
        "errors": errors,
    }

    if len(img_bytes) > BOOT_A_MAX_BYTES:
        errors.append(f"Image size {len(img_bytes)} B exceeds boot_a 96 MiB limit ({BOOT_A_MAX_BYTES} B)")
        return res

    try:
        hdr = parse_android_boot_header(img_bytes)
    except ValueError as exc:
        errors.append(str(exc))
        return res

    res["header_version"] = hdr["header_version"]
    res["kernel_gz_bytes"] = hdr["kernel_size"]
    res["ramdisk_bytes"] = hdr["ramdisk_size"]
    res["avb"] = hdr["avb"]

    if hdr["kernel_raw"][:2] != b"\x1f\x8b":
        errors.append(f"DualBoot kernel payload is not gzip-compressed (first bytes={hdr['kernel_raw'][:4].hex()})")
        return res

    try:
        blob = gzip.decompress(hdr["kernel_raw"])
    except Exception as exc:
        errors.append(f"gzip decompression of DualBoot kernel payload failed: {exc}")
        return res

    res["raw_blob_bytes"] = len(blob)
    if len(blob) < ANDROID_KERNEL_OFFSET + 0x40:
        errors.append(f"Decompressed payload too small: {len(blob)} B < {ANDROID_KERNEL_OFFSET + 0x40:#x}")
        return res

    # 1. BootShim prefix [0..0x1000)
    shim = blob[0:FD_OFFSET]
    shim_code0, shim_code1 = struct.unpack_from("<II", shim, 0x00)
    shim_text_off, shim_img_size, shim_flags = struct.unpack_from("<QQQ", shim, 0x08)
    shim_magic = shim[0x38:0x3C]
    shim_used = len(shim.rstrip(b"\x00"))
    res["bootshim"] = {
        "used_bytes": shim_used,
        "magic": shim_magic.decode("ascii", errors="replace"),
        "image_size": shim_img_size,
        "flags": shim_flags,
        "has_db_shim_tag": b"[DB_SHIM]" in shim,
        "has_handoff_magic": HANDOFF_MAGIC_BYTES in shim,
    }
    if shim_code0 in (0, 0xFFFFFFFF) or shim_code1 in (0, 0xFFFFFFFF):
        errors.append("BootShim ARM64 entry instructions invalid")
    if shim_magic != ARM64_IMAGE_MAGIC:
        errors.append(f"BootShim missing ARM64 Image magic @ 0x38 (got {shim_magic!r})")
    if shim_text_off != 0:
        errors.append(f"BootShim text_offset non-zero ({shim_text_off:#x})")
    if shim_used > FD_OFFSET:
        errors.append(f"BootShim exceeds 4096 B ({shim_used} B)")
    if not res["bootshim"]["has_db_shim_tag"]:
        errors.append("BootShim missing '[DB_SHIM]' RAMOOPS diagnostic tag")
    if not res["bootshim"]["has_handoff_magic"]:
        errors.append("BootShim missing v9/v10 'NXDBHFV9' handoff magic")

    # 2. Embedded SILICIUM_UEFI.fd [0x1000..0x301000)
    fd_blob = blob[FD_OFFSET : FD_OFFSET + FD_SIZE]
    fd_sha = sha256_bytes(fd_blob)
    fd_free_tail = len(fd_blob) - len(fd_blob.rstrip(b"\xff"))
    has_fvh = b"_FVH" in fd_blob[: 256 * 1024]
    res["uefi_fd"] = {
        "bytes": len(fd_blob),
        "sha256": fd_sha,
        "free_tail_bytes": fd_free_tail,
        "has_fvh": has_fvh,
    }
    if len(fd_blob) != FD_SIZE:
        errors.append(f"Embedded FD length mismatch: {len(fd_blob)} != {FD_SIZE}")
    if not has_fvh:
        errors.append("Embedded SILICIUM_UEFI.fd missing '_FVH' Firmware Volume header")
    if fd_free_tail < 65536:
        errors.append(f"Embedded SILICIUM_UEFI.fd free tail critically low ({fd_free_tail} B < 64 KiB)")
    if uefi_fd_path is not None:
        if not uefi_fd_path.is_file():
            errors.append(f"--uefi-fd file not found: {uefi_fd_path}")
        else:
            exp_fd_sha = sha256_file(uefi_fd_path)
            res["uefi_fd"]["expected_sha256"] = exp_fd_sha
            if exp_fd_sha != fd_sha:
                errors.append(f"Embedded FD SHA-256 mismatch: {fd_sha} != {exp_fd_sha}")

    # 3. Embedded Android GKI kernel [0x400000..)
    kern = blob[ANDROID_KERNEL_OFFSET:]
    k_code0, = struct.unpack_from("<I", kern, 0x00)
    k_text_off, k_img_size, k_flags = struct.unpack_from("<QQQ", kern, 0x08)
    k_magic = kern[0x38:0x3C]
    k_sha = sha256_bytes(kern)
    aligned_k_img_size = align_up(max(k_img_size, len(kern)), 0x10000)
    res["android_kernel"] = {
        "bytes": len(kern),
        "sha256": k_sha,
        "magic": k_magic.decode("ascii", errors="replace"),
        "text_offset": k_text_off,
        "image_size": k_img_size,
        "flags": k_flags,
    }
    if k_code0 in (0, 0xFFFFFFFF):
        errors.append(f"Embedded Android kernel invalid code0 ({k_code0:#x})")
    if k_magic != ARM64_IMAGE_MAGIC:
        errors.append(f"Embedded Android kernel missing ARM64 Image magic @ 0x38 (got {k_magic!r})")
    if k_text_off != 0:
        errors.append(f"Embedded Android kernel text_offset non-zero ({k_text_off:#x})")
    if (k_flags & 1) != 0:
        errors.append(f"Embedded Android kernel flags bit 0 set (big-endian unsupported: {k_flags:#x})")
    if k_img_size < len(kern):
        errors.append(f"Embedded Android kernel image_size ({k_img_size:#x}) < kernel bytes ({len(kern):#x})")
    if ANDROID_TARGET_PA + aligned_k_img_size > KERNEL_WIN_END:
        errors.append(
            f"Embedded Android kernel span ({ANDROID_TARGET_PA:#x}+{aligned_k_img_size:#x}) exceeds 256 MiB Kernel window"
        )
    if shim_img_size != ANDROID_KERNEL_OFFSET + aligned_k_img_size:
        errors.append(
            f"BootShim IMAGE_SIZE ({shim_img_size:#x}) != 0x400000 + aligned kernel image_size ({ANDROID_KERNEL_OFFSET + aligned_k_img_size:#x})"
        )

    # 4. Optional byte-for-byte comparison against --stock-boot
    if stock_boot_path is not None:
        if not stock_boot_path.is_file():
            errors.append(f"--stock-boot file not found: {stock_boot_path}")
        else:
            stock_bytes = stock_boot_path.read_bytes()
            try:
                shdr = parse_android_boot_header(stock_bytes)
                skern = extract_arm64_kernel_from_raw(shdr["kernel_raw"])
            except Exception as exc:
                errors.append(f"Failed to parse --stock-boot: {exc}")
            else:
                skern_sha = sha256_bytes(skern)
                res["stock_match"] = {
                    "stock_kernel_sha256": skern_sha,
                    "kernel_match": (skern_sha == k_sha),
                    "ramdisk_match": (shdr["ramdisk_raw"] == hdr["ramdisk_raw"]),
                    "header_version_match": (shdr["header_version"] == hdr["header_version"]),
                    "avb_match": (
                        shdr["avb"] is None
                        or (
                            hdr["avb"] is not None
                            and shdr["avb"]["footer_sha256"] == hdr["avb"]["footer_sha256"]
                        )
                    ),
                }
                if not res["stock_match"]["kernel_match"]:
                    errors.append(f"Embedded GKI kernel SHA mismatch vs --stock-boot ({k_sha} != {skern_sha})")
                if not res["stock_match"]["ramdisk_match"]:
                    errors.append("Ramdisk mismatch vs --stock-boot")
                if not res["stock_match"]["header_version_match"]:
                    errors.append(
                        f"Header version mismatch vs --stock-boot (v{hdr['header_version']} != v{shdr['header_version']})"
                    )
                if not res["stock_match"]["avb_match"]:
                    errors.append("AVB0/AVBf footer mismatch vs --stock-boot")

    res["ok"] = len(errors) == 0
    return res


def _handoff_checksum(fields_7: Tuple[int, ...]) -> int:
    """Exact 64-bit avalanche hash matching BootShim.Dualboot.S & DualBootHandoff.h."""
    mask = (1 << 64) - 1
    acc = HANDOFF_SEED_U64
    for v in fields_7:
        acc = ((acc ^ (v & mask)) * HANDOFF_MUL_U64) & mask
        acc ^= (acc >> 31)
    return acc & mask


def _ranges_overlap(a0: int, alen: int, b0: int, blen: int) -> bool:
    if alen <= 0 or blen <= 0:
        return False
    return (a0 < b0 + blen) and (b0 < a0 + alen)


def verify_handoff_snapshot(
    handoff_path: Path,
    image_audit: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Offline validator for a 64-byte DUALBOOT_HANDOFF (0xA75FF800) binary snapshot."""
    errors: List[str] = []
    if not handoff_path.is_file():
        return {"ok": False, "errors": [f"Handoff snapshot file not found: {handoff_path}"]}

    raw = handoff_path.read_bytes()
    res: Dict[str, Any] = {
        "ok": False,
        "handoff_path": str(handoff_path),
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "errors": errors,
    }
    if len(raw) < 64:
        errors.append(f"Handoff snapshot too small: {len(raw)} B < 64 B")
        return res

    fields = struct.unpack_from("<8Q", raw, 0)
    magic, fdt_pa, shim_pa, and_off, and_bytes, and_img_sz, fdt_sz, csum = fields
    exp_csum = _handoff_checksum(fields[:7])
    res["fields"] = {
        "magic": f"{magic:#018x}",
        "fdt_pa": f"{fdt_pa:#x}",
        "shim_head_pa": f"{shim_pa:#x}",
        "android_offset": f"{and_off:#x}",
        "android_bytes": and_bytes,
        "android_image_size": f"{and_img_sz:#x}",
        "fdt_total_size": fdt_sz,
        "checksum": f"{csum:#018x}",
        "expected_checksum": f"{exp_csum:#018x}",
    }

    if magic != HANDOFF_MAGIC_U64:
        errors.append(f"Bad handoff magic: {magic:#018x} != {HANDOFF_MAGIC_U64:#018x}")
    if csum != exp_csum:
        errors.append(f"Handoff checksum mismatch: {csum:#018x} != {exp_csum:#018x}")
    if fdt_pa < 0x80000000 or fdt_pa >= 0xFFE00000 or (fdt_pa & 3) != 0:
        errors.append(f"Invalid fdt_pa: {fdt_pa:#x}")
    if fdt_sz < 0x40 or fdt_sz > 0x200000:
        errors.append(f"Invalid fdt_total_size: {fdt_sz} B (expected 64..2097152)")
    if shim_pa < 0x80000000 or shim_pa >= 0xFFE00000:
        errors.append(f"Invalid shim_head_pa: {shim_pa:#x}")
    if and_off < 0x301000 or and_off > 0x04000000:
        errors.append(f"Invalid android_offset: {and_off:#x}")
    if and_bytes < 0x1000 or and_bytes > 0x08000000:
        errors.append(f"Invalid android_bytes: {and_bytes}")
    copy_bytes = align_up(and_bytes, 16)
    if and_img_sz < copy_bytes or ANDROID_TARGET_PA + and_img_sz > KERNEL_WIN_END:
        errors.append(
            f"Invalid android_image_size ({and_img_sz:#x}) for copy_bytes={copy_bytes} within [0xA8000000,0xB8000000)"
        )
    if _ranges_overlap(fdt_pa, fdt_sz, ANDROID_TARGET_PA, and_img_sz):
        errors.append("FDT overlaps relocated Android kernel target range [0xA8000000, +image_size)")
    if _ranges_overlap(fdt_pa, fdt_sz, TRAMPOLINE_PA, TRAMPOLINE_SIZE):
        errors.append("FDT overlaps PIC trampoline page 0xA75FE000")

    if image_audit and image_audit.get("ok") and "android_kernel" in image_audit:
        ak = image_audit["android_kernel"]
        if ak["bytes"] != and_bytes:
            errors.append(f"Handoff android_bytes ({and_bytes}) != image embedded kernel ({ak['bytes']})")
        exp_img_sz = align_up(max(ak["image_size"], ak["bytes"]), 0x10000)
        if exp_img_sz != and_img_sz:
            errors.append(f"Handoff android_image_size ({and_img_sz:#x}) != image aligned image_size ({exp_img_sz:#x})")

    res["ok"] = len(errors) == 0
    return res


def verify_vendor_boot_a_xnup(vendor_boot_path: Path) -> Dict[str, Any]:
    """Offline validator for NX789J Slot-A vendor_boot_a.img VNDRBOOT + XNUP payload.

    Mirrors XnuLoader.c:LoadXnupFromLun4VendorBootA() and DualBootToIos() verbatim:
      - Verifies <= 96 MiB partition limit & VNDRBOOT header (v3/v4, page_size, header_size @ 2096)
      - Verifies XNU_PAYLOAD_HEADER ('XNUP', bounded size) at page-aligned ramdisk offset
      - Walks all 16B-aligned XNU_PAYLOAD_ENTRY records & verifies PE/COFF AArch64 loader.efi
    """
    errors: List[str] = []
    if not vendor_boot_path.is_file():
        return {"ok": False, "errors": [f"vendor_boot_a file not found: {vendor_boot_path}"]}

    img = vendor_boot_path.read_bytes()
    res: Dict[str, Any] = {
        "ok": False,
        "vendor_boot_path": str(vendor_boot_path),
        "bytes": len(img),
        "sha256": sha256_bytes(img),
        "entries": [],
        "errors": errors,
    }

    if len(img) > BOOT_A_MAX_BYTES:
        errors.append(f"vendor_boot_a ({len(img)} B) exceeds 96 MiB partition limit ({BOOT_A_MAX_BYTES} B)")
        return res
    if len(img) < 4096 or img[:8] != VNDRBOOT_MAGIC:
        errors.append(f"Invalid VNDRBOOT magic or truncated file (magic={img[:8]!r})")
        return res

    hdr_ver, page_sz = struct.unpack_from("<II", img, 8)
    hdr_sz = struct.unpack_from("<I", img, 8 + 20 + 2048 + 4 + 16)[0]  # exact offset 2096
    if hdr_ver not in (3, 4):
        errors.append(f"Unsupported VNDRBOOT header_version={hdr_ver} (expected 3 or 4)")
    if page_sz == 0:
        page_sz = 4096
    if page_sz < 2048 or page_sz > 65536 or (page_sz & (page_sz - 1)) != 0:
        errors.append(f"Invalid VNDRBOOT page_size={page_sz}")
        return res

    ram_lba_off = max(1, align_up(hdr_sz, page_sz) // 4096)
    xnup_off = ram_lba_off * 4096
    res["vndrboot"] = {
        "header_version": hdr_ver,
        "page_size": page_sz,
        "header_size": hdr_sz,
        "xnup_offset": xnup_off,
    }
    if xnup_off + 8 > len(img):
        errors.append(f"Truncated VNDRBOOT: xnup_offset={xnup_off:#x} past EOF ({len(img):#x})")
        return res

    x_magic, x_size = struct.unpack_from("<II", img, xnup_off)
    res["xnup"] = {
        "magic": img[xnup_off : xnup_off + 4].decode("ascii", errors="replace"),
        "size": x_size,
    }
    if x_magic != XNUP_MAGIC:
        errors.append(f"Invalid XNUP magic at {xnup_off:#x}: {x_magic:#010x} != {XNUP_MAGIC:#010x}")
        return res
    if x_size == 0 or x_size > XNUP_MAX_SIZE - 8:
        errors.append(f"Invalid XNUP payload size: {x_size}")
        return res
    if xnup_off + 8 + x_size > len(img):
        errors.append(f"Truncated XNUP payload: {xnup_off + 8 + x_size} B > file size {len(img)} B")
        return res

    cursor = xnup_off + 8
    end = cursor + x_size
    entries: List[Dict[str, Any]] = []
    loader_info: Optional[Dict[str, Any]] = None

    while cursor + 24 <= end:
        raw_name, ent_size, _resv = struct.unpack_from("<16sII", img, cursor)
        if raw_name[0] == 0:
            break
        nul = raw_name.find(b"\x00")
        name_bytes = raw_name if nul < 0 else raw_name[:nul]
        if not name_bytes or any(b < 0x20 or b > 0x7E for b in name_bytes):
            errors.append(f"Corrupt XNUP entry name at offset {cursor:#x}")
            break
        name = name_bytes.decode("ascii")
        data_start = cursor + 24
        data_end = data_start + ent_size
        if data_end > end:
            errors.append(f"XNUP entry {name!r} overflows payload ({data_end} > {end})")
            break
        ent_data = img[data_start:data_end]
        ent_rec: Dict[str, Any] = {"name": name, "size": ent_size, "sha256": sha256_bytes(ent_data)}
        if name == "loader.efi":
            is_mz = len(ent_data) >= 64 and ent_data[:2] == b"MZ"
            pe_machine: Optional[int] = None
            if is_mz:
                pe_off = struct.unpack_from("<I", ent_data, 0x3C)[0]
                if pe_off + 6 <= len(ent_data) and ent_data[pe_off : pe_off + 4] == b"PE\x00\x00":
                    pe_machine = struct.unpack_from("<H", ent_data, pe_off + 4)[0]
            ent_rec["pe_mz"] = is_mz
            ent_rec["pe_machine"] = f"{pe_machine:#06x}" if pe_machine is not None else None
            if not is_mz:
                errors.append("XNUP loader.efi missing PE/COFF 'MZ' header")
            elif pe_machine is not None and pe_machine != 0xAA64:
                errors.append(f"XNUP loader.efi PE machine mismatch: {pe_machine:#06x} != 0xAA64 (AArch64)")
            loader_info = ent_rec
        entries.append(ent_rec)
        cursor = data_start + align_up(ent_size, 16)
        if len(entries) > 64:
            errors.append("Excessive XNUP entries (>64)")
            break

    res["entries"] = entries
    res["loader_efi"] = loader_info
    if loader_info is None:
        errors.append("XNUP payload missing required 'loader.efi' entry")

    res["ok"] = len(errors) == 0
    return res


def decode_ramoops_bytes(raw: bytes) -> Tuple[str, Dict[str, Any]]:
    """Read-only decoder for raw 0xE4A00000 DBGC ring binary OR linearized pstore text."""
    if len(raw) >= 16 and raw[:4] == DBGC_MAGIC:
        cap = len(raw) - 12
        start, size = struct.unpack_from("<II", raw, 4)
        if start >= cap or size == 0 or size > cap:
            raise ValueError(f"Invalid DBGC persistent_ram header: start={start} size={size} cap={cap}")
        tail_off = (start + cap - size) % cap
        first = min(size, cap - tail_off)
        data = raw[12:]
        linear = data[tail_off : tail_off + first] + data[: size - first]
        return linear.decode("utf-8", errors="replace"), {
            "format": "dbgc",
            "start": start,
            "size": size,
            "cap": cap,
            "raw_sha256": sha256_bytes(raw),
        }
    return raw.decode("utf-8", errors="replace"), {
        "format": "plain",
        "size": len(raw),
        "raw_sha256": sha256_bytes(raw),
    }


VALID_DIAG_SEVS = ("NONE", "WARN", "PANIC")
VALID_DIAG_KINDS = ("NONE", "CLEAN", "XNU_PANIC", "TRIAL_A_FAIL", "BOOT_ERR")
RE_DIAG_LINE = re.compile(
    r"\[DualBoot-Diag\]\s+ro=(\d+)\s+dbgc=(\d+)\s+size=(\d+)\s+prev=(\d+)\s+"
    r"sev=([A-Z]+)\s+kind=([A-Z0-9_]+)\s+a_try0=(\d+)\s+shim=([A-Z?]/[A-Z?])"
    r'(?:\s+summary="([^"]*)")?\s*$'
)


def parse_dualboot_diag_lines(log_text: str) -> Dict[str, Any]:
    """Strictly parse and validate every [DualBoot-Diag] line in a boot/CDC log."""
    records: List[Dict[str, Any]] = []
    schema_errors: List[str] = []
    for lineno, raw_ln in enumerate(log_text.splitlines(), 1):
        if "[DualBoot-Diag]" not in raw_ln:
            continue
        idx = raw_ln.find("[DualBoot-Diag]")
        tail = raw_ln[idx:].strip()
        m = RE_DIAG_LINE.match(tail)
        if not m:
            schema_errors.append(f"L{lineno}: malformed [DualBoot-Diag] line: {tail[:120]}")
            continue
        ro = int(m.group(1))
        dbgc = int(m.group(2))
        size = int(m.group(3))
        prev = int(m.group(4))
        sev = m.group(5)
        kind = m.group(6)
        a_try0 = int(m.group(7))
        shim = m.group(8)
        summary = m.group(9) or ""

        rec = {
            "line": lineno,
            "ro": ro,
            "dbgc": dbgc,
            "size": size,
            "prev": prev,
            "sev": sev,
            "kind": kind,
            "a_try0": a_try0,
            "shim": shim,
            "summary": summary,
        }
        if ro != 1:
            schema_errors.append(f"L{lineno}: zero-write violation (ro={ro} != 1)")
        if dbgc not in (0, 1):
            schema_errors.append(f"L{lineno}: invalid dbgc={dbgc}")
        if sev not in VALID_DIAG_SEVS:
            schema_errors.append(f"L{lineno}: invalid sev={sev!r}")
        if kind not in VALID_DIAG_KINDS:
            schema_errors.append(f"L{lineno}: invalid kind={kind!r}")
        if a_try0 not in (0, 1):
            schema_errors.append(f"L{lineno}: invalid a_try0={a_try0}")
        if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in summary):
            schema_errors.append(f"L{lineno}: non-printable character in [DualBoot-Diag] summary")
        records.append(rec)

    return {
        "count": len(records),
        "records": records,
        "latest": records[-1] if records else None,
        "all_zero_write": bool(records) and all(r["ro"] == 1 for r in records),
        "panic_count": sum(1 for r in records if r["sev"] == "PANIC"),
        "warn_count": sum(1 for r in records if r["sev"] == "WARN"),
        "trial_a_fail_count": sum(1 for r in records if r["a_try0"] == 1 and r["sev"] != "NONE"),
        "schema_errors": schema_errors,
    }


class ChunkedReplayTransport:
    """Deterministic strictly read-only byte-stream transport for offline CDC/serial replay."""

    def __init__(self, payload: bytes, chunk_size: int = 64):
        if chunk_size < 1:
            raise ValueError("chunk_size must be >= 1")
        self._payload = payload
        self._chunk_size = chunk_size
        self._pos = 0
        self.closed = False
        self.writes_attempted = 0

    def read(self, size: int = 4096) -> bytes:
        if self.closed or self._pos >= len(self._payload):
            return b""
        n = min(size, self._chunk_size, len(self._payload) - self._pos)
        out = self._payload[self._pos : self._pos + n]
        self._pos += n
        return out

    def write(self, _data: bytes) -> int:
        self.writes_attempted += 1
        raise PermissionError("Serial/USB-CDC diagnostic capture transport is strictly read-only")

    def close(self) -> None:
        self.closed = True


class PosixReadOnlySerialPort:
    """Zero-dependency POSIX read-only serial/USB-CDC reader (termios raw + select)."""

    def __init__(self, device: str, timeout_ms: int = 50):
        import select
        import termios

        self._select = select
        self._timeout_s = max(0.005, timeout_ms / 1000.0)
        self._fd = os.open(device, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            attrs = termios.tcgetattr(self._fd)
            attrs[0] = 0
            attrs[1] = 0
            attrs[2] = (attrs[2] & ~termios.CSIZE) | termios.CS8 | termios.CREAD | termios.CLOCAL
            attrs[3] = 0
            termios.tcsetattr(self._fd, termios.TCSANOW, attrs)
        except Exception:
            pass

    def read(self, size: int = 4096) -> bytes:
        if self._fd < 0:
            return b""
        rlist, _, _ = self._select.select([self._fd], [], [], self._timeout_s)
        if not rlist:
            return b""
        try:
            return os.read(self._fd, size)
        except BlockingIOError:
            return b""

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1


def open_readonly_serial_port(port_spec: str, repo_root: Path, timeout_ms: int = 50) -> Tuple[Any, str]:
    """Open a live serial / USB-CDC console port strictly for read-only capture."""
    host_scripts = repo_root / "scripts" / "host"
    if host_scripts.is_dir() and str(host_scripts) not in sys.path:
        sys.path.insert(0, str(host_scripts))

    resolved_port = port_spec
    if port_spec.lower() == "auto":
        try:
            import usb_cdc_terminal_v2  # type: ignore

            ports = usb_cdc_terminal_v2.list_serial_ports()
            cand = [p["port"] for p in ports if p.get("match_qud") or p.get("role") == "console"]
            if not cand:
                raise RuntimeError(f"No QUD USB-CDC console port found (ports={ports})")
            resolved_port = cand[0]
        except Exception as exc:
            raise RuntimeError(f"Auto USB-CDC console discovery failed: {exc}") from exc

    if os.name == "nt":
        import usb_cdc_terminal_v2  # type: ignore

        return usb_cdc_terminal_v2.open_port(resolved_port, timeout_ms=timeout_ms, buf_bytes=262144), resolved_port

    return PosixReadOnlySerialPort(resolved_port, timeout_ms=timeout_ms), resolved_port


def capture_serial_stream(
    transport: Any,
    duration_sec: float = 20.0,
    stop_markers: Optional[Tuple[str, ...]] = None,
    capture_out: Optional[Path] = None,
    max_bytes: int = 4 * 1024 * 1024,
    eof_on_empty: bool = False,
) -> Tuple[str, Dict[str, Any]]:
    """Capture a serial / USB-CDC byte stream read-only with line-buffered early stop."""
    t0 = time.monotonic()
    deadline = t0 + max(0.1, duration_sec)
    raw = bytearray()
    line_buf = bytearray()
    chunks_read = 0
    stopped_on: Optional[str] = None

    try:
        while time.monotonic() < deadline and len(raw) < max_bytes:
            chunk = transport.read(min(4096, max_bytes - len(raw)))
            if not chunk:
                if eof_on_empty:
                    break
                time.sleep(0.01)
                continue
            chunks_read += 1
            raw.extend(chunk)
            if stop_markers:
                line_buf.extend(chunk)
                while b"\n" in line_buf:
                    idx = line_buf.index(b"\n")
                    ln = bytes(line_buf[:idx]).decode("utf-8", errors="replace")
                    del line_buf[: idx + 1]
                    for mk in stop_markers:
                        if mk in ln:
                            stopped_on = mk
                            break
                    if stopped_on is not None:
                        break
                if stopped_on is not None:
                    break
    finally:
        try:
            transport.close()
        except Exception:
            pass

    raw_bytes = bytes(raw)
    if capture_out is not None:
        capture_out.parent.mkdir(parents=True, exist_ok=True)
        capture_out.write_bytes(raw_bytes)

    elapsed = round(time.monotonic() - t0, 4)
    text = raw_bytes.decode("utf-8", errors="replace")
    meta = {
        "bytes_captured": len(raw_bytes),
        "chunks_read": chunks_read,
        "elapsed_sec": elapsed,
        "stopped_on_marker": stopped_on,
        "raw_sha256": sha256_bytes(raw_bytes),
        "zero_writes": getattr(transport, "writes_attempted", 0) == 0,
    }
    if capture_out is not None:
        meta["capture_out"] = str(capture_out)
    return text, meta


def analyze_v10_boot_log(log_text: str, expect_outcome: str = "any") -> Dict[str, Any]:
    """Validate DualBoot v10 serial / RAMOOPS / USB-CDC log markers against expected boot outcome."""
    lines = log_text.splitlines()
    shim_acts: List[str] = []
    menu_info: Optional[Dict[str, Any]] = None
    diag_struct = parse_dualboot_diag_lines(log_text)
    diag_info: Optional[Dict[str, Any]] = diag_struct["latest"]
    prejump_pass = False
    direct_handoff = False
    precheck_failed: List[str] = []
    ebs_failed: List[str] = []
    warm_fallback = False
    ios_lowdma_pass = False
    ios_start_loader = False
    ios_failed: List[str] = []
    prior_panics: List[str] = []
    current_panics: List[str] = []

    re_shim = re.compile(r"\[DB_SHIM\].*\bact=([A-Z])")
    re_menu = re.compile(
        r"\[DualBoot-v10\]\s+120Hz Menu\s+\((\d+)x(\d+)\)\s+"
        r"dpu=(\d+)\s+hz=(\d+)\s+touch=(\d+)\s+slot=([AB?])\s+tries=(\d+)\s+ok=(\d+)\s+"
        r"batt=(-?\d+)%\((-?\d+)mV\)\s+chg=(\d+)\s+direct=(\d+)"
    )

    last_shim_idx = -1
    for idx, ln in enumerate(lines):
        if "[DualBoot-Diag]" not in ln and re_shim.search(ln):
            last_shim_idx = idx

    for idx, ln in enumerate(lines):
        if "[DualBoot-Diag]" in ln:
            continue

        ms = re_shim.search(ln)
        if ms:
            shim_acts.append(ms.group(1))
        mm = re_menu.search(ln)
        if mm:
            menu_info = {
                "width": int(mm.group(1)),
                "height": int(mm.group(2)),
                "dpu": int(mm.group(3)),
                "hz": int(mm.group(4)),
                "touch": int(mm.group(5)),
                "slot": mm.group(6),
                "tries": int(mm.group(7)),
                "ok": int(mm.group(8)),
                "batt_pct": int(mm.group(9)),
                "batt_mv": int(mm.group(10)),
                "chg": int(mm.group(11)),
                "direct": int(mm.group(12)),
            }
        if "[DualBoot-v10] Pre-jump verify PASS:" in ln:
            prejump_pass = True
        if "[DualBoot-v10] Direct Android handoff:" in ln:
            direct_handoff = True
        if "Direct Android precheck failed" in ln:
            precheck_failed.append(ln.strip())
        if "ExitBootServices failed" in ln:
            ebs_failed.append(ln.strip())
        if "Android warm-reboot fallback:" in ln:
            warm_fallback = True
        if "Pre-handoff 128 MiB <4G lowdma self-test: PASS" in ln:
            ios_lowdma_pass = True
        if "Starting HakiOS loader.efi" in ln:
            ios_start_loader = True
        if "DualBootToIos failed:" in ln:
            ios_failed.append(ln.strip())
        if any(
            tok in ln
            for tok in (
                "== EARLY PANIC:",
                "== PANIC:",
                "panic(cpu ",
                "Debugger called:",
                "Kernel data abort",
                "Kernel instruction abort",
            )
        ):
            if last_shim_idx >= 0 and idx < last_shim_idx:
                prior_panics.append(ln.strip())
            else:
                current_panics.append(ln.strip())

    errors: List[str] = []
    if not shim_acts:
        errors.append("Missing '[DB_SHIM] ... act=...' entry marker")
    if menu_info is None:
        errors.append("Missing '[DualBoot-v10] 120Hz Menu (...)' telemetry banner")
    if diag_struct["schema_errors"]:
        errors.extend(diag_struct["schema_errors"])
    if diag_info is None:
        errors.append("Missing '[DualBoot-Diag] ro=1 ...' zero-write pre-boot diagnostic line")
    elif not diag_struct["all_zero_write"]:
        errors.append(f"[DualBoot-Diag] zero-write check failed: {diag_struct['records']}")

    if precheck_failed:
        errors.append(f"Direct Android precheck failed: {precheck_failed[-1]}")
    if ebs_failed:
        errors.append(f"ExitBootServices failed: {ebs_failed[-1]}")
    if ios_failed:
        errors.append(f"DualBootToIos failed: {ios_failed[-1]}")

    if expect_outcome == "direct-android":
        if "U" not in shim_acts:
            errors.append("Expected BootShim act=U before menu")
        if not prejump_pass:
            errors.append("Missing '[DualBoot-v10] Pre-jump verify PASS:'")
        if not direct_handoff:
            errors.append("Missing '[DualBoot-v10] Direct Android handoff:'")
        if warm_fallback:
            errors.append("Unexpected warm-reboot fallback during direct-android verification")
        if current_panics:
            errors.append(f"Unexpected current-session XNU panic line in log: {current_panics[-1]}")
    elif expect_outcome == "ios":
        if not ios_lowdma_pass:
            errors.append("Missing 'Pre-handoff 128 MiB <4G lowdma self-test: PASS'")
        if current_panics:
            errors.append(f"XNU panic detected in iOS trial log: {current_panics[-1]}")
    elif expect_outcome == "panic-badge":
        if diag_info is None or diag_info["sev"] not in ("PANIC", "WARN"):
            errors.append(f"Expected [DualBoot-Diag] sev=PANIC|WARN, got {diag_info}")
    elif expect_outcome in ("menu", "any"):
        if current_panics:
            errors.append(f"Unexpected current-session XNU panic in log: {current_panics[-1]}")

    return {
        "ok": len(errors) == 0,
        "expect_outcome": expect_outcome,
        "shim_acts": shim_acts,
        "menu": menu_info,
        "diag": diag_info,
        "diag_struct": diag_struct,
        "prejump_pass": prejump_pass,
        "direct_handoff": direct_handoff,
        "warm_fallback": warm_fallback,
        "ios_lowdma_pass": ios_lowdma_pass,
        "ios_start_loader": ios_start_loader,
        "prior_panics_count": len(prior_panics),
        "current_panics_count": len(current_panics),
        "errors": errors,
    }


def _build_synthetic_lun4_gpt(
    boot_a_attr: int,
    boot_b_attr: int,
    total_lba: int = 200000,
) -> Tuple[bytes, bytes]:
    """Build valid 4096B-sector Primary (LBA 0..33) & Backup (LBA total-34..total-1) GPT images."""
    num_ent = 128
    ent_size = 128
    table = bytearray(num_ent * ent_size)

    def put_ent(idx: int, name: str, start: int, end: int, attr: int) -> None:
        off = idx * ent_size
        table[off : off + 16] = bytes([0x11 + idx] * 16)
        table[off + 16 : off + 32] = bytes([0x22 + idx] * 16)
        struct.pack_into("<QQQ", table, off + 32, start, end, attr)
        enc = name.encode("utf-16-le")
        table[off + 56 : off + 56 + len(enc)] = enc

    boot_sectors = BOOT_A_MAX_BYTES // GPT_SECTOR  # 24576
    put_ent(0, "boot_a", 1000, 1000 + boot_sectors - 1, boot_a_attr)
    put_ent(1, "boot_b", 30000, 30000 + boot_sectors - 1, boot_b_attr)
    put_ent(2, "vendor_boot_a", 60000, 60000 + boot_sectors - 1, 0)
    put_ent(3, "vendor_boot_b", 90000, 90000 + boot_sectors - 1, 0)
    ent_crc = zlib.crc32(table) & 0xFFFFFFFF

    def make_hdr(my_lba: int, alt_lba: int, ent_lba: int) -> bytes:
        hdr = bytearray(92)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            hdr,
            0,
            b"EFI PART",
            0x00010000,
            92,
            0,
            0,
            my_lba,
            alt_lba,
            34,
            total_lba - 34,
            bytes([0xAB] * 16),
            ent_lba,
            num_ent,
            ent_size,
            ent_crc,
        )
        hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
        struct.pack_into("<I", hdr, 16, hcrc)
        return bytes(hdr).ljust(GPT_SECTOR, b"\x00")

    # Primary: LBA 0 (PMBR) + LBA 1 (hdr) + LBA 2..5 (entries) + padding up to 34 sectors
    pri = bytearray(34 * GPT_SECTOR)
    pri[GPT_SECTOR : 2 * GPT_SECTOR] = make_hdr(1, total_lba - 1, 2)
    pri[2 * GPT_SECTOR : 2 * GPT_SECTOR + len(table)] = table

    # Backup: first_lba = total_lba - 34, entries at total_lba - 5 (index 29), hdr at total_lba - 1 (index 33)
    bak = bytearray(34 * GPT_SECTOR)
    bak_ent_lba = total_lba - 5
    bak[29 * GPT_SECTOR : 29 * GPT_SECTOR + len(table)] = table
    bak[33 * GPT_SECTOR : 34 * GPT_SECTOR] = make_hdr(total_lba - 1, 1, bak_ent_lba)
    return bytes(pri), bytes(bak)


def verify_slot_a_safety_invariants(repo_root: Path) -> Dict[str, Any]:
    """Static + in-memory GPT single-trial safety audit (NEVER touches real hardware)."""
    errors: List[str] = []
    deploy_py = repo_root / "dualboot" / "scripts" / "deploy_dualboot.py"
    slot_retry_py = repo_root / "scripts" / "host" / "slot_retry.py"

    if not deploy_py.is_file():
        errors.append(f"Missing {deploy_py}")
    else:
        txt = deploy_py.read_text(encoding="utf-8")
        if "/dev/block/sdf" in txt or ("by-name/vendor_boot_b" in txt and "of=/dev/block/by-name/vendor_boot_b" in txt):
            errors.append("deploy_dualboot.py references forbidden LUN 5 or vendor_boot_b write")
        if 'if args.mode == "slot-a":' not in txt or 'flash_partition_verified(serial, args.image.resolve(), "boot_a")' not in txt:
            errors.append("deploy_dualboot.py slot-a branch does not strictly target boot_a")
        if "--confirm-boot-b" not in txt:
            errors.append("deploy_dualboot.py missing --confirm-boot-b safety gate")

    gpt_checks: Dict[str, Any] = {}
    if not slot_retry_py.is_file():
        errors.append(f"Missing {slot_retry_py}")
    else:
        sys.path.insert(0, str(slot_retry_py.parent))
        import slot_retry  # type: ignore

        total_lba = 200000
        # 1. Valid single-trial: boot_a active tries=7, boot_b SUCCESSFUL=1
        attr_a = (1 << 50) | (7 << 51) | (3 << 48)
        attr_b = (1 << 54) | (7 << 51) | (2 << 48)
        pri, bak = _build_synthetic_lun4_gpt(attr_a, attr_b, total_lba=total_lba)

        new_pri, ch_pri = slot_retry.single_trial(pri, 0, 1)
        new_bak, ch_bak = slot_retry.single_trial(bak, total_lba - 34, total_lba - 1)
        _, _, _, _, e_pri = slot_retry.validate(new_pri, 0, 1)
        _, _, _, _, e_bak = slot_retry.validate(new_bak, total_lba - 34, total_lba - 1)

        a_tries_pri = (e_pri["boot_a"]["attributes"] >> 51) & 7
        a_tries_bak = (e_bak["boot_a"]["attributes"] >> 51) & 7
        b_unchanged = (
            e_pri["boot_b"]["attributes"] == attr_b
            and e_bak["boot_b"]["attributes"] == attr_b
            and e_pri["vendor_boot_b"]["attributes"] == 0
        )
        if a_tries_pri != 1 or a_tries_bak != 1:
            errors.append(f"single_trial failed to clamp boot_a retries to 1 (pri={a_tries_pri}, bak={a_tries_bak})")
        if not b_unchanged:
            errors.append("single_trial unexpectedly mutated boot_b or vendor_boot_b attributes")

        # 2. Negative safety test: boot_b WITHOUT SUCCESSFUL bit MUST be rejected
        bad_attr_b = (7 << 51) | (2 << 48)
        bad_pri, _ = _build_synthetic_lun4_gpt(attr_a, bad_attr_b, total_lba=total_lba)
        refused_unsafe_b = False
        try:
            slot_retry.single_trial(bad_pri, 0, 1)
        except AssertionError:
            refused_unsafe_b = True
        if not refused_unsafe_b:
            errors.append("CRITICAL: slot_retry.single_trial() failed to refuse when boot_b lacks SUCCESSFUL bit!")

        gpt_checks = {
            "primary_changed_sectors": ch_pri,
            "backup_changed_sectors": ch_bak,
            "boot_a_retries_armed": a_tries_pri,
            "boot_b_intact": b_unchanged,
            "refused_unsafe_boot_b": refused_unsafe_b,
        }

    return {
        "ok": len(errors) == 0,
        "gpt_single_trial_sim": gpt_checks,
        "errors": errors,
    }


def _adb_run(serial: str, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["adb", "-s", serial, *args], capture_output=True, check=True, timeout=timeout)


def _su_text(serial: str, cmd: str, timeout: int = 120) -> str:
    r = _adb_run(serial, "shell", "su -c " + shlex.quote(cmd), timeout=timeout)
    return r.stdout.decode("utf-8", errors="replace").strip()


def _su_bytes(serial: str, cmd: str, timeout: int = 120) -> bytes:
    return _adb_run(serial, "exec-out", "su -c " + shlex.quote(cmd), timeout=timeout).stdout


def _resolve_adb_serial(explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    env_s = os.environ.get("ADB_SERIAL", "").strip()
    if env_s:
        return env_s
    out = subprocess.check_output(["adb", "devices"], text=True, timeout=30)
    devs = [
        ln.strip().split()[0]
        for ln in out.splitlines()[1:]
        if len(ln.strip().split()) >= 2 and ln.strip().split()[1] == "device"
    ]
    if len(devs) == 1:
        return devs[0]
    raise RuntimeError(f"Expected exactly 1 authorized ADB device, found: {devs}")


def run_live_slot_a_trial(
    args: argparse.Namespace,
    repo_root: Path,
    report: Dict[str, Any],
) -> int:
    """Real-device Slot-A single-trial orchestrator (NEVER touches boot_b, vendor_boot_b, or LUN 5)."""
    if not args.confirm_slot_a_live:
        raise SystemExit(
            "Refusing --live without explicit --confirm-slot-a-live safety flag.\n"
            "Use --offline (default) for zero-device image/log/GPT validation."
        )
    if args.image is None or not args.image.is_file():
        raise SystemExit("--live requires --image <dualboot_v10_boot.img>")
    backup_dir = args.backup_dir.resolve()
    boot_b_bak = backup_dir / "boot_b.img"
    if not boot_b_bak.is_file():
        raise SystemExit(f"--live requires golden backup {boot_b_bak}")

    serial = _resolve_adb_serial(args.serial)
    model = _adb_run(serial, "shell", "getprop", "ro.product.model").stdout.decode().strip()
    slot = _adb_run(serial, "shell", "getprop", "ro.boot.slot_suffix").stdout.decode().strip()
    comp = _adb_run(serial, "shell", "getprop", "sys.boot_completed").stdout.decode().strip()
    uid = _su_text(serial, "id -u")
    if model != "NX789J" or slot != "_b" or comp != "1" or uid != "0":
        raise SystemExit(
            f"Live precheck failed: model={model!r} slot={slot!r} boot_completed={comp!r} uid={uid!r}"
        )

    pre_b = _su_text(serial, "sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b")
    pre_hashes = {ln.split()[1].rsplit("/", 1)[-1]: ln.split()[0].lower() for ln in pre_b.splitlines() if ln.strip()}
    manifest_p = backup_dir / "sha256sums.json"
    if manifest_p.is_file():
        parts = json.loads(manifest_p.read_text(encoding="utf-8")).get("partitions", {})
        for k in ("boot_b", "vendor_boot_b"):
            if k in parts and pre_hashes.get(k) != str(parts[k]["sha256"]).lower():
                raise SystemExit(f"CRITICAL: pre-trial {k} SHA mismatch vs backup manifest!")

    deploy_cmd = [
        sys.executable,
        str(repo_root / "dualboot" / "scripts" / "deploy_dualboot.py"),
        "--mode",
        "slot-a",
        "--image",
        str(args.image.resolve()),
        "--backup-dir",
        str(backup_dir),
        "--serial",
        serial,
    ]
    if args.no_reboot:
        deploy_cmd.append("--no-reboot")

    print(f"[verify-v10] Invoking deploy_dualboot.py --mode slot-a on {serial}...", flush=True)
    subprocess.run(deploy_cmd, check=True)
    report["live"] = {"serial": serial, "pre_b_hashes": pre_hashes, "deployed_slot_a": True}

    if not args.no_reboot and args.serial_port:
        stop_mks: Optional[Tuple[str, ...]] = None
        if args.expect_outcome == "direct-android":
            stop_mks = ("[DualBoot-v10] Direct Android handoff:",)
        elif args.expect_outcome == "ios":
            stop_mks = ("Starting HakiOS loader.efi",)
        elif args.expect_outcome in ("menu", "panic-badge"):
            stop_mks = ("[DualBoot-Diag]",)
        try:
            transport, resolved_port = open_readonly_serial_port(args.serial_port, repo_root)
            print(f"[verify-v10] Capturing read-only serial/USB-CDC from {resolved_port} ({args.capture_sec}s)...", flush=True)
            cdc_txt, cdc_meta = capture_serial_stream(
                transport,
                duration_sec=args.capture_sec,
                stop_markers=stop_mks,
                capture_out=args.capture_out,
                eof_on_empty=False,
            )
            cdc_meta["port"] = resolved_port
            report["live"]["serial_capture"] = cdc_meta
            if cdc_txt:
                report["live"]["serial_log_audit"] = analyze_v10_boot_log(cdc_txt, expect_outcome=args.expect_outcome)
        except Exception as exc:
            report["live"]["serial_capture_error"] = str(exc)

    if not args.no_reboot and args.wait_return_sec > 0:
        print(f"[verify-v10] Waiting up to {args.wait_return_sec}s for NX789J return to Android _b...", flush=True)
        deadline = time.monotonic() + args.wait_return_sec
        time.sleep(8.0)
        returned = False
        while time.monotonic() < deadline:
            try:
                cur_slot = _adb_run(serial, "shell", "getprop", "ro.boot.slot_suffix", timeout=10).stdout.decode().strip()
                cur_comp = _adb_run(serial, "shell", "getprop", "sys.boot_completed", timeout=10).stdout.decode().strip()
                if cur_slot == "_b" and cur_comp == "1":
                    returned = True
                    break
            except Exception:
                pass
            time.sleep(3.0)
        if not returned:
            report["live"]["returned_to_b"] = False
            return 1

        post_b = _su_text(serial, "sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b")
        post_hashes = {ln.split()[1].rsplit("/", 1)[-1]: ln.split()[0].lower() for ln in post_b.splitlines() if ln.strip()}
        report["live"]["post_b_hashes"] = post_hashes
        report["live"]["b_unchanged"] = (post_hashes == pre_hashes)
        if post_hashes != pre_hashes:
            raise SystemExit(f"CRITICAL: Slot B hash changed after trial! pre={pre_hashes} post={post_hashes}")

        pstore_raw = _su_bytes(serial, "cat /sys/fs/pstore/console-ramoops-0 2>/dev/null || true")
        if pstore_raw:
            log_txt, meta = decode_ramoops_bytes(pstore_raw)
            report["live"]["pstore_meta"] = meta
            report["log_audit"] = analyze_v10_boot_log(log_txt, expect_outcome=args.expect_outcome)
            if not report["log_audit"]["ok"]:
                return 1

    print("VERIFY_V10_SLOT_A_LIVE_PASS", flush=True)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Automated Slot-A trial validation for NX789J DualBoot v10.")
    mode_grp = ap.add_mutually_exclusive_group()
    mode_grp.add_argument(
        "--offline",
        action="store_true",
        default=True,
        help="Offline zero-device verification (default): audit image, logs/ramoops, and GPT safety",
    )
    mode_grp.add_argument(
        "--live",
        action="store_true",
        help="Run real-device Slot-A trial (requires --confirm-slot-a-live; NEVER touches boot_b or LUN 5)",
    )
    ap.add_argument("--confirm-slot-a-live", action="store_true", help="Explicit safety ack required for --live")
    ap.add_argument("--image", type=Path, default=None, help="Path to built dualboot_v10_boot.img")
    ap.add_argument("--uefi-fd", type=Path, default=None, help="Optional SILICIUM_UEFI_DUALBOOT_v10.fd for exact match")
    ap.add_argument("--stock-boot", type=Path, default=None, help="Optional stock boot_b.img for GKI kernel/AVB match")
    ap.add_argument(
        "--vendor-boot-a",
        type=Path,
        default=None,
        help="Optional Slot-A vendor_boot_a.img for offline VNDRBOOT + XNUP + AArch64 loader.efi preflight",
    )
    ap.add_argument(
        "--handoff-bin",
        type=Path,
        default=None,
        help="Optional 64-byte DUALBOOT_HANDOFF (0xA75FF800) binary snapshot for checksum/bounds preflight",
    )
    ap.add_argument("--serial-log", type=Path, default=None, help="Optional captured serial/UEFI text log to analyze")
    ap.add_argument("--ramoops-bin", type=Path, default=None, help="Optional raw 0xE4A00000 DBGC or pstore dump to analyze")
    ap.add_argument(
        "--replay-stream",
        type=Path,
        default=None,
        help="Offline deterministic chunked replay of a captured serial/USB-CDC byte stream (zero device access)",
    )
    ap.add_argument(
        "--replay-chunk-bytes",
        type=int,
        default=64,
        help="Chunk size in bytes for --replay-stream fragmentation tests (default: 64)",
    )
    ap.add_argument(
        "--serial-port",
        default=None,
        help="Live read-only serial/USB-CDC port (COMx, /dev/ttyACMx, or 'auto'; requires --live)",
    )
    ap.add_argument("--capture-sec", type=float, default=20.0, help="Read-only serial/CDC capture timeout seconds")
    ap.add_argument("--capture-out", type=Path, default=None, help="Save raw captured/replayed serial bytes to path")
    ap.add_argument(
        "--expect-outcome",
        choices=("any", "menu", "direct-android", "ios", "panic-badge"),
        default="any",
        help="Expected boot outcome when validating --serial-log / --ramoops-bin (default: any)",
    )
    ap.add_argument("--repo-root", type=Path, default=REPO_ROOT, help="Repository root for safety audit")
    ap.add_argument("--skip-safety-audit", action="store_true", help="Skip static deploy/GPT safety simulation")
    ap.add_argument("--backup-dir", type=Path, default=Path("./work/backup"), help="Golden backup dir (--live)")
    ap.add_argument("--serial", default=None, help="ADB serial (--live)")
    ap.add_argument("--no-reboot", action="store_true", help="Do not reboot after Slot-A flash (--live)")
    ap.add_argument("--wait-return-sec", type=int, default=180, help="Seconds to wait for Android _b return (--live)")
    ap.add_argument("--json-out", type=Path, default=None, help="Write structured JSON verdict report to path")
    args = ap.parse_args(argv)

    repo_root = args.repo_root.resolve()
    report: Dict[str, Any] = {
        "mode": "live" if args.live else "offline",
        "ok": True,
    }

    if args.image is not None:
        img_res = verify_boot_image(args.image, uefi_fd_path=args.uefi_fd, stock_boot_path=args.stock_boot)
        report["image_audit"] = img_res
        if not img_res["ok"]:
            report["ok"] = False

    if args.vendor_boot_a is not None:
        vb_res = verify_vendor_boot_a_xnup(args.vendor_boot_a)
        report["vendor_boot_a_audit"] = vb_res
        if not vb_res["ok"]:
            report["ok"] = False

    if args.handoff_bin is not None:
        hf_res = verify_handoff_snapshot(args.handoff_bin, image_audit=report.get("image_audit"))
        report["handoff_audit"] = hf_res
        if not hf_res["ok"]:
            report["ok"] = False

    if not args.skip_safety_audit:
        safe_res = verify_slot_a_safety_invariants(repo_root)
        report["safety_audit"] = safe_res
        if not safe_res["ok"]:
            report["ok"] = False

    combined_log = ""
    if args.serial_log is not None:
        if not args.serial_log.is_file():
            report["log_audit"] = {"ok": False, "errors": [f"Missing --serial-log: {args.serial_log}"]}
            report["ok"] = False
        else:
            combined_log += args.serial_log.read_text(encoding="utf-8", errors="replace") + "\n"

    if args.ramoops_bin is not None:
        if not args.ramoops_bin.is_file():
            report["ramoops_audit"] = {"ok": False, "errors": [f"Missing --ramoops-bin: {args.ramoops_bin}"]}
            report["ok"] = False
        else:
            try:
                rtxt, rmeta = decode_ramoops_bytes(args.ramoops_bin.read_bytes())
                report["ramoops_meta"] = rmeta
                combined_log += rtxt + "\n"
            except Exception as exc:
                report["ramoops_audit"] = {"ok": False, "errors": [str(exc)]}
                report["ok"] = False

    if args.serial_port is not None and not args.live:
        raise SystemExit("Refusing --serial-port in --offline mode (use --replay-stream for offline testing, or pass --live --confirm-slot-a-live).")

    if args.replay_stream is not None:
        if not args.replay_stream.is_file():
            report["replay_audit"] = {"ok": False, "errors": [f"Missing --replay-stream: {args.replay_stream}"]}
            report["ok"] = False
        else:
            stop_mks: Optional[Tuple[str, ...]] = None
            if args.expect_outcome == "direct-android":
                stop_mks = ("[DualBoot-v10] Direct Android handoff:",)
            elif args.expect_outcome == "ios":
                stop_mks = ("Starting HakiOS loader.efi",)
            transport = ChunkedReplayTransport(args.replay_stream.read_bytes(), chunk_size=args.replay_chunk_bytes)
            rtxt, rmeta = capture_serial_stream(
                transport,
                duration_sec=args.capture_sec,
                stop_markers=stop_mks,
                capture_out=args.capture_out,
                eof_on_empty=True,
            )
            report["replay_meta"] = rmeta
            if not rmeta["zero_writes"]:
                report["ok"] = False
            combined_log += rtxt + "\n"

    if combined_log and report["ok"]:
        log_res = analyze_v10_boot_log(combined_log, expect_outcome=args.expect_outcome)
        report["log_audit"] = log_res
        if not log_res["ok"]:
            report["ok"] = False

    if not args.live:
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if not report["ok"]:
            print(json.dumps(report, indent=2), file=sys.stderr)
            print("VERIFY_V10_SLOT_A_OFFLINE_FAIL", file=sys.stderr)
            return 1
        print(
            f"[verify-v10] offline checks passed "
            f"(image={'ok' if 'image_audit' in report else 'skip'}, "
            f"vendor_boot_a={'ok' if 'vendor_boot_a_audit' in report else 'skip'}, "
            f"handoff={'ok' if 'handoff_audit' in report else 'skip'}, "
            f"safety={'ok' if 'safety_audit' in report else 'skip'}, "
            f"log={'ok' if 'log_audit' in report else 'skip'})",
            flush=True,
        )
        print("VERIFY_V10_SLOT_A_OFFLINE_PASS", flush=True)
        return 0

    if not report["ok"]:
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("Aborting --live: offline preflight checks failed!", file=sys.stderr)
        print(json.dumps(report, indent=2), file=sys.stderr)
        return 1

    rc = run_live_slot_a_trial(args, repo_root, report)
    report["ok"] = (rc == 0)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
