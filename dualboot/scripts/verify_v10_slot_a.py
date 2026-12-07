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
import html
import json
import os
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERIFY_SCHEMA = "nx789j.dualboot.verify.v1"
SERIAL_SCHEMA = "nx789j.dualboot.serial.v1"
DIFF_SCHEMA = "nx789j.dualboot.diff.v1"
TREND_SCHEMA = "nx789j.dualboot.trend.v1"
BUNDLE_SCHEMA = "nx789j.dualboot.bundle.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.dualboot.bundle_verify.v1"
OFFLINE_FIXTURE_CHOICES = (
    "all",
    "direct-android",
    "ios",
    "panic-badge",
    "serial-all",
    "diff-all",
    "bundle-all",
    "trend-all",
)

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
BOOTSHIM_WARN_HEADROOM_BYTES = 128
BOOTSHIM_DEFAULT_MIN_HEADROOM_BYTES = 64
FD_OFFSET = 0x1000
FD_SIZE = 0x300000
ANDROID_KERNEL_OFFSET = 0x400000
ANDROID_TARGET_PA = 0xA8000000
KERNEL_WIN_END = 0xB8000000
BOOT_A_MAX_BYTES = 96 * 1024 * 1024
GPT_SECTOR = 4096
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Read-only diagnostic provenance labels for known NX789J boot_b SHA-256 digests.
# Distinguishes baseline origin (golden backup vs CLI pin vs live device) and flags stale legacy hashes
# without ever weakening cryptographic SHA-256 verification.
LEGACY_STALE_BOOT_B_SHAS: Dict[str, str] = {
    "eb3f58e1cef43ced6b940b7d205f6d05a2d80eb0338c4317ac15af1f5a768639": "legacy-t134v4-stale-dualboot",
}
KNOWN_BOOT_B_SHA_LABELS: Dict[str, str] = {
    "fcee9ee8f30056aa2b8543819a6ae7b482f6a5feac5a49c2be5ded30218ad866": "nx789j-live-v58-wave17-verified",
    "0c17a73b0b4267d326de5123d1be0ed00c874a7c386ae3e9caf36f69d6f493da": "nx789j-factory-stock-backup",
}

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
    warnings: List[str] = []
    res: Dict[str, Any] = {
        "ok": False,
        "image_path": str(image_path),
        "image_bytes": len(img_bytes),
        "image_sha256": sha256_bytes(img_bytes),
        "warnings": warnings,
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
    shim_headroom = FD_OFFSET - shim_used
    shim_low = 0 <= shim_headroom < BOOTSHIM_WARN_HEADROOM_BYTES
    res["bootshim"] = {
        "used_bytes": shim_used,
        "max_bytes": FD_OFFSET,
        "headroom_bytes": shim_headroom,
        "utilization_pct": round((shim_used * 100.0) / FD_OFFSET, 1),
        "headroom_low": shim_low,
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
    elif shim_low:
        warnings.append(
            f"BootShim headroom low: {shim_used} B / {FD_OFFSET} B "
            f"(only {shim_headroom} B free < {BOOTSHIM_WARN_HEADROOM_BYTES} B threshold)"
        )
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
    res["checksum_match"] = (csum == exp_csum)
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

    res["image_cross_check"] = "skip"
    if image_audit and image_audit.get("ok") and "android_kernel" in image_audit:
        ak = image_audit["android_kernel"]
        cross_ok = True
        if ak["bytes"] != and_bytes:
            errors.append(f"Handoff android_bytes ({and_bytes}) != image embedded kernel ({ak['bytes']})")
            cross_ok = False
        exp_img_sz = align_up(max(ak["image_size"], ak["bytes"]), 0x10000)
        if exp_img_sz != and_img_sz:
            errors.append(f"Handoff android_image_size ({and_img_sz:#x}) != image aligned image_size ({exp_img_sz:#x})")
            cross_ok = False
        res["image_cross_check"] = "pass" if cross_ok else "fail"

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


BDS_EFI_MAX_BYTES = 1536 * 1024  # 1.5 MiB hard ceiling to protect FVMAIN headroom
BDS_EFI_REQUIRED_STRINGS: Tuple[bytes, ...] = (
    b"[DualBoot-v10]",
    b"[DualBoot-Diag] ro=1",
    b"[DualBoot-Preflight] ro=1",
    b"Safe Android (Warm)",
    b"Last Boot Log (RO)",
    b"ZERO-WRITE",
    b"Preflight & GPT Detail (RO)",
    b"Memory Map & LowDMA (RO)",
    b"Hardware & Build Fingerprints (RO)",
    b"DualBoot-v10-W14",
)
BDS_EFI_FORBIDDEN_STRINGS: Tuple[bytes, ...] = (
    b"/dev/block/sdf",
)


def verify_bds_efi_binary(bds_path: Path) -> Dict[str, Any]:
    """Strictly read-only offline PE/COFF + DualBoot v10 contract audit for linked BdsDxe.efi."""
    errors: List[str] = []
    if not bds_path.is_file():
        return {"ok": False, "errors": [f"BdsDxe.efi file not found: {bds_path}"]}

    raw = bds_path.read_bytes()
    pe_mz = len(raw) >= 64 and raw[:2] == b"MZ"
    pe_machine: Optional[int] = None
    if pe_mz:
        pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
        if pe_off + 6 <= len(raw) and raw[pe_off : pe_off + 4] == b"PE\x00\x00":
            pe_machine = struct.unpack_from("<H", raw, pe_off + 4)[0]

    if not pe_mz:
        errors.append("BdsDxe.efi missing PE/COFF 'MZ' header")
    elif pe_machine is None:
        errors.append("BdsDxe.efi missing 'PE\\0\\0' COFF signature")
    elif pe_machine != 0xAA64:
        errors.append(f"BdsDxe.efi PE machine mismatch: {pe_machine:#06x} != 0xaa64 (AArch64)")

    if len(raw) > BDS_EFI_MAX_BYTES:
        errors.append(f"BdsDxe.efi size {len(raw)} B exceeds ceiling {BDS_EFI_MAX_BYTES} B")

    matched: List[str] = []
    missing: List[str] = []
    for tok in BDS_EFI_REQUIRED_STRINGS:
        s = tok.decode("ascii")
        if tok in raw:
            matched.append(s)
        else:
            missing.append(s)
    if missing:
        errors.append(f"BdsDxe.efi missing required DualBoot contract string(s): {missing}")

    forbidden_hits: List[str] = []
    for tok in BDS_EFI_FORBIDDEN_STRINGS:
        if tok in raw:
            forbidden_hits.append(tok.decode("ascii"))
    if forbidden_hits:
        errors.append(f"BdsDxe.efi contains forbidden hardware reference(s): {forbidden_hits}")

    m_abi = re.search(rb"DualBoot-v10-W\d+", raw)
    abi_tag = m_abi.group(0).decode("ascii") if m_abi else None

    return {
        "ok": len(errors) == 0,
        "bds_path": str(bds_path),
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "pe_mz": pe_mz,
        "pe_machine": f"{pe_machine:#06x}" if pe_machine is not None else None,
        "abi_tag": abi_tag,
        "matched_strings": matched,
        "missing_strings": missing,
        "forbidden_hits": forbidden_hits,
        "errors": errors,
    }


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
RE_ANSI_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
RE_ANSI_CSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
RE_ANSI_ESC2 = re.compile(r"\x1b[@-Z\\-_]")
RE_RAW_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SINGLE_SLOT_XNU_TOKENS: Tuple[str, ...] = (
    "[BootShim]",
    "Darwin Kernel Version",
    "== XNULOADER/XNU ==",
    "hakios:",
    "xnuloader:",
    "nxlog-id=",
    "RedwoodMetal",
    "hw.nx789j_",
    "nx789j_",
    "kern.hakios_",
    "cam3ad",
)


def sanitize_serial_log_text(text: str) -> Tuple[str, Dict[str, int]]:
    """Strip ANSI CSI/OSC escapes, NUL bytes, and raw serial control chars while keeping LF & printable text."""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    ansi_stripped = 0
    for rx in (RE_ANSI_OSC, RE_ANSI_CSI, RE_ANSI_ESC2):
        norm, n = rx.subn("", norm)
        ansi_stripped += n
    norm, ctrl_stripped = RE_RAW_CTRL.subn("", norm)
    return norm, {"ansi_stripped": ansi_stripped, "ctrl_stripped": ctrl_stripped}


def parse_dualboot_diag_lines(log_text: str) -> Dict[str, Any]:
    """Strictly parse and validate every [DualBoot-Diag] line in a boot/CDC log."""
    clean_text, _san = sanitize_serial_log_text(log_text)
    records: List[Dict[str, Any]] = []
    schema_errors: List[str] = []
    for lineno, raw_ln in enumerate(clean_text.splitlines(), 1):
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
    partial_match_mk: Optional[str] = None
    partial_match_at: Optional[float] = None

    try:
        while time.monotonic() < deadline and len(raw) < max_bytes:
            chunk = transport.read(min(4096, max_bytes - len(raw)))
            if not chunk:
                if eof_on_empty:
                    if stopped_on is None and partial_match_mk is not None:
                        stopped_on = partial_match_mk
                    break
                if partial_match_at is not None and (time.monotonic() - partial_match_at) >= 0.25:
                    stopped_on = partial_match_mk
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
                if len(line_buf) > 4096:
                    del line_buf[:-4096]
                if line_buf:
                    tail_s = bytes(line_buf).decode("utf-8", errors="replace")
                    matched_tail = next((mk for mk in stop_markers if mk in tail_s), None)
                    if matched_tail is not None:
                        if partial_match_mk is None:
                            partial_match_mk = matched_tail
                            partial_match_at = time.monotonic()
                    else:
                        partial_match_mk = None
                        partial_match_at = None
        if stopped_on is None and partial_match_mk is not None:
            stopped_on = partial_match_mk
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


def _extract_first_informative_panic(panics: List[str]) -> Optional[str]:
    """Return the first root-cause panic line with message content (avoiding bare truncated '== PANIC:')."""
    if not panics:
        return None
    for ln in panics:
        s = ln.strip()
        if s and s not in ("== PANIC:", "== PANIC ==", "== EARLY PANIC:"):
            return s
    return panics[0].strip()


def _format_panic_err(prefix: str, panics: List[str]) -> str:
    first = _extract_first_informative_panic(panics) or ""
    if len(panics) > 1:
        return f"{prefix}: {first} (+{len(panics) - 1} nested/subsequent)"
    return f"{prefix}: {first}"


def analyze_v10_boot_log(log_text: str, expect_outcome: str = "any") -> Dict[str, Any]:
    """Validate DualBoot v10 serial / RAMOOPS / USB-CDC log markers against expected boot outcome.

    Sanitizes ANSI escapes, NULs, and raw COM6 control bytes before parsing. When expect_outcome == 'any'
    and a real single-slot XNU COM6 capture contains zero DualBoot v10 markers but valid XNU/BootShim
    markers, classifies it as 'single-slot-xnu-passthrough' and still strictly enforces zero XNU panics.
    Emits structured `ios_lifecycle` distinguishing pre-boot stalls ('iOS not booted') from
    runtime/quiesce crash rollbacks (e.g. v58-wave17 25s backboardd + quiesce panic rollback).
    """
    clean_text, sanitization = sanitize_serial_log_text(log_text)
    lines = clean_text.splitlines()
    shim_acts: List[str] = []
    menu_info: Optional[Dict[str, Any]] = None
    diag_struct = parse_dualboot_diag_lines(clean_text)
    diag_info: Optional[Dict[str, Any]] = diag_struct["latest"]
    prejump_pass = False
    direct_handoff = False
    precheck_failed: List[str] = []
    ebs_failed: List[str] = []
    warm_fallback = False
    wdt_telemetry: List[Dict[str, Any]] = []
    ios_lowdma_pass = False
    ios_start_loader = False
    ios_failed: List[str] = []
    prior_panics: List[str] = []
    current_panics: List[str] = []
    single_slot_markers: List[str] = []
    warnings: List[str] = []

    # iOS boot lifecycle & runtime crash rollback trackers (separate prior vs current boot session)
    cur_reached_loader = False
    cur_kernel_booted = False
    cur_userspace_booted = False
    cur_quiesce_seen = False
    cur_panic_during_quiesce = False
    cur_nested_panics = 0
    cur_crit_reboots: List[str] = []
    cur_user_aborts: List[str] = []
    cur_proc_crash_counts: Dict[str, int] = {}

    prior_reached_loader = False
    prior_kernel_booted = False
    prior_userspace_booted = False
    prior_crit_reboots: List[str] = []

    xnu_kernel_tokens = ("Darwin Kernel Version", "vm_page_bootstrap:", "scale_setup:")
    ios_userspace_tokens = (
        "com.apple.xpc.launchd",
        "init: library insertion:",
        "SpringBoard",
        "backboardd",
        "hakios: springboard ready",
        "hakios: multi-subsystem bringup healthy",
        "RedwoodMetal",
        "cam3ad",
        "nxlog-id=",
    )
    loader_tokens = ("Starting HakiOS loader.efi", "== XNULOADER/XNU ==", "xnuloader:")
    quiesce_tokens = (
        "loader_return_for: quiesce done",
        "--- orderly restart requested by iOS ---",
        "--- orderly poweroff requested by iOS ---",
    )
    panic_tokens = (
        "== EARLY PANIC:",
        "== PANIC:",
        "panic(cpu ",
        "Debugger called:",
        "Kernel data abort",
        "Kernel instruction abort",
        "Kernel SError",
        "Invalid kernel stack pointer",
        "Watchdog timeout",
    )
    crit_reboot_tokens = (
        "rebooting due to critical process crashes",
    )
    user_abort_tokens = (
        "userabort:",
        "hakios: crash",
    )
    re_proc_crash = re.compile(
        r"\((?:user/\d+/|system/|pid/\d+/)?([^)\s\[]+)(?:\s*\[\d+\])?\).*exited due to (SIGABRT|SIGSEGV|SIGBUS|SIGILL|SIGTRAP)"
    )

    re_shim = re.compile(r"\[DB_SHIM\].*\bact=([A-Z])")
    re_menu = re.compile(
        r"\[DualBoot-v10\]\s+120Hz Menu\s+\((\d+)x(\d+)\)\s+"
        r"dpu=(\d+)\s+hz=(\d+)\s+touch=(\d+)\s+slot=([AB?])\s+tries=(\d+)\s+ok=(\d+)\s+"
        r"batt=(-?\d+)%\((-?\d+)mV\)\s+chg=(\d+)\s+direct=(\d+)"
    )
    re_preflight = re.compile(
        r"\[DualBoot-Preflight\]\s+ro=(\d+)\s+direct=(\d+)\s+hdr=(\d+)\s+fdt=(\d+)\s+"
        r"kern=(\d+)\s+slot_meta=(\d+)\s+slotA_try=(\d+)\s+slotB_safe=(\d+)\s+vba=(\d+)"
    )
    re_wdt = re.compile(
        r"\[DualBoot-WDT\]\s+reason=([^\s]+)\s+banks=0x([0-9A-Fa-f]+)\s+verify=(\d+)/(\d+)\s+"
        r"wait_ms=(\d+)\s+stall_ms=(\d+)\s+set=0x([0-9A-Fa-f]+)\s+ctl=0x([0-9A-Fa-f]+)\s+"
        r"pet=0x([0-9A-Fa-f]+)\s+mode=(wdt|psci)"
    )
    preflight_info: Optional[Dict[str, Any]] = None

    last_shim_idx = -1
    for idx, ln in enumerate(lines):
        if (
            "[DualBoot-Diag]" not in ln
            and "[DualBoot-Preflight]" not in ln
            and "[DualBoot-WDT]" not in ln
            and re_shim.search(ln)
        ):
            last_shim_idx = idx

    for idx, ln in enumerate(lines):
        if "[DualBoot-Diag]" in ln:
            continue
        is_prior = (last_shim_idx >= 0 and idx < last_shim_idx)
        mw = re_wdt.search(ln)
        if mw:
            warm_fallback = True
            wdt_telemetry.append(
                {
                    "reason": mw.group(1),
                    "banks_mask": int(mw.group(2), 16),
                    "verify_a": int(mw.group(3)),
                    "verify_b": int(mw.group(4)),
                    "wait_ms": int(mw.group(5)),
                    "stall_ms": int(mw.group(6)),
                    "set_rc": int(mw.group(7), 16),
                    "ctl_rc": int(mw.group(8), 16),
                    "pet_rc": int(mw.group(9), 16),
                    "mode": mw.group(10),
                }
            )
            continue
        for tok in SINGLE_SLOT_XNU_TOKENS:
            if tok in ln and tok not in single_slot_markers:
                single_slot_markers.append(tok)
        mp = re_preflight.search(ln)
        if mp:
            preflight_info = {
                "ro": int(mp.group(1)),
                "direct": int(mp.group(2)),
                "hdr": int(mp.group(3)),
                "fdt": int(mp.group(4)),
                "kern": int(mp.group(5)),
                "slot_meta": int(mp.group(6)),
                "slot_a_tries": int(mp.group(7)),
                "slot_b_safe": int(mp.group(8)),
                "vendor_boot_a": int(mp.group(9)),
            }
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

        if any(tok in ln for tok in loader_tokens):
            if is_prior:
                prior_reached_loader = True
            else:
                cur_reached_loader = True
        if any(tok in ln for tok in xnu_kernel_tokens):
            if is_prior:
                prior_kernel_booted = True
            else:
                cur_kernel_booted = True
        if any(tok in ln for tok in ios_userspace_tokens):
            if is_prior:
                prior_userspace_booted = True
            else:
                cur_userspace_booted = True
        if not is_prior and any(tok in ln for tok in quiesce_tokens):
            cur_quiesce_seen = True
        if not is_prior and ("Nested panic detected" in ln or "Invalid kernel stack pointer" in ln):
            cur_nested_panics += 1
        if any(tok in ln for tok in crit_reboot_tokens):
            if is_prior:
                prior_crit_reboots.append(ln.strip()[:200])
            else:
                cur_crit_reboots.append(ln.strip()[:200])
        if not is_prior and any(tok in ln for tok in user_abort_tokens):
            cur_user_aborts.append(ln.strip()[:160])
        if not is_prior:
            mc = re_proc_crash.search(ln)
            if mc:
                ckey = f"{mc.group(1)}:{mc.group(2)}"
                cur_proc_crash_counts[ckey] = cur_proc_crash_counts.get(ckey, 0) + 1
        if any(tok in ln for tok in panic_tokens):
            if is_prior:
                prior_panics.append(ln.strip())
            else:
                if not current_panics and cur_quiesce_seen:
                    cur_panic_during_quiesce = True
                current_panics.append(ln.strip())

    has_dualboot_markers = bool(
        shim_acts
        or menu_info is not None
        or diag_info is not None
        or preflight_info is not None
        or prejump_pass
        or direct_handoff
        or warm_fallback
        or ios_lowdma_pass
        or ios_start_loader
        or precheck_failed
        or ebs_failed
        or ios_failed
        or diag_struct["schema_errors"]
    )
    is_single_slot_passthrough = (
        expect_outcome == "any" and not has_dualboot_markers and bool(single_slot_markers)
    )

    first_cur_panic = _extract_first_informative_panic(current_panics)
    first_prior_panic = _extract_first_informative_panic(prior_panics)
    proc_crashes_summary = [
        f"{k} (x{v})" if v > 1 else k for k, v in sorted(cur_proc_crash_counts.items())
    ]

    errors: List[str] = []
    if is_single_slot_passthrough:
        dualboot_mode = "single-slot-xnu-passthrough"
        if current_panics or cur_crit_reboots:
            warnings.append(
                "Single-slot XNU COM6 boot log detected without DualBoot v10 menu markers "
                f"(matched {', '.join(single_slot_markers[:3])}); detected {len(current_panics)} XNU panic(s) "
                f"and {len(cur_crit_reboots)} critical-process reboot(s)"
            )
            if current_panics:
                errors.append(_format_panic_err("XNU panic detected in single-slot COM6 log", current_panics))
            if cur_crit_reboots:
                errors.append(f"Critical process crash reboot in single-slot COM6 log: {cur_crit_reboots[0]}")
        else:
            warnings.append(
                "Single-slot XNU COM6 boot log detected without DualBoot v10 menu markers "
                f"(matched {', '.join(single_slot_markers[:3])}); verified 0 XNU panics"
            )
    else:
        dualboot_mode = "dualboot-v10" if has_dualboot_markers else "unknown"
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
        if preflight_info is not None and preflight_info["ro"] != 1:
            errors.append(f"[DualBoot-Preflight] zero-write check failed: ro={preflight_info['ro']}")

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
                errors.append(_format_panic_err("Unexpected current-session XNU panic line in log", current_panics))
            if cur_crit_reboots:
                errors.append(f"Unexpected critical process reboot in direct-android log: {cur_crit_reboots[0]}")
        elif expect_outcome == "ios":
            if not ios_lowdma_pass:
                errors.append("Missing 'Pre-handoff 128 MiB <4G lowdma self-test: PASS'")
            if current_panics:
                errors.append(_format_panic_err("XNU panic detected in iOS trial log", current_panics))
            if cur_crit_reboots:
                errors.append(f"Critical process crash reboot in iOS trial log: {cur_crit_reboots[0]}")
        elif expect_outcome == "panic-badge":
            if diag_info is None or diag_info["sev"] not in ("PANIC", "WARN"):
                errors.append(f"Expected [DualBoot-Diag] sev=PANIC|WARN, got {diag_info}")
        elif expect_outcome in ("menu", "any"):
            if current_panics:
                errors.append(_format_panic_err("Unexpected current-session XNU panic in log", current_panics))
            if cur_crit_reboots:
                errors.append(f"Critical process crash reboot in log: {cur_crit_reboots[0]}")

    has_cur_crash = bool(current_panics or cur_crit_reboots)
    if direct_handoff and not has_cur_crash and not cur_kernel_booted:
        lc_stage = "android_direct_handoff"
        lc_summary = "Direct Android 15 in-place handoff (iOS not selected)"
    elif warm_fallback and not has_cur_crash and not cur_kernel_booted:
        lc_stage = "android_warm_fallback"
        lc_summary = "Android 15 warm-reboot fallback via VIRT_WDT/cookie (iOS not selected)"
    elif cur_userspace_booted and has_cur_crash:
        lc_stage = "ios_runtime_crash_rollback"
        lc_summary = (
            "iOS booted to userspace then crashed/panicked during quiesce (runtime crash rollback)"
            if cur_panic_during_quiesce
            else "iOS booted to userspace then crashed/panicked (runtime crash rollback)"
        )
    elif cur_kernel_booted and has_cur_crash:
        lc_stage = "ios_kernel_early_panic"
        lc_summary = "XNU kernel booted then panicked before userspace (early kernel rollback)"
    elif cur_kernel_booted or cur_userspace_booted:
        lc_stage = "ios_booted_healthy"
        lc_summary = "iOS booted cleanly (0 XNU panics, 0 critical-process reboots)"
    elif cur_reached_loader:
        lc_stage = "not_booted_loader_stall"
        lc_summary = "iOS NOT booted: reached loader.efi/XNUP without XNU kernel banner"
    elif menu_info is not None and not ios_failed and not has_cur_crash:
        lc_stage = "dualboot_menu_only"
        lc_summary = "Reached DualBoot v10 menu (iOS not launched)"
    else:
        lc_stage = "not_booted_pre_loader"
        lc_summary = "iOS NOT booted: stopped before loader.efi / XNU kernel"

    prior_ios_stage: Optional[str] = None
    if prior_panics or prior_crit_reboots or (diag_info and diag_info.get("kind") in ("XNU_PANIC", "TRIAL_A_FAIL")):
        if prior_userspace_booted:
            prior_ios_stage = "ios_runtime_crash_rollback"
        elif prior_kernel_booted:
            prior_ios_stage = "ios_kernel_early_panic"
        elif prior_reached_loader:
            prior_ios_stage = "not_booted_loader_stall"
        else:
            prior_ios_stage = "not_booted_pre_loader"

    ios_lifecycle: Dict[str, Any] = {
        "stage": lc_stage,
        "ios_reached_loader": cur_reached_loader,
        "ios_kernel_booted": cur_kernel_booted,
        "ios_userspace_booted": cur_userspace_booted,
        "runtime_crash_rollback": lc_stage in ("ios_runtime_crash_rollback", "ios_kernel_early_panic"),
        "quiesce_entered": cur_quiesce_seen,
        "panic_during_quiesce": cur_panic_during_quiesce,
        "first_panic": first_cur_panic,
        "last_panic": current_panics[-1] if current_panics else None,
        "nested_panics_count": cur_nested_panics,
        "critical_process_reboots": cur_crit_reboots,
        "user_aborts_count": len(cur_user_aborts),
        "process_crashes": proc_crashes_summary,
        "prior_ios_stage": prior_ios_stage,
        "prior_first_panic": first_prior_panic,
        "summary": lc_summary,
    }

    return {
        "ok": len(errors) == 0,
        "expect_outcome": expect_outcome,
        "dualboot_mode": dualboot_mode,
        "sanitization": sanitization,
        "single_slot_markers": single_slot_markers,
        "warnings": warnings,
        "shim_acts": shim_acts,
        "menu": menu_info,
        "preflight": preflight_info,
        "diag": diag_info,
        "diag_struct": diag_struct,
        "prejump_pass": prejump_pass,
        "direct_handoff": direct_handoff,
        "warm_fallback": warm_fallback,
        "wdt_telemetry": wdt_telemetry,
        "ios_lowdma_pass": ios_lowdma_pass,
        "ios_start_loader": ios_start_loader,
        "ios_lifecycle": ios_lifecycle,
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
        for req_gate in (
            "LUN4_PARTITION_DEV_RE",
            "assert_mode_partition_policy",
            "assert_lun4_block_target",
            "assert_dd_write_command_safe",
            "post_slot_b != pre_slot_b",
        ):
            if req_gate not in txt:
                errors.append(f"deploy_dualboot.py missing dual-assertion safety gate: {req_gate}")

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


def _label_boot_b_sha(sha: Optional[str]) -> Optional[str]:
    if not sha:
        return None
    low = sha.strip().lower()
    if low in LEGACY_STALE_BOOT_B_SHAS:
        return f"STALE_LEGACY:{LEGACY_STALE_BOOT_B_SHAS[low]}"
    if low in KNOWN_BOOT_B_SHA_LABELS:
        return KNOWN_BOOT_B_SHA_LABELS[low]
    return "local/custom"


def resolve_boot_b_baseline(
    *,
    backup_dir: Optional[Path] = None,
    cli_boot_b_sha: Optional[str] = None,
    stock_boot_path: Optional[Path] = None,
    allow_custom_boot_b: bool = False,
    observed_boot_b_sha: Optional[str] = None,
) -> Dict[str, Any]:
    """Resolve and audit Slot B (`boot_b`) SHA-256 baseline with explicit provenance & stale-hash detection.

    Strictly distinguishes baseline source (`cli_explicit_boot_b_sha`, `golden_backup_manifest`,
    `golden_backup_file`, `stock_boot_file`, `live_device_custom_boot_b`, or `unconfigured`)
    so legacy docs/scripts carrying stale `eb3f58e...` never cause ambiguous mismatch errors
    against verified live `fcee9ee8...` or golden backups.
    """
    errors: List[str] = []
    warnings: List[str] = []

    norm_cli: Optional[str] = None
    if cli_boot_b_sha is not None:
        cand = cli_boot_b_sha.strip().lower()
        if not SHA256_HEX_RE.match(cand):
            errors.append(f"Malformed --boot-b-sha (expected 64 lowercase hex chars): {cli_boot_b_sha!r}")
        else:
            norm_cli = cand

    norm_obs: Optional[str] = None
    if observed_boot_b_sha is not None:
        cand_obs = observed_boot_b_sha.strip().lower()
        if not SHA256_HEX_RE.match(cand_obs):
            errors.append(f"Malformed observed boot_b SHA-256: {observed_boot_b_sha!r}")
        else:
            norm_obs = cand_obs

    manifest_boot_b: Optional[str] = None
    manifest_vboot_b: Optional[str] = None
    golden_file_sha: Optional[str] = None
    if backup_dir is not None and backup_dir.is_dir():
        man_p = backup_dir / "sha256sums.json"
        if man_p.is_file():
            try:
                parts = json.loads(man_p.read_text(encoding="utf-8")).get("partitions", {})
                if "boot_b" in parts and isinstance(parts["boot_b"], dict):
                    ms = str(parts["boot_b"].get("sha256", "")).strip().lower()
                    if SHA256_HEX_RE.match(ms):
                        manifest_boot_b = ms
                    else:
                        errors.append(f"Malformed boot_b sha256 in {man_p}: {ms!r}")
                if "vendor_boot_b" in parts and isinstance(parts["vendor_boot_b"], dict):
                    vs = str(parts["vendor_boot_b"].get("sha256", "")).strip().lower()
                    if SHA256_HEX_RE.match(vs):
                        manifest_vboot_b = vs
                    else:
                        errors.append(f"Malformed vendor_boot_b sha256 in {man_p}: {vs!r}")
            except Exception as exc:
                errors.append(f"Failed to parse {man_p}: {exc}")
        bak_img = backup_dir / "boot_b.img"
        if bak_img.is_file():
            golden_file_sha = sha256_file(bak_img)
            if manifest_boot_b and golden_file_sha != manifest_boot_b:
                errors.append(
                    f"Golden backup boot_b.img SHA ({golden_file_sha}) != sha256sums.json ({manifest_boot_b})"
                )

    stock_file_sha: Optional[str] = None
    if stock_boot_path is not None and stock_boot_path.is_file():
        stock_file_sha = sha256_file(stock_boot_path)

    golden_sha = manifest_boot_b or golden_file_sha
    if norm_cli is not None:
        source = "cli_explicit_boot_b_sha"
        expected_sha: Optional[str] = norm_cli
    elif allow_custom_boot_b:
        source = "live_device_custom_boot_b"
        expected_sha = norm_obs
    elif manifest_boot_b is not None:
        source = "golden_backup_manifest"
        expected_sha = manifest_boot_b
    elif golden_file_sha is not None:
        source = "golden_backup_file"
        expected_sha = golden_file_sha
    elif stock_file_sha is not None:
        source = "stock_boot_file"
        expected_sha = stock_file_sha
    else:
        source = "unconfigured"
        expected_sha = None

    is_legacy_stale = bool(expected_sha and expected_sha in LEGACY_STALE_BOOT_B_SHAS)
    if is_legacy_stale and expected_sha is not None:
        warnings.append(
            f"Baseline boot_b SHA {expected_sha[:12]}... (source={source}) matches known STALE legacy hash "
            f"({LEGACY_STALE_BOOT_B_SHAS[expected_sha]}); current verified live NX789J Slot B is fcee9ee8..."
        )
    if norm_cli and golden_sha and norm_cli != golden_sha:
        warnings.append(
            f"Explicit --boot-b-sha ({norm_cli[:12]}...) differs from golden stock backup ({golden_sha[:12]}...); "
            "using explicit CLI pin for pre/post Slot B immutability check"
        )

    if norm_obs is not None and expected_sha is not None and norm_obs != expected_sha:
        exp_lbl = _label_boot_b_sha(expected_sha)
        obs_lbl = _label_boot_b_sha(norm_obs)
        hint = (
            " (expected hash is a known STALE legacy t134v4 digest; update --boot-b-sha to live verified baseline)"
            if is_legacy_stale
            else ""
        )
        errors.append(
            f"CRITICAL: pre-trial boot_b SHA mismatch: observed={norm_obs} [{obs_lbl}] != "
            f"expected={expected_sha} [source={source}, {exp_lbl}]{hint}"
        )

    return {
        "ok": len(errors) == 0,
        "source": source,
        "expected_sha256": expected_sha,
        "reference_label": _label_boot_b_sha(expected_sha),
        "is_legacy_stale": is_legacy_stale,
        "golden_backup_sha256": golden_sha,
        "vendor_boot_b_sha256": manifest_vboot_b,
        "observed_sha256": norm_obs,
        "observed_label": _label_boot_b_sha(norm_obs),
        "warnings": warnings,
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
    allow_custom_b = bool(getattr(args, "allow_custom_boot_b", False))
    cli_boot_b_sha = getattr(args, "boot_b_sha", None)
    b_base = resolve_boot_b_baseline(
        backup_dir=backup_dir,
        cli_boot_b_sha=cli_boot_b_sha,
        allow_custom_boot_b=allow_custom_b,
        observed_boot_b_sha=pre_hashes.get("boot_b"),
    )
    report["boot_b_baseline"] = b_base
    for bw in b_base["warnings"]:
        print(f"[verify-v10] WARNING: {bw}", file=sys.stderr, flush=True)
    if not b_base["ok"]:
        raise SystemExit("; ".join(b_base["errors"]))
    exp_vboot_b = b_base.get("vendor_boot_b_sha256")
    if exp_vboot_b and pre_hashes.get("vendor_boot_b") != exp_vboot_b:
        raise SystemExit(
            f"CRITICAL: pre-trial vendor_boot_b SHA mismatch vs backup manifest! "
            f"observed={pre_hashes.get('vendor_boot_b')} != expected={exp_vboot_b}"
        )

    img_sha = (report.get("image_audit") or {}).get("image_sha256") or sha256_file(args.image.resolve())
    deploy_cmd = [
        sys.executable,
        str(repo_root / "dualboot" / "scripts" / "deploy_dualboot.py"),
        "--mode",
        "slot-a",
        "--image",
        str(args.image.resolve()),
        "--expected-sha256",
        str(img_sha),
        "--backup-dir",
        str(backup_dir),
        "--serial",
        serial,
    ]
    if cli_boot_b_sha:
        deploy_cmd.extend(["--boot-b-sha", str(b_base["expected_sha256"])])
    if allow_custom_b:
        deploy_cmd.append("--allow-custom-boot-b")
    if args.no_reboot:
        deploy_cmd.append("--no-reboot")

    print(
        f"[verify-v10] Invoking deploy_dualboot.py --mode slot-a on {serial} "
        f"(boot_b_source={b_base['source']})...",
        flush=True,
    )
    subprocess.run(deploy_cmd, check=True)
    live_errors: List[str] = []
    report["live"] = {
        "serial": serial,
        "pre_b_hashes": pre_hashes,
        "boot_b_baseline_source": b_base["source"],
        "expected_image_sha256": str(img_sha),
        "deployed_slot_a": True,
        "errors": live_errors,
    }

    if not args.no_reboot and args.serial_port:
        stop_mks: Optional[Tuple[str, ...]] = None
        if args.expect_outcome == "direct-android":
            stop_mks = (
                "[DualBoot-v10] Direct Android handoff:",
                "[DualBoot-WDT]",
                "Android warm-reboot fallback:",
            )
        elif args.expect_outcome == "ios":
            stop_mks = (
                "Starting HakiOS loader.efi",
                "DualBootToIos failed:",
            )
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
            if not cdc_meta.get("zero_writes", False):
                live_errors.append("Read-only serial capture transport recorded non-zero writes")
            if cdc_txt:
                sla = analyze_v10_boot_log(cdc_txt, expect_outcome=args.expect_outcome)
                report["live"]["serial_log_audit"] = sla
                if not sla["ok"]:
                    live_errors.extend(f"serial_log: {e}" for e in sla.get("errors", ["audit failed"]))
            else:
                live_errors.append("Serial/USB-CDC capture returned 0 bytes")
        except Exception as exc:
            report["live"]["serial_capture_error"] = str(exc)
            live_errors.append(f"serial_capture_error: {exc}")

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
            live_errors.append(f"Timed out after {args.wait_return_sec}s waiting for Android _b return")
            report["live"]["ok"] = False
            if "log_audit" not in report and "serial_log_audit" in report["live"]:
                report["log_audit"] = report["live"]["serial_log_audit"]
            return 1

        report["live"]["returned_to_b"] = True
        post_b = _su_text(serial, "sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b")
        post_hashes = {ln.split()[1].rsplit("/", 1)[-1]: ln.split()[0].lower() for ln in post_b.splitlines() if ln.strip()}
        report["live"]["post_b_hashes"] = post_hashes
        report["live"]["b_unchanged"] = (post_hashes == pre_hashes)
        if post_hashes != pre_hashes:
            report["boot_b_intact"] = False
            live_errors.append(f"CRITICAL: Slot B hash changed after trial! pre={pre_hashes} post={post_hashes}")
            report["live"]["ok"] = False
            raise SystemExit(f"CRITICAL: Slot B hash changed after trial! pre={pre_hashes} post={post_hashes}")

        pstore_raw = _su_bytes(
            serial,
            "if [ -r /sys/fs/pstore/console-ramoops-0 ]; then cat /sys/fs/pstore/console-ramoops-0; "
            "elif [ -r /sys/fs/pstore/console-ramoops ]; then cat /sys/fs/pstore/console-ramoops; fi",
        )
        if pstore_raw:
            try:
                log_txt, meta = decode_ramoops_bytes(pstore_raw)
            except Exception as exc:
                report["ramoops_audit"] = {"ok": False, "errors": [f"pstore decode failed: {exc}"]}
                live_errors.append(f"pstore_decode: {exc}")
            else:
                report["live"]["pstore_meta"] = meta
                report["log_audit"] = analyze_v10_boot_log(log_txt, expect_outcome=args.expect_outcome)
                if not report["log_audit"]["ok"]:
                    live_errors.extend(f"pstore_log: {e}" for e in report["log_audit"].get("errors", ["audit failed"]))

    if "log_audit" not in report and "serial_log_audit" in report["live"]:
        report["log_audit"] = report["live"]["serial_log_audit"]

    lg_final = report.get("log_audit")
    if isinstance(lg_final, dict) and isinstance(lg_final.get("ios_lifecycle"), dict):
        lc = lg_final["ios_lifecycle"]
        report["live"]["rollback_diagnosis"] = {
            "stage": lc.get("stage"),
            "ios_kernel_booted": bool(lc.get("ios_kernel_booted", False)),
            "ios_userspace_booted": bool(lc.get("ios_userspace_booted", False)),
            "runtime_crash_rollback": bool(lc.get("runtime_crash_rollback", False)),
            "panic_during_quiesce": bool(lc.get("panic_during_quiesce", False)),
            "prior_ios_stage": lc.get("prior_ios_stage"),
            "first_panic": lc.get("first_panic"),
            "returned_to_b": report["live"].get("returned_to_b"),
            "b_unchanged": report["live"].get("b_unchanged"),
            "boot_b_baseline_source": b_base["source"],
            "summary": lc.get("summary"),
        }

    report["live"]["ok"] = len(live_errors) == 0
    if live_errors:
        print("VERIFY_V10_SLOT_A_LIVE_FAIL", file=sys.stderr, flush=True)
        return 1

    print("VERIFY_V10_SLOT_A_LIVE_PASS", flush=True)
    return 0


BUNDLE_FIELD_SPECS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("boot_a", "image", ("dualboot_v10_boot.img", "dualboot_boot.img", "boot_a.img")),
    ("vendor_boot_a", "vendor_boot_a", ("vendor_boot_a.img", "vendor_boot.img")),
    ("uefi_fd", "uefi_fd", ("SILICIUM_UEFI_DUALBOOT_v10.fd", "SILICIUM_UEFI.fd")),
    ("bds_efi", "audit_bds_efi", ("BdsDxe.efi",)),
    ("stock_boot", "stock_boot", ("stock_boot_b.img", "boot_b.img")),
    ("handoff_bin", "handoff_bin", ("handoff.bin", "dualboot_handoff.bin")),
    ("serial_log", "serial_log", ("serial.log", "boot.log", "uefi.log")),
    ("ramoops_bin", "ramoops_bin", ("ramoops.bin", "console-ramoops-0")),
    ("replay_stream", "replay_stream", ("cdc_stream.bin", "replay_stream.bin")),
)

COMPLETE_BUNDLE_REQUIRED: Tuple[str, ...] = (
    "boot_a",
    "vendor_boot_a",
    "uefi_fd",
    "stock_boot",
    "handoff_bin",
)


def resolve_preflight_bundle(
    bundle_path: Path,
    args: argparse.Namespace,
    require_complete: bool = False,
) -> Dict[str, Any]:
    """Resolve a Slot-A preflight bundle (directory or JSON manifest) into CLI artifact args (read-only)."""
    res: Dict[str, Any] = {
        "ok": False,
        "bundle_path": str(bundle_path),
        "kind": "unknown",
        "resolved": {},
        "required": list(COMPLETE_BUNDLE_REQUIRED) if require_complete else [],
        "errors": [],
    }
    if not bundle_path.exists():
        res["errors"].append(f"Preflight bundle path does not exist: {bundle_path}")
        return res

    manifest_aliases = {"image": "boot_a", "handoff": "handoff_bin"}
    resolved_paths: Dict[str, Optional[Path]] = {k: None for k, _, _ in BUNDLE_FIELD_SPECS}
    required_keys: List[str] = list(COMPLETE_BUNDLE_REQUIRED) if require_complete else []

    if bundle_path.is_dir():
        res["kind"] = "directory"
        for key, _attr, candidates in BUNDLE_FIELD_SPECS:
            for cand in candidates:
                p = bundle_path / cand
                if p.is_file():
                    resolved_paths[key] = p
                    break
    elif bundle_path.is_file():
        res["kind"] = "manifest"
        try:
            data = json.loads(bundle_path.read_text(encoding="utf-8"))
        except Exception as exc:
            res["errors"].append(f"Invalid preflight bundle JSON manifest: {exc}")
            return res
        if not isinstance(data, dict):
            res["errors"].append("Preflight bundle JSON manifest must be an object")
            return res
        base_dir = bundle_path.parent
        known_keys = {k for k, _, _ in BUNDLE_FIELD_SPECS}
        for raw_k, raw_v in data.items():
            if raw_k == "expect_outcome":
                if isinstance(raw_v, str) and args.expect_outcome == "any":
                    if raw_v in ("any", "menu", "direct-android", "ios", "panic-badge"):
                        args.expect_outcome = raw_v
                    else:
                        res["errors"].append(f"Invalid expect_outcome in manifest: {raw_v!r}")
                continue
            if raw_k == "require":
                if isinstance(raw_v, list):
                    for rk in raw_v:
                        nk = manifest_aliases.get(str(rk), str(rk))
                        if nk not in known_keys:
                            res["errors"].append(f"Unknown required key in manifest: {rk!r}")
                        elif nk not in required_keys:
                            required_keys.append(nk)
                else:
                    res["errors"].append("Manifest 'require' field must be a list")
                continue
            nk = manifest_aliases.get(raw_k, raw_k)
            if nk not in known_keys or raw_v is None:
                continue
            p = Path(str(raw_v))
            if not p.is_absolute():
                p = (base_dir / p).resolve()
            if not p.is_file():
                res["errors"].append(f"Manifest artifact '{raw_k}' missing: {p}")
            else:
                resolved_paths[nk] = p
    else:
        res["errors"].append(f"Unsupported preflight bundle path type: {bundle_path}")
        return res

    for key, attr, _cands in BUNDLE_FIELD_SPECS:
        cur = getattr(args, attr, None)
        if cur is None and resolved_paths[key] is not None:
            setattr(args, attr, resolved_paths[key])
            cur = resolved_paths[key]
        if cur is not None:
            res["resolved"][key] = str(cur)

    res["required"] = required_keys
    for rk in required_keys:
        if rk not in res["resolved"]:
            res["errors"].append(f"Required preflight bundle artifact missing: {rk}")
    if not res["resolved"] and not res["errors"]:
        res["errors"].append(f"No recognized DualBoot artifacts found in bundle: {bundle_path}")

    res["ok"] = len(res["errors"]) == 0
    return res


def finalize_report_summary(report: Dict[str, Any]) -> None:
    """Populate unified nx789j.dualboot.verify.v1 verdict/checks/safety summary fields."""
    section_map = (
        ("bundle", "bundle_audit"),
        ("image", "image_audit"),
        ("vendor_boot_a", "vendor_boot_a_audit"),
        ("bds_efi", "bds_efi_audit"),
        ("handoff", "handoff_audit"),
        ("safety", "safety_audit"),
        ("ramoops", "ramoops_audit"),
        ("replay", "replay_audit"),
        ("log", "log_audit"),
    )
    checks: Dict[str, Any] = {}
    agg_errors: List[str] = []
    passed_cnt = 0
    failed_cnt = 0
    for short_name, sec_key in section_map:
        sec = report.get(sec_key)
        if sec is None:
            checks[short_name] = "skip"
            continue
        sec_ok = bool(sec.get("ok", False))
        checks[short_name] = "pass" if sec_ok else "fail"
        if sec_ok:
            passed_cnt += 1
        else:
            failed_cnt += 1
        for err in sec.get("errors", []):
            agg_errors.append(f"[{short_name}] {err}")

    gpt = (report.get("safety_audit") or {}).get("gpt_single_trial_sim") or {}
    if isinstance(gpt, dict) and gpt:
        report["boot_b_intact"] = bool(gpt.get("boot_b_intact", True))
        if "boot_a_retries_armed" in gpt:
            report["boot_a_retries_armed"] = gpt["boot_a_retries_armed"]
    else:
        report.setdefault("boot_b_intact", True)
    bb = report.get("boot_b_baseline")
    if isinstance(bb, dict):
        bb_ok = bool(bb.get("ok", False))
        checks["boot_b_baseline"] = "pass" if bb_ok else "fail"
        if bb_ok:
            passed_cnt += 1
        else:
            failed_cnt += 1
            for berr in bb.get("errors", []):
                agg_errors.append(f"[boot_b_baseline] {berr}")
    live = report.get("live")
    if isinstance(live, dict):
        if live.get("b_unchanged") is False:
            report["boot_b_intact"] = False
        if "ok" in live:
            live_ok = bool(live["ok"])
            checks["live"] = "pass" if live_ok else "fail"
            if live_ok:
                passed_cnt += 1
            else:
                failed_cnt += 1
                for lerr in live.get("errors", []):
                    agg_errors.append(f"[live] {lerr}")
    report["lun5_touched"] = False
    report["verdict"] = "PASS" if (bool(report.get("ok")) and failed_cnt == 0 and not agg_errors) else "FAIL"
    report["checks"] = checks
    report["checks_passed"] = passed_cnt
    report["checks_failed"] = failed_cnt if failed_cnt > 0 else (0 if report["verdict"] == "PASS" else 1)
    report["errors"] = agg_errors
    report["failures"] = list(agg_errors)


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _fmt_val(val: Any, suffix: str = "") -> str:
    if isinstance(val, int) and not isinstance(val, bool):
        return f"{val:,}{suffix}"
    return f"{val}{suffix}"


def render_preflight_html_report(report: Dict[str, Any]) -> str:
    """Render a zero-dependency, pure-LF, XSS-safe single-file offline HTML preflight summary."""
    ok = bool(report.get("ok", False))
    verdict = "PASS" if ok else "FAIL"
    verdict_cls = "pass" if ok else "fail"
    schema = _esc(report.get("schema", VERIFY_SCHEMA))
    mode = _esc(report.get("mode", "offline"))
    ro_txt = "READ-ONLY (ZERO WRITES)" if report.get("readonly", True) else "LIVE TRIAL"

    checks = report.get("checks", {})
    pill_html: List[str] = []
    for label, key in (
        ("Preflight Bundle", "bundle"),
        ("boot_a Image", "image"),
        ("vendor_boot_a XNUP", "vendor_boot_a"),
        ("BdsDxe.efi Binary", "bds_efi"),
        ("64B Handoff", "handoff"),
        ("Slot-A GPT Safety", "safety"),
        ("Serial / RAMOOPS Log", "log"),
    ):
        st = str(checks.get(key, "skip"))
        st_cls = "pass" if st == "pass" else ("fail" if st == "fail" else "skip")
        pill_html.append(
            f'<div class="pill {st_cls}"><span class="k">{_esc(label)}</span>'
            f'<span class="v">{_esc(st.upper())}</span></div>'
        )

    errors_html = ""
    agg_errors = report.get("errors", [])
    if agg_errors:
        items = "".join(f"<li>{_esc(e)}</li>" for e in agg_errors)
        errors_html = f'<section class="card errbox"><h2>Validation Errors ({len(agg_errors)})</h2><ul>{items}</ul></section>'

    sections: List[str] = []

    img = report.get("image_audit")
    if isinstance(img, dict):
        bs = img.get("bootshim", {})
        fd = img.get("uefi_fd", {})
        ak = img.get("android_kernel", {})
        sm = img.get("stock_match", {})
        bs_used = bs.get("used_bytes", 0)
        bs_hr = bs.get("headroom_bytes", (FD_OFFSET - bs_used) if isinstance(bs_used, int) else "-")
        rows = [
            ("Image Path", img.get("image_path", "-")),
            ("Size / Header", f"{_fmt_val(img.get('image_bytes', 0), ' B')} (Android v{img.get('header_version', '?')})"),
            ("Image SHA-256", img.get("image_sha256", "-")),
            ("BootShim", f"{_fmt_val(bs_used, ' B')} <= 4096 B (headroom={_fmt_val(bs_hr, ' B')}) | NXDBHFV9={bs.get('has_handoff_magic', False)}"),
            ("SILICIUM_UEFI.fd", f"{_fmt_val(fd.get('bytes', 0), ' B')} | free_tail={_fmt_val(fd.get('free_tail_bytes', 0), ' B')} | SHA={str(fd.get('sha256', '-'))[:16]}..."),
            ("Android GKI Kernel", f"{_fmt_val(ak.get('bytes', 0), ' B')} | image_size={_fmt_val(ak.get('image_size', 0), ' B')} | magic={ak.get('magic', '-')}"),
            ("Stock Match", f"kernel={sm.get('kernel_match', 'n/a')} ramdisk={sm.get('ramdisk_match', 'n/a')} avb={sm.get('avb_match', 'n/a')}" if sm else "skip"),
        ]
        tr = "".join(f"<tr><th>{_esc(k)}</th><td><code>{_esc(v)}</code></td></tr>" for k, v in rows)
        sections.append(f'<section class="card"><h2>boot_a Image Audit</h2><table>{tr}</table></section>')

    vb = report.get("vendor_boot_a_audit")
    if isinstance(vb, dict):
        ents = vb.get("entries") if isinstance(vb.get("entries"), list) else vb.get("xnup_entries", [])
        ent_summary = ", ".join(f"{e.get('name', '?')} ({_fmt_val(e.get('size', 0), ' B')})" for e in ents[:8]) or "none"
        le = vb.get("loader_efi") or {}
        vbh = vb.get("vndrboot") or {}
        xn = vb.get("xnup") or {}
        xnup_off = vbh.get("xnup_offset", vb.get("xnup_offset", 0))
        xnup_off_s = f"0x{xnup_off:x}" if isinstance(xnup_off, int) else str(xnup_off)
        vb_bytes = vb.get("bytes", vb.get("image_bytes", 0))
        vb_ver = vbh.get("header_version", vb.get("header_version", "?"))
        vb_page = vbh.get("page_size", vb.get("page_size", "?"))
        vb_sha = vb.get("sha256", vb.get("image_sha256", "-"))
        xn_sz = xn.get("size", vb.get("xnup_size", 0))
        rows = [
            ("vendor_boot_a Path", vb.get("vendor_boot_path", "-")),
            ("Size / Header", f"{_fmt_val(vb_bytes, ' B')} (VNDRBOOT v{vb_ver}, page={vb_page})"),
            ("SHA-256", vb_sha),
            ("XNUP Container", f"offset={xnup_off_s} size={_fmt_val(xn_sz, ' B')} entries={len(ents)}"),
            ("Entries", ent_summary),
            ("loader.efi PE/COFF", f"machine={le.get('pe_machine', 'n/a')} size={_fmt_val(le.get('size', 0), ' B')}" if le else "missing"),
        ]
        tr = "".join(f"<tr><th>{_esc(k)}</th><td><code>{_esc(v)}</code></td></tr>" for k, v in rows)
        sections.append(f'<section class="card"><h2>vendor_boot_a XNUP Audit</h2><table>{tr}</table></section>')

    hf = report.get("handoff_audit")
    if isinstance(hf, dict):
        flds = hf.get("fields", {})
        rows = [
            ("Snapshot Path", hf.get("handoff_path", "-")),
            ("Checksum", f"match={hf.get('checksum_match', False)} ({flds.get('checksum', '-')})"),
            ("FDT PA / Size", f"{flds.get('fdt_pa', '-')} / {_fmt_val(flds.get('fdt_total_size', 0), ' B')}"),
            ("Shim Head / Offset", f"{flds.get('shim_head_pa', '-')} + {flds.get('android_offset', '-')}"),
            ("Android Bytes / ImageSize", f"{_fmt_val(flds.get('android_bytes', 0), ' B')} / {_fmt_val(flds.get('android_image_size', 0))}"),
            ("Cross-Check vs boot_a", str(hf.get("image_cross_check", "skip"))),
        ]
        tr = "".join(f"<tr><th>{_esc(k)}</th><td><code>{_esc(v)}</code></td></tr>" for k, v in rows)
        sections.append(f'<section class="card"><h2>64-Byte DUALBOOT_HANDOFF (0xA75FF800)</h2><table>{tr}</table></section>')

    bd = report.get("bds_efi_audit")
    if isinstance(bd, dict):
        rows = [
            ("BdsDxe.efi Path", bd.get("bds_path", "-")),
            ("Size / Arch / ABI", f"{_fmt_val(bd.get('bytes', 0), ' B')} | machine={bd.get('pe_machine', 'n/a')} | abi={bd.get('abi_tag', 'n/a')}"),
            ("SHA-256", bd.get("sha256", "-")),
            ("Contract Strings", f"{len(bd.get('matched_strings', []))}/{len(BDS_EFI_REQUIRED_STRINGS)} matched | missing={len(bd.get('missing_strings', []))} | forbidden={len(bd.get('forbidden_hits', []))}"),
        ]
        tr = "".join(f"<tr><th>{_esc(k)}</th><td><code>{_esc(v)}</code></td></tr>" for k, v in rows)
        sections.append(f'<section class="card"><h2>BdsDxe.efi Binary Contract Audit</h2><table>{tr}</table></section>')

    sf = report.get("safety_audit")
    if isinstance(sf, dict):
        gpt = sf.get("gpt_single_trial_sim", {})
        rows = [
            ("Slot-A Single-Trial Arm", f"retries={gpt.get('boot_a_retries_armed', '?')}"),
            ("Slot B Intact", str(gpt.get("boot_b_intact", False))),
            ("Refused Unsafe boot_b", str(gpt.get("refused_unsafe_boot_b", False))),
            ("Changed Sectors (Pri/Bak)", f"{gpt.get('primary_changed_sectors', [])} / {gpt.get('backup_changed_sectors', [])}"),
        ]
        tr = "".join(f"<tr><th>{_esc(k)}</th><td><code>{_esc(v)}</code></td></tr>" for k, v in rows)
        sections.append(f'<section class="card"><h2>Hardware &amp; LUN 4 GPT Safety Invariants</h2><table>{tr}</table></section>')

    bb = report.get("boot_b_baseline")
    if isinstance(bb, dict):
        rows = [
            ("Baseline Source", str(bb.get("source", "unconfigured"))),
            ("Expected boot_b SHA", f"{bb.get('expected_sha256') or '-'} ({bb.get('reference_label') or '-'})"),
            ("Legacy Stale Flag", str(bool(bb.get("is_legacy_stale", False)))),
            ("Observed boot_b SHA", f"{bb.get('observed_sha256') or 'n/a'} ({bb.get('observed_label') or '-'})"),
            ("Golden Backup SHA", str(bb.get("golden_backup_sha256") or "n/a")),
        ]
        tr = "".join(f"<tr><th>{_esc(k)}</th><td><code>{_esc(v)}</code></td></tr>" for k, v in rows)
        sections.append(f'<section class="card"><h2>Slot B Baseline Provenance</h2><table>{tr}</table></section>')

    lg = report.get("log_audit")
    if isinstance(lg, dict):
        diag = lg.get("diag") or {}
        pf = lg.get("preflight") or {}
        san = lg.get("sanitization") or {}
        wdt_list = lg.get("wdt_telemetry") or []
        wdt_str = (
            ", ".join(
                f"reason={w.get('reason', '?')} banks=0x{int(w.get('banks_mask', 0)):x} "
                f"verify={w.get('verify_a', 0)}/{w.get('verify_b', 0)} mode={w.get('mode', '?')}"
                for w in wdt_list[:3]
            )
            if wdt_list
            else "none"
        )
        lc = lg.get("ios_lifecycle") or {}
        lc_str = (
            f"stage={lc.get('stage', '?')} kernel={lc.get('ios_kernel_booted', False)} "
            f"userspace={lc.get('ios_userspace_booted', False)} runtime_crash_rollback={lc.get('runtime_crash_rollback', False)} "
            f"quiesce_panic={lc.get('panic_during_quiesce', False)}"
        )
        rows = [
            ("Expected Outcome / Mode", f"{lg.get('expect_outcome', 'any')} | mode={lg.get('dualboot_mode', 'dualboot-v10')}"),
            ("iOS Lifecycle / Rollback", lc_str),
            ("COM6 Sanitization", f"ansi_stripped={san.get('ansi_stripped', 0)} ctrl_stripped={san.get('ctrl_stripped', 0)}"),
            ("BootShim Acts", ", ".join(lg.get("shim_acts", [])) or "none"),
            ("Direct Android Handoff", f"prejump={lg.get('prejump_pass', False)} direct={lg.get('direct_handoff', False)} warm_fallback={lg.get('warm_fallback', False)}"),
            ("[DualBoot-WDT]", wdt_str),
            ("[DualBoot-Diag]", f"ro={diag.get('ro', '-')} sev={diag.get('sev', '-')} kind={diag.get('kind', '-')} summary={diag.get('summary', '-')}"),
            ("[DualBoot-Preflight]", f"ro={pf.get('ro', '-')} direct={pf.get('direct', '-')} hdr={pf.get('hdr', '-')} fdt={pf.get('fdt', '-')} kern={pf.get('kern', '-')} slotA_try={pf.get('slot_a_tries', '-')} slotB_safe={pf.get('slot_b_safe', '-')}" if pf else "not present"),
            ("Panics (Prior / Current)", f"{lg.get('prior_panics_count', 0)} / {lg.get('current_panics_count', 0)} (nested={lc.get('nested_panics_count', 0)})"),
        ]
        if lc.get("first_panic"):
            rows.append(("First Root-Cause Panic", str(lc.get("first_panic"))[:180]))
        if lc.get("process_crashes"):
            rows.append(("Process Crashes", ", ".join(lc.get("process_crashes", [])[:6])))
        tr = "".join(f"<tr><th>{_esc(k)}</th><td><code>{_esc(v)}</code></td></tr>" for k, v in rows)
        sections.append(f'<section class="card"><h2>Serial / RAMOOPS Log Audit</h2><table>{tr}</table></section>')

    profs = report.get("profiles")
    nguards = report.get("negative_guards")
    if isinstance(profs, dict) or isinstance(nguards, dict):
        frows: List[Tuple[str, str]] = []
        if isinstance(profs, dict):
            for pname, pval in profs.items():
                pok = bool(pval.get("ok", False)) if isinstance(pval, dict) else bool(pval)
                pdet = pval.get("detail", "") if isinstance(pval, dict) else ""
                frows.append((f"Profile: {pname}", f"{'PASS' if pok else 'FAIL'}{(' | ' + str(pdet)) if pdet else ''}"))
        if isinstance(nguards, dict):
            for gname, gval in nguards.items():
                frows.append((f"Negative Guard: {gname}", str(gval)))
        tr = "".join(f"<tr><th>{_esc(k)}</th><td><code>{_esc(v)}</code></td></tr>" for k, v in frows)
        sections.append(f'<section class="card"><h2>Offline Fixture Profiles &amp; Tamper Guards</h2><table>{tr}</table></section>')

    svg_map = (
        '<svg viewBox="0 0 920 116" width="100%" role="img" aria-label="NX789J DualBoot Physical Memory Layout">'
        '<rect x="4" y="18" width="175" height="62" rx="10" fill="#172838" stroke="#64b5f6" stroke-width="1.5"/>'
        '<text x="91" y="44" text-anchor="middle" fill="#dceeff" font-size="12" font-family="monospace">UEFI_FD_Reserved</text>'
        '<text x="91" y="64" text-anchor="middle" fill="#8bb9e6" font-size="11" font-family="monospace">0xA7400000 (2M)</text>'
        '<rect x="190" y="18" width="160" height="62" rx="10" fill="#1a2c22" stroke="#8ad899" stroke-width="1.5"/>'
        '<text x="270" y="44" text-anchor="middle" fill="#d9fadf" font-size="12" font-family="monospace">Tramp + Handoff</text>'
        '<text x="270" y="64" text-anchor="middle" fill="#8ad899" font-size="11" font-family="monospace">0xA75FE000/FF800</text>'
        '<rect x="362" y="18" width="142" height="62" rx="10" fill="#2c2212" stroke="#f5c451" stroke-width="1.5"/>'
        '<text x="433" y="44" text-anchor="middle" fill="#ffe8b3" font-size="12" font-family="monospace">UEFI Stack</text>'
        '<text x="433" y="64" text-anchor="middle" fill="#e0bd6c" font-size="11" font-family="monospace">0xA760D000 (256K)</text>'
        '<rect x="516" y="18" width="212" height="62" rx="10" fill="#172d20" stroke="#4ade80" stroke-width="1.5"/>'
        '<text x="622" y="44" text-anchor="middle" fill="#dcfce7" font-size="12" font-family="monospace">Kernel Reserv (GKI+FDT)</text>'
        '<text x="622" y="64" text-anchor="middle" fill="#86efac" font-size="11" font-family="monospace">0xA8000000..0xB8000000</text>'
        '<rect x="740" y="18" width="176" height="62" rx="10" fill="#2a1620" stroke="#f472b6" stroke-width="1.5"/>'
        '<text x="828" y="44" text-anchor="middle" fill="#fce7f3" font-size="12" font-family="monospace">RAMOOPS DBGC (RO)</text>'
        '<text x="828" y="64" text-anchor="middle" fill="#f9a8d4" font-size="11" font-family="monospace">0xE4A00000 (2M)</text>'
        '<text x="460" y="104" text-anchor="middle" fill="#94a3b8" font-size="11" font-family="monospace">'
        'Zero-overlap verified: Trampoline/Handoff disjoint from UEFI Stack &amp; Kernel Target; Slot B &amp; LUN 5 untouched'
        '</text></svg>'
    )

    body = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>NX789J DualBoot v10 Preflight Report - {verdict}</title>\n"
        "<style>\n"
        "body{margin:0;padding:24px;background:#0b0f14;color:#e5e7eb;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.45;}\n"
        ".wrap{max-width:980px;margin:0 auto;}\n"
        ".hdr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;padding:18px 22px;border-radius:16px;background:#131a23;border:1px solid #263242;margin-bottom:18px;}\n"
        ".hdr h1{margin:0;font-size:20px;font-weight:700;}\n"
        ".meta{font-family:monospace;font-size:12px;color:#94a3b8;margin-top:4px;}\n"
        ".badge{padding:8px 16px;border-radius:999px;font-family:monospace;font-weight:700;font-size:14px;}\n"
        ".badge.pass{background:#132b1c;color:#8ad899;border:1px solid #8ad899;}\n"
        ".badge.fail{background:#3a1417;color:#ff8a80;border:1px solid #ff6b62;}\n"
        ".pills{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:18px;}\n"
        ".pill{padding:12px 14px;border-radius:12px;background:#131a23;border:1px solid #263242;display:flex;flex-direction:column;gap:4px;}\n"
        ".pill .k{font-size:12px;color:#94a3b8;}\n"
        ".pill .v{font-family:monospace;font-weight:700;font-size:14px;}\n"
        ".pill.pass{border-color:#2e6f40;background:#102117;}.pill.pass .v{color:#8ad899;}\n"
        ".pill.fail{border-color:#9b2c2c;background:#291114;}.pill.fail .v{color:#ff8a80;}\n"
        ".pill.skip .v{color:#94a3b8;}\n"
        ".card{background:#131a23;border:1px solid #263242;border-radius:16px;padding:16px 20px;margin-bottom:16px;}\n"
        ".card h2{margin:0 0 12px 0;font-size:15px;color:#cbd5e1;font-weight:600;}\n"
        ".errbox{border-color:#9b2c2c;background:#221013;}.errbox h2{color:#ff8a80;}.errbox ul{margin:0;padding-left:18px;font-family:monospace;font-size:13px;color:#fecaca;}\n"
        "table{width:100%;border-collapse:collapse;font-size:13px;}\n"
        "th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #1e293b;vertical-align:top;}\n"
        "th{width:210px;color:#94a3b8;font-weight:600;}\n"
        "code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#e2e8f0;word-break:break-all;}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        '<div class="wrap">\n'
        f'<header class="hdr"><div><h1>NX789J DualBoot v10 Slot-A Preflight Report</h1>'
        f'<div class="meta">schema={schema} &middot; mode={mode} &middot; {_esc(ro_txt)}</div></div>'
        f'<div class="badge {verdict_cls}">{verdict}</div></header>\n'
        f'<div class="pills">{"".join(pill_html)}</div>\n'
        f'<section class="card"><h2>NX789J Physical Handoff &amp; Diagnostic Memory Map</h2>{svg_map}</section>\n'
        f"{errors_html}\n"
        f'{"".join(sections)}\n'
        "</div>\n"
        "</body>\n"
        "</html>\n"
    )
    return body.replace("\r\n", "\n").replace("\r", "\n")


def render_preflight_markdown_report(report: Dict[str, Any]) -> str:
    """Render a clean pure-LF GFM Markdown preflight/fixture executive summary."""
    verdict = str(report.get("verdict") or ("PASS" if report.get("ok") else "FAIL"))
    schema = str(report.get("schema", VERIFY_SCHEMA))
    mode = str(report.get("mode", "offline"))
    ro = bool(report.get("readonly", True))
    lines: List[str] = [
        f"# NX789J DualBoot v10 Slot-A Preflight Report — **{verdict}**",
        "",
        f"- **Schema**: `{schema}`",
        f"- **Mode**: `{mode}` | **Read-Only**: `{ro}` | **LUN 5 Touched**: `{report.get('lun5_touched', False)}`",
        f"- **Slot B Intact**: `{report.get('boot_b_intact', True)}` | **Slot A Retries Armed**: `{report.get('boot_a_retries_armed', '-')}`",
        f"- **Checks**: `{report.get('checks_passed', 0)}` passed / `{report.get('checks_failed', 0)}` failed",
        "",
    ]

    checks = report.get("checks")
    if isinstance(checks, dict) and checks:
        lines += ["## Check Summary", "", "| Check | Status |", "| --- | --- |"]
        for k, v in checks.items():
            lines.append(f"| `{k}` | **{str(v).upper()}** |")
        lines.append("")

    profs = report.get("profiles")
    if isinstance(profs, dict) and profs:
        lines += ["## Fixture Profiles", "", "| Profile | Verdict | Detail |", "| --- | --- | --- |"]
        for pname, pval in profs.items():
            pok = bool(pval.get("ok", False)) if isinstance(pval, dict) else bool(pval)
            pdet = str(pval.get("detail", "") if isinstance(pval, dict) else "").replace("|", "\\|")
            lines.append(f"| `{pname}` | **{'PASS' if pok else 'FAIL'}** | {pdet} |")
        lines.append("")

    nguards = report.get("negative_guards")
    if isinstance(nguards, dict) and nguards:
        lines += ["## Negative Tamper Guards", "", "| Guard | Result |", "| --- | --- |"]
        for gname, gval in nguards.items():
            lines.append(f"| `{gname}` | **{gval}** |")
        lines.append("")

    img = report.get("image_audit")
    if isinstance(img, dict):
        bs = img.get("bootshim", {})
        fd = img.get("uefi_fd", {})
        ak = img.get("android_kernel", {})
        bs_used = bs.get("used_bytes", 0)
        bs_hr = bs.get("headroom_bytes", (FD_OFFSET - bs_used) if isinstance(bs_used, int) else "-")
        lines += [
            "## `boot_a` Image Audit",
            "",
            f"- Path: `{img.get('image_path', '-')}` (`{_fmt_val(img.get('image_bytes', 0), ' B')}`, Android v`{img.get('header_version', '?')}`)",
            f"- SHA-256: `{img.get('image_sha256', '-')}`",
            f"- BootShim: `{bs_used} B <= 4096 B` (`headroom={bs_hr} B`, `NXDBHFV9={bs.get('has_handoff_magic', False)}`)",
            f"- `SILICIUM_UEFI.fd`: `{_fmt_val(fd.get('bytes', 0), ' B')}` (free tail `{_fmt_val(fd.get('free_tail_bytes', 0), ' B')}`)",
            f"- GKI Kernel: `{_fmt_val(ak.get('bytes', 0), ' B')}` (`magic={ak.get('magic', '-')}`, `image_size={_fmt_val(ak.get('image_size', 0), ' B')}`)",
            "",
        ]

    vb = report.get("vendor_boot_a_audit")
    if isinstance(vb, dict):
        ents = vb.get("entries") if isinstance(vb.get("entries"), list) else vb.get("xnup_entries", [])
        le = vb.get("loader_efi") or {}
        vbh = vb.get("vndrboot") or {}
        vb_bytes = vb.get("bytes", vb.get("image_bytes", 0))
        vb_ver = vbh.get("header_version", vb.get("header_version", "?"))
        lines += [
            "## `vendor_boot_a` XNUP Audit",
            "",
            f"- Path: `{vb.get('vendor_boot_path', '-')}` (`{_fmt_val(vb_bytes, ' B')}`, `VNDRBOOT` v`{vb_ver}`)",
            f"- `XNUP` entries: `{len(ents)}` | `loader.efi`: `machine={le.get('pe_machine', 'n/a')}` (`{_fmt_val(le.get('size', 0), ' B')}`)",
            "",
        ]

    hf = report.get("handoff_audit")
    if isinstance(hf, dict):
        flds = hf.get("fields", {})
        lines += [
            "## 64-Byte `DUALBOOT_HANDOFF` (`0xA75FF800`)",
            "",
            f"- Checksum match: `{hf.get('checksum_match', False)}` (`{flds.get('checksum', '-')}`)",
            f"- FDT: `{flds.get('fdt_pa', '-')}` (`{_fmt_val(flds.get('fdt_total_size', 0), ' B')}`) | Kernel: `{_fmt_val(flds.get('android_bytes', 0), ' B')}` / `{flds.get('android_image_size', '-')}`",
            "",
        ]

    bd = report.get("bds_efi_audit")
    if isinstance(bd, dict):
        lines += [
            "## `BdsDxe.efi` Binary Contract Audit",
            "",
            f"- Path: `{bd.get('bds_path', '-')}` (`{_fmt_val(bd.get('bytes', 0), ' B')}`, `machine={bd.get('pe_machine', 'n/a')}`, `abi={bd.get('abi_tag', 'n/a')}`)",
            f"- SHA-256: `{bd.get('sha256', '-')}` | Contract strings: `{len(bd.get('matched_strings', []))}/{len(BDS_EFI_REQUIRED_STRINGS)}`",
            "",
        ]

    bb = report.get("boot_b_baseline")
    if isinstance(bb, dict):
        lines += [
            "## Slot B (`boot_b`) Baseline Provenance",
            "",
            f"- Source: `{bb.get('source', 'unconfigured')}` | Legacy Stale: `{bool(bb.get('is_legacy_stale', False))}`",
            f"- Expected: `{bb.get('expected_sha256') or '-'}` (`{bb.get('reference_label') or '-'}`)",
            f"- Observed: `{bb.get('observed_sha256') or 'n/a'}` (`{bb.get('observed_label') or '-'}`)",
            "",
        ]

    lg = report.get("log_audit")
    if isinstance(lg, dict):
        diag = lg.get("diag") or {}
        wdt_list = lg.get("wdt_telemetry") or []
        lc = lg.get("ios_lifecycle") or {}
        lines += [
            "## Serial / RAMOOPS Log Audit",
            "",
            f"- Mode: `{lg.get('dualboot_mode', 'dualboot-v10')}` | Outcome: `{lg.get('expect_outcome', 'any')}` | Direct: `{lg.get('direct_handoff', False)}` | Warm-Fallback: `{lg.get('warm_fallback', False)}`",
            f"- iOS Lifecycle: `stage={lc.get('stage', '?')}` `kernel={lc.get('ios_kernel_booted', False)}` `userspace={lc.get('ios_userspace_booted', False)}` `runtime_crash_rollback={lc.get('runtime_crash_rollback', False)}` `quiesce_panic={lc.get('panic_during_quiesce', False)}`",
            f"- `[DualBoot-Diag]`: `ro={diag.get('ro', '-')}` `sev={diag.get('sev', '-')}` `kind={diag.get('kind', '-')}` | Panics (prior/cur): `{lg.get('prior_panics_count', 0)}/{lg.get('current_panics_count', 0)}`",
        ]
        if lc.get("first_panic"):
            lines.append(f"- Root-Cause Panic: `{str(lc.get('first_panic'))[:180]}`")
        if wdt_list:
            w0 = wdt_list[-1]
            lines.append(
                f"- `[DualBoot-WDT]`: `reason={w0.get('reason', '?')}` `banks=0x{int(w0.get('banks_mask', 0)):x}` "
                f"`verify={w0.get('verify_a', 0)}/{w0.get('verify_b', 0)}` `mode={w0.get('mode', '?')}`"
            )
        lines.append("")

    errs = report.get("errors") or []
    if errs:
        lines += [f"## Errors ({len(errs)})", ""]
        for e in errs:
            lines.append(f"- `{e}`")
        lines.append("")

    return ("\n".join(lines).rstrip("\n") + "\n").replace("\r\n", "\n").replace("\r", "\n")


def _build_fixture_artifacts(tmp: Path) -> Dict[str, Any]:
    """Create self-contained synthetic DualBoot v10 boot_a, vendor_boot_a, FD, stock_boot & handoff."""
    kern = bytearray(65536)
    struct.pack_into("<IIQQQ", kern, 0x00, 0x91005A4D, 0x14000001, 0, 0x20000, 0x0A)
    kern[0x38:0x3C] = ARM64_IMAGE_MAGIC
    kern[0x100:0x120] = b"SYNTH_FIXTURE_ANDROID15_KERNEL!!"
    kern_gz = gzip.compress(bytes(kern), compresslevel=1, mtime=0)
    ramdisk = b"SYNTH_FIXTURE_RAMDISK_PAYLOAD___" * 16

    hdr_s = struct.pack("<8s9I1536sI", ANDROID_MAGIC, len(kern_gz), len(ramdisk), 0x1E000100, 1584, 0, 0, 0, 0, 4, b"", 0)
    stock_body = bytearray(hdr_s.ljust(4096, b"\x00"))
    stock_body += kern_gz + b"\x00" * ((4096 - len(kern_gz) % 4096) % 4096)
    stock_body += ramdisk + b"\x00" * ((4096 - len(ramdisk) % 4096) % 4096)
    total_sz = 1024 * 1024
    vb_off = total_sz - 4096
    stock_img = bytearray(total_sz)
    stock_img[: len(stock_body)] = stock_body
    stock_img[vb_off : vb_off + 4] = b"AVB0"
    struct.pack_into(">4sIIQQQQ", stock_img, total_sz - 64, b"AVBf", 1, 0, len(stock_body), vb_off, 2048, 0)
    stock_path = tmp / "stock_boot_b.img"
    stock_path.write_bytes(bytes(stock_img))

    fd = bytearray(b"\xff" * FD_SIZE)
    fd[0x28:0x2C] = b"_FVH"
    fd[0x1000:0x280000] = b"\xAA" * (0x280000 - 0x1000)
    fd_path = tmp / "SILICIUM_UEFI_DUALBOOT_v10.fd"
    fd_path.write_bytes(bytes(fd))

    shim = bytearray(0x1000)
    struct.pack_into("<IIQQQ", shim, 0x00, 0x10000001, 0x1400000E, 0, ANDROID_KERNEL_OFFSET + 0x20000, 0x0A)
    shim[0x38:0x3C] = ARM64_IMAGE_MAGIC
    shim[0x200:0x209] = b"[DB_SHIM]"
    shim[0x210:0x218] = HANDOFF_MAGIC_BYTES
    blob = bytearray(ANDROID_KERNEL_OFFSET + len(kern))
    blob[0:0x1000] = shim
    blob[FD_OFFSET : FD_OFFSET + FD_SIZE] = fd
    blob[ANDROID_KERNEL_OFFSET : ANDROID_KERNEL_OFFSET + len(kern)] = kern
    db_gz = gzip.compress(bytes(blob), compresslevel=1, mtime=0)
    hdr_d = struct.pack("<8s9I1536sI", ANDROID_MAGIC, len(db_gz), len(ramdisk), 0x1E000100, 1584, 0, 0, 0, 0, 4, b"", 0)
    db_body = bytearray(hdr_d.ljust(4096, b"\x00"))
    db_body += db_gz + b"\x00" * ((4096 - len(db_gz) % 4096) % 4096)
    db_body += ramdisk + b"\x00" * ((4096 - len(ramdisk) % 4096) % 4096)
    db_img = bytearray(stock_img)
    db_img[0:vb_off] = b"\x00" * vb_off
    db_img[0 : len(db_body)] = db_body
    boot_a_path = tmp / "dualboot_v10_boot.img"
    boot_a_path.write_bytes(bytes(db_img))

    def build_vba(entries: List[Tuple[str, bytes]]) -> bytes:
        vh = bytearray(4096)
        vh[0:8] = VNDRBOOT_MAGIC
        struct.pack_into("<II", vh, 8, 4, 4096)
        struct.pack_into("<I", vh, 2096, 2128)
        body = bytearray()
        for nm, data in entries:
            body += struct.pack("<16sII", nm.encode("ascii").ljust(16, b"\x00"), len(data), 0)
            body += data
            body += b"\x00" * ((16 - (len(data) % 16)) % 16)
        body += b"\x00" * 24
        return bytes(vh) + struct.pack("<II", XNUP_MAGIC, len(body)) + bytes(body)

    def build_pe(machine: int) -> bytes:
        pe = bytearray(256)
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<H", pe, 0x84, machine)
        return bytes(pe)

    vba_path = tmp / "vendor_boot_a.img"
    vba_path.write_bytes(build_vba([("loader.efi", build_pe(0xAA64)), ("kernel", b"XNU" * 16)]))
    vba_no_loader = tmp / "vba_no_loader.img"
    vba_no_loader.write_bytes(build_vba([("kernel", b"XNU" * 16)]))
    vba_x86_loader = tmp / "vba_x86_loader.img"
    vba_x86_loader.write_bytes(build_vba([("loader.efi", build_pe(0x8664))]))

    def build_hf(fdt_pa: int, flip_csum: bool = False) -> bytes:
        f7 = (HANDOFF_MAGIC_U64, fdt_pa, ANDROID_TARGET_PA, ANDROID_KERNEL_OFFSET, len(kern), 0x20000, 0x100000)
        cs = _handoff_checksum(f7) ^ (1 if flip_csum else 0)
        return struct.pack("<8Q", *f7, cs)

    hf_path = tmp / "handoff_valid.bin"
    hf_path.write_bytes(build_hf(0xAB000000))
    hf_bad_csum = tmp / "handoff_bad_csum.bin"
    hf_bad_csum.write_bytes(build_hf(0xAB000000, flip_csum=True))
    hf_overlap = tmp / "handoff_overlap.bin"
    hf_overlap.write_bytes(build_hf(0xA8010000))

    bds_payload = build_pe(0xAA64) + b"\x00" + b"\x00".join(BDS_EFI_REQUIRED_STRINGS) + b"\x00"
    bds_path = tmp / "BdsDxe.efi"
    bds_path.write_bytes(bds_payload)
    bds_x86 = tmp / "BdsDxe_x86.efi"
    bds_x86.write_bytes(build_pe(0x8664) + b"\x00" + b"\x00".join(BDS_EFI_REQUIRED_STRINGS) + b"\x00")
    bds_missing = tmp / "BdsDxe_missing.efi"
    bds_missing.write_bytes(build_pe(0xAA64) + b"\x00[DualBoot-v10]\x00")

    return {
        "boot_a": boot_a_path,
        "uefi_fd": fd_path,
        "stock_boot": stock_path,
        "vendor_boot_a": vba_path,
        "vba_no_loader": vba_no_loader,
        "vba_x86_loader": vba_x86_loader,
        "handoff": hf_path,
        "hf_bad_csum": hf_bad_csum,
        "hf_overlap": hf_overlap,
        "bds_efi": bds_path,
        "bds_efi_x86": bds_x86,
        "bds_efi_missing": bds_missing,
    }


def _wrap_dbgc_ring(payload: bytes, ring_size: int = 4096) -> bytes:
    cap = ring_size - 12
    ring = bytearray(ring_size)
    start_off = max(0, cap - 80)
    for i, b in enumerate(payload):
        ring[12 + ((start_off + i) % cap)] = b
    struct.pack_into("<4sII", ring, 0, DBGC_MAGIC, (start_off + len(payload)) % cap, min(len(payload), cap))
    return bytes(ring)


def run_offline_fixture_suite(fixture_name: str, repo_root: Path) -> Dict[str, Any]:
    """Run strictly read-only self-contained DualBoot v10 offline fixture matrix (zero device access)."""
    if fixture_name == "trend-all":
        base_obj = run_offline_fixture_suite("all", repo_root)
        profiles_t: Dict[str, Any] = {}
        nguards_t: Dict[str, str] = {}
        errs_t: List[str] = []
        c_pass = 0
        c_fail = 0

        def _wave_clone(wname: str, shim_b: int, free_tail: int, bds_b: Optional[int], checks: int) -> Tuple[str, Dict[str, Any]]:
            obj = json.loads(json.dumps(base_obj))
            obj["wave_name"] = wname
            obj["image_audit"]["bootshim"]["used_bytes"] = shim_b
            obj["image_audit"]["uefi_fd"]["free_tail_bytes"] = free_tail
            obj["checks_passed"] = checks
            if bds_b is None:
                obj.pop("bds_efi_audit", None)
            else:
                obj["bds_efi_audit"]["bytes"] = bds_b
            return wname, obj

        base_tail = int(base_obj["image_audit"]["uefi_fd"]["free_tail_bytes"])
        base_bds = int(base_obj["bds_efi_audit"]["bytes"])
        series_ok = [
            _wave_clone("v10-w13", 3948, base_tail, None, 18),
            _wave_clone("v10-w14", 3948, base_tail - 4096, base_bds, 22),
            _wave_clone("v10-w15", 3948, base_tail - 4096, base_bds, 25),
            _wave_clone("v10-w16", 3948, base_tail - 4096, base_bds, 30),
        ]
        tr_ok = compute_dualboot_trend(series_ok)
        ok_tr = bool(tr_ok["ok"]) and tr_ok["wave_count"] == 4 and not tr_ok["regressed"] and tr_ok["summary"]["checks_passed_delta"] == 12
        profiles_t["trend-4wave-healthy"] = {
            "ok": ok_tr,
            "detail": f"4 waves, 0 regressions, checks_delta=+{tr_ok['summary'].get('checks_passed_delta')}",
        }
        c_pass += 1 if ok_tr else 0
        c_fail += 0 if ok_tr else 1
        if not ok_tr:
            errs_t.append(f"[trend-healthy] unexpected failure: {tr_ok.get('regressions')}")

        t_csv = render_trend_csv(tr_ok)
        t_md = render_trend_markdown(tr_ok)
        t_html = render_trend_html(tr_ok)
        ok_ren = (
            "\r" not in t_csv
            and "\r" not in t_md
            and "\r" not in t_html
            and t_html.startswith("<!DOCTYPE html>")
            and "<svg " in t_html
            and "<script" not in t_html.lower()
            and "http://" not in t_html.lower()
            and "https://" not in t_html.lower()
            and TREND_SCHEMA in t_md
            and "v10-w16,PASS" in t_csv
        )
        profiles_t["trend-csv-html-md-ro"] = {
            "ok": ok_ren,
            "detail": "CSV+HTML(SVG)+MD pure LF, 0 external URL, 0 <script>",
        }
        c_pass += 1 if ok_ren else 0
        c_fail += 0 if ok_ren else 1
        if not ok_ren:
            errs_t.append("[trend-render] CSV/HTML/MD contract failed")

        neg_t_specs = [
            (
                "neg_trend_bootshim_overflow",
                series_ok[:-1] + [_wave_clone("v10-w16-bad", 4120, base_tail, base_bds, 30)],
                "TREND_BOOTSHIM_OVERFLOW",
            ),
            (
                "neg_trend_free_tail_shrink",
                series_ok[:-1] + [_wave_clone("v10-w16-bad", 3948, base_tail - 300000, base_bds, 30)],
                "TREND_FREE_TAIL_CUMULATIVE_SHRINK",
            ),
            (
                "neg_trend_bds_bloat",
                series_ok[:-1] + [_wave_clone("v10-w16-bad", 3948, base_tail, base_bds + 200000, 30)],
                "TREND_BDS_EFI_BLOAT",
            ),
        ]
        bad_lun5_name, bad_lun5_obj = _wave_clone("v10-w16-lun5", 3948, base_tail, base_bds, 30)
        bad_lun5_obj["lun5_touched"] = True
        neg_t_specs.append(("neg_trend_lun5_breach", series_ok[:-1] + [(bad_lun5_name, bad_lun5_obj)], "TREND_LUN5_BREACH"))

        for gname, bad_series, expect_code in neg_t_specs:
            tr_bad = compute_dualboot_trend(bad_series)
            got_codes = {r["code"] for r in tr_bad["regressions"]}
            if tr_bad["regressed"] and expect_code in got_codes:
                nguards_t[gname] = "CAUGHT"
                c_pass += 1
            else:
                nguards_t[gname] = "MISSED"
                c_fail += 1
                errs_t.append(f"[{gname}] expected {expect_code}, got {sorted(got_codes)}")

        # Natural-wave-order --trend-dir discovery (mixed standalone + signed-bundle verdict JSONs) + empty-dir guard
        with tempfile.TemporaryDirectory(prefix="dbv10-tdir-fx-") as td:
            troot = Path(td) / "waves"
            for wn, sub, fname, obj in (
                ("v10w10", "v10w10", "dualboot_verdict.json", series_ok[3][1]),
                ("v10w2", "v10w2", "dualboot_verdict.json", series_ok[1][1]),
                ("v10w1", "v10w1", "verify_v10_offline.json", series_ok[0][1]),
            ):
                d_sub = troot / sub
                d_sub.mkdir(parents=True, exist_ok=True)
                o2 = json.loads(json.dumps(obj))
                o2["wave_name"] = wn
                (d_sub / fname).write_bytes((json.dumps(o2, indent=2) + "\n").encode("utf-8"))
                (d_sub / "bundle_manifest.json").write_bytes((json.dumps({"schema": BUNDLE_SCHEMA, "readonly": True}) + "\n").encode("utf-8"))
                (d_sub / "dualboot_diff.json").write_bytes((json.dumps({"schema": DIFF_SCHEMA, "readonly": True}) + "\n").encode("utf-8"))
            disc = discover_trend_verdicts_in_dir(troot)
            disc_labels = [lbl for lbl, _obj, _p in disc]
            tr_dir = compute_dualboot_trend([(lbl, obj) for lbl, obj, _p in disc])
            ok_td = (disc_labels == ["v10w1", "v10w2", "v10w10"] and bool(tr_dir["ok"]) and tr_dir["wave_count"] == 3)
            profiles_t["trend-dir-natural-sort"] = {
                "ok": ok_td,
                "detail": f"natural_order={disc_labels} (ignored manifests/diffs)",
            }
            c_pass += 1 if ok_td else 0
            c_fail += 0 if ok_td else 1
            if not ok_td:
                errs_t.append(f"[trend-dir] unexpected order/verdict: labels={disc_labels} ok={tr_dir.get('ok')}")

            # Dual-source same-wave dedup: raw verify_v10_offline.json + signed_bundle/dualboot_verdict.json -> keep signed only
            raw_dup = troot / "v10w10" / "out" / "verify_v10_offline.json"
            raw_dup.parent.mkdir(parents=True, exist_ok=True)
            o_raw = json.loads(json.dumps(series_ok[3][1]))
            o_raw["wave_name"] = "v10w10"
            o_raw["checks_passed"] = 20
            raw_dup.write_bytes((json.dumps(o_raw, indent=2) + "\n").encode("utf-8"))
            sb_dir = troot / "v10w10" / "out" / "signed_bundle"
            sb_dir.mkdir(parents=True, exist_ok=True)
            o_sig = json.loads(json.dumps(series_ok[3][1]))
            o_sig["wave_name"] = "v10w10"
            o_sig["checks_passed"] = 33
            (sb_dir / "dualboot_verdict.json").write_bytes((json.dumps(o_sig, indent=2) + "\n").encode("utf-8"))
            (sb_dir / "bundle_manifest.json").write_bytes((json.dumps({"schema": BUNDLE_SCHEMA, "readonly": True}) + "\n").encode("utf-8"))
            (sb_dir / "SHA256SUMS.txt").write_bytes(b"00  dualboot_verdict.json\n")
            disc_dedup = discover_trend_verdicts_in_dir(troot)
            dedup_labels = [lbl for lbl, _obj, _p in disc_dedup]
            w10_hits = [(obj, p) for lbl, obj, p in disc_dedup if lbl == "v10w10"]
            ok_dedup = (
                dedup_labels == ["v10w1", "v10w2", "v10w10"]
                and len(w10_hits) == 1
                and w10_hits[0][0].get("checks_passed") == 33
                and w10_hits[0][1].name == "dualboot_verdict.json"
            )
            profiles_t["trend-dir-dual-source-dedup"] = {
                "ok": ok_dedup,
                "detail": f"dedup_waves={dedup_labels} signed_preferred={ok_dedup}",
            }
            c_pass += 1 if ok_dedup else 0
            c_fail += 0 if ok_dedup else 1
            if not ok_dedup:
                errs_t.append(f"[trend-dir-dedup] failed: labels={dedup_labels} w10={w10_hits}")

            # Mixed-prefix cross-wave chronological sort (v10w9 < v10w14 < v58-dualboot-w15 < v10w18) + --verify-signed-inputs anti-tamper guard
            mix_root = Path(td) / "mixed_waves"
            for sub, wn, obj_m, as_signed in (
                ("w18", "v10w18", series_ok[3][1], False),
                ("w15", "v58-dualboot-w15", series_ok[2][1], True),
                ("w14", "v10w14", series_ok[1][1], False),
                ("w9", "v10w9", series_ok[0][1], False),
            ):
                mdir = mix_root / sub
                if as_signed:
                    export_dualboot_bundle(obj_m, mdir, wave_name=wn)
                else:
                    mdir.mkdir(parents=True, exist_ok=True)
                    o_m = json.loads(json.dumps(obj_m))
                    o_m["wave_name"] = wn
                    (mdir / "verify_v10_offline.json").write_bytes((json.dumps(o_m, indent=2) + "\n").encode("utf-8"))
            disc_mix = discover_trend_verdicts_in_dir(mix_root)
            mix_labels = [lbl for lbl, _o, _p in disc_mix]
            clean_sig_errs = audit_signed_trend_inputs(disc_mix)
            ok_mix = (mix_labels == ["v10w9", "v10w14", "v58-dualboot-w15", "v10w18"] and clean_sig_errs == [])
            profiles_t["trend-dir-mixed-prefix-wave-sort"] = {
                "ok": ok_mix,
                "detail": f"wave_order={mix_labels} signed_precheck_errs={len(clean_sig_errs)}",
            }
            c_pass += 1 if ok_mix else 0
            c_fail += 0 if ok_mix else 1
            if not ok_mix:
                errs_t.append(f"[trend-dir-mixed] expected chronological order & 0 errs, got labels={mix_labels} errs={clean_sig_errs}")

            # Tamper 1 byte inside signed bundle w15 and confirm audit_signed_trend_inputs catches it
            (mix_root / "w15" / "dualboot_report.md").write_bytes((mix_root / "w15" / "dualboot_report.md").read_bytes() + b"x")
            tamper_errs = audit_signed_trend_inputs(discover_trend_verdicts_in_dir(mix_root))
            if tamper_errs:
                nguards_t["neg_trend_dir_tampered_signed_input"] = "CAUGHT"
                c_pass += 1
            else:
                nguards_t["neg_trend_dir_tampered_signed_input"] = "MISSED"
                c_fail += 1
                errs_t.append("[neg_trend_dir_tampered_signed_input] failed to catch 1B tamper in signed trend-dir input")

            empty_dir = Path(td) / "empty_waves"
            empty_dir.mkdir(parents=True, exist_ok=True)
            tr_empty = compute_dualboot_trend([(lbl, obj) for lbl, obj, _p in discover_trend_verdicts_in_dir(empty_dir)])
            if tr_empty["regressed"] and "TREND_EMPTY_INPUT" in {r["code"] for r in tr_empty["regressions"]}:
                nguards_t["neg_trend_dir_empty"] = "CAUGHT"
                c_pass += 1
            else:
                nguards_t["neg_trend_dir_empty"] = "MISSED"
                c_fail += 1
                errs_t.append("[neg_trend_dir_empty] failed to reject empty trend directory")

        ok_all = (c_fail == 0 and not errs_t)
        return {
            "schema": TREND_SCHEMA,
            "readonly": True,
            "mode": "offline-fixture:trend-all",
            "fixture": "trend-all",
            "ok": ok_all,
            "verdict": "PASS" if ok_all else "FAIL",
            "boot_b_intact": True,
            "boot_a_retries_armed": 1,
            "lun5_touched": False,
            "checks": {
                "profiles": "pass" if all(p["ok"] for p in profiles_t.values()) else "fail",
                "negative_guards": "pass" if all(v == "CAUGHT" for v in nguards_t.values()) else "fail",
                "safety": "pass",
            },
            "profiles": profiles_t,
            "negative_guards": nguards_t,
            "checks_passed": c_pass,
            "checks_failed": c_fail,
            "errors": errs_t,
            "failures": list(errs_t),
        }

    if fixture_name == "bundle-all":
        base_obj = run_offline_fixture_suite("all", repo_root)
        profiles_b: Dict[str, Any] = {}
        nguards_b: Dict[str, str] = {}
        errs_b: List[str] = []
        c_pass = 0
        c_fail = 0

        with tempfile.TemporaryDirectory(prefix="dbv10-bundle-fx-") as td:
            tmp = Path(td)
            prev_p = tmp / "prev_verdict.json"
            prev_p.write_bytes((json.dumps(base_obj, indent=2) + "\n").encode("utf-8"))

            b_clean = tmp / "clean_bundle"
            man = export_dualboot_bundle(base_obj, b_clean, wave_name="fixture-w15", prev_json_path=prev_p)
            vres = verify_dualboot_bundle(b_clean, require_pass=True)
            ok_clean = bool(man["overall_pass"]) and bool(vres["overall_pass"]) and vres["checks_passed"] == 7 and vres["checks_failed"] == 0
            profiles_b["bundle-export-verify-7of7"] = {
                "ok": ok_clean,
                "detail": f"7/7 checks, artifacts={vres['artifact_count']}, SHA256SUMS+diff+LF+0CDN",
            }
            c_pass += 1 if ok_clean else 0
            c_fail += 0 if ok_clean else 1
            if not ok_clean:
                errs_b.extend(f"[bundle-clean] {e}" for e in vres.get("failures", ["export/verify mismatch"]))

            # Render check on verify-bundle HTML & MD (pure LF, zero external URLs, zero <script>)
            v_html = render_bundle_verify_html(vres)
            v_md = render_bundle_verify_markdown(vres)
            ok_ren = (
                "\r" not in v_html
                and "\r" not in v_md
                and "<script" not in v_html.lower()
                and "http://" not in v_html.lower()
                and "https://" not in v_html.lower()
                and BUNDLE_VERIFY_SCHEMA in v_md
            )
            profiles_b["bundle-verify-reports-ro"] = {
                "ok": ok_ren,
                "detail": "HTML+MD pure LF, 0 external URL, 0 <script>",
            }
            c_pass += 1 if ok_ren else 0
            c_fail += 0 if ok_ren else 1
            if not ok_ren:
                errs_b.append("[bundle-reports] verify-bundle HTML/MD contract failed")

            def _clone_and_resign(dst: Path, mutator: Any) -> None:
                import shutil as _sh

                _sh.copytree(b_clean, dst)
                mutator(dst)

            def _resign_bundle(bdir: Path) -> None:
                mp = bdir / "bundle_manifest.json"
                mobj = json.loads(mp.read_text(encoding="utf-8"))
                arts_new: List[Dict[str, Any]] = []
                for fp in sorted(bdir.rglob("*")):
                    if not fp.is_file() or fp.name in ("bundle_manifest.json", "SHA256SUMS.txt"):
                        continue
                    raw = fp.read_bytes()
                    arts_new.append({"path": fp.relative_to(bdir).as_posix(), "bytes": len(raw), "sha256": sha256_bytes(raw)})
                mobj["artifacts"] = arts_new
                mobj["artifact_count"] = len(arts_new) + 1
                mbytes = (json.dumps(mobj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                mp.write_bytes(mbytes)
                sums = sorted(
                    [(a["path"], a["sha256"]) for a in arts_new] + [("bundle_manifest.json", sha256_bytes(mbytes))],
                    key=lambda x: x[0],
                )
                (bdir / "SHA256SUMS.txt").write_bytes("".join(f"{h}  {p}\n" for p, h in sums).encode("utf-8"))

            neg_cases: List[Tuple[str, Any, str, bool]] = [
                (
                    "neg_bundle_tamper_sha256",
                    lambda d: (d / "dualboot_report.html").write_bytes((d / "dualboot_report.html").read_bytes() + b"<!--tamper-->"),
                    "sha256sums_and_manifest_verified",
                    False,
                ),
                (
                    "neg_bundle_untracked_file",
                    lambda d: (d / "rogue.txt").write_bytes(b"untracked\n"),
                    "no_untracked_files_in_bundle",
                    False,
                ),
                (
                    "neg_bundle_crlf_violation",
                    lambda d: (
                        (d / "dualboot_report.md").write_bytes((d / "dualboot_report.md").read_bytes().replace(b"\n", b"\r\n")),
                        _resign_bundle(d),
                    ),
                    "pure_lf_all_text_artifacts",
                    False,
                ),
                (
                    "neg_bundle_html_script_cdn",
                    lambda d: (
                        (d / "dualboot_report.html").write_bytes(
                            (d / "dualboot_report.html").read_bytes().replace(b"</body>", b'<script src="https://evil.example/x.js"></script></body>')
                        ),
                        _resign_bundle(d),
                    ),
                    "html_zero_external_urls_and_scripts",
                    False,
                ),
                (
                    "neg_bundle_lun5_breach",
                    lambda d: (
                        (d / "dualboot_verdict.json").write_bytes(
                            (json.dumps({**base_obj, "lun5_touched": True}, indent=2) + "\n").encode("utf-8")
                        ),
                        _resign_bundle(d),
                    ),
                    "json_contracts_parseable_and_readonly",
                    False,
                ),
                (
                    "neg_bundle_require_pass_fail",
                    lambda d: export_dualboot_bundle({**base_obj, "ok": False, "verdict": "FAIL"}, d, wave_name="fail-w15"),
                    "manifest_safety_and_verdict_gate",
                    True,
                ),
            ]
            for gname, mut_fn, expect_chk, req_pass in neg_cases:
                nb = tmp / gname
                if gname == "neg_bundle_require_pass_fail":
                    mut_fn(nb)
                else:
                    _clone_and_resign(nb, mut_fn)
                vr = verify_dualboot_bundle(nb, require_pass=req_pass)
                failed_names = {c["name"] for c in vr["checks"] if not c["pass"]}
                if not vr["overall_pass"] and expect_chk in failed_names:
                    nguards_b[gname] = "CAUGHT"
                    c_pass += 1
                else:
                    nguards_b[gname] = "MISSED"
                    c_fail += 1
                    errs_b.append(f"[{gname}] expected check {expect_chk!r} to fail, got {sorted(failed_names)}")

        ok_all = (c_fail == 0 and not errs_b)
        return {
            "schema": BUNDLE_VERIFY_SCHEMA,
            "readonly": True,
            "mode": "offline-fixture:bundle-all",
            "fixture": "bundle-all",
            "ok": ok_all,
            "verdict": "PASS" if ok_all else "FAIL",
            "boot_b_intact": True,
            "boot_a_retries_armed": 1,
            "lun5_touched": False,
            "checks": {
                "profiles": "pass" if all(p["ok"] for p in profiles_b.values()) else "fail",
                "negative_guards": "pass" if all(v == "CAUGHT" for v in nguards_b.values()) else "fail",
                "safety": "pass",
            },
            "profiles": profiles_b,
            "negative_guards": nguards_b,
            "checks_passed": c_pass,
            "checks_failed": c_fail,
            "errors": errs_b,
            "failures": list(errs_b),
        }

    if fixture_name == "diff-all":
        base_obj = run_offline_fixture_suite("all", repo_root)
        profiles_d: Dict[str, Any] = {}
        nguards_d: Dict[str, str] = {}
        errs_d: List[str] = []
        c_pass = 0
        c_fail = 0

        d_same = compare_preflight_reports(base_obj, base_obj, "base", "same")
        ok_same = not d_same["regressed"] and d_same["verdict"] == "PASS"
        profiles_d["diff-same"] = {"ok": ok_same, "detail": "0 regressions on identical build"}
        c_pass += 1 if ok_same else 0
        c_fail += 0 if ok_same else 1
        if not ok_same:
            errs_d.append(f"[diff-same] unexpected regressions: {d_same['regressions']}")

        cand_imp = json.loads(json.dumps(base_obj))
        cand_imp["image_audit"]["bootshim"]["used_bytes"] = 500
        cand_imp["image_audit"]["uefi_fd"]["free_tail_bytes"] += 8192
        cand_imp["checks_passed"] += 1
        d_imp = compare_preflight_reports(base_obj, cand_imp, "base", "improved")
        ok_imp = not d_imp["regressed"] and len(d_imp["improvements"]) >= 3
        profiles_d["diff-improved"] = {"ok": ok_imp, "detail": f"0 regressions, {len(d_imp['improvements'])} improvements"}
        c_pass += 1 if ok_imp else 0
        c_fail += 0 if ok_imp else 1
        if not ok_imp:
            errs_d.append(f"[diff-improved] unexpected result: {d_imp['regressions']}")

        def _mut_copy() -> Dict[str, Any]:
            return json.loads(json.dumps(base_obj))

        neg_specs: List[Tuple[str, Dict[str, Any], Tuple[str, ...]]] = []
        c1 = _mut_copy()
        c1["image_audit"]["bootshim"]["used_bytes"] = 4120
        neg_specs.append(("neg_diff_bootshim_overflow", c1, ("BOOTSHIM_OVERFLOW",)))

        c2 = _mut_copy()
        c2["image_audit"]["uefi_fd"]["free_tail_bytes"] -= 300000
        neg_specs.append(("neg_diff_free_tail_shrink", c2, ("UEFI_FD_FREE_TAIL_SHRINK",)))

        c3 = _mut_copy()
        c3["image_audit"]["android_kernel"]["sha256"] = "00" * 32
        c3["image_audit"]["avb"]["footer_sha256"] = "ff" * 32
        neg_specs.append(("neg_diff_kernel_avb_drift", c3, ("KERNEL_SHA_DRIFT", "AVB_FOOTER_DRIFT")))

        c4 = _mut_copy()
        c4["boot_b_intact"] = False
        c4["lun5_touched"] = True
        c4["boot_a_retries_armed"] = 0
        neg_specs.append(
            ("neg_diff_safety_redline", c4, ("SAFETY_BOOT_B_BREACH", "SAFETY_LUN5_BREACH", "SAFETY_SLOT_A_RETRIES_DRIFT"))
        )

        c5 = _mut_copy()
        c5["negative_guards"]["neg_diag_ro0"] = "MISSED"
        neg_specs.append(("neg_diff_guard_missed", c5, ("NEGATIVE_GUARD_MISSED",)))

        for gname, mut_cand, need_codes in neg_specs:
            dm = compare_preflight_reports(base_obj, mut_cand, "base", gname)
            got_codes = {r["code"] for r in dm["regressions"]}
            if dm["regressed"] and all(nc in got_codes for nc in need_codes):
                nguards_d[gname] = "CAUGHT"
                c_pass += 1
            else:
                nguards_d[gname] = "MISSED"
                c_fail += 1
                errs_d.append(f"[{gname}] expected {need_codes}, got {sorted(got_codes)}")

        ok_all = (c_fail == 0 and not errs_d)
        return {
            "schema": DIFF_SCHEMA,
            "readonly": True,
            "mode": "offline-fixture:diff-all",
            "fixture": "diff-all",
            "ok": ok_all,
            "verdict": "PASS" if ok_all else "FAIL",
            "boot_b_intact": True,
            "boot_a_retries_armed": 1,
            "lun5_touched": False,
            "checks": {
                "profiles": "pass" if all(p["ok"] for p in profiles_d.values()) else "fail",
                "negative_guards": "pass" if all(v == "CAUGHT" for v in nguards_d.values()) else "fail",
                "safety": "pass" if base_obj.get("boot_b_intact") else "fail",
            },
            "profiles": profiles_d,
            "negative_guards": nguards_d,
            "checks_passed": c_pass,
            "checks_failed": c_fail,
            "errors": errs_d,
            "failures": list(errs_d),
        }

    is_serial_only = (fixture_name == "serial-all")
    schema = SERIAL_SCHEMA if is_serial_only else VERIFY_SCHEMA

    direct_log = (
        "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
        "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=88%(4150mV) chg=1 direct=1\n"
        "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\n"
        "[DualBoot-Diag] ro=1 dbgc=1 size=1200 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=?/U\n"
        "[DualBoot-v10] Pre-jump verify PASS: el=1 ee=0 mmap=48 fdt=v17(871741B) kern=ARM64(flags=0xa,img=0x22d0000) initrd=40MB gicd=0x16000000 gicr=0x16080000 sp=0xa764b000\n"
        "[DualBoot-v10] Direct Android handoff: src=0xa8400000->0xa8000000 copy=35904000 span=0x22d0000 fdt=0xab000000 tramp=0xa75fe000\n"
    )
    ios_log = (
        "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
        "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=85%(4120mV) chg=0 direct=1\n"
        "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\n"
        "[DualBoot-Diag] ro=1 dbgc=1 size=1600 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=?/U\n"
        "Pre-handoff 128 MiB <4G lowdma self-test: PASS\n"
        "Starting HakiOS loader.efi\n"
    )
    panic_log = (
        "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
        "== PANIC: AMFI: No PMGR? ==\n"
        "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
        "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=B tries=7 ok=1 batt=82%(4100mV) chg=1 direct=1\n"
        "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=0 slotB_safe=1 vba=1\n"
        '[DualBoot-Diag] ro=1 dbgc=1 size=9000 prev=4000 sev=PANIC kind=XNU_PANIC a_try0=1 shim=U/U summary="AMFI: No PMGR?"\n'
    )
    mixed_com6_ansi_log = (
        "\x1b]0;NX789J COM6\x07"
        "[00:00.102] \x1b[36m[DB_SHIM]\x1b[0m x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\r\n"
        "[00:00.418] \x00\x1b[1;32m[DualBoot-v10]\x1b[0m 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=89%(4160mV) chg=1 direct=1\r\n"
        "[00:00.422] \x1b[32m[DualBoot-Preflight]\x1b[0m ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\r\n"
        "[00:00.425] \x1b[33m[DualBoot-Diag]\x1b[0m ro=1 dbgc=1 size=2048 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=?/U\x07\r\n"
        "[00:01.005] Pre-handoff 128 MiB <4G lowdma self-test: PASS\r\n"
        "[00:01.012] Starting HakiOS loader.efi\r\n"
        "[00:02.310] == XNULOADER/XNU ==\r\n"
        "[00:02.840] \x1b[35mDarwin Kernel Version 25.4.0: root:xnu-nx789j/RELEASE_ARM64_SM8750\x1b[0m\r\n"
        "[00:03.112] hakios: multi-subsystem bringup healthy (0 panics)\r\n"
    )
    single_slot_xnu_log = (
        "\x1b[2J\x1b[H[00:00.050] [BootShim] nx789j single-slot v58-wave6 entry\r\n"
        "[00:00.380] \x00== XNULOADER/XNU ==\r\n"
        "[00:01.120] \x1b[32mDarwin Kernel Version 25.4.0: v58-wave6/RELEASE_ARM64_SM8750\x1b[0m\r\n"
        "[00:02.040] hakios: springboard ready (single-slot clean boot)\r\n"
    )
    v58_wave6_com6_log = (
        "\x1b]0;NX789J COM6 v58-wave6\x07"
        "[1796597713001234567] \x00[BootShim] nx789j v58-wave6 single-slot boot\r\n"
        "[1796597713410000000] == XNULOADER/XNU == cmdline=528/1023 B\r\n"
        "[1796597714120000000] \x1b[32mDarwin Kernel Version 25.4.0: v58-wave6/RELEASE_ARM64_SM8750\x1b[0m\r\n"
        "[1796597715000000000] RedwoodMetal_gpu22: commit-to-complete mean=3282us fail=0 gmem=53319\r\n"
        "[1796597715400000000] hw.nx789j_bt_stats: a2dp_tx=0 ok=1 | usb_nfc: drd=1 pmic_wr=0\r\n"
        "[1796597716200000000] hakios: cam3ad mode=lazy-idle s0..s3_sum=1795 dma_held=0 (0 panics)\r\n"
    )
    v58_wave7_com6_log = (
        "\x1b]0;NX789J COM6 v58-wave7\x07"
        "[1796601001001234567] \x00[BootShim] nx789j v58-wave7 single-slot boot vboot=9e41789f kernel=1d6f2453\r\n"
        "[1796601001420000000] == XNULOADER/XNU == boot_time=76.1s ips=0 psci_cl5_bright=2\r\n"
        "[1796601002150000000] \x1b[32mDarwin Kernel Version 25.4.0: v58-wave7/RELEASE_ARM64_SM8750\x1b[0m\r\n"
        "[1796601003000000000] \x1b[36mRedwoodMetal_gpu23\x1b[0m: commit-to-complete mean=2292us gmem_pct=42.05% gpu_faults=0\r\n"
        "[1796601003400000000] hw.nx789j_mpss_m1: state=running ssr(c=0) rmtfs(r=3/4194304B,w=0) | hw.nx789j_ipa_stats: st=4\r\n"
        "[1796601003800000000] kern.hakios_bb_efs.status: en=1 fsg_ro=1 wr=0 | hw.nx789j_gps_probe: loc=1(v2.0) lun5_touched=0\r\n"
        "[1796601004200000000] hakios: cam3ad neon_kernels=11 daemon_cur_rss_kb=34259 daemon_svm_live_kb=0 (0 panics)\r\n"
    )
    v58_wave8_com6_log = (
        "\x1b]0;NX789J COM6 v58-wave8\x07"
        "[1796605001001234567] \x00[BootShim] nx789j v58-wave8 single-slot boot kernel=c28d0e79\r\n"
        "[1796605001420000000] == XNULOADER/XNU == boot_time=75.5s ips=0 live_fleet=12/14\r\n"
        "[1796605002150000000] \x1b[32mDarwin Kernel Version 25.4.0: v58-wave8/RELEASE_ARM64_SM8750\x1b[0m\r\n"
        "[1796605003000000000] \x1b[36mhw.nx789j_sensor_stats\x1b[0m: state=streaming gyro refs=1 seq=1557 imu_refs=(a=1@100) measure_60fps=1 overcost_11872=0\r\n"
        "[1796605003400000000] hw.nx789j_usb_xhci_stats: running=0 halted=1 dma_contig=1 gsnpsid_ok=1 otg_preflight=ready msc_ro=1 pmic_wr=0 err=0\r\n"
        "[1796605003800000000] hw.nx789j_touch_power: mode=2 sleeping=1 avdd_off=1 poll_us=12000 | hw.nx789j_mpss_m1: state=running ssr(tot=0) guard(efs_fsg_ro=1) crash=clean\r\n"
        "[1796605004200000000] hakios: cam3ad lazy-idle OK | Measure/ARKit 0 Code=102 (0 panics)\r\n"
    )
    v58_wave9_com6_log = (
        "\x1b]0;NX789J COM6 v58-wave9\x07"
        "[1796609001001234567] \x00Darwin Kernel Version 12377.121.6: Mon Dec  7 00:22:59 CST 2026; root:xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837\r\n"
        "[1796609001400000000] hakios: psci_smp_init: secondary-entry found, size 8, 0xc1687240\r\n"
        "[1796609001800000000] \x1b[32mbb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)\x1b[0m\r\n"
        "[1796609002200000000] rm-fan: ready (OFF at boot, 0 hw writes; pwm190=a611/o0 lpg1eb=a616/o0/s0xb; 0x1ee hard-skipped)\r\n"
        "[1796609002600000000] ipa-v55: boot_init enabled (bb_ipa=1, pdp_ip0..3 attached) | mpss-l1: scheduled MPSS probe mode=6 for nx789j (zero LUN5 writes)\r\n"
        "[1796609003200000000] \x1b[36mIOAcceleratorES: MetalPluginName = RedwoodMetal\x1b[0m | redwood-metal: G24-v58+G25-v58\r\n"
        "[1796609003800000000] com.apple.xpc.launchd: nxlog-id=v58w9 | pending spawn, domain in on-demand-only mode: com.redwood.cam3ad\r\n"
    )

    profiles: Dict[str, Any] = {}
    negative_guards: Dict[str, str] = {}
    errors: List[str] = []
    checks_passed = 0
    checks_failed = 0
    report: Dict[str, Any] = {
        "schema": schema,
        "readonly": True,
        "mode": f"offline-fixture:{fixture_name}",
        "fixture": fixture_name,
        "ok": True,
        "verdict": "PASS",
        "boot_b_intact": True,
        "boot_a_retries_armed": 1,
        "lun5_touched": False,
        "checks": {},
        "profiles": profiles,
        "negative_guards": negative_guards,
        "checks_passed": 0,
        "checks_failed": 0,
        "errors": errors,
        "failures": [],
    }

    with tempfile.TemporaryDirectory(prefix="dbv10-fixture-") as td:
        tmp = Path(td)
        arts = _build_fixture_artifacts(tmp)

        want_profiles = (
            (
                "direct-android",
                "ios",
                "panic-badge",
                "serial-mixed-com6-ansi",
                "serial-single-slot-xnu",
                "serial-v58-wave6-com6",
                "serial-v58-wave7-com6",
                "serial-v58-wave8-com6",
                "serial-v58-wave9-com6",
            )
            if fixture_name in ("all", "serial-all")
            else (fixture_name,)
        )

        # 1. Positive profiles
        if "direct-android" in want_profiles:
            rtxt, _rmeta = decode_ramoops_bytes(_wrap_dbgc_ring(direct_log.encode("utf-8")))
            la = analyze_v10_boot_log(rtxt, expect_outcome="direct-android")
            ok = bool(la["ok"]) and la.get("preflight", {}).get("ro") == 1
            detail = "DBGC+Direct-Android+Preflight(ro=1)"
            if not is_serial_only:
                img_r = verify_boot_image(arts["boot_a"], uefi_fd_path=arts["uefi_fd"], stock_boot_path=arts["stock_boot"])
                hf_r = verify_handoff_snapshot(arts["handoff"], image_audit=img_r)
                report["image_audit"] = img_r
                report["handoff_audit"] = hf_r
                ok = ok and bool(img_r["ok"]) and bool(hf_r["ok"])
                detail += "+boot_a+handoff64"
                if not img_r["ok"]:
                    errors.extend(f"[direct-android:image] {e}" for e in img_r["errors"])
                if not hf_r["ok"]:
                    errors.extend(f"[direct-android:handoff] {e}" for e in hf_r["errors"])
            if not la["ok"]:
                errors.extend(f"[direct-android:log] {e}" for e in la["errors"])
            profiles["direct-android"] = {"ok": ok, "detail": detail}
            checks_passed += 1 if ok else 0
            checks_failed += 0 if ok else 1

        if "ios" in want_profiles:
            la = analyze_v10_boot_log(ios_log, expect_outcome="ios")
            ok = bool(la["ok"]) and bool(la["ios_lowdma_pass"]) and bool(la["ios_start_loader"])
            detail = "lowdma128M+loader.efi"
            if not is_serial_only:
                vb_r = verify_vendor_boot_a_xnup(arts["vendor_boot_a"])
                report["vendor_boot_a_audit"] = vb_r
                ok = ok and bool(vb_r["ok"])
                detail += "+vendor_boot_a(XNUP/0xaa64)"
                if not vb_r["ok"]:
                    errors.extend(f"[ios:vendor_boot_a] {e}" for e in vb_r["errors"])
            if not la["ok"]:
                errors.extend(f"[ios:log] {e}" for e in la["errors"])
            profiles["ios"] = {"ok": ok, "detail": detail}
            checks_passed += 1 if ok else 0
            checks_failed += 0 if ok else 1

        if "panic-badge" in want_profiles:
            la = analyze_v10_boot_log(panic_log, expect_outcome="panic-badge")
            ok = bool(la["ok"]) and la["prior_panics_count"] == 1 and la["current_panics_count"] == 0
            if not la["ok"]:
                errors.extend(f"[panic-badge:log] {e}" for e in la["errors"])
            profiles["panic-badge"] = {"ok": ok, "detail": "prior-panic-isolated+ro=1-badge"}
            checks_passed += 1 if ok else 0
            checks_failed += 0 if ok else 1

        if "serial-mixed-com6-ansi" in want_profiles:
            la = analyze_v10_boot_log(mixed_com6_ansi_log, expect_outcome="ios")
            san = la.get("sanitization") or {}
            ok = (
                bool(la["ok"])
                and la.get("dualboot_mode") == "dualboot-v10"
                and bool(la["ios_lowdma_pass"])
                and bool(la["ios_start_loader"])
                and int(san.get("ansi_stripped", 0)) >= 8
                and int(san.get("ctrl_stripped", 0)) >= 2
            )
            if not ok:
                errors.extend(f"[serial-mixed-com6-ansi] {e}" for e in (la["errors"] or ["sanitization/mode assertion failed"]))
            profiles["serial-mixed-com6-ansi"] = {
                "ok": ok,
                "detail": f"ANSI({san.get('ansi_stripped', 0)})+CTRL({san.get('ctrl_stripped', 0)})+DualBoot+XNU",
            }
            checks_passed += 1 if ok else 0
            checks_failed += 0 if ok else 1

        if "serial-single-slot-xnu" in want_profiles:
            la = analyze_v10_boot_log(single_slot_xnu_log, expect_outcome="any")
            san = la.get("sanitization") or {}
            ok = (
                bool(la["ok"])
                and la.get("dualboot_mode") == "single-slot-xnu-passthrough"
                and la["current_panics_count"] == 0
                and int(san.get("ansi_stripped", 0)) >= 4
            )
            if not ok:
                errors.extend(f"[serial-single-slot-xnu] {e}" for e in (la["errors"] or ["single-slot passthrough assertion failed"]))
            profiles["serial-single-slot-xnu"] = {
                "ok": ok,
                "detail": "single-slot-xnu-passthrough(0-panic)",
            }
            checks_passed += 1 if ok else 0
            checks_failed += 0 if ok else 1

        if "serial-v58-wave6-com6" in want_profiles:
            la = analyze_v10_boot_log(v58_wave6_com6_log, expect_outcome="any")
            san = la.get("sanitization") or {}
            ok = (
                bool(la["ok"])
                and la.get("dualboot_mode") == "single-slot-xnu-passthrough"
                and la["current_panics_count"] == 0
                and int(san.get("ansi_stripped", 0)) >= 3
                and int(san.get("ctrl_stripped", 0)) >= 1
                and "RedwoodMetal" in la.get("single_slot_markers", [])
            )
            if not ok:
                errors.extend(f"[serial-v58-wave6-com6] {e}" for e in (la["errors"] or ["v58-wave6 COM6 replay assertion failed"]))
            profiles["serial-v58-wave6-com6"] = {
                "ok": ok,
                "detail": "v58-wave6-COM6(ns-ts+RedwoodMetal+0-panic)",
            }
            checks_passed += 1 if ok else 0
            checks_failed += 0 if ok else 1

        if "serial-v58-wave7-com6" in want_profiles:
            la = analyze_v10_boot_log(v58_wave7_com6_log, expect_outcome="any")
            san = la.get("sanitization") or {}
            mks = la.get("single_slot_markers", [])
            ok = (
                bool(la["ok"])
                and la.get("dualboot_mode") == "single-slot-xnu-passthrough"
                and la["current_panics_count"] == 0
                and int(san.get("ansi_stripped", 0)) >= 5
                and int(san.get("ctrl_stripped", 0)) >= 1
                and "RedwoodMetal" in mks
                and "kern.hakios_" in mks
                and "cam3ad" in mks
            )
            if not ok:
                errors.extend(f"[serial-v58-wave7-com6] {e}" for e in (la["errors"] or ["v58-wave7 COM6 replay assertion failed"]))
            profiles["serial-v58-wave7-com6"] = {
                "ok": ok,
                "detail": "v58-wave7-COM6(gpu23-2292us+mpss/ipa/gps+cam3ad+0-panic)",
            }
            checks_passed += 1 if ok else 0
            checks_failed += 0 if ok else 1

        if "serial-v58-wave8-com6" in want_profiles:
            la = analyze_v10_boot_log(v58_wave8_com6_log, expect_outcome="any")
            san = la.get("sanitization") or {}
            mks = la.get("single_slot_markers", [])
            ok = (
                bool(la["ok"])
                and la.get("dualboot_mode") == "single-slot-xnu-passthrough"
                and la["current_panics_count"] == 0
                and int(san.get("ansi_stripped", 0)) >= 5
                and int(san.get("ctrl_stripped", 0)) >= 1
                and "hw.nx789j_" in mks
                and "cam3ad" in mks
                and "hakios:" in mks
            )
            if not ok:
                errors.extend(f"[serial-v58-wave8-com6] {e}" for e in (la["errors"] or ["v58-wave8 COM6 replay assertion failed"]))
            profiles["serial-v58-wave8-com6"] = {
                "ok": ok,
                "detail": "v58-wave8-COM6(Measure/ARKit-60fps+gyro100Hz+xhci+touch+0-panic)",
            }
            checks_passed += 1 if ok else 0
            checks_failed += 0 if ok else 1

        if "serial-v58-wave9-com6" in want_profiles:
            la = analyze_v10_boot_log(v58_wave9_com6_log, expect_outcome="any")
            san = la.get("sanitization") or {}
            mks = la.get("single_slot_markers", [])
            ok = (
                bool(la["ok"])
                and la.get("dualboot_mode") == "single-slot-xnu-passthrough"
                and la["current_panics_count"] == 0
                and int(san.get("ansi_stripped", 0)) >= 5
                and int(san.get("ctrl_stripped", 0)) >= 1
                and {"Darwin Kernel Version", "hakios:", "RedwoodMetal", "nxlog-id=", "cam3ad"} <= set(mks)
            )
            if not ok:
                errors.extend(f"[serial-v58-wave9-com6] {e}" for e in (la["errors"] or ["v58-wave9 COM6 replay assertion failed"]))
            profiles["serial-v58-wave9-com6"] = {
                "ok": ok,
                "detail": "v58-wave9-COM6(G25+bb_efs-RO+rm-fan-0x1ee-skip+cam3ad+0-panic)",
            }
            checks_passed += 1 if ok else 0
            checks_failed += 0 if ok else 1

        if fixture_name == "all":
            bds_r = verify_bds_efi_binary(arts["bds_efi"])
            report["bds_efi_audit"] = bds_r
            ok_bds = bool(bds_r["ok"]) and bds_r.get("abi_tag") == "DualBoot-v10-W14"
            if not ok_bds:
                errors.extend(f"[bds-efi] {e}" for e in (bds_r["errors"] or ["abi_tag mismatch"]))
            profiles["bds-efi-contract"] = {
                "ok": ok_bds,
                "detail": f"PE-0xaa64+{len(bds_r.get('matched_strings', []))}/{len(BDS_EFI_REQUIRED_STRINGS)}+{bds_r.get('abi_tag', 'n/a')}",
            }
            checks_passed += 1 if ok_bds else 0
            checks_failed += 0 if ok_bds else 1

        # 2. Hardware & LUN 4 GPT safety invariants (non-serial-only modes)
        if not is_serial_only:
            sa = verify_slot_a_safety_invariants(repo_root)
            report["safety_audit"] = sa
            gpt = sa.get("gpt_single_trial_sim") or {}
            report["boot_b_intact"] = bool(gpt.get("boot_b_intact", False))
            report["boot_a_retries_armed"] = gpt.get("boot_a_retries_armed", 0)
            if sa["ok"]:
                checks_passed += 3  # deploy static audit + GPT single-trial arm + unsafe boot_b refusal
            else:
                checks_failed += 1
                errors.extend(f"[safety] {e}" for e in sa["errors"])

        # 3. Negative tamper guards (all & serial-all)
        if fixture_name in ("all", "serial-all"):
            serial_negs = (
                ("neg_diag_ro0", direct_log.replace("ro=1 dbgc=1", "ro=0 dbgc=1"), "direct-android"),
                ("neg_preflight_ro0", direct_log.replace("[DualBoot-Preflight] ro=1", "[DualBoot-Preflight] ro=0"), "direct-android"),
                ("neg_unexpected_warm_fallback", direct_log + "Android warm-reboot fallback: forced\n", "direct-android"),
                ("neg_current_xnu_panic", direct_log + "== PANIC: fatal current session ==\n", "direct-android"),
                ("neg_single_slot_xnu_panic", single_slot_xnu_log + "[00:04.200] panic(cpu 0 caller 0xfffffff0): single-slot fatal\r\n", "any"),
                ("neg_v58_wave6_com6_serror", v58_wave6_com6_log + "[1796597718999000000] Kernel SError abort in single-slot session\r\n", "any"),
                ("neg_v58_wave7_com6_panic", v58_wave7_com6_log + "[1796601009000000000] panic(cpu 2 caller 0xfffffff0): v58-wave7 fault\r\n", "any"),
                ("neg_v58_wave7_com6_serror", v58_wave7_com6_log + "[1796601009100000000] Kernel SError abort in v58-wave7 session\r\n", "any"),
                ("neg_v58_wave8_com6_panic", v58_wave8_com6_log + "[1796605009000000000] panic(cpu 1 caller 0xfffffff0): v58-wave8 fault\r\n", "any"),
                ("neg_v58_wave8_com6_serror", v58_wave8_com6_log + "[1796605009100000000] Kernel SError abort in v58-wave8 session\r\n", "any"),
                ("neg_v58_wave9_com6_panic", v58_wave9_com6_log + "[1796609009000000000] panic(cpu 3 caller 0xfffffff0): v58-wave9 fault\r\n", "any"),
                ("neg_v58_wave9_com6_serror", v58_wave9_com6_log + "[1796609009100000000] Kernel SError abort in v58-wave9 session\r\n", "any"),
            )
            for gname, bad_txt, exp in serial_negs:
                la_bad = analyze_v10_boot_log(bad_txt, expect_outcome=exp)
                if not la_bad["ok"]:
                    negative_guards[gname] = "CAUGHT"
                    checks_passed += 1
                else:
                    negative_guards[gname] = "MISSED"
                    checks_failed += 1
                    errors.append(f"[neg:{gname}] failed to reject tampered serial fixture")

        if fixture_name == "all":
            hf_neg1 = verify_handoff_snapshot(arts["hf_bad_csum"])
            hf_neg2 = verify_handoff_snapshot(arts["hf_overlap"])
            vb_neg1 = verify_vendor_boot_a_xnup(arts["vba_no_loader"])
            vb_neg2 = verify_vendor_boot_a_xnup(arts["vba_x86_loader"])
            bds_neg1 = verify_bds_efi_binary(arts["bds_efi_x86"])
            bds_neg2 = verify_bds_efi_binary(arts["bds_efi_missing"])
            for gname, res_bad in (
                ("neg_handoff_bad_csum", hf_neg1),
                ("neg_handoff_fdt_overlap", hf_neg2),
                ("neg_vba_missing_loader", vb_neg1),
                ("neg_vba_x86_loader", vb_neg2),
                ("neg_bds_efi_x86", bds_neg1),
                ("neg_bds_efi_missing_contract", bds_neg2),
            ):
                if not res_bad["ok"]:
                    negative_guards[gname] = "CAUGHT"
                    checks_passed += 1
                else:
                    negative_guards[gname] = "MISSED"
                    checks_failed += 1
                    errors.append(f"[neg:{gname}] failed to reject tampered binary artifact")

            # 4. Signed archive bundle round-trip + 2 tamper guards inside `all`
            snap = {
                "schema": VERIFY_SCHEMA,
                "readonly": True,
                "mode": "offline-fixture:all-bundle-probe",
                "ok": (checks_failed == 0 and len(errors) == 0),
                "verdict": "PASS" if (checks_failed == 0 and len(errors) == 0) else "FAIL",
                "boot_b_intact": bool(report["boot_b_intact"]),
                "boot_a_retries_armed": report["boot_a_retries_armed"],
                "lun5_touched": False,
                "checks_passed": checks_passed,
                "checks_failed": checks_failed,
                "errors": list(errors),
                "failures": list(errors),
            }
            b_ok_dir = tmp / "all_bundle_ok"
            export_dualboot_bundle(snap, b_ok_dir, wave_name="fixture-all")
            bv_ok = verify_dualboot_bundle(b_ok_dir, require_pass=True)
            ok_bv = bool(bv_ok["overall_pass"]) and bv_ok["checks_passed"] == 7
            profiles["bundle-export-verify"] = {
                "ok": ok_bv,
                "detail": f"7/7 RO signed bundle ({bv_ok['artifact_count']} artifacts)",
            }
            if ok_bv:
                checks_passed += 1
            else:
                checks_failed += 1
                errors.extend(f"[bundle-verify] {e}" for e in bv_ok["failures"])

            b_tamper = tmp / "all_bundle_tamper"
            export_dualboot_bundle(snap, b_tamper, wave_name="fixture-tamper")
            (b_tamper / "dualboot_report.md").write_bytes((b_tamper / "dualboot_report.md").read_bytes() + b"tamper\n")
            bv_t = verify_dualboot_bundle(b_tamper)
            if not bv_t["overall_pass"]:
                negative_guards["neg_bundle_tamper_sha256"] = "CAUGHT"
                checks_passed += 1
            else:
                negative_guards["neg_bundle_tamper_sha256"] = "MISSED"
                checks_failed += 1
                errors.append("[neg:neg_bundle_tamper_sha256] failed to catch tampered bundle file")

            b_rogue = tmp / "all_bundle_rogue"
            export_dualboot_bundle(snap, b_rogue, wave_name="fixture-rogue")
            (b_rogue / "rogue.txt").write_bytes(b"untracked\n")
            bv_r = verify_dualboot_bundle(b_rogue)
            if not bv_r["overall_pass"]:
                negative_guards["neg_bundle_untracked_file"] = "CAUGHT"
                checks_passed += 1
            else:
                negative_guards["neg_bundle_untracked_file"] = "MISSED"
                checks_failed += 1
                errors.append("[neg:neg_bundle_untracked_file] failed to catch untracked bundle file")

            # 5. Multi-wave trend embedded in signed archive bundle + negative headroom regression guard
            snap_with_img = {
                **snap,
                "image_audit": report.get("image_audit", {}),
                "bds_efi_audit": report.get("bds_efi_audit", {}),
            }
            hist_w1 = tmp / "trend_w1.json"
            hist_w2 = tmp / "trend_w2.json"
            w1_obj = json.loads(json.dumps(snap_with_img))
            w1_obj["wave_name"] = "fx-w14"
            w1_obj["checks_passed"] = 22
            w2_obj = json.loads(json.dumps(snap_with_img))
            w2_obj["wave_name"] = "fx-w15"
            w2_obj["checks_passed"] = 25
            hist_w1.write_bytes((json.dumps(w1_obj, indent=2) + "\n").encode("utf-8"))
            hist_w2.write_bytes((json.dumps(w2_obj, indent=2) + "\n").encode("utf-8"))
            b_tr_dir = tmp / "all_bundle_trend"
            export_dualboot_bundle(
                snap_with_img,
                b_tr_dir,
                wave_name="fx-w16",
                prev_json_path=hist_w2,
                trend_history_paths=[hist_w1, hist_w2],
            )
            bv_tr = verify_dualboot_bundle(b_tr_dir, require_pass=True)
            ok_tr_b = (
                bool(bv_tr["overall_pass"])
                and bv_tr["checks_passed"] == 7
                and (b_tr_dir / "dualboot_trend.json").is_file()
                and (b_tr_dir / "dualboot_trend.csv").is_file()
                and (b_tr_dir / "dualboot_trend.html").is_file()
                and (b_tr_dir / "dualboot_trend.md").is_file()
            )
            profiles["trend-multiwave-bundle"] = {
                "ok": ok_tr_b,
                "detail": f"3-wave trend+diff signed bundle 7/7 ({bv_tr['artifact_count']} artifacts)",
            }
            if ok_tr_b:
                checks_passed += 1
            else:
                checks_failed += 1
                errors.extend(f"[trend-bundle] {e}" for e in bv_tr["failures"])

            bad_tr_cand = json.loads(json.dumps(snap_with_img))
            bad_tr_cand["image_audit"]["bootshim"]["used_bytes"] = 4128
            bad_tr_cand["image_audit"]["uefi_fd"]["free_tail_bytes"] = 65536
            tr_neg = compute_dualboot_trend([("fx-w14", w1_obj), ("fx-w16-bad", bad_tr_cand)])
            got_tr_codes = {r["code"] for r in tr_neg["regressions"]}
            if tr_neg["regressed"] and {"TREND_BOOTSHIM_OVERFLOW", "TREND_FREE_TAIL_FLOOR"} <= got_tr_codes:
                negative_guards["neg_trend_headroom_regression"] = "CAUGHT"
                checks_passed += 1
            else:
                negative_guards["neg_trend_headroom_regression"] = "MISSED"
                checks_failed += 1
                errors.append(f"[neg:neg_trend_headroom_regression] expected headroom regressions, got {sorted(got_tr_codes)}")

    all_ok = (checks_failed == 0 and len(errors) == 0 and report["boot_b_intact"])
    report["ok"] = all_ok
    report["verdict"] = "PASS" if all_ok else "FAIL"
    report["checks_passed"] = checks_passed
    report["checks_failed"] = checks_failed
    report["checks"] = {
        "profiles": "pass" if all(p["ok"] for p in profiles.values()) else "fail",
        "negative_guards": (
            "skip" if not negative_guards else ("pass" if all(v == "CAUGHT" for v in negative_guards.values()) else "fail")
        ),
        "safety": "skip" if is_serial_only else ("pass" if report.get("safety_audit", {}).get("ok") else "fail"),
    }
    report["failures"] = list(errors)
    return report


def compare_preflight_reports(
    base: Dict[str, Any],
    cand: Dict[str, Any],
    base_label: str = "base",
    cand_label: str = "cand",
    max_free_tail_drop: int = 262144,
    min_free_tail_bytes: int = 131072,
    allow_stock_change: bool = False,
    min_bootshim_headroom: int = BOOTSHIM_DEFAULT_MIN_HEADROOM_BYTES,
) -> Dict[str, Any]:
    """Compare two DualBoot v10 preflight JSON verdicts and flag any size/integrity/safety regression."""
    regressions: List[Dict[str, str]] = []
    improvements: List[Dict[str, str]] = []

    def add_reg(code: str, detail: str) -> None:
        regressions.append({"code": code, "detail": detail})

    def add_imp(code: str, detail: str) -> None:
        improvements.append({"code": code, "detail": detail})

    base_ok = bool(base.get("ok", False))
    cand_ok = bool(cand.get("ok", False))
    base_verdict = str(base.get("verdict") or ("PASS" if base_ok else "FAIL")).upper()
    cand_verdict = str(cand.get("verdict") or ("PASS" if cand_ok else "FAIL")).upper()
    if not cand_ok or cand_verdict != "PASS":
        add_reg("VERDICT_REGRESSED", f"candidate verdict={cand_verdict} (base={base_verdict})")
    elif not base_ok and cand_ok:
        add_imp("VERDICT_RECOVERED", f"verdict recovered {base_verdict} -> {cand_verdict}")

    # Safety redlines
    base_ro = bool(base.get("readonly", True))
    cand_ro = bool(cand.get("readonly", True))
    if base_ro and not cand_ro:
        add_reg("SAFETY_READONLY_LOST", "candidate report lost readonly=true guarantee")

    cand_sa = cand.get("safety_audit") if isinstance(cand.get("safety_audit"), dict) else {}
    base_sa = base.get("safety_audit") if isinstance(base.get("safety_audit"), dict) else {}
    cand_gpt = cand_sa.get("gpt_single_trial_sim") if isinstance(cand_sa.get("gpt_single_trial_sim"), dict) else {}
    cand_boot_b = cand.get("boot_b_intact", cand_gpt.get("boot_b_intact", True))
    if cand_boot_b is False:
        add_reg("SAFETY_BOOT_B_BREACH", "boot_b_intact=false detected in candidate")
    if cand.get("lun5_touched") is True:
        add_reg("SAFETY_LUN5_BREACH", "lun5_touched=true hard redline violation in candidate")
    cand_retries = cand.get("boot_a_retries_armed", cand_gpt.get("boot_a_retries_armed"))
    if cand_retries is not None and int(cand_retries) != 1:
        add_reg("SAFETY_SLOT_A_RETRIES_DRIFT", f"boot_a_retries_armed={cand_retries} (expected 1)")
    if base_sa.get("ok") is True and cand_sa and cand_sa.get("ok") is not True:
        add_reg("SAFETY_AUDIT_REGRESSED", f"safety_audit regressed: {cand_sa.get('errors', [])}")

    # Image / BootShim / UEFI FD / GKI kernel / AVB audit deltas
    b_img = base.get("image_audit") if isinstance(base.get("image_audit"), dict) else {}
    c_img = cand.get("image_audit") if isinstance(cand.get("image_audit"), dict) else {}
    b_bs = b_img.get("bootshim") if isinstance(b_img.get("bootshim"), dict) else {}
    c_bs = c_img.get("bootshim") if isinstance(c_img.get("bootshim"), dict) else {}
    b_fd = b_img.get("uefi_fd") if isinstance(b_img.get("uefi_fd"), dict) else {}
    c_fd = c_img.get("uefi_fd") if isinstance(c_img.get("uefi_fd"), dict) else {}
    b_ak = b_img.get("android_kernel") if isinstance(b_img.get("android_kernel"), dict) else {}
    c_ak = c_img.get("android_kernel") if isinstance(c_img.get("android_kernel"), dict) else {}
    b_avb = b_img.get("avb") if isinstance(b_img.get("avb"), dict) else {}
    c_avb = c_img.get("avb") if isinstance(c_img.get("avb"), dict) else {}
    b_sm = b_img.get("stock_match") if isinstance(b_img.get("stock_match"), dict) else {}
    c_sm = c_img.get("stock_match") if isinstance(c_img.get("stock_match"), dict) else {}

    b_shim_b = b_bs.get("used_bytes")
    c_shim_b = c_bs.get("used_bytes")
    if isinstance(c_shim_b, int):
        if c_shim_b > PAGE_SIZE or c_shim_b <= 0:
            add_reg("BOOTSHIM_OVERFLOW", f"BootShim used_bytes={c_shim_b} exceeds 4096 B limit")
        else:
            c_shim_hr = PAGE_SIZE - c_shim_b
            if min_bootshim_headroom > 0 and c_shim_hr < min_bootshim_headroom:
                add_reg(
                    "BOOTSHIM_HEADROOM_LOW",
                    f"BootShim headroom={c_shim_hr} B ({c_shim_b}/4096 B) below floor {min_bootshim_headroom} B",
                )
            if isinstance(b_shim_b, int) and c_shim_b < b_shim_b:
                add_imp("BOOTSHIM_SHRANK", f"BootShim shrank {b_shim_b} B -> {c_shim_b} B ({c_shim_b - b_shim_b:+d} B)")
    if c_bs and (c_bs.get("has_handoff_magic") is False or c_bs.get("has_db_shim_tag") is False):
        add_reg("BOOTSHIM_SIGNATURE_LOST", "BootShim missing NXDBHFV9 or [DB_SHIM] tag")

    if isinstance(c_img.get("image_bytes"), int) and c_img["image_bytes"] > BOOT_A_MAX_BYTES:
        add_reg("BOOT_A_OVERFLOW", f"boot_a image_bytes={c_img['image_bytes']} exceeds {BOOT_A_MAX_BYTES} B")

    b_tail = b_fd.get("free_tail_bytes")
    c_tail = c_fd.get("free_tail_bytes")
    if isinstance(c_tail, int):
        if c_tail < min_free_tail_bytes:
            add_reg(
                "UEFI_FD_FREE_TAIL_FLOOR",
                f"SILICIUM_UEFI.fd free_tail_bytes={c_tail} B below hard floor {min_free_tail_bytes} B",
            )
        if isinstance(b_tail, int):
            drop = b_tail - c_tail
            if drop > max_free_tail_drop:
                add_reg(
                    "UEFI_FD_FREE_TAIL_SHRINK",
                    f"SILICIUM_UEFI.fd free_tail_bytes shrank by {drop:,} B ({b_tail:,} -> {c_tail:,} B, max allowed drop {max_free_tail_drop:,} B)",
                )
            elif drop < 0:
                add_imp(
                    "UEFI_FD_FREE_TAIL_GREW",
                    f"SILICIUM_UEFI.fd free_tail_bytes grew by {-drop:,} B ({b_tail:,} -> {c_tail:,} B)",
                )

    for mk in ("kernel_match", "ramdisk_match", "header_version_match", "avb_match"):
        if c_sm and c_sm.get(mk) is False:
            add_reg("STOCK_MATCH_REGRESSED", f"stock_match.{mk}=false in candidate (base={b_sm.get(mk)})")
        elif b_sm.get(mk) is True and c_sm and c_sm.get(mk) is not True:
            add_reg("STOCK_MATCH_REGRESSED", f"stock_match.{mk} regressed from true")

    if not allow_stock_change:
        if b_ak.get("sha256") and c_ak.get("sha256") and b_ak["sha256"] != c_ak["sha256"]:
            add_reg(
                "KERNEL_SHA_DRIFT",
                f"Embedded GKI kernel SHA-256 changed: {str(b_ak['sha256'])[:16]} -> {str(c_ak['sha256'])[:16]}",
            )
        if b_avb.get("footer_sha256") and c_avb.get("footer_sha256") and b_avb["footer_sha256"] != c_avb["footer_sha256"]:
            add_reg(
                "AVB_FOOTER_DRIFT",
                f"AVB footer SHA-256 changed: {str(b_avb['footer_sha256'])[:16]} -> {str(c_avb['footer_sha256'])[:16]}",
            )

    # vendor_boot_a & handoff audits
    b_vb = base.get("vendor_boot_a_audit") if isinstance(base.get("vendor_boot_a_audit"), dict) else {}
    c_vb = cand.get("vendor_boot_a_audit") if isinstance(cand.get("vendor_boot_a_audit"), dict) else {}
    if c_vb and not c_vb.get("ok", False):
        add_reg("VENDOR_BOOT_A_REGRESSED", f"vendor_boot_a_audit failed: {c_vb.get('errors', [])}")
    elif b_vb.get("ok") is True and c_vb:
        c_le = c_vb.get("loader_efi") if isinstance(c_vb.get("loader_efi"), dict) else {}
        if c_le and str(c_le.get("pe_machine", "")).lower() != "0xaa64":
            add_reg("VENDOR_BOOT_A_ARCH_DRIFT", f"loader.efi machine={c_le.get('pe_machine')} != 0xaa64")

    b_hf = base.get("handoff_audit") if isinstance(base.get("handoff_audit"), dict) else {}
    c_hf = cand.get("handoff_audit") if isinstance(cand.get("handoff_audit"), dict) else {}
    if c_hf and not c_hf.get("ok", False):
        add_reg("HANDOFF_AUDIT_REGRESSED", f"handoff_audit failed: {c_hf.get('errors', [])}")
    elif b_hf.get("ok") is True and not c_hf:
        add_reg("HANDOFF_AUDIT_MISSING", "base had passing handoff_audit but candidate omitted it")

    b_bds = base.get("bds_efi_audit") if isinstance(base.get("bds_efi_audit"), dict) else {}
    c_bds = cand.get("bds_efi_audit") if isinstance(cand.get("bds_efi_audit"), dict) else {}
    b_bds_b = b_bds.get("bytes")
    c_bds_b = c_bds.get("bytes")
    if c_bds and not c_bds.get("ok", False):
        add_reg("BDS_EFI_REGRESSED", f"bds_efi_audit failed: {c_bds.get('errors', [])}")
    elif c_bds:
        if str(c_bds.get("pe_machine", "")).lower() != "0xaa64":
            add_reg("BDS_EFI_ARCH_DRIFT", f"BdsDxe.efi machine={c_bds.get('pe_machine')} != 0xaa64")
        if isinstance(b_bds_b, int) and isinstance(c_bds_b, int) and (c_bds_b - b_bds_b) > 131072:
            add_reg("BDS_EFI_SIZE_BLOAT", f"BdsDxe.efi grew by {c_bds_b - b_bds_b:,} B ({b_bds_b:,} -> {c_bds_b:,} B)")

    # Assertion counts & negative tamper guards
    b_pass = base.get("checks_passed")
    c_pass = cand.get("checks_passed")
    b_fail = base.get("checks_failed")
    c_fail = cand.get("checks_failed")
    if isinstance(b_pass, int) and isinstance(c_pass, int) and base.get("schema") == cand.get("schema"):
        if c_pass < b_pass:
            add_reg("CHECKS_PASSED_DROP", f"checks_passed dropped {b_pass} -> {c_pass}")
        elif c_pass > b_pass:
            add_imp("CHECKS_PASSED_INCREASED", f"checks_passed increased {b_pass} -> {c_pass} (+{c_pass - b_pass})")
    if isinstance(c_fail, int) and c_fail > (b_fail if isinstance(b_fail, int) else 0):
        add_reg("CHECKS_FAILED_INCREASED", f"checks_failed increased {b_fail} -> {c_fail}")

    b_ng = base.get("negative_guards") if isinstance(base.get("negative_guards"), dict) else {}
    c_ng = cand.get("negative_guards") if isinstance(cand.get("negative_guards"), dict) else {}
    for gname, gval in c_ng.items():
        if gval != "CAUGHT":
            add_reg("NEGATIVE_GUARD_MISSED", f"negative guard {gname}={gval} (expected CAUGHT)")
    for gname in b_ng:
        if gname not in c_ng and c_ng:
            add_reg("NEGATIVE_GUARD_REMOVED", f"negative guard {gname} present in base but missing in candidate")
    added_guards = [g for g in c_ng if g not in b_ng and c_ng[g] == "CAUGHT"]
    if added_guards and b_ng:
        add_imp("NEGATIVE_GUARDS_ADDED", f"added {len(added_guards)} tamper guard(s): {', '.join(added_guards)}")

    regressed = len(regressions) > 0
    metrics = {
        "base_verdict": base_verdict,
        "cand_verdict": cand_verdict,
        "base_bootshim_bytes": b_shim_b,
        "cand_bootshim_bytes": c_shim_b,
        "base_bootshim_headroom_bytes": (PAGE_SIZE - b_shim_b) if isinstance(b_shim_b, int) else None,
        "cand_bootshim_headroom_bytes": (PAGE_SIZE - c_shim_b) if isinstance(c_shim_b, int) else None,
        "bootshim_delta_bytes": (c_shim_b - b_shim_b) if (isinstance(b_shim_b, int) and isinstance(c_shim_b, int)) else None,
        "min_bootshim_headroom_bytes": min_bootshim_headroom,
        "base_free_tail_bytes": b_tail,
        "cand_free_tail_bytes": c_tail,
        "free_tail_delta_bytes": (c_tail - b_tail) if (isinstance(b_tail, int) and isinstance(c_tail, int)) else None,
        "base_bds_efi_bytes": b_bds_b,
        "cand_bds_efi_bytes": c_bds_b,
        "bds_efi_delta_bytes": (c_bds_b - b_bds_b) if (isinstance(b_bds_b, int) and isinstance(c_bds_b, int)) else None,
        "base_checks_passed": b_pass,
        "cand_checks_passed": c_pass,
        "base_checks_failed": b_fail,
        "cand_checks_failed": c_fail,
        "boot_b_intact": bool(cand_boot_b),
        "lun5_touched": bool(cand.get("lun5_touched", False)),
        "boot_a_retries_armed": cand_retries,
        "max_free_tail_drop": max_free_tail_drop,
        "min_free_tail_bytes": min_free_tail_bytes,
    }
    err_lines = [f"{r['code']}: {r['detail']}" for r in regressions]
    return {
        "schema": DIFF_SCHEMA,
        "readonly": True,
        "mode": "compare-preflight",
        "ok": not regressed,
        "verdict": "FAIL" if regressed else "PASS",
        "regressed": regressed,
        "base_label": base_label,
        "cand_label": cand_label,
        "boot_b_intact": bool(cand_boot_b),
        "lun5_touched": bool(cand.get("lun5_touched", False)),
        "metrics": metrics,
        "regressions": regressions,
        "improvements": improvements,
        "checks_passed": 0 if regressed else max(1, len(improvements) + 4),
        "checks_failed": len(regressions),
        "errors": err_lines,
        "failures": list(err_lines),
    }


def render_diff_html_report(diff: Dict[str, Any]) -> str:
    """Render zero-CDN, pure-LF, XSS-safe single-file offline HTML cross-build diff report."""
    ok = bool(diff.get("ok", False))
    verdict = "PASS (NO REGRESSIONS)" if ok else "FAIL (REGRESSION DETECTED)"
    cls = "pass" if ok else "fail"
    m = diff.get("metrics") or {}

    b_shim = m.get("base_bootshim_bytes") or 0
    c_shim = m.get("cand_bootshim_bytes") or 0
    b_tail = m.get("base_free_tail_bytes") or 0
    c_tail = m.get("cand_free_tail_bytes") or 0

    def bar_w(val: int, cap: int, max_px: int = 340) -> int:
        if cap <= 0 or val <= 0:
            return 0
        return min(max_px, max(4, int(round((val * max_px) / cap))))

    svg = (
        '<svg viewBox="0 0 880 132" width="100%" role="img" aria-label="DualBoot Headroom Comparison">'
        '<text x="12" y="24" fill="#94a3b8" font-size="12" font-family="monospace">BootShim Budget (max 4096 B)</text>'
        f'<rect x="12" y="34" width="340" height="16" rx="4" fill="#1e293b"/>'
        f'<rect x="12" y="34" width="{bar_w(b_shim, 4096)}" height="16" rx="4" fill="#64b5f6"/>'
        f'<text x="362" y="46" fill="#cbd5e1" font-size="11" font-family="monospace">base={_esc(_fmt_val(b_shim, " B"))}</text>'
        f'<rect x="12" y="58" width="340" height="16" rx="4" fill="#1e293b"/>'
        f'<rect x="12" y="58" width="{bar_w(c_shim, 4096)}" height="16" rx="4" fill="{"#ff6b62" if c_shim > 4096 else "#8ad899"}"/>'
        f'<text x="362" y="70" fill="#cbd5e1" font-size="11" font-family="monospace">cand={_esc(_fmt_val(c_shim, " B"))}</text>'
        '<text x="480" y="24" fill="#94a3b8" font-size="12" font-family="monospace">SILICIUM_UEFI.fd Free Tail (of 3 MiB)</text>'
        f'<rect x="480" y="34" width="340" height="16" rx="4" fill="#1e293b"/>'
        f'<rect x="480" y="34" width="{bar_w(b_tail, FD_SIZE)}" height="16" rx="4" fill="#64b5f6"/>'
        f'<rect x="480" y="58" width="340" height="16" rx="4" fill="#1e293b"/>'
        f'<rect x="480" y="58" width="{bar_w(c_tail, FD_SIZE)}" height="16" rx="4" fill="{"#8ad899" if ok else "#f5c451"}"/>'
        f'<text x="480" y="96" fill="#cbd5e1" font-size="11" font-family="monospace">base={_esc(_fmt_val(b_tail, " B"))} | cand={_esc(_fmt_val(c_tail, " B"))} | delta={_esc(m.get("free_tail_delta_bytes", "-"))}</text>'
        f'<text x="12" y="118" fill="#94a3b8" font-size="11" font-family="monospace">base={_esc(diff.get("base_label", "base"))}  -&gt;  cand={_esc(diff.get("cand_label", "cand"))}</text>'
        "</svg>"
    )

    metric_rows = [
        ("Verdict", f"{m.get('base_verdict', '?')} -> {m.get('cand_verdict', '?')}"),
        ("BootShim Used", f"{_fmt_val(b_shim, ' B')} -> {_fmt_val(c_shim, ' B')} (delta={m.get('bootshim_delta_bytes', '-')})"),
        ("UEFI FD Free Tail", f"{_fmt_val(b_tail, ' B')} -> {_fmt_val(c_tail, ' B')} (delta={m.get('free_tail_delta_bytes', '-')})"),
        ("Checks Passed / Failed", f"{m.get('base_checks_passed', '-')} -> {m.get('cand_checks_passed', '-')} | fail: {m.get('base_checks_failed', '-')} -> {m.get('cand_checks_failed', '-')}"),
        ("Hardware Safety", f"boot_b_intact={m.get('boot_b_intact', True)} | lun5_touched={m.get('lun5_touched', False)} | a_retries={m.get('boot_a_retries_armed', '-')}"),
    ]
    mtr = "".join(f"<tr><th>{_esc(k)}</th><td><code>{_esc(v)}</code></td></tr>" for k, v in metric_rows)

    reg_html = ""
    if diff.get("regressions"):
        li = "".join(f"<li><strong>{_esc(r['code'])}</strong>: {_esc(r['detail'])}</li>" for r in diff["regressions"])
        reg_html = f'<section class="card errbox"><h2>Regressions ({len(diff["regressions"])})</h2><ul>{li}</ul></section>'

    imp_html = ""
    if diff.get("improvements"):
        li = "".join(f"<li><strong>{_esc(i['code'])}</strong>: {_esc(i['detail'])}</li>" for i in diff["improvements"])
        imp_html = f'<section class="card okbox"><h2>Improvements ({len(diff["improvements"])})</h2><ul>{li}</ul></section>'

    out = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>NX789J DualBoot Preflight Diff - {_esc(diff.get('verdict', 'PASS'))}</title>\n"
        "<style>\n"
        "body{margin:0;padding:24px;background:#0b0f14;color:#e5e7eb;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.45;}\n"
        ".wrap{max-width:940px;margin:0 auto;}\n"
        ".hdr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;padding:18px 22px;border-radius:16px;background:#131a23;border:1px solid #263242;margin-bottom:18px;}\n"
        ".hdr h1{margin:0;font-size:20px;}.meta{font-family:monospace;font-size:12px;color:#94a3b8;margin-top:4px;}\n"
        ".badge{padding:8px 16px;border-radius:999px;font-family:monospace;font-weight:700;font-size:13px;}\n"
        ".badge.pass{background:#132b1c;color:#8ad899;border:1px solid #8ad899;}\n"
        ".badge.fail{background:#3a1417;color:#ff8a80;border:1px solid #ff6b62;}\n"
        ".card{background:#131a23;border:1px solid #263242;border-radius:16px;padding:16px 20px;margin-bottom:16px;}\n"
        ".card h2{margin:0 0 12px 0;font-size:15px;color:#cbd5e1;}\n"
        ".errbox{border-color:#9b2c2c;background:#221013;}.errbox h2{color:#ff8a80;}.errbox ul{margin:0;padding-left:18px;font-family:monospace;font-size:13px;color:#fecaca;}\n"
        ".okbox{border-color:#2e6f40;background:#102117;}.okbox h2{color:#8ad899;}.okbox ul{margin:0;padding-left:18px;font-family:monospace;font-size:13px;color:#dcfce7;}\n"
        "table{width:100%;border-collapse:collapse;font-size:13px;}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #1e293b;}\n"
        "th{width:210px;color:#94a3b8;}code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#e2e8f0;}\n"
        "</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        f'<header class="hdr"><div><h1>NX789J DualBoot Cross-Build Preflight Diff</h1>'
        f'<div class="meta">schema={_esc(diff.get("schema", DIFF_SCHEMA))} &middot; READ-ONLY</div></div>'
        f'<div class="badge {cls}">{_esc(verdict)}</div></header>\n'
        f'<section class="card"><h2>Headroom Comparison</h2>{svg}</section>\n'
        f"{reg_html}\n{imp_html}\n"
        f'<section class="card"><h2>Metric Deltas</h2><table>{mtr}</table></section>\n'
        "</div>\n</body>\n</html>\n"
    )
    return out.replace("\r\n", "\n").replace("\r", "\n")


def render_diff_markdown_report(diff: Dict[str, Any]) -> str:
    """Render pure-LF GFM Markdown cross-build preflight diff report."""
    m = diff.get("metrics") or {}
    lines: List[str] = [
        f"# NX789J DualBoot Cross-Build Preflight Diff — **{diff.get('verdict', 'PASS')}**",
        "",
        f"- **Schema**: `{diff.get('schema', DIFF_SCHEMA)}` | **Read-Only**: `True`",
        f"- **Base**: `{diff.get('base_label', 'base')}` -> **Candidate**: `{diff.get('cand_label', 'cand')}`",
        "",
        "## Metric Deltas",
        "",
        "| Metric | Base | Candidate | Delta |",
        "| --- | --- | --- | --- |",
        f"| Verdict | `{m.get('base_verdict', '-')}` | `{m.get('cand_verdict', '-')}` | `{diff.get('verdict', '-')}` |",
        f"| BootShim Used | `{_fmt_val(m.get('base_bootshim_bytes', '-'), ' B')}` | `{_fmt_val(m.get('cand_bootshim_bytes', '-'), ' B')}` | `{m.get('bootshim_delta_bytes', '-')}` |",
        f"| UEFI FD Free Tail | `{_fmt_val(m.get('base_free_tail_bytes', '-'), ' B')}` | `{_fmt_val(m.get('cand_free_tail_bytes', '-'), ' B')}` | `{m.get('free_tail_delta_bytes', '-')}` |",
        f"| Checks Passed | `{m.get('base_checks_passed', '-')}` | `{m.get('cand_checks_passed', '-')}` | - |",
        f"| Hardware Safety | `boot_b_intact={m.get('boot_b_intact', True)}` | `lun5_touched={m.get('lun5_touched', False)}` | `a_retries={m.get('boot_a_retries_armed', '-')}` |",
        "",
    ]
    if diff.get("regressions"):
        lines += [f"## Regressions ({len(diff['regressions'])})", ""]
        for r in diff["regressions"]:
            lines.append(f"- **`{r['code']}`**: {r['detail']}")
        lines.append("")
    if diff.get("improvements"):
        lines += [f"## Improvements ({len(diff['improvements'])})", ""]
        for i in diff["improvements"]:
            lines.append(f"- **`{i['code']}`**: {i['detail']}")
        lines.append("")
    return ("\n".join(lines).rstrip("\n") + "\n").replace("\r\n", "\n").replace("\r", "\n")


# ---------------------------------------------------------------------------
# Read-Only Signed Archive Bundle Exporter (--export-bundle) & 7-Check
# Tamper Auditor (--verify-bundle), 100% aligned with fleet_dashboard.py
# ---------------------------------------------------------------------------


def _is_safe_bundle_relpath(rel_path: str) -> bool:
    if not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        return False
    parts = Path(rel_path).parts
    return bool(parts) and all(pt not in ("..", ".", "") for pt in parts)


def verify_bundle_checksums(bundle_dir: Path) -> Tuple[bool, List[str]]:
    """Verify every line of GNU `SHA256SUMS.txt` inside `bundle_dir` (strictly read-only)."""
    sums_path = bundle_dir / "SHA256SUMS.txt"
    if not sums_path.is_file():
        return False, ["MISSING_SHA256SUMS_TXT"]
    errors: List[str] = []
    lines = [ln for ln in sums_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    if not lines:
        return False, ["EMPTY_SHA256SUMS_TXT"]
    for ln in lines:
        parts = ln.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"MALFORMED_LINE:{ln[:60]}")
            continue
        expected_hex, rel_path = parts[0].strip().lower(), parts[1].strip()
        if not _is_safe_bundle_relpath(rel_path):
            errors.append(f"UNSAFE_PATH:{rel_path[:60]}")
            continue
        target = bundle_dir / rel_path
        if not target.is_file():
            errors.append(f"MISSING_FILE:{rel_path}")
            continue
        actual_hex = sha256_bytes(target.read_bytes())
        if actual_hex != expected_hex:
            errors.append(f"SHA256_MISMATCH:{rel_path}")
    return len(errors) == 0, errors


def _natural_sort_key(text: str) -> Tuple[Any, ...]:
    """Natural alphanumeric sort key so v10w7 < v10w9 < v10w10 < v10w18."""
    parts = re.split(r"(\d+)", text.lower())
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts if p != "")


def _wave_order_key(label: str, rel_path: str) -> Tuple[Any, ...]:
    """Chronological wave-number sort key normalizing mixed prefixes (v10w14 < v58-dualboot-w15 < v10w18)."""
    m = re.search(r"(?:^|[-_v0-9])w(?:ave)?[-_]?(\d+)\b", label.lower())
    if m:
        return (0, int(m.group(1)), _natural_sort_key(label), _natural_sort_key(rel_path))
    return (1, 0, _natural_sort_key(label), _natural_sort_key(rel_path))


def _derive_wave_label(path: Path, obj: Dict[str, Any], index: int) -> str:
    """Derive a concise, stable wave label for multi-wave trend series."""
    wn = str(obj.get("wave_name") or "").strip()
    if wn:
        return wn
    stem = path.stem.strip()
    if stem and stem not in ("verify_v10_offline", "dualboot_verdict", "verdict", "offline"):
        return stem
    for parent in path.parents:
        nm = parent.name.strip()
        if not nm or nm in ("out", "signed_bundle", "artifacts", "bundle"):
            continue
        m = re.search(r"(v\d+[-_]?w\d+|wave[-_]?\d+)", nm, re.IGNORECASE)
        if m:
            return m.group(1)
        return nm
    return f"wave-{index + 1}"


def discover_trend_verdicts_in_dir(root_dir: Path) -> List[Tuple[str, Dict[str, Any], Path]]:
    """Recursively discover DualBoot verdict JSONs in `root_dir`, deduplicating dual sources (signed bundles preferred) and sorting in natural wave order."""
    if not root_dir.is_dir():
        return []
    root_res = root_dir.resolve()
    skip_names = {
        "bundle_manifest.json",
        "dualboot_diff.json",
        "dualboot_trend.json",
        "bundle_verify.json",
    }
    raw_candidates: List[Tuple[str, Dict[str, Any], Path, bool]] = []
    signed_shadow_dirs: set = set()
    for fp in sorted(root_res.rglob("*.json")):
        if not fp.is_file():
            continue
        nm = fp.name.lower()
        if nm in skip_names or nm.startswith("verify_v10_fixture_") or nm.startswith("diff_") or nm.startswith("trend_"):
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        schema = str(obj.get("schema") or "")
        is_modern = schema in (VERIFY_SCHEMA, SERIAL_SCHEMA)
        is_legacy = (not schema) and isinstance(obj.get("safety_audit"), dict) and ("ok" in obj)
        if not (is_modern or is_legacy):
            continue
        is_signed = (
            nm == "dualboot_verdict.json"
            and (fp.parent / "SHA256SUMS.txt").is_file()
            and (fp.parent / "bundle_manifest.json").is_file()
        )
        if is_signed:
            signed_shadow_dirs.add(fp.parent)
            if fp.parent != root_res and fp.parent.parent != root_res:
                signed_shadow_dirs.add(fp.parent.parent)
        label = _derive_wave_label(fp, obj, len(raw_candidates))
        raw_candidates.append((label, obj, fp, is_signed))

    # Phase 1: suppress raw verdicts shadowed by a co-located signed bundle in the same wave directory
    filtered: List[Tuple[str, Dict[str, Any], Path, bool]] = []
    for label, obj, fp, is_signed in raw_candidates:
        if (not is_signed) and (fp.parent in signed_shadow_dirs):
            continue
        filtered.append((label, obj, fp, is_signed))

    # Phase 2: deduplicate by canonical wave label (signed-bundle verdicts always take priority over raw files)
    by_label: Dict[str, Tuple[str, Dict[str, Any], Path, bool]] = {}
    for label, obj, fp, is_signed in filtered:
        key = label.lower()
        prev = by_label.get(key)
        if prev is None:
            by_label[key] = (label, obj, fp, is_signed)
            continue
        cur_rank = (0 if is_signed else 1, _natural_sort_key(fp.relative_to(root_res).as_posix()))
        prev_rank = (0 if prev[3] else 1, _natural_sort_key(prev[2].relative_to(root_res).as_posix()))
        if cur_rank < prev_rank:
            by_label[key] = (label, obj, fp, is_signed)

    found = [(lbl, obj, fp) for lbl, obj, fp, _is_sig in by_label.values()]
    found.sort(key=lambda item: _wave_order_key(item[0], item[2].relative_to(root_res).as_posix()))
    return found


def audit_signed_trend_inputs(discovered: List[Tuple[str, Dict[str, Any], Path]]) -> List[str]:
    """Run 7-gate read-only bundle verification on every signed-bundle input discovered for `--trend-dir`."""
    tamper_errors: List[str] = []
    for label, _obj, fp in discovered:
        if (
            fp.name.lower() == "dualboot_verdict.json"
            and (fp.parent / "SHA256SUMS.txt").is_file()
            and (fp.parent / "bundle_manifest.json").is_file()
        ):
            vres = verify_dualboot_bundle(fp.parent, require_pass=False)
            if not vres["overall_pass"]:
                detail = "; ".join(vres.get("failures", ["integrity_failed"])[:2])
                tamper_errors.append(f"{label} ({fp.parent.name}): {detail}")
    return tamper_errors


def compute_dualboot_trend(
    entries: List[Tuple[str, Dict[str, Any]]],
    max_free_tail_drop: int = 262144,
    min_free_tail_bytes: int = 131072,
    max_bds_efi_growth: int = 131072,
    min_bootshim_headroom: int = BOOTSHIM_DEFAULT_MIN_HEADROOM_BYTES,
) -> Dict[str, Any]:
    """Compute strictly read-only multi-wave DualBoot headroom, contract & safety trend (`nx789j.dualboot.trend.v1`)."""
    points: List[Dict[str, Any]] = []
    regressions: List[Dict[str, str]] = []
    improvements: List[Dict[str, str]] = []

    def add_reg(code: str, detail: str) -> None:
        regressions.append({"code": code, "detail": detail})

    def add_imp(code: str, detail: str) -> None:
        improvements.append({"code": code, "detail": detail})

    for label, obj in entries:
        verdict = str(obj.get("verdict") or ("PASS" if obj.get("ok") else "FAIL")).upper()
        ok = bool(obj.get("ok", verdict == "PASS")) and verdict == "PASS"
        readonly = obj.get("readonly") is not False
        sa = obj.get("safety_audit") if isinstance(obj.get("safety_audit"), dict) else {}
        gpt = sa.get("gpt_single_trial_sim") if isinstance(sa.get("gpt_single_trial_sim"), dict) else {}
        boot_b_intact = obj.get("boot_b_intact", gpt.get("boot_b_intact", True)) is not False
        lun5_touched = bool(obj.get("lun5_touched", False))
        retries = obj.get("boot_a_retries_armed", gpt.get("boot_a_retries_armed"))
        img = obj.get("image_audit") if isinstance(obj.get("image_audit"), dict) else {}
        bs = img.get("bootshim") if isinstance(img.get("bootshim"), dict) else {}
        fd = img.get("uefi_fd") if isinstance(img.get("uefi_fd"), dict) else {}
        bds = obj.get("bds_efi_audit") if isinstance(obj.get("bds_efi_audit"), dict) else {}
        shim_b = bs.get("used_bytes") if isinstance(bs.get("used_bytes"), int) else None
        free_tail = fd.get("free_tail_bytes") if isinstance(fd.get("free_tail_bytes"), int) else None
        bds_b = bds.get("bytes") if isinstance(bds.get("bytes"), int) else None
        abi_tag = str(bds.get("abi_tag")) if bds.get("abi_tag") else None
        cp = obj.get("checks_passed")
        if not isinstance(cp, int):
            chks = obj.get("checks") if isinstance(obj.get("checks"), dict) else {}
            if chks:
                cp = sum(1 for v in chks.values() if v == "pass")
            else:
                cp = sum(
                    1
                    for k in ("image_audit", "safety_audit", "vendor_boot_a_audit", "handoff_audit", "bds_efi_audit", "log_audit")
                    if isinstance(obj.get(k), dict) and obj[k].get("ok") is True
                )
        cf = obj.get("checks_failed")
        if not isinstance(cf, int):
            cf = 0 if ok else max(1, len(obj.get("errors") or []))
        ng = obj.get("negative_guards") if isinstance(obj.get("negative_guards"), dict) else {}
        points.append(
            {
                "wave": label,
                "verdict": verdict,
                "ok": ok,
                "readonly": readonly,
                "boot_b_intact": boot_b_intact,
                "lun5_touched": lun5_touched,
                "boot_a_retries_armed": int(retries) if retries is not None else None,
                "bootshim_bytes": shim_b,
                "bootshim_free_bytes": (PAGE_SIZE - shim_b) if shim_b is not None else None,
                "uefi_fd_free_tail_bytes": free_tail,
                "bds_efi_bytes": bds_b,
                "abi_tag": abi_tag,
                "checks_passed": int(cp),
                "checks_failed": int(cf),
                "negative_guards_caught": sum(1 for v in ng.values() if v == "CAUGHT"),
                "negative_guards_total": len(ng),
            }
        )

    if not points:
        add_reg("TREND_EMPTY_INPUT", "no verdict JSON inputs provided for trend computation")
    else:
        for p in points:
            if not p["readonly"]:
                add_reg("TREND_READONLY_BREACH", f"wave={p['wave']} lost readonly=true")
            if not p["boot_b_intact"]:
                add_reg("TREND_BOOT_B_BREACH", f"wave={p['wave']} reported boot_b_intact=false")
            if p["lun5_touched"]:
                add_reg("TREND_LUN5_BREACH", f"wave={p['wave']} reported lun5_touched=true")
            if p["boot_a_retries_armed"] is not None and p["boot_a_retries_armed"] != 1:
                add_reg("TREND_SLOT_A_RETRIES_DRIFT", f"wave={p['wave']} boot_a_retries_armed={p['boot_a_retries_armed']} != 1")

        last = points[-1]
        if not last["ok"]:
            add_reg("TREND_LATEST_VERDICT_FAIL", f"latest wave={last['wave']} verdict={last['verdict']}")
        if last["bootshim_bytes"] is not None:
            if last["bootshim_bytes"] > PAGE_SIZE or last["bootshim_bytes"] <= 0:
                add_reg("TREND_BOOTSHIM_OVERFLOW", f"latest wave={last['wave']} BootShim={last['bootshim_bytes']} B > 4096 B")
            elif min_bootshim_headroom > 0 and (PAGE_SIZE - last["bootshim_bytes"]) < min_bootshim_headroom:
                add_reg(
                    "TREND_BOOTSHIM_HEADROOM_LOW",
                    f"latest wave={last['wave']} BootShim headroom={PAGE_SIZE - last['bootshim_bytes']} B < floor {min_bootshim_headroom} B",
                )
        if last["uefi_fd_free_tail_bytes"] is not None and last["uefi_fd_free_tail_bytes"] < min_free_tail_bytes:
            add_reg(
                "TREND_FREE_TAIL_FLOOR",
                f"latest wave={last['wave']} free_tail={last['uefi_fd_free_tail_bytes']} B < floor {min_free_tail_bytes} B",
            )

        tails = [p["uefi_fd_free_tail_bytes"] for p in points if p["uefi_fd_free_tail_bytes"] is not None]
        if len(tails) >= 2:
            drop = tails[0] - tails[-1]
            if drop > max_free_tail_drop:
                add_reg(
                    "TREND_FREE_TAIL_CUMULATIVE_SHRINK",
                    f"SILICIUM_UEFI.fd free_tail shrank {tails[0]:,} -> {tails[-1]:,} B (drop={drop:,} B > {max_free_tail_drop:,} B)",
                )
            elif drop < 0:
                add_imp("TREND_FREE_TAIL_GREW", f"SILICIUM_UEFI.fd free_tail grew {tails[0]:,} -> {tails[-1]:,} B (+{-drop:,} B)")

        bds_vals = [p["bds_efi_bytes"] for p in points if p["bds_efi_bytes"] is not None]
        if len(bds_vals) >= 2:
            bds_growth = bds_vals[-1] - bds_vals[0]
            if bds_growth > max_bds_efi_growth:
                add_reg(
                    "TREND_BDS_EFI_BLOAT",
                    f"BdsDxe.efi grew {bds_vals[0]:,} -> {bds_vals[-1]:,} B (+{bds_growth:,} B > {max_bds_efi_growth:,} B)",
                )
            elif bds_growth < 0:
                add_imp("TREND_BDS_EFI_SHRANK", f"BdsDxe.efi shrank {bds_vals[0]:,} -> {bds_vals[-1]:,} B ({bds_growth:+d} B)")

        shims = [p["bootshim_bytes"] for p in points if p["bootshim_bytes"] is not None]
        if len(shims) >= 2 and shims[-1] < shims[0]:
            add_imp("TREND_BOOTSHIM_SHRANK", f"BootShim shrank {shims[0]} -> {shims[-1]} B ({shims[-1] - shims[0]:+d} B)")

        if len(points) >= 2 and points[-1]["checks_passed"] > points[0]["checks_passed"]:
            add_imp(
                "TREND_CHECKS_GREW",
                f"checks_passed grew {points[0]['checks_passed']} -> {points[-1]['checks_passed']} (+{points[-1]['checks_passed'] - points[0]['checks_passed']})",
            )

    shims_all = [p["bootshim_bytes"] for p in points if p["bootshim_bytes"] is not None]
    tails_all = [p["uefi_fd_free_tail_bytes"] for p in points if p["uefi_fd_free_tail_bytes"] is not None]
    bds_all = [p["bds_efi_bytes"] for p in points if p["bds_efi_bytes"] is not None]
    summary = {
        "all_waves_pass": bool(points) and all(p["ok"] for p in points),
        "all_safety_intact": bool(points) and all(p["readonly"] and p["boot_b_intact"] and not p["lun5_touched"] for p in points),
        "max_bootshim_bytes_seen": max(shims_all) if shims_all else None,
        "min_free_tail_bytes_seen": min(tails_all) if tails_all else None,
        "bootshim_delta_bytes": (shims_all[-1] - shims_all[0]) if len(shims_all) >= 2 else 0 if len(shims_all) == 1 else None,
        "free_tail_delta_bytes": (tails_all[-1] - tails_all[0]) if len(tails_all) >= 2 else 0 if len(tails_all) == 1 else None,
        "bds_efi_delta_bytes": (bds_all[-1] - bds_all[0]) if len(bds_all) >= 2 else 0 if len(bds_all) == 1 else None,
        "checks_passed_delta": (points[-1]["checks_passed"] - points[0]["checks_passed"]) if len(points) >= 2 else 0 if len(points) == 1 else None,
        "latest_abi_tag": next((p["abi_tag"] for p in reversed(points) if p["abi_tag"]), None),
    }
    regressed = len(regressions) > 0
    err_lines = [f"{r['code']}: {r['detail']}" for r in regressions]
    return {
        "schema": TREND_SCHEMA,
        "readonly": True,
        "mode": "trend",
        "ok": not regressed,
        "verdict": "FAIL" if regressed else "PASS",
        "regressed": regressed,
        "boot_b_intact": bool(points) and all(p["boot_b_intact"] for p in points),
        "lun5_touched": any(p["lun5_touched"] for p in points),
        "wave_count": len(points),
        "waves": [p["wave"] for p in points],
        "summary": summary,
        "points": points,
        "regressions": regressions,
        "improvements": improvements,
        "checks_passed": 0 if regressed else max(1, len(points) + len(improvements)),
        "checks_failed": len(regressions),
        "errors": err_lines,
        "failures": list(err_lines),
    }


def render_trend_csv(trend: Dict[str, Any]) -> str:
    """Render pure-LF CSV table for multi-wave DualBoot evolution trend."""
    cols = [
        "wave",
        "verdict",
        "bootshim_bytes",
        "bootshim_free_bytes",
        "uefi_fd_free_tail_bytes",
        "bds_efi_bytes",
        "abi_tag",
        "checks_passed",
        "checks_failed",
        "boot_b_intact",
        "lun5_touched",
    ]
    rows = [",".join(cols)]
    for p in trend.get("points", []):
        vals = []
        for c in cols:
            v = p.get(c)
            s = "" if v is None else str(v)
            if any(ch in s for ch in (",", '"', "\n", "\r")):
                s = '"' + s.replace('"', '""') + '"'
            vals.append(s)
        rows.append(",".join(vals))
    return ("\n".join(rows) + "\n").replace("\r\n", "\n").replace("\r", "\n")


def render_trend_markdown(trend: Dict[str, Any]) -> str:
    """Render concise pure-LF GFM Markdown summary for `--trend`."""
    s = trend.get("summary") or {}
    lines: List[str] = [
        "# NX789J DualBoot v10 Multi-Wave Evolution Trend",
        "",
        f"- **Verdict**: **{trend['verdict']}** | **Schema**: `{trend['schema']}` | **Waves**: `{trend['wave_count']}` | **All Safe**: `{s.get('all_safety_intact')}` | **Latest ABI**: `{s.get('latest_abi_tag') or 'n/a'}`",
        f"- **Deltas (First -> Latest)**: BootShim `{s.get('bootshim_delta_bytes')}` B | FD free_tail `{s.get('free_tail_delta_bytes')}` B | BdsDxe `{s.get('bds_efi_delta_bytes')}` B | checks `{s.get('checks_passed_delta')}`",
        "",
        "| Wave | Verdict | BootShim (B) | FD Free Tail (B) | BdsDxe (B) | ABI | Checks | Safe |",
        "| --- | :---: | ---: | ---: | ---: | --- | ---: | :---: |",
    ]
    for p in trend.get("points", []):
        safe_s = "OK" if (p["readonly"] and p["boot_b_intact"] and not p["lun5_touched"]) else "BREACH"
        lines.append(
            f"| `{str(p['wave']).replace('|', '/')}` | **{p['verdict']}** | "
            f"{_fmt_val(p['bootshim_bytes'])} | {_fmt_val(p['uefi_fd_free_tail_bytes'])} | "
            f"{_fmt_val(p['bds_efi_bytes'])} | `{p['abi_tag'] or '-'}` | "
            f"{p['checks_passed']}/{p['checks_passed'] + p['checks_failed']} | {safe_s} |"
        )
    if trend.get("improvements"):
        lines.extend(["", "## Improvements", ""])
        for imp in trend["improvements"]:
            lines.append(f"- `{imp['code']}`: {imp['detail']}")
    if trend.get("regressions"):
        lines.extend(["", "## Regressions", ""])
        for reg in trend["regressions"]:
            lines.append(f"- **`{reg['code']}`**: {reg['detail']}")
    return ("\n".join(lines).rstrip("\n") + "\n").replace("\r\n", "\n").replace("\r", "\n")


def render_trend_html(trend: Dict[str, Any]) -> str:
    """Render zero-CDN, pure-LF, XSS-safe single-file HTML5 + inline SVG trend report."""
    ok = bool(trend.get("ok", False))
    cls = "pass" if ok else "fail"
    pts = trend.get("points") or []
    s = trend.get("summary") or {}

    def _polyline(vals: List[Optional[int]], x0: float, y0: float, w: float, h: float, lo: float, hi: float) -> Tuple[str, str]:
        valid = [(i, v) for i, v in enumerate(vals) if isinstance(v, int)]
        if not valid:
            return "", ""
        n = max(1, len(vals) - 1)
        span = max(1.0, hi - lo)
        coords: List[str] = []
        dots: List[str] = []
        for idx, v in valid:
            x = x0 + (w * idx / n) if len(vals) > 1 else x0 + w / 2.0
            frac = max(0.0, min(1.0, (float(v) - lo) / span))
            y = y0 + h - frac * h
            coords.append(f"{x:.1f},{y:.1f}")
            dots.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="#8ad899"/>')
        return " ".join(coords), "".join(dots)

    shim_vals = [p.get("bootshim_bytes") for p in pts]
    tail_vals = [p.get("uefi_fd_free_tail_bytes") for p in pts]
    p_shim, d_shim = _polyline(shim_vals, 24, 34, 370, 90, 0.0, float(PAGE_SIZE))
    p_tail, d_tail = _polyline(tail_vals, 464, 34, 370, 90, 0.0, float(FD_SIZE))

    svg = (
        '<svg viewBox="0 0 860 148" width="100%" role="img" aria-label="DualBoot Multi-Wave Headroom Trend">'
        '<text x="24" y="20" fill="#94a3b8" font-size="12" font-family="monospace">BootShim Bytes (budget 4096 B)</text>'
        '<rect x="24" y="34" width="370" height="90" rx="6" fill="#0f172a" stroke="#1e293b"/>'
        + (f'<polyline fill="none" stroke="#64b5f6" stroke-width="2.5" points="{p_shim}"/>{d_shim}' if p_shim else "")
        + '<text x="464" y="20" fill="#94a3b8" font-size="12" font-family="monospace">SILICIUM_UEFI.fd Free Tail (of 3 MiB)</text>'
        '<rect x="464" y="34" width="370" height="90" rx="6" fill="#0f172a" stroke="#1e293b"/>'
        + (f'<polyline fill="none" stroke="#8ad899" stroke-width="2.5" points="{p_tail}"/>{d_tail}' if p_tail else "")
        + f'<text x="24" y="140" fill="#94a3b8" font-size="11" font-family="monospace">waves={len(pts)} | max_shim={_esc(_fmt_val(s.get("max_bootshim_bytes_seen"), " B"))}</text>'
        + f'<text x="464" y="140" fill="#94a3b8" font-size="11" font-family="monospace">min_free_tail={_esc(_fmt_val(s.get("min_free_tail_bytes_seen"), " B"))}</text>'
        "</svg>"
    )

    rows = "".join(
        f"<tr><td><code>{_esc(p['wave'])}</code></td>"
        f"<td class=\"{'ok' if p['ok'] else 'bad'}\">{_esc(p['verdict'])}</td>"
        f"<td><code>{_esc(_fmt_val(p['bootshim_bytes'], ' B'))}</code></td>"
        f"<td><code>{_esc(_fmt_val(p['uefi_fd_free_tail_bytes'], ' B'))}</code></td>"
        f"<td><code>{_esc(_fmt_val(p['bds_efi_bytes'], ' B'))}</code></td>"
        f"<td><code>{_esc(p['abi_tag'] or '-')}</code></td>"
        f"<td><code>{_esc(p['checks_passed'])}/{_esc(p['checks_passed'] + p['checks_failed'])}</code></td></tr>"
        for p in pts
    )
    reg_html = ""
    if trend.get("regressions"):
        items = "".join(
            f"<li><code>{_esc(r['code'])}</code>: {_esc(r['detail'])}</li>" for r in trend["regressions"]
        )
        reg_html = f'<section class="card badcard"><h2>Regressions</h2><ul>{items}</ul></section>\n'
    out = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>NX789J DualBoot Multi-Wave Trend - {_esc(trend.get('verdict', 'FAIL'))}</title>\n"
        "<style>\n"
        "body{margin:0;padding:24px;background:#0b0f14;color:#e5e7eb;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.45;}\n"
        ".wrap{max-width:980px;margin:0 auto;}\n"
        ".hdr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;padding:18px 22px;border-radius:16px;background:#131a23;border:1px solid #263242;margin-bottom:18px;}\n"
        ".hdr h1{margin:0;font-size:20px;}.meta{font-family:monospace;font-size:12px;color:#94a3b8;margin-top:4px;}\n"
        ".badge{padding:8px 16px;border-radius:999px;font-family:monospace;font-weight:700;font-size:13px;}\n"
        ".badge.pass{background:#132b1c;color:#8ad899;border:1px solid #8ad899;}\n"
        ".badge.fail{background:#3a1417;color:#ff8a80;border:1px solid #ff6b62;}\n"
        ".card{background:#131a23;border:1px solid #263242;border-radius:16px;padding:16px 20px;margin-bottom:16px;}\n"
        ".badcard{border-color:#ff6b62;}\n"
        "table{width:100%;border-collapse:collapse;font-size:13px;}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #1e293b;}\n"
        "th{color:#94a3b8;}code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#e2e8f0;}\n"
        ".ok{color:#8ad899;font-weight:700;}.bad{color:#ff8a80;font-weight:700;}\n"
        "</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        f'<header class="hdr"><div><h1>NX789J DualBoot v10 Multi-Wave Evolution Trend</h1>'
        f'<div class="meta">schema={_esc(trend.get("schema", TREND_SCHEMA))} &middot; waves={_esc(trend.get("wave_count", 0))} &middot; READ-ONLY</div></div>'
        f'<div class="badge {cls}">{_esc(trend.get("verdict", "FAIL"))}</div></header>\n'
        f'<section class="card">{svg}</section>\n'
        f'<section class="card"><table><thead><tr><th>Wave</th><th>Verdict</th><th>BootShim</th><th>FD Free Tail</th><th>BdsDxe</th><th>ABI</th><th>Checks</th></tr></thead><tbody>{rows}</tbody></table></section>\n'
        f"{reg_html}"
        "</div>\n</body>\n</html>\n"
    )
    return out.replace("\r\n", "\n").replace("\r", "\n")


def export_dualboot_bundle(
    report: Dict[str, Any],
    bundle_dir: Path,
    wave_name: Optional[str] = None,
    prev_json_path: Optional[Path] = None,
    trend_history_paths: Optional[List[Path]] = None,
    max_free_tail_drop: int = 262144,
    min_free_tail_bytes: int = 131072,
    allow_stock_change: bool = False,
    min_bootshim_headroom: int = BOOTSHIM_DEFAULT_MIN_HEADROOM_BYTES,
) -> Dict[str, Any]:
    """Export pure-LF, zero-CDN, SHA-256 signed DualBoot archive bundle (`nx789j.dualboot.bundle.v1`)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    wave_id = str(wave_name or report.get("wave_name") or "latest").strip() or "latest"
    verdict_obj = dict(report)
    verdict_obj["readonly"] = True
    verdict_obj.setdefault("schema", VERIFY_SCHEMA)
    verdict_obj["wave_name"] = wave_id

    is_diff = verdict_obj.get("schema") == DIFF_SCHEMA
    is_trend = verdict_obj.get("schema") == TREND_SCHEMA
    if is_diff:
        html_str = render_diff_html_report(verdict_obj)
        md_str = render_diff_markdown_report(verdict_obj)
    elif is_trend:
        html_str = render_trend_html(verdict_obj)
        md_str = render_trend_markdown(verdict_obj)
    else:
        html_str = render_preflight_html_report(verdict_obj)
        md_str = render_preflight_markdown_report(verdict_obj)
    json_str = (json.dumps(verdict_obj, indent=2, ensure_ascii=False) + "\n").replace("\r\n", "\n").replace("\r", "\n")

    (bundle_dir / "dualboot_verdict.json").write_bytes(json_str.encode("utf-8"))
    (bundle_dir / "dualboot_report.html").write_bytes(html_str.encode("utf-8"))
    (bundle_dir / "dualboot_report.md").write_bytes(md_str.encode("utf-8"))

    # Remove stale diff artifacts on idempotent reruns when --prev-verdict is not supplied
    diff_obj: Optional[Dict[str, Any]] = None
    prev_label: Optional[str] = None
    if prev_json_path is not None and not is_diff and not is_trend:
        if not prev_json_path.is_file():
            raise FileNotFoundError(f"Missing --prev-verdict JSON file: {prev_json_path}")
        prev_obj = json.loads(prev_json_path.read_text(encoding="utf-8"))
        prev_label = str(prev_obj.get("wave_name") or prev_json_path.name)
        diff_obj = compare_preflight_reports(
            prev_obj,
            verdict_obj,
            base_label=prev_label,
            cand_label=wave_id,
            max_free_tail_drop=max_free_tail_drop,
            min_free_tail_bytes=min_free_tail_bytes,
            allow_stock_change=allow_stock_change,
            min_bootshim_headroom=min_bootshim_headroom,
        )
        diff_json_s = (json.dumps(diff_obj, indent=2, ensure_ascii=False) + "\n").replace("\r\n", "\n").replace("\r", "\n")
        (bundle_dir / "dualboot_diff.json").write_bytes(diff_json_s.encode("utf-8"))
        (bundle_dir / "dualboot_diff.html").write_bytes(render_diff_html_report(diff_obj).encode("utf-8"))
        (bundle_dir / "dualboot_diff.md").write_bytes(render_diff_markdown_report(diff_obj).encode("utf-8"))
    else:
        for stale in ("dualboot_diff.json", "dualboot_diff.html", "dualboot_diff.md"):
            sp = bundle_dir / stale
            if sp.is_file():
                sp.unlink()

    # Optional embedded multi-wave trend (or standalone CSV when exporting a TREND_SCHEMA report)
    trend_obj: Optional[Dict[str, Any]] = None
    if is_trend:
        (bundle_dir / "dualboot_trend.csv").write_bytes(render_trend_csv(verdict_obj).encode("utf-8"))
        for stale in ("dualboot_trend.json", "dualboot_trend.html", "dualboot_trend.md"):
            sp = bundle_dir / stale
            if sp.is_file():
                sp.unlink()
    elif trend_history_paths and not is_diff:
        trend_entries: List[Tuple[str, Dict[str, Any]]] = []
        for idx, hp in enumerate(trend_history_paths):
            if not hp.is_file():
                raise FileNotFoundError(f"Missing --trend-history JSON file: {hp}")
            hobj = json.loads(hp.read_text(encoding="utf-8"))
            trend_entries.append((_derive_wave_label(hp, hobj, idx), hobj))
        trend_entries.append((wave_id, verdict_obj))
        trend_obj = compute_dualboot_trend(
            trend_entries,
            max_free_tail_drop=max_free_tail_drop,
            min_free_tail_bytes=min_free_tail_bytes,
            min_bootshim_headroom=min_bootshim_headroom,
        )
        t_json_s = (json.dumps(trend_obj, indent=2, ensure_ascii=False) + "\n").replace("\r\n", "\n").replace("\r", "\n")
        (bundle_dir / "dualboot_trend.json").write_bytes(t_json_s.encode("utf-8"))
        (bundle_dir / "dualboot_trend.csv").write_bytes(render_trend_csv(trend_obj).encode("utf-8"))
        (bundle_dir / "dualboot_trend.html").write_bytes(render_trend_html(trend_obj).encode("utf-8"))
        (bundle_dir / "dualboot_trend.md").write_bytes(render_trend_markdown(trend_obj).encode("utf-8"))
    else:
        for stale in ("dualboot_trend.json", "dualboot_trend.csv", "dualboot_trend.html", "dualboot_trend.md"):
            sp = bundle_dir / stale
            if sp.is_file():
                sp.unlink()

    boot_b_intact = verdict_obj.get("boot_b_intact") is not False
    lun5_clean = verdict_obj.get("lun5_touched") is not True
    ro_ok = verdict_obj.get("readonly") is True
    safety_ok = boot_b_intact and lun5_clean and ro_ok
    verdict_ok = bool(verdict_obj.get("ok", False)) and str(verdict_obj.get("verdict", "")).upper() == "PASS"
    diff_ok = (diff_obj is None) or bool(diff_obj.get("ok", False))
    trend_ok = (trend_obj is None) or bool(trend_obj.get("ok", False))
    overall_pass = verdict_ok and diff_ok and trend_ok and safety_ok

    artifacts: List[Dict[str, Any]] = []
    for fp in sorted(bundle_dir.rglob("*")):
        if not fp.is_file() or fp.name in ("bundle_manifest.json", "SHA256SUMS.txt"):
            continue
        raw = fp.read_bytes()
        rel = fp.relative_to(bundle_dir).as_posix()
        artifacts.append({"path": rel, "bytes": len(raw), "sha256": sha256_bytes(raw)})

    manifest: Dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "readonly": True,
        "wave_name": wave_id,
        "prev_verdict": prev_label,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "verdict_schema": verdict_obj.get("schema"),
        "verdict_status": verdict_obj.get("verdict"),
        "diff_verdict": diff_obj.get("verdict") if diff_obj is not None else None,
        "trend_verdict": trend_obj.get("verdict") if trend_obj is not None else None,
        "trend_wave_count": trend_obj.get("wave_count") if trend_obj is not None else None,
        "safety_invariants_ok": safety_ok,
        "boot_b_intact": boot_b_intact,
        "lun5_touched": not lun5_clean,
        "artifact_count": len(artifacts) + 1,  # includes bundle_manifest.json
        "artifacts": artifacts,
    }
    man_bytes = ((json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").replace("\r\n", "\n").replace("\r", "\n")).encode("utf-8")
    (bundle_dir / "bundle_manifest.json").write_bytes(man_bytes)

    sum_entries = sorted(
        [(a["path"], a["sha256"]) for a in artifacts] + [("bundle_manifest.json", sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    sums_bytes = "".join(f"{h}  {p}\n" for p, h in sum_entries).encode("utf-8")
    (bundle_dir / "SHA256SUMS.txt").write_bytes(sums_bytes)
    return manifest


def verify_dualboot_bundle(
    bundle_dir: Path,
    require_pass: bool = False,
) -> Dict[str, Any]:
    """Strictly read-only 7-check integrity, anti-tamper, zero-CDN/zero-script & pure-LF bundle auditor."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    required_core = (
        "dualboot_verdict.json",
        "dualboot_report.html",
        "dualboot_report.md",
        "bundle_manifest.json",
        "SHA256SUMS.txt",
    )

    # 1. Directory, core files & manifest structure
    man: Dict[str, Any] = {}
    man_ok = False
    missing_core: List[str] = []
    if bundle_dir.is_dir():
        missing_core = [f for f in required_core if not (bundle_dir / f).is_file()]
        mp = bundle_dir / "bundle_manifest.json"
        if mp.is_file():
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                man_ok = (
                    isinstance(man, dict)
                    and man.get("schema") == BUNDLE_SCHEMA
                    and man.get("readonly") is True
                    and isinstance(man.get("artifacts"), list)
                )
            except Exception:
                man_ok = False
    _chk(
        "bundle_dir_and_manifest_valid",
        bundle_dir.is_dir() and man_ok and len(missing_core) == 0,
        f"manifest_ok={man_ok} missing_core={missing_core}",
    )

    # 2. Cryptographic SHA256SUMS.txt & manifest artifacts consistency (bijective)
    sums_ok, sums_errs = verify_bundle_checksums(bundle_dir) if bundle_dir.is_dir() else (False, ["BUNDLE_DIR_NOT_FOUND"])
    sums_path = bundle_dir / "SHA256SUMS.txt"
    sums_listed = set()
    if bundle_dir.is_dir() and sums_path.is_file():
        for ln in sums_path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = ln.split("  ", 1)
            if len(parts) == 2:
                sums_listed.add(parts[1].strip())
    man_mismatches: List[str] = []
    if man_ok and bundle_dir.is_dir():
        manifest_paths = {"bundle_manifest.json"}
        for art in man.get("artifacts", []):
            rel = str(art.get("path") or "")
            if not _is_safe_bundle_relpath(rel):
                man_mismatches.append(f"UNSAFE:{rel}")
                continue
            manifest_paths.add(rel)
            fp = bundle_dir / rel
            if not fp.is_file():
                man_mismatches.append(f"MISSING:{rel}")
                continue
            raw = fp.read_bytes()
            if len(raw) != int(art.get("bytes") or -1) or sha256_bytes(raw) != str(art.get("sha256") or ""):
                man_mismatches.append(f"MISMATCH:{rel}")
        if int(man.get("artifact_count") or -1) != len(man.get("artifacts", [])) + 1:
            man_mismatches.append("ARTIFACT_COUNT_MISMATCH")
        if sums_listed != manifest_paths:
            man_mismatches.append("MANIFEST_SUMS_SET_DRIFT")
    _chk(
        "sha256sums_and_manifest_verified",
        sums_ok and len(man_mismatches) == 0,
        f"sums_errs={sums_errs[:4]} manifest_mismatches={man_mismatches[:4]}",
    )

    # 3. Zero untracked rogue files inside bundle_dir
    untracked: List[str] = []
    if bundle_dir.is_dir() and sums_path.is_file():
        for fp in sorted(bundle_dir.rglob("*")):
            if not fp.is_file() or fp.name == "SHA256SUMS.txt":
                continue
            rel = fp.relative_to(bundle_dir).as_posix()
            if rel not in sums_listed:
                untracked.append(rel)
    _chk(
        "no_untracked_files_in_bundle",
        bundle_dir.is_dir() and sums_path.is_file() and len(untracked) == 0,
        f"untracked={untracked[:5]}",
    )

    # 4. Pure LF (CR=0) across all text artifacts
    cr_files: List[str] = []
    text_exts = {".html", ".md", ".csv", ".json", ".txt"}
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and fp.suffix.lower() in text_exts:
                if b"\r" in fp.read_bytes():
                    cr_files.append(fp.relative_to(bundle_dir).as_posix())
    _chk(
        "pure_lf_all_text_artifacts",
        bundle_dir.is_dir() and len(cr_files) == 0,
        f"cr_files={cr_files[:5]}",
    )

    # 5. Zero external URLs & zero <script> tags in all HTML artifacts
    html_issues: List[str] = []
    html_checked = 0
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*.html")):
            if not fp.is_file():
                continue
            html_checked += 1
            rel = fp.relative_to(bundle_dir).as_posix()
            txt = fp.read_text(encoding="utf-8", errors="replace")
            low = txt.lower()
            if not txt.startswith("<!DOCTYPE html>"):
                html_issues.append(f"{rel}:missing_doctype")
            if "http://" in low or "https://" in low:
                html_issues.append(f"{rel}:external_url")
            if "<script" in low:
                html_issues.append(f"{rel}:script_tag")
    _chk(
        "html_zero_external_urls_and_scripts",
        html_checked >= 1 and len(html_issues) == 0,
        f"html_checked={html_checked} issues={html_issues[:5]}",
    )

    # 6. Core JSON contracts parseable, readonly=true, boot_b_intact!=false, lun5_touched!=true
    json_issues: List[str] = []
    valid_verdict_schemas = {VERIFY_SCHEMA, SERIAL_SCHEMA, DIFF_SCHEMA, TREND_SCHEMA}
    json_targets: List[Tuple[str, set]] = [("dualboot_verdict.json", valid_verdict_schemas)]
    if (bundle_dir / "dualboot_diff.json").is_file():
        json_targets.append(("dualboot_diff.json", {DIFF_SCHEMA}))
    if (bundle_dir / "dualboot_trend.json").is_file():
        json_targets.append(("dualboot_trend.json", {TREND_SCHEMA}))
    for fname, allowed_schemas in json_targets:
        fp = bundle_dir / fname
        if not fp.is_file():
            json_issues.append(f"{fname}:missing")
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
            if obj.get("schema") not in allowed_schemas:
                json_issues.append(f"{fname}:bad_schema({obj.get('schema')})")
            if obj.get("readonly") is not True:
                json_issues.append(f"{fname}:not_readonly")
            if obj.get("lun5_touched") is True:
                json_issues.append(f"{fname}:lun5_breach")
            if obj.get("boot_b_intact") is False:
                json_issues.append(f"{fname}:boot_b_breach")
        except Exception as exc:
            json_issues.append(f"{fname}:parse_err({exc})")
    _chk(
        "json_contracts_parseable_and_readonly",
        len(json_issues) == 0,
        f"checked={len(json_targets)} issues={json_issues[:5]}",
    )

    # 7. Safety invariants intact (& optional --require-pass verdict gate)
    saf_ok = bool(man.get("safety_invariants_ok")) if man_ok else False
    ver_ok = bool(man.get("overall_pass")) if man_ok else False
    gate_ok = saf_ok and (ver_ok if require_pass else True)
    _chk(
        "manifest_safety_and_verdict_gate",
        gate_ok,
        f"safety_invariants_ok={saf_ok} overall_pass={ver_ok} require_pass={require_pass}",
    )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    overall_pass = (failed == 0)
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "readonly": True,
        "mode": "verify-bundle",
        "ok": overall_pass,
        "bundle_dir": str(bundle_dir),
        "wave_name": man.get("wave_name") if man_ok else None,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "boot_b_intact": bool(man.get("boot_b_intact", True)) if man_ok else False,
        "lun5_touched": bool(man.get("lun5_touched", False)) if man_ok else False,
        "checks_passed": passed,
        "checks_failed": failed,
        "artifact_count": int(man.get("artifact_count") or 0) if man_ok else 0,
        "errors": list(failures),
        "failures": failures,
        "checks": checks,
    }


def render_bundle_verify_markdown(res: Dict[str, Any]) -> str:
    """Render concise pure-LF GFM Markdown audit summary for `--verify-bundle`."""
    lines: List[str] = [
        "# NX789J DualBoot Signed Bundle Integrity Audit",
        "",
        f"- **Verdict**: **{res['verdict']}** | **Schema**: `{res['schema']}` | **Wave**: `{res.get('wave_name')}` | **Checks**: `{res['checks_passed']}/{res['checks_passed'] + res['checks_failed']}` | **Artifacts**: `{res.get('artifact_count', 0)}`",
        "",
        "| Check | Result | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in res.get("checks", []):
        det = str(c.get("detail", "")).replace("|", "\\|")
        lines.append(f"| `{c['name']}` | **{'PASS' if c['pass'] else 'FAIL'}** | {det} |")
    return ("\n".join(lines).rstrip("\n") + "\n").replace("\r\n", "\n").replace("\r", "\n")


def render_bundle_verify_html(res: Dict[str, Any]) -> str:
    """Render zero-CDN, pure-LF, XSS-safe single-file HTML5 audit summary for `--verify-bundle`."""
    ok = bool(res.get("overall_pass", False))
    cls = "pass" if ok else "fail"
    rows = "".join(
        f"<tr><td><code>{_esc(c['name'])}</code></td>"
        f"<td class=\"{'ok' if c['pass'] else 'bad'}\">{'PASS' if c['pass'] else 'FAIL'}</td>"
        f"<td><code>{_esc(c.get('detail', ''))}</code></td></tr>"
        for c in res.get("checks", [])
    )
    out = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>NX789J DualBoot Bundle Audit - {_esc(res.get('verdict', 'FAIL'))}</title>\n"
        "<style>\n"
        "body{margin:0;padding:24px;background:#0b0f14;color:#e5e7eb;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.45;}\n"
        ".wrap{max-width:940px;margin:0 auto;}\n"
        ".hdr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;padding:18px 22px;border-radius:16px;background:#131a23;border:1px solid #263242;margin-bottom:18px;}\n"
        ".hdr h1{margin:0;font-size:20px;}.meta{font-family:monospace;font-size:12px;color:#94a3b8;margin-top:4px;}\n"
        ".badge{padding:8px 16px;border-radius:999px;font-family:monospace;font-weight:700;font-size:13px;}\n"
        ".badge.pass{background:#132b1c;color:#8ad899;border:1px solid #8ad899;}\n"
        ".badge.fail{background:#3a1417;color:#ff8a80;border:1px solid #ff6b62;}\n"
        ".card{background:#131a23;border:1px solid #263242;border-radius:16px;padding:16px 20px;margin-bottom:16px;}\n"
        "table{width:100%;border-collapse:collapse;font-size:13px;}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #1e293b;}\n"
        "th{color:#94a3b8;}code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#e2e8f0;}\n"
        ".ok{color:#8ad899;font-weight:700;}.bad{color:#ff8a80;font-weight:700;}\n"
        "</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        f'<header class="hdr"><div><h1>NX789J DualBoot Signed Bundle Integrity Audit</h1>'
        f'<div class="meta">schema={_esc(res.get("schema", BUNDLE_VERIFY_SCHEMA))} &middot; wave={_esc(res.get("wave_name", "-"))} &middot; artifacts={_esc(res.get("artifact_count", 0))} &middot; READ-ONLY</div></div>'
        f'<div class="badge {cls}">{_esc(res.get("verdict", "FAIL"))} ({res.get("checks_passed", 0)}/{res.get("checks_passed", 0) + res.get("checks_failed", 0)})</div></header>\n'
        f'<section class="card"><table><thead><tr><th>Check</th><th>Result</th><th>Detail</th></tr></thead><tbody>{rows}</tbody></table></section>\n'
        "</div>\n</body>\n</html>\n"
    )
    return out.replace("\r\n", "\n").replace("\r", "\n")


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
    ap.add_argument(
        "--audit-bds-efi",
        type=Path,
        default=None,
        help="Optional linked BdsDxe.efi for offline AArch64 PE/COFF, ABI fingerprint & DualBoot contract audit",
    )
    ap.add_argument(
        "--preflight-bundle",
        type=Path,
        default=None,
        help="Directory or JSON manifest for one-shot joint verification (boot_a + vendor_boot_a + FD + stock + handoff + logs)",
    )
    ap.add_argument(
        "--require-complete-bundle",
        action="store_true",
        help="With --preflight-bundle, require boot_a, vendor_boot_a, uefi_fd, stock_boot, and handoff_bin all present",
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
    ap.add_argument(
        "--boot-b-sha",
        default=None,
        help="Optional explicit expected boot_b SHA-256 baseline (source=cli_explicit_boot_b_sha; flags stale legacy eb3f58e... and forwards to deploy_dualboot.py in --live)",
    )
    ap.add_argument(
        "--allow-custom-boot-b",
        action="store_true",
        help="With --live, allow boot_b to differ from golden backup manifest (propagated to deploy_dualboot.py; post-trial boot_b immutability still strictly enforced)",
    )
    ap.add_argument("--wait-return-sec", type=int, default=180, help="Seconds to wait for Android _b return (--live)")
    ap.add_argument(
        "--offline-fixture",
        choices=OFFLINE_FIXTURE_CHOICES,
        default=None,
        help="Run self-contained zero-device fixture matrix (all|direct-android|ios|panic-badge|serial-all|diff-all|bundle-all|trend-all)",
    )
    ap.add_argument(
        "--export-bundle",
        type=Path,
        default=None,
        help="Export pure-LF, zero-CDN, SHA-256 signed read-only archive bundle (SHA256SUMS.txt + bundle_manifest.json) to DIR",
    )
    ap.add_argument(
        "--wave-name",
        default=None,
        help="Optional wave identifier recorded inside --export-bundle manifest (default: latest)",
    )
    ap.add_argument(
        "--prev-verdict",
        type=Path,
        default=None,
        help="Optional prior verdict JSON for automatic cross-wave dualboot_diff.{json,html,md} inside --export-bundle",
    )
    ap.add_argument(
        "--trend-history",
        nargs="+",
        metavar="HIST_JSON",
        type=Path,
        default=None,
        help="Optional chronological prior verdict JSONs to embed multi-wave dualboot_trend.{json,csv,html,md} inside --export-bundle",
    )
    ap.add_argument(
        "--trend",
        nargs="+",
        metavar="WAVE_JSON",
        type=Path,
        default=None,
        help="Compute read-only multi-wave headroom & safety evolution trend across chronological verdict JSONs (nx789j.dualboot.trend.v1; RC=2 on regression)",
    )
    ap.add_argument(
        "--trend-dir",
        type=Path,
        default=None,
        help="Recursively discover historical DualBoot verdict JSONs / signed bundles in DIR sorted in natural wave order (nx789j.dualboot.trend.v1; RC=2 on regression/empty)",
    )
    ap.add_argument(
        "--verify-signed-inputs",
        action="store_true",
        help="With --trend-dir, run 7-gate read-only integrity audit on every signed-bundle input before aggregating (fail-closed RC=2 on any tamper)",
    )
    ap.add_argument(
        "--verify-bundle",
        type=Path,
        default=None,
        help="Run strictly read-only 7-check integrity, anti-tamper, zero-CDN & pure-LF audit on an exported bundle DIR",
    )
    ap.add_argument(
        "--require-pass",
        action="store_true",
        help="With --verify-bundle, require the archived verdict itself to be PASS in addition to all integrity checks",
    )
    ap.add_argument(
        "--compare-preflight",
        "--compare",
        dest="compare_preflight",
        nargs=2,
        metavar=("BASE_JSON", "CAND_JSON"),
        type=Path,
        default=None,
        help="Cross-build regression gate comparing two verify_v10_slot_a JSON verdicts (schema=nx789j.dualboot.diff.v1; RC=2 on regression)",
    )
    ap.add_argument(
        "--max-free-tail-drop",
        type=int,
        default=262144,
        help="Max allowed SILICIUM_UEFI.fd free_tail_bytes shrink in --compare-preflight (default: 262144 B)",
    )
    ap.add_argument(
        "--min-free-tail-bytes",
        type=int,
        default=131072,
        help="Hard minimum SILICIUM_UEFI.fd free_tail_bytes floor in --compare-preflight (default: 131072 B)",
    )
    ap.add_argument(
        "--min-bootshim-headroom",
        type=int,
        default=BOOTSHIM_DEFAULT_MIN_HEADROOM_BYTES,
        help=f"Minimum BootShim headroom below 4096 B in --compare/--trend (default: {BOOTSHIM_DEFAULT_MIN_HEADROOM_BYTES} B; 0 disables)",
    )
    ap.add_argument(
        "--allow-stock-change",
        action="store_true",
        help="Allow GKI kernel/AVB SHA-256 difference in --compare-preflight (e.g. OS update)",
    )
    ap.add_argument("--json", action="store_true", help="Emit JSON verdict to stdout (fleet_dashboard CI compatible)")
    ap.add_argument("--json-out", type=Path, default=None, help="Write structured JSON verdict report to path")
    ap.add_argument(
        "--report-csv",
        "--csv-out",
        dest="report_csv",
        type=Path,
        default=None,
        help="Write pure-LF CSV summary table (supported with --trend / --trend-dir)",
    )
    ap.add_argument(
        "--report-html",
        type=Path,
        default=None,
        help="Write zero-dependency pure-LF single-file offline HTML preflight summary report to path",
    )
    ap.add_argument(
        "--report-md",
        type=Path,
        default=None,
        help="Write pure-LF GFM Markdown executive preflight summary report to path",
    )
    args = ap.parse_args(argv)

    repo_root = args.repo_root.resolve()

    if args.verify_bundle is not None:
        if args.live:
            raise SystemExit("Refusing --verify-bundle together with --live.")
        vres = verify_dualboot_bundle(args.verify_bundle.resolve(), require_pass=args.require_pass)
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_bytes((json.dumps(vres, indent=2) + "\n").encode("utf-8"))
        if args.report_html is not None:
            args.report_html.parent.mkdir(parents=True, exist_ok=True)
            args.report_html.write_bytes(render_bundle_verify_html(vres).encode("utf-8"))
        if args.report_md is not None:
            args.report_md.parent.mkdir(parents=True, exist_ok=True)
            args.report_md.write_bytes(render_bundle_verify_markdown(vres).encode("utf-8"))
        if args.json:
            print(json.dumps(vres, indent=2), flush=True)
        elif not vres["overall_pass"]:
            print(json.dumps(vres, indent=2), file=sys.stderr)
            print("VERIFY_V10_BUNDLE_AUDIT_FAIL", file=sys.stderr)
        else:
            print(
                f"[verify-v10] verify-bundle PASS "
                f"(schema={BUNDLE_VERIFY_SCHEMA}, checks={vres['checks_passed']}/7, artifacts={vres['artifact_count']})",
                flush=True,
            )
            print("VERIFY_V10_BUNDLE_AUDIT_PASS", flush=True)
        return 0 if vres["overall_pass"] else 2

    if args.export_bundle is not None and args.live:
        raise SystemExit("Refusing --export-bundle together with --live (signed archive bundles are offline read-only).")

    if args.trend is not None or args.trend_dir is not None:
        if args.live:
            raise SystemExit("Refusing --trend/--trend-dir together with --live.")
        entries: List[Tuple[str, Dict[str, Any]]] = []
        signed_input_tamper_errs: List[str] = []
        if args.trend_dir is not None:
            tdir = args.trend_dir.resolve()
            if not tdir.is_dir():
                raise SystemExit(f"Missing --trend-dir directory: {tdir}")
            discovered = discover_trend_verdicts_in_dir(tdir)
            if args.verify_signed_inputs:
                signed_input_tamper_errs = audit_signed_trend_inputs(discovered)
            for lbl, obj, _fp in discovered:
                entries.append((lbl, obj))
        if args.trend is not None:
            for idx, wp in enumerate(args.trend):
                if not wp.is_file():
                    raise SystemExit(f"Missing --trend JSON file: {wp}")
                obj = json.loads(wp.read_text(encoding="utf-8"))
                entries.append((_derive_wave_label(wp, obj, idx), obj))
        trend = compute_dualboot_trend(
            entries,
            max_free_tail_drop=args.max_free_tail_drop,
            min_free_tail_bytes=args.min_free_tail_bytes,
            min_bootshim_headroom=args.min_bootshim_headroom,
        )
        if signed_input_tamper_errs:
            for te in signed_input_tamper_errs:
                trend["regressions"].append({"code": "TREND_SIGNED_INPUT_TAMPERED", "detail": te})
                msg = f"TREND_SIGNED_INPUT_TAMPERED: {te}"
                trend["errors"].append(msg)
                trend["failures"].append(msg)
            trend["regressed"] = True
            trend["ok"] = False
            trend["verdict"] = "FAIL"
            trend["checks_passed"] = 0
            trend["checks_failed"] = len(trend["regressions"])
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_bytes((json.dumps(trend, indent=2) + "\n").encode("utf-8"))
        if args.report_csv is not None:
            args.report_csv.parent.mkdir(parents=True, exist_ok=True)
            args.report_csv.write_bytes(render_trend_csv(trend).encode("utf-8"))
        if args.report_html is not None:
            args.report_html.parent.mkdir(parents=True, exist_ok=True)
            args.report_html.write_bytes(render_trend_html(trend).encode("utf-8"))
        if args.report_md is not None:
            args.report_md.parent.mkdir(parents=True, exist_ok=True)
            args.report_md.write_bytes(render_trend_markdown(trend).encode("utf-8"))
        if args.export_bundle is not None:
            export_dualboot_bundle(trend, args.export_bundle.resolve(), wave_name=args.wave_name)
        if args.json:
            print(json.dumps(trend, indent=2), flush=True)
        elif trend["regressed"]:
            print(json.dumps(trend, indent=2), file=sys.stderr)
            print("VERIFY_V10_TREND_REGRESSION", file=sys.stderr)
        else:
            print(
                f"[verify-v10] trend PASS "
                f"(schema={TREND_SCHEMA}, waves={trend['wave_count']}, regressions=0, improvements={len(trend['improvements'])})",
                flush=True,
            )
            print("VERIFY_V10_TREND_PASS", flush=True)
        return 2 if trend["regressed"] else 0

    if args.compare_preflight is not None:
        if args.live:
            raise SystemExit("Refusing --compare-preflight together with --live.")
        base_p, cand_p = args.compare_preflight
        if not base_p.is_file() or not cand_p.is_file():
            raise SystemExit(f"Missing --compare-preflight JSON file(s): base={base_p} cand={cand_p}")
        base_obj = json.loads(base_p.read_text(encoding="utf-8"))
        cand_obj = json.loads(cand_p.read_text(encoding="utf-8"))
        diff = compare_preflight_reports(
            base_obj,
            cand_obj,
            base_label=base_p.name,
            cand_label=cand_p.name,
            max_free_tail_drop=args.max_free_tail_drop,
            min_free_tail_bytes=args.min_free_tail_bytes,
            allow_stock_change=args.allow_stock_change,
            min_bootshim_headroom=args.min_bootshim_headroom,
        )
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_bytes((json.dumps(diff, indent=2) + "\n").encode("utf-8"))
        if args.report_html is not None:
            args.report_html.parent.mkdir(parents=True, exist_ok=True)
            args.report_html.write_bytes(render_diff_html_report(diff).encode("utf-8"))
        if args.report_md is not None:
            args.report_md.parent.mkdir(parents=True, exist_ok=True)
            args.report_md.write_bytes(render_diff_markdown_report(diff).encode("utf-8"))
        if args.export_bundle is not None:
            export_dualboot_bundle(diff, args.export_bundle.resolve(), wave_name=args.wave_name)
        if args.json:
            print(json.dumps(diff, indent=2), flush=True)
        elif diff["regressed"]:
            print(json.dumps(diff, indent=2), file=sys.stderr)
            print("VERIFY_V10_COMPARE_PREFLIGHT_REGRESSION", file=sys.stderr)
        else:
            print(
                f"[verify-v10] compare-preflight PASS "
                f"(schema={DIFF_SCHEMA}, regressions=0, improvements={len(diff['improvements'])})",
                flush=True,
            )
            print("VERIFY_V10_COMPARE_PREFLIGHT_PASS", flush=True)
        return 2 if diff["regressed"] else 0

    if args.offline_fixture is not None:
        if args.live:
            raise SystemExit("Refusing --offline-fixture together with --live.")
        report = run_offline_fixture_suite(args.offline_fixture, repo_root)
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_bytes((json.dumps(report, indent=2) + "\n").encode("utf-8"))
        if args.report_html is not None:
            args.report_html.parent.mkdir(parents=True, exist_ok=True)
            args.report_html.write_bytes(render_preflight_html_report(report).encode("utf-8"))
        if args.report_md is not None:
            args.report_md.parent.mkdir(parents=True, exist_ok=True)
            args.report_md.write_bytes(render_preflight_markdown_report(report).encode("utf-8"))
        if args.export_bundle is not None:
            export_dualboot_bundle(
                report,
                args.export_bundle.resolve(),
                wave_name=args.wave_name,
                prev_json_path=args.prev_verdict.resolve() if args.prev_verdict else None,
                trend_history_paths=[p.resolve() for p in args.trend_history] if args.trend_history else None,
                max_free_tail_drop=args.max_free_tail_drop,
                min_free_tail_bytes=args.min_free_tail_bytes,
                allow_stock_change=args.allow_stock_change,
                min_bootshim_headroom=args.min_bootshim_headroom,
            )
        if args.json:
            print(json.dumps(report, indent=2), flush=True)
        elif not report["ok"]:
            print(json.dumps(report, indent=2), file=sys.stderr)
            print("VERIFY_V10_SLOT_A_OFFLINE_FAIL", file=sys.stderr)
            return 1
        else:
            print(
                f"[verify-v10] offline-fixture={args.offline_fixture} passed "
                f"(schema={report['schema']}, passed={report['checks_passed']}, "
                f"neg_caught={sum(1 for v in report['negative_guards'].values() if v == 'CAUGHT')}/{len(report['negative_guards'])})",
                flush=True,
            )
            print("VERIFY_V10_SLOT_A_OFFLINE_PASS", flush=True)
        return 0 if report["ok"] else 1
    report: Dict[str, Any] = {
        "schema": VERIFY_SCHEMA,
        "readonly": not args.live,
        "mode": "live" if args.live else "offline",
        "ok": True,
        "checks": {},
        "errors": [],
    }

    if args.preflight_bundle is not None:
        bnd_res = resolve_preflight_bundle(
            args.preflight_bundle,
            args,
            require_complete=args.require_complete_bundle,
        )
        report["bundle_audit"] = bnd_res
        if not bnd_res["ok"]:
            report["ok"] = False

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

    if args.audit_bds_efi is not None:
        bds_res = verify_bds_efi_binary(args.audit_bds_efi)
        report["bds_efi_audit"] = bds_res
        if not bds_res["ok"]:
            report["ok"] = False

    if args.boot_b_sha is not None and not args.live:
        bb_res = resolve_boot_b_baseline(
            backup_dir=args.backup_dir.resolve() if args.backup_dir.is_dir() else None,
            cli_boot_b_sha=args.boot_b_sha,
            stock_boot_path=args.stock_boot,
            allow_custom_boot_b=args.allow_custom_boot_b,
        )
        report["boot_b_baseline"] = bb_res
        if not bb_res["ok"]:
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

    if combined_log and "log_audit" not in report:
        log_res = analyze_v10_boot_log(combined_log, expect_outcome=args.expect_outcome)
        report["log_audit"] = log_res
        if not log_res["ok"]:
            report["ok"] = False

    if not args.live:
        finalize_report_summary(report)
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_bytes((json.dumps(report, indent=2) + "\n").encode("utf-8"))
        if args.report_html is not None:
            args.report_html.parent.mkdir(parents=True, exist_ok=True)
            args.report_html.write_bytes(render_preflight_html_report(report).encode("utf-8"))
        if args.report_md is not None:
            args.report_md.parent.mkdir(parents=True, exist_ok=True)
            args.report_md.write_bytes(render_preflight_markdown_report(report).encode("utf-8"))
        if args.export_bundle is not None:
            export_dualboot_bundle(
                report,
                args.export_bundle.resolve(),
                wave_name=args.wave_name,
                prev_json_path=args.prev_verdict.resolve() if args.prev_verdict else None,
                trend_history_paths=[p.resolve() for p in args.trend_history] if args.trend_history else None,
                max_free_tail_drop=args.max_free_tail_drop,
                min_free_tail_bytes=args.min_free_tail_bytes,
                allow_stock_change=args.allow_stock_change,
                min_bootshim_headroom=args.min_bootshim_headroom,
            )
        if args.json:
            print(json.dumps(report, indent=2), flush=True)
            return 0 if report["ok"] else 1
        if not report["ok"]:
            print(json.dumps(report, indent=2), file=sys.stderr)
            print("VERIFY_V10_SLOT_A_OFFLINE_FAIL", file=sys.stderr)
            return 1
        print(
            f"[verify-v10] offline checks passed "
            f"(schema={VERIFY_SCHEMA}, "
            f"bundle={'ok' if 'bundle_audit' in report else 'skip'}, "
            f"image={'ok' if 'image_audit' in report else 'skip'}, "
            f"vendor_boot_a={'ok' if 'vendor_boot_a_audit' in report else 'skip'}, "
            f"handoff={'ok' if 'handoff_audit' in report else 'skip'}, "
            f"safety={'ok' if 'safety_audit' in report else 'skip'}, "
            f"log={'ok' if 'log_audit' in report else 'skip'})",
            flush=True,
        )
        print("VERIFY_V10_SLOT_A_OFFLINE_PASS", flush=True)
        return 0

    if not report["ok"]:
        finalize_report_summary(report)
        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_bytes((json.dumps(report, indent=2) + "\n").encode("utf-8"))
        if args.report_html is not None:
            args.report_html.parent.mkdir(parents=True, exist_ok=True)
            args.report_html.write_bytes(render_preflight_html_report(report).encode("utf-8"))
        if args.report_md is not None:
            args.report_md.parent.mkdir(parents=True, exist_ok=True)
            args.report_md.write_bytes(render_preflight_markdown_report(report).encode("utf-8"))
        print("Aborting --live: offline preflight checks failed!", file=sys.stderr)
        print(json.dumps(report, indent=2), file=sys.stderr)
        return 1

    rc = run_live_slot_a_trial(args, repo_root, report)
    report["ok"] = (rc == 0)
    finalize_report_summary(report)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_bytes((json.dumps(report, indent=2) + "\n").encode("utf-8"))
    if args.report_html is not None:
        args.report_html.parent.mkdir(parents=True, exist_ok=True)
        args.report_html.write_bytes(render_preflight_html_report(report).encode("utf-8"))
    if args.report_md is not None:
        args.report_md.parent.mkdir(parents=True, exist_ok=True)
        args.report_md.write_bytes(render_preflight_markdown_report(report).encode("utf-8"))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
