#!/usr/bin/env python3
"""Build a self-contained NX789J Route-1 Dual-Boot boot.img from YOUR OWN Android boot.img.

Works with any RedMagic 10 Pro (NX789J, SM8750) Android boot image (stock GKI or
Magisk/KernelSU-patched) on Linux / WSL2:
  1. Parses your --stock-boot (Android boot header v3/v4), extracts & decompresses your
     ARM64 Linux kernel Image, reads its exact image_size (including .bss), and preserves
     any ramdisk, os_version, cmdline, and AVB0/AVBf footer automatically.
  2. Either builds DualBoot SILICIUM_UEFI.fd from source (--uefi-dir + --mu-dir) by cleanly
     overlaying dualboot/uefi/BootManagerLib/ (and restoring your UEFI tree afterward),
     or reuses a previously built DualBoot SILICIUM_UEFI.fd (--uefi-fd) for 2-second repacks.
  3. Compiles BootShim.Dualboot.S + charger_probe.c parameterized for your kernel's exact
     ANDROID_KERNEL_BYTES and ANDROID_IMAGE_SIZE, then packs and verifies the output boot.img.

SPDX-License-Identifier: BSD-2-Clause-Patent
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Optional, Tuple

ANDROID_MAGIC = b"ANDROID!"
ARM64_IMAGE_MAGIC = b"ARM\x64"
PAGE_SIZE = 4096
FD_BASE = 0xA7100000
FD_SIZE = 0x300000
ANDROID_KERNEL_OFFSET = 0x400000
ANDROID_TARGET_PA = 0xA8000000
KERNEL_WIN_END = 0xB8000000
MAX_BOOT_PARTITION_BYTES = 96 * 1024 * 1024
BOOTSHIM_MAX_BYTES = 0x1000
BOOTSHIM_WARN_HEADROOM_BYTES = 128


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def find_tool(explicit: Optional[str], candidates: Tuple[str, ...]) -> str:
    if explicit:
        p = shutil.which(explicit) or (explicit if Path(explicit).is_file() else None)
        if not p:
            raise SystemExit(f"Required tool not found: {explicit}")
        return p
    for c in candidates:
        p = shutil.which(c)
        if p:
            return p
    raise SystemExit(f"Required tool not found on PATH (tried: {', '.join(candidates)})")


def extract_arm64_kernel(raw: bytes) -> bytes:
    if len(raw) >= 0x40 and raw[0x38:0x3C] == ARM64_IMAGE_MAGIC:
        return raw
    if raw[:2] == b"\x1f\x8b":
        dec = gzip.decompress(raw)
        if len(dec) >= 0x40 and dec[0x38:0x3C] == ARM64_IMAGE_MAGIC:
            return dec
        raise SystemExit("Decompressed gzip kernel does not contain ARM64 Image magic ('ARMd' @ 0x38).")
    if raw[:4] in (b"\x02\x21\x4c\x18", b"\x04\x22\x4d\x18"):
        lz4 = shutil.which("lz4")
        if not lz4:
            raise SystemExit("Kernel in --stock-boot is LZ4-compressed; please install `lz4` (e.g. apt install lz4).")
        p = subprocess.run([lz4, "-dc"], input=raw, capture_output=True, check=True)
        dec = p.stdout
        if len(dec) >= 0x40 and dec[0x38:0x3C] == ARM64_IMAGE_MAGIC:
            return dec
        raise SystemExit("Decompressed LZ4 kernel does not contain ARM64 Image magic ('ARMd' @ 0x38).")
    raise SystemExit(
        "Unrecognized kernel format inside --stock-boot (expected raw ARM64 Image, gzip, or lz4; "
        f"first 8 bytes={raw[:8].hex()})."
    )


def parse_android_boot(boot_bytes: bytes) -> dict:
    if len(boot_bytes) < PAGE_SIZE or boot_bytes[:8] != ANDROID_MAGIC:
        raise SystemExit("Input --stock-boot is not a valid Android boot image (missing 'ANDROID!' magic).")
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
    ) = struct.unpack_from("<8s9I", boot_bytes, 0)
    if header_version not in (3, 4):
        raise SystemExit(
            f"Unsupported Android boot header_version={header_version} (NX789J uses v3/v4)."
        )
    cmdline = boot_bytes[44 : 44 + 1536]
    kernel_off = PAGE_SIZE
    ramdisk_off = kernel_off + align_up(kernel_size, PAGE_SIZE)
    if ramdisk_off + ramdisk_size > len(boot_bytes):
        raise SystemExit("Truncated --stock-boot: kernel/ramdisk extends past end of file.")

    kernel_raw = boot_bytes[kernel_off : kernel_off + kernel_size]
    ramdisk_raw = boot_bytes[ramdisk_off : ramdisk_off + ramdisk_size] if ramdisk_size > 0 else b""
    kern_image = extract_arm64_kernel(kernel_raw)

    kern_text_off, kern_img_size, kern_flags = struct.unpack_from("<QQQ", kern_image, 0x08)
    if kern_text_off != 0:
        raise SystemExit(
            f"Unsupported ARM64 kernel text_offset={kern_text_off:#x} (DualBoot requires text_offset == 0)."
        )
    if (kern_flags & 1) != 0:
        raise SystemExit(
            f"Unsupported big-endian ARM64 kernel (flags={kern_flags:#x}, bit 0 set)."
        )
    if kern_img_size < len(kern_image):
        kern_img_size = align_up(len(kern_image), 0x10000)
    else:
        kern_img_size = align_up(kern_img_size, 0x10000)
    if ANDROID_TARGET_PA + kern_img_size > KERNEL_WIN_END:
        raise SystemExit(
            f"ARM64 kernel image_size ({kern_img_size:#x}) exceeds 256 MiB Kernel window [0xA8000000, 0xB8000000)."
        )

    avb_info = None
    if len(boot_bytes) >= 64 and boot_bytes[-64:-60] == b"AVBf":
        ver_maj, ver_min, orig_sz, vbmeta_off, vbmeta_sz, _res = struct.unpack_from(">IIQQQQ", boot_bytes, len(boot_bytes) - 60)
        if (
            vbmeta_off >= PAGE_SIZE
            and vbmeta_off + vbmeta_sz <= len(boot_bytes) - 64
            and boot_bytes[vbmeta_off : vbmeta_off + 4] == b"AVB0"
        ):
            avb_info = {
                "version": f"{ver_maj}.{ver_min}",
                "orig_size": orig_sz,
                "vbmeta_offset": vbmeta_off,
                "vbmeta_size": vbmeta_sz,
            }

    return {
        "header_version": header_version,
        "header_size": header_size,
        "os_version": os_version,
        "cmdline": cmdline,
        "kernel_raw_size": kernel_size,
        "kernel_image": kern_image,
        "kernel_image_size": kern_img_size,
        "ramdisk": ramdisk_raw,
        "avb": avb_info,
        "total_size": len(boot_bytes),
    }


def pack_android_boot_v3_v4(
    kernel_gz: bytes,
    ramdisk: bytes,
    header_version: int,
    os_version: int,
    cmdline_1536: bytes,
) -> bytes:
    if header_version == 4:
        hdr = struct.pack(
            "<8s9I1536sI",
            ANDROID_MAGIC,
            len(kernel_gz),
            len(ramdisk),
            os_version,
            1584,
            0,
            0,
            0,
            0,
            4,
            cmdline_1536[:1536].ljust(1536, b"\x00"),
            0,
        )
    else:
        hdr = struct.pack(
            "<8s9I1536s",
            ANDROID_MAGIC,
            len(kernel_gz),
            len(ramdisk),
            os_version,
            1580,
            0,
            0,
            0,
            0,
            3,
            cmdline_1536[:1536].ljust(1536, b"\x00"),
        )
    out = bytearray()
    out += hdr.ljust(PAGE_SIZE, b"\x00")
    out += kernel_gz
    if len(kernel_gz) % PAGE_SIZE:
        out += b"\x00" * (PAGE_SIZE - (len(kernel_gz) % PAGE_SIZE))
    if ramdisk:
        out += ramdisk
        if len(ramdisk) % PAGE_SIZE:
            out += b"\x00" * (PAGE_SIZE - (len(ramdisk) % PAGE_SIZE))
    return bytes(out)


def build_dualboot_uefi_fd(
    dualboot_dir: Path,
    uefi_dir: Path,
    mu_dir: Path,
    edk2_conf: Optional[Path],
    clang_bin: Optional[Path],
    target: str,
    jobs: int,
    keep_overlay: bool,
    save_fd: Optional[Path],
) -> bytes:
    bm_overlay = dualboot_dir / "uefi" / "BootManagerLib"
    bm_target = uefi_dir / "Silicon" / "Silicium" / "SiliciumPkg" / "Library" / "BootManagerLib"
    if not bm_target.is_dir():
        raise SystemExit(f"Invalid --uefi-dir (missing BootManagerLib): {bm_target}")
    if not (mu_dir / "BaseTools").is_dir():
        raise SystemExit(f"Invalid --mu-dir (missing BaseTools): {mu_dir}")

    with tempfile.TemporaryDirectory(prefix="nx789j-db-uefi-") as td:
        tmp = Path(td)
        backup_dir = tmp / "orig_BootManagerLib"
        shutil.copytree(bm_target, backup_dir)

        conf_dir = edk2_conf.resolve() if edk2_conf else (tmp / "edk2-conf")
        conf_dir.mkdir(parents=True, exist_ok=True)
        for name in ("target", "tools_def", "build_rule"):
            dst = conf_dir / f"{name}.txt"
            if not dst.exists():
                shutil.copy2(mu_dir / "BaseTools" / "Conf" / f"{name}.template", dst)

        cbin_dir = clang_bin.resolve() if clang_bin else (tmp / "clang-bin")
        cbin_dir.mkdir(parents=True, exist_ok=True)
        for tool, alts in (
            ("clang", ("clang-18", "clang")),
            ("lld-link", ("lld-link-18", "lld-link")),
            ("llvm-lib", ("llvm-lib-18", "llvm-lib")),
            ("llvm-rc", ("llvm-rc-18", "llvm-rc")),
        ):
            link = cbin_dir / tool
            if not link.exists():
                resolved = find_tool(None, alts)
                link.symlink_to(resolved)

        try:
            for src in bm_overlay.iterdir():
                if src.is_file():
                    shutil.copy2(src, bm_target / src.name)

            env = os.environ.copy()
            env["WORKSPACE"] = str(uefi_dir)
            env["EDK_TOOLS_PATH"] = str(mu_dir / "BaseTools")
            env["CONF_PATH"] = str(conf_dir)
            env["CLANG_BIN"] = str(cbin_dir) + os.sep
            env["PYTHON_COMMAND"] = "python3"
            env["SOURCE_DATE_EPOCH"] = env.get("SOURCE_DATE_EPOCH", "1762300000")
            pkg_paths = [
                uefi_dir,
                uefi_dir / "Platforms" / "ZTE",
                mu_dir,
                uefi_dir / "Common" / "Mu",
                uefi_dir / "Common" / "Mu_OEM_Sample",
                uefi_dir / "Silicon" / "Qualcomm",
                uefi_dir / "Silicon" / "Silicium",
                uefi_dir / "Silicium-ACPI",
                uefi_dir / "Silicium-ACPI" / "Platforms" / "ZTE",
                uefi_dir / "Silicium-ACPI" / "Silicon" / "Qualcomm",
            ]
            env["PACKAGES_PATH"] = ":".join(str(p) for p in pkg_paths)
            env["PATH"] = (
                f"{mu_dir / 'BaseTools' / 'BinWrappers' / 'PosixLike'}:"
                f"{mu_dir / 'BaseTools' / 'Source' / 'C' / 'bin'}:"
                f"{cbin_dir}:{env.get('PATH', '')}"
            )

            cmd = [
                "build",
                "-p", "Platforms/ZTE/nx789jPkg/nx789j.dsc",
                "-a", "AARCH64",
                "-b", target,
                "-t", "CLANGPDB",
                "-n", str(jobs),
                "-D", f"FD_BASE={FD_BASE:#x}",
                "-D", f"FD_SIZE={FD_SIZE:#x}",
                "-D", f"FD_BLOCKS={FD_SIZE // PAGE_SIZE}",
                "-D", "DEVICE_MODEL=nx789j",
                "-D", "ENABLE_SECUREBOOT=0",
                "-D", "MEMORY_PROTECTION=TRUE",
                "-D", "SHIP_MODE=FALSE",
                "-D", "BUILDID_STRING=nx789j-dualboot-v10",
            ]
            print("[dualboot] Building SILICIUM_UEFI.fd (DualBoot v10)...", flush=True)
            subprocess.run(cmd, cwd=uefi_dir, env=env, check=True)

            fd_path = uefi_dir / "Build" / "nx789jPkg" / f"{target}_CLANGPDB" / "FV" / "SILICIUM_UEFI.fd"
            fd_bytes = fd_path.read_bytes()
            if len(fd_bytes) != FD_SIZE:
                raise SystemExit(f"Unexpected SILICIUM_UEFI.fd size: {len(fd_bytes)} != {FD_SIZE}")
            if save_fd:
                save_fd.parent.mkdir(parents=True, exist_ok=True)
                save_fd.write_bytes(fd_bytes)
                print(f"[dualboot] Saved reusable DualBoot FD -> {save_fd}", flush=True)
            return fd_bytes
        finally:
            if not keep_overlay:
                shutil.rmtree(bm_target)
                shutil.copytree(backup_dir, bm_target)


def compile_bootshim(
    dualboot_dir: Path,
    kern_bytes_len: int,
    kern_image_size: int,
    clang: str,
    lld: str,
    objcopy: str,
    force_android: bool,
) -> bytes:
    shim_dir = dualboot_dir / "bootshim"
    total_img_sz = ANDROID_KERNEL_OFFSET + kern_image_size
    with tempfile.TemporaryDirectory(prefix="nx789j-db-shim-") as td:
        tmp = Path(td)
        chg_o = tmp / "charger_probe.o"
        shim_o = tmp / "bootshim.o"
        shim_elf = tmp / "bootshim.elf"
        shim_bin = tmp / "bootshim.bin"

        subprocess.run(
            [
                clang,
                "--target=aarch64-linux-gnu",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-mgeneral-regs-only",
                "-fPIC",
                "-Oz",
                "-ffunction-sections",
                "-fdata-sections",
                "-Wall",
                "-Werror",
                "-c",
                str(shim_dir / "charger_probe.c"),
                "-o",
                str(chg_o),
            ],
            check=True,
        )

        asm_cmd = [
            clang,
            "--target=aarch64-linux-gnu",
            "-ffreestanding",
            f"-DFD_BASE={FD_BASE:#x}",
            f"-DFD_SIZE={FD_SIZE:#x}",
            f"-DIMAGE_SIZE={total_img_sz:#x}",
            f"-DANDROID_KERNEL_OFFSET={ANDROID_KERNEL_OFFSET:#x}",
            f"-DANDROID_KERNEL_BYTES={kern_bytes_len}",
            f"-DANDROID_IMAGE_SIZE={kern_image_size:#x}",
        ]
        if force_android:
            asm_cmd.append("-DFORCE_ANDROID_BOOT")
        asm_cmd += ["-c", str(shim_dir / "BootShim.Dualboot.S"), "-o", str(shim_o)]
        subprocess.run(asm_cmd, check=True)

        subprocess.run(
            [
                lld,
                "--gc-sections",
                "-T",
                str(shim_dir / "BootShim.Dualboot.ld"),
                "-nostdlib",
                str(shim_o),
                str(chg_o),
                "-o",
                str(shim_elf),
            ],
            check=True,
        )
        subprocess.run([objcopy, "-O", "binary", str(shim_elf), str(shim_bin)], check=True)
        out = shim_bin.read_bytes()
        if len(out) > BOOTSHIM_MAX_BYTES or out[0x38:0x3C] != ARM64_IMAGE_MAGIC:
            raise SystemExit(
                f"Invalid BootShim output: len={len(out)} B (max {BOOTSHIM_MAX_BYTES} B), magic={out[0x38:0x3C]!r}"
            )
        return out


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Build an optional NX789J Route-1 Dual-Boot boot.img from your own Android boot.img."
    )
    ap.add_argument("--stock-boot", type=Path, required=True, help="Path to YOUR dumped Android boot_b.img (stock or rooted)")
    ap.add_argument("--out", type=Path, default=Path("./out/dualboot_boot.img"), help="Output boot image path")

    src_grp = ap.add_argument_group("UEFI source (provide --uefi-fd OR --uefi-dir + --mu-dir)")
    src_grp.add_argument("--uefi-fd", type=Path, default=None, help="Prebuilt DualBoot SILICIUM_UEFI.fd (fast 2s repack)")
    src_grp.add_argument("--uefi-dir", type=Path, default=None, help="Path to patched uefi-nx789j source tree")
    src_grp.add_argument("--mu-dir", type=Path, default=None, help="Path to mu_basecore source tree")
    src_grp.add_argument("--edk2-conf", type=Path, default=None, help="Optional EDK2 Conf directory")
    src_grp.add_argument("--clang-bin", type=Path, default=None, help="Optional clang/lld-link wrapper directory for CLANGPDB")
    src_grp.add_argument("--target", choices=("DEBUG", "RELEASE"), default="DEBUG", help="EDK2 build target (default: DEBUG)")
    src_grp.add_argument("--jobs", type=int, default=os.cpu_count() or 4, help="Parallel EDK2 build jobs")
    src_grp.add_argument("--keep-overlay", action="store_true", help="Leave DualBoot BootManagerLib overlay inside --uefi-dir")
    src_grp.add_argument("--save-fd", type=Path, default=None, help="Save newly built DualBoot SILICIUM_UEFI.fd for fast future repacks")

    tool_grp = ap.add_argument_group("Toolchain & packing options")
    tool_grp.add_argument("--clang", default=None, help="Path to clang (default: auto-detect clang-18 / clang)")
    tool_grp.add_argument("--lld", default=None, help="Path to ld.lld (default: auto-detect ld.lld-18 / ld.lld)")
    tool_grp.add_argument("--objcopy", default=None, help="Path to llvm-objcopy (default: auto-detect llvm-objcopy-18 / llvm-objcopy)")
    tool_grp.add_argument("--gzip-level", type=int, default=6, choices=range(1, 10), help="Gzip compression level (default: 6)")
    tool_grp.add_argument("--force-android", action="store_true", help="Debug: compile BootShim to bypass menu and boot Android directly")
    args = ap.parse_args()

    dualboot_dir = Path(__file__).resolve().parent.parent
    stock_bytes = args.stock_boot.read_bytes()
    parsed = parse_android_boot(stock_bytes)
    kern_img = parsed["kernel_image"]
    kern_img_sz = parsed["kernel_image_size"]

    print(
        f"[dualboot] Parsed --stock-boot ({args.stock_boot.name}): "
        f"hdr=v{parsed['header_version']} total={parsed['total_size']} B "
        f"kernel={len(kern_img)} B image_size={kern_img_sz:#x} "
        f"ramdisk={len(parsed['ramdisk'])} B avb={parsed['avb']}",
        flush=True,
    )

    if args.uefi_fd:
        fd_bytes = args.uefi_fd.read_bytes()
        if len(fd_bytes) != FD_SIZE:
            raise SystemExit(f"Unexpected --uefi-fd size: {len(fd_bytes)} != {FD_SIZE}")
    else:
        if not args.uefi_dir or not args.mu_dir:
            raise SystemExit("Provide either --uefi-fd <SILICIUM_UEFI.fd> OR both --uefi-dir and --mu-dir.")
        fd_bytes = build_dualboot_uefi_fd(
            dualboot_dir=dualboot_dir,
            uefi_dir=args.uefi_dir.resolve(),
            mu_dir=args.mu_dir.resolve(),
            edk2_conf=args.edk2_conf,
            clang_bin=args.clang_bin,
            target=args.target,
            jobs=args.jobs,
            keep_overlay=args.keep_overlay,
            save_fd=args.save_fd,
        )

    free_tail = len(fd_bytes) - len(fd_bytes.rstrip(b"\xff"))
    print(f"[dualboot] UEFI FD ready: {len(fd_bytes)} B (free_tail={free_tail / 1024:.1f} KiB)", flush=True)

    clang = find_tool(args.clang, ("clang-18", "clang"))
    lld = find_tool(args.lld, ("ld.lld-18", "ld.lld"))
    objcopy = find_tool(args.objcopy, ("llvm-objcopy-18", "llvm-objcopy"))
    shim_bin = compile_bootshim(
        dualboot_dir=dualboot_dir,
        kern_bytes_len=len(kern_img),
        kern_image_size=kern_img_sz,
        clang=clang,
        lld=lld,
        objcopy=objcopy,
        force_android=args.force_android,
    )
    shim_headroom = BOOTSHIM_MAX_BYTES - len(shim_bin)
    shim_pct = (len(shim_bin) * 100.0) / BOOTSHIM_MAX_BYTES
    print(
        f"[dualboot] Compiled BootShim.Dualboot: {len(shim_bin)} B / {BOOTSHIM_MAX_BYTES} B "
        f"(headroom={shim_headroom} B, {shim_pct:.1f}%)",
        flush=True,
    )
    if shim_headroom < BOOTSHIM_WARN_HEADROOM_BYTES:
        print(
            f"[dualboot] WARNING: BootShim headroom critically low ({shim_headroom} B < {BOOTSHIM_WARN_HEADROOM_BYTES} B)! "
            "Compact BootShim.Dualboot.S / charger_probe.c before adding code.",
            flush=True,
        )

    blob = bytearray(ANDROID_KERNEL_OFFSET + len(kern_img))
    blob[0 : len(shim_bin)] = shim_bin
    blob[0x1000 : 0x1000 + len(fd_bytes)] = fd_bytes
    blob[ANDROID_KERNEL_OFFSET : ANDROID_KERNEL_OFFSET + len(kern_img)] = kern_img

    kernel_gz = gzip.compress(bytes(blob), compresslevel=args.gzip_level, mtime=0)
    raw_boot = pack_android_boot_v3_v4(
        kernel_gz=kernel_gz,
        ramdisk=parsed["ramdisk"],
        header_version=parsed["header_version"],
        os_version=parsed["os_version"],
        cmdline_1536=parsed["cmdline"],
    )
    print(
        f"[dualboot] Packed payload: raw_blob={len(blob)} B -> gzip={len(kernel_gz)} B "
        f"({len(kernel_gz) / 1048576:.2f} MiB) -> raw_boot={len(raw_boot)} B",
        flush=True,
    )

    if parsed["avb"] is not None:
        vb_off = parsed["avb"]["vbmeta_offset"]
        if len(raw_boot) > vb_off:
            raise SystemExit(
                f"Packed boot image ({len(raw_boot)} B) exceeds AVB0 offset ({vb_off:#x}) in --stock-boot! "
                "Try --gzip-level 9."
            )
        final_img = bytearray(stock_bytes)
        final_img[0:vb_off] = b"\x00" * vb_off
        final_img[0 : len(raw_boot)] = raw_boot
        assert final_img[vb_off : vb_off + 4] == b"AVB0" and final_img[-64:-60] == b"AVBf"
        out_bytes = bytes(final_img)
    elif parsed["total_size"] >= len(raw_boot) and parsed["total_size"] >= 64 * 1024 * 1024:
        # Preserve full partition dump size (e.g. 96 MiB non-AVB / Magisk-patched partition dump)
        final_img = bytearray(parsed["total_size"])
        final_img[0 : len(raw_boot)] = raw_boot
        out_bytes = bytes(final_img)
    else:
        out_bytes = raw_boot

    if len(out_bytes) > MAX_BOOT_PARTITION_BYTES:
        raise SystemExit(
            f"Final boot image ({len(out_bytes)} B) exceeds 96 MiB boot_a/boot_b partition ceiling "
            f"({MAX_BOOT_PARTITION_BYTES} B)! Try --gzip-level 9."
        )

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(out_bytes)
    sha = hashlib.sha256(out_bytes).hexdigest()
    sha_path = args.out.with_suffix(args.out.suffix + ".sha256")
    sha_path.write_text(f"{sha}  {args.out.name}\n", encoding="utf-8")
    print(f"[dualboot] Wrote {args.out} ({len(out_bytes)} B) sha256={sha}", flush=True)
    print("DUALBOOT_BUILD_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
