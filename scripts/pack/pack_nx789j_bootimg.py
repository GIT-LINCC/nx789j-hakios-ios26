#!/usr/bin/env python3
"""Build Stage 1 HakiOS XNUP payloads, pack split boot.img (~3 MiB) + vendor_boot.img (v4), and stage with manifest.json to M:\\hakios-artifacts\\nx789j\\stage1\\fixed."""
import datetime
import gzip
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "/mnt/h/UniXNU/scripts")
from unixnu import vendor_boot  # noqa: E402

BASE = Path("/root/hakios-nx789j")
OUT = BASE / "out"
REPO = BASE / "repo"
UEFI = BASE / "uefi-nx789j"
SHIM_DIR = UEFI / "BootShim"
FD_PATH = OUT / "SILICIUM_UEFI.fd"
FD_USB_PATH = OUT / "SILICIUM_UEFI_USB.fd"
DTB_PATH = UEFI / "Platforms/ZTE/nx789jPkg/FdtBlob/sm8750-nx789j.dtb"
MKBOOTIMG = UEFI / "Resources/Scripts/mkbootimg.py"
MKPAYLOAD = REPO / "base/xnuloader/mkpayload.py"
STOCK_VENDOR_BOOT = Path("/mnt/m/unixnu-artifacts/nx789j-21H461/phase5-trials/device-backup-20261116/vendor_boot_a.img")
STAGE_DIR = Path("/mnt/m/hakios-artifacts/nx789j/stage1/fixed")

FD_BASE = 0xA7100000
FD_SIZE = 0x00300000
PAYLOAD_BASE = 0xA8000000
PAYLOAD_MAX = 0x10000000
FB_BASE = 0xFC800000
RAMOOPS_BASE = 0xE4A00000
RAMOOPS_SIZE = 0x00200000
BOOT_A_MAX_BYTES = 100_663_296  # 96 MiB


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git_rev(repo_dir: Path) -> str:
    if not (repo_dir / ".git").exists():
        return "none"
    return subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True).strip()


def build_shim(image_size):
    for name in ("BootShim.elf", "BootShim.bin"):
        p = SHIM_DIR / name
        if p.exists():
            p.unlink()
    cflags = (
        f"--target=aarch64-linux-gnu -DPAYLOAD_BASE={PAYLOAD_BASE:#x}"
        f" -DFB_BASE={FB_BASE:#x} -DRAMOOPS_BASE={RAMOOPS_BASE:#x} -DRAMOOPS_SIZE={RAMOOPS_SIZE:#x}"
    )
    if image_size is not None:
        cflags += f" -DIMAGE_SIZE={image_size:#x}"
    cmd = [
        "make",
        "CC=/usr/bin/clang-18",
        "OBJCOPY=/usr/bin/llvm-objcopy",
        "REQUIRES_KERNEL_HEADER=1",
        f"FD_BASE={FD_BASE:#x}",
        f"FD_SIZE={FD_SIZE:#x}",
        f"CFLAGS={cflags}",
    ]
    subprocess.run(cmd, cwd=SHIM_DIR, check=True, stdout=subprocess.DEVNULL)
    return (SHIM_DIR / "BootShim.bin").read_bytes()


def pack_boot_img(fd_path: Path, payload_path: Path | None, out_img: Path):
    fd_bytes = fd_path.read_bytes()
    assert len(fd_bytes) == FD_SIZE, f"FD size mismatch: {len(fd_bytes):#x}"
    if payload_path is not None:
        payload_bytes = payload_path.read_bytes()
        assert payload_bytes[:4] == b"XNUP", f"bad payload magic in {payload_path}"
        assert len(payload_bytes) <= PAYLOAD_MAX - 0x1000, f"oversized payload: {len(payload_bytes)}"
        tail_bytes = payload_bytes
    else:
        payload_bytes = b""
        # Keep 16 zero bytes right after FD so BootShim reads mapped memory != "XNUP".
        tail_bytes = b"\x00" * 16

    dtb_bytes = DTB_PATH.read_bytes()
    assert dtb_bytes[:4] == b"\xd0\x0d\xfe\xed", "bad DTB magic"

    def make_blob(shim_bytes: bytes) -> bytes:
        b = shim_bytes + fd_bytes + tail_bytes
        b += b"\0" * (-len(b) % 16)
        return b

    shim1 = build_shim(None)
    blob1 = make_blob(shim1)
    shim2 = build_shim(len(blob1))
    assert len(shim2) == len(shim1), "BootShim size changed between passes"
    blob2 = make_blob(shim2)
    assert len(blob2) == len(blob1)

    hdr_magic, = struct.unpack_from("<I", shim2, 0x38)
    hdr_off, hdr_img_size = struct.unpack_from("<QQ", shim2, 0x08)
    assert hdr_magic == 0x644D5241, f"bad ARM64 header magic: {hdr_magic:#x}"
    assert hdr_off == FD_BASE, f"text_offset {hdr_off:#x} != {FD_BASE:#x}"
    assert hdr_img_size == len(blob2), f"image_size {hdr_img_size:#x} != blob {len(blob2):#x}"

    kernel_blob = gzip.compress(blob2, 6) + dtb_bytes
    tmp_kernel = out_img.with_suffix(".kernel.tmp")
    tmp_kernel.write_bytes(kernel_blob)
    try:
        subprocess.run([
            sys.executable, str(MKBOOTIMG),
            "--kernel", str(tmp_kernel),
            "--header_version", "4",
            "-o", str(out_img),
        ], check=True)
    finally:
        if tmp_kernel.exists():
            tmp_kernel.unlink()

    sz = out_img.stat().st_size
    assert sz <= BOOT_A_MAX_BYTES, f"{out_img} exceeds 96 MiB boot_a limit: {sz}"
    print(f"Packed {out_img}: {sz} bytes (fd={fd_path.name}, shim={len(shim2)}, blob={len(blob2):#x}, gz+dtb={len(kernel_blob)})")
    info = {
        "path": str(out_img),
        "size": sz,
        "sha256": sha256_file(out_img),
        "fd_path": str(fd_path),
        "fd_sha256": sha256_file(fd_path),
        "shim_size": len(shim2),
        "uncompressed_blob_size": len(blob2),
        "kernel_dtb_size": len(kernel_blob),
        "embedded_payload_mode": "bootimg_appended" if payload_path is not None else "vendor_boot_initrd",
    }
    if payload_path is not None:
        info["payload_path"] = str(payload_path)
        info["payload_size"] = len(payload_bytes)
        info["payload_sha256"] = sha256_file(payload_path)
    return info


def pack_vendor_boot_img(payload_path: Path, out_img: Path):
    assert STOCK_VENDOR_BOOT.is_file(), f"missing stock vendor_boot: {STOCK_VENDOR_BOOT}"
    payload_bytes = payload_path.read_bytes()
    assert payload_bytes[:4] == b"XNUP", f"bad payload magic in {payload_path}"
    assert len(payload_bytes) <= PAYLOAD_MAX - 0x1000, f"oversized payload: {len(payload_bytes)}"

    vendor_boot.build(
        STOCK_VENDOR_BOOT,
        payload_path,
        output=out_img,
        verify_against=True,
    )
    sz = out_img.stat().st_size
    assert sz == STOCK_VENDOR_BOOT.stat().st_size, f"vendor_boot size {sz} != stock {STOCK_VENDOR_BOOT.stat().st_size}"
    print(f"Packed {out_img}: {sz} bytes (ramdisk={payload_path.name}, {len(payload_bytes)} bytes)")
    vjson = out_img.parent / "vendor_boot.json"
    report = json.loads(vjson.read_text()) if vjson.is_file() else {}
    return {
        "path": str(out_img),
        "size": sz,
        "sha256": sha256_file(out_img),
        "payload_path": str(payload_path),
        "payload_size": len(payload_bytes),
        "payload_sha256": sha256_file(payload_path),
        "stock_vendor_boot": str(STOCK_VENDOR_BOOT),
        "stock_verify_against_passed": True,
        "layout": report,
    }


def main():
    loader = OUT / "loader-nx789j.efi"
    kernel = OUT / "mach.development.bcm2837"
    pac_keys = OUT / "pac_keys"
    hello = OUT / "hello"
    for p in (FD_PATH, FD_USB_PATH, loader, kernel, pac_keys, hello, DTB_PATH, STOCK_VENDOR_BOOT):
        assert p.is_file() and p.stat().st_size > 0, f"missing artifact: {p}"

    usb_payload = OUT / "nx789j-usb-payload.bin"
    pac_payload = OUT / "nx789j-pac-oneshot-payload.bin"

    subprocess.run([
        sys.executable, str(MKPAYLOAD),
        "-o", str(usb_payload),
        f"loader.efi={loader}",
        "--usb",
    ], check=True)

    subprocess.run([
        sys.executable, str(MKPAYLOAD),
        "-o", str(pac_payload),
        f"loader.efi={loader}",
        f"kernel={kernel}",
        f"ramdisk={pac_keys}",
        "--cmdline", "loader_return_after=25 cpus=8 bootcpu=2 debug=0x8",
    ], check=True)

    pac_boot = OUT / "nx789j-hakios-pac-oneshot-boot.img"
    pac_vboot = OUT / "nx789j-hakios-pac-oneshot-vendor_boot.img"
    usb_boot = OUT / "nx789j-hakios-usb-boot.img"

    pac_boot_info = pack_boot_img(FD_PATH, None, pac_boot)
    pac_vboot_info = pack_vendor_boot_img(pac_payload, pac_vboot)
    usb_boot_info = pack_boot_img(FD_USB_PATH, usb_payload, usb_boot)

    STAGE_DIR.mkdir(parents=True, exist_ok=True)
    staged_files = {}
    for src in (pac_boot, pac_vboot, usb_boot, FD_PATH, FD_USB_PATH, loader, pac_payload, usb_payload):
        dst = STAGE_DIR / src.name
        shutil.copy2(src, dst)
        staged_files[src.name] = dst
    if (OUT / "vendor_boot.json").is_file():
        shutil.copy2(OUT / "vendor_boot.json", STAGE_DIR / "vendor_boot.json")

    def rec(p: Path):
        return {"path": str(p), "size": p.stat().st_size, "sha256": sha256_file(p)}

    ath12k = REPO / "base/xnu-deps/build/ath12k/out/ath12k.o"
    manifest = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "device": "NX789J",
        "target": "hakios-ios26-stage1-fixed",
        "flash_pairing": {
            "pac_oneshot": {
                "boot_a": "nx789j-hakios-pac-oneshot-boot.img",
                "vendor_boot_a": "nx789j-hakios-pac-oneshot-vendor_boot.img",
                "notes": "Split ~3 MiB UEFI-only boot.img + v4 vendor_boot.img (XNUP delivered via FDT /chosen/linux,initrd-*)",
            },
            "usb_fastboot": {
                "boot_a": "nx789j-hakios-usb-boot.img",
                "vendor_boot_a": str(STOCK_VENDOR_BOOT),
                "notes": "Standalone ~3.2 MiB USB fastboot loader boot.img with SILICIUM_UEFI_USB.fd",
            },
        },
        "git_commits": {
            "xnu-12377": git_rev(BASE / "xnu-12377"),
            "uefi-nx789j": git_rev(UEFI),
            "repo": git_rev(REPO),
        },
        "artifacts": {
            "SILICIUM_UEFI.fd": {**rec(FD_PATH), "staged_win_path": "M:\\hakios-artifacts\\nx789j\\stage1\\fixed\\SILICIUM_UEFI.fd", "staged_sha256": sha256_file(staged_files["SILICIUM_UEFI.fd"])},
            "SILICIUM_UEFI_USB.fd": {**rec(FD_USB_PATH), "staged_win_path": "M:\\hakios-artifacts\\nx789j\\stage1\\fixed\\SILICIUM_UEFI_USB.fd", "staged_sha256": sha256_file(staged_files["SILICIUM_UEFI_USB.fd"])},
            "loader-nx789j.efi": {**rec(loader), "staged_win_path": "M:\\hakios-artifacts\\nx789j\\stage1\\fixed\\loader-nx789j.efi", "staged_sha256": sha256_file(staged_files["loader-nx789j.efi"])},
            "ath12k.o": rec(ath12k),
            "mach.development.bcm2837": rec(kernel),
            "hello": rec(hello),
            "pac_keys": rec(pac_keys),
            "nx789j-usb-payload.bin": {**rec(usb_payload), "staged_win_path": "M:\\hakios-artifacts\\nx789j\\stage1\\fixed\\nx789j-usb-payload.bin", "staged_sha256": sha256_file(staged_files["nx789j-usb-payload.bin"])},
            "nx789j-pac-oneshot-payload.bin": {**rec(pac_payload), "staged_win_path": "M:\\hakios-artifacts\\nx789j\\stage1\\fixed\\nx789j-pac-oneshot-payload.bin", "staged_sha256": sha256_file(staged_files["nx789j-pac-oneshot-payload.bin"])},
            "nx789j-hakios-pac-oneshot-boot.img": {**pac_boot_info, "staged_win_path": "M:\\hakios-artifacts\\nx789j\\stage1\\fixed\\nx789j-hakios-pac-oneshot-boot.img", "staged_sha256": sha256_file(staged_files["nx789j-hakios-pac-oneshot-boot.img"])},
            "nx789j-hakios-pac-oneshot-vendor_boot.img": {**pac_vboot_info, "staged_win_path": "M:\\hakios-artifacts\\nx789j\\stage1\\fixed\\nx789j-hakios-pac-oneshot-vendor_boot.img", "staged_sha256": sha256_file(staged_files["nx789j-hakios-pac-oneshot-vendor_boot.img"])},
            "nx789j-hakios-usb-boot.img": {**usb_boot_info, "staged_win_path": "M:\\hakios-artifacts\\nx789j\\stage1\\fixed\\nx789j-hakios-usb-boot.img", "staged_sha256": sha256_file(staged_files["nx789j-hakios-usb-boot.img"])},
        },
    }
    manifest_path = STAGE_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Staged fixed artifacts & manifest to {STAGE_DIR}")
    print("STEP6_PACK_OK")


if __name__ == "__main__":
    main()
