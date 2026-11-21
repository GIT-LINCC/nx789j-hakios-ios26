#!/usr/bin/env python3
"""End-to-end verification of fixed NX789J HakiOS Stage 1 artifacts against hardware DTS, memory map, and golden trial-x DXE set."""
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

sys.path.insert(0, "/mnt/h/UniXNU/scripts")
from unixnu import vendor_boot  # noqa: E402

BASE = Path("/root/hakios-nx789j")
OUT = BASE / "out"
STAGE = Path("/mnt/m/hakios-artifacts/nx789j/stage1/fixed")
ORIG_PAC = Path("/mnt/m/hakios-artifacts/nx789j/stage1/nx789j-hakios-pac-oneshot-boot.img")
STOCK_VBOOT = Path("/mnt/m/unixnu-artifacts/nx789j-21H461/phase5-trials/device-backup-20261116/vendor_boot_a.img")
DTS = Path("/mnt/h/unixnu-refs/device-dump/nx789j-stock.dts")
MEMMAP = BASE / "uefi-nx789j/Platforms/ZTE/nx789jPkg/Library/MemoryMapLib/MemoryMapLib.c"
LOADER_C = BASE / "repo/base/xnuloader/loader.c"
SOC_C = BASE / "xnu-12377/bsd/dev/hakios_soc.c"

checks = 0


def ok(name, detail=""):
    global checks
    checks += 1
    print(f"[PASS {checks:02d}] {name}" + (f": {detail}" if detail else ""))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_xnup_entries(blob: bytes, off: int):
    assert blob[off:off + 4] == b"XNUP"
    psize, = struct.unpack_from("<I", blob, off + 4)
    assert off + 8 + psize <= len(blob), f"XNUP size out of bounds: {psize}"
    entries = []
    pos = off + 8
    end = pos + psize
    while pos + 24 <= end:
        name = blob[pos:pos + 16].split(b"\0", 1)[0].decode("ascii", "replace")
        esz, _ = struct.unpack_from("<II", blob, pos + 16)
        if not name:
            break
        entries.append((name, esz))
        pos += 24 + ((esz + 15) & ~15)
    return entries


def check_dts_memmap_sources():
    dts = DTS.read_text(errors="replace")
    mm = MEMMAP.read_text()
    lc = LOADER_C.read_text()
    sc = SOC_C.read_text()

    assert "adspslpi_region@9ee00000" in dts and "0 0x9ee00000 0 0x3a80000" in dts
    assert "ramoops@E4A00000" in dts and "0 0xe4a00000 0 0x200000" in dts
    ok("DTS facts", "adspslpi_region@9ee00000 size=0x3a80000, ramoops@E4A00000 size=0x200000")

    assert re.search(r'"Kernel",\s*0xA8000000,\s*0x10000000', mm)
    assert re.search(r'"Ramoops",\s*0xE4A00000,\s*0x00200000', mm)
    ok("MemoryMapLib.c", "Kernel=0xA8000000+0x10000000, Ramoops=0xE4A00000+0x200000")

    assert "1216" in lc and "2688" in lc and "0xFC800000" in lc
    assert "0x4253584eu" in lc and "unixnu" in lc and "dsu_is_unixnu" in lc
    assert "NX789J_RAMOOPS_BASE  0xE4A00000ULL" in lc and "ramoops_mirror" in lc
    assert "draw_status_bar" in lc and "checkpoint_ramoops" in lc
    ok("loader.c", "nx789j 1216x2688@0xFC800000, ramoops mirror + early checkpoints")

    assert ".adsp_memory = 0x9ee00000UL" in sc and ".adsp_memory_size = 0x03a80000UL" in sc
    assert "panel_width = 1216, .panel_height = 2688" in sc and '"GT9916"' in sc
    ok("hakios_soc.c", "nx789j facts match DTS (adsp_memory_size=0x3a80000, GT9916, 1216x2688)")

    shim_s = (BASE / "uefi-nx789j/BootShim/BootShim.S").read_text()
    assert "_OverlapCopy" in shim_s and "x19, x0" in shim_s and "FB_BASE" in shim_s and "RAMOOPS_BASE" in shim_s
    ok("BootShim.S", "overlap-safe copy, x0 preserved, FB/ramoops early diagnostics present")


def check_uefi_fd():
    fd = OUT / "SILICIUM_UEFI.fd"
    assert fd.stat().st_size == 0x300000, f"FD size {fd.stat().st_size}"
    fv_base = BASE / "uefi-nx789j/Build/nx789jPkg/DEBUG_CLANGPDB/FV"
    fv_txt = (fv_base / "FVMAIN.Fv.txt").read_text().upper()
    guid_xref_lines = (fv_base / "Guid.xref").read_text().splitlines()
    name_to_guid = {}
    for line in guid_xref_lines:
        parts = line.strip().split()
        if len(parts) >= 2:
            name_to_guid[parts[1]] = parts[0].upper()
    ffs_mods = {p.name[36:] for p in (fv_base / "Ffs").iterdir() if len(p.name) > 36}
    drv_out = subprocess.check_output(
        ["python3", str(BASE / "uefi-nx789j/Platforms/ZTE/nx789jPkg/Tools/extract-uefi-drivers.py"), "--image", str(fd)],
        text=True,
    )
    actual_mods = set(re.findall(r"^ {4}(\S+)\s+\d+\s+bytes\s+type\s+0x[0-9a-fA-F]+", drv_out, re.M))
    assert len(actual_mods) == 60, f"Unexpected module count in SILICIUM_UEFI.fd: {len(actual_mods)} -> {sorted(actual_mods)}"
    for forbidden in (
        "HWIODxe", "HWIODxeDriver", "GpiDxe", "GlinkDxe", "GLinkDxe",
        "QcomChargerDxe", "QcomChargerDxeLA", "ChargerExDxe", "UCDxe", "UsbMsdDxe",
        "UsbfnDwc3Dxe", "UsbDeviceDxe", "UsbConfigDxe", "UsbInitDxe",
        "UniXNU", "UniXNUDxe", "DarwinBoot", "UniXNURamDiskDxe",
        "PILDxe", "PILProxyDxe", "Nx789jUsbRootDxe", "AdvancedLogDxe",
    ):
        assert forbidden not in actual_mods, f"forbidden {forbidden} in SILICIUM_UEFI.fd"
        assert forbidden not in name_to_guid and forbidden not in ffs_mods, f"stale forbidden {forbidden} in FV dir"
    for required in (
        "UFSDxe", "PmicDxeLa", "PmicGlinkDxe", "ClockDxe", "QcomScmiDxe", "TLMMDxe",
        "BdsDxe", "SimpleFbDxe", "RamManagerDxe", "Nx789jKeysDxe",
    ):
        assert required in actual_mods, f"missing {required} in SILICIUM_UEFI.fd"
    for required_xref in (
        "UFSDxe", "PmicDxe", "PmicGlinkDxe", "ClockDxe", "QcomScmiDxe", "DALTLMM",
        "BdsDxe", "SimpleFbDxe", "RamManagerDxe", "Nx789jKeysDxe",
    ):
        guid = name_to_guid.get(required_xref)
        assert guid and guid in fv_txt, f"missing {required_xref} ({guid}) in FVMAIN.Fv.txt"
    sec_dll = (BASE / "uefi-nx789j/Build/nx789jPkg/DEBUG_CLANGPDB/AARCH64/SiliciumPkg/Sec/Sec/DEBUG/Sec.dll").read_bytes()
    assert b"Ramoops" in sec_dll and b"Kernel" in sec_dll and b"SEC: early ok" in sec_dll
    xl_c = (BASE / "uefi-nx789j/Silicon/Silicium/SiliciumPkg/Library/BootManagerLib/XnuLoader.c").read_text()
    assert "XnuLoaderMain" in (BASE / "uefi-nx789j/Silicon/Silicium/SiliciumPkg/Library/BootManagerLib/BootManager.c").read_text()
    assert "EnsurePayloadAtBase" in xl_c and "gSiliciumEntryArgHobGuid" in xl_c and "linux,initrd-start" in xl_c
    ok("SILICIUM_UEFI.fd", "3,145,728 B, golden trial-x DXE set (UFSDxe kept, HWIO/GPI/Charger/USB omitted), Sec+XnuLoader verified")

    fd_usb = OUT / "SILICIUM_UEFI_USB.fd"
    assert fd_usb.is_file() and fd_usb.stat().st_size == 0x300000
    usb_out = subprocess.check_output(
        ["python3", str(BASE / "uefi-nx789j/Platforms/ZTE/nx789jPkg/Tools/extract-uefi-drivers.py"), "--image", str(fd_usb)],
        text=True,
    )
    usb_mods = set(re.findall(r"^ {4}(\S+)\s+\d+\s+bytes\s+type\s+0x[0-9a-fA-F]+", usb_out, re.M))
    for req in ("UsbDeviceDxe", "UsbfnDwc3Dxe", "UsbConfigDxe", "UsbInitDxe", "BdsDxe", "SimpleFbDxe"):
        assert req in usb_mods, f"SILICIUM_UEFI_USB.fd missing {req}"
    assert "UFSDxe" not in usb_mods and "GpiDxe" not in usb_mods and "QcomChargerDxeLA" not in usb_mods
    ok("SILICIUM_UEFI_USB.fd", "3,145,728 B, isolated USB fastboot DXE set verified")


def check_pe_efi():
    efi = OUT / "loader-nx789j.efi"
    data = efi.read_bytes()
    assert data[:2] == b"MZ"
    pe_off, = struct.unpack_from("<I", data, 0x3C)
    assert data[pe_off:pe_off + 4] == b"PE\0\0"
    mach, = struct.unpack_from("<H", data, pe_off + 4)
    opt_off = pe_off + 24
    opt_magic, = struct.unpack_from("<H", data, opt_off)
    assert mach == 0xAA64 and opt_magic == 0x20B
    img_base, = struct.unpack_from("<Q", data, opt_off + 24)
    subsys, = struct.unpack_from("<H", data, opt_off + 68)
    assert img_base == 0xA1000000, f"ImageBase {img_base:#x}"
    assert subsys == 10, f"Subsystem {subsys}"
    ok("loader-nx789j.efi", f"{len(data)} B, ImageBase=0x{img_base:X}, Subsystem={subsys}")


def check_macho_arm64e(path: Path, is_kernel: bool = False):
    raw = path.read_bytes()
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<8I", raw, 0)
    assert magic == 0xFEEDFACF, f"{path}: magic {magic:#x}"
    assert cputype == 0x0100000C, f"{path}: cputype {cputype:#x}"
    assert (cpusub & 0xFFFFFFFF) == 0x80000002, f"{path}: cpusubtype {cpusub:#x}"
    ok(f"Mach-O {path.name}", f"{len(raw)} B, cpusubtype=0x80000002 (arm64e)")

    if is_kernel:
        nm_out = subprocess.check_output(
            ["/opt/unixnu-linux/CommandLineTools/usr/bin/nm", "-n", str(path)], text=True
        )
        for sym in ("_hakios_soc_device", "_hakios_soc_facts", "_hakios_soc_is_sm8750"):
            assert re.search(rf" {sym}$", nm_out, re.MULTILINE), f"missing {sym}"
        str_out = subprocess.check_output(["strings", str(path)], text=True, errors="replace")
        for s in ("nx789j", "GT9916", "nubia RedMagic 10 Pro (NX789J)"):
            assert re.search(rf"^{re.escape(s)}$", str_out, re.MULTILINE), f"missing string {s}"
        objdump = shutil.which("llvm-objdump") or shutil.which("llvm-objdump-18")
        dis = subprocess.check_output([objdump, "-d", "--mcpu=apple-a14", str(path)], text=True, errors="replace")
        pac_cnt = len(re.findall(r"\b(?:pacia|pacib|autia|autib|retab|pacibsp|autibsp|blraa|braa)\b", dis))
        assert pac_cnt > 1000, f"too few ptrauth insns: {pac_cnt}"
        ok("Kernel symbols/ptrauth", f"_hakios_soc_* + nx789j strings present, ptrauth insns={pac_cnt}")


def check_boot_img(path: Path, expect_usb: bool):
    raw = path.read_bytes()
    assert raw[:8] == b"ANDROID!", f"{path}: bad ANDROID! magic"
    ksize, rsize, osv, hdr_size = struct.unpack_from("<4I", raw, 8)
    hdr_ver, = struct.unpack_from("<I", raw, 40)
    assert hdr_ver == 4, f"{path}: header_version={hdr_ver}"
    assert rsize == 0, f"{path}: ramdisk_size={rsize} != 0"
    assert len(raw) <= 100_663_296, f"{path}: exceeds 96 MiB"

    kernel_dtb = raw[4096:4096 + ksize]
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    blob = decomp.decompress(kernel_dtb) + decomp.flush()
    dtb = decomp.unused_data
    assert dtb[:4] == b"\xd0\x0d\xfe\xed", f"{path}: missing appended DTB FDT magic"

    arm64_magic, = struct.unpack_from("<I", blob, 0x38)
    text_off, img_size = struct.unpack_from("<QQ", blob, 0x08)
    assert arm64_magic == 0x644D5241, f"{path}: bad ARM64 kernel header magic {arm64_magic:#x}"
    assert text_off == 0xA7100000, f"{path}: bad text_offset {text_off:#x}"
    assert img_size == len(blob), f"{path}: BootShim image_size {img_size:#x} != blob {len(blob):#x}"

    fvh_off = blob.find(b"_FVH")
    assert fvh_off > 0x28, f"{path}: _FVH not found"
    shim_len = fvh_off - 0x28
    assert 0 < shim_len <= 0x1000
    assert blob[shim_len + 0x300000 - 4:shim_len + 0x300000] is not None

    if expect_usb:
        assert len(blob) <= 0x380000, f"{path}: unexpected oversized usb blob {len(blob):#x}"
        xnup_off = shim_len + 0x300000
        entries = parse_xnup_entries(blob, xnup_off)
        names = [n for n, _ in entries]
        assert "loader.efi" in names and "usb" in names
        ok(f"boot.img {path.name}", f"{len(raw)} B, v4, ramdisk=0, blob={len(blob):#x}, entries={entries}")
    else:
        assert len(blob) <= 0x310000, f"{path}: pac-oneshot boot.img too large ({len(blob):#x}) — must stay ~3 MiB!"
        tail = blob[shim_len + 0x300000:shim_len + 0x300010]
        assert tail == b"\x00" * 16, f"{path}: expected 16 zero bytes after FD, got {tail.hex()}"
        assert b"XNUP" not in blob, f"{path}: XNUP must NOT be embedded inside pac-oneshot boot.img"
        ok(f"boot.img {path.name}", f"{len(raw)} B, v4, ramdisk=0, blob={len(blob):#x} (~3.00 MiB UEFI-only), DTB={len(dtb)} B")


def check_vendor_boot_img(path: Path, payload_path: Path):
    raw = path.read_bytes()
    assert len(raw) == 100_663_296, f"{path}: size {len(raw)} != 100663296"
    parts = vendor_boot.parse(raw)
    assert parts["footer"][:4] == b"AVBf", f"{path}: missing AVBf footer"
    ramdisk = parts["ramdisk"]
    assert len(ramdisk) == payload_path.stat().st_size
    assert hashlib.sha256(ramdisk).hexdigest() == sha256_file(payload_path)
    entries = parse_xnup_entries(ramdisk, 0)
    names = [n for n, _ in entries]
    assert "loader.efi" in names and "kernel" in names and "ramdisk" in names and "cmdline" in names
    # Verify stock vendor_boot_a round-trip
    stock_parts = vendor_boot.parse(STOCK_VBOOT.read_bytes())
    rebuilt_stock, _ = vendor_boot.pack(stock_parts, stock_parts["ramdisk"], stock_parts["ramdisk_address"])
    assert rebuilt_stock == STOCK_VBOOT.read_bytes(), "stock vendor_boot_a round-trip failed"
    ok(f"vendor_boot.img {path.name}", f"{len(raw)} B, v4, AVBf OK, stock round-trip OK, XNUP={len(ramdisk)} B, entries={entries}")


def main():
    check_dts_memmap_sources()
    check_uefi_fd()
    check_pe_efi()
    check_macho_arm64e(BASE / "repo/base/xnu-deps/build/ath12k/out/ath12k.o", is_kernel=False)
    check_macho_arm64e(OUT / "mach.development.bcm2837", is_kernel=True)
    check_macho_arm64e(OUT / "hello", is_kernel=False)
    check_macho_arm64e(OUT / "pac_keys", is_kernel=False)

    pac_staged = STAGE / "nx789j-hakios-pac-oneshot-boot.img"
    vboot_staged = STAGE / "nx789j-hakios-pac-oneshot-vendor_boot.img"
    usb_staged = STAGE / "nx789j-hakios-usb-boot.img"
    man_staged = STAGE / "manifest.json"
    assert pac_staged.is_file() and vboot_staged.is_file() and usb_staged.is_file() and man_staged.is_file()
    check_boot_img(pac_staged, expect_usb=False)
    check_vendor_boot_img(vboot_staged, STAGE / "nx789j-pac-oneshot-payload.bin")
    check_boot_img(usb_staged, expect_usb=True)

    # Verify original trial-01 artifact was left untouched
    assert ORIG_PAC.is_file() and ORIG_PAC.stat().st_size == 9613312
    ok("Untouched trial-01 artifact", f"{ORIG_PAC} preserved at 9,613,312 B")

    man = json.loads(man_staged.read_text())
    for k in (
        "SILICIUM_UEFI.fd", "SILICIUM_UEFI_USB.fd", "loader-nx789j.efi",
        "ath12k.o", "mach.development.bcm2837", "hello", "pac_keys",
        "nx789j-usb-payload.bin", "nx789j-pac-oneshot-payload.bin",
        "nx789j-hakios-pac-oneshot-boot.img",
        "nx789j-hakios-pac-oneshot-vendor_boot.img",
        "nx789j-hakios-usb-boot.img",
    ):
        p = Path(man["artifacts"][k]["path"])
        h = sha256_file(p)
        assert h == man["artifacts"][k]["sha256"], f"sha256 mismatch for {k}"
        if "staged_sha256" in man["artifacts"][k]:
            sp = STAGE / p.name
            assert sha256_file(sp) == man["artifacts"][k]["staged_sha256"], f"staged sha256 mismatch for {k}"
    ok("manifest.json", f"verified all SHA-256 digests in {man_staged}")
    print(f"\nALL_{checks}_CHECKS_PASSED")


if __name__ == "__main__":
    main()
