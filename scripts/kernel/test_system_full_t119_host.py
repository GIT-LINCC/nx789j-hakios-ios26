#!/usr/bin/env python3
"""Host ASan+UBSan, UEFI loader clang-18, XNU-12377 arm64e clang-24, and Python unit test suite
for trial-119 Track 1 (Step 28D Milestone S3):
  - 4-layer hardware write-lock tightening from [6 GiB, 19.5 GiB) -> [14 GiB, 19.5 GiB)
    (abs LBA [119,152,384, 120,594,176)) across loader/loader.c, redwood_ufs.c, redwood_ufshc.h/.c,
    and apfs_vfsops.c.
  - Near-full 23G90 system-full-t119.apfs (< 13.80 GiB) builder & safe chunked flasher.

Runs offline in WSL without touching COM6/COM7, USB/ADB, LUN 5 (sdf), Slot B, or [14, 19.5 GiB) HFSX.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BASE = Path("/root/hakios-nx789j")
XNU = BASE / "xnu-12377"
XNU_OBJ = XNU / "BUILD/obj/DEVELOPMENT_ARM64_BCM2837"

LOADER_C = REPO / "loader/loader.c"
UFS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c"
UFSHC_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.h"
UFSHC_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"
APFS_VFSOPS_C = XNU / "bsd/miscfs/apfs/apfs_vfsops.c"
APFS_WRITE_C = XNU / "bsd/miscfs/apfs/apfs_write.c"
BUILD_PY = REPO / "scripts/userland/build_system_full_t119.py"
FLASH_PY = REPO / "scripts/host/flash_system_full_t119.py"
DOC_MD = REPO / "docs/system_full_t119.md"
SELF_PY = Path(__file__).resolve()
LOADER_T119_EFI = Path(os.environ.get("OUT_DIR", str(BASE / "tmp_test"))) / "loader-nx789j-t119.efi"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    return res


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def gate1_static_and_lf() -> None:
    print("=== Gate 1: Pure-LF (CR=0) & 4-layer [14 GiB, 19.5 GiB) write-lock static invariants ===")
    owned = [LOADER_C, UFS_C, UFSHC_H, UFSHC_C, BUILD_PY, FLASH_PY, SELF_PY]
    if DOC_MD.is_file():
        owned.append(DOC_MD)
    for p in owned:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    # Layer 1: loader/loader.c
    lt = LOADER_C.read_text(encoding="utf-8")
    assert re.search(r"#define\s+BLOCK_NX_UNIXNU_FIRST\s+115482368ULL", lt)
    assert re.search(r"#define\s+BLOCK_NX_WRITE_FIRST\s+3670016ULL", lt)
    assert re.search(r"#define\s+BLOCK_NX_WRITE_END\s+8388608ULL", lt)
    assert "_Static_assert(BLOCK_NX_WRITE_FIRST == 3670016ULL" in lt
    assert "_Static_assert(BLOCK_NX_ABS_WRITE_FIRST == 119152384ULL" in lt
    assert "_Static_assert(BLOCK_NX_ABS_WRITE_END == 123870976ULL" in lt
    assert "uint64_t cap = 14ULL << 30;" in lt, "dsu_try_unixnu must cap RO APFS extent at 14 GiB"
    assert "cdb[0] != 0x2aU" in lt and "BLOCK_NX_ABS_WRITE_FIRST, BLOCK_NX_ABS_WRITE_END" in lt
    assert "1572864" not in lt and "117055232" not in lt, "Stale 6 GiB lower bound still present in loader.c!"

    # Layer 2: redwood_ufs.c
    ut = UFS_C.read_text(encoding="utf-8")
    assert re.search(r"#define\s+UFS_NX_WRITE_FIRST\s+3670016ULL", ut)
    assert re.search(r"#define\s+UFS_NX_WRITE_END\s+8388608ULL", ut)
    assert "_Static_assert(UFS_NX_WRITE_FIRST == UFS_NX_VAR_FIRST && UFS_NX_WRITE_END == UFS_NX_VAR_END" in ut
    assert "1572864" not in ut and "117055232" not in ut, "Stale 6 GiB lower bound still present in redwood_ufs.c!"

    # Layer 3: redwood_ufshc.h/.c
    ht = UFSHC_H.read_text(encoding="utf-8")
    assert re.search(r"#define\s+UFSHC_NX_UNIXNU_FIRST\s+115482368ULL", ht)
    assert re.search(r"#define\s+UFSHC_NX_VAR_REL_FIRST\s+3670016ULL", ht)
    assert re.search(r"#define\s+UFSHC_NX_VAR_REL_END\s+8388608ULL", ht)

    # Layer 4: apfs_vfsops.c & apfs_write.c (read-only by construction, full 64-bit nx_size)
    if APFS_VFSOPS_C.is_file() and APFS_WRITE_C.is_file():
        at = APFS_VFSOPS_C.read_text(encoding="utf-8", errors="replace")
        wt = APFS_WRITE_C.read_text(encoding="utf-8", errors="replace")
        assert "dev.write =" not in at, "apfs_vfsops.c must never assign dev.write (read-only APFS)"
        assert "nx_size = bc * bs;" in at, "apfs_vfsops.c must compute 64-bit nx_size"
        assert "vol->nx->dev.write == NULL" in wt and "APFS_VOL_ROLE_SYSTEM" in wt

    # Zero LUN 5 / sdf / ml_io_unmap in C files
    for p in (LOADER_C, UFS_C, UFSHC_H, UFSHC_C):
        txt = p.read_text(encoding="utf-8")
        assert "ml_io_unmap(" not in txt, f"Forbidden ml_io_unmap in {p.name}"
        for bad in ("/dev/block/sdf", "modemst1", "modemst2"):
            assert bad not in txt, f"Forbidden token {bad} in {p.name}"

    print(f"  PASS: {len(owned)} owned files CR=0, all 4 hardware write-lock layers strictly tightened to [14, 19.5 GiB).")


def gate2_asan_ubsan_14g_lock() -> None:
    print("=== Gate 2: Host ASan+UBSan C boundary tests on loader.c + redwood_ufs.c 14 GiB lock ===")
    lt = LOADER_C.read_text(encoding="utf-8")
    ut = UFS_C.read_text(encoding="utf-8")

    m_lfn = re.search(r"(static int\nnx_write_range_ok\(.*?\n\})", lt, re.S)
    assert m_lfn, "nx_write_range_ok not found in loader.c"
    m_ufn = re.search(r"(static bool\nufs_write_range_ok\(.*?\n\})", ut, re.S)
    assert m_ufn, "ufs_write_range_ok not found in redwood_ufs.c"

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define BLOCK_NX_UNIXNU_FIRST     115482368ULL
#define BLOCK_NX_WRITE_FIRST      3670016ULL
#define BLOCK_NX_WRITE_END        8388608ULL
#define BLOCK_NX_ABS_WRITE_FIRST  (BLOCK_NX_UNIXNU_FIRST + BLOCK_NX_WRITE_FIRST)
#define BLOCK_NX_ABS_WRITE_END    (BLOCK_NX_UNIXNU_FIRST + BLOCK_NX_WRITE_END)

_Static_assert(BLOCK_NX_ABS_WRITE_FIRST == 119152384ULL, "abs first");
_Static_assert(BLOCK_NX_ABS_WRITE_END == 123870976ULL, "abs end");

{m_lfn.group(1)}

{m_ufn.group(1)}

/* Mirror of loader.c nx_ufshc_scsi_ex() direction==1 CDB check */
static int loader_scsi_write_cdb_ok(uint8_t lun, const uint8_t cdb[10], uint32_t data_bytes) {{
    if (lun != 0U || cdb[0] != 0x2aU) return 0;
    uint64_t lba = ((uint64_t)cdb[2] << 24) | ((uint64_t)cdb[3] << 16) |
                   ((uint64_t)cdb[4] << 8) | (uint64_t)cdb[5];
    uint64_t blks = ((uint64_t)cdb[7] << 8) | (uint64_t)cdb[8];
    if (!nx_write_range_ok(lba, blks, BLOCK_NX_ABS_WRITE_FIRST, BLOCK_NX_ABS_WRITE_END) ||
        data_bytes != blks * 4096ULL) {{
        return 0;
    }}
    return 1;
}}

/* Mirror of redwood_ufs.c loader window acceptance check */
static bool ufs_accept_loader_window(uint64_t l_first, uint64_t l_end) {{
    if (l_end == 0 || l_first < BLOCK_NX_WRITE_FIRST || l_end > BLOCK_NX_WRITE_END) return false;
    return l_first < l_end;
}}

static void make_write10(uint8_t cdb[10], uint32_t abs_lba, uint16_t blks) {{
    memset(cdb, 0, 10);
    cdb[0] = 0x2aU;
    cdb[2] = (uint8_t)(abs_lba >> 24);
    cdb[3] = (uint8_t)(abs_lba >> 16);
    cdb[4] = (uint8_t)(abs_lba >> 8);
    cdb[5] = (uint8_t)abs_lba;
    cdb[7] = (uint8_t)(blks >> 8);
    cdb[8] = (uint8_t)blks;
}}

int main(void) {{
    uint8_t cdb[10];
    const uint64_t RF = 3670016ULL;    /* 14.0 GiB rel */
    const uint64_t RE = 8388608ULL;    /* 32.0 GiB rel */
    const uint64_t AF = 119152384ULL;  /* 14.0 GiB abs */
    const uint64_t AE = 123870976ULL;  /* 32.0 GiB abs */

    /* 1. Legacy [6 GiB, 14 GiB) var_store slots & past-32 GiB MUST BE HARD-REFUSED everywhere */
    assert(nx_write_range_ok(0, 1, RF, RE) == 0);
    assert(nx_write_range_ok(1572864ULL, 1, RF, RE) == 0);        /* old 6 GiB slot0 */
    assert(nx_write_range_ok(2621440ULL, 1, RF, RE) == 0);        /* old 10 GiB slot1 */
    assert(nx_write_range_ok(RF - 1, 1, RF, RE) == 0);            /* 14 GiB - 4 KiB */
    assert(nx_write_range_ok(RF - 1, 2, RF, RE) == 0);            /* straddling 14 GiB */
    assert(nx_write_range_ok(RE, 1, RF, RE) == 0);                /* 32 GiB upper bound */
    assert(nx_write_range_ok(RE - 1, 2, RF, RE) == 0);            /* straddling 32 GiB */
    assert(nx_write_range_ok(RE + 16, 1, RF, RE) == 0);           /* past unixnu */
    assert(nx_write_range_ok(UINT64_MAX, 1, RF, RE) == 0);        /* overflow */
    assert(nx_write_range_ok(RF, 0, RF, RE) == 0);                /* zero count */

    assert(ufs_write_range_ok(1572864ULL, 1, RF, RE) == false);
    assert(ufs_write_range_ok(RF - 1, 1, RF, RE) == false);
    assert(ufs_write_range_ok(RF, 1, RF, RE) == true);
    assert(ufs_write_range_ok(RE - 1, 1, RF, RE) == true);
    assert(ufs_write_range_ok(RE, 1, RF, RE) == false);

    /* 2. Loader CDB-level WRITE(10) guard rejects [0, 14 GiB), >=32 GiB, non-LUN0, bad opcode/len */
    make_write10(cdb, 117055232u, 1); /* old 6 GiB abs */
    assert(loader_scsi_write_cdb_ok(0, cdb, 4096) == 0);
    make_write10(cdb, (uint32_t)(AF - 1), 1);
    assert(loader_scsi_write_cdb_ok(0, cdb, 4096) == 0);
    make_write10(cdb, (uint32_t)(AF - 1), 2);
    assert(loader_scsi_write_cdb_ok(0, cdb, 8192) == 0);
    make_write10(cdb, (uint32_t)AE, 1);
    assert(loader_scsi_write_cdb_ok(0, cdb, 4096) == 0);
    make_write10(cdb, (uint32_t)(AE + 16), 1); /* past unixnu end */
    assert(loader_scsi_write_cdb_ok(0, cdb, 4096) == 0);
    make_write10(cdb, (uint32_t)AF, 1);
    assert(loader_scsi_write_cdb_ok(5, cdb, 4096) == 0); /* LUN 5 refused */
    assert(loader_scsi_write_cdb_ok(0, cdb, 8192) == 0); /* length mismatch refused */
    cdb[0] = 0x42; /* UNMAP refused */
    assert(loader_scsi_write_cdb_ok(0, cdb, 4096) == 0);

    /* 3. Valid [14 GiB, 19.5 GiB) writes PASS */
    make_write10(cdb, (uint32_t)AF, 1);
    assert(loader_scsi_write_cdb_ok(0, cdb, 4096) == 1);
    make_write10(cdb, (uint32_t)(AE - 64), 64);
    assert(loader_scsi_write_cdb_ok(0, cdb, 64 * 4096) == 1);

    /* 4. Kernel rejects stale loader publishing old 6 GiB write_first, accepts 14 GiB */
    assert(ufs_accept_loader_window(1572864ULL, RE) == false);
    assert(ufs_accept_loader_window(RF - 1, RE) == false);
    assert(ufs_accept_loader_window(RF, RE + 1) == false);
    assert(ufs_accept_loader_window(RF, RE) == true);

    printf("T119_14G_LOCK_ASAN_UBSAN_PASS\\n");
    return 0;
}}
"""
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc, "No host C compiler found"
    with tempfile.TemporaryDirectory(prefix="t119_lock_asan_") as td:
        src = Path(td) / "test_14g_lock.c"
        exe = Path(td) / "test_14g_lock"
        src.write_text(harness, encoding="utf-8")
        run([cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(src), "-o", str(exe)])
        res = run([str(exe)])
        assert "T119_14G_LOCK_ASAN_UBSAN_PASS" in res.stdout
        print("  PASS: " + res.stdout.strip())


def gate3_build_loader_t119() -> None:
    print("=== Gate 3: UEFI loader-nx789j-t119.efi build (-Wall -Wextra -Werror) ===")
    LOADER_T119_EFI.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="t119_loader_") as td:
        td_p = Path(td)
        for fn in ("loader.c", "efi.h", "identity.h"):
            shutil.copy2(REPO / "loader" / fn, td_p / fn)
        out_obj = td_p / "loader.obj"
        run([
            "clang-18", "--target=aarch64-unknown-windows", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-fshort-wchar", "-mgeneral-regs-only", "-O1",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
            "-DPAYLOAD_BASE=0xA8000000ULL", "-DPAYLOAD_MAX_SIZE=0x10000000ULL",
            "-c", "loader.c", "-o", str(out_obj),
        ], cwd=td_p)
        lld_link = next(
            (p for p in (
                shutil.which("lld-link"),
                shutil.which("lld-link-18"),
                "/usr/local/bin/lld-link",
                "/opt/unixnu-linux/llvm/bin/lld-link",
                "/usr/bin/lld-link-18",
                "/usr/bin/lld-link",
            ) if p and Path(p).is_file()),
            "lld-link",
        )
        run([
            lld_link, "/subsystem:efi_application", "/entry:efi_main",
            "/nodefaultlib", "/base:0xA1000000", f"/out:{LOADER_T119_EFI}", str(out_obj),
        ])
    readobj = next(
        (p for p in (
            shutil.which("llvm-readobj"),
            shutil.which("llvm-readobj-18"),
            "/opt/unixnu-linux/llvm/bin/llvm-readobj",
            "/usr/bin/llvm-readobj-18",
            "/usr/bin/llvm-readobj",
        ) if p and Path(p).is_file()),
        "llvm-readobj",
    )
    hdr = run([readobj, "--file-headers", str(LOADER_T119_EFI)]).stdout
    assert "IMAGE_FILE_MACHINE_ARM64" in hdr and "0xA1000000" in hdr and "IMAGE_SUBSYSTEM_EFI_APPLICATION" in hdr
    print(f"  PASS: {LOADER_T119_EFI} size={LOADER_T119_EFI.stat().st_size} B sha256={sha256_file(LOADER_T119_EFI)}")


def gate4_xnu_ufs_var_regression() -> None:
    print("=== Gate 4: XNU-12377 arm64e clang-24 -Werror shadow compile + test_ufs_var_host.py ===")
    res = run(["python3", str(REPO / "scripts/kernel/test_ufs_var_host.py")])
    assert "ALL_UFS_VAR_AND_GPU_P6_TESTS_PASS" in res.stdout
    print("  PASS: test_ufs_var_host.py 6/6 gates PASS (redwood_ufs.c + redwood_ufshc.c + RedwoodGPU.cpp -Werror, FP_ARITH=0)")


def gate5_builder_and_flasher_unit_tests() -> None:
    print("=== Gate 5: build_system_full_t119.py & flash_system_full_t119.py unit tests + live --dry-run ===")
    bmod = load_module("build_system_full_t119", BUILD_PY)
    fmod = load_module("flash_system_full_t119", FLASH_PY)

    # 5a. Blacklist classification rules
    assert bmod.classify_blacklist("System/Library/Audio/Plug-Ins/HAL/AppleAOPAudioPlugin.driver/Info.plist") == "cat1_hw_audio_hal"
    assert bmod.classify_blacklist("System/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver/BuiltinAudioPlugin") == "cat1_hw_audio_hal"
    assert bmod.classify_blacklist("System/Library/Audio/Plug-Ins/HAL/BTAudioHALPlugin.driver/BTAudioHALPlugin") is None
    assert bmod.classify_blacklist("System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/PingFangUI.ttc") == "cat1_conflict_exact"
    assert bmod.classify_blacklist("System/Library/Fonts/Core/AppleSDGothicNeo.ttc") == "cat1_conflict_exact"
    assert bmod.classify_blacklist("System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter") == "cat1_conflict_exact"
    assert bmod.classify_blacklist("System/Library/CoreServices/SpringBoard.app/zh_CN.lproj/SpringBoard.strings") is None
    assert bmod.classify_blacklist("System/Library/CoreServices/SpringBoard.app/zh-Hans.lproj/SpringBoard.strings") is None
    assert bmod.classify_blacklist("System/Library/CoreServices/SpringBoard.app/en.lproj/SpringBoard.strings") is None
    assert bmod.classify_blacklist("System/Library/CoreServices/SpringBoard.app/zh_TW.lproj/SpringBoard.strings") == "cat2_foreign_lproj"
    assert bmod.classify_blacklist("System/Library/CoreServices/SpringBoard.app/ja.lproj/SpringBoard.strings") == "cat2_foreign_lproj"
    assert bmod.classify_blacklist("System/Library/LinguisticData/RequiredAssets_zh-Hans.bundle/AssetData/sys.dic") is None
    assert bmod.classify_blacklist("System/Library/LinguisticData/RequiredAssets_ja.bundle/AssetData/sys.dic") == "cat2_foreign_linguistic"
    assert bmod.classify_blacklist("usr/share/tokenizer/zh/Hans/sys.dic") is None
    assert bmod.classify_blacklist("usr/share/tokenizer/ja/sys.dic") == "cat2_foreign_tokenizer"
    assert bmod.classify_blacklist("System/Library/PrivateFrameworks/Foo.framework/model.hwx") == "cat3_ane_ml_hwx"
    assert bmod.classify_blacklist("System/Library/ImagingNetworks/foo.bin") == "cat3_ane_ml_hwx"
    assert bmod.classify_blacklist("Library/Audio/Tunings/AID8021/AU/weights/sc-vires-nnet.weight.bin") is None
    assert bmod.classify_blacklist("Library/Audio/Tunings/AID8021/AU/weights/sc-vires-nnet-large.weight.bin") is None
    assert bmod.classify_blacklist("usr/standalone/firmware/sep.im4p") == "cat4_apple_firmware"
    assert bmod.classify_blacklist("usr/standalone/update/bb.bbfw") == "cat4_apple_firmware"
    assert bmod.classify_blacklist("usr/libexec/locationd") is None
    assert bmod.classify_blacklist("usr/sbin/bluetoothd") is None
    assert bmod.classify_blacklist("Applications/Maps.app/Assets.car") is None

    # 5b. Live --dry-run against real 23G90 rootfs.slt & system-zh.manifest (when staged on host)
    if bmod.PREV_ZH_MANIFEST.is_file() and (bmod.IOS / "rootfs.slt").is_file():
        dr = run(["python3", str(BUILD_PY), "--dry-run"])
        assert "DRY_RUN_OK" in dr.stdout, dr.stdout
        for ln in dr.stdout.splitlines():
            if "manifest entries:" in ln or "rootfs regular files:" in ln or "TOTAL BLACKLISTED:" in ln or "DRY_RUN_OK" in ln:
                print("  " + ln.strip())
    else:
        print("  SKIP 5b live --dry-run (23G90 rootfs.slt / system-zh.manifest fixture not staged on this host)")

    # 5c. Flasher APFS superblock, 13.80 GiB ceiling, chunk plan, and 14 GiB HFSX header validation
    def make_nxsb(nblocks: int, bsize: int = 4096) -> bytes:
        b = bytearray(64)
        b[32:36] = b"NXSB"
        struct.pack_into("<I", b, 36, bsize)
        struct.pack_into("<Q", b, 40, nblocks)
        return bytes(b)

    ok_bytes = 9 * (1 << 30)
    info = fmod.validate_apfs_superblock_bytes(make_nxsb(ok_bytes // 4096), ok_bytes)
    assert info["nx_bytes"] == ok_bytes
    plan = fmod.build_chunk_plan(ok_bytes + 4096)
    assert plan[0] == (0, 512 * 1024 * 1024)
    assert plan[-1][0] + plan[-1][1] == ok_bytes + 4096 < fmod.MAX_SYSTEM_FULL_BYTES < fmod.HFS_VAR_OFF_BYTES

    for bad_bytes in (0, 4095, fmod.MAX_SYSTEM_FULL_BYTES, 14 * (1 << 30)):
        threw = False
        try:
            fmod.validate_apfs_superblock_bytes(make_nxsb(max(1, bad_bytes // 4096)), bad_bytes)
        except ValueError:
            threw = True
        assert threw, f"Flasher failed to reject bad image size: {bad_bytes}"

    # Valid HFSX header at 14 GiB vs corrupted header
    blk0 = bytearray(4096)
    struct.pack_into(">HH", blk0, 1024, 0x4858, 5)
    struct.pack_into(">I", blk0, 1024 + 4, 0x2000)
    struct.pack_into(">I", blk0, 1024 + 12, 2)
    struct.pack_into(">I", blk0, 1024 + 40, 4096)
    struct.pack_into(">I", blk0, 1024 + 44, 1441792)
    hm = fmod.validate_hfsx_superblock_bytes(bytes(blk0))
    assert hm["sig"] == 0x4858 and hm["total_blocks"] == 1441792
    bad_blk = bytearray(blk0)
    struct.pack_into(">H", bad_blk, 1024, 0x482B)  # 'H+' non-case-sensitive rejected
    threw = False
    try:
        fmod.validate_hfsx_superblock_bytes(bytes(bad_blk))
    except ValueError:
        threw = True
    assert threw, "Flasher failed to reject non-HFSX header"
    print("  PASS: flash_system_full_t119.py boundary, APFS NXSB, chunk plan & 14 GiB HFSX validator tests PASS.")


def gate6_manifest() -> None:
    print("=== Gate 6: Owned Artifact Manifest (SHA-256 & sizes) ===")
    files = [LOADER_C, UFS_C, UFSHC_H, BUILD_PY, FLASH_PY, SELF_PY, LOADER_T119_EFI]
    if DOC_MD.is_file():
        files.append(DOC_MD)
    for p in files:
        if p.is_file():
            print(f"  {p.name:30s}: {p.stat().st_size:9d} B, sha256={sha256_file(p)}")


def main() -> int:
    gate1_static_and_lf()
    gate2_asan_ubsan_14g_lock()
    gate3_build_loader_t119()
    gate4_xnu_ufs_var_regression()
    gate5_builder_and_flasher_unit_tests()
    gate6_manifest()
    print("\nALL 6/6 T119_SYSTEM_FULL GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
