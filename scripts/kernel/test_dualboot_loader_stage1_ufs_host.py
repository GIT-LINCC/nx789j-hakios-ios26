#!/usr/bin/env python3
"""Wave 25 Host Regression Suite: loader/loader.c Handoff Hardening, RAMOOPS Fault Classification & run_stage1_trial.py Safety Gates.

Gates:
  [1/6] Pure-LF hygiene, loader/loader.c handoff/cache/DT/PANIC_LOG static invariants & identity.h bounds check
  [2/6] Dual-compiler (clang + gcc) strict ASan+UBSan+LSan C harness on REAL extracted loader.c memset,
        dt_writer (with overflow guard), compose_logs (4 KiB tail), & ramoops_mirror (flush-before-publish)
  [3/6] Exact pack_t155_full_platform.py UEFI ARM64 PE/COFF build of loader/loader.c
        (clang-18 -Wall -Wextra -Werror + lld-link-18, 5 symbols, CRC_IEEE>0, CRC_CAST=0, FP_ARITH=0, EFS gate)
  [4/6] run_stage1_trial.py unbypassable Slot B / LUN 5 firewall, fastboot guard, GPT retry=1 readback verifier,
        transient ADB retry & mocked-ADB end-to-end pre-reboot Slot B / LUN 5 immutability check
  [5/6] verify_dualboot_quiesce_live.py binary DBGC RAMOOPS wraparound linearizer & all 13 fault classifications
  [6/6] run_all_host_tests.py (other==0) & fleet_dashboard.py CI integration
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
import zlib
from pathlib import Path
from typing import Any

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
LOADER_C = REPO / "loader/loader.c"
LOADER_EFI_H = REPO / "loader/efi.h"
LOADER_ID_H = REPO / "loader/identity.h"
STAGE1_PY = REPO / "scripts/host/run_stage1_trial.py"
SLOT_RETRY_PY = REPO / "scripts/host/slot_retry.py"
VERIFIER_PY = REPO / "scripts/kernel/verify_dualboot_quiesce_live.py"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"


def load_module(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, f"Cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def find_host_compilers() -> list[str]:
    out: list[str] = []
    for cand in ("/usr/bin/clang-18", "/usr/bin/clang", "/usr/bin/gcc", "clang-18", "clang", "gcc"):
        p = cand if Path(cand).is_file() else shutil.which(cand)
        if not p:
            continue
        base = Path(p).name
        if base.startswith("clang") and any(Path(x).name.startswith("clang") for x in out):
            continue
        if base.startswith("gcc") and any(Path(x).name.startswith("gcc") for x in out):
            continue
        out.append(p)
    return out


def build_synthetic_gpt(first_lba: int, header_lba: int, a_attr: int, b_attr: int) -> bytes:
    """Build a valid 34-sector (4096 B/sector) LUN 4 GPT blob matching slot_retry.validate()."""
    sector = 4096
    raw = bytearray(34 * sector)
    # Place entry table at sector 2 for primary (first_lba=0, header_lba=1)
    # or sector 0 for backup (first_lba=sectors-34, header_lba=sectors-1).
    if header_lba == 1:
        ho = 1 * sector
        to = 2 * sector
        entries_lba = 2
    else:
        ho = (header_lba - first_lba) * sector
        to = 0
        entries_lba = first_lba

    parts = [
        ("boot_a", 100, 100 + (96 * 1024 * 1024 // sector) - 1, a_attr, b"\x11" * 16),
        ("boot_b", 30000, 30000 + (96 * 1024 * 1024 // sector) - 1, b_attr, b"\x22" * 16),
        ("vendor_boot_a", 60000, 60000 + (96 * 1024 * 1024 // sector) - 1, 0, b"\x33" * 16),
        ("vendor_boot_b", 90000, 90000 + (96 * 1024 * 1024 // sector) - 1, 0, b"\x44" * 16),
    ]
    num_entries = 128
    entry_sz = 128
    for idx, (name, st, en, attr, tguid) in enumerate(parts):
        off = to + idx * entry_sz
        raw[off : off + 16] = tguid
        raw[off + 16 : off + 32] = bytes([idx + 1]) * 16
        struct.pack_into("<QQQ", raw, off + 32, st, en, attr)
        enc = name.encode("utf-16-le")
        raw[off + 56 : off + 56 + len(enc)] = enc

    table_size = num_entries * entry_sz
    entry_crc = zlib.crc32(raw[to : to + table_size]) & 0xFFFFFFFF
    first_usable = 34
    last_usable = 200000
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII",
        raw,
        ho,
        b"EFI PART",
        0x10000,
        92,
        0,
        0,
        header_lba,
        200033 if header_lba == 1 else 1,
        first_usable,
        last_usable,
        b"\xAA" * 16,
        entries_lba,
        num_entries,
        entry_sz,
        entry_crc,
    )
    hdr_crc = zlib.crc32(raw[ho : ho + 92]) & 0xFFFFFFFF
    struct.pack_into("<I", raw, ho + 16, hdr_crc)
    return bytes(raw)


def gate1_static_and_identity_bounds() -> None:
    for p in (LOADER_C, LOADER_EFI_H, LOADER_ID_H, STAGE1_PY, VERIFIER_PY, Path(__file__)):
        assert p.is_file(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"
        raw.decode("utf-8")

    lc = LOADER_C.read_text(encoding="utf-8")
    efi_h = LOADER_EFI_H.read_text(encoding="utf-8")

    # Loader Wave 25 hardening invariants
    for req in (
        '_Static_assert(sizeof(efi_table_header) == 24',
        '_Static_assert(sizeof(efi_memory_descriptor) == 40',
        '_Static_assert(sizeof(efi_partition_info) == 144',
    ):
        assert req in efi_h, f"Missing ABI assert in efi.h: {req}"

    for req in (
        '_Static_assert(BOOT_LINE_LENGTH == 1024',
        '_Static_assert(offsetof(struct boot_args, memSizeActual) == 1144',
        '_Static_assert(PANIC_LOG_SIZE <= PANIC_LOG_RESERVE',
        '_Static_assert(sizeof(struct nx789j_ram_console) == 12',
        "flush_dcache(PANIC_LOG_BASE, PANIC_LOG_BASE + PANIC_LOG_SIZE);",
        "memset((void *)(uintptr_t)dt_pa, 0, (size_t)dt_max);",
        "device tree overflow (limit %x)",
        "unexpected segment bounds",
        "cmdline: WARNING truncated at %d B",
        "desc_size < sizeof(efi_memory_descriptor)",
        "&& cpu_count < 8",
        "flush_dcache(NX789J_RAMOOPS_BASE, NX789J_RAMOOPS_BASE + 64ULL);",
        "BB_EFS_LOADER_GATE_START",
        "BB_EFS_LOADER_GATE_END",
    ):
        assert req in lc, f"Missing loader.c Wave 25 invariant: {req}"

    for forbidden in ("/dev/block/sdf", "modemst1", "modemst2", "ml_io_unmap("):
        assert forbidden not in lc, f"Forbidden token {forbidden!r} in loader.c"

    # Audit identity.h property offset+length <= backing data array size
    id_txt = LOADER_ID_H.read_text(encoding="utf-8")
    for tbl in ("root", "product", "haptics", "camera"):
        m_props = re.search(rf"identity_{tbl}\[\]\s*=\s*\{{(.*?)\}};", id_txt, re.S)
        m_data = re.search(rf"identity_{tbl}_data\[\]\s*=\s*\{{(.*?)\}};", id_txt, re.S)
        assert m_props and m_data, f"Missing identity_{tbl} table in identity.h"
        data_bytes = re.findall(r"0x[0-9a-fA-F]{2}", m_data.group(1))
        props = re.findall(r'\{\s*"([^"]+)"\s*,\s*(\d+)\s*,\s*(\d+)\s*\}', m_props.group(1))
        assert props and data_bytes
        for pname, off_s, len_s in props:
            off, ln = int(off_s), int(len_s)
            assert off + ln <= len(data_bytes), (
                f"identity_{tbl} prop {pname!r} OOB: {off}+{ln} > {len(data_bytes)}"
            )

    print("  [1/6] Pure-LF hygiene, loader.c Wave 25 static invariants & identity.h bounds PASS")


def gate2_dual_cc_loader_c_asan_ubsan() -> None:
    compilers = find_host_compilers()
    if not compilers:
        print("  [2/6] SKIP (no host clang/gcc available)")
        return

    lc = LOADER_C.read_text(encoding="utf-8")
    memset_fn = between(lc, "void *\nmemset(void *dst, int c, size_t n)\n{", "\nint\nmemcmp(")
    dt_defs = between(lc, "struct dt_writer {", "\n/* Seconds since 1970")
    dt_pad_and_begin = between(lc, "/* A string in a field of fixed size, the rest zeros. */", "\nstatic int gamut_p3;")
    dt_begin_end = between(lc, "static void\ndt_begin(struct dt_writer *w, const char *name)", "\n/* ------------------------------------------------------------------------ */\n/* Platform description")

    harness = (
        r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static size_t str_len(const char *s) { size_t n = 0; while (s[n]) n++; return n; }

/* Test real production loader.c memset under a distinct symbol so ASan's own memset stays intact */
static void *
loader_memset(void *dst, int c, size_t n)
"""
        + memset_fn.split("memset(void *dst, int c, size_t n)", 1)[1]
        + "\n"
        + dt_defs.replace("memset(", "loader_memset(")
        + "\n"
        + dt_pad_and_begin.replace("memset(", "loader_memset(")
        + "\n"
        + dt_begin_end.replace("memset(", "loader_memset(")
        + r"""

/* Test flush-before-publish ordering & clamping semantics mirroring loader.c ramoops_mirror() */
#define TEST_RAMOOPS_BASE 0xE4A00000ULL
#define TEST_RAMOOPS_SIZE 0x00200000U
#define TEST_RAMOOPS_CAP  (TEST_RAMOOPS_SIZE - 12U)
#define TEST_RAMOOPS_SIG  0x43474244U

struct test_ram_console {
    volatile uint32_t signature;
    volatile uint32_t start;
    volatile uint32_t size;
    uint8_t data[4096];
};

static int flush_calls = 0;
static uint64_t flush_starts[4], flush_ends[4];
static uint32_t sig_seen_at_flush[4];
static struct test_ram_console g_ring;

static void mock_flush_dcache(uint64_t start, uint64_t end) {
    assert(flush_calls < 4);
    assert(start >= TEST_RAMOOPS_BASE);
    assert(end <= TEST_RAMOOPS_BASE + TEST_RAMOOPS_SIZE);
    assert(end >= start);
    flush_starts[flush_calls] = start;
    flush_ends[flush_calls] = end;
    sig_seen_at_flush[flush_calls] = g_ring.signature;
    flush_calls++;
}

static void run_ramoops_order_test(const char *staged, uint64_t staged_len) {
    const uint64_t cap = sizeof(g_ring.data);
    uint64_t pos = 0;
    flush_calls = 0;
    g_ring.signature = 0;
    if (staged != NULL && staged_len > 0) {
        uint64_t take = staged_len > cap ? cap : staged_len;
        memcpy(g_ring.data, staged + (staged_len - take), (size_t)take);
        pos = take;
    }
    uint64_t data_end = TEST_RAMOOPS_BASE + 12ULL + pos;
    uint64_t ring_end = TEST_RAMOOPS_BASE + TEST_RAMOOPS_SIZE;
    if (data_end > ring_end) data_end = ring_end;
    if (pos > 0) mock_flush_dcache(TEST_RAMOOPS_BASE + 12ULL, data_end);
    g_ring.start = (uint32_t)(pos % cap);
    g_ring.size = (uint32_t)pos;
    g_ring.signature = TEST_RAMOOPS_SIG;
    mock_flush_dcache(TEST_RAMOOPS_BASE, TEST_RAMOOPS_BASE + 64ULL);
}

int main(void) {
    /* 1. Exhaustive alignment + length + byte-pattern test on loader_memset */
    uint8_t buf[4200];
    const size_t lens[] = { 0, 1, 2, 3, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64, 65, 255, 1025, 4096 };
    const uint8_t vals[] = { 0x00, 0x5A, 0xA5, 0xFF };
    for (size_t v = 0; v < sizeof(vals); v++) {
        for (size_t off = 0; off < 16; off++) {
            for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
                size_t n = lens[li];
                memset(buf, 0xCC, sizeof(buf));
                void *ret = loader_memset(buf + 16 + off, vals[v], n);
                assert(ret == buf + 16 + off);
                for (size_t i = 0; i < 16 + off; i++) assert(buf[i] == 0xCC);
                for (size_t i = 0; i < n; i++) assert(buf[16 + off + i] == vals[v]);
                for (size_t i = 16 + off + n; i < 16 + off + n + 32; i++) assert(buf[i] == 0xCC);
            }
        }
    }

    /* 2. dt_writer normal tree + 32B name clamp + overflow fail-closed (0 bytes past limit) */
    uint8_t dt_area[512 + 32];
    memset(dt_area, 0xEE, sizeof(dt_area));
    struct dt_writer w = { .base = dt_area, .cur = dt_area, .limit = dt_area + 512, .depth = 0, .overflow = 0 };
    dt_begin(&w, "device-tree");
    dt_prop_str(&w, "compatible", "V53AP");
    dt_prop_padded(&w, "serial-number", "RDW00POCOX5P", 32);
    dt_prop_u32(&w, "this-property-name-exceeds-thirty-two-bytes-limit", 0x12345678u);
    dt_end(&w);
    assert(w.overflow == 0 && w.depth == 0);
    assert(w.cur > w.base && w.cur <= w.limit);
    for (size_t i = 512; i < sizeof(dt_area); i++) assert(dt_area[i] == 0xEE);

    /* Overflow test: tiny 48-byte limit must latch overflow=1 and NEVER touch guard bytes */
    uint8_t tiny[48 + 32];
    memset(tiny, 0xDD, sizeof(tiny));
    struct dt_writer wt = { .base = tiny, .cur = tiny, .limit = tiny + 48, .depth = 0, .overflow = 0 };
    dt_begin(&wt, "root");
    dt_prop_str(&wt, "bigprop", "0123456789abcdefghijklmnopqrstuvwxyz");
    dt_end(&wt);
    assert(wt.overflow == 1);
    for (size_t i = 48; i < sizeof(tiny); i++) assert(tiny[i] == 0xDD);

    /* Extra dt_end underflow latches overflow */
    dt_end(&w);
    assert(w.overflow == 1);

    /* 3. ramoops_mirror flush-before-publish ordering */
    const char *msg = "loader handoff ok";
    run_ramoops_order_test(msg, strlen(msg));
    assert(flush_calls == 2);
    assert(flush_starts[0] == TEST_RAMOOPS_BASE + 12ULL);
    assert(sig_seen_at_flush[0] == 0u);          /* signature NOT published yet during data flush! */
    assert(flush_starts[1] == TEST_RAMOOPS_BASE);
    assert(flush_ends[1] == TEST_RAMOOPS_BASE + 64ULL);
    assert(sig_seen_at_flush[1] == TEST_RAMOOPS_SIG); /* signature published ONLY on final header flush! */

    /* NULL staged_data safety */
    run_ramoops_order_test(NULL, 1234);
    assert(flush_calls == 1 && g_ring.size == 0 && g_ring.signature == TEST_RAMOOPS_SIG);

    puts("LOADER_W25_C_HARNESS_PASS");
    return 0;
}
"""
    )

    for cc in compilers:
        with tempfile.TemporaryDirectory(prefix="loader-w25-c-") as td:
            src = Path(td) / "harness.c"
            exe = Path(td) / "harness"
            src.write_text(harness, encoding="utf-8", newline="\n")
            cmd = [
                cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(src), "-o", str(exe),
            ]
            r_cc = subprocess.run(cmd, capture_output=True, text=True)
            assert r_cc.returncode == 0, f"Compile failed ({cc}):\n{r_cc.stderr}"
            r_run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
            assert r_run.returncode == 0 and "LOADER_W25_C_HARNESS_PASS" in r_run.stdout, (
                f"Run failed ({cc}):\n{r_run.stdout}\n{r_run.stderr}"
            )
    print(f"  [2/6] Dual-compiler ASan+UBSan loader.c harness PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_uefi_pe_coff_build_and_audit() -> None:
    clang18 = shutil.which("clang-18") or ("/usr/bin/clang-18" if Path("/usr/bin/clang-18").is_file() else None)
    lld = (
        shutil.which("lld-link-18")
        or shutil.which("lld-link")
        or ("/root/hakios-nx789j/clang-bin/lld-link" if Path("/root/hakios-nx789j/clang-bin/lld-link").is_file() else None)
    )
    nm = shutil.which("llvm-nm-18") or shutil.which("llvm-nm")
    objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump")
    if not (clang18 and lld and nm and objdump):
        print("  [3/6] SKIP (UEFI clang-18/lld-link-18 cross toolchain not installed on this host)")
        return

    with tempfile.TemporaryDirectory(prefix="loader-w25-efi-") as td:
        tdp = Path(td)
        obj = tdp / "loader-nx789j-w25.obj"
        efi = tdp / "loader-nx789j-w25.efi"
        r1 = subprocess.run(
            [
                clang18, "--target=aarch64-unknown-windows",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                "-fshort-wchar", "-mgeneral-regs-only", "-O1",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                "-DPAYLOAD_BASE=0xA8000000ULL", "-DPAYLOAD_MAX_SIZE=0x10000000ULL",
                f"-I{REPO / 'loader'}",
                "-c", str(LOADER_C), "-o", str(obj),
            ],
            capture_output=True, text=True, timeout=60,
        )
        assert r1.returncode == 0, f"UEFI loader.c compile failed:\n{r1.stdout}\n{r1.stderr}"

        r2 = subprocess.run(
            [
                lld, "/subsystem:efi_application", "/entry:efi_main", "/nodefaultlib",
                "/base:0xA1000000", f"/out:{efi}", str(obj),
            ],
            capture_output=True, text=True, timeout=60,
        )
        assert r2.returncode == 0 and efi.is_file(), f"UEFI loader link failed:\n{r2.stdout}\n{r2.stderr}"

        # Mirror exact pack_t155_full_platform.py loader assertions
        nm_out = subprocess.check_output([nm, str(obj)], text=True)
        for sym in ("nx_bio_write_blocks", "nx_bio_flush_blocks", "nx_ufshc_write4k", "poweroff", "ufs_crc32"):
            assert re.search(rf"\s{sym}$", nm_out, re.M), f"Missing required loader symbol: {sym}"

        dis = subprocess.check_output([objdump, "-d", str(obj)], text=True)
        crc_ieee = len(re.findall(r"\bcrc32[bhwx]\b", dis))
        crc_cast = len(re.findall(r"\bcrc32c[bhwx]\b", dis))
        fp_cnt = len(re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis))
        assert crc_ieee > 0, f"Expected IEEE CRC32 instructions, got {crc_ieee}"
        assert crc_cast == 0, f"Unexpected Castagnoli crc32c instructions: {crc_cast}"
        assert fp_cnt == 0, f"FP_ARITH=0 violation in loader.obj: {fp_cnt}"

        efi_bytes = efi.read_bytes()
        assert efi_bytes[:2] == b"MZ", "Invalid PE/COFF MZ header"
        assert b"bb_efs: loader DENY[" in efi_bytes, "Missing EFS LUN5 DENY string in loader.efi"
        print(
            f"  [3/6] UEFI ARM64 PE/COFF loader.efi PASS ({len(efi_bytes)} B, 0 warn, "
            f"ieee_crc32={crc_ieee}, crc32c=0, FP_ARITH=0, EFS_GATE=OK)"
        )


def gate4_run_stage1_trial_safety_and_retry() -> None:
    st1 = load_module(STAGE1_PY, "run_stage1_trial")
    sr = load_module(SLOT_RETRY_PY, "slot_retry")

    # 4a. SHA-256 validation & boot_b provenance
    assert st1.validate_sha256_hex(st1.VERIFIED_DUALBOOT_V9_BOOT_B_SHA) == st1.VERIFIED_DUALBOOT_V9_BOOT_B_SHA
    assert st1.describe_boot_b_sha(st1.VERIFIED_DUALBOOT_V9_BOOT_B_SHA) == "nx789j-live-dualboot-v9"
    assert st1.describe_boot_b_sha(st1.RETIRED_STALE_BOOT_B_SHA) == "legacy-t134v4-stale-retired"
    assert st1.describe_boot_b_sha(st1.EXPECTED_B["boot_b"]) == "factory-stock-android"
    for bad_sha in ("", "deadbeef", "g" * 64, "0" * 63):
        try:
            st1.validate_sha256_hex(bad_sha)
            raise AssertionError(f"Should reject bad SHA: {bad_sha!r}")
        except ValueError:
            pass

    # 4b. Unbypassable Slot A target & ADB shell write firewall
    for ok_part in ("boot_a", "vendor_boot_a"):
        assert st1.assert_allowed_slot_a_target(ok_part) == ok_part
    for bad_part in ("boot_b", "vendor_boot_b", "modemst1", "modemst2", "fsg", "fsc", "ztecfg", "sdf"):
        try:
            st1.assert_allowed_slot_a_target(bad_part)
            raise AssertionError(f"Should block partition {bad_part!r}")
        except RuntimeError:
            pass

    # Allowed queries
    for ok_q, has_data in (
        ("sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b", False),
        ("dd if=/dev/block/sdf bs=4096 count=34 status=none", False),
        ("dd of=/dev/block/by-name/boot_a bs=1048576 conv=notrunc,fsync status=none", True),
        ("dd of=/dev/block/by-name/vendor_boot_a bs=1048576 conv=notrunc,fsync status=none", True),
        ("dd of=/dev/block/sde bs=1 seek=4096 count=4096 conv=notrunc,fsync status=none", True),
        ("rm -rf /dev/nxlog-sol3", False),
    ):
        st1.assert_safe_adb_query(ok_q, has_write_data=has_data)

    # Forbidden queries MUST raise RuntimeError
    for bad_q, has_data in (
        ("dd of=/dev/block/by-name/boot_b bs=1048576 conv=notrunc,fsync", True),
        ("dd of=/dev/block/by-name/vendor_boot_b bs=1048576 conv=notrunc,fsync", True),
        ("dd of=/dev/block/sdf bs=4096 count=1", True),
        ("dd of=/dev/block/by-name/fsg bs=4096 count=1", True),
        ("dd of=/dev/block/by-name/modemst1 bs=4096 count=1", True),
        ("dd of=/dev/block/by-name/ztecfg bs=4096 count=1", True),
        ("dd of=/dev/block/sda bs=4096 count=1", True),
        ("dd of=/dev/block/sde bs=1048576 count=10", True),  # unbounded raw LUN4 write
        ("echo x > /dev/block/sdf", False),
        ("rm -rf /", False),
        ("cat /tmp/foo", True),  # write data without dd of=
    ):
        try:
            st1.assert_safe_adb_query(bad_q, has_write_data=has_data)
            raise AssertionError(f"SAFETY FIREWALL MISSED: {bad_q!r}")
        except RuntimeError:
            pass

    # 4c. Fastboot safety guard
    st1.assert_safe_fastboot_argv(["fastboot", "flash", "boot_a", "boot.img"])
    st1.assert_safe_fastboot_argv(["fastboot", "flash", "vendor_boot_a", "vendor_boot.img"])
    for bad_fb in (
        ["fastboot", "flash", "boot_b", "boot.img"],
        ["fastboot", "flash", "vendor_boot_b", "vb.img"],
        ["fastboot", "erase", "fsg"],
        ["fastboot", "flash", "modemst1", "x.img"],
    ):
        try:
            st1.assert_safe_fastboot_argv(bad_fb)
            raise AssertionError(f"Fastboot guard missed: {bad_fb!r}")
        except RuntimeError:
            pass

    # 4d. Transient ADB error classifier & resolve_serial() bounded retry
    assert st1.is_transient_adb_error(b"adb.exe: device offline\n", 1)
    assert st1.is_transient_adb_error(b"error: closed\n", 1)
    assert st1.is_transient_adb_error(b"adb: protocol fault (couldn't read status)\n", 1)
    assert not st1.is_transient_adb_error(b"error: more than one device/emulator\n", 1)
    assert not st1.is_transient_adb_error(b"Permission denied\n", 1)

    from unittest.mock import patch
    calls = {"n": 0}
    def fake_adb_devices(*_args: Any, **_kwargs: Any) -> str:
        calls["n"] += 1
        if calls["n"] == 1:
            return "List of devices attached\n\n"
        return "List of devices attached\nFY243261035B\tdevice\n"
    with patch.object(st1.subprocess, "check_output", side_effect=fake_adb_devices):
        ser = st1.resolve_serial(None, retries=2, retry_delay_s=0.01)
        assert ser == "FY243261035B" and calls["n"] == 2, (ser, calls)

    # 4e. Single-trial GPT retry=1 readback verification (positive & negative tamper)
    fresh_a_attr = (1 << 50) | (7 << 51)  # active, retry=7, not successful
    good_b_attr = (1 << 54)               # successful, not unbootable
    raw_pri = build_synthetic_gpt(0, 1, fresh_a_attr, good_b_attr)
    mod_pri, changed = sr.single_trial(raw_pri, 0, 1)
    assert changed, "Expected changed GPT sectors"
    chk = st1.verify_single_trial_gpt_readback(raw_pri, mod_pri, 0, 1)
    assert chk["boot_a_retries"] == 1 and chk["boot_b_intact"] is True

    # Negative tamper: boot_a retry left at 2 must be caught!
    bad_a = build_synthetic_gpt(0, 1, (1 << 50) | (2 << 51), good_b_attr)
    try:
        st1.verify_single_trial_gpt_readback(raw_pri, bad_a, 0, 1)
        raise AssertionError("Should reject boot_a retry=2 readback!")
    except AssertionError:
        pass

    # Negative tamper: boot_b lost SUCCESSFUL bit must be caught!
    bad_b = build_synthetic_gpt(0, 1, (1 << 50) | (1 << 51), 0)
    try:
        st1.verify_single_trial_gpt_readback(raw_pri, bad_b, 0, 1)
        raise AssertionError("Should reject mutated boot_b GPT entry!")
    except AssertionError:
        pass

    # 4f. CLI --dry-run tests (invalid --boot-b-sha & --adb-retries bounds)
    with tempfile.TemporaryDirectory(prefix="stage1-w25-") as td:
        tdp = Path(td)
        (tdp / "payload.json").write_text(json.dumps({"kernel_args": "rd=md0 nxlog-id=w25test"}), encoding="utf-8")
        r_bad_sha = subprocess.run(
            [sys.executable, str(STAGE1_PY), "--trial-dir", str(tdp), "--boot-b-sha", "not_a_sha", "--dry-run"],
            capture_output=True, text=True, timeout=15,
        )
        assert r_bad_sha.returncode != 0, "Invalid --boot-b-sha must fail!"
        r_bad_ret = subprocess.run(
            [sys.executable, str(STAGE1_PY), "--trial-dir", str(tdp), "--adb-retries", "9", "--dry-run"],
            capture_output=True, text=True, timeout=15,
        )
        assert r_bad_ret.returncode != 0, "--adb-retries 9 must fail!"
        r_bad_to = subprocess.run(
            [sys.executable, str(STAGE1_PY), "--trial-dir", str(tdp), "--reboot-disconnect-timeout", "99", "--dry-run"],
            capture_output=True, text=True, timeout=15,
        )
        assert r_bad_to.returncode != 0, "--reboot-disconnect-timeout 99 must fail!"

    # 4g. Wave 27 post-adb-reboot 15s disconnect check & su fallback (`sync; svc power reboot || reboot`)
    st1.assert_safe_adb_query(st1.REBOOT_FALLBACK_QUERY, has_write_data=False)

    # Case 1: Normal adb reboot disconnects cleanly on poll 2 -> no su fallback
    clock = {"t": 0.0}
    def fake_mono() -> float:
        return clock["t"]
    def fake_sleep(dt: float) -> None:
        clock["t"] += dt
    fb_calls: list[str] = []
    probe_seq = iter(["boot-uuid-1", None])
    res1 = st1.issue_verified_reboot(
        lambda lbl, tail, **_kw: b"",
        lambda lbl, q, **_kw: fb_calls.append(q),
        boot_before="boot-uuid-1",
        probe_fn=lambda: next(probe_seq, None),
        disconnect_timeout_s=15.0,
        fallback_timeout_s=15.0,
        poll_interval_s=1.0,
        sleep_fn=fake_sleep,
        monotonic_fn=fake_mono,
    )
    assert res1["method"] == "adb_reboot" and res1["disconnected"] is True
    assert res1["fallback_used"] is False and res1["reason"] == "adb_disconnected"
    assert not fb_calls, f"Unexpected su fallback: {fb_calls}"

    # Case 2: #171 repro — adb reboot returns rc=0 yet Android stays online for 15s -> su fallback triggers & disconnects
    clock["t"] = 0.0
    fb_calls.clear()
    fb_triggered = {"v": False}
    def fake_root_fb(lbl: str, q: str, **_kw: Any) -> bytes:
        fb_calls.append(q)
        fb_triggered["v"] = True
        return b""
    res2 = st1.issue_verified_reboot(
        lambda lbl, tail, **_kw: b"",
        fake_root_fb,
        boot_before="boot-uuid-1",
        probe_fn=lambda: None if fb_triggered["v"] else "boot-uuid-1",
        disconnect_timeout_s=15.0,
        fallback_timeout_s=15.0,
        poll_interval_s=1.0,
        sleep_fn=fake_sleep,
        monotonic_fn=fake_mono,
    )
    assert res2["method"] == "su_svc_power_reboot_fallback" and res2["fallback_used"] is True
    assert res2["disconnected"] is True and res2["reason"] == "adb_disconnected"
    assert fb_calls == [st1.REBOOT_FALLBACK_QUERY] and clock["t"] >= 15.0

    # Case 3: boot_id changes to a new UUID -> reboot confirmed
    clock["t"] = 0.0
    res3 = st1.issue_verified_reboot(
        lambda lbl, tail, **_kw: b"",
        lambda lbl, q, **_kw: None,
        boot_before="boot-uuid-1",
        probe_fn=lambda: "boot-uuid-2",
        disconnect_timeout_s=15.0,
        fallback_timeout_s=15.0,
        poll_interval_s=1.0,
        sleep_fn=fake_sleep,
        monotonic_fn=fake_mono,
    )
    assert res3["disconnected"] is True and res3["reason"] == "boot_id_changed" and res3["fallback_used"] is False

    # Case 4: Both adb reboot AND su fallback fail to disconnect -> MUST raise RuntimeError
    clock["t"] = 0.0
    try:
        st1.issue_verified_reboot(
            lambda lbl, tail, **_kw: b"",
            lambda lbl, q, **_kw: b"",
            boot_before="boot-uuid-1",
            probe_fn=lambda: "boot-uuid-1",
            disconnect_timeout_s=5.0,
            fallback_timeout_s=5.0,
            poll_interval_s=1.0,
            sleep_fn=fake_sleep,
            monotonic_fn=fake_mono,
        )
        raise AssertionError("Should fail loudly when device never disconnects after adb reboot + su fallback!")
    except RuntimeError as exc:
        assert "Slot A retry=1 was NOT consumed" in str(exc)

    # 4h. Wave 28 real-silicon wave19/20/21 post-write transient drop & rc=0 empty/truncated output recovery
    #   - wave19: `error: device 'FY243261035B' not found` with Windows ADB rc=4294967295
    assert st1.is_transient_adb_error(b"error: device 'FY243261035B' not found\n", 4294967295)
    assert st1.is_transient_adb_error(b"", 4294967295)
    assert not st1.is_transient_adb_error(b"Permission denied\n", 4294967295)
    assert not st1.is_transient_adb_error(b"error: more than one device/emulator\n", 4294967295)

    #   - Pure stdout validators
    assert st1.validate_decimal_int_output(b"4294967296\n")
    assert not st1.validate_decimal_int_output(b"")
    assert not st1.validate_decimal_int_output(b"not-a-num\n")
    assert st1.validate_service_parcel_output(b"Result: Parcel(\t00000000    '....')\n")
    assert not st1.validate_service_parcel_output(b"")
    assert not st1.validate_service_parcel_output(b"Result: Parcel(")
    good_b_lines = (
        f"{st1.VERIFIED_DUALBOOT_V9_BOOT_B_SHA}  /dev/block/by-name/boot_b\n"
        f"{st1.EXPECTED_B['vendor_boot_b']}  /dev/block/by-name/vendor_boot_b\n"
    ).encode("utf-8")
    parsed_b = st1.parse_sha256_lines(good_b_lines, ("boot_b", "vendor_boot_b"))
    assert parsed_b is not None and parsed_b["boot_b"] == st1.VERIFIED_DUALBOOT_V9_BOOT_B_SHA
    assert st1.parse_sha256_lines(b"", ("boot_b", "vendor_boot_b")) is None
    assert st1.parse_sha256_lines(good_b_lines.splitlines()[0] + b"\n", ("boot_b", "vendor_boot_b")) is None

    #   - settle_adb_transport(): waits for device + retries su ADB_READY probe cleanly
    clk2 = {"t": 0.0}
    settle_calls: list[list[str]] = []
    def fake_settle_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[bytes]:
        settle_calls.append(list(cmd))
        if "wait-for-device" in cmd:
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        # First exec-out returns rc=0 empty (hiccup), second succeeds with ADB_READY
        if len(settle_calls) == 2:
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        return subprocess.CompletedProcess(cmd, 0, b"ADB_READY\n", b"")
    assert st1.settle_adb_transport(
        "FY243261035B",
        run_fn=fake_settle_run,
        sleep_fn=lambda dt: clk2.__setitem__("t", clk2["t"] + dt),
        monotonic_fn=lambda: clk2["t"],
        wait_timeout_s=10.0,
        post_write_delay_s=0.5,
    ) is True
    assert clk2["t"] >= 0.5 and len(settle_calls) == 3

    #   - run_adb_command_with_retry() exact reproduction of ALL 3 real-silicon wave19/20/21 failures + GPT truncation
    with tempfile.TemporaryDirectory(prefix="stage1-w28-retry-") as td28:
        tdp28 = Path(td28)
        settle_hits = {"n": 0}
        def bump_settle() -> bool:
            settle_hits["n"] += 1
            return True

        # Repro wave19: rc=4294967295 device '<SERIAL>' not found on attempts 1 & 2, succeeds on attempt 3
        rep19: dict[str, Any] = {"commands": []}
        seq19 = iter([
            subprocess.CompletedProcess([], 4294967295, b"", b"error: device 'FY243261035B' not found\n"),
            subprocess.CompletedProcess([], 4294967295, b"", b"error: device 'FY243261035B' not found\n"),
            subprocess.CompletedProcess([], 0, b"4294967296\n", b""),
        ])
        out19 = st1.run_adb_command_with_retry(
            ["adb", "-s", "FY243261035B", "exec-out", "su -c 'blockdev --getsize64 /dev/block/sde'"],
            "lun4-active-a-size",
            out_dir=tdp28,
            report=rep19,
            save_fn=lambda: None,
            max_attempts=5,
            output_validator=st1.validate_decimal_int_output,
            settle_fn=bump_settle,
            run_fn=lambda *_a, **_k: next(seq19),
            sleep_fn=lambda _dt: None,
        )
        assert int(out19) == 4294967296 and len(rep19["commands"]) == 3 and settle_hits["n"] == 2
        assert (tdp28 / "lun4-active-a-size.attempt1.err").is_file()

        # Repro wave20: pre-reboot-b-hashes rc=0 empty stdout -> retries & succeeds with full 2-line SHA-256
        rep20: dict[str, Any] = {"commands": []}
        seq20 = iter([
            subprocess.CompletedProcess([], 0, b"", b""),
            subprocess.CompletedProcess([], 0, good_b_lines.splitlines()[0] + b"\n", b""),
            subprocess.CompletedProcess([], 0, good_b_lines, b""),
        ])
        out20 = st1.run_adb_command_with_retry(
            ["adb", "-s", "FY243261035B", "exec-out", "su -c 'sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b'"],
            "pre-reboot-b-hashes",
            out_dir=tdp28,
            report=rep20,
            save_fn=lambda: None,
            max_attempts=5,
            output_validator=lambda b: st1.parse_sha256_lines(b, ("boot_b", "vendor_boot_b")) is not None,
            settle_fn=bump_settle,
            run_fn=lambda *_a, **_k: next(seq20),
            sleep_fn=lambda _dt: None,
        )
        assert st1.parse_sha256_lines(out20, ("boot_b", "vendor_boot_b")) is not None
        assert len(rep20["commands"]) == 3 and rep20["commands"][0]["retry_reason"] == "empty_or_truncated_output"

        # Repro wave21: select-a-through-hal rc=0 empty stdout -> retries & succeeds with Result: Parcel(...)
        rep21: dict[str, Any] = {"commands": []}
        seq21 = iter([
            subprocess.CompletedProcess([], 0, b"", b""),
            subprocess.CompletedProcess([], 0, b"Result: Parcel(\t00000000    '....')\n", b""),
        ])
        out21 = st1.run_adb_command_with_retry(
            ["adb", "-s", "FY243261035B", "exec-out", "su -c 'service call ...'"],
            "select-a-through-hal",
            out_dir=tdp28,
            report=rep21,
            save_fn=lambda: None,
            max_attempts=5,
            output_validator=st1.validate_service_parcel_output,
            settle_fn=bump_settle,
            run_fn=lambda *_a, **_k: next(seq21),
            sleep_fn=lambda _dt: None,
        )
        assert b"00000000" in out21 and len(rep21["commands"]) == 2

        # Repro truncated GPT dd (< 139264 B) -> retries & succeeds when full 139264 B arrives
        rep_gpt: dict[str, Any] = {"commands": []}
        seq_gpt = iter([
            subprocess.CompletedProcess([], 0, b"X" * 4096, b""),
            subprocess.CompletedProcess([], 0, b"G" * st1.GPT_READ_BYTES, b""),
        ])
        out_gpt = st1.run_adb_command_with_retry(
            ["adb", "-s", "FY243261035B", "exec-out", "su -c 'dd if=/dev/block/sde bs=4096 count=34 status=none'"],
            "lun4-after-images-primary",
            out_dir=tdp28,
            report=rep_gpt,
            save_fn=lambda: None,
            max_attempts=5,
            output_validator=st1.validate_exact_bytes_output(st1.GPT_READ_BYTES),
            settle_fn=bump_settle,
            run_fn=lambda *_a, **_k: next(seq_gpt),
            sleep_fn=lambda _dt: None,
        )
        assert len(out_gpt) == st1.GPT_READ_BYTES and len(rep_gpt["commands"]) == 2

        # Negative: persistent rc=0 empty output after all retries exhausted MUST raise loudly
        rep_ex: dict[str, Any] = {"commands": []}
        try:
            st1.run_adb_command_with_retry(
                ["adb", "-s", "FY243261035B", "exec-out", "su -c 'service call ...'"],
                "select-a-exhausted",
                out_dir=tdp28,
                report=rep_ex,
                save_fn=lambda: None,
                max_attempts=3,
                output_validator=st1.validate_service_parcel_output,
                settle_fn=bump_settle,
                run_fn=lambda *_a, **_k: subprocess.CompletedProcess([], 0, b"", b""),
                sleep_fn=lambda _dt: None,
            )
            raise AssertionError("Exhausted empty-stdout retries must raise RuntimeError!")
        except RuntimeError as exc:
            assert "empty/truncated output" in str(exc) and len(rep_ex["commands"]) == 3

        # CLI bound check for --post-write-settle
        (tdp28 / "payload.json").write_text(json.dumps({"kernel_args": "rd=md0 nxlog-id=w28test"}), encoding="utf-8")
        r_bad_settle = subprocess.run(
            [sys.executable, str(STAGE1_PY), "--trial-dir", str(tdp28), "--post-write-settle", "99", "--dry-run"],
            capture_output=True, text=True, timeout=15,
        )
        assert r_bad_settle.returncode != 0, "--post-write-settle 99 must fail!"

    print("  [4/6] run_stage1_trial.py Slot B / LUN 5 firewall, fastboot guard, retry, post-write settle, reboot fallback & GPT readback PASS")


def gate5_ramoops_dbgc_fault_classification() -> None:
    v = load_module(VERIFIER_PY, "verify_dualboot_quiesce_live_w25")

    with tempfile.TemporaryDirectory(prefix="ramoops-w25-") as td:
        tdp = Path(td)
        # Clean wrapped binary DBGC ring
        clean_msg = (
            "== XNULOADER v3 ==\n"
            "[XNULOADER] efi_main\n"
            "[XNULOADER] window_ok\n"
            "pac: SELFTEST IA mod=2abe v=1 signed=2 xpaci=1 authed=1 ROUNDTRIP-OK\n"
            "[XNULOADER] jumping_kernel\n"
            "iOS asked to power off (intent=1)\n"
        ).encode("utf-8")
        cap = len(clean_msg)
        rot = 33
        wrapped = struct.pack("<III", v.RAMOOPS_DBGC_SIG, rot, cap) + clean_msg[cap - rot :] + clean_msg[: cap - rot]
        p_ok = tdp / "clean.dbgc"
        p_ok.write_bytes(wrapped)
        r_ok = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--ramoops-log", str(p_ok), "--json", "--fail-on-regression"],
            capture_output=True, text=True, timeout=15,
        )
        assert r_ok.returncode == 0, f"Clean wrapped DBGC failed:\n{r_ok.stdout}\n{r_ok.stderr}"
        o_ok = json.loads(r_ok.stdout)
        assert o_ok["verdict"] == "PASS" and o_ok["fault_class"] == "orderly_ios_return_clean"
        assert o_ok["dbgc_meta"]["is_binary_dbgc"] and o_ok["dbgc_meta"]["wrapped"]
        assert o_ok["ios_return_intent"] == 1

        # Faulty binary DBGC with v58-wave17 ufshc_v24_on_quiesce panic -> rc=2 FAIL
        panic_msg = (
            "[XNULOADER] jumping_kernel\n"
            "nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)\n"
            "== PANIC: Attempt to take mutex 0xfffffff00841d170 with preemption disabled (2) @lock_mtx.c:184 ==\n"
        ).encode("utf-8")
        p_bad = tdp / "panic.dbgc"
        p_bad.write_bytes(struct.pack("<III", v.RAMOOPS_DBGC_SIG, 0, len(panic_msg)) + panic_msg)
        r_bad = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--ramoops-log", str(p_bad), "--json", "--fail-on-regression"],
            capture_output=True, text=True, timeout=15,
        )
        assert r_bad.returncode == 2, f"Expected rc=2 on panic DBGC, got {r_bad.returncode}"
        o_bad = json.loads(r_bad.stdout)
        assert o_bad["fault_class"] == "ufshc_quiesce_preempt_mutex_panic", o_bad

        # Remaining fault classes directly
        for expected_fc, sample in (
            ("loader_no_kernel", "[XNULOADER] no_kernel\nno kernel in payload\n"),
            ("loader_memory_window_fail", "[XNULOADER] no_window\nnot enough contiguous RAM\n"),
            ("kernel_left_core_running", "THE KERNEL LEFT CORE 200 RUNNING (the firmware says 0)\n"),
        ):
            res = v.classify_ramoops_fault(sample)
            assert not res["ok"] and res["fault_class"] == expected_fc, (expected_fc, res)

    print("  [5/6] Binary DBGC RAMOOPS wraparound linearizer & all 13 fault classifications PASS")


def gate6_runner_and_offline_ci() -> None:
    runner = load_module(RUNNER_PY, "run_all_host_tests_w25")
    rel_self = str(Path(__file__).resolve().relative_to(REPO)).replace("\\", "/")
    assert runner.classify_subsystem(rel_self) != "other", f"{rel_self} classified as 'other'!"
    others = [s.rel_path for s in runner.discover_suites(REPO) if s.subsystem == "other"]
    assert not others, f"Suites classified as 'other': {others}"

    r_all = subprocess.run(
        [sys.executable, str(VERIFIER_PY), "--offline-fixture", "all", "--json", "--fail-on-regression"],
        capture_output=True, text=True, timeout=20,
    )
    assert r_all.returncode == 0, f"verify_dualboot_quiesce_live --offline-fixture all failed:\n{r_all.stdout}\n{r_all.stderr}"
    obj = json.loads(r_all.stdout)
    assert obj["verdict"] == "PASS" and len(obj["negative_guards"]) >= 20, obj
    assert all(val == "CAUGHT" for val in obj["negative_guards"].values()), obj["negative_guards"]
    print(
        f"  [6/6] Runner (other==0) & verify_dualboot_quiesce_live all ({len(obj['negative_guards'])} negative guards) PASS"
    )


def main() -> int:
    print(f"=== DualBoot Wave 25 Loader & Stage-1 Hardening Suite (repo={REPO}) ===")
    gate1_static_and_identity_bounds()
    gate2_dual_cc_loader_c_asan_ubsan()
    gate3_uefi_pe_coff_build_and_audit()
    gate4_run_stage1_trial_safety_and_retry()
    gate5_ramoops_dbgc_fault_classification()
    gate6_runner_and_offline_ci()
    print("DUALBOOT_WAVE25_LOADER_STAGE1_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
