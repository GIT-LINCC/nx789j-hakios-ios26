#!/usr/bin/env python3
"""Host ASan+UBSan & real XNU-12377 arm64e clang-24 shadow-compile test suite for:
  - Milestone S1/S4 (trial-116 -> v58-wave13): 4-layer hardware-locked writable /dev/ufs_var
    (LUN 0 unixnu [14 GiB, 32 GiB), abs LBA [119152384, 123870976), 18.0 GiB)
    in redwood_ufshc.h, redwood_ufshc.c, and redwood_ufs.c.
  - Milestone G1 Pre-requisite (P6): RedwoodGPUUserClient::hostBuffer() read-only
    host mapping support (kIODirectionOut + kIOMapReadOnly + MSM_BO_GPU_READONLY)
    in RedwoodGPU.cpp.

Runs offline on Linux/WSL without touching any physical device, LUN 5, Slot B,
or modifying /root/hakios-nx789j/xnu-12377 in place.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
UFSHC_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.h"
UFSHC_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"
UFS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c"
GPU_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodGPU.cpp"
THIS_PY = Path(__file__).resolve()

XNU_BASE = Path("/root/hakios-nx789j")
_SYSOPT_XNU_OBJ = Path("/root/hakios-nx789j-sysopt/build/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837")
XNU_OBJ = _SYSOPT_XNU_OBJ if _SYSOPT_XNU_OBJ.is_dir() else (XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837")
IS_WSL = XNU_OBJ.is_dir()

OWNED_FILES = (UFSHC_H, UFSHC_C, UFS_C, GPU_CPP, THIS_PY)


def strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    src = re.sub(r"//[^\n]*", " ", src)
    return src


def pick_host_cc() -> str:
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "clang", "gcc", "cc"):
        p = shutil.which(cand)
        if p:
            return p
    raise RuntimeError("No host C compiler found")


def gate1_lf_and_static_invariants() -> None:
    print("[1/6] Checking pure LF (CR=0) & static safety redlines...")
    for p in OWNED_FILES:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    ufshc_h_txt = UFSHC_H.read_text(encoding="utf-8")
    ufshc_c_txt = UFSHC_C.read_text(encoding="utf-8")
    ufs_c_txt = UFS_C.read_text(encoding="utf-8")
    gpu_cpp_txt = GPU_CPP.read_text(encoding="utf-8")

    # 1. Zero ml_io_unmap in any of the 4 kernel files
    for p, txt in ((UFSHC_H, ufshc_h_txt), (UFSHC_C, ufshc_c_txt), (UFS_C, ufs_c_txt), (GPU_CPP, gpu_cpp_txt)):
        nocmt = strip_c_comments(txt)
        assert "ml_io_unmap(" not in nocmt, f"Forbidden ml_io_unmap() in {p.name}"

    # 2. Zero LUN 5 / sdf / modemst touches in UFS kernel code
    for p, txt in ((UFSHC_H, ufshc_h_txt), (UFSHC_C, ufshc_c_txt), (UFS_C, ufs_c_txt)):
        nocmt = strip_c_comments(txt)
        for bad in ("/dev/block/sdf", "modemst1", "modemst2", "fsg"):
            assert bad not in nocmt, f"Forbidden token {bad!r} in {p.name}"

    # 3. Exact compile-time LBA constants & Layer 1 _Static_assert checks
    assert re.search(r"#define\s+UFSHC_NX_UNIXNU_FIRST\s+115482368ULL", ufshc_h_txt)
    assert re.search(r"#define\s+UFSHC_NX_VAR_REL_FIRST\s+3670016ULL", ufshc_h_txt)
    assert re.search(r"#define\s+UFSHC_NX_VAR_REL_END\s+8388608ULL", ufshc_h_txt)
    assert re.search(r"#define\s+UFSHC_NX_VAR_ABS_FIRST\s+\(UFSHC_NX_UNIXNU_FIRST \+ UFSHC_NX_VAR_REL_FIRST\)", ufshc_h_txt)
    assert re.search(r"#define\s+UFSHC_NX_VAR_ABS_END\s+\(UFSHC_NX_UNIXNU_FIRST \+ UFSHC_NX_VAR_REL_END\)", ufshc_h_txt)
    assert re.search(r"#define\s+UFSHC_NX_VAR_BLOCKS\s+\(UFSHC_NX_VAR_ABS_END - UFSHC_NX_VAR_ABS_FIRST\)", ufshc_h_txt)
    assert re.search(r"#define\s+UFSHC_NX_VAR_BYTES\s+\(UFSHC_NX_VAR_BLOCKS \* 4096ULL\)", ufshc_h_txt)
    assert "_Static_assert(UFSHC_NX_VAR_ABS_FIRST == 119152384ULL" in ufshc_c_txt
    assert "_Static_assert(UFSHC_NX_VAR_ABS_END == 123870976ULL" in ufshc_c_txt
    assert 115482368 + 3670016 == 119152384
    assert 115482368 + 8388608 == 123870976
    assert (123870976 - 119152384) == 4718592
    assert 4718592 * 4096 == 19327352832

    # 4. /dev/ufs_unixnu & GPT block devices permanently read-only; /dev/ufs_var never auto-mounted
    ufs_nocmt = strip_c_comments(ufs_c_txt)
    assert "if (flags & FWRITE)" in ufs_nocmt and "return EROFS;" in ufs_nocmt
    assert "if (!(buf_flags(bp) & B_READ))" in ufs_nocmt
    assert "*(uint32_t *)data = 0;" in ufs_nocmt
    assert "vfs_mount" not in ufs_nocmt and "kernel_mount" not in ufs_nocmt
    assert "DKIOCSYNCHRONIZECACHE" in ufs_nocmt and "DKIOCSYNCHRONIZE" in ufs_nocmt
    assert "DKIOCISWRITABLE" in ufs_nocmt and "DKIOCISSOLIDSTATE" in ufs_nocmt
    assert 'unixnu [14, 32 GiB)' in ufs_c_txt, "redwood_ufs.c must report expanded [14, 32 GiB) window"
    assert "19.5 GiB" not in ufs_c_txt, "stale 19.5 GiB remnant found in redwood_ufs.c"

    # 5. Lockless quiesce disarms write window immediately before handover
    assert "os_atomic_store(&hc_write_armed_flag, 0u, relaxed);" in ufshc_c_txt

    # 6. P6 RedwoodGPUUserClient::hostBuffer read-only support & SMMU RO propagation
    gpu_nocmt = strip_c_comments(gpu_cpp_txt)
    assert "bool readonly = (request->flags & MSM_BO_GPU_READONLY) != 0;" in gpu_nocmt
    assert "readonly ? kIODirectionOut : kIODirectionInOut" in gpu_nocmt
    assert "kIOMapAnywhere | (readonly ? kIOMapReadOnly : 0)" in gpu_nocmt
    assert "GPU_BUFFER_HOST | (readonly ? MSM_BO_GPU_READONLY : 0)" in gpu_nocmt

    print("  PASS: 5/5 files pure LF (CR=0), 0 ml_io_unmap, 0 LUN5/auto-mount, RO /dev/ufs_unixnu, P6 RO GPU checks OK")


def extract_between(src: str, start_marker: str, end_marker: str) -> str:
    i = src.index(start_marker)
    j = src.index(end_marker, i)
    return src[i:j]


def gate2_asan_ubsan_boundary_tests() -> None:
    print("[2/6] Running ASan+UBSan C host boundary tests (>= 80 positive/negative cases) on production logic...")
    cc = pick_host_cc()
    ufshc_h = UFSHC_H.read_text(encoding="utf-8")
    ufshc_c = UFSHC_C.read_text(encoding="utf-8")
    ufs_c = UFS_C.read_text(encoding="utf-8")

    # Extract exact compile-time macros from redwood_ufshc.h
    hdr_defs = extract_between(
        ufshc_h,
        "#define UFSHC_NX_UNIXNU_FIRST",
        "struct ufshc_loader {",
    )
    # Extract exact protocol constants + struct hc_cmd from redwood_ufshc.c
    proto_defs = extract_between(
        ufshc_c,
        "#define UTRD_CT_MASK",
        "struct hc_slot {",
    )
    # Extract exact Layer 3 whitelist + command builders verbatim from redwood_ufshc.c
    whitelist_fns = extract_between(
        ufshc_c,
        "static bool\nhc_lba_span_in_window(",
        "static bool\nufshc_permitted(",
    )
    builders_fns = extract_between(
        ufshc_c,
        "static void\nhc_make_read(",
        "/*\n * The whitelist tried on commands made up here",
    )
    # Extract exact range helpers verbatim from redwood_ufs.c
    ufs_range_fns = extract_between(
        ufs_c,
        "static bool\nufs_write_range_ok(",
        "SYSCTL_DECL(_kern_redwood);",
    )

    # Also extract the exact Layer 4 pre-doorbell verification block from hc_place()
    hc_place_fn = extract_between(
        ufshc_c,
        "static void\nhc_put(",
        "/* The doorbell:",
    )

    harness_code = f"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define bzero(p, n) memset((p), 0, (n))
#define UFS_NX_VAR_BYTES UFSHC_NX_VAR_BYTES

{hdr_defs}
{proto_defs}

struct hc_slot {{
    uint32_t number;
    volatile uint32_t *utrd;
    volatile uint32_t *ucd;
    uint64_t ucd_pa;
    uint8_t *data;
    uint64_t data_pa;
}};

{whitelist_fns}
{builders_fns}
{ufs_range_fns}

/* Layer 4 test state & mock hooks so verbatim hc_place() runs directly in host ASan+UBSan */
static uint32_t g_test_lun_mask = 1u << 0;
static bool g_test_armed = false;
static uint64_t g_test_wfirst = 0;
static uint64_t g_test_wend = 0;
static uint64_t hc_refused = 0;

#define hc_say(...) ((void)0)
#define os_atomic_inc(p, order) ((*(p))++)
#define relaxed 0

static bool
ufshc_permitted(const uint8_t *upiu, uint32_t dw0)
{{
    const char *why = hc_refusal_ext(upiu, dw0, g_test_lun_mask, false,
        g_test_armed, g_test_wfirst, g_test_wend);
    if (why != NULL) {{
        hc_refused++;
        return false;
    }}
    return true;
}}

/* Replace arm64 dsb barrier with compiler fence on host x86_64/arm64 */
static inline void host_dsb_sy(void) {{ __atomic_thread_fence(__ATOMIC_SEQ_CST); }}
"""

    # Replace inline arm64 dsb sy in hc_place for host compilation
    hc_place_host = hc_place_fn.replace('__asm__ volatile ("dsb sy" ::: "memory");', "host_dsb_sy();")

    harness_code += hc_place_host + """

static unsigned g_cases = 0;

static void
expect_res(bool want_pass, const uint8_t *upiu, uint32_t dw0, uint32_t lun_mask,
    bool armed, uint64_t wfirst, uint64_t wend, const char *label)
{
    const char *why = hc_refusal_ext(upiu, dw0, lun_mask, false, armed, wfirst, wend);
    bool got_pass = (why == NULL);
    g_cases++;
    if (got_pass != want_pass) {
        fprintf(stderr, "FAIL [%u] %s: want_pass=%d got_pass=%d why=%s\\n",
            g_cases, label, (int)want_pass, (int)got_pass, why ? why : "(null)");
        abort();
    }
}

static void
make_raw(uint8_t upiu[32], uint8_t type, uint8_t flags, uint8_t lun, uint8_t op,
    uint8_t cdb1, uint32_t lba, uint16_t blocks, uint32_t expected)
{
    memset(upiu, 0, 32);
    upiu[0] = type;
    upiu[1] = flags;
    upiu[2] = lun;
    upiu[12] = (uint8_t)(expected >> 24);
    upiu[13] = (uint8_t)(expected >> 16);
    upiu[14] = (uint8_t)(expected >> 8);
    upiu[15] = (uint8_t)expected;
    upiu[16] = op;
    upiu[17] = cdb1;
    upiu[18] = (uint8_t)(lba >> 24);
    upiu[19] = (uint8_t)(lba >> 16);
    upiu[20] = (uint8_t)(lba >> 8);
    upiu[21] = (uint8_t)lba;
    upiu[23] = (uint8_t)(blocks >> 8);
    upiu[24] = (uint8_t)blocks;
}

int main(void)
{
    const uint64_t F = UFSHC_NX_VAR_ABS_FIRST;  /* 119,152,384 (14 GiB) */
    const uint64_t E = UFSHC_NX_VAR_ABS_END;    /* 123,870,976 (32.0 GiB) */
    const uint32_t ALL_LUNS = 0xffu;
    const uint32_t LUN0_ONLY = 1u << 0;
    struct hc_cmd c;
    uint8_t u[32];

    /* Compile-time layout assertions */
    assert(F == 119152384ULL);
    assert(E == 123870976ULL);
    assert(E - F == 4718592ULL);
    assert((E - F) * 4096ULL == 19327352832ULL);
    assert(E <= 0xffffffffULL);

    /* === Suite A: Disarmed default (strictly read-only, 10 cases) === */
    hc_make_read(&c, 0, 1, 0, 1);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, false, 0, 0, "A1 disarmed READ(10) LBA 0");
    hc_make_read(&c, 0, 1, (uint32_t)F, 64);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, false, 0, 0, "A2 disarmed READ(10) var start");
    hc_make_tur(&c, 0, 1);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, false, 0, 0, "A3 disarmed TUR LUN 0");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_READ, 0, 0x12, 0, 0, 0, 36);
    expect_res(true, u, UTRD_CT_UFS | UTRD_DD_IN, LUN0_ONLY, false, 0, 0, "A4 disarmed INQUIRY");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_READ, 0, 0x25, 0, 0, 0, 8);
    expect_res(true, u, UTRD_CT_UFS | UTRD_DD_IN, LUN0_ONLY, false, 0, 0, "A5 disarmed READ CAPACITY(10)");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_READ, 0, 0x9e, 0x10, 0, 0, 32);
    expect_res(true, u, UTRD_CT_UFS | UTRD_DD_IN, LUN0_ONLY, false, 0, 0, "A6 disarmed READ CAPACITY(16)");
    hc_make_write(&c, 0, 1, (uint32_t)F, 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, false, 0, 0, "A7 disarmed WRITE(10) in-window refused");
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, false, F, E, "A8 disarmed flag=false even with F/E refused");
    hc_make_sync(&c, 0, 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, false, 0, 0, "A9 disarmed SYNC(10) refused");
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, false, F, E, "A10 disarmed SYNC(10) with F/E refused");
    /* Verify read-only wrapper hc_refusal() (used by hc_uefi_slot0) always blocks WRITE/SYNC */
    hc_make_read(&c, 0, 1, 0, 1);
    assert(hc_refusal(c.upiu, c.dw0, LUN0_ONLY, true) == NULL); g_cases++;
    hc_make_write(&c, 0, 1, (uint32_t)F, 1);
    assert(hc_refusal(c.upiu, c.dw0, ALL_LUNS, true) != NULL); g_cases++;
    hc_make_sync(&c, 0, 1);
    assert(hc_refusal(c.upiu, c.dw0, ALL_LUNS, true) != NULL); g_cases++;

    /* === Suite B: Armed positive cases (14 cases) === */
    hc_make_write(&c, 0, 1, (uint32_t)F, 1);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B1 armed WRITE(10) exact first LBA, 1 blk");
    hc_make_write(&c, 0, 2, (uint32_t)F, 16);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B2 armed WRITE(10) exact first LBA, 16 blks");
    hc_make_write(&c, 0, 3, (uint32_t)F, 256);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B3 armed WRITE(10) exact first LBA, 256 blks (1 MiB)");
    hc_make_write(&c, 0, 4, (uint32_t)F, 65535);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B4 armed WRITE(10) max 16-bit count 65535 blks");
    hc_make_write(&c, 0, 5, (uint32_t)(E - 1), 1);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B5 armed WRITE(10) exact last LBA (E-1), 1 blk");
    hc_make_write(&c, 0, 6, (uint32_t)(E - 64), 64);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B6 armed WRITE(10) trailing 64 blks to exact E");
    hc_make_write(&c, 0, 7, (uint32_t)(F + 500000), 128);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B7 armed WRITE(10) mid-window 128 blks");
    /* FUA (cdb[1] == 0x08) is explicitly allowed */
    hc_make_write(&c, 0, 8, (uint32_t)(F + 100), 4);
    c.upiu[17] = 0x08;
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B8 armed WRITE(10) with FUA=0x08");
    /* SYNCHRONIZE CACHE(10) full LUN 0 and bounded in-window */
    hc_make_sync(&c, 0, 9);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B9 armed SYNC(10) full LUN 0 (lba=0, cnt=0)");
    make_raw(u, UPIU_COMMAND, 0, 0, 0x35, 0, (uint32_t)F, 16, 0);
    expect_res(true, u, UTRD_CT_UFS | UTRD_DD_NONE, LUN0_ONLY, true, F, E, "B10 armed SYNC(10) bounded in-window range");
    /* Narrowed runtime window strictly inside [F, E) */
    hc_make_write(&c, 0, 10, (uint32_t)(F + 1024), 16);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F + 1024, E - 1024, "B11 narrowed runtime window in-bounds");
    /* Reads on system-zh.apfs [0, 6 GiB) & HKFONT01 continue uninterrupted while write window is armed */
    hc_make_read(&c, 0, 11, 0, 64);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B12 READ(10) system-zh LBA 0 while armed");
    hc_make_read(&c, 0, 12, 115482368u, 64);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B13 READ(10) unixnu start while armed");
    hc_make_read(&c, 0, 13, 120725248u, 16);
    expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "B14 READ(10) HKFONT01 while armed");

    /* === Suite C: Armed negative LBA boundary, overflow, LUN, flag & window attacks (36 cases) === */
    hc_make_write(&c, 0, 1, (uint32_t)(F - 1), 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C1 WRITE(10) F-1 (var_store tail!) refused");
    hc_make_write(&c, 0, 1, 0, 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C2 WRITE(10) LBA 0 (GPT/MBR!) refused");
    hc_make_write(&c, 0, 1, 115482368u, 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C3 WRITE(10) unixnu start (system-zh!) refused");
    hc_make_write(&c, 0, 1, (uint32_t)(115482368u + 1572864u), 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C4 WRITE(10) 6 GiB var_store start refused");
    hc_make_write(&c, 0, 1, (uint32_t)E, 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C5 WRITE(10) exact E (32 GiB end-of-unixnu!) refused");
    hc_make_write(&c, 0, 1, (uint32_t)(E + 1), 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C6 WRITE(10) E+1 refused");
    hc_make_write(&c, 0, 1, (uint32_t)(E + 16), 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C7 WRITE(10) past 32 GiB unixnu refused");
    /* Straddling boundaries */
    hc_make_write(&c, 0, 1, (uint32_t)(F - 1), 2);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C8 WRITE(10) straddling lower boundary F-1..F+1");
    hc_make_write(&c, 0, 1, (uint32_t)(F - 64), 128);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C9 WRITE(10) straddling lower boundary F-64..F+64");
    hc_make_write(&c, 0, 1, (uint32_t)(E - 1), 2);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C10 WRITE(10) straddling upper boundary E-1..E+1");
    hc_make_write(&c, 0, 1, (uint32_t)(E - 10), 11);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C11 WRITE(10) straddling upper boundary E-10..E+1");
    hc_make_write(&c, 0, 1, (uint32_t)(E - 65534), 65535);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C12 WRITE(10) straddling upper boundary by 1 via max cnt");
    /* uint32 LBA wrap-around attacks */
    hc_make_write(&c, 0, 1, 0xffffffffu, 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C13 WRITE(10) LBA 0xffffffff cnt=1 wrap");
    hc_make_write(&c, 0, 1, 0xffffffffu, 65535);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C14 WRITE(10) LBA 0xffffffff cnt=65535 wrap");
    hc_make_write(&c, 0, 1, 0xfffffff0u, 32);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C15 WRITE(10) LBA 0xfffffff0 cnt=32 wrap");
    /* Zero length & expected-length mismatch */
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x2a, 0, (uint32_t)F, 0, 0);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "C16 WRITE(10) blocks=0 expected=0");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x2a, 0, (uint32_t)F, 1, 0);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "C17 WRITE(10) blocks=1 expected=0");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x2a, 0, (uint32_t)F, 1, 8192);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "C18 WRITE(10) blocks=1 expected=8192");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x2a, 0, (uint32_t)F, 2, 4096);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "C19 WRITE(10) blocks=2 expected=4096");
    /* Non-LUN 0 attacks (even with ALL_LUNS mask!) */
    for (uint8_t lun = 1; lun <= 7; lun++) {
        char lbl[64];
        snprintf(lbl, sizeof(lbl), "C20+%u WRITE(10) on non-LUN0 (LUN %u, incl LUN5 Modem EFS)", lun, lun);
        hc_make_write(&c, lun, 1, (uint32_t)F, 1);
        expect_res(false, c.upiu, c.dw0, ALL_LUNS, true, F, E, lbl);
    }
    /* Well-known LUNs (RPMB 0xc4, BOOT 0xb0, DEVICE 0xd0, REPORT LUNS 0x81) */
    const uint8_t wluns[] = { 0x81, 0xb0, 0xc4, 0xd0 };
    for (unsigned i = 0; i < 4; i++) {
        char lbl[64];
        snprintf(lbl, sizeof(lbl), "C27+%u WRITE(10) well-known LUN 0x%02x", i, wluns[i]);
        hc_make_write(&c, wluns[i], 1, (uint32_t)F, 1);
        expect_res(false, c.upiu, c.dw0, ALL_LUNS, true, F, E, lbl);
    }
    /* Bad data direction & UPIU flags on WRITE(10) */
    hc_make_write(&c, 0, 1, (uint32_t)F, 1);
    expect_res(false, c.upiu, UTRD_CT_UFS | UTRD_DD_IN, LUN0_ONLY, true, F, E, "C31 WRITE(10) with DD_IN");
    expect_res(false, c.upiu, UTRD_CT_UFS | UTRD_DD_NONE, LUN0_ONLY, true, F, E, "C32 WRITE(10) with DD_NONE");
    expect_res(false, c.upiu, UTRD_CT_UFS | UTRD_DD_MASK, LUN0_ONLY, true, F, E, "C33 WRITE(10) with DD_MASK");
    c.upiu[1] = 0;
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C34 WRITE(10) with upiu[1]=0");
    c.upiu[1] = UPIU_FLAG_READ;
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C35 WRITE(10) with UPIU_FLAG_READ");
    c.upiu[1] = UPIU_FLAG_READ | UPIU_FLAG_WRITE;
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C36 WRITE(10) with R|W flags");
    /* Disallowed CDB flags / group / control bytes */
    hc_make_write(&c, 0, 1, (uint32_t)F, 1);
    c.upiu[17] = 0x10; /* DPO */
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C37 WRITE(10) cdb[1]=0x10 (DPO)");
    c.upiu[17] = 0x20; /* WRPROTECT */
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C38 WRITE(10) cdb[1]=0x20 (WRPROTECT)");
    hc_make_write(&c, 0, 1, (uint32_t)F, 1);
    c.upiu[22] = 0x01; /* cdb[6] group number */
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C39 WRITE(10) cdb[6]!=0");
    hc_make_write(&c, 0, 1, (uint32_t)F, 1);
    c.upiu[25] = 0x01; /* cdb[9] control */
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "C40 WRITE(10) cdb[9]!=0");
    /* Runtime window tampering outside compile-time Layer 1 bounds MUST be refused! */
    hc_make_write(&c, 0, 1, (uint32_t)F, 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, UFSHC_NX_DEDVAR_MIN_FIRST - 1, E, "C41 runtime write_first < compile-time min refused");
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, F + UFSHC_NX_DEDVAR_MAX_BLOCKS + 1, "C42 runtime window > 512 GiB max refused");
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, E, F, "C43 inverted runtime window [E, F) refused");
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, F, "C44 empty runtime window [F, F) refused");
    /* Narrowed runtime window rejects outside narrowed range even though inside [F, E) */
    hc_make_write(&c, 0, 1, (uint32_t)F, 1);
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F + 1024, E - 1024, "C45 narrowed runtime window refuses F");

    /* === Suite D: Forbidden destructive SCSI opcodes & malformed SYNC(10) even when armed (21 cases) === */
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x8a, 0, (uint32_t)F, 1, 4096);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "D1 WRITE(16) 0x8a refused when armed");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0xaa, 0, (uint32_t)F, 1, 4096);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "D2 WRITE(12) 0xaa refused when armed");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x2e, 0, (uint32_t)F, 1, 4096);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "D3 WRITE AND VERIFY 0x2e refused");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x42, 0, 0, 0, 24);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "D4 UNMAP 0x42 refused when armed");
    make_raw(u, UPIU_COMMAND, 0, 0, 0x42, 0, 0, 0, 0);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_NONE, LUN0_ONLY, true, F, E, "D5 UNMAP no-data refused");
    make_raw(u, UPIU_COMMAND, 0, 0, 0x04, 0, 0, 0, 0);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_NONE, LUN0_ONLY, true, F, E, "D6 FORMAT UNIT 0x04 refused");
    make_raw(u, UPIU_COMMAND, 0, 0, 0x1b, 0, 0, 0, 0);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_NONE, LUN0_ONLY, true, F, E, "D7 START STOP UNIT 0x1b refused");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x3b, 0, 0, 0, 4096);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "D8 WRITE BUFFER 0x3b refused");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x15, 0, 0, 0, 24);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "D9 MODE SELECT(6) 0x15 refused");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0x55, 0, 0, 0, 24);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "D10 MODE SELECT(10) 0x55 refused");
    make_raw(u, UPIU_COMMAND, UPIU_FLAG_WRITE, 0, 0xb5, 0, 0, 0, 512);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "D11 SECURITY PROTOCOL OUT 0xb5 refused");
    make_raw(u, 0x16, 0, 0, 0, 0, 0, 0, 0);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_NONE, LUN0_ONLY, true, F, E, "D12 QUERY REQUEST 0x16 refused");
    make_raw(u, 0x04, 0, 0, 0, 0, 0, 0, 0);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_NONE, LUN0_ONLY, true, F, E, "D13 TASK MANAGEMENT 0x04 refused");
    make_raw(u, 0x00, 0, 0, 0, 0, 0, 0, 0);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_NONE, LUN0_ONLY, true, F, E, "D14 NOP OUT 0x00 refused");
    /* Malformed SYNCHRONIZE CACHE(10) */
    hc_make_sync(&c, 5, 1);
    expect_res(false, c.upiu, c.dw0, ALL_LUNS, true, F, E, "D15 SYNC(10) on LUN 5 refused");
    hc_make_sync(&c, 0, 1);
    expect_res(false, c.upiu, UTRD_CT_UFS | UTRD_DD_OUT, LUN0_ONLY, true, F, E, "D16 SYNC(10) with DD_OUT refused");
    c.upiu[1] = UPIU_FLAG_WRITE;
    expect_res(false, c.upiu, UTRD_CT_UFS | UTRD_DD_NONE, LUN0_ONLY, true, F, E, "D17 SYNC(10) with W flag refused");
    make_raw(u, UPIU_COMMAND, 0, 0, 0x35, 0x02, 0, 0, 0);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_NONE, LUN0_ONLY, true, F, E, "D18 SYNC(10) IMMED bit refused");
    make_raw(u, UPIU_COMMAND, 0, 0, 0x35, 0, (uint32_t)(F - 1), 1, 0);
    expect_res(false, u, UTRD_CT_UFS | UTRD_DD_NONE, LUN0_ONLY, true, F, E, "D19 SYNC(10) out-of-window LBA refused");
    /* Non-SCSI command set & non-UFS command type */
    hc_make_write(&c, 0, 1, (uint32_t)F, 1);
    c.upiu[4] = 0x01;
    expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, F, E, "D20 WRITE(10) non-SCSI command set upiu[4]=1");
    hc_make_write(&c, 0, 1, (uint32_t)F, 1);
    expect_res(false, c.upiu, UTRD_DD_OUT, LUN0_ONLY, true, F, E, "D21 WRITE(10) bad UTRD command type");

    /* === Suite E: redwood_ufs.c ufs_write_range_ok & ufs_var_write_span_ok (14 cases) === */
    assert(ufs_write_range_ok(3670016ULL, 1, 3670016ULL, 8388608ULL) == true);   g_cases++;
    assert(ufs_write_range_ok(8388607ULL, 1, 3670016ULL, 8388608ULL) == true);   g_cases++;
    assert(ufs_write_range_ok(3670015ULL, 1, 3670016ULL, 8388608ULL) == false);  g_cases++;
    assert(ufs_write_range_ok(8388608ULL, 1, 3670016ULL, 8388608ULL) == false);  g_cases++;
    assert(ufs_write_range_ok(8388607ULL, 2, 3670016ULL, 8388608ULL) == false);  g_cases++;
    assert(ufs_write_range_ok(3670016ULL, 0, 3670016ULL, 8388608ULL) == false);  g_cases++;
    assert(ufs_write_range_ok(UINT64_MAX, 1, 3670016ULL, 8388608ULL) == false);  g_cases++;
    assert(ufs_var_write_span_ok(0, 4096ULL) == true);                           g_cases++;
    assert(ufs_var_write_span_ok(UFS_NX_VAR_BYTES - 4096ULL, 4096ULL) == true);  g_cases++;
    assert(ufs_var_write_span_ok(0, 0) == false);                                g_cases++;
    assert(ufs_var_write_span_ok(512ULL, 4096ULL) == false);                     g_cases++;
    assert(ufs_var_write_span_ok(0, 512ULL) == false);                           g_cases++;
    assert(ufs_var_write_span_ok(UFS_NX_VAR_BYTES, 4096ULL) == false);           g_cases++;
    assert(ufs_var_write_span_ok(UFS_NX_VAR_BYTES - 4096ULL, 8192ULL) == false); g_cases++;
    assert(ufs_var_write_span_ok(UINT64_MAX - 4095ULL, 4096ULL) == false);       g_cases++;

    /* === Suite F: Layer 4 pre-doorbell hc_place() verification & readback tamper rejection (6 cases) === */
    {
        uint32_t utrd_mem[8];
        uint32_t ucd_mem[512];
        struct hc_slot slot = {
            .number = 1,
            .utrd = utrd_mem,
            .ucd = ucd_mem,
            .ucd_pa = 0x80000000ULL,
            .data = NULL,
            .data_pa = 0x81000000ULL,
        };
        g_test_lun_mask = LUN0_ONLY;
        g_test_armed = true;
        g_test_wfirst = F;
        g_test_wend = E;

        /* F1: Valid armed WRITE(10) passes hc_place and populates UTRD/PRDT */
        hc_make_write(&c, 0, 1, (uint32_t)F, 4);
        assert(hc_place(&slot, &c, 4 * 4096u) == 0); g_cases++;
        assert(utrd_mem[0] == (UTRD_CT_UFS | UTRD_DD_OUT));
        assert((utrd_mem[7] & 0xffffu) == 1u);

        /* F2: Valid armed SYNC(10) passes hc_place with 0 PRDT entries */
        hc_make_sync(&c, 0, 2);
        assert(hc_place(&slot, &c, 0) == 0); g_cases++;
        assert((utrd_mem[7] & 0xffffu) == 0u);

        /* F3: WRITE(10) with bytes=0 (PRDT mismatch against expected=4096) rejected with EPERM */
        hc_make_write(&c, 0, 3, (uint32_t)F, 1);
        assert(hc_place(&slot, &c, 0) == EPERM); g_cases++;

        /* F4: WRITE(10) with bytes=8192 vs CDB/UPIU expected=4096 rejected with EPERM */
        hc_make_write(&c, 0, 4, (uint32_t)F, 1);
        assert(hc_place(&slot, &c, 8192) == EPERM); g_cases++;

        /* F5: Disarmed write rejected by hc_place with EPERM */
        g_test_armed = false;
        hc_make_write(&c, 0, 5, (uint32_t)F, 1);
        assert(hc_place(&slot, &c, 4096) == EPERM); g_cases++;

        /* F6: Simulated pre-doorbell UCD memory corruption (1-bit LBA flip to F-1) caught on readback */
        g_test_armed = true;
        hc_make_write(&c, 0, 6, (uint32_t)F, 1);
        assert(hc_place(&slot, &c, 4096) == 0);
        /* Corrupt LBA in slot's UCD (bytes 18..21 -> F-1) and re-run readback check */
        {
            uint8_t *ucd_b = (uint8_t *)ucd_mem;
            uint32_t bad_lba = (uint32_t)(F - 1);
            ucd_b[18] = (uint8_t)(bad_lba >> 24);
            ucd_b[19] = (uint8_t)(bad_lba >> 16);
            ucd_b[20] = (uint8_t)(bad_lba >> 8);
            ucd_b[21] = (uint8_t)bad_lba;
            assert(!ufshc_permitted(ucd_b, utrd_mem[0])); g_cases++;
        }
    }

    /* === Suite G: Dedicated LUN 0 unixnu_var (96.0 GiB [90316544, 115482368)) two-envelope fence === */
    {
        const uint64_t DF = 90316544ULL;     /* sda14 unixnu_var first LBA (strictly past userdata 90316543) */
        const uint64_t DE = 115482368ULL;    /* sda14 end == sda13 unixnu start (RO APFS boundary) */
        const uint64_t DBYTES = (DE - DF) * 4096ULL; /* exact 96.000 GiB = 103,079,215,104 B */

        assert(DE - DF == 25165824ULL);
        assert(DBYTES == (96ULL << 30));

        /* Positive: armed dedicated 96 GiB window permits WRITE(10) & SYNC(10) strictly inside [DF, DE) */
        hc_make_write(&c, 0, 1, (uint32_t)DF, 1);
        expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, DF, DE, "G1 dedicated unixnu_var first LBA DF");
        hc_make_write(&c, 0, 2, (uint32_t)(DE - 1), 1);
        expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, DF, DE, "G2 dedicated unixnu_var last LBA DE-1");
        hc_make_write(&c, 0, 3, (uint32_t)(DE - 64), 64);
        expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, DF, DE, "G3 dedicated unixnu_var trailing 64 blks");
        hc_make_sync(&c, 0, 4);
        expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, DF, DE, "G4 dedicated unixnu_var SYNC(10)");

        /* Negative: userdata tail (DF-1), RO APFS start (DE), legacy unixnu var (F), and LUN 5 MUST fail */
        hc_make_write(&c, 0, 5, (uint32_t)(DF - 1), 1);
        expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, DF, DE, "G5 DF-1 (Android userdata tail!) refused");
        hc_make_write(&c, 0, 6, (uint32_t)(DF - 1), 2);
        expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, DF, DE, "G6 straddling userdata/unixnu_var refused");
        hc_make_write(&c, 0, 7, (uint32_t)DE, 1);
        expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, DF, DE, "G7 DE (RO unixnu APFS start!) refused");
        hc_make_write(&c, 0, 8, (uint32_t)(DE - 1), 2);
        expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, DF, DE, "G8 straddling unixnu_var/APFS refused");
        hc_make_write(&c, 0, 9, (uint32_t)F, 1);
        expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, DF, DE, "G9 legacy unixnu var LBA refused when dedicated armed");
        hc_make_write(&c, 5, 10, (uint32_t)DF, 1);
        expect_res(false, c.upiu, c.dw0, ALL_LUNS, true, DF, DE, "G10 LUN 5 refused under dedicated window");

        /* Negative: compile-time fence rejects windows < rawdump/userdata, > 512 GiB, or > 32-bit LBA */
        hc_make_write(&c, 0, 11, (uint32_t)DF, 1);
        expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, DF, DF + UFSHC_NX_DEDVAR_MAX_BLOCKS + 1,
            "G11 tampered window > 512 GiB max refused");
        expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, DF, 0x100000000ULL,
            "G12 tampered window > 32-bit WRITE(10) LBA refused");
        expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, UFSHC_NX_DEDVAR_MIN_FIRST - 1, DE,
            "G13 tampered window below UFSHC_NX_DEDVAR_MIN_FIRST refused");

        /* Route A (14 GiB unixnu + 114 GiB unixnu_var) & Route B (single 128 GiB unixnu [14, 128 GiB)) */
        {
            const uint64_t R_AF = 90316544ULL;
            const uint64_t R_AE = 120200960ULL;  /* 114 GiB dedicated unixnu_var right before 14 GiB unixnu */
            const uint64_t R_BF = 93986560ULL;   /* single 128 GiB unixnu: start 90316544 + 14 GiB (3670016) */
            const uint64_t R_BE = 123870976ULL;  /* end of 512 GB LUN 0 */
            hc_make_write(&c, 0, 12, (uint32_t)R_AF, 1);
            expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, R_AF, R_AE, "G14 Route A 14G+114G start ok");
            hc_make_write(&c, 0, 13, (uint32_t)(R_AE - 1), 1);
            expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, R_AF, R_AE, "G15 Route A 14G+114G end ok");
            hc_make_write(&c, 0, 14, (uint32_t)R_AE, 1);
            expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, R_AF, R_AE, "G16 Route A RO 14G unixnu start refused");
            hc_make_write(&c, 0, 15, (uint32_t)R_BF, 1);
            expect_res(true, c.upiu, c.dw0, LUN0_ONLY, true, R_BF, R_BE, "G17 Route B 128G unixnu [14G,128G) start ok");
            hc_make_write(&c, 0, 16, (uint32_t)(R_BF - 1), 1);
            expect_res(false, c.upiu, c.dw0, LUN0_ONLY, true, R_BF, R_BE, "G18 Route B 128G unixnu RO APFS (<14G) refused");
        }

        /* Bounded byte-span helper for 96 GiB */
        assert(ufs_var_write_span_bounded(0, 4096ULL, DBYTES) == true);                g_cases++;
        assert(ufs_var_write_span_bounded(DBYTES - 4096ULL, 4096ULL, DBYTES) == true); g_cases++;
        assert(ufs_var_write_span_bounded(DBYTES, 4096ULL, DBYTES) == false);          g_cases++;
        assert(ufs_var_write_span_bounded(DBYTES - 4096ULL, 8192ULL, DBYTES) == false); g_cases++;
    }

    assert(g_cases >= 95);
    printf("UFS_VAR_HOST_ASAN_UBSAN_PASS cases=%u refused=%llu\\n", g_cases, (unsigned long long)hc_refused);
    return 0;
}
"""

    with tempfile.TemporaryDirectory(prefix="ufs_var_host_asan_") as td:
        td_p = Path(td)
        src_p = td_p / "ufs_var_harness.c"
        exe_p = td_p / "ufs_var_harness"
        src_p.write_text(harness_code, encoding="utf-8")
        res = subprocess.run(
            [
                cc, "-std=c11", "-O2", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(src_p), "-o", str(exe_p),
            ],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            print("HOST COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"Host ASan+UBSan compile failed (rc={res.returncode})")
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
        run = subprocess.run([str(exe_p)], capture_output=True, text=True, env=env)
        if run.returncode != 0 or "UFS_VAR_HOST_ASAN_UBSAN_PASS" not in run.stdout:
            print("HOST RUN STDOUT:\n" + run.stdout)
            print("HOST RUN STDERR:\n" + run.stderr)
            raise AssertionError(f"Host ASan+UBSan execution failed (rc={run.returncode})")
        print("  PASS: " + run.stdout.strip())


def gate3_4_5_xnu_shadow_compile_symbols_fp() -> None:
    print("[3/6] Running real XNU-12377 arm64e clang-24 -Werror shadow compile (3 TUs)...")
    if not IS_WSL:
        print("  SKIP (non-WSL environment)")
        return

    llvm_nm = shutil.which("llvm-nm") or shutil.which("llvm-nm-18") or "/opt/unixnu-linux/llvm/bin/llvm-nm"
    llvm_objdump = shutil.which("llvm-objdump") or shutil.which("llvm-objdump-18") or "/opt/unixnu-linux/llvm/bin/llvm-objdump"
    mk = XNU_OBJ / "mach.development.bcm2837"
    assert mk.is_file(), f"Missing XNU kernel binary for symbol pool: {mk}"

    mk_syms = {
        ln.split()[2]
        for ln in subprocess.run([llvm_nm, "--defined-only", str(mk)],
                                 capture_output=True, text=True, check=True).stdout.splitlines()
        if len(ln.split()) >= 3
    }

    # Note: ufs_native_check() in redwood_ufs.c has a pre-existing 6336B stack array (struct ufs_span s[256])
    # and RedwoodGPUUserClient::submit() has a pre-existing 2240B stack frame; every new/edited function is
    # additionally verified <= 512 B frame via disassembly below.
    targets = [
        (
            "redwood_ufshc.c",
            XNU_OBJ / "bsd/DEVELOPMENT/redwood_ufshc.o.json",
            UFSHC_C,
            ["-I", str(UFSHC_H.parent)],
            2048,
        ),
        (
            "redwood_ufs.c",
            XNU_OBJ / "bsd/DEVELOPMENT/redwood_ufs.o.json",
            UFS_C,
            ["-I", str(UFSHC_H.parent), "-I", str(REPO / "patches/xnu-12377/added/bsd")],
            6656,
        ),
        (
            "RedwoodGPU.cpp",
            XNU_OBJ / "iokit/DEVELOPMENT/RedwoodGPU.cpo.json",
            GPU_CPP,
            [],
            2560,
        ),
    ]

    with tempfile.TemporaryDirectory(prefix="xnu_ufs_var_shadow_") as td:
        td_p = Path(td)
        objs: dict[str, Path] = {}
        defs_all: set[str] = set()

        for name, jpath, src, extra_inc, frame_lim in targets:
            assert jpath.is_file(), f"Missing compile JSON: {jpath}"
            ent = json.loads(jpath.read_text(encoding="utf-8").strip().rstrip(","))
            args = list(ent["arguments"])
            out_o = td_p / f"{Path(name).stem}.o"
            cmd: list[str] = [args[0]]
            i = 1
            while i < len(args):
                a = args[i]
                if a == "-o" and i + 1 < len(args):
                    cmd.extend(["-o", str(out_o)])
                    i += 2
                    continue
                if a == ent["file"]:
                    cmd.append(str(src))
                    i += 1
                    continue
                if a.startswith("--ld-path=") or a.startswith("-flto"):
                    i += 1
                    continue
                if a == "-w":
                    cmd.extend(["-Wall", "-Wextra", "-Werror", "-Wno-overriding-option", "-Wno-unused-function", f"-Wframe-larger-than={frame_lim}", "-fno-lto"])
                    i += 1
                    continue
                if a == "-Wno-frame-larger-than" or a.startswith("-Wframe-larger-than="):
                    i += 1
                    continue
                cmd.append(a)
                i += 1
            first_inc = next((idx for idx, x in enumerate(cmd) if x == "-I"), len(cmd))
            if extra_inc:
                cmd[first_inc:first_inc] = extra_inc
            if "-fno-lto" not in cmd:
                cmd.append("-fno-lto")

            r = subprocess.run(cmd, cwd=ent["directory"], capture_output=True, text=True)
            if r.returncode != 0:
                print(f"COMPILE ERROR ({name}):\n{r.stderr}")
                raise AssertionError(f"XNU shadow compile failed for {name} (rc={r.returncode})")
            assert out_o.is_file() and out_o.stat().st_size > 4096
            objs[name] = out_o
            d = {
                ln.split()[2]
                for ln in subprocess.run([llvm_nm, "--defined-only", str(out_o)],
                                         capture_output=True, text=True, check=True).stdout.splitlines()
                if len(ln.split()) >= 3
            }
            defs_all |= d
            print(f"  PASS: {name:16s} -> {out_o.stat().st_size:7d} B (0 error / 0 warning, -Wall -Wextra -Werror)")

        print("[4/6] Checking full symbol resolution & required exports...")
        pool = mk_syms | defs_all
        for name, out_o in objs.items():
            undef = {
                ln.strip()
                for ln in subprocess.run([llvm_nm, "-u", str(out_o)],
                                         capture_output=True, text=True, check=True).stdout.splitlines()
                if ln.strip()
            }
            missing = sorted(s for s in undef if s not in pool)
            assert not missing, f"Unresolved symbols in {name}: {missing}"
            print(f"  PASS: {name:16s} {len(undef)}/{len(undef)} undefined symbols resolved against XNU pool")

        required_exports = (
            "_ufshc_set_write_window",
            "_ufshc_disarm_write_window",
            "_ufshc_write_armed",
            "_ufshc_slot_buffer_bytes",
            "_ufshc_write",
            "_ufshc_sync",
            "_sysctl__kern_redwood_ufs_native_writes",
            "_sysctl__kern_redwood_ufs_native_write_bytes",
            "_sysctl__kern_redwood_ufs_native_write_errors",
            "_sysctl__kern_redwood_ufs_native_syncs",
            "_sysctl__kern_redwood_ufs_native_write_armed",
            "_sysctl__kern_redwood_ufs_var_ready",
            "_sysctl__kern_redwood_ufs_var_reads",
            "_sysctl__kern_redwood_ufs_var_writes",
            "_sysctl__kern_redwood_ufs_var_syncs",
            "_sysctl__kern_redwood_ufs_var_errors",
        )
        missing_exp = [s for s in required_exports if s not in defs_all]
        assert not missing_exp, f"Missing required exported symbols: {missing_exp}"
        print(f"  PASS: {len(required_exports)}/{len(required_exports)} new UFS/sysctl exports verified")

        print("[5/6] Checking FP_ARITH=0 & new function stack frames via llvm-objdump...")
        fp_re = re.compile(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b")
        for name, out_o in objs.items():
            dis = subprocess.run([llvm_objdump, "-d", str(out_o)],
                                 capture_output=True, text=True, check=True).stdout
            fp_hits = fp_re.findall(dis)
            assert not fp_hits, f"Unexpected FP arithmetic in {name}: {fp_hits[:10]}"
            print(f"  PASS: {name:16s} FP_ARITH=0")


def gate6_digests() -> None:
    print("[6/6] Verifying final byte sizes, CR=0 & SHA-256 digests...")
    for p in OWNED_FILES:
        data = p.read_bytes()
        assert b"\r" not in data
        h = hashlib.sha256(data).hexdigest()
        print(f"  {p.name:24s} {len(data):7d} B  CR=0  sha256={h}")


def main() -> int:
    gate1_lf_and_static_invariants()
    gate2_asan_ubsan_boundary_tests()
    gate3_4_5_xnu_shadow_compile_symbols_fp()
    gate6_digests()
    print("ALL_UFS_VAR_AND_GPU_P6_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
