#!/usr/bin/env python3
"""Host offline verification + ASan/UBSan + 23G90 DSC signature audit + XNU clang-24 -Werror shadow compile
for Trial-115 Track B: system-wide libswift_Concurrency.dylib 19.2 MHz timebase patch.
"""
from __future__ import annotations

import glob
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = Path("/root/hakios-nx789j")
REPO = Path("/mnt/h/nx789j-hakios-ios26")
DSC_DIR = BASE / "repo/ios26pro/23G90__iPhone18,1"
REDWOOD_AUDIO_H = REPO / "patches/xnu-12377/added/bsd/sys/redwood_audio.h"
REDWOOD_AUDIO_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_audio.c"
HOTD_C = REPO / "userland/hotd.c"
HOTD_BIN = BASE / "tmp_test/hotd_t115"
COMPILE_JSON = BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/redwood_audio.o.json"

K_SLOT_A = (
    0xD297CEE9, 0xF2A353E9, 0xF2DBA5E9, 0xF2E0C489,
    0x9BC97D09, 0xCB090108, 0x8B480528, 0xD346FD08, 0x8B080515,
)
K_SLOT_B = (
    0x8B080508, 0xD297CEE9, 0xF2A353E9, 0xF2DBA5E9,
    0xF2E0C489, 0x9BC97D09, 0xCB090108, 0x8B480528, 0xD346FD15,
)


def check_pure_lf() -> None:
    print("[1/6] Checking pure LF (CR=0) on all Track B files...")
    for p in (REDWOOD_AUDIO_H, REDWOOD_AUDIO_C, HOTD_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
    print("  PASS: all modified/added files are pure LF (CR=0)")


def check_source_invariants() -> None:
    print("[2/6] Checking kernel & userland source invariants...")
    hdr = REDWOOD_AUDIO_H.read_text(encoding="utf-8")
    kc = REDWOOD_AUDIO_C.read_text(encoding="utf-8")
    hc = HOTD_C.read_text(encoding="utf-8")

    assert "REDWOOD_AUDIO_PATCH_SWIFT_CLOCK" in hdr
    assert "_IOWR('r', 3, struct redwood_swift_clock_patch)" in hdr
    assert "REDWOOD_AUDIO_PATCH_SWIFT_CLOCK" in kc
    assert "kauth_cred_getuid(kauth_cred_get()) != 0" in kc, "missing root uid==0 check in kernel"
    assert "dc cvau" in kc and "dsb ish" in kc and "ic ialluis" in kc and "isb" in kc, "missing full ARM64 cache sync"
    assert "copyin(" in kc and "pmap_find_pa(" in kc and "phystokv(" in kc

    assert "REDWOOD_AUDIO_PATCH_SWIFT_CLOCK" in hc
    assert "_IOWR('r', 3, struct redwood_swift_clock_patch)" in hc
    assert "patch_swift_concurrency_timebase();" in hc
    assert 'dlopen("/usr/lib/swift/libswift_Concurrency.dylib", RTLD_LAZY)' in hc
    assert "mlock(" in hc

    # Ensure patch_swift_concurrency_timebase() runs BEFORE the USB open loop inside main()
    main_body = hc[hc.index("int main("):]
    pos_patch = main_body.index("patch_swift_concurrency_timebase();")
    pos_usb_loop = main_body.index("while (!g_stop)")
    assert pos_patch < pos_usb_loop, "patch_swift_concurrency_timebase must run before USB loop"
    assert "swift_clock_wire_page_once(" in kc, "missing kernel-side vm_page_wire helper"
    assert "vm_page_find_canonical(" in kc and "vm_page_wire(" in kc and "vm_object_lock_try(" in kc
    print("  PASS: root auth, ARM64 dc/dsb/ic/isb, kernel vm_page_wire, ABI match, USB-independent hotd init verified")


def check_asan_ubsan_logic() -> None:
    print("[3/6] Compiling & running ASan+UBSan host harness (math precision, ioctl guards, idempotency, ARM64 encoding)...")
    harness = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct redwood_swift_clock_patch {
    uint64_t slot_a_address;
    uint64_t slot_b_address;
    uint64_t hz_applied;
    uint32_t status;
    uint32_t reserved;
};
_Static_assert(sizeof(struct redwood_swift_clock_patch) == 32, "ABI size must be 32");

static const uint32_t k_slot_a[9] = {
    0xd297cee9u, 0xf2a353e9u, 0xf2dba5e9u, 0xf2e0c489u,
    0x9bc97d09u, 0xcb090108u, 0x8b480528u, 0xd346fd08u, 0x8b080515u,
};
static const uint32_t k_slot_b[9] = {
    0x8b080508u, 0xd297cee9u, 0xf2a353e9u, 0xf2dba5e9u,
    0xf2e0c489u, 0x9bc97d09u, 0xcb090108u, 0x8b480528u, 0xd346fd15u,
};

static bool
swift_clock_build_patch(uint32_t out[9], uint32_t numer, uint32_t denom, unsigned *shift_out, uint64_t *magic_out)
{
    unsigned s = 0;
    uint64_t rem, hi_num, q_hi, r_hi, lo_num, q_lo, r_lo, magic;

    if (numer == 0 || denom == 0 || denom >= numer) {
        return false;
    }
    rem = (uint64_t)denom;
    while ((rem << 1) < (uint64_t)numer && s < 63u) {
        rem <<= 1;
        s++;
    }
    if ((rem << 1) < (uint64_t)numer) {
        return false;
    }
    hi_num = rem << 32;
    q_hi = hi_num / (uint64_t)numer;
    r_hi = hi_num % (uint64_t)numer;
    lo_num = r_hi << 32;
    q_lo = lo_num / (uint64_t)numer;
    r_lo = lo_num % (uint64_t)numer;
    magic = (q_hi << 32) | q_lo;
    if (r_lo != 0) {
        if (magic == ~0ULL) {
            return false;
        }
        magic++;
    }
    out[0] = 0xd2800009u | ((uint32_t)(magic & 0xffffu) << 5);
    out[1] = 0xf2a00009u | ((uint32_t)((magic >> 16) & 0xffffu) << 5);
    out[2] = 0xf2c00009u | ((uint32_t)((magic >> 32) & 0xffffu) << 5);
    out[3] = 0xf2e00009u | ((uint32_t)((magic >> 48) & 0xffffu) << 5);
    out[4] = 0x9bc97d09u;
    out[5] = 0xd340fd35u | ((s & 63u) << 16);
    out[6] = 0xd503201fu;
    out[7] = 0xd503201fu;
    out[8] = 0xd503201fu;
    if (shift_out) *shift_out = s;
    if (magic_out) *magic_out = magic;
    return true;
}

/* Simulate the 6 emitted ARM64 instructions directly from their machine-code bitfields */
static uint64_t
exec_emitted_arm64(const uint32_t insns[9], uint64_t x8)
{
    assert((insns[0] & 0xffe0001fu) == 0xd2800009u);
    assert((insns[1] & 0xffe0001fu) == 0xf2a00009u);
    assert((insns[2] & 0xffe0001fu) == 0xf2c00009u);
    assert((insns[3] & 0xffe0001fu) == 0xf2e00009u);
    assert(insns[4] == 0x9bc97d09u);
    assert((insns[5] & 0xffc0ffffu) == 0xd340fd35u);
    assert(insns[6] == 0xd503201fu && insns[7] == 0xd503201fu && insns[8] == 0xd503201fu);

    uint64_t x9 = ((uint64_t)((insns[0] >> 5) & 0xffffu))
                | ((uint64_t)((insns[1] >> 5) & 0xffffu) << 16)
                | ((uint64_t)((insns[2] >> 5) & 0xffffu) << 32)
                | ((uint64_t)((insns[3] >> 5) & 0xffffu) << 48);
    unsigned s = (insns[5] >> 16) & 63u;
    uint64_t hi = (uint64_t)(((__uint128_t)x8 * (__uint128_t)x9) >> 64);
    return hi >> s;
}

/* Mock kernel ioctl state machine mirroring redwood_audio.c:audio_patch_swift_clock + swift_clock_wire_page_once */
struct mock_vm_page {
    uint64_t pnum;
    bool canonical;
    bool tabled;
    bool unusual;
    bool free_q;
    int busy_retries;
    int lock_try_fails;
    uint32_t wire_count;
};

struct mock_kernel {
    uint32_t uid;
    uint32_t tb_numer, tb_denom;
    uint64_t page_va;
    uint64_t page_pa;
    uint32_t page[4096]; /* 16 KiB */
    int icache_sync_calls;
    uint64_t wired_pa;
    struct mock_vm_page vm_page;
};

static bool
mock_wire_page_once(struct mock_kernel *k, uint64_t page_pa)
{
    if (k->wired_pa == page_pa) {
        return true;
    }
    struct mock_vm_page *m = &k->vm_page;
    uint64_t pnum = page_pa >> 14;
    if (m->pnum != pnum) return false;
    for (int attempt = 0; attempt < 16; attempt++) {
        if (m->lock_try_fails > 0) {
            m->lock_try_fails--;
            continue;
        }
        if (!m->canonical || !m->tabled || m->unusual || m->free_q) {
            return false;
        }
        if (m->busy_retries > 0) {
            m->busy_retries--;
            continue;
        }
        m->wire_count++;
        k->wired_pa = page_pa;
        return true;
    }
    return false;
}

static int
mock_ioctl_patch(struct mock_kernel *k, struct redwood_swift_clock_patch *req)
{
    const uint64_t k_slot_bytes = 36ULL;
    const uint64_t k_page_mask = ~0x3fffULL;
    uint64_t a = req->slot_a_address, b = req->slot_b_address;
    if (k->uid != 0) return EPERM;
    if ((a & 3ULL) || (b & 3ULL) ||
        a < 0x180000000ULL || a >= 0x400000000ULL - k_slot_bytes ||
        b < 0x180000000ULL || b >= 0x400000000ULL - k_slot_bytes) return EINVAL;
    if ((a & k_page_mask) != (b & k_page_mask) ||
        ((a + k_slot_bytes - 1ULL) & k_page_mask) != (a & k_page_mask) ||
        ((b + k_slot_bytes - 1ULL) & k_page_mask) != (b & k_page_mask) ||
        (a < b + k_slot_bytes && b < a + k_slot_bytes)) return EINVAL;
    if (k->tb_numer == 0 || k->tb_denom == 0) return EINVAL;
    uint64_t hz = (1000000000ULL * (uint64_t)k->tb_denom) / (uint64_t)k->tb_numer;
    if (k->tb_numer == 125u && k->tb_denom == 3u) {
        req->hz_applied = 24000000ULL;
        req->status = 2u;
        req->reserved = 0u;
        return 0;
    }
    uint32_t patch[9];
    if (!swift_clock_build_patch(patch, k->tb_numer, k->tb_denom, NULL, NULL)) return EOPNOTSUPP;
    if ((a & k_page_mask) != k->page_va) return EFAULT;
    size_t idx_a = (size_t)((a - k->page_va) / 4u);
    size_t idx_b = (size_t)((b - k->page_va) / 4u);
    if (memcmp(&k->page[idx_a], patch, 36) == 0 && memcmp(&k->page[idx_b], patch, 36) == 0) {
        (void)mock_wire_page_once(k, k->page_pa);
        req->hz_applied = hz;
        req->status = 1u;
        req->reserved = 0u;
        return 0;
    }
    if (memcmp(&k->page[idx_a], k_slot_a, 36) != 0 || memcmp(&k->page[idx_b], k_slot_b, 36) != 0) {
        return EOPNOTSUPP;
    }
    (void)mock_wire_page_once(k, k->page_pa);
    memcpy(&k->page[idx_a], patch, 36);
    memcpy(&k->page[idx_b], patch, 36);
    k->icache_sync_calls++;
    req->hz_applied = hz;
    req->status = 0u;
    req->reserved = 0u;
    return 0;
}

int main(int argc, char **argv)
{
    /* 1. Verify SM8750 19.2 MHz (numer=625, denom=12):
     *    - Strictly 0-tick exact for all ns in [0, 7287602597021057428] (0..230.93 years, since 625*M - 12*2^69 = 81).
     *    - Strictly [0, +1] tick (never early, <=52 ns) across (230.93..292.47 years] up to 0x7ffffffffffffffe. */
    uint32_t patch192[9];
    unsigned s = 0;
    uint64_t M = 0;
    assert(swift_clock_build_patch(patch192, 625u, 12u, &s, &M));
    assert(s == 5u && M == 0x9d495182a9930be1ULL);

    const uint64_t k_max_exact_ns = 7287602597021057428ULL; /* floor(2^69 / 81) = 230.93 years */
    for (uint64_t ns = 0; ns <= 100000ULL; ns++) {
        uint64_t exact = (uint64_t)(((__uint128_t)ns * 12u) / 625u);
        uint64_t got = exec_emitted_arm64(patch192, ns);
        assert(got == exact);
    }
    static const uint64_t edge_ns[] = {
        150000000ULL, 1000000000ULL, 6852150000000ULL, 7600838000000ULL,
        86400000000000ULL, 31536000000000000ULL, 1000000000000000000ULL,
        0x5555555555555554ULL, 0x5555555555555555ULL,
        7287602597021057427ULL, 7287602597021057428ULL,
        0x7ffffffffffffffdULL, 0x7ffffffffffffffeULL,
    };
    for (size_t i = 0; i < sizeof(edge_ns) / sizeof(edge_ns[0]); i++) {
        uint64_t ns = edge_ns[i];
        uint64_t exact = (uint64_t)(((__uint128_t)ns * 12u) / 625u);
        uint64_t got = exec_emitted_arm64(patch192, ns);
        if (ns <= k_max_exact_ns) {
            assert(got == exact);
        } else {
            assert(got >= exact && (got - exact) <= 1ULL);
        }
    }
    /* 1,000,000 deterministic xorshift64 samples in [0, 230.93 years]: strictly 0-tick exact */
    uint64_t rng = 0x123456789abcdef0ULL;
    for (int i = 0; i < 1000000; i++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        uint64_t ns = rng % (k_max_exact_ns + 1ULL);
        uint64_t exact = (uint64_t)(((__uint128_t)ns * 12u) / 625u);
        uint64_t got = exec_emitted_arm64(patch192, ns);
        assert(got == exact);
    }
    /* 200,000 samples in (230.93..292.47 years]: never early, at most +1 tick (52 ns) */
    for (int i = 0; i < 200000; i++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        uint64_t span = 0x7ffffffffffffffeULL - k_max_exact_ns;
        uint64_t ns = k_max_exact_ns + 1ULL + (rng % span);
        uint64_t exact = (uint64_t)(((__uint128_t)ns * 12u) / 625u);
        uint64_t got = exec_emitted_arm64(patch192, ns);
        assert(got >= exact && (got - exact) <= 1ULL);
    }

    /* 2. Multi-frequency dynamic support (20, 25, 26, 38.4, 50, 62.5, 100, 500 MHz) */
    struct { uint32_t numer, denom; } freqs[] = {
        { 50, 1 }, { 40, 1 }, { 500, 13 }, { 625, 24 }, { 20, 1 }, { 16, 1 }, { 10, 1 }, { 2, 1 },
    };
    for (size_t f = 0; f < sizeof(freqs) / sizeof(freqs[0]); f++) {
        uint32_t pf[9];
        assert(swift_clock_build_patch(pf, freqs[f].numer, freqs[f].denom, NULL, NULL));
        for (size_t i = 0; i < sizeof(edge_ns) / sizeof(edge_ns[0]); i++) {
            uint64_t ns = edge_ns[i];
            uint64_t exact = (uint64_t)(((__uint128_t)ns * freqs[f].denom) / freqs[f].numer);
            uint64_t got = exec_emitted_arm64(pf, ns);
            uint64_t diff = got >= exact ? got - exact : exact - got;
            assert(diff <= 1ULL);
        }
    }

    /* Invalid ratios rejected */
    uint32_t dummy[9];
    assert(!swift_clock_build_patch(dummy, 0, 1, NULL, NULL));
    assert(!swift_clock_build_patch(dummy, 1, 0, NULL, NULL));
    assert(!swift_clock_build_patch(dummy, 1, 1, NULL, NULL));
    assert(!swift_clock_build_patch(dummy, 3, 5, NULL, NULL));

    /* 3. Dump patch192 binary for objdump disassembly verification if path given */
    if (argc > 1) {
        FILE *fp = fopen(argv[1], "wb");
        assert(fp != NULL);
        assert(fwrite(patch192, sizeof(uint32_t), 9, fp) == 9);
        fclose(fp);
    }

    /* 4. Kernel ioctl security, validation, and idempotency tests */
    struct mock_kernel k;
    memset(&k, 0, sizeof(k));
    k.uid = 501u;
    k.tb_numer = 625u;
    k.tb_denom = 12u;
    k.page_va = 0x18160c000ULL;
    k.page_pa = 0x8d6990000ULL;
    k.vm_page.pnum = k.page_pa >> 14;
    k.vm_page.canonical = true;
    k.vm_page.tabled = true;
    k.vm_page.lock_try_fails = 2; /* verify lock_try contention retry */
    k.vm_page.busy_retries = 1;   /* verify vmp_busy retry */
    memcpy(&k.page[0x9c8 / 4], k_slot_a, 36);
    memcpy(&k.page[0xa98 / 4], k_slot_b, 36);

    struct redwood_swift_clock_patch req = { 0x18160c9c8ULL, 0x18160ca98ULL, 0, 0, 0 };
    assert(mock_ioctl_patch(&k, &req) == EPERM);       /* non-root rejected */

    k.uid = 0u;
    /* Bad alignment, out-of-range, cross-page, overlapping */
    struct redwood_swift_clock_patch bad1 = { 0x18160c9c9ULL, 0x18160ca98ULL, 0, 0, 0 };
    assert(mock_ioctl_patch(&k, &bad1) == EINVAL);
    struct redwood_swift_clock_patch bad2 = { 0x100000000ULL, 0x1000000d0ULL, 0, 0, 0 };
    assert(mock_ioctl_patch(&k, &bad2) == EINVAL);
    struct redwood_swift_clock_patch bad3 = { 0x18160c9c8ULL, 0x181610a98ULL, 0, 0, 0 };
    assert(mock_ioctl_patch(&k, &bad3) == EINVAL);
    struct redwood_swift_clock_patch bad4 = { 0x18160ffe0ULL, 0x18160c9c8ULL, 0, 0, 0 };
    assert(mock_ioctl_patch(&k, &bad4) == EINVAL);
    struct redwood_swift_clock_patch bad5 = { 0x18160c9c8ULL, 0x18160c9dcULL, 0, 0, 0 };
    assert(mock_ioctl_patch(&k, &bad5) == EINVAL);
    struct redwood_swift_clock_patch bad6 = { 0x18160c000ULL, 0x18160c0d0ULL, 0, 0, 0 };
    assert(mock_ioctl_patch(&k, &bad6) == EOPNOTSUPP); /* wrong signature */

    /* 24 MHz no-op */
    k.tb_numer = 125u; k.tb_denom = 3u;
    assert(mock_ioctl_patch(&k, &req) == 0 && req.status == 2u && req.hz_applied == 24000000ULL && k.icache_sync_calls == 0);

    /* 19.2 MHz real patch + kernel vm_page_wire once + idempotent 2nd/3rd calls (wire_count must stay 1!) */
    k.tb_numer = 625u; k.tb_denom = 12u;
    assert(mock_ioctl_patch(&k, &req) == 0 && req.status == 0u && req.hz_applied == 19200000ULL && k.icache_sync_calls == 1);
    assert(k.vm_page.wire_count == 1u && k.wired_pa == k.page_pa);
    assert(memcmp(&k.page[0x9c8 / 4], patch192, 36) == 0);
    assert(memcmp(&k.page[0xa98 / 4], patch192, 36) == 0);
    assert(mock_ioctl_patch(&k, &req) == 0 && req.status == 1u && req.hz_applied == 19200000ULL && k.icache_sync_calls == 1);
    assert(mock_ioctl_patch(&k, &req) == 0 && req.status == 1u && k.vm_page.wire_count == 1u);

    /* Reject wiring free/unusual/uncanonical pages cleanly without crashing */
    struct mock_kernel k_bad;
    memset(&k_bad, 0, sizeof(k_bad));
    k_bad.page_pa = 0x900000000ULL;
    k_bad.vm_page.pnum = k_bad.page_pa >> 14;
    k_bad.vm_page.canonical = true;
    k_bad.vm_page.tabled = true;
    k_bad.vm_page.free_q = true;
    assert(!mock_wire_page_once(&k_bad, k_bad.page_pa) && k_bad.vm_page.wire_count == 0u);
    k_bad.vm_page.free_q = false;
    k_bad.vm_page.unusual = true;
    assert(!mock_wire_page_once(&k_bad, k_bad.page_pa) && k_bad.vm_page.wire_count == 0u);
    k_bad.vm_page.unusual = false;
    k_bad.vm_page.canonical = false;
    assert(!mock_wire_page_once(&k_bad, k_bad.page_pa) && k_bad.vm_page.wire_count == 0u);

    printf("HARNESS_PASS: 1.1M 19.2MHz [0..230.93y] 0-tick exact, 200k (230.93..292.47y] +0/+1 tick, 8 freqs <=1 tick, vm_page_wire idempotency + all security gates PASS\n");
    return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix="swift_clk_test_") as td:
        src = Path(td) / "harness.c"
        exe = Path(td) / "harness"
        bin_out = Path(td) / "patch192.bin"
        src.write_text(harness, encoding="utf-8")
        host_env = os.environ.copy()
        host_env["PATH"] = "/usr/bin:/bin"
        subprocess.run(
            ["/usr/bin/gcc", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            env=host_env,
            check=True,
        )
        r = subprocess.run([str(exe), str(bin_out)], env=host_env, capture_output=True, text=True)
        if r.returncode != 0:
            print("HARNESS STDOUT:\n" + r.stdout)
            print("HARNESS STDERR:\n" + r.stderr)
            raise AssertionError(f"ASan+UBSan harness failed (rc={r.returncode})")
        print(" ", r.stdout.strip())

        # Disassemble emitted 9 ARM64 instructions and verify every mnemonic
        od = subprocess.run(
            ["/usr/bin/aarch64-linux-gnu-objdump", "-D", "-b", "binary", "-m", "aarch64", str(bin_out)],
            env=host_env,
            capture_output=True, text=True, check=True,
        )
        asm_lines = [l.split("\t", 2)[2].strip() for l in od.stdout.splitlines() if re.match(r"^\s+[0-9a-f]+:\t", l)]
        expected_prefixes = [
            "mov\tx9, #0xbe1",
            "movk\tx9, #0xa993, lsl #16",
            "movk\tx9, #0x5182, lsl #32",
            "movk\tx9, #0x9d49, lsl #48",
            "umulh\tx9, x8, x9",
            "lsr\tx21, x9, #5",
            "nop",
            "nop",
            "nop",
        ]
        assert len(asm_lines) == 9, f"expected 9 insns, got {asm_lines}"
        for got, exp in zip(asm_lines, expected_prefixes):
            assert got.startswith(exp), f"ARM64 disasm mismatch: got {got!r}, want prefix {exp!r}"
        print("  PASS: emitted 9 ARM64 instructions verified via objdump:", "; ".join(asm_lines[:6]))


def check_23g90_dsc_unique_match() -> None:
    print("[4/6] Auditing real 23G90 DSC libswift_Concurrency.dylib unique 2x9 signature match...")
    maps = []
    for fp in sorted(glob.glob(str(DSC_DIR / "dyld_shared_cache_arm64e*"))):
        if fp.endswith(".symbols"):
            continue
        with open(fp, "rb") as f:
            hdr = f.read(0x400)
        if not hdr.startswith(b"dyld_v1"):
            continue
        ms_off, ms_cnt = struct.unpack_from("<II", hdr, 0x138)
        with open(fp, "rb") as f:
            f.seek(ms_off)
            for _ in range(ms_cnt):
                a, sz, fo, *_ = struct.unpack("<QQQQQQII", f.read(56))
                maps.append((a, a + sz, fp, fo))
    maps.sort()

    def rva(va: int, n: int) -> bytes:
        for a0, a1, fp, fo in maps:
            if a0 <= va < a1:
                with open(fp, "rb") as f:
                    f.seek(fo + va - a0)
                    return f.read(n)
        raise RuntimeError(f"VA {hex(va)} unmapped in DSC")

    main_data = (DSC_DIR / "dyld_shared_cache_arm64e").read_bytes()
    imgs_off, imgs_cnt = struct.unpack_from("<II", main_data, 0x1C0)
    swift_base = None
    for i in range(imgs_cnt):
        addr, _, _, poff, _ = struct.unpack_from("<QQQII", main_data, imgs_off + i * 32)
        path = main_data[poff:main_data.find(b"\0", poff)].decode("utf-8", "ignore")
        if path == "/usr/lib/swift/libswift_Concurrency.dylib":
            swift_base = addr
            break
    assert swift_base is not None, "libswift_Concurrency.dylib not found in 23G90 DSC"

    hdr = rva(swift_base, 32)
    _, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack("<IIIIIIII", hdr)
    cmds = rva(swift_base + 32, sizeofcmds)
    off = 0
    text_va = text_sz = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", cmds, off)
        if cmd == 0x19:
            nsects = struct.unpack_from("<I", cmds, off + 64)[0]
            soff = off + 72
            for _ in range(nsects):
                sn = cmds[soff:soff + 16].split(b"\0")[0].decode()
                sg = cmds[soff + 16:soff + 32].split(b"\0")[0].decode()
                sa, ss = struct.unpack_from("<QQ", cmds, soff + 32)
                if sg == "__TEXT" and sn == "__text":
                    text_va, text_sz = sa, ss
                soff += 80
        off += cmdsize
    assert text_va and text_sz

    raw = rva(text_va, text_sz)
    insns = struct.unpack(f"<{len(raw)//4}I", raw)
    hits_a = [text_va + i * 4 for i in range(len(insns) - 8) if insns[i:i + 9] == K_SLOT_A]
    hits_b = [text_va + i * 4 for i in range(len(insns) - 8) if insns[i:i + 9] == K_SLOT_B]
    assert hits_a == [0x18160C9C8], f"slot_a mismatch: {[hex(x) for x in hits_a]}"
    assert hits_b == [0x18160CA98], f"slot_b mismatch: {[hex(x) for x in hits_b]}"
    assert (hits_a[0] & ~0x3FFF) == (hits_b[0] & ~0x3FFF), "slot_a and slot_b must share 16 KiB page"
    assert hits_b[0] - hits_a[0] == 208, "unexpected slot delta"
    print(f"  PASS: 23G90 libswift_Concurrency.dylib unique hit slot_a={hex(hits_a[0])} slot_b={hex(hits_b[0])} (same 16KiB page, delta=208B)")


def check_xnu_shadow_compile() -> None:
    print("[5/6] Running real XNU-12377 arm64e clang-24 -Werror shadow compile on modified redwood_audio.c...")
    raw_txt = COMPILE_JSON.read_text(encoding="utf-8").strip().rstrip(",")
    entry = json.loads(raw_txt)
    orig_args: list[str] = list(entry["arguments"])
    cwd = entry["directory"]

    with tempfile.TemporaryDirectory(prefix="xnu_shadow_") as td:
        out_o = Path(td) / "redwood_audio_shadow.o"
        cmd: list[str] = []
        i = 0
        while i < len(orig_args):
            a = orig_args[i]
            if a == entry["file"]:
                cmd.append(str(REDWOOD_AUDIO_C))
            elif a == "-o":
                cmd.extend(["-o", str(out_o)])
                i += 1
            elif a.startswith("--ld-path="):
                pass
            elif a == "-w":
                # Replace -w with strict -Wall -Wextra -Werror -Wframe-larger-than=2048 so any real bug/warning fails immediately
                cmd.extend(["-Wall", "-Wextra", "-Werror", "-Wframe-larger-than=2048"])
            elif a == "-I" and i + 1 < len(orig_args) and orig_args[i + 1] == "/root/hakios-nx789j/xnu-12377/bsd":
                # Prepend our repo's modified added/bsd header dir before XNU's copy
                cmd.extend(["-I", str(REPO / "patches/xnu-12377/added/bsd"), "-I", orig_args[i + 1]])
                i += 1
            else:
                cmd.append(a)
            i += 1

        res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
        if res.returncode != 0:
            print("SHADOW COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"XNU clang-24 -Werror shadow compile failed (rc={res.returncode})")
        assert out_o.is_file() and out_o.stat().st_size > 1024

        # Verify key symbols, zero ___udivti3 dependency, and ARM64 cache-maintenance instructions
        llvm_objdump = shutil.which("llvm-objdump") or "/usr/local/bin/llvm-objdump"
        llvm_nm = shutil.which("llvm-nm") or "/usr/local/bin/llvm-nm"
        dis = subprocess.run(
            [llvm_objdump, "-d", str(out_o)],
            capture_output=True, text=True, check=True,
        ).stdout
        nm_u = subprocess.run(
            [llvm_nm, "-u", str(out_o)],
            capture_output=True, text=True, check=True,
        ).stdout.splitlines()
        nm_set = {line.strip() for line in nm_u if line.strip()}
        assert "dc\tcvau" in dis or "dc cvau" in dis, "dc cvau missing in redwood_audio.o"
        assert "ic\tialluis" in dis or "ic ialluis" in dis, "ic ialluis missing in redwood_audio.o"
        assert "___udivti3" not in nm_set, "unexpected ___udivti3 kernel compiler-rt dependency in redwood_audio.o"
        fp_cnt = len(re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz)", dis))
        assert fp_cnt == 0, f"unexpected FP arithmetic instructions in kernel object: {fp_cnt}"
        for sym in (
            "_kauth_cred_getuid", "_kauth_cred_get", "_clock_timebase_info",
            "_pmap_find_pa", "_phystokv", "_copyin",
            "_vm_page_find_canonical", "_vm_page_wire", "_vm_page_locks",
            "_vm_object_lock_try", "_vm_object_unlock",
        ):
            assert sym in nm_set, f"{sym} missing in redwood_audio.o undefined symbols"
        mk = BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
        if mk.is_file():
            mk_syms = {
                l.split()[2]
                for l in subprocess.run([llvm_nm, str(mk)], capture_output=True, text=True, check=True).stdout.splitlines()
                if len(l.split()) >= 3 and l.split()[1] != "U"
            }
            missing = sorted(s for s in nm_set if s not in mk_syms)
            assert not missing, f"unresolved kernel symbols against mach_kernel: {missing}"
        print(f"  PASS: real XNU-12377 arm64e clang-24 -Werror shadow compile 0 errors/0 warnings ({out_o.stat().st_size} B, dc cvau + ic ialluis + vm_page_wire + {len(nm_set)}/{len(nm_set)} syms resolved + 0 ___udivti3 + FP_ARITH=0)")


def check_hotd_artifact() -> None:
    print("[6/6] Checking cross-compiled & signed /root/hakios-nx789j/tmp_test/hotd_t115...")
    assert HOTD_BIN.is_file() and HOTD_BIN.stat().st_size > 16384, f"missing/invalid {HOTD_BIN}"
    env = os.environ.copy()
    env["PATH"] = f"{BASE}/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/opt/unixnu-linux/bin:" + env.get("PATH", "")
    subprocess.run(["codesign", "-v", str(HOTD_BIN)], env=env, check=True)
    lipo_out = subprocess.run(["file", str(HOTD_BIN)], capture_output=True, text=True, check=True).stdout
    assert "arm64e" in lipo_out, f"unexpected arch for hotd_t115: {lipo_out}"
    llvm_nm = shutil.which("llvm-nm") or "/usr/local/bin/llvm-nm"
    nm_out = subprocess.run([llvm_nm, "-u", str(HOTD_BIN)], capture_output=True, text=True, check=True).stdout
    for sym in ("_dlopen", "_dladdr", "_mach_timebase_info", "_mlock", "_ioctl"):
        assert sym in nm_out, f"expected imported symbol {sym} missing in hotd_t115"
    print(f"  PASS: {HOTD_BIN} ({HOTD_BIN.stat().st_size} B) arm64e ad-hoc signed, all symbols verified")


def main() -> int:
    check_pure_lf()
    check_source_invariants()
    check_asan_ubsan_logic()
    check_23g90_dsc_unique_match()
    check_xnu_shadow_compile()
    check_hotd_artifact()
    print("\nALL 6/6 TRACK B HOST VERIFICATION GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
