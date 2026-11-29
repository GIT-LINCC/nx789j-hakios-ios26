#!/usr/bin/env python3
"""Host ASan+UBSan regression tests for Trial-124 (Step 36 Batch 2 P1):
1. Upstream iola1999/hackios-xnu-kernel@cd05547f bcopy_phys_internal() preemption safety
   for User->Phys (cold mmap writeData: EFAULT in locationd) and Phys->User copy-window paths.
2. userland/inject_chrono26.c Swift small-string & bridged CFString "public.heic"/"public.heics"
   -> "public.png" redirection logic + CFRelease balance + non-HEIC passthrough.
3. Optional STAGE_DIR check: libredwood26_chrono.dylib present + etc/inject.conf wiring (<= 2048 B).
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PATCH_PATH = REPO / "patches/xnu-12377/bcopy-phys-copyin-preempt-t124.patch"
CHRONO_C = REPO / "userland/inject_chrono26.c"

BCOPY_HARNESS_PREFIX = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t addr64_t;
typedef uint64_t pmap_paddr_t;
typedef uint64_t user_addr_t;
typedef size_t vm_size_t;
typedef uintptr_t vm_offset_t;
typedef uint32_t ppnum_t;
typedef int kern_return_t;
typedef bool boolean_t;

#define TRUE true
#define FALSE false
#define KERN_SUCCESS 0
#define KERN_FAILURE 5
#define PAGE_SHIFT 14
#define PAGE_SIZE (1u << PAGE_SHIFT)
#define PAGE_MASK (PAGE_SIZE - 1u)
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_WIMG_MASK 0xffu
#define VM_WIMG_DEFAULT 0x2u
#define VM_WIMG_WCOMB 0x6u
#define cppvPsnk 0x1
#define cppvPsrc 0x2
#define cppvKmap 0x40
#define __assert_only __attribute__((unused))
#define __improbable(x) (x)
#define os_add_overflow(a, b, out) __builtin_add_overflow((a), (b), (out))

#define NUM_PAGES 4
static uint8_t g_ram[NUM_PAGES * PAGE_SIZE];
static int g_preemption_level = 0;
static int g_window_open = 0;
static int g_window_maps = 0;
static int g_copyin_calls = 0;
static int g_copyout_calls = 0;
static int g_fail_copyin_on = -1;
static int g_fail_copyout_on = -1;
static bool g_valid_addr = true;
static bool g_wpreflight_ok = true;
static unsigned int g_cache_attr = VM_WIMG_DEFAULT;

static void mp_disable_preemption(void) { g_preemption_level++; }
static void mp_enable_preemption(void) {
    assert(g_preemption_level > 0);
    g_preemption_level--;
}
static unsigned int cpu_number(void) { return 0; }
static bool pmap_valid_address(pmap_paddr_t pa) {
    return g_valid_addr && pa < sizeof(g_ram);
}
static uintptr_t phystokv(pmap_paddr_t pa) { return (uintptr_t)(g_ram + pa); }
static uintptr_t phystokv_range(pmap_paddr_t pa, vm_size_t *max_len) {
    vm_size_t rem = sizeof(g_ram) - (size_t)pa;
    if (*max_len > rem) *max_len = rem;
    return (uintptr_t)(g_ram + pa);
}
static int mmu_kvtop_wpreflight(uintptr_t va) {
    (void)va;
    return g_wpreflight_ok ? 1 : 0;
}
static unsigned int pmap_cache_attributes(ppnum_t pn) {
    (void)pn;
    return g_cache_attr;
}
static unsigned int pmap_map_cpu_windows_copy(ppnum_t pn, int prot, unsigned int wimg) {
    (void)prot; (void)wimg;
    assert(g_preemption_level > 0);
    assert(pn < NUM_PAGES);
    g_window_open++;
    g_window_maps++;
    return pn;
}
static uintptr_t pmap_cpu_windows_copy_addr(unsigned int cpu, unsigned int idx) {
    (void)cpu;
    assert(g_preemption_level > 0);
    assert(idx < NUM_PAGES);
    return (uintptr_t)(g_ram + ((size_t)idx << PAGE_SHIFT));
}
static void pmap_unmap_cpu_windows_copy(unsigned int idx) {
    (void)idx;
    assert(g_preemption_level > 0);
    assert(g_window_open > 0);
    g_window_open--;
}
static int copyin(user_addr_t src, void *dst, vm_size_t len) {
    g_copyin_calls++;
    /* Mirrors vm_fault_internal() returning KERN_FAILURE -> EFAULT while preemption is disabled. */
    if (g_preemption_level != 0) return EFAULT;
    if (g_fail_copyin_on == g_copyin_calls) return EFAULT;
    memcpy(dst, (const void *)(uintptr_t)src, len);
    return 0;
}
static int copyout(const void *src, user_addr_t dst, vm_size_t len) {
    g_copyout_calls++;
    if (g_preemption_level != 0) return EFAULT;
    if (g_fail_copyout_on == g_copyout_calls) return EFAULT;
    memcpy((void *)(uintptr_t)dst, src, len);
    return 0;
}
'''

BCOPY_HARNESS_MAIN = r'''
static void reset_state(bool valid, bool wpreflight, unsigned int wimg) {
    memset(g_ram, 0xaa, sizeof(g_ram));
    g_preemption_level = 0;
    g_window_open = 0;
    g_window_maps = 0;
    g_copyin_calls = 0;
    g_copyout_calls = 0;
    g_fail_copyin_on = -1;
    g_fail_copyout_on = -1;
    g_valid_addr = valid;
    g_wpreflight_ok = wpreflight;
    g_cache_attr = wimg;
}

int main(void) {
    uint8_t user_src[1024];
    uint8_t user_dst[1024];
    for (size_t i = 0; i < sizeof(user_src); i++) {
        user_src[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
    }

    /* 1. User -> Phys (60 B, locationd cold mmap case) with wpreflight=0 */
    reset_state(true, false, VM_WIMG_DEFAULT);
    assert(bcopy_phys_internal((addr64_t)(uintptr_t)user_src, 0, 60, cppvPsnk) == KERN_SUCCESS);
    assert(memcmp(g_ram, user_src, 60) == 0);
    assert(g_preemption_level == 0 && g_window_open == 0 && g_window_maps == 1);

    /* 2. User -> Phys multi-chunk + page boundary with non-default WIMG */
    reset_state(true, true, VM_WIMG_WCOMB);
    size_t cross_dst = PAGE_SIZE - 40;
    assert(bcopy_phys_internal((addr64_t)(uintptr_t)user_src, cross_dst, 700, cppvPsnk) == KERN_SUCCESS);
    assert(memcmp(g_ram + cross_dst, user_src, 700) == 0);
    assert(g_preemption_level == 0 && g_window_open == 0 && g_window_maps >= 3);

    /* 3. Phys -> User multi-chunk + page boundary with !pmap_valid_address */
    reset_state(false, true, VM_WIMG_DEFAULT);
    memcpy(g_ram + PAGE_SIZE - 40, user_src, 700);
    memset(user_dst, 0, sizeof(user_dst));
    assert(bcopy_phys_internal(PAGE_SIZE - 40, (addr64_t)(uintptr_t)user_dst, 700, cppvPsrc) == KERN_SUCCESS);
    assert(memcmp(user_dst, user_src, 700) == 0);
    assert(g_preemption_level == 0 && g_window_open == 0 && g_window_maps >= 3);

    /* 4. copyin EFAULT on 2nd chunk leaves preemption and windows clean */
    reset_state(true, false, VM_WIMG_DEFAULT);
    g_fail_copyin_on = 2;
    assert(bcopy_phys_internal((addr64_t)(uintptr_t)user_src, 0, 600, cppvPsnk) == EFAULT);
    assert(g_preemption_level == 0 && g_window_open == 0 && g_window_maps == 1);

    /* 5. copyout EFAULT on 2nd chunk leaves preemption and windows clean */
    reset_state(false, true, VM_WIMG_DEFAULT);
    g_fail_copyout_on = 2;
    assert(bcopy_phys_internal(0, (addr64_t)(uintptr_t)user_dst, 600, cppvPsrc) == EFAULT);
    assert(g_preemption_level == 0 && g_window_open == 0 && g_window_maps == 2);

    /* 6. Fast path (no copy window) for both directions */
    reset_state(true, true, VM_WIMG_DEFAULT);
    assert(bcopy_phys_internal((addr64_t)(uintptr_t)user_src, 128, 300, cppvPsnk) == KERN_SUCCESS);
    assert(memcmp(g_ram + 128, user_src, 300) == 0);
    assert(g_window_maps == 0 && g_preemption_level == 0);

    memset(user_dst, 0, sizeof(user_dst));
    assert(bcopy_phys_internal(128, (addr64_t)(uintptr_t)user_dst, 300, cppvPsrc) == KERN_SUCCESS);
    assert(memcmp(user_dst, user_src, 300) == 0);
    assert(g_window_maps == 0 && g_preemption_level == 0);

    /* 7. Phys -> Phys with copy window still works */
    reset_state(true, false, VM_WIMG_WCOMB);
    memcpy(g_ram + 64, user_src, 512);
    assert(bcopy_phys_internal(64, PAGE_SIZE + 64, 512, cppvPsrc | cppvPsnk) == KERN_SUCCESS);
    assert(memcmp(g_ram + PAGE_SIZE + 64, user_src, 512) == 0);
    assert(g_preemption_level == 0 && g_window_open == 0 && g_window_maps >= 2);

    puts("BCOPY_PHYS_PREEMPT_OK");
    return 0;
}
'''


def test_bcopy_phys_preempt() -> None:
    print("[1/3] Testing bcopy_phys_internal() preemption safety (ASan+UBSan)...", flush=True)
    ptxt = PATCH_PATH.read_text(encoding="utf-8")
    assert "use_copy_window_dst && BCOPY_PHYS_SRC_IS_USER(flags)" in ptxt
    assert "use_copy_window_src && BCOPY_PHYS_DST_IS_USER(flags)" in ptxt
    assert "char bounce[256];" in ptxt

    loose_path = os.environ.get("XNU_LOOSE_ENDS")
    if not loose_path or not Path(loose_path).is_file():
        print("  SKIP live loose_ends.c compile (XNU_LOOSE_ENDS not set)", flush=True)
        return
    src_text = Path(loose_path).read_text(encoding="utf-8")
    start = src_text.index("#define BCOPY_PHYS_SRC_IS_PHYS")
    end = src_text.index("\nvoid\nbcopy_phys(", start)
    body = src_text[start:end]
    assert "use_copy_window_dst && BCOPY_PHYS_SRC_IS_USER(flags)" in body
    assert "use_copy_window_src && BCOPY_PHYS_DST_IS_USER(flags)" in body

    cc = os.environ.get("CC", "clang")
    with tempfile.TemporaryDirectory(prefix="t124_bcopy_") as td:
        src = Path(td) / "harness.c"
        exe = Path(td) / "harness"
        src.write_text(BCOPY_HARNESS_PREFIX + "\n" + body + "\n" + BCOPY_HARNESS_MAIN, encoding="utf-8")
        subprocess.run(
            [cc, "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(src), "-o", str(exe)],
            check=True,
        )
        out = subprocess.check_output([str(exe)], text=True, timeout=15)
        assert "BCOPY_PHYS_PREEMPT_OK" in out
    print("  PASS bcopy_phys_internal (7/7 preemption & EFAULT cases, ASan+UBSan clean)", flush=True)


def test_chrono26_rewrite_logic() -> None:
    print("[2/3] Testing userland/inject_chrono26.c HEIC->PNG redirection logic (ASan+UBSan)...", flush=True)
    c_src = CHRONO_C.read_text(encoding="utf-8")
    # Extract pure C logic between SWIFT_SMALL_HEIC_W0 and #ifndef CHRONO26_HOST_TEST
    lo = c_src.index("#define SWIFT_SMALL_HEIC_W0")
    hi = c_src.index("#ifndef CHRONO26_HOST_TEST", lo)
    core = c_src[lo:hi]
    # Also verify arm64e PAC & safety markers in full source
    assert "ptrauth_blend_discriminator" in c_src
    assert "system_has_hevc_encoder" in c_src
    assert "braaz x16" in c_src
    assert 'strcmp(prog, "chronod") != 0' in c_src

    harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef const char *CFStringRef;
typedef int CFTypeID;
#define CFSTR(s) (s)
static int g_cf_allocs = 0;
static CFTypeID CFStringGetTypeID(void) { return 7; }
static CFTypeID CFGetTypeID(CFStringRef s) { return s ? 7 : 0; }
static bool CFEqual(CFStringRef a, CFStringRef b) { return strcmp(a, b) == 0; }
static void CFRelease(CFStringRef s) { (void)s; assert(g_cf_allocs > 0); g_cf_allocs--; }

''' + core + r'''

static CFStringRef mock_bridge(uint64_t w0, uint64_t w1) {
    (void)w1;
    g_cf_allocs++;
    if (w0 == 1) return "public.heic";
    if (w0 == 2) return "public.heics";
    if (w0 == 3) return "public.jpeg";
    g_cf_allocs--;
    return NULL;
}

int main(void) {
    /* 1. Swift small-string "public.heic" -> "public.png" (fast path, 0 bridge calls) */
    uint64_t w0 = SWIFT_SMALL_HEIC_W0, w1 = SWIFT_SMALL_HEIC_W1;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, mock_bridge) == true);
    assert(w0 == SWIFT_SMALL_PNG_W0 && w1 == SWIFT_SMALL_PNG_W1 && g_cf_allocs == 0);

    /* 2. Swift small-string "public.heics" -> "public.png" */
    w0 = SWIFT_SMALL_HEICS_W0; w1 = SWIFT_SMALL_HEICS_W1;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, mock_bridge) == true);
    assert(w0 == SWIFT_SMALL_PNG_W0 && w1 == SWIFT_SMALL_PNG_W1 && g_cf_allocs == 0);

    /* 3. Other Swift small-string ("public.png" / "public.jpeg") untouched */
    w0 = SWIFT_SMALL_PNG_W0; w1 = SWIFT_SMALL_PNG_W1;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, mock_bridge) == false);
    assert(w0 == SWIFT_SMALL_PNG_W0 && w1 == SWIFT_SMALL_PNG_W1 && g_cf_allocs == 0);

    /* 4. Bridged/heap Swift String "public.heic" & "public.heics" -> "public.png" + CFRelease balanced */
    w0 = 1; w1 = 0x8000000100000000ULL;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, mock_bridge) == true);
    assert(w0 == SWIFT_SMALL_PNG_W0 && w1 == SWIFT_SMALL_PNG_W1 && g_cf_allocs == 0);

    w0 = 2; w1 = 0x8000000100000000ULL;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, mock_bridge) == true);
    assert(w0 == SWIFT_SMALL_PNG_W0 && w1 == SWIFT_SMALL_PNG_W1 && g_cf_allocs == 0);

    /* 5. Bridged/heap non-HEIC ("public.jpeg") untouched + CFRelease balanced */
    w0 = 3; w1 = 0x8000000100000000ULL;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, mock_bridge) == false);
    assert(w0 == 3 && w1 == 0x8000000100000000ULL && g_cf_allocs == 0);

    /* 6. NULL bridge or NULL CFString safe */
    w0 = 99; w1 = 0x8000000100000000ULL;
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, mock_bridge) == false);
    assert(rw_rewrite_heic_swift_string_core(&w0, &w1, NULL) == false);
    assert(g_cf_allocs == 0);

    puts("CHRONO26_REWRITE_OK");
    return 0;
}
'''
    cc = os.environ.get("CC", "clang")
    with tempfile.TemporaryDirectory(prefix="t124_chrono_") as td:
        src = Path(td) / "check.c"
        exe = Path(td) / "check"
        src.write_text(harness, encoding="utf-8")
        subprocess.run(
            [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            check=True,
        )
        out = subprocess.check_output([str(exe)], text=True, timeout=15)
        assert "CHRONO26_REWRITE_OK" in out
    print("  PASS inject_chrono26 HEIC->PNG redirection & CFRelease balance (ASan+UBSan clean)", flush=True)


def test_stage_dir() -> None:
    print("[3/3] Testing optional STAGE_DIR libredwood26_chrono.dylib & inject.conf bounds...", flush=True)
    stage_env = os.environ.get("STAGE_DIR")
    if not stage_env:
        print("  SKIP live STAGE_DIR check (STAGE_DIR not set)", flush=True)
        return
    stage = Path(stage_env)
    dylib = stage / "lib/libredwood26_chrono.dylib"
    assert dylib.is_file() and dylib.stat().st_size > 16384, f"missing or corrupt {dylib}"
    inj = (stage / "etc/inject.conf").read_text(encoding="utf-8").strip()
    assert "/redwood/lib/libredwood26_chrono.dylib chronod" in inj, "chrono dylib missing from inject.conf"
    assert len(inj.encode("utf-8")) + 1 <= 2048, f"inject.conf exceeds 2048 B kernel limit: {len(inj)}"
    print(f"  PASS STAGE_DIR (libredwood26_chrono.dylib={dylib.stat().st_size} B, inject.conf={len(inj)}/2048 B)", flush=True)


if __name__ == "__main__":
    test_bcopy_phys_preempt()
    test_chrono26_rewrite_logic()
    test_stage_dir()
    print("ALL_T124_P1_HOST_TESTS_PASS")
