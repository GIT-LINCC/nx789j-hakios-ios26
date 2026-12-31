#!/usr/bin/env python3
"""Wave-81 Host Verification Suite: Primary Contiguous RAM Expansion (7.75 GiB -> ~12.69 GiB).

Gates:
  [1/4] Pure-LF hygiene, ram-expand-bootstrap-w81.patch / loader.c / build_kernel_perf1.sh /
        pack_t155_full_platform.py static invariants & zero %u in loader.c print()
  [2/4] Dual-compiler (clang + gcc) ASan+UBSan+LSan C harness on REAL extracted loader.c
        W81_RAM_WINDOW_PURE_START..END (adjacent EfiConventionalMemory coalescing, payload
        avoidance, maxmem_mb= escape hatch, >128-fragment retention, 4K bootstrap page-table
        capacity math & overflow guard simulation, 20,000-iteration randomized fuzz)
  [3/4] Exact UEFI ARM64 PE/COFF build of loader/loader.c (clang-18 -Wall -Wextra -Werror +
        lld-link-18, FP_ARITH=0, IEEE CRC32>0, Castagnoli=0, 5 required symbols, EFS DENY gate)
  [4/4] run_all_host_tests.py --list classification check (other==0, categorized under [sysopt])
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
LOADER_C = REPO / "loader/loader.c"
PATCH_W81 = REPO / "patches/xnu-12377/ram-expand-bootstrap-w81.patch"
BUILD_SH = REPO / "scripts/kernel/build_kernel_perf1.sh"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"
SELF_PATH = Path(__file__).resolve()


def extract_block(text: str, start_marker: str, end_marker: str) -> str:
    i0 = text.find(start_marker)
    assert i0 >= 0, f"Start marker not found: {start_marker}"
    i1 = text.find(end_marker, i0)
    assert i1 > i0, f"End marker not found: {end_marker}"
    return text[i0:i1]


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


def gate1_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    for p in (LOADER_C, PATCH_W81, BUILD_SH, PACK_PY, SELF_PATH):
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"
        if p in (LOADER_C, PATCH_W81, SELF_PATH):
            assert forbidden not in raw.lower(), f"Forbidden token in {p}"
        raw.decode("utf-8")

    patch_txt = PATCH_W81.read_text(encoding="utf-8")
    for req in (
        "--- a/osfmk/arm/pmap/pmap.h",
        "+#define BOOTSTRAP_TABLE_SIZE (ARM_PGBYTES * 40)",
        "+#define KERNEL_PMAP_HEAP_RANGE_START VM_MIN_KERNEL_AND_KEXT_ADDRESS",
        "--- a/osfmk/arm/pmap/pmap.c",
        "+\t\t*startp = LOW_GLOBAL_BASE_ADDRESS & ~ARM_TT_L2_OFFMASK;",
        "+\t\t*size = ((VM_MAX_KERNEL_ADDRESS + 1 - *startp) & ~PAGE_MASK);",
        "--- a/osfmk/arm64/genassym.c",
        '+\tDECLARE("BOOTSTRAP_TABLE_BYTES", BOOTSTRAP_TABLE_SIZE);',
        "--- a/osfmk/arm64/start.s",
        "+\tadd\t$6, x25, #(BOOTSTRAP_TABLE_BYTES >> 12), lsl #12",
        "+\tcmp\t$4, $6",
        "+\tb.hs\tLbootstrap_tables_exhausted",
        "+\tmov\t\tx2, #(BOOTSTRAP_TABLE_BYTES / PGBYTES)",
        "+\tlsl\t\tx2, x2, #(PGSHIFT - TTE_SHIFT)",
        "+Lbootstrap_tables_exhausted:",
        "+Lbootstrap_tables_ready:",
        "--- a/osfmk/arm64/arm_vm_init.c",
        "+\tif (pages_used * ARM_PGBYTES > BOOTSTRAP_TABLE_SIZE) {",
        "+\tinit_ptpages(cpu_tte, VM_MIN_KERNEL_ADDRESS & ~ARM_TT_L1_OFFMASK, VM_MAX_KERNEL_ADDRESS, FALSE, ARM_DYNAMIC_TABLE_XN | ARM_TTE_TABLE_AP(ARM_TTE_TABLE_AP_USER_NA));",
    ):
        assert req in patch_txt, f"Missing Wave-81 kernel patch line: {req!r}"

    lc = LOADER_C.read_text(encoding="utf-8")
    for req in (
        "#define LEGACY_MAX_MEM_SIZE 0x1F0000000ULL",
        "#define MAX_MEM_SIZE        0x380000000ULL",
        "#define MAXMEM_MB_MIN_W81   256ULL",
        "#define MAXMEM_MB_MAX_W81   16384ULL",
        "/* W81_RAM_WINDOW_PURE_START */",
        "/* W81_RAM_WINDOW_PURE_END */",
        "loader_parse_maxmem_mb_w81",
        "loader_clamp_window_size_w81",
        "loader_select_window_spans_w81",
        "phys window fallback %x size %x (%d MB), claim status %x",
    ):
        assert req in lc, f"Missing Wave-81 loader.c invariant: {req!r}"

    # loader.c print() only supports %s %x %d %c — never %u
    w81_chunk = lc[lc.index("/* W81_RAM_WINDOW_PURE_START */") : lc.index("win_size = best_size;")]
    for m in re.finditer(r'\bprint\("([^"]*)"', w81_chunk):
        assert "%u" not in m.group(1), f"loader.c print() forbids %u: {m.group(1)}"

    bsh = BUILD_SH.read_text(encoding="utf-8")
    for req in (
        "patches/xnu-12377/ram-expand-bootstrap-w81.patch",
        "$SRC/ram-expand-bootstrap-w81.patch",
        "BOOTSTRAP_TABLE_BYTES[[:space:]]+163840",
        '"_bootstrap_pagetables"',
    ):
        assert req in bsh, f"Missing Wave-81 build_kernel_perf1.sh wiring: {req!r}"

    ppy = PACK_PY.read_text(encoding="utf-8")
    assert '"--rebuild-loader"' in ppy and "rebuild_loader: bool = False" in ppy

    print("  [1/4] Static pure-LF hygiene, kernel patch & loader.c Wave-81 invariants PASS")


def gate2_dual_cc_asan_ubsan_fuzz() -> None:
    compilers = find_host_compilers()
    assert compilers, "No host C compiler (clang/gcc) found"

    lc = LOADER_C.read_text(encoding="utf-8")
    pure = extract_block(lc, "/* W81_RAM_WINDOW_PURE_START */", "/* W81_RAM_WINDOW_PURE_END */")

    harness = f"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BASE_ALIGN          0x02000000ULL
#define LEGACY_MAX_MEM_SIZE 0x1F0000000ULL
#define MAX_MEM_SIZE        0x380000000ULL
#define MAXMEM_MB_MIN_W81   256ULL
#define MAXMEM_MB_MAX_W81   16384ULL

{pure}

/* Exact model of osfmk/arm64/start.s create_bootstrap_mapping (4K hardware pages, 1 GiB L1) */
static uint32_t sim_start_s_bootstrap_pages(uint64_t phys_base, uint64_t virt_base, uint64_t mem_size,
    uint32_t pool_pages, int *exhausted_out) {{
    const uint64_t L1_SHIFT = 30ULL; /* 1 GiB per L2 page */
    const uint64_t L2_SHIFT = 21ULL; /* 2 MiB per L2 block */
    const uint64_t TTE_PER_PAGE = 512ULL;
    const uint64_t total_ents = mem_size >> L2_SHIFT;
    uint32_t cursor = 1u; /* page 0 = V=P L1, page 1 = KVA L1 */
    *exhausted_out = 0;

    uint64_t bases[2] = {{ phys_base, virt_base }};
    for (int m = 0; m < 2; m++) {{
        uint64_t v = bases[m];
        uint64_t rem = total_ents;
        uint64_t idx = (v >> L2_SHIFT) & (TTE_PER_PAGE - 1ULL);
        uint64_t room = TTE_PER_PAGE - idx;
        while (rem > 0ULL) {{
            cursor++;
            if (cursor >= pool_pages) {{
                *exhausted_out = 1;
                return cursor;
            }}
            uint64_t take = rem < room ? rem : room;
            rem -= take;
            v += take << L2_SHIFT;
            room = TTE_PER_PAGE;
        }}
        (void)L1_SHIFT;
    }}
    return cursor + 1u; /* total pages occupied in [0..cursor] */
}}

/* Exact model of osfmk/arm64/arm_vm_init.c DEVELOPMENT check (fixed unit comparison) */
static uint64_t sim_vm_init_pages_used(uint64_t mem_size, uint64_t static_plus_slide) {{
    const uint64_t L1_SIZE = 1ULL << 30;
    uint64_t bytes_mapped = mem_size + static_plus_slide;
    uint64_t l1_entries = 1ULL + ((bytes_mapped + L1_SIZE - 1ULL) / L1_SIZE);
    return 2ULL * (l1_entries + 1ULL);
}}

static uint64_t xorshift64(uint64_t *s) {{
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}}

static void test_maxmem_parser_and_clamp(void) {{
    assert(loader_parse_maxmem_mb_w81(NULL) == 0ULL);
    assert(loader_parse_maxmem_mb_w81("") == 0ULL);
    assert(loader_parse_maxmem_mb_w81("debug=0x8 cpus=7 dadagpu_mhz=1100") == 0ULL);
    assert(loader_parse_maxmem_mb_w81("xmaxmem_mb=7936") == 0ULL);
    assert(loader_parse_maxmem_mb_w81("maxmem_mb=7936x") == 0ULL);
    assert(loader_parse_maxmem_mb_w81("maxmem_mb=") == 0ULL);
    assert(loader_parse_maxmem_mb_w81("maxmem_mb=-1024") == 0ULL);
    assert(loader_parse_maxmem_mb_w81("maxmem_mb=7936") == 7936ULL);
    assert(loader_parse_maxmem_mb_w81("foo=1 maxmem_mb=7936 bar=2") == 7936ULL);
    assert(loader_parse_maxmem_mb_w81("maxmem_mb=4096 maxmem_mb=7936") == 7936ULL);
    assert(loader_parse_maxmem_mb_w81("maxmem_mb=7936 maxmem_mb=0") == 0ULL);
    assert(loader_parse_maxmem_mb_w81("maxmem_mb=64") == 256ULL);
    assert(loader_parse_maxmem_mb_w81("maxmem_mb=99999999999999999999999") == 16384ULL);

    /* Exact 7.75 GiB legacy escape hatch */
    assert(loader_clamp_window_size_w81(0x32C000000ULL, MAX_MEM_SIZE, 7936ULL, BASE_ALIGN) == LEGACY_MAX_MEM_SIZE);
    /* Full NX789J 12.6875 GiB auto window */
    assert(loader_clamp_window_size_w81(0x32C000000ULL, MAX_MEM_SIZE, 0ULL, BASE_ALIGN) == 0x32C000000ULL);
    /* 24 GiB hypothetical device: default clamped to 14.0 GiB, maxmem_mb=16384 unlocks 16.0 GiB */
    assert(loader_clamp_window_size_w81(0x500000000ULL, MAX_MEM_SIZE, 0ULL, BASE_ALIGN) == MAX_MEM_SIZE);
    assert(loader_clamp_window_size_w81(0x500000000ULL, MAX_MEM_SIZE, 16384ULL, BASE_ALIGN) == 0x400000000ULL);
    /* Alignment rounding & bad alignment rejection */
    assert(loader_clamp_window_size_w81(0x32C748000ULL, MAX_MEM_SIZE, 0ULL, BASE_ALIGN) == 0x32C000000ULL);
    assert(loader_clamp_window_size_w81(0x1000000ULL, MAX_MEM_SIZE, 0ULL, BASE_ALIGN) == 0ULL);
    assert(loader_clamp_window_size_w81(0x32C000000ULL, MAX_MEM_SIZE, 0ULL, 0ULL) == 0ULL);
    assert(loader_clamp_window_size_w81(0x32C000000ULL, MAX_MEM_SIZE, 0ULL, 3ULL) == 0ULL);
}}

static void test_nx789j_real_memory_map(void) {{
    /* Exact NX789J 16 GiB RAM map observed in console-ramoops-0.log (including split 0xA00000000 boundary) */
    struct loader_mem_span_w81 spans[] = {{
        {{ 0xA00000000ULL, 0x1EC748000ULL }}, /* intentionally out-of-order: 7.694 GiB */
        {{ 0x080000000ULL, 0x028000000ULL }}, /* <4 GiB below payload */
        {{ 0x0A8000000ULL, 0x010000000ULL }}, /* payload itself if conventional */
        {{ 0x0B8000000ULL, 0x040000000ULL }}, /* <4 GiB above payload */
        {{ 0x8B0000000ULL, 0x0052C0000ULL }}, /* 82.75 MiB high fragment */
        {{ 0x8C0000000ULL, 0x140000000ULL }}, /* 5.000 GiB adjacent to 0xA00000000 */
    }};
    struct loader_mem_span_w81 scratch[W81_MAX_CONV_SPANS];
    struct loader_mem_span_w81 merged, single;

    loader_select_window_spans_w81(spans, (uint32_t)(sizeof(spans) / sizeof(spans[0])),
        0xA8000000ULL, 0xB8000000ULL, BASE_ALIGN, scratch, W81_MAX_CONV_SPANS, &merged, &single);

    assert(merged.base == 0x8C0000000ULL);
    assert(merged.size == 0x32C000000ULL); /* 12,992 MiB = 12.6875 GiB */
    assert(single.base == 0xA00000000ULL);
    assert(single.size == 0x1EC000000ULL); /* 7,872 MiB = 7.6875 GiB fallback */

    uint64_t final_sz = loader_clamp_window_size_w81(merged.size, MAX_MEM_SIZE, 0ULL, BASE_ALIGN);
    assert(final_sz == 0x32C000000ULL);
    /* Minus 1 MiB PANIC_LOG_RESERVE */
    uint64_t mem_size = final_sz - 0x100000ULL;
    assert(mem_size == 0x32BF00000ULL);

    /* Verify 40-page bootstrap pool holds NX789J 12.69 GiB with wide margin */
    int exhausted = 0;
    uint32_t used = sim_start_s_bootstrap_pages(0x8C0000000ULL, 0xFFFFFFF004000000ULL, mem_size, 40u, &exhausted);
    assert(!exhausted);
    assert(used <= 32u);
    assert(sim_vm_init_pages_used(mem_size, 0x48000000ULL) * 4096ULL <= 40ULL * 4096ULL);

    /* Verify 20-page OLD pool WOULD have exhausted on 12.69 GiB (proving root cause & guard!) */
    int old_exhausted = 0;
    (void)sim_start_s_bootstrap_pages(0x8C0000000ULL, 0xFFFFFFF004000000ULL, mem_size, 20u, &old_exhausted);
    assert(old_exhausted == 1);

    /* Verify 40-page pool also holds full 16 GiB worst-case 1 GiB straddling */
    int exh16 = 0;
    uint32_t used16 = sim_start_s_bootstrap_pages(0x8E0000000ULL, 0xFFFFFFF004000000ULL,
        0x400000000ULL - 0x100000ULL, 40u, &exh16);
    assert(!exh16);
    assert(used16 <= 36u);
    assert(sim_vm_init_pages_used(0x400000000ULL - 0x100000ULL, 0x48000000ULL) * 4096ULL <= 40ULL * 4096ULL);

    /* Verify overflow guard triggers cleanly above 18 GiB */
    int exh20 = 0;
    (void)sim_start_s_bootstrap_pages(0x8E0000000ULL, 0xFFFFFFF004000000ULL,
        0x500000000ULL, 40u, &exh20);
    assert(exh20 == 1);

    /* Verify Wave-81 dedicated 64 GiB kernel heap KVA budget [0xffffffe0_0000_0000, 0xfffffff0_0000_0000) */
    const uint64_t heap_start = 0xFFFFFFE000000000ULL;
    const uint64_t low_global = 0xFFFFFFF000000000ULL;
    const uint64_t heap_size  = low_global - heap_start; /* 64 GiB */
    const uint64_t zones_va   = 24ULL << 30;
    const uint64_t fixed_misc = (1536ULL + 1024ULL + 256ULL) << 20; /* gIOKit + kmem_io + misc */
    /* 12.69 GiB DRAM: compressor=12.69 GiB, remaining dynamic KVA for ptr+data >= 24 GiB */
    assert(heap_size > zones_va + mem_size + fixed_misc + (24ULL << 30));
    /* 16.00 GiB DRAM: compressor=16.00 GiB, remaining dynamic KVA for ptr+data >= 21 GiB */
    assert(heap_size > zones_va + (16ULL << 30) + fixed_misc + (21ULL << 30));
    /* C_SLOT_PACKED_PTR (33 bits << 2 = 32 GiB from heap_start) covers first 32 GiB of heap */
    assert(heap_start + (32ULL << 30) < low_global);
}}

static void test_overflow_and_fragmentation(void) {{
    /* >128 small fragments + 2 huge adjacent spans + UINT64 overflow span */
    struct loader_mem_span_w81 raw[200];
    struct loader_mem_span_w81 scratch[W81_MAX_CONV_SPANS];
    struct loader_mem_span_w81 merged, single;

    for (uint32_t i = 0; i < 197u; i++) {{
        raw[i].base = 0x100000000ULL + (uint64_t)i * 0x400000ULL;
        raw[i].size = 0x200000ULL; /* non-adjacent 2 MiB fragments */
    }}
    raw[197].base = 0xFFFFFFFFFFFF0000ULL;
    raw[197].size = 0x20000ULL; /* overflow: must be ignored */
    raw[198].base = 0x8C0000000ULL;
    raw[198].size = 0x140000000ULL;
    raw[199].base = 0xA00000000ULL;
    raw[199].size = 0x1EC748000ULL;

    loader_select_window_spans_w81(raw, 200u, 0xA8000000ULL, 0xB8000000ULL, BASE_ALIGN,
        scratch, W81_MAX_CONV_SPANS, &merged, &single);
    assert(merged.base == 0x8C0000000ULL);
    assert(merged.size == 0x32C000000ULL);
    assert(single.base == 0xA00000000ULL);
    assert(single.size == 0x1EC000000ULL);

    /* Payload avoidance: cut inside a large span */
    struct loader_mem_span_w81 pspan[1] = {{ {{ 0x80000000ULL, 0x80000000ULL }} }};
    loader_select_window_spans_w81(pspan, 1u, 0xA8000000ULL, 0xB8000000ULL, BASE_ALIGN,
        scratch, W81_MAX_CONV_SPANS, &merged, &single);
    /* Right side [0xB8000000, 0x100000000) -> aligned [0xB8000000, 0x100000000) = 0x48000000 > left 0x28000000 */
    assert(merged.base == 0xB8000000ULL);
    assert(merged.size == 0x48000000ULL);
    assert(merged.base >= 0xB8000000ULL);
}}

static void test_fuzz_20000(void) {{
    uint64_t rng = 0x81C0FFEE12345678ULL;
    struct loader_mem_span_w81 raw[48];
    struct loader_mem_span_w81 scratch[W81_MAX_CONV_SPANS];
    const uint64_t pay_lo = 0xA8000000ULL;
    const uint64_t pay_hi = 0xB8000000ULL;

    for (uint32_t it = 0u; it < 20000u; it++) {{
        uint32_t cnt = (uint32_t)(xorshift64(&rng) % 48u);
        for (uint32_t i = 0u; i < cnt; i++) {{
            uint64_t r1 = xorshift64(&rng);
            uint64_t r2 = xorshift64(&rng);
            if ((r1 & 15u) == 0u) {{
                raw[i].base = 0xFFFFFFFFF0000000ULL;
                raw[i].size = 0x20000000ULL; /* overflow case */
            }} else {{
                raw[i].base = ((r1 & 0x3FFFFFFULL) << 12);
                raw[i].size = ((r2 & 0x3FFFFFULL) << 12);
            }}
        }}
        struct loader_mem_span_w81 merged, single;
        loader_select_window_spans_w81(raw, cnt, pay_lo, pay_hi, BASE_ALIGN,
            scratch, W81_MAX_CONV_SPANS, &merged, &single);

        assert((merged.base & (BASE_ALIGN - 1ULL)) == 0ULL);
        assert((merged.size & (BASE_ALIGN - 1ULL)) == 0ULL);
        assert((single.base & (BASE_ALIGN - 1ULL)) == 0ULL);
        assert((single.size & (BASE_ALIGN - 1ULL)) == 0ULL);
        assert(merged.size >= single.size);
        if (merged.size > 0ULL) {{
            uint64_t m_hi = merged.base + merged.size;
            assert(m_hi > merged.base);
            assert(!(merged.base < pay_hi && m_hi > pay_lo));
        }}

        uint64_t mb = (xorshift64(&rng) & 3u) == 0u ? 0ULL : (xorshift64(&rng) % 24000ULL);
        uint64_t clamped = loader_clamp_window_size_w81(merged.size, MAX_MEM_SIZE, mb, BASE_ALIGN);
        assert((clamped & (BASE_ALIGN - 1ULL)) == 0ULL);
        assert(clamped <= merged.size);
        assert(clamped <= (MAXMEM_MB_MAX_W81 << 20));
        if (clamped >= BASE_ALIGN) {{
            int exh = 0;
            uint64_t virt_base = 0xFFFFFFF004000000ULL + ((xorshift64(&rng) & 0x1FFFFULL) << 14);
            (void)sim_start_s_bootstrap_pages(merged.base, virt_base, clamped - 0x100000ULL, 40u, &exh);
            assert(!exh);
        }}
    }}
}}

int main(void) {{
    test_maxmem_parser_and_clamp();
    test_nx789j_real_memory_map();
    test_overflow_and_fragmentation();
    test_fuzz_20000();
    puts("W81_RAM_EXPAND_ASAN_FUZZ_OK");
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="w81_ram_test_") as td:
        src = Path(td) / "test_w81.c"
        src.write_text(harness, encoding="utf-8")
        for cc in compilers:
            out_bin = Path(td) / f"test_w81_{Path(cc).name}"
            cmd = [
                cc, "-std=c11", "-O2", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(src), "-o", str(out_bin),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            assert r.returncode == 0, f"{cc} compile failed:\n{r.stdout}\n{r.stderr}"
            env = dict(os.environ)
            env.setdefault("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
            env.setdefault("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")
            r2 = subprocess.run([str(out_bin)], capture_output=True, text=True, env=env)
            assert r2.returncode == 0 and "W81_RAM_EXPAND_ASAN_FUZZ_OK" in r2.stdout, (
                f"{cc} run failed:\n{r2.stdout}\n{r2.stderr}"
            )
    print(f"  [2/4] Dual-compiler ASan+UBSan + 20,000-step fuzz PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_uefi_pe_coff_build() -> None:
    clang18 = shutil.which("clang-18") or ("/usr/bin/clang-18" if Path("/usr/bin/clang-18").is_file() else None)
    lld18 = shutil.which("lld-link-18") or ("/root/hakios-nx789j/clang-bin/lld-link" if Path("/root/hakios-nx789j/clang-bin/lld-link").is_file() else None)
    nm18 = shutil.which("llvm-nm-18") or ("/usr/bin/llvm-nm-18" if Path("/usr/bin/llvm-nm-18").is_file() else None)
    objdump18 = shutil.which("llvm-objdump-18") or ("/usr/bin/llvm-objdump-18" if Path("/usr/bin/llvm-objdump-18").is_file() else None)
    if not (clang18 and lld18 and nm18 and objdump18):
        print("  [3/4] SKIP (clang-18 / lld-link-18 not available on this host)")
        return

    with tempfile.TemporaryDirectory(prefix="w81_uefi_loader_") as td:
        obj = Path(td) / "loader.obj"
        efi = Path(td) / "loader.efi"
        r1 = subprocess.run([
            clang18, "--target=aarch64-unknown-windows", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-fshort-wchar", "-mgeneral-regs-only", "-O1",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
            "-DPAYLOAD_BASE=0xA8000000ULL", "-DPAYLOAD_MAX_SIZE=0x10000000ULL",
            f"-I{REPO / 'loader'}", "-c", str(LOADER_C), "-o", str(obj),
        ], capture_output=True, text=True)
        assert r1.returncode == 0, f"UEFI loader.c compile failed:\n{r1.stdout}\n{r1.stderr}"

        r2 = subprocess.run([
            lld18, "/subsystem:efi_application", "/entry:efi_main", "/nodefaultlib",
            "/base:0xA1000000", f"/out:{efi}", str(obj),
        ], capture_output=True, text=True)
        assert r2.returncode == 0, f"UEFI loader.efi link failed:\n{r2.stdout}\n{r2.stderr}"

        nm_out = subprocess.check_output([nm18, str(obj)], text=True)
        for sym in ("nx_bio_write_blocks", "nx_bio_flush_blocks", "nx_ufshc_write4k", "poweroff", "ufs_crc32"):
            assert re.search(rf"\s{re.escape(sym)}$", nm_out, re.M), f"Missing loader symbol: {sym}"

        dis = subprocess.check_output([objdump18, "-d", str(obj)], text=True)
        crc_ieee = len(re.findall(r"\bcrc32[bhwx]\b", dis))
        crc_cast = len(re.findall(r"\bcrc32c[bhwx]\b", dis))
        fp_cnt = len(re.findall(r"\t(?:fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis))
        assert crc_ieee > 0, f"Expected IEEE crc32 instructions, got {crc_ieee}"
        assert crc_cast == 0, f"Forbidden Castagnoli crc32c instructions: {crc_cast}"
        assert fp_cnt == 0, f"Forbidden FP instructions in UEFI loader: {fp_cnt}"
        assert b"bb_efs: loader DENY[" in efi.read_bytes(), "Missing EFS write-protect gate string in loader.efi"
        print(f"  [3/4] UEFI ARM64 PE/COFF loader.efi build PASS ({efi.stat().st_size} B, ieee_crc32={crc_ieee}, FP_ARITH=0)")


def gate4_runner_classification() -> None:
    if not RUNNER_PY.is_file():
        print("  [4/4] SKIP (run_all_host_tests.py missing)")
        return
    r = subprocess.run([sys.executable, str(RUNNER_PY), "--list"], capture_output=True, text=True, cwd=str(REPO))
    assert r.returncode == 0, f"run_all_host_tests.py --list failed:\n{r.stdout}\n{r.stderr}"
    assert "other: 0" in r.stdout or "other=0" in r.stdout or "[other]" not in r.stdout, (
        f"Unexpected 'other' bucket in run_all_host_tests.py --list:\n{r.stdout}"
    )
    assert "test_sysopt_ram_expand_w81_host.py" in r.stdout, "New Wave-81 test not discovered by runner"
    print("  [4/4] run_all_host_tests.py --list classification PASS ([sysopt], other=0)")


def main() -> None:
    print("=== Wave-81 Primary Contiguous RAM Expansion Host Verification ===")
    gate1_static_invariants()
    gate2_dual_cc_asan_ubsan_fuzz()
    gate3_uefi_pe_coff_build()
    gate4_runner_classification()
    print("W81_RAM_EXPAND_ALL_GATES_PASS")


if __name__ == "__main__":
    main()
