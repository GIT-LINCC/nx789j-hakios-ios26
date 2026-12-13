#!/usr/bin/env python3
"""Host dual-compiler (Clang + GCC) ASan+UBSan verification suite for v80 SM8750 GPU LLCC v6 support.

Verifies directly against repository source:
  - patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c
"""
from __future__ import annotations

import os
from pathlib import Path
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else Path(__file__).resolve().parents[2]
GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"
SELF_PATH = Path(__file__).resolve()


def extract_block(text: str, start_marker: str, end_marker: str) -> str:
    s = text.find(start_marker)
    assert s >= 0, f"Missing start marker: {start_marker!r}"
    e = text.find(end_marker, s + len(start_marker))
    assert e >= 0, f"Missing end marker: {end_marker!r}"
    return text[s:e]


def find_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name in ("clang", "gcc"):
        p = shutil.which(name)
        if p:
            real = os.path.realpath(p)
            if real not in seen:
                seen.add(real)
                found.append((name, p))
    if not found:
        raise RuntimeError("No C compiler (clang/gcc) found in PATH")
    return found


def gate1_static() -> str:
    for p in (GPU_C, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
    py_compile.compile(str(SELF_PATH), doraise=True)

    txt = GPU_C.read_text(encoding="utf-8")
    for tok in (
        "LLCC0_PHYS",
        "LLCC_BCAST_OR_PHYS",
        "LLCC_BCAST_AND_PHYS",
        "LLCC_GPU_SCID",
        "LLCC_GPUHTW_SCID",
        "G8_GBIF_SCACHE_CNTL0",
        "G8_GBIF_SCACHE_CNTL1",
        "dadagpu_llcc",
        "dadagpu_llcc_pte",
        "nx789j_gpu_llcc",
        "nx789j_gpu_llcc_pte",
        "PTE_ATTR_OUTER_CACHE",
        "PTE_CORE_LLCC",
        "dada_gpu_pte_for_attrs_v81",
        "dada_gpu_llcc_v6_valid",
        "dada_gpu_llcc_v6_attr2",
        "dada_gpu_llcc_v6_attr3_lines",
        "dada_gpu_gbif_scache_cntl1_a8xx",
        "dada_gpu_gbif_scache_cntl0_a8xx",
        "dada_gpu_llcc_slice_is_programmed",
        "dada_gpu_llcc_pte_attr_idx_v81",
        "gpu_llcc_boot_init",
        "gpu_llcc_set_active_locked",
    ):
        assert tok in txt, f"Missing {tok} in hakios_dada_gpu.c"
    for forbidden in ("LLCC_V6_ATTR0_OFF", "LLCC_V6_ATTR1_OFF", "LLCC_V6_WRS_EN_OFF", "gpu_llcc_program_slice_if_empty"):
        assert forbidden not in txt, f"Forbidden XPU-unsafe symbol {forbidden} still in hakios_dada_gpu.c"

    blk = extract_block(
        txt,
        "/* Pure-integer Wave-80 SM8750 LLCC v6 & A8XX GBIF_SCACHE helpers",
        "/* ---- End pure v80 SM8750 LLCC v6 & A8XX GBIF_SCACHE helpers ---- */",
    )
    code_only = re.sub(r"/\*.*?\*/", "", blk, flags=re.S)
    code_only = re.sub(r"//[^\n]*", "", code_only)
    assert not re.search(r"\b(float|double)\b", code_only), "Floating point type found in v80 LLCC block"
    print("[PASS] Gate 1: static LF=0, FP_ARITH=0 & v80 LLCC symbol contracts PASS")
    return blk


def gate2_dual_compiler(blk: str) -> None:
    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

{blk}

static uint64_t rng_state = 0x517cc1b727220a95ull;
static uint64_t next_u64(void) {{
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 2685821657736338717ull;
}}

int main(void) {{
    /* 1. LLCC v6 validation */
    uint32_t banks = 0u;
    assert(dada_gpu_llcc_v6_valid(0x06000000u, 0x40000000u, &banks) && banks == 4u);
    assert(dada_gpu_llcc_v6_valid(0x06010000u, 0x20000000u, &banks) && banks == 2u);
    assert(!dada_gpu_llcc_v6_valid(0x04010000u, 0x40000000u, &banks));
    assert(!dada_gpu_llcc_v6_valid(0xffffffffu, 0x40000000u, &banks));
    assert(!dada_gpu_llcc_v6_valid(0x06000000u, 0x00000000u, &banks));
    assert(!dada_gpu_llcc_v6_valid(0x06000000u, 0x90000000u, &banks));

    /* 2. SM8750 sm8750_data exact values: LLCC_GPU (5632 KB, 4 banks) & LLCC_GPUHTW (512 KB, 4 banks) */
    assert(dada_gpu_llcc_v6_attr2(0u, true, 1u) == 0x00001100u);
    assert(dada_gpu_llcc_v6_attr3_lines(5632u, 4u) == 22528u);
    assert(dada_gpu_llcc_v6_attr3_lines(512u, 4u) == 2048u);
    assert(dada_gpu_llcc_v6_attr3_lines(5632u, 0u) == 0u);

    /* 3. A8XX GBIF_SCACHE_CNTL0/1 exact Linux a8xx_llc_activate bit-packing for SCID=9 */
    assert(dada_gpu_gbif_scache_cntl1_a8xx(9u) == 0x09249249u);
    assert(dada_gpu_gbif_scache_cntl0_a8xx(9u) == 0x02492500u);
    assert((dada_gpu_gbif_scache_cntl0_a8xx(9u) & (1u << 8)) != 0u);
    /* High bits masked cleanly to 6 bits */
    assert(dada_gpu_gbif_scache_cntl1_a8xx(0xffu) == 0x3fffffffu);
    assert(dada_gpu_gbif_scache_cntl0_a8xx(0xffu) == 0x0ffffd00u);

    /* 4. XPU-safe already-programmed detector & v81 MAIR0[3]=0xf4 PTE attribute selector */
    assert(!dada_gpu_llcc_slice_is_programmed(0u, 0u));
    assert(dada_gpu_llcc_slice_is_programmed(0xffffffffu, 0u));
    assert(dada_gpu_llcc_slice_is_programmed(0u, 22528u));
    assert(dada_gpu_llcc_pte_attr_idx_v81(true, true, false, false) == 1u);
    assert(dada_gpu_llcc_pte_attr_idx_v81(true, true, true, true) == 1u);
    assert(dada_gpu_llcc_pte_attr_idx_v81(false, true, true, true) == 3u);
    assert(dada_gpu_llcc_pte_attr_idx_v81(false, true, true, false) == 0u);
    assert(dada_gpu_llcc_pte_attr_idx_v81(false, true, false, true) == 0u);
    assert(dada_gpu_llcc_pte_attr_idx_v81(true, false, true, true) == 3u);

    /* 5. 20,000-iteration fuzz invariant sweep */
    for (int i = 0; i < 20000; i++) {{
        uint32_t scid = (uint32_t)next_u64();
        uint32_t s6 = scid & 0x3fu;
        uint32_t c1 = dada_gpu_gbif_scache_cntl1_a8xx(scid);
        uint32_t c0 = dada_gpu_gbif_scache_cntl0_a8xx(scid);
        assert((c1 & 0x3fu) == s6);
        assert(((c1 >> 6) & 0x3fu) == s6);
        assert(((c1 >> 12) & 0x3fu) == s6);
        assert(((c1 >> 18) & 0x3fu) == s6);
        assert(((c1 >> 24) & 0x3fu) == s6);
        assert((c1 >> 30) == 0u);
        assert(((c0 >> 10) & 0x3fu) == s6);
        assert(((c0 >> 16) & 0x3fu) == s6);
        assert(((c0 >> 22) & 0x3fu) == s6);
        assert((c0 & (1u << 8)) != 0u);
        assert((c0 >> 28) == 0u);

        uint32_t cap = (uint32_t)(next_u64() % 16384u);
        uint32_t b = 1u + (uint32_t)(next_u64() % 8u);
        uint32_t lines = dada_gpu_llcc_v6_attr3_lines(cap, b);
        assert(lines == ((cap * 16u) / b));
    }}

    printf("V80_GPU_LLCC_HOST_TESTS_PASS\\n");
    return 0;
}}
"""
    compilers = find_compilers()
    with tempfile.TemporaryDirectory(prefix="test_v80_llcc_") as td:
        src = Path(td) / "test_v80_llcc.c"
        src.write_text(harness, encoding="utf-8", newline="\n")
        for name, cc in compilers:
            exe = Path(td) / f"test_v80_llcc_{name}"
            cmd = [
                cc, "-std=c11", "-O2", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                str(src), "-o", str(exe),
            ]
            subprocess.run(cmd, check=True)
            r = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
            assert "V80_GPU_LLCC_HOST_TESTS_PASS" in r.stdout
            print(f"[PASS] Gate 2 ({name} ASan+UBSan + 20k fuzz): PASS")


def main() -> None:
    blk = gate1_static()
    gate2_dual_compiler(blk)
    print("ALL_V80_GPU_LLCC_GATES_PASS")


if __name__ == "__main__":
    main()
