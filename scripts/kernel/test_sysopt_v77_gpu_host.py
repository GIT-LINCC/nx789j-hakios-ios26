#!/usr/bin/env python3
"""Host dual-compiler (Clang + GCC) ASan+UBSan verification suite for v77 GPU IO-Coherency & Long-Submit DVFS.

Verifies directly against repository sources:
  - patches/xnu-12377/added/iokit/Kernel/RedwoodGPU.cpp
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
RW_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodGPU.cpp"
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


def gate1_static() -> tuple[str, str]:
    for p in (GPU_C, RW_CPP, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
    py_compile.compile(str(SELF_PATH), doraise=True)

    gpu_txt = GPU_C.read_text(encoding="utf-8")
    rw_txt = RW_CPP.read_text(encoding="utf-8")

    for tok in (
        'TUNABLE_WRITEABLE(uint32_t, gGPUHostIocoher, "gpu_host_iocoher", 1)',
        "gGPUHostIocoher",
        "nx789j_gpu_host_iocoher",
        "redwood_host_is_coherent_w77",
        "redwood_host_flags_w77",
        "redwood_host_needs_flush_w77",
        "host_coher=%llu host_skip_mb=%llu",
    ):
        assert tok in rw_txt, f"Missing {tok} in RedwoodGPU.cpp"

    assert "38400000ull" in gpu_txt, "Missing 2000ms tick ceiling in hakios_dada_gpu.c"
    assert "2000000000ull" in gpu_txt, "Missing 2000ms ns ceiling in hakios_dada_gpu.c"

    rw_blk = extract_block(
        rw_txt,
        "/* Pure-integer v77 RW_HOST hardware IO-coherency helpers",
        "\nIOReturn\nRedwoodGPUUserClient::hostBuffer(",
    )
    gpu_blk1 = extract_block(
        gpu_txt,
        "/* Pure-integer submission duration filter",
        "\nstatic inline uint64_t\ngpu_read_always_on_64(",
    )
    gpu_blk2 = extract_block(
        gpu_txt,
        "/* Pure-integer heavy Ring-1 preempted compute floor helper",
        "\n/* Pure-integer hardware-gated Ring-1 in-flight burst detector",
    )
    gpu_blk = gpu_blk1 + "\n" + gpu_blk2

    for name, blk in (("RedwoodGPU.cpp", rw_blk), ("hakios_dada_gpu.c", gpu_blk)):
        code_only = re.sub(r"/\*.*?\*/", "", blk, flags=re.S)
        code_only = re.sub(r"//[^\n]*", "", code_only)
        assert not re.search(r"\b(float|double)\b", code_only), f"Floating point type found in {name} v77 block"

    print("[PASS] Gate 1: static LF=0, FP_ARITH=0 & v77 symbol contracts PASS")
    return rw_blk, gpu_blk


def gate2_dual_compiler(rw_blk: str, gpu_blk: str) -> None:
    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define GPU_BUFFER_HOST         0x40000000u
#define MSM_BO_GPU_READONLY     0x00000002u
#define MSM_BO_CACHED_COHERENT  0x00080000u

{rw_blk}

{gpu_blk}

static uint64_t rng = 0x77c0deface123456ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng = x;
    return x;
}}

int main(void) {{
    /* 1. RW_HOST hardware IO-coherency gate & flags */
    assert( redwood_host_is_coherent_w77(1u, true));
    assert(!redwood_host_is_coherent_w77(0u, true));
    assert(!redwood_host_is_coherent_w77(1u, false));
    assert(!redwood_host_is_coherent_w77(0u, false));

    uint32_t f_rw_coh = redwood_host_flags_w77(false, true);
    uint32_t f_ro_coh = redwood_host_flags_w77(true, true);
    uint32_t f_rw_leg = redwood_host_flags_w77(false, false);
    uint32_t f_ro_leg = redwood_host_flags_w77(true, false);

    assert(f_rw_coh == (GPU_BUFFER_HOST | MSM_BO_CACHED_COHERENT));
    assert(f_ro_coh == (GPU_BUFFER_HOST | MSM_BO_GPU_READONLY | MSM_BO_CACHED_COHERENT));
    assert(f_rw_leg == GPU_BUFFER_HOST);
    assert(f_ro_leg == (GPU_BUFFER_HOST | MSM_BO_GPU_READONLY));

    /* Only non-coherent writable RW_HOST requires dc civac */
    assert(!redwood_host_needs_flush_w77(f_rw_coh));
    assert(!redwood_host_needs_flush_w77(f_ro_coh));
    assert( redwood_host_needs_flush_w77(f_rw_leg));
    assert(!redwood_host_needs_flush_w77(f_ro_leg));
    assert(!redwood_host_needs_flush_w77(0u));
    assert(!redwood_host_needs_flush_w77(MSM_BO_CACHED_COHERENT));

    /* 2. Long-submit DVFS/DDR ceiling (500..2000 ms valid; >2000 ms rejected) */
    const uint64_t t_716ms = 716ull * 19200ull; /* Fluid Simulation */
    const uint64_t t_2000ms = 38400000ull;
    const uint64_t t_2001ms = 38400001ull;
    uint64_t bt = 0;

    assert(dada_gpu_classify_submit_ticks(t_716ms, 1u, false, false, &bt) == 2u);
    assert(bt == t_716ms);
    assert(dada_gpu_classify_submit_ticks(t_2000ms, 1u, false, false, &bt) == 2u);
    assert(bt == t_2000ms);
    assert(dada_gpu_classify_submit_ticks(t_2001ms, 1u, false, false, &bt) == 0u);
    assert(bt == 0ull);
    assert(dada_gpu_classify_submit_ticks(t_716ms, 1u, false, true, &bt) == 0u); /* dark screen floor=0 */
    assert(bt == t_716ms);

    assert(dada_gpu_r1_preempt_net_ticks(t_716ms, 19200ull, 1u, true, false, &bt) == 3u);
    assert(bt == t_716ms - 19200ull);
    assert(dada_gpu_r1_preempt_net_ticks(t_2001ms, 19200ull, 1u, true, false, &bt) == 0u);
    assert(bt == 0ull);

    assert(dada_gpu_inflight_ticks(1000ull, 0ull, 1000ull + t_716ms, 1u, 0ull) == t_716ms);
    assert(dada_gpu_inflight_ticks(1000ull, 0ull, 1000ull + t_2000ms, 1u, 0ull) == t_2000ms);
    assert(dada_gpu_inflight_ticks(1000ull, 0ull, 1000ull + t_2001ms, 1u, 0ull) == 0ull);

    assert(dada_gpu_r1_preempt_floor_tier(t_716ms, 1u, true, false) == 2u);
    assert(dada_gpu_r1_preempt_floor_tier(t_2001ms, 1u, true, false) == 0u);

    assert(dada_gpu_compute_burst_floor_tier(t_716ms, false) == 3u);
    assert(dada_gpu_compute_burst_floor_tier(t_2000ms, false) == 3u);
    assert(dada_gpu_compute_burst_floor_tier(t_2001ms, false) == 0u);
    assert(dada_gpu_compute_burst_floor_tier(t_716ms, true) == 0u);

    assert( dada_gpu_r1_inflight_burst_active(1716000000ull, 1000000000ull, false));
    assert( dada_gpu_r1_inflight_burst_active(3000000000ull, 1000000000ull, false));
    assert(!dada_gpu_r1_inflight_burst_active(3000000001ull, 1000000000ull, false));
    assert(!dada_gpu_r1_inflight_burst_active(1716000000ull, 1000000000ull, true));

    /* 3. 50,000-iteration fuzz invariant sweep */
    for (int i = 0; i < 50000; i++) {{
        uint32_t cfg = (uint32_t)(next_u64() & 3u);
        bool hw = (next_u64() & 1u) != 0;
        bool ro = (next_u64() & 1u) != 0;
        bool coh = redwood_host_is_coherent_w77(cfg, hw);
        uint32_t fl = redwood_host_flags_w77(ro, coh);
        assert((fl & GPU_BUFFER_HOST) != 0u);
        assert(redwood_host_needs_flush_w77(fl) == (!ro && !coh));

        uint64_t ticks = next_u64() % 50000000ull;
        uint32_t ring = (uint32_t)(next_u64() & 1u);
        bool pre = (next_u64() & 1u) != 0;
        bool dark = (next_u64() & 1u) != 0;
        uint64_t eff = 999ull;
        uint32_t tier = dada_gpu_classify_submit_ticks(ticks, ring, pre, dark, &eff);
        if (ticks == 0ull || ticks > 38400000ull) {{
            assert(tier == 0u && eff == 0ull);
        }}
        if (dark) {{
            assert(tier == 0u);
            assert(dada_gpu_compute_burst_floor_tier(ticks, true) == 0u);
        }}
    }}
    printf("[PASS] v77 GPU host IO-coherency & 2000ms DVFS suite (50,000 fuzz iters) OK\\n");
    return 0;
}}
"""
    compilers = find_compilers()
    with tempfile.TemporaryDirectory(prefix="v77_gpu_host_") as td:
        src = Path(td) / "test_v77.c"
        src.write_text(harness, encoding="utf-8")
        for name, cc in compilers:
            exe = Path(td) / f"test_v77_{name}"
            cmd = [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                   "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                   str(src), "-o", str(exe)]
            subprocess.run(cmd, check=True)
            out = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
            print(f"[{name}] {out.stdout.strip()}")


if __name__ == "__main__":
    rw_b, gpu_b = gate1_static()
    gate2_dual_compiler(rw_b, gpu_b)
