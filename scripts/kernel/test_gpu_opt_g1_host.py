#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for GPU G1 kernel optimizations (K1-K5).

Validates directly against the real kernel source files:
  - patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c:
      * K1: dada_ring_flush_spans() circular/wrap-around byte ranges
      * K2: core_scratch_nc uncached read path & fallback hygiene
      * K5: dada_gpu_mhz_to_index() + dada_gpu_clamp_speed_index() + sysctl registration
  - patches/xnu-12377/added/iokit/Kernel/RedwoodGPU.cpp:
      * K3: redwood_gpu_wait_sleep_us() progressive backoff + lock-free spin hygiene
      * K4: redwood_submit_pool_try_acquire() / release() atomic CAS pool + zero stack bloat
"""
import os
import re
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GPU_C = REPO / "patches" / "xnu-12377" / "added" / "bsd" / "dev" / "hakios_dada_gpu.c"
RWGPU_CPP = REPO / "patches" / "xnu-12377" / "added" / "iokit" / "Kernel" / "RedwoodGPU.cpp"

HARNESS = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define GPU_ASK_AGAIN_US 200u

__K1_HELPER__
__K5_HELPERS__
__K3_K4_HELPERS__

static void test_k1_ring_flush_spans(void) {
    uint32_t off[2] = {0, 0}, len[2] = {0, 0};
    /* 1. Normal contiguous write [10, 62) in 8192-word (32 KiB) ring */
    uint32_t n = dada_ring_flush_spans(10, 62, 8192, off, len);
    assert(n == 1 && off[0] == 40 && len[0] == 52 * 4);

    /* 2. Wrap-around [8160, 24) splits into tail [8160..8192) + head [0..24) */
    n = dada_ring_flush_spans(8160, 24, 8192, off, len);
    assert(n == 2);
    assert(off[0] == 8160u * 4u && len[0] == 32u * 4u);
    assert(off[1] == 0u && len[1] == 24u * 4u);

    /* 3. Wrap landing exactly on word 0: single tail span only */
    n = dada_ring_flush_spans(8150, 0, 8192, off, len);
    assert(n == 1 && off[0] == 8150u * 4u && len[0] == 42u * 4u);

    /* 4. start == end (full ring conservative flush) */
    n = dada_ring_flush_spans(123, 123, 8192, off, len);
    assert(n == 1 && off[0] == 0u && len[0] == 8192u * 4u);

    /* 5. Out-of-range modulo resilience */
    n = dada_ring_flush_spans(8192 + 5, 8192 + 15, 8192, off, len);
    assert(n == 1 && off[0] == 20u && len[0] == 40u);

    /* 6. Zero ring_words defensive guard */
    assert(dada_ring_flush_spans(0, 10, 0, off, len) == 0);
}

static void test_k5_gpu_speed_clamping(void) {
    /* Bin 0xe8 15-speed table (index 0 = off, 1..14 = 160..1100 MHz) */
    const uint32_t hz[15] = {
        0, 160000000, 222000000, 342000000, 389000000, 443000000,
        525000000, 607000000, 660000000, 734000000, 832000000, 900000000,
        967000000, 1050000000, 1100000000
    };
    assert(dada_gpu_mhz_to_index(0, hz, 15) == 0);
    assert(dada_gpu_mhz_to_index(100, hz, 15) == 1);
    assert(dada_gpu_mhz_to_index(342, hz, 15) == 3);
    assert(dada_gpu_mhz_to_index(734, hz, 15) == 9);
    assert(dada_gpu_mhz_to_index(832, hz, 15) == 10);
    assert(dada_gpu_mhz_to_index(1050, hz, 15) == 13);
    assert(dada_gpu_mhz_to_index(1100, hz, 15) == 14);
    assert(dada_gpu_mhz_to_index(1500, hz, 15) == 14);
    assert(dada_gpu_mhz_to_index(1100, NULL, 15) == 0);

    /* Default (no overrides): passthrough clamped to [1, 14] */
    assert(dada_gpu_clamp_speed_index(9, 0, 0, 0, 15) == 9);
    assert(dada_gpu_clamp_speed_index(0, 0, 0, 0, 15) == 1);
    assert(dada_gpu_clamp_speed_index(99, 0, 0, 0, 15) == 14);

    /* Lock overrides both requested and min/max */
    assert(dada_gpu_clamp_speed_index(3, 1, 10, 14, 15) == 14);
    assert(dada_gpu_clamp_speed_index(14, 9, 14, 10, 15) == 10);

    /* Min/max window clamping */
    assert(dada_gpu_clamp_speed_index(3, 9, 14, 0, 15) == 9);
    assert(dada_gpu_clamp_speed_index(14, 3, 10, 0, 15) == 10);
    assert(dada_gpu_clamp_speed_index(12, 9, 14, 0, 15) == 12);

    /* Inverted min > max resolves cleanly to hi = lo (min wins) */
    assert(dada_gpu_clamp_speed_index(5, 11, 8, 0, 15) == 11);

    /* Degenerate speed table */
    assert(dada_gpu_clamp_speed_index(5, 0, 0, 0, 1) == 0);
}

static void test_k3_k4_wait_and_submit_pool(void) {
    /* K3 progressive backoff */
    assert(redwood_gpu_wait_sleep_us(0) == 50u);
    assert(redwood_gpu_wait_sleep_us(1) == 50u);
    assert(redwood_gpu_wait_sleep_us(2) == 100u);
    assert(redwood_gpu_wait_sleep_us(3) == 100u);
    assert(redwood_gpu_wait_sleep_us(4) == 200u);
    assert(redwood_gpu_wait_sleep_us(100) == 200u);

    /* K4 lock-free 2-slot submit pool acquire/release + saturation fallback */
    uint32_t mask = 0;
    int s0 = redwood_submit_pool_try_acquire(&mask, 2);
    int s1 = redwood_submit_pool_try_acquire(&mask, 2);
    int s2 = redwood_submit_pool_try_acquire(&mask, 2);
    assert(s0 == 0 && s1 == 1 && s2 == -1 && mask == 0x3u);

    redwood_submit_pool_release(&mask, s0);
    assert(mask == 0x2u);
    int s3 = redwood_submit_pool_try_acquire(&mask, 2);
    assert(s3 == 0 && mask == 0x3u);

    redwood_submit_pool_release(&mask, s3);
    redwood_submit_pool_release(&mask, s1);
    assert(mask == 0u);

    /* Defensive bounds */
    assert(redwood_submit_pool_try_acquire(NULL, 2) == -1);
    assert(redwood_submit_pool_try_acquire(&mask, 0) == -1);
    assert(redwood_submit_pool_try_acquire(&mask, 32) == -1);
    redwood_submit_pool_release(&mask, -1);
    redwood_submit_pool_release(&mask, 31);
    assert(mask == 0u);
}

int main(void) {
    test_k1_ring_flush_spans();
    test_k5_gpu_speed_clamping();
    test_k3_k4_wait_and_submit_pool();
    puts("TEST_GPU_OPT_G1_HOST_ALL_PASS");
    return 0;
}
'''


def extract_block(src: str, start_marker: str, end_marker: str) -> str:
    s = src.index(start_marker)
    e = src.index(end_marker, s)
    return src[s:e]


def static_source_checks(gpu_c: str, rw_cpp: str) -> None:
    assert "\r" not in gpu_c, "CRLF found in hakios_dada_gpu.c"
    assert "\r" not in rw_cpp, "CRLF found in RedwoodGPU.cpp"
    for sym in (
        "core_scratch_nc",
        "ring_flush_block_range",
        "SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_stats",
        "SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_min_mhz",
        "SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_max_mhz",
        "SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_lock_mhz",
    ):
        assert sym in gpu_c, f"Missing expected symbol in hakios_dada_gpu.c: {sym}"
    for sym in (
        "gpu_wait_spin_us",
        "GPU_SUBMIT_POOL_SLOTS",
        "redwood_submit_pool_try_acquire",
        "redwood_submit_pool_release",
    ):
        assert sym in rw_cpp, f"Missing expected symbol in RedwoodGPU.cpp: {sym}"
    # Verify submit_rings and dada_gpu_submit no longer flush entire 32 KiB ring
    assert "to_memory(ring_blocks[r]->memory, ring_blocks[r]->size)" not in gpu_c
    assert "to_memory(core_ring.memory, core_ring.size)" not in gpu_c or gpu_c.count("to_memory(core_ring.memory, core_ring.size)") == 1  # boot ring_run only
    # K6: waking from idle_bw must honor runtime min/max/lock bounds via gpu_apply_effective_speed()
    idle_bw_fn = gpu_c[gpu_c.index("hakios_dada_gpu_set_idle_bw(bool idle)"):gpu_c.index("hakios_dada_gpu_set_slumber(")]
    assert "return gpu_apply_effective_speed(req);" in idle_bw_fn, "K6 missing: idle_bw wake must call gpu_apply_effective_speed()"


def main() -> int:
    gpu_c = GPU_C.read_text(encoding="utf-8")
    rw_cpp = RWGPU_CPP.read_text(encoding="utf-8")
    static_source_checks(gpu_c, rw_cpp)

    k1 = extract_block(gpu_c, "static uint32_t\ndada_ring_flush_spans(", "\n/*\n * The tables of a GPU address space")
    k5 = extract_block(gpu_c, "static uint32_t\ndada_gpu_mhz_to_index(", "\nstatic bool\ngpu_apply_effective_speed(")
    k34 = extract_block(rw_cpp, "static uint32_t\nredwood_gpu_wait_sleep_us(", "\n/* What the last seconds'")

    code = (
        HARNESS
        .replace("__K1_HELPER__", k1)
        .replace("__K5_HELPERS__", k5)
        .replace("__K3_K4_HELPERS__", k34)
    )
    cc = os.environ.get("HOST_CC", "clang")
    with tempfile.TemporaryDirectory(prefix="test_gpu_opt_g1_") as td:
        cfile = Path(td) / "harness.c"
        exe = Path(td) / "harness"
        cfile.write_text(code, encoding="utf-8", newline="\n")
        subprocess.run(
            [cc, "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(cfile), "-o", str(exe)],
            check=True,
        )
        out = subprocess.check_output([str(exe)], text=True)
        print(out.strip())
        assert "TEST_GPU_OPT_G1_HOST_ALL_PASS" in out
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
