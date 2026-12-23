#!/usr/bin/env python3
"""Host dual-compiler (Clang + GCC) ASan+UBSan verification suite for Wave 54 GPU Compute & IO-Coherency.

Verifies directly against repository sources:
  - patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c
  - patches/xnu-12377/added/iokit/Kernel/RedwoodGPU.cpp
  - patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c
  - scripts/gpu2/apply_build_turnip_g24.py

Gates:
  1. Static hygiene (CR=0, zero forbidden tokens, FP_ARITH=0 on Wave-54 kernel helpers,
     all legacy Wave-48 / G1 helper contracts preserved intact).
  2. Dual-compiler (clang & gcc) C11 ASan+UBSan (-Wall -Wextra -Werror) unit + 50,000-iter fuzz
     extracted directly from kernel sources:
       * hakios_dada_gpu.c: dada_gpu_pte_for_attrs_w54() & dada_gpu_iocoher_verify_words_w54()
       * RedwoodGPU.cpp: redwood_bo_is_coherent_w54(), redwood_zpool_allows_flags_w54(),
         redwood_gpu_wait_spin_budget_us_w54(), redwood_gpu_wait_sleep_us_w54()
       * hakios_dada_cpu.c: dada_gpu_bridge_update_w54(), dada_gpu_next_level_w54(),
         dada_ddr_target_ib_w54()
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
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
TURNIP_G24 = REPO / "scripts/gpu2/apply_build_turnip_g24.py"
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


def gate1_static_and_contracts() -> tuple[str, str, str]:
    forbidden = b"anni" + b"bale"
    for p in (GPU_C, RW_CPP, CPU_C, TURNIP_G24, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
    py_compile.compile(str(TURNIP_G24), doraise=True)
    py_compile.compile(str(SELF_PATH), doraise=True)

    gpu_txt = GPU_C.read_text(encoding="utf-8")
    rw_txt = RW_CPP.read_text(encoding="utf-8")
    cpu_txt = CPU_C.read_text(encoding="utf-8")

    for tok in (
        "PTE_ATTR_CACHE",
        "PTE_INNER_SHARED",
        "PTE_CORE_COHERENT",
        "dadagpu_iocoher",
        "CORE_IOCOHER_ADDRESS",
        "CP_MEM_TO_MEM",
        "dada_gpu_iocoher_ready(void)",
        "case 0x18:",
        "dada_gpu_map_range_ex(",
        "iocoher=%u",
    ):
        assert tok in gpu_txt, f"Missing {tok} in hakios_dada_gpu.c"

    for tok in (
        "MSM_BO_CACHED_COHERENT",
        "gpu_wait_spin_bright_us",
        "redwood_bo_is_coherent_w54",
        "redwood_zpool_allows_flags_w54",
        "redwood_gpu_wait_spin_budget_us_w54",
        "redwood_gpu_wait_sleep_us_w54",
        "coher_made=%llu coher_reuse=%llu",
        "dada_gpu_map_range_ex(",
    ):
        assert tok in rw_txt, f"Missing {tok} in RedwoodGPU.cpp"

    for tok in (
        "dada_gpu_bridge_update_w54",
        "dada_gpu_next_level_w54",
        "dada_ddr_target_ib_w54",
        "g_stat_gpu_bridge",
        "gbr=%u",
    ):
        assert tok in cpu_txt, f"Missing {tok} in hakios_dada_cpu.c"

    gpu_blk = extract_block(
        gpu_txt,
        "#define PTE_TABLE",
        "\n#define SMMU_SMR(",
    )
    rw_blk = extract_block(
        rw_txt,
        "/* Pure-integer Wave-54 IO-coherent BO classification",
        "\n/* Wait for the 3D core to be done",
    )
    cpu_blk = extract_block(
        cpu_txt,
        "/* ---- Pure v58-w54 sustained Ring-1 GPU compute-burst bridge",
        "/* ---- End pure v58-w54 sustained Ring-1 GPU compute-burst bridge",
    )

    # FP_ARITH=0 hygiene check across all extracted kernel blocks
    for name, blk in (("hakios_dada_gpu.c", gpu_blk), ("RedwoodGPU.cpp", rw_blk), ("hakios_dada_cpu.c", cpu_blk)):
        assert not re.search(r"\b(float|double)\b", blk), f"Floating point type found in {name} Wave-54 block"

    print("[PASS] Gate 1: static LF=0, py_compile, FP_ARITH=0 & Wave-54 symbol contracts PASS")
    return gpu_blk, rw_blk, cpu_blk


def gate2_dual_compiler_verify(gpu_blk: str, rw_blk: str, cpu_blk: str) -> None:
    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#endif

#define WINDOW_MS                20u
#define GPU_ASK_AGAIN_US         150u
#define GPU_BUFFER_HOST          0x40000000u
#define MSM_BO_CACHED_COHERENT   0x00080000u
#define DADA_DDR_PEAK_MAX_IB_W47 0x3fffu

/* Legacy helpers needed by Wave-54 wrappers (exact semantics verified in G1 / W47 / W48 suites) */
static uint32_t redwood_gpu_wait_sleep_us(uint32_t attempt) {{
    if (attempt < 2u) return 50u;
    if (attempt < 4u) return 100u;
    return GPU_ASK_AGAIN_US;
}}

static inline uint32_t dada_gpu_next_level_w48(int eff_mode, bool panel_dark, uint32_t touch_stage,
    bool gpu_burst_active, uint32_t gpu, uint32_t gpu_busy, uint32_t gpu_ema,
    uint32_t gpu_low, uint32_t gpu_cap, uint32_t eff_boost_lvl, uint32_t mid_idx,
    uint32_t gpu_speeds, uint32_t *gpu_down) {{
    (void)eff_mode; (void)touch_stage; (void)eff_boost_lvl; (void)gpu_speeds;
    uint32_t want = gpu;
    if (panel_dark) {{ *gpu_down = 0u; return gpu_low; }}
    if (gpu_busy < 200u && gpu > gpu_low) {{
        if (++(*gpu_down) >= 5u) {{ want = gpu - 1u; *gpu_down = 0u; }}
    }} else if (gpu_busy > 550u && gpu < gpu_cap) {{
        want = gpu + 1u; *gpu_down = 0u;
    }} else {{
        *gpu_down = 0u;
    }}
    uint32_t eff_mid = mid_idx < gpu_low ? gpu_low : (mid_idx > gpu_cap ? gpu_cap : mid_idx);
    if (gpu_burst_active && want < eff_mid) {{ want = eff_mid; *gpu_down = 0u; }}
    if (gpu_busy >= 850u && gpu_ema >= 650u && want < gpu_cap) {{
        uint32_t fast = (gpu + 4u < gpu_cap) ? (gpu + 4u) : gpu_cap;
        if (fast > want) want = fast;
        *gpu_down = 0u;
    }}
    return MIN(want, gpu_cap);
}}

static inline uint32_t dada_ddr_target_ib_w47(int eff_mode, bool panel_dark, bool cam_live, uint32_t touch_stage,
    bool compute_burst, uint32_t gpu_idx, uint32_t gpu_busy, uint32_t gpu_ema,
    uint32_t perf_lvl, uint32_t perf_khz, uint32_t perf_busy, uint32_t perf_demand_khz,
    uint32_t prime_lvl, uint32_t prime_khz, uint32_t prime_busy, uint32_t prime_demand_khz,
    uint32_t ddr_peak_ib, uint32_t ddr_active_ib, uint32_t ddr_idle_ib, uint32_t ddr_dark_ib) {{
    (void)cam_live; (void)touch_stage; (void)compute_burst; (void)perf_lvl; (void)perf_khz;
    (void)perf_busy; (void)perf_demand_khz; (void)prime_lvl; (void)prime_khz;
    (void)prime_busy; (void)prime_demand_khz;
    if (panel_dark) return ddr_dark_ib;
    if (eff_mode <= 0) return ddr_active_ib;
    if (gpu_idx >= 11u && gpu_ema >= 450u) return MIN(ddr_peak_ib, DADA_DDR_PEAK_MAX_IB_W47);
    if (gpu_busy >= 200u || gpu_idx >= 9u) return ddr_active_ib;
    return ddr_idle_ib;
}}

/* ---- Extracted directly from hakios_dada_gpu.c ---- */
{gpu_blk}

/* ---- Extracted directly from RedwoodGPU.cpp ---- */
{rw_blk}

/* ---- Extracted directly from hakios_dada_cpu.c ---- */
{cpu_blk}

static uint32_t rng_state = 0x54c0de01u;
static uint32_t xorshift32(void) {{
    uint32_t x = rng_state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    rng_state = x;
    return x;
}}

int main(void) {{
    /* 1. SMMU PTE bit-exact verification against Linux io-pgtable-arm.c (MAIR0=0xf404ff44) */
    assert((PTE_CORE & (7ull << 2)) == 0ull);                  /* AttrIndx=0 -> 0x44 NC */
    assert(((PTE_CORE >> 8) & 3ull) == 2ull);                  /* SH=2 Outer Shareable */
    assert(((PTE_CORE_COHERENT >> 2) & 7ull) == 1ull);         /* AttrIndx=1 -> 0xff WB-RWA */
    assert(((PTE_CORE_COHERENT >> 8) & 3ull) == 3ull);         /* SH=3 Inner Shareable */
    assert(dada_gpu_pte_for_attrs_w54(false, true, true) == PTE_CORE_COHERENT);
    assert(dada_gpu_pte_for_attrs_w54(true, true, true) == (PTE_CORE_COHERENT | PTE_READ_ONLY));
    assert(dada_gpu_pte_for_attrs_w54(false, true, false) == PTE_CORE); /* fail-closed when self-test failed */
    assert(dada_gpu_pte_for_attrs_w54(false, false, true) == PTE_CORE); /* WC BOs stay NC */
    assert(dada_gpu_pte_for_attrs_w54(true, false, true) == (PTE_CORE | PTE_READ_ONLY));
    /* 1b. v81 LLCC Outer-Cacheable PTE selection (AttrIndx=3 -> 0xf4 INC_OCACHE) */
    assert(dada_gpu_pte_for_attrs_v81(false, true, true, true, true) == PTE_CORE_COHERENT);
    assert(dada_gpu_pte_for_attrs_v81(false, false, true, true, true) == PTE_CORE_LLCC);
    assert(dada_gpu_pte_for_attrs_v81(true, false, true, true, true) == (PTE_CORE_LLCC | PTE_READ_ONLY));
    assert(dada_gpu_pte_for_attrs_v81(false, false, true, true, false) == PTE_CORE);
    assert(dada_gpu_pte_for_attrs_v81(false, false, true, false, true) == PTE_CORE);

    /* 2. Boot-time bidirectional IO-coherency self-test verifier */
    assert(dada_gpu_iocoher_verify_words_w54(0xa55a1234u, 0xa55a1234u, 0xc0de7e57u, 0xc0de7e57u, false));
    assert(!dada_gpu_iocoher_verify_words_w54(0x11111111u, 0xa55a1234u, 0xc0de7e57u, 0xc0de7e57u, false));
    assert(!dada_gpu_iocoher_verify_words_w54(0xa55a1234u, 0xa55a1234u, 0x33333333u, 0xc0de7e57u, false));
    assert(!dada_gpu_iocoher_verify_words_w54(0xa55a1234u, 0xa55a1234u, 0xc0de7e57u, 0xc0de7e57u, true));

    /* 3. RedwoodGPU coherent BO classification, zpool strict isolation & bright wait tuning */
    assert(redwood_bo_is_coherent_w54(MSM_BO_CACHED_COHERENT, true));
    assert(!redwood_bo_is_coherent_w54(MSM_BO_CACHED_COHERENT, false));
    assert(!redwood_bo_is_coherent_w54(0x00020000u, true));
    assert(redwood_zpool_allows_flags_w54(0x00020000u, false));
    assert(!redwood_zpool_allows_flags_w54(MSM_BO_CACHED_COHERENT, false));
    assert(!redwood_zpool_allows_flags_w54(GPU_BUFFER_HOST, false));
    assert(!redwood_zpool_allows_flags_w54(0x00020000u, true));

    assert(redwood_gpu_wait_spin_budget_us_w54(40u, 120u, false) == 120u);
    assert(redwood_gpu_wait_spin_budget_us_w54(40u, 500u, false) == 250u); /* bounded */
    assert(redwood_gpu_wait_spin_budget_us_w54(40u, 0u, false) == 40u);    /* fallback to legacy */
    assert(redwood_gpu_wait_spin_budget_us_w54(40u, 120u, true) == 20u);   /* dark clamp */
    assert(redwood_gpu_wait_spin_budget_us_w54(10u, 120u, true) == 10u);
    assert(redwood_gpu_wait_sleep_us_w54(0u, false) == 25u);
    assert(redwood_gpu_wait_sleep_us_w54(1u, false) == 50u);
    assert(redwood_gpu_wait_sleep_us_w54(2u, false) == 50u);
    assert(redwood_gpu_wait_sleep_us_w54(3u, false) == 100u);
    assert(redwood_gpu_wait_sleep_us_w54(5u, false) == 150u);
    assert(redwood_gpu_wait_sleep_us_w54(0u, true) == 50u);                /* dark preserves legacy */

    /* 4. Wave-54 GPU compute-burst bridge & instant 1100 MHz DVFS */
    struct dada_gpu_bridge_w54 gb = {{0}};
    /* 120 ms UI animation burst (< 140 ms) must NOT arm sustained bridge */
    for (int i = 0; i < 6; i++) {{
        assert(!dada_gpu_bridge_update_w54(&gb, 1, false, 20u, true, 600u));
    }}
    /* 140 ms (7th tick) arms sustained bridge */
    assert(dada_gpu_bridge_update_w54(&gb, 1, false, 20u, true, 600u));
    /* Stays armed across 1400 ms Geekbench sub-test gap (70 ticks * 20 ms = 1400 ms < 1500 ms) */
    for (int i = 0; i < 70; i++) {{
        assert(dada_gpu_bridge_update_w54(&gb, 1, false, 20u, false, 0u));
    }}
    /* Releases cleanly at 1500 ms idle */
    for (int i = 0; i < 4; i++) {{
        assert(dada_gpu_bridge_update_w54(&gb, 1, false, 20u, false, 0u));
    }}
    assert(!dada_gpu_bridge_update_w54(&gb, 1, false, 20u, false, 0u));

    /* Re-arm and confirm 0 ms instant clear on panel_dark */
    for (int i = 0; i < 7; i++) dada_gpu_bridge_update_w54(&gb, 1, false, 20u, true, 800u);
    assert(gb.sustained == 1u);
    assert(!dada_gpu_bridge_update_w54(&gb, 1, true, 20u, true, 800u));
    assert(gb.sustained == 0u && gb.hi_ms == 0u && gb.lo_ms == 0u);

    /* DVFS snap: cool + sustained + active Ring-1 -> immediate cap (14 = 1100 MHz) */
    uint32_t dn = 0u;
    assert(dada_gpu_next_level_w54(1, 1, false, 0u, true, true, 0u, 450, 3u, 400u, 100u, 3u, 14u, 9u, 9u, 15u, &dn) == 14u);
    /* Inter-test pause inside sustained bridge holds warm mid_idx (9 = 734 MHz), not 342 MHz */
    assert(dada_gpu_next_level_w54(1, 1, false, 0u, false, true, 0u, 450, 3u, 0u, 0u, 3u, 14u, 9u, 9u, 15u, &dn) == 9u);
    /* Thermal gate: GPU >= 70.0 C or batt_therm >= L1 strictly falls back to Wave-48 */
    uint32_t dn_w48 = 0u, dn_w54 = 0u;
    uint32_t r48 = dada_gpu_next_level_w48(1, false, 0u, true, 3u, 400u, 100u, 3u, 14u, 9u, 9u, 15u, &dn_w48);
    uint32_t r54_hot = dada_gpu_next_level_w54(1, 1, false, 0u, true, true, 0u, 720, 3u, 400u, 100u, 3u, 14u, 9u, 9u, 15u, &dn_w54);
    assert(r54_hot == r48);
    uint32_t r54_batt = dada_gpu_next_level_w54(1, 1, false, 0u, true, true, 1u, 450, 3u, 400u, 100u, 3u, 14u, 9u, 9u, 15u, &dn_w54);
    assert(r54_batt == r48);
    /* Panel dark ALWAYS drops to gpu_low (3) */
    assert(dada_gpu_next_level_w54(1, 2, true, 0u, true, true, 0u, 400, 14u, 1000u, 1000u, 3u, 14u, 9u, 9u, 15u, &dn) == 3u);
    /* Cold-start heavy burst (unsustained) ramps +4 OPP/tick at gpu_ema>=250 instead of waiting for 650 */
    assert(dada_gpu_next_level_w54(1, 1, false, 0u, true, false, 0u, 450, 9u, 700u, 260u, 3u, 14u, 9u, 9u, 15u, &dn) == 13u);

    /* DDR peak 0x3fff snaps on sustained GPU burst even when gpu_ema == 0 */
    assert(dada_ddr_target_ib_w54(1, false, false, 0u, false, true, true, 14u, 400u, 0u,
                                  0u, 1000000u, 0u, 0u, 0u, 1000000u, 0u, 0u,
                                  0x3fffu, 0x2000u, 0x600u, 0x200u) == 0x3fffu);
    /* Panel dark DDR strictly returns ddr_dark_ib */
    assert(dada_ddr_target_ib_w54(1, true, false, 0u, true, true, true, 14u, 1000u, 1000u,
                                  0u, 3000000u, 1000u, 3000000u, 0u, 4000000u, 1000u, 4000000u,
                                  0x3fffu, 0x2000u, 0x600u, 0x200u) == 0x200u);

    /* 5. 50,000-iteration fuzz invariant check */
    struct dada_gpu_bridge_w54 fgb = {{0}};
    for (uint32_t i = 0; i < 50000u; i++) {{
        uint32_t r = xorshift32();
        bool dark = (r & 1u) != 0u;
        bool burst = (r & 2u) != 0u;
        int eff = (int)((r >> 2) % 3u);
        int prof = (int)((r >> 4) % 3u);
        uint32_t gbusy = (r >> 6) % 1001u;
        uint32_t gema = (r >> 16) % 1001u;
        uint32_t win = 10u + ((r >> 26) * 4u);
        bool sust = dada_gpu_bridge_update_w54(&fgb, eff, dark, win, burst, gbusy);
        if (dark || eff <= 0) {{
            assert(!sust && fgb.sustained == 0u);
        }}
        uint32_t gcap = 3u + (r % 12u);
        uint32_t gcur = 3u + ((r >> 3) % (gcap - 2u));
        uint32_t blvl = (r >> 8) % 4u;
        int32_t gtemp = 300 + (int32_t)((r >> 10) % 600u);
        uint32_t fdn = 0u;
        uint32_t want = dada_gpu_next_level_w54(eff, prof, dark, 0u, burst, sust, blvl, gtemp,
                                                gcur, gbusy, gema, 3u, gcap, 9u, 9u, 15u, &fdn);
        assert(want <= gcap);
        if (dark) assert(want == 3u);
        uint32_t ib = dada_ddr_target_ib_w54(eff, dark, false, 0u, false, burst, sust,
                                             want, gbusy, gema, 0u, 1000000u, 0u, 0u,
                                             0u, 1000000u, 0u, 0u, 0x3fffu, 0x2000u, 0x600u, 0x200u);
        assert(ib <= 0x3fffu);
        if (dark) assert(ib == 0x200u);
    }}

    printf("W54_GPU_IOCOHER_DVFS_ALL_OK (50000 fuzz iters)\\n");
    return 0;
}}
"""
    compilers = find_compilers()
    with tempfile.TemporaryDirectory() as td:
        c_path = Path(td) / "test_w54.c"
        c_path.write_text(harness, encoding="utf-8", newline="\n")
        for label, cc in compilers:
            out_bin = Path(td) / f"test_w54_{label}"
            cmd = [
                cc, "-std=c11", "-O2", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(c_path), "-o", str(out_bin),
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([str(out_bin)], capture_output=True, text=True, check=True)
            assert "W54_GPU_IOCOHER_DVFS_ALL_OK" in res.stdout, res.stdout
            print(f"[PASS] Gate 2 ({label} ASan+UBSan): {res.stdout.strip()}")


def main() -> int:
    gpu_blk, rw_blk, cpu_blk = gate1_static_and_contracts()
    gate2_dual_compiler_verify(gpu_blk, rw_blk, cpu_blk)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
