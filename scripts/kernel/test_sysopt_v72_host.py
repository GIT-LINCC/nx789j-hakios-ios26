#!/usr/bin/env python3
"""Host ASan+UBSan (Clang + GCC) unit & 100k fuzz tests for v72:
  - Frequency-scaled compute_burst guard (dada_compute_burst_update_v72):
      * Eliminates false cbst=1/1 arming during light Bilibili 1080p video playback when
        Perf sits at 384..1152 MHz or Prime sits at 1017.6 MHz with 65-95% unscaled raw busy.
      * Preserves full Geekbench 5 1T (4.32 GHz Prime) & MT (3.07/3.53 GHz Perf + Prime)
        compute_burst arming in 40-60 ms and 1300 ms sustained inter-test bridging.
  - Frequency-scaled tick-1 turbo snap guard (dada_cpu_target_khz_v72):
      * Stops light-load 1017.6 MHz Prime / 384 MHz Perf blips during tail from snapping
        to 4.32 / 3.53 GHz, while preserving profile==2 and real compute_burst tick-1 snap.
  - Frequency-scaled bright CL5 inhibit guard (dada_bright_cl5_inhibit_update_v72):
      * Allows Cluster-1 (Prime) CL5 power collapse during light Bilibili video playback,
        while preserving bright CL5 inhibit under real >=1.36 GHz Perf or >=1.40 GHz Prime load.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPU_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def check_static_invariants() -> None:
    src = CPU_C.read_text(encoding="utf-8")
    for sym in (
        "dada_compute_burst_update_v72",
        "dada_cpu_target_khz_v72",
        "dada_bright_cl5_inhibit_update_v72",
    ):
        assert sym in src, f"Missing {sym} in hakios_dada_cpu.c"
    assert "compute_burst = dada_compute_burst_update_v72(" in src
    assert "uint64_t want_khz = dada_cpu_target_khz_v72(" in src
    assert "bool inh = dada_bright_cl5_inhibit_update_v72(" in src


def run_host_harness() -> None:
    cpu_src = CPU_C.read_text(encoding="utf-8")
    blocks = [
        ("/* ---- Pure CPU profile & ceiling calculation", "/* ---- End pure CPU profile calculation"),
        ("/* ---- Pure Wave-4 anti-hitch DVFS target & hysteresis helpers", "/* ---- End pure Wave-4 anti-hitch DVFS helpers"),
        ("/* ---- Pure v28 bright-screen efficiency DVFS helpers", "/* ---- End pure v28 bright-screen efficiency DVFS helpers"),
        ("/* ---- Pure v54 bright-screen GPU slumber, battery thermal & light-load C4 helpers", "/* ---- End pure v54 bright-screen thermal, GPU slumber & light-load C4 helpers"),
        ("/* ---- Pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers", "/* ---- End pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers"),
        ("/* ---- Pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping", "/* ---- End pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping"),
        ("/* ---- Pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure", "/* ---- End pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure"),
        ("/* ---- Pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers", "/* ---- End pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers"),
        ("/* ---- Pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers", "/* ---- End pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers"),
        ("/* ---- Pure v58-w46 WALT compute-burst, deadlock-free DVFS & thermal headroom helpers", "/* ---- End pure v58-w46 WALT compute-burst, deadlock-free DVFS & thermal headroom helpers"),
        ("/* ---- Pure v58-w47 thermal-guarded 1T 4.32 GHz Prime turbo & stock-aligned DDR/LLCC peak IB", "/* ---- End pure v58-w47 thermal-guarded 1T 4.32 GHz Prime turbo & stock-aligned DDR/LLCC peak IB"),
        ("/* ---- Pure v58-w51 sustained compute-burst bridge, fan-aware 4.32 GHz turbo & tick-1 Prime snap", "/* ---- End pure v58-w51 sustained compute-burst bridge, fan-aware 4.32 GHz turbo & tick-1 Prime snap"),
        ("/* ---- Pure v58-w52 smooth per-domain thermal step-down, 3-tier 4.32->4.20->4.09 GHz turbo, calibrated tpress & 160 ms bridge", "/* ---- End pure v58-w52 smooth per-domain thermal step-down, 3-tier turbo, calibrated tpress & 160 ms bridge"),
        ("/* ---- Pure v72 frequency-scaled compute-burst & light-load bright CL5 guard", "/* ---- End pure v72 frequency-scaled compute-burst & light-load bright CL5 guard"),
    ]
    extracted = "\n".join(between(cpu_src, s, e) for s, e in blocks)

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define WINDOW_MS 20u
#define NSEC_PER_MSEC 1000000ull

{extracted}

int main(void) {{
    /* 1. Bilibili 1080p light video playback: 60 seconds (3000 ticks) of 384..1152 MHz Perf
     *    with 65-95% unscaled raw busy + 1017.6 MHz Prime with 40-85% unscaled raw busy
     *    MUST NEVER arm compute_burst (cbst=0/0)! */
    struct dada_compute_burst_w51 cb = {{{{0}}, 0u, 0u}};
    for (int i = 0; i < 3000; i++) {{
        uint32_t p0_khz = (i % 3 == 0) ? 384000u : ((i % 3 == 1) ? 768000u : 1152000u);
        uint32_t p0_busy = 650u + (uint32_t)((i * 37) % 300); /* 65-95% unscaled raw busy */
        uint32_t p0_dem = (p0_khz / 1000u) * p0_busy; /* <= 1.09 GHz (<1.20 GHz) */
        uint32_t p1_khz = 1017600u;
        uint32_t p1_busy = 400u + (uint32_t)((i * 53) % 450); /* 40-85% unscaled raw busy */
        uint32_t p1_dem = (p1_khz / 1000u) * p1_busy; /* <= 865 MHz (<1.35 GHz) */
        bool armed = dada_compute_burst_update_v72(&cb, 1, false, 20u,
            p0_busy, p0_khz, p0_dem, p1_busy, p1_khz, p1_dem);
        assert(!armed && cb.base.active == 0u && cb.sustained == 0u);
    }}

    /* 2. Geekbench 5 1T workload: Prime ramps to 1.40 GHz @ 95% pegged -> arms fast in 40 ms! */
    for (int i = 0; i < 10; i++) {{
        bool armed = dada_compute_burst_update_v72(&cb, 1, false, 20u,
            120u, 768000u, 100000u, 950u, 1401600u, 1330000u);
        assert(armed == (i >= 1));
    }}
    assert(cb.base.active == 1u && cb.sustained == 1u);
    /* Survives full 1000 ms (50 ticks) inter-test gap! */
    for (int i = 0; i < 50; i++) {{
        assert(dada_compute_burst_update_v72(&cb, 1, false, 20u,
            80u, 768000u, 60000u, 50u, 1017600u, 50000u) == true);
    }}
    /* Clears cleanly when dark */
    assert(dada_compute_burst_update_v72(&cb, 1, true, 20u,
        950u, 3072000u, 2900000u, 950u, 4089600u, 3800000u) == false);

    /* 3. Geekbench 5 MT workload: Perf at 1.56 GHz @ 92% -> arms in 40 ms & sustained in 160 ms */
    for (int i = 0; i < 9; i++) {{
        bool armed = dada_compute_burst_update_v72(&cb, 1, false, 20u,
            920u, 1555200u, 1430000u, 900u, 1958400u, 1760000u);
        assert(armed == (i >= 1));
    }}
    assert(cb.base.active == 1u && cb.sustained == 1u);

    /* 4. Tick-1 snap guard (dada_cpu_target_khz_v72):
     *    - Light blip during tail (Prime 1.02 GHz, busy=650, dem=500 MHz): MUST NOT snap to 4.32 GHz!
     *    - Genuine GB5 1T (Prime 2.25 GHz busy=650 OR Prime 1.02 GHz busy=920): snaps to >=4.32 GHz!
     *    - Profile==2 (Gaming) preserves full w52 tick-1 snap! */
    uint64_t light_p1 = dada_cpu_target_khz_v72(1, 1, 1u, 1017600u, 650u, 300u, 500000u, 650u,
        false, 0u, 360, 0, true);
    assert(light_p1 < 4000000ull);
    uint64_t real_p1_opp = dada_cpu_target_khz_v72(1, 1, 1u, 2246400u, 650u, 600u, 1400000u, 650u,
        false, 0u, 360, 0, true);
    assert(real_p1_opp >= 4320000ull);
    uint64_t real_p1_peg = dada_cpu_target_khz_v72(1, 1, 1u, 1017600u, 920u, 400u, 900000u, 920u,
        false, 0u, 360, 0, true);
    assert(real_p1_peg >= 4320000ull);
    uint64_t light_p0 = dada_cpu_target_khz_v72(1, 1, 0u, 384000u, 780u, 400u, 300000u, 1800u,
        false, 0u, 360, 0, true);
    assert(light_p0 < 3000000ull);
    uint64_t real_p0 = dada_cpu_target_khz_v72(1, 1, 0u, 1555200u, 780u, 700u, 1250000u, 3200u,
        false, 0u, 360, 0, true);
    assert(real_p0 >= 3532800ull);
    assert(dada_cpu_target_khz_v72(1, 2, 1u, 1017600u, 600u, 200u, 500000u, 600u,
        false, 0u, 360, 100, false) >= 4320000ull);

    /* 5. Bright CL5 inhibit guard (dada_bright_cl5_inhibit_update_v72):
     *    - Light Bilibili video playback (Perf 768 MHz ema=620 dem=480 MHz, Prime 1.02 GHz ema=300 sum=480 dem=280 MHz):
     *      MUST keep cl5_inh=0 so Prime cluster power-collapses into CL5!
     *    - Real load (Perf 1.56 GHz ema=600 OR Prime 1.40 GHz ema=300): inhibits CL5 cleanly! */
    struct dada_bright_cl5_inhibit_w24 cl5 = {{0u, 0u}};
    for (int i = 0; i < 100; i++) {{
        assert(dada_bright_cl5_inhibit_update_v72(&cl5, true, false, 20u,
            300u, 480u, 1017600u, 280000u, 620u, 768000u, 480000u) == false);
    }}
    assert(dada_bright_cl5_inhibit_update_v72(&cl5, true, false, 20u,
        300u, 480u, 1401600u, 420000u, 200u, 768000u, 150000u) == true);
    assert(dada_bright_cl5_inhibit_update_v72(&cl5, true, true, 20u,
        900u, 1800u, 4089600u, 3600000u, 900u, 3072000u, 2800000u) == false);
    assert(dada_bright_cl5_inhibit_update_v72(&cl5, true, false, 20u,
        50u, 50u, 1017600u, 50000u, 600u, 1363200u, 820000u) == true);

    /* 6. 100k fuzz invariants (zero UB, strict dark-screen off, bounds, light-load safety) */
    uint64_t rng = 0x72b111b111cafe99ull;
    struct dada_compute_burst_w51 fcb = {{{{0}}, 0u, 0u}};
    struct dada_bright_cl5_inhibit_w24 fcl5 = {{0u, 0u}};
    for (int it = 0; it < 100000; it++) {{
        rng = rng * 6364136223846793005ull + 1442695040888963407ull;
        bool dark = (rng & 1u) != 0u;
        int prof = (int)((rng >> 1) % 3u);
        uint32_t win = 10u + (uint32_t)((rng >> 3) % 100u);
        uint32_t p0_b = (uint32_t)((rng >> 10) % 1001u);
        uint32_t p1_b = (uint32_t)((rng >> 20) % 1001u);
        uint32_t p0_k = 384000u + (uint32_t)((rng >> 30) % 3200000u);
        uint32_t p1_k = 1017600u + (uint32_t)((rng >> 40) % 3350000u);
        uint32_t p0_d = (uint32_t)(((uint64_t)p0_k * p0_b) / 1000ull);
        uint32_t p1_d = (uint32_t)(((uint64_t)p1_k * p1_b) / 1000ull);
        bool c = dada_compute_burst_update_v72(&fcb, 1, dark, win, p0_b, p0_k, p0_d, p1_b, p1_k, p1_d);
        bool inh = dada_bright_cl5_inhibit_update_v72(&fcl5, true, dark, win,
            p1_b, p1_b * 2u, p1_k, p1_d, p0_b, p0_k, p0_d);
        if (dark) {{
            assert(!c && !inh);
        }}
        uint64_t wk = dada_cpu_target_khz_v72(1, prof, (uint32_t)(it & 1),
            (it & 1) ? p1_k : p0_k, (it & 1) ? p1_b : p0_b,
            (it & 1) ? p1_b : p0_b, (it & 1) ? p1_d : p0_d,
            p0_b * 3u, dark, 0u, 360, 0, c);
        assert(wk <= 10000000ull);
    }}
    puts("test_sysopt_v72_host: PASS (all v72 unit + 100k fuzz assertions)");
    return 0;
}}
"""
    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert compilers, "Need clang or gcc for host unit test"
    with tempfile.TemporaryDirectory() as td:
        src_path = Path(td) / "test_v72.c"
        src_path.write_text(harness, encoding="utf-8")
        for cc in compilers:
            exe = Path(td) / f"test_v72_{cc}"
            cmd = [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                   "-fsanitize=address,undefined", str(src_path), "-o", str(exe)]
            subprocess.run(cmd, check=True)
            subprocess.run([str(exe)], check=True)


def main() -> int:
    check_static_invariants()
    run_host_harness()
    return 0


if __name__ == "__main__":
    sys.exit(main())
