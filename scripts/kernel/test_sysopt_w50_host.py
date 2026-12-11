#!/usr/bin/env python3
"""Host ASan+UBSan (Clang + GCC) unit & fuzz tests for Wave 50:
  - ARM64 FEAT_SSBS2 enablement (BCM2837.h HAS_ARM_FEAT_SSBS2, proc_reg.h SCTLR_DSSBS_DEFAULT,
    start.s ID_AA64PFR1_EL1 runtime SSBS=1 on cold boot & PSCI wake, cswitch.s runtime gARM_FEAT_SSBS
    guard using architectural S3_3_C4_C2_6, pcb.c savestate->ssbs=1).
  - ARMv8 Crypto extensions enablement (__ARM_V8_CRYPTO_EXTENSIONS__ -> FEAT_AES/PMULL/SHA1/SHA256).
  - ARMv8.3+ FEAT_CCIDX 64-bit CCSIDR_EL1 cache geometry decoder (L1I/L1D/L2, c_bulksize_op,
    vm_cache_geometry_colors) + 100k fuzz invariants.
  - Gaming mode (mode==2) immediate pri=31..79 Perf->Prime idle-hint override without regressing
    mode==1 bright idle, background/housekeeping pinning, or panel_dark=true.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]
PATCH = REPO / "patches/xnu-12377/arm64-ssbs-ccidx-w50.patch"
BCM_H = REPO / "patches/xnu-12377/added/pexpert/pexpert/arm64/BCM2837.h"
IDLE_C = REPO / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"


def between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i)
    nl = text.find("\n", j)
    return text[i : (nl if nl != -1 else len(text))]


def extract_patch_c_block(patch_text: str, start: str, end: str) -> str:
    lines = []
    inside = False
    for raw in patch_text.splitlines():
        body = raw[1:] if raw.startswith(("+", " ")) else raw
        if start in body:
            inside = True
        if inside:
            if raw.startswith("-"):
                continue
            lines.append(body)
        if inside and end in body:
            break
    assert lines, f"Could not extract {start}..{end} from patch"
    return "\n".join(lines)


def check_static_invariants() -> None:
    pt = PATCH.read_text(encoding="utf-8")
    assert "\r" not in pt, "Patch must use pure LF line endings"

    # 1. BCM2837.h feature defines
    bcm = BCM_H.read_text(encoding="utf-8")
    assert "#define HAS_ARM_FEAT_SSBS2           1" in bcm
    assert "#define __ARM_V8_CRYPTO_EXTENSIONS__ 1" in bcm

    # 2. proc_reg.h DSSBS enabled without touching SCTLR_EIS_DEFAULT
    assert "+#if __ARM_ARCH_8_5__ || HAS_ARM_FEAT_SSBS2" in pt
    assert "+#define SCTLR_DSSBS_DEFAULT       SCTLR_DSSBS" in pt
    assert "+#define ID_AA64MMFR2_EL1_CCIDX_OFFSET   20" in pt
    assert "+#define ID_AA64MMFR2_EL1_CCIDX_MASK     (0xfull << ID_AA64MMFR2_EL1_CCIDX_OFFSET)" in pt

    # 3. start.s dynamic ID_AA64PFR1_EL1 SSBS>=2 check + S3_3_C4_C2_6
    assert "mrs\t\tx0, ID_AA64PFR1_EL1" in pt
    assert "ubfx\tx0, x0, #ID_AA64PFR1_EL1_SSBS_OFFSET, #4" in pt
    assert "msr\t\tS3_3_C4_C2_6, x0" in pt

    # 4. cswitch.s runtime gARM_FEAT_SSBS guard + S3_3_C4_C2_6 for BCM2837
    assert "+#if APPLEVIRTUALPLATFORM || defined(ARM64_BOARD_CONFIG_BCM2837)" in pt
    assert "+\tmrs\t\tx$1, S3_3_C4_C2_6" in pt
    assert "+\tmsr\t\tS3_3_C4_C2_6, x$1" in pt

    # 5. pcb.c fresh kernel thread stack initializes savestate->ssbs = 1
    assert "+\tsavestate->ssbs = 1;" in pt

    # 6. machine_cpuid.c + cpuid.c 64-bit CCSIDR_EL1 + FEAT_CCIDX
    assert "+machine_read_ccsidr64(void)" in pt
    assert "hakios_decode_ccsidr_w50(" in pt
    assert "ID_AA64MMFR2_EL1_CCIDX_MASK" in pt

    # 7. hakios_cpu_idle.c mode==2 pri>=31 override
    idle = IDLE_C.read_text(encoding="utf-8")
    assert "(compute_burst || mode == 2)" in idle
    # Wave-5 frozen signature preserved
    assert "(mode == 2) ? (pri >= 37) : (pri >= 46)" in idle


def run_host_harness() -> None:
    pt = PATCH.read_text(encoding="utf-8")
    ccidx_c = extract_patch_c_block(pt, "/* W50_CCIDX_PURE_START */", "/* W50_CCIDX_PURE_END */")

    idle = IDLE_C.read_text(encoding="utf-8")
    idle_base = between(idle, "/* ---- Pure Oryon Prime-aware idle CPU selection", "/* ---- End pure Oryon Prime-aware idle CPU selection")
    idle_v54 = between(idle, "/* V54_PRIME_STICKY_PURE_START */", "/* V54_PRIME_STICKY_PURE_END */")
    idle_w46 = between(idle, "/* W46_COMPUTE_UPMIGRATE_PURE_START */", "/* W46_COMPUTE_UPMIGRATE_PURE_END */")

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

{ccidx_c}

{idle_base}
{idle_v54}
{idle_w46}

static uint64_t encode_ccsidr_legacy(uint32_t line_exp, uint32_t assoc, uint32_t numsets, uint32_t ctype) {{
    return ((uint64_t)(line_exp & 7u)) |
           (((uint64_t)((assoc - 1u) & 0x3ffu)) << 3) |
           (((uint64_t)((numsets - 1u) & 0x7fffu)) << 13) |
           (((uint64_t)(ctype & 0xfu)) << 28);
}}

static uint64_t encode_ccsidr_ccidx(uint32_t line_exp, uint32_t assoc, uint32_t numsets) {{
    return ((uint64_t)(line_exp & 7u)) |
           (((uint64_t)((assoc - 1u) & 0x1fffffu)) << 3) |
           (((uint64_t)((numsets - 1u) & 0xffffffu)) << 32);
}}

int main(void) {{
    uint32_t lsz = 0, asc = 0, sets = 0, ct = 0, sz = 0;

    /* 1. Legacy 32-bit ARMv8.0 decoding (exact stock XNU parity) */
    uint64_t leg_l1 = encode_ccsidr_legacy(2u, 4u, 256u, 0x4u); /* 64B, 4-way, 256 sets = 64 KiB WB */
    sz = hakios_decode_ccsidr_w50(leg_l1, false, &lsz, &asc, &sets, &ct);
    assert(lsz == 64u && asc == 4u && sets == 256u && ct == 0x4u && sz == 65536u);

    uint64_t leg_l2 = encode_ccsidr_legacy(2u, 16u, 1024u, 0x4u); /* 64B, 16-way, 1024 sets = 1 MiB */
    sz = hakios_decode_ccsidr_w50(leg_l2, false, &lsz, &asc, &sets, &ct);
    assert(lsz == 64u && asc == 16u && sets == 1024u && ct == 0x4u && sz == 1048576u);

    /* 2. SM8750 Oryon 64-bit FEAT_CCIDX decoding (proves fix for 256B / 768B bug) */
    uint64_t oryon_perf_l1d = encode_ccsidr_ccidx(2u, 4u, 256u);    /* 64 KiB */
    /* Legacy 32-bit wrongly decoded this as 256 B! */
    assert(hakios_decode_ccsidr_w50((uint32_t)oryon_perf_l1d, false, NULL, NULL, NULL, NULL) == 256u);
    sz = hakios_decode_ccsidr_w50(oryon_perf_l1d, true, &lsz, &asc, &sets, &ct);
    assert(lsz == 64u && asc == 4u && sets == 256u && ct == 0x4u && sz == 65536u);

    uint64_t oryon_prime_l1d = encode_ccsidr_ccidx(2u, 6u, 256u);   /* 96 KiB */
    sz = hakios_decode_ccsidr_w50(oryon_prime_l1d, true, &lsz, &asc, &sets, &ct);
    assert(lsz == 64u && asc == 6u && sets == 256u && sz == 98304u);

    uint64_t oryon_l1i = encode_ccsidr_ccidx(2u, 6u, 512u);         /* 192 KiB */
    sz = hakios_decode_ccsidr_w50(oryon_l1i, true, &lsz, &asc, &sets, &ct);
    assert(lsz == 64u && asc == 6u && sets == 512u && sz == 196608u);

    uint64_t oryon_l2 = encode_ccsidr_ccidx(2u, 12u, 16384u);       /* 12 MiB */
    /* Legacy 32-bit wrongly decoded this as 768 B! */
    assert(hakios_decode_ccsidr_w50((uint32_t)oryon_l2, false, NULL, NULL, NULL, NULL) == 768u);
    sz = hakios_decode_ccsidr_w50(oryon_l2, true, &lsz, &asc, &sets, &ct);
    assert(lsz == 64u && asc == 12u && sets == 16384u && ct == 0x4u && sz == 12582912u);
    /* vm_cache_geometry_colors with 16 KiB PAGE_SIZE = (16384 * 64) / 16384 = 64 */
    assert(((uint64_t)sets * (uint64_t)lsz) / 16384ull == 64ull);

    /* 3. Extreme overflow clamping under FEAT_CCIDX (zero 32-bit wraparound) */
    uint64_t huge = encode_ccsidr_ccidx(7u, 0x200000u, 0x1000000u);
    sz = hakios_decode_ccsidr_w50(huge, true, &lsz, &asc, &sets, &ct);
    assert(lsz == 2048u && asc == 0x200000u && sets == 0x1000000u && sz == 0xffffffffu);

    /* 4. 100k randomized fuzz over CCIDX=0/1 */
    uint64_t rng = 0x50cafe123456789bull;
    for (int i = 0; i < 100000; i++) {{
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        bool cc = (rng & 1ull) != 0ull;
        uint32_t s = hakios_decode_ccsidr_w50(rng, cc, &lsz, &asc, &sets, &ct);
        assert(lsz >= 16u && lsz <= 2048u && (lsz & (lsz - 1u)) == 0u);
        assert(asc >= 1u && sets >= 1u && s >= lsz);
        if (cc) {{
            assert(ct == 0x4u);
        }}
    }}

    /* 5. Wave-50 Gaming mode (mode==2) immediate pri=31..79 Perf->Prime override */
    const uint64_t pmask = (1ULL << 5) | (1ULL << 6);
    const uint64_t all_idle = 0x7fULL;
    const uint64_t only_perf = 0x1fULL;

    /* mode=2, bright, compute_burst=false: pri=31 & 37 & 46 immediately override idle Perf -> Prime */
    assert(hakios_should_override_idle_hint_w46(0, all_idle, pmask, 31, 2, false, false, false));
    assert(hakios_should_override_idle_hint_w46(3, all_idle, pmask, 37, 2, false, false, false));
    assert(hakios_should_override_idle_hint_w46(4, all_idle, pmask, 79, 2, false, false, false));
    /* Already on Prime or no idle Prime -> never bounce */
    assert(!hakios_should_override_idle_hint_w46(5, all_idle, pmask, 31, 2, false, false, false));
    assert(!hakios_should_override_idle_hint_w46(0, only_perf, pmask, 31, 2, false, false, false));
    /* Background (pri<=20) and kernel housekeeping (80..96) still blocked from Prime in mode=2 */
    assert(!hakios_should_override_idle_hint_w46(0, all_idle, pmask, 20, 2, false, false, false));
    assert(!hakios_should_override_idle_hint_w46(0, all_idle, pmask, 85, 2, false, false, false));
    /* Dark screen still blocks Perf->Prime even in mode=2 */
    assert(!hakios_should_override_idle_hint_w46(0, all_idle, pmask, 31, 2, true, false, false));
    assert(!hakios_should_override_idle_hint_w46(0, all_idle, pmask, 46, 2, true, true, true));
    /* Balanced mode (mode=1) quiet bright idle (compute_burst=false): pri=31 stays on Perf! */
    assert(!hakios_should_override_idle_hint_w46(0, all_idle, pmask, 31, 1, false, false, false));
    assert(hakios_should_override_idle_hint_w46(0, all_idle, pmask, 31, 1, false, false, true));

    printf("TEST_SYSOPT_W50_HOST_PASS\\n");
    return 0;
}}
"""

    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert compilers, "Need clang or gcc for host tests"
    with tempfile.TemporaryDirectory(prefix="test_sysopt_w50_") as td:
        src = Path(td) / "harness.c"
        src.write_text(harness, encoding="utf-8")
        for cc in compilers:
            out = Path(td) / f"harness_{cc}"
            cmd = [
                cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(src), "-o", str(out),
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([str(out)], check=True, capture_output=True, text=True)
            assert "TEST_SYSOPT_W50_HOST_PASS" in res.stdout
            print(f"  [{cc} ASan+UBSan] PASS")


def main() -> int:
    check_static_invariants()
    run_host_harness()
    print("ALL_W50_HOST_CHECKS_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
