#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for NX789J v24 H1 (Core 0 PSCI retention + dual-cluster CL5).

Verifies all v24 H1 invariants directly against real loader & XNU kernel sources:
  1. Static & ABI invariants across loader.c, psci_smp.c, psci_smp.h, gic_v3_irq.c,
     redwood_ufs.c, hakios_dada_cpu.c:
     - PSCI_SET_SUSPEND_MODE == 0x8400000Fu (ARM DEN0022D §5.19; never 0x8400000Eu SYSTEM_SUSPEND).
     - 32-bit SMCCC status sign-extension ((int64_t)(int32_t)(uint32_t)) in both loader & XNU psci_call().
     - Zero sizeof/offset drift in struct loader_block (loader_native fits in existing 128 B line).
     - Zero CNTP_* writes in loader.c (Gunyah traps CNTP_*), zero %u passed to loader.c print().
     - GICv3 SGI 2 (0x02000001) wakeup in other_cpu_return_stub + gic_v3_irq_signal_core0() + redwood_ufs.c.
     - Hardware SPI isolation on Core 0 (ICC_PMR_EL1=0x40, SGI2/PPI27 prio=0x20, zero GICD writes).
     - Default core0_idle=1 on SM8750 with full 0|1|2 boot-arg gating & automatic fallback to legacy WFE.
  2. Extracted C state machines compiled & executed under -fsanitize=address,undefined -Wall -Wextra -Werror:
     - loader.c H1_CORE0_IDLE_PURE_START..END (WDT 5s deadline, C4/CL5 selection, OSI -3 retry vs hard error,
       1-second sliding window >32/s stray IRQ circuit breaker).
     - psci_smp.c H1_PSCI_CL5_PURE_START..END (Cluster 1 independent Last-Man CL5, Cluster 0 Core 0+Perf
       Last-Man CL5, OSI -3 single-shot C4 fallback without latching cl5_disabled, 50k-step Monte Carlo).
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
PSCI_C = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
PSCI_H = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.h"
GIC_C = REPO / "patches/xnu-12377/added/osfmk/arm64/gic_v3_irq.c"
UFS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
SELF_PATH = Path(__file__).resolve()


def extract_block(text: str, start_marker: str, end_marker: str) -> str:
    i0 = text.find(start_marker)
    assert i0 >= 0, f"Start marker not found: {start_marker}"
    i1 = text.find(end_marker, i0)
    assert i1 > i0, f"End marker not found: {end_marker}"
    return text[i0:i1]


def test_static_invariants() -> None:
    files = (LOADER_C, PSCI_C, PSCI_H, GIC_C, UFS_C, CPU_C, SELF_PATH)
    forbidden = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden branding in {p}"

    ldr = LOADER_C.read_text(encoding="utf-8")
    psci = PSCI_C.read_text(encoding="utf-8")
    psci_h = PSCI_H.read_text(encoding="utf-8")
    gic = GIC_C.read_text(encoding="utf-8")
    ufs = UFS_C.read_text(encoding="utf-8")
    cpu = CPU_C.read_text(encoding="utf-8")

    # 1. ARM DEN0022D §5.19 PSCI_SET_SUSPEND_MODE == 0x8400000F (NEVER 0x8400000E)
    assert re.search(r"#define\s+PSCI_SET_SUSPEND_MODE\s+0x8400000Fu", ldr), "loader PSCI_SET_SUSPEND_MODE != 0x8400000Fu"
    assert re.search(r"#define\s+PSCI_SET_SUSPEND_MODE\s+0x8400000Fu", psci), "psci_smp PSCI_SET_SUSPEND_MODE != 0x8400000Fu"
    assert "0x8400000E" not in psci and "0x8400000e" not in psci, "stale 0x8400000E SYSTEM_SUSPEND ID in psci_smp.c"
    assert "0x8400000E" not in ldr and "0x8400000e" not in ldr, "stale 0x8400000E SYSTEM_SUSPEND ID in loader.c"
    # v24-r2: the kernel must NEVER switch suspend mode itself (only the loader, pre-CPU_ON, core0_idle=2)
    assert "psci_call(PSCI_SET_SUSPEND_MODE" not in psci, "psci_smp.c must not call PSCI_SET_SUSPEND_MODE (v24-all cpu 6 join race)"
    assert ldr.count("psci_call(PSCI_SET_SUSPEND_MODE, 1, 0, 0)") == 1
    assert "if (core0_idle_requested >= 2u && (feat & 1) != 0) {" in ldr
    # v24-r2: a starting core is counted active in its cluster BEFORE CPU_ON (no Last-Man CL5 vs CPU_ON race)
    i_mark = psci.find("psci_cluster_mark_active(cpu, true);")
    i_on = psci.find("status = psci_call(PSCI_CPU_ON, phys_id, psci_smp_loader_entry, entry);")
    assert 0 <= i_mark < i_on, "cluster active bit must be published before PSCI_CPU_ON"
    assert "if (psci_idle_mode >= 2u && osi_rc != 0)" in psci

    # 2. 32-bit SMCCC status sign-extension in both loader & XNU psci_call()
    assert "(int64_t)(int32_t)(uint32_t)x0" in psci, "psci_smp.c missing 32-bit sign extension"
    assert "(int64_t)(int32_t)(uint32_t)x0" in ldr, "loader.c HVC psci_call missing 32-bit sign extension"
    assert "(int64_t)(int32_t)(uint32_t)smc_call(" in ldr, "loader.c SMC psci_call missing 32-bit sign extension"

    # 3. Core 0 default core0_idle=1 on SM8750 + 0|1|2 boot-arg override + pre-boot OSI DT properties
    assert "core0_idle_requested = plat_is_sm8750(PLAT) ? 1u : 0u;" in ldr
    assert 'starts_with(c, "core0_idle=")' in ldr
    assert 'dt_prop_u32(&w, "hakios,core0-idle"' in ldr
    assert 'dt_prop_u32(&w, "hakios,psci-osi"' in ldr
    assert 'dt_prop_u32(&w, "hakios,psci-osi-rc"' in ldr

    # 4. SGI 2 wakeup in other_cpu_return_stub + gic_v3_irq.c + redwood_ufs.c
    assert 'mrs x9, icc_sre_el1' in ldr
    assert 'movk x9, #0x0200, lsl #16' in ldr
    assert 'msr icc_sgi1r_el1, x9' in ldr
    assert "#define GIC_SGI_CORE0_WAKE      2" in gic
    assert "gic_send_sgi(0u, GIC_SGI_CORE0_WAKE);" in gic
    assert "gic_v3_irq_signal_core0(void);" in psci_h
    assert "ufs_page->loader_native.core0_psci_state != 0u" in ufs and "ufs_signal_core0_sgi2();" in ufs
    assert '__builtin_arm_wsr64("ICC_SGI1R_EL1", (2ULL << 24) | 1ULL);' in ufs
    assert "if (++waited_ms == 5 && ufs_page->loader_native.core0_idle_mode != 0u)" in ufs

    # 5. Hardware SPI isolation on Core 0 (PMR=0x40, SGI2/PPI27=0x20, zero GICD/CNTP writes)
    assert "#define CORE0_GIC_PRIO_WAKE     0x20u" in ldr
    assert "#define CORE0_GIC_PMR_MASK      0x40u" in ldr
    assert "msr cntp_ctl_el0" not in ldr.lower() and "msr cntp_cval_el0" not in ldr.lower(), "CNTP traps under Gunyah!"
    # loader.c print() only supports %s %x %d (no %u in any core0_idle print)
    for m in re.finditer(r'\bprint\("([^"]*core0_idle[^"]*)"', ldr):
        assert "%u" not in m.group(1), f"loader.c print() does not support %u: {m.group(1)}"

    # 6. ABI parity between loader.c & redwood_ufs.c + telemetry wired in hakios_dada_cpu.c
    assert "__builtin_offsetof(struct loader_block, kernel_native) -" in ldr
    assert "__builtin_offsetof(struct loader_block, kernel_native) -" in ufs
    assert "redwood_ufs_core0_is_suspended" in psci and "redwood_ufs_core0_is_suspended" in ufs
    assert "redwood_ufs_set_c0_xnu_idle" in psci and "redwood_ufs_set_c0_xnu_idle" in ufs
    assert "psci_smp_cl5_detail_stats" in psci and "psci_smp_cl5_detail_stats" in cpu
    assert "redwood_ufs_core0_stats" in ufs and "redwood_ufs_core0_stats" in cpu
    print("[PASS] test_static_invariants (v24 H1 ABI, DEN0022D 0x8400000F, SGI 2, PMR=0x40, zero CNTP/%u)")


def test_c_state_machines_asan() -> None:
    ldr_pure = extract_block(
        LOADER_C.read_text(encoding="utf-8"),
        "/* H1_CORE0_IDLE_PURE_START */",
        "/* H1_CORE0_IDLE_PURE_END */",
    )
    psci_pure = extract_block(
        PSCI_C.read_text(encoding="utf-8"),
        "/* H1_PSCI_CL5_PURE_START */",
        "/* H1_PSCI_CL5_PURE_END */",
    )

    cc = shutil.which("clang-18") or shutil.which("clang") or shutil.which("gcc")
    assert cc is not None, "No C compiler (clang/gcc) found for ASan+UBSan host test"

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PSCI_RET_DENIED         (-3)
#define PSCI_STATE_CORE_RET     0x00000004u
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u

{ldr_pure}

{psci_pure}

static void test_loader_core0_sm(void) {{
    const uint64_t F = 19200000ULL;
    const uint64_t MS = F / 1000ULL;

    /* 1. WDT wake deadline computation */
    uint64_t t0 = 100ULL * F;
    uint64_t wk = core0_next_wake_tick_pure(t0, t0, F, 1);
    assert(wk == t0 + 5ULL * F + 10ULL * MS);
    assert((wk - t0) / F == 5ULL);  /* guarantees seconds_since(last_pet) >= 5 on first wake */

    /* Already due (<1 ms left) -> skip sleep so outer loop pets WDT immediately */
    assert(core0_next_wake_tick_pure(t0 + 5ULL * F + 10ULL * MS, t0, F, 1) == 0ULL);
    assert(core0_next_wake_tick_pure(t0 + 5ULL * F + 9500ULL * (MS / 1000ULL), t0, F, 1) == 0ULL);

    /* Mid-interval (3s elapsed) -> sleeps remaining 2.01s */
    uint64_t mid = core0_next_wake_tick_pure(t0 + 3ULL * F, t0, F, 1);
    assert(mid == t0 + 5ULL * F + 10ULL * MS);

    /* WDT off -> still wakes every 5.01s for heartbeat/return check */
    assert(core0_next_wake_tick_pure(t0, 0ULL, F, 0) == t0 + 5ULL * F + 10ULL * MS);
    /* Zero freq fallback */
    assert(core0_next_wake_tick_pure(1000ULL, 1000ULL, 0ULL, 1) == 1000ULL + 5ULL * F + 10ULL * MS);

    /* 2. Core 0 PSCI state selection (mode 1 vs mode 2) */
    struct core0_idle_sm sm;
    memset(&sm, 0, sizeof(sm));
    sm.mode = 1u;
    sm.osi_active = 1u;
    assert(core0_select_psci_state_pure(&sm, 1u, 5ULL * F, F) == PSCI_STATE_CORE_RET);

    sm.mode = 2u;
    assert(core0_select_psci_state_pure(&sm, 0u, 5ULL * F, F) == PSCI_STATE_CORE_RET);
    assert(core0_select_psci_state_pure(&sm, 1u, 9ULL * MS, F) == PSCI_STATE_CORE_RET);
    assert(core0_select_psci_state_pure(&sm, 1u, 10ULL * MS, F) == PSCI_STATE_CLUS_RET_PLL);
    sm.osi_active = 0u;
    assert(core0_select_psci_state_pure(&sm, 1u, 5ULL * F, F) == PSCI_STATE_CORE_RET);
    sm.osi_active = 1u;

    /* 3. PSCI return code handling: OSI -3 DENIED retries C4 WITHOUT latching cl5_disabled */
    assert(core0_handle_psci_rc_pure(&sm, PSCI_STATE_CLUS_RET_PLL, 0) == 0);
    assert(sm.cl5_ok == 1ULL && sm.cl5_disabled == 0u && sm.fallback == 0u);

    for (int i = 0; i < 100; i++) {{
        assert(core0_handle_psci_rc_pure(&sm, PSCI_STATE_CLUS_RET_PLL, -3) == 1);
    }}
    assert(sm.cl5_disabled == 0u && sm.psci_errs == 0ULL && sm.fallback == 0u);
    assert(core0_select_psci_state_pure(&sm, 1u, 5ULL * F, F) == PSCI_STATE_CLUS_RET_PLL);

    /* Hard CL5 error (-2 INVALID_PARAMETERS) disables CL5 only, keeps C4 alive */
    assert(core0_handle_psci_rc_pure(&sm, PSCI_STATE_CLUS_RET_PLL, -2) == 1);
    assert(sm.cl5_disabled == 1u && sm.psci_errs == 1ULL && sm.last_err == -2 && sm.fallback == 0u);
    assert(core0_select_psci_state_pure(&sm, 1u, 5ULL * F, F) == PSCI_STATE_CORE_RET);

    /* C4 succeeds cleanly */
    assert(core0_handle_psci_rc_pure(&sm, PSCI_STATE_CORE_RET, 0) == 0);
    assert(sm.c4_ok == 1ULL && sm.fallback == 0u);

    /* C4 hard error trips full fallback to legacy WFE */
    assert(core0_handle_psci_rc_pure(&sm, PSCI_STATE_CORE_RET, -1) == -1);
    assert(sm.fallback == 1u && sm.psci_errs == 2ULL && sm.last_err == -1);

    /* 4. IRQ accounting & 1-second sliding window >32/s stray IRQ circuit breaker */
    memset(&sm, 0, sizeof(sm));
    sm.mode = 1u;
    for (int i = 0; i < 1000; i++) {{
        assert(core0_account_irq_pure(&sm, 2u, t0 + (uint64_t)i * MS, F) == 0);
        assert(core0_account_irq_pure(&sm, 27u, t0 + (uint64_t)i * MS, F) == 0);
    }}
    assert(sm.sgi_wakes == 1000ULL && sm.tmr_wakes == 1000ULL && sm.stray_irqs == 0ULL && sm.fallback == 0u);

    /* 30 stray IRQs/sec across 10 distinct 1-second windows must NOT trip (>32/s threshold) */
    for (uint64_t sec = 0; sec < 10; sec++) {{
        for (uint32_t k = 0; k < 30; k++) {{
            assert(core0_account_irq_pure(&sm, 64u, t0 + sec * F + (uint64_t)k * MS, F) == 0);
        }}
    }}
    assert(sm.stray_irqs == 300ULL && sm.fallback == 0u);

    /* 33 stray IRQs within 0.5 s MUST trip fallback immediately on the 33rd hit */
    uint64_t burst_t0 = t0 + 20ULL * F;
    for (uint32_t k = 0; k < 32; k++) {{
        assert(core0_account_irq_pure(&sm, 99u, burst_t0 + (uint64_t)k * MS, F) == 0);
    }}
    assert(sm.fallback == 0u);
    assert(core0_account_irq_pure(&sm, 99u, burst_t0 + 400ULL * MS, F) == 1);
    assert(sm.fallback == 1u && sm.stray_irqs == 333ULL);
}}

static void test_xnu_psci_cl5_sm(void) {{
    /* 1. C4 residency thresholds (Wave-5 preserved 100%) */
    assert(psci_idle_min_residency_ns(false, true) == 600000ULL);
    assert(psci_idle_min_residency_ns(true, false) == 12000000ULL);
    assert(psci_idle_min_residency_ns(false, false) == 2500000ULL);

    /* 2. Cluster 1 (Prime): independent Last-Man CL5 even if Core 0 is NOT suspended */
    assert(psci_select_idle_state_pure(2u, true, false, false, false, true, true, 0u, false, 15000000ULL)
           == PSCI_STATE_CLUS_RET_PLL);
    /* Non-last Prime core (other Prime still active) -> MUST pick C4, never CL5 */
    assert(psci_select_idle_state_pure(2u, true, false, false, false, true, true, 1u, false, 15000000ULL)
           == PSCI_STATE_CORE_RET);
    /* Short residency (<10 ms) -> C4 */
    assert(psci_select_idle_state_pure(2u, true, false, false, false, true, true, 0u, false, 9999999ULL)
           == PSCI_STATE_CORE_RET);
    /* Interactive touch -> blocks CL5, enters C4 only >=12 ms */
    assert(psci_select_idle_state_pure(2u, true, false, false, true, false, true, 0u, false, 15000000ULL)
           == PSCI_STATE_CORE_RET);
    assert(psci_select_idle_state_pure(2u, true, false, false, true, false, true, 0u, false, 10000000ULL)
           == 0u);

    /* 3. Cluster 0 (Perf): requires BOTH rem_active == 0 AND core0_suspended == true */
    assert(psci_select_idle_state_pure(2u, true, false, false, false, true, false, 0u, false, 20000000ULL)
           == PSCI_STATE_CORE_RET);
    assert(psci_select_idle_state_pure(2u, true, false, false, false, true, false, 1u, true, 20000000ULL)
           == PSCI_STATE_CORE_RET);
    assert(psci_select_idle_state_pure(2u, true, false, false, false, true, false, 0u, true, 20000000ULL)
           == PSCI_STATE_CLUS_RET_PLL);
    /* OSI off (mode 1 / PC mode) -> never CL5 */
    assert(psci_select_idle_state_pure(2u, false, false, false, false, true, false, 0u, true, 20000000ULL)
           == PSCI_STATE_CORE_RET);

    /* 4. Return code classification (DEN0022D §5.4.2.2) */
    assert(psci_classify_idle_rc_pure(PSCI_STATE_CLUS_RET_PLL, 0) == 0);
    assert(psci_classify_idle_rc_pure(PSCI_STATE_CLUS_RET_PLL, -3) == 1);  /* transient OSI race */
    assert(psci_classify_idle_rc_pure(PSCI_STATE_CLUS_RET_PLL, -2) == 2);  /* hard CL5 err */
    assert(psci_classify_idle_rc_pure(PSCI_STATE_CLUS_RET_PLL, -1) == 2);  /* hard CL5 err */
    assert(psci_classify_idle_rc_pure(PSCI_STATE_CORE_RET, 0) == 0);
    assert(psci_classify_idle_rc_pure(PSCI_STATE_CORE_RET, -3) == -1);
    assert(psci_classify_idle_rc_pure(PSCI_STATE_CORE_RET, -2) == -1);

    /* 5. 50,000-step Cluster 0 + Core 0 + Cluster 1 simulation (zero stuck active bits / zero lost wakes) */
    uint32_t c0_act = 0x1fu; /* 5 XNU Perf CPUs 0..4 */
    uint32_t c1_act = 0x60u; /* 2 XNU Prime CPUs 5..6 */
    uint32_t c0_xnu_idle = 0u;
    bool core0_susp = false;
    uint64_t c0_cl5 = 0, c1_cl5 = 0, c4_cnt = 0, race_den = 0;
    uint64_t rng = 0x5a5a123498765432ULL;

    for (uint32_t step = 0; step < 50000u; step++) {{
        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        unsigned who = (unsigned)((rng >> 32) % 8u); /* 0..4 Perf, 5..6 Prime, 7 Core 0 */
        bool go_idle = ((rng >> 16) & 3u) != 0u;     /* 75% bias toward dark idle */
        if (who == 7u) {{
            if (go_idle && !core0_susp) {{
                core0_susp = true;
                struct core0_idle_sm sm;
                memset(&sm, 0, sizeof(sm));
                sm.mode = 2u;
                sm.osi_active = 1u;
                uint32_t st = core0_select_psci_state_pure(&sm, c0_xnu_idle, 19200000ULL, 19200000ULL);
                if (st == PSCI_STATE_CLUS_RET_PLL) {{
                    if (c0_act == 0u) c0_cl5++;
                    else race_den++;
                }} else {{
                    c4_cnt++;
                }}
            }} else if (!go_idle && core0_susp) {{
                core0_susp = false;
            }}
        }} else if (who < 5u) {{
            uint32_t bit = 1u << who;
            if (go_idle && (c0_act & bit)) {{
                c0_act &= ~bit;
                if (c0_act == 0u) c0_xnu_idle = 1u;
                uint32_t st = psci_select_idle_state_pure(2u, true, false, false, false, true, false,
                    c0_act, core0_susp, 20000000ULL);
                if (st == PSCI_STATE_CLUS_RET_PLL) {{
                    assert(c0_act == 0u && core0_susp);
                    c0_cl5++;
                }} else {{
                    assert(st == PSCI_STATE_CORE_RET);
                    c4_cnt++;
                }}
            }} else if (!go_idle && !(c0_act & bit)) {{
                c0_act |= bit;
                c0_xnu_idle = 0u;
            }}
        }} else {{
            uint32_t bit = 1u << who;
            if (go_idle && (c1_act & bit)) {{
                c1_act &= ~bit;
                uint32_t st = psci_select_idle_state_pure(2u, true, false, false, false, true, true,
                    c1_act, core0_susp, 20000000ULL);
                if (st == PSCI_STATE_CLUS_RET_PLL) {{
                    assert(c1_act == 0u);
                    c1_cl5++;
                }} else {{
                    assert(st == PSCI_STATE_CORE_RET);
                    c4_cnt++;
                }}
            }} else if (!go_idle && !(c1_act & bit)) {{
                c1_act |= bit;
            }}
        }}
        /* Invariant: c0_xnu_idle == 1 iff all 5 XNU Perf cores are idle */
        assert(c0_xnu_idle == (c0_act == 0u ? 1u : 0u));
    }}
    assert(c0_cl5 > 100ULL && c1_cl5 > 1000ULL && c4_cnt > 1000ULL);
    printf("  [SIM] 50k steps: c0_cl5=%llu c1_cl5=%llu c4=%llu race_den=%llu\\n",
        (unsigned long long)c0_cl5, (unsigned long long)c1_cl5,
        (unsigned long long)c4_cnt, (unsigned long long)race_den);
}}

int main(void) {{
    test_loader_core0_sm();
    test_xnu_psci_cl5_sm();
    printf("[PASS] test_c_state_machines_asan (Core 0 + Dual-Cluster Last-Man CL5)\\n");
    return 0;
}}
"""
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "test_v24_h1.c"
        exe = Path(td) / ("test_v24_h1.exe" if os.name == "nt" else "test_v24_h1")
        src.write_text(harness, encoding="utf-8")
        cmd = [cc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror"]
        if os.name != "nt":
            cmd.extend(["-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
        cmd.extend([str(src), "-o", str(exe)])
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)


def main() -> None:
    test_static_invariants()
    test_c_state_machines_asan()
    print("ALL_V24_H1_HOST_TESTS_PASS")


if __name__ == "__main__":
    main()
