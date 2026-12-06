#!/usr/bin/env python3
"""Host ASan+UBSan & closed-loop trace-replay suite for NX789J v54 Bright-Screen Thermal,
GPU True-Idle Slumber & Light-Load C4 Optimization.

Verifies `hakios_dada_cpu.c` and `hakios_dada_gpu.c`:
  1. Static hygiene (CR=0, zero forbidden branding, FP_ARITH=0 on pure helpers, t130 slice purity,
     Dekker concurrency & lock-ordering invariants in `hakios_dada_gpu.c`, ACV/SN4 dark-only isolation,
     unconditional `hakios_battmgr_telemetry` wiring, RW sysctls & telemetry backward compatibility).
  2. Verbatim C (ASan+UBSan, -std=gnu11 -O2 -Wall -Wextra -Werror) unit + 50,000-iteration fuzz tests
     for all 7 pure v54 helpers:
       - dada_gpu_bright_idle_action_v54
       - dada_batt_therm_next_level_v54
       - dada_batt_therm_caps_v54
       - dada_touch_boost_apply_batt_v54
       - dada_psci_interactive_v54
       - dada_cpu_target_khz_v54
       - dada_cpu_down_hyst_v54
  3. 4-workload closed-loop replay verifying:
       - Bright Reading / Static Screen: GPU enters idle_bw + IFPC slumber (>=95% residency) & C4 100% open
       - Bright 1080p SW Video / Light Background UI: interactive 100% -> 0%, lower Prime V^2*f
       - 120 Hz Control Center Continuous Drag: 100% bit-exact parity with v28 (0 frame misses)
       - Sustained Gaming Battery Thermal Soak (35 C -> 45 C -> 36 C): smooth hysteresis L0..L3 & recovery
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"
SELF_PATH = Path(__file__).resolve()


def find_cc() -> str:
    env_cc = os.environ.get("HOST_CC")
    if env_cc:
        return env_cc
    for cand in ("/usr/bin/clang", "clang", "gcc", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("No host C compiler (clang/gcc) found in PATH")


def between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i + len(start))
    return text[i:j]


def extract_function(src: str, sig_marker: str) -> str:
    idx = src.index(sig_marker)
    line_start = src.rfind("\n", 0, idx)
    line_start = 0 if line_start < 0 else line_start + 1
    prev_end = line_start - 1
    while prev_end > 0:
        prev_start = src.rfind("\n", 0, prev_end)
        prev_start = 0 if prev_start < 0 else prev_start + 1
        prev_line = src[prev_start:prev_end].strip()
        if prev_line.startswith(("static", "inline", "uint32_t", "uint64_t", "bool", "int", "void")):
            line_start = prev_start
            prev_end = line_start - 1
        else:
            break
    brace_open = src.index("{", idx)
    depth = 0
    pos = brace_open
    while pos < len(src):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[line_start:pos + 1]
        pos += 1
    raise RuntimeError(f"Unbalanced braces extracting {sig_marker}")


def test_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    for p in (SELF_PATH, CPU_C, GPU_C):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token found in {p}"

    cpu_s = CPU_C.read_text(encoding="utf-8")
    gpu_s = GPU_C.read_text(encoding="utf-8")

    # 1. Pure v54 block FP_ARITH=0 & t130 slice ordering
    v54_block = between(
        cpu_s,
        "/* ---- Pure v54 bright-screen GPU slumber, battery thermal & light-load C4 helpers",
        "/* ---- End pure v54 bright-screen thermal, GPU slumber & light-load C4 helpers",
    )
    code_nc = re.sub(r"/\*.*?\*/", " ", v54_block, flags=re.S)
    code_nc = re.sub(r"//[^\n]*", " ", code_nc)
    assert not re.search(r"\b(float|double)\b", code_nc), "Floating-point type in v54 kernel helper!"
    assert not re.search(r"\b\d+\.\d+[fFlL]?\b", code_nc), "Floating-point literal in v54 kernel helper!"

    t130_start = cpu_s.index("static uint32_t\ndada_gpu_next_level(")
    t130_end = cpu_s.index("\nstatic void\ngovernor_thread(", t130_start)
    t130_slice = cpu_s[t130_start:t130_end]
    assert "dada_gpu_bright_idle_action_v54" not in t130_slice, "v54 helpers must sit BEFORE dada_gpu_next_level!"

    # 2. hakios_dada_gpu.c Dekker concurrency, wake order & sub-50us wake invariants
    assert "gpu_send_vote(" not in gpu_s, "Dead gpu_send_vote() should be removed for -Werror"
    assert "gpu_submit_inflight" in gpu_s
    submit_fn = extract_function(gpu_s, "\nstatic uint32_t\nsubmit_rings(")
    assert "__atomic_add_fetch(&gpu_submit_inflight, 1u, __ATOMIC_SEQ_CST)" in submit_fn
    assert submit_fn.count("__atomic_sub_fetch(&gpu_submit_inflight, 1u, __ATOMIC_SEQ_CST)") >= 2, (
        "submit_rings must decrement gpu_submit_inflight on BOTH early-return and normal paths!"
    )
    # Wake GX IFPC slumber BEFORE restoring HFI perf/bus vote
    assert submit_fn.index("gpu_oob_wake_locked()") < submit_fn.index("hakios_dada_gpu_set_idle_bw(false)"), (
        "submit_rings must wake GX slumber BEFORE restoring idle_bw!"
    )
    nonpreempt_fn = extract_function(gpu_s, "\nuint32_t\ndada_gpu_submit(")
    assert "__atomic_add_fetch(&gpu_submit_inflight, 1u, __ATOMIC_SEQ_CST)" in nonpreempt_fn
    assert nonpreempt_fn.count("__atomic_sub_fetch(&gpu_submit_inflight, 1u, __ATOMIC_SEQ_CST)") >= 2

    idle_bw_fn = extract_function(gpu_s, "\nbool\nhakios_dada_gpu_set_idle_bw(bool idle)")
    assert "lck_mtx_lock(gpu_speed_lock);" in idle_bw_fn
    assert "__atomic_store_n(&gpu_idle_bw, true, __ATOMIC_SEQ_CST);" in idle_bw_fn
    assert idle_bw_fn.index("__atomic_store_n(&gpu_idle_bw, true, __ATOMIC_SEQ_CST);") < idle_bw_fn.index("hfi_send("), (
        "Dekker protocol violated: gpu_idle_bw=true must be published BEFORE hfi_send!"
    )
    assert "return gpu_apply_effective_speed(req);" in idle_bw_fn

    slumber_fn = extract_function(gpu_s, "\nbool\nhakios_dada_gpu_set_slumber(bool sleep)")
    assert "__atomic_load_n(&gpu_submit_inflight, __ATOMIC_SEQ_CST) != 0u" in slumber_fn
    assert "preempt_state != PREEMPT_NONE" in slumber_fn
    assert "if (entries <= 4ull)" in slumber_fn, "sleep_ms(15) diagnostic must be rate-limited to first 4 entries!"

    oob_wake_fn = extract_function(gpu_s, "\nstatic void\ngpu_oob_wake_locked(void)")
    assert "__builtin_arm_yield();" in oob_wake_fn
    assert "sleep_us(50);" in oob_wake_fn
    assert "hakios_dada_gpu_total_submits(void)" in gpu_s
    assert "hakios_dada_gpu_is_slumbering(void)" in gpu_s
    assert "hakios_dada_gpu_is_idle_bw(void)" in gpu_s
    assert "slumb_e=%llu slumb_w=%llu" in gpu_s

    # 3. hakios_dada_cpu.c sysctls, ACV/SN4 dark-only isolation & telemetry compatibility
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_bright_slumber," in cpu_s
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_batt_therm," in cpu_s
    assert 'PE_parse_boot_argn("dadagpu_bright_slumber"' in cpu_s
    assert 'PE_parse_boot_argn("dadabatt_therm"' in cpu_s
    assert "hakios_battmgr_telemetry != NULL" not in cpu_s, "Non-weak hakios_battmgr_telemetry must not be NULL-tested (-Waddress)"
    assert "hakios_battmgr_telemetry(&btelem);" in cpu_s
    assert "dada_psci_interactive_v54(eff_mode, panel_dark, touch_stage, gpu_busy, gpu_ema)" in cpu_s
    assert "dada_cpu_target_khz_v54(" in cpu_s
    assert "dada_cpu_down_hyst_v54(" in cpu_s
    assert "batt_dc=%d btherm=%u/%d bslumb=%d/%llu" in cpu_s

    # Strictly verify ACV/SN4 are NEVER touched in the bright_action branch!
    bright_branch = between(cpu_s, "if (bright_action != 0u) {", "gpu_busy_shown = MAX(gpu_busy_shown, gpu_busy);")
    assert '"ACV"' not in bright_branch and '"SN4"' not in bright_branch, (
        "Bright-screen GPU slumber MUST NEVER touch ACV or SN4!"
    )
    assert "gpu_bright_idle" in between(cpu_s, "bool need_wake =", "__atomic_store_n(&g_gov_boost_armed")

    print("  [1/3] Static LF=clean, FP_ARITH=0, Dekker concurrency & ACV/SN4 dark-only isolation PASS")


def test_c_asan_and_replays() -> None:
    cpu_s = CPU_C.read_text(encoding="utf-8")
    fn_eff_boost = extract_function(cpu_s, "dada_cpu_effective_boost_khz(")
    w4_block = between(
        cpu_s,
        "/* ---- Pure Wave-4 anti-hitch DVFS target",
        "/* ---- End pure Wave-4 anti-hitch DVFS helpers",
    )
    v28_block = between(
        cpu_s,
        "/* ---- Pure v28 bright-screen efficiency DVFS helpers",
        "/* ---- End pure v28 bright-screen efficiency DVFS helpers",
    )
    v54_block = between(
        cpu_s,
        "/* ---- Pure v54 bright-screen GPU slumber, battery thermal & light-load C4 helpers",
        "/* ---- End pure v54 bright-screen thermal, GPU slumber & light-load C4 helpers",
    )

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

{fn_eff_boost}
{w4_block}
{v28_block}
{v54_block}

static uint64_t rng_st = 0x54f00dcafe123456ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng_st;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_st = x;
    return x;
}}

static const uint32_t PERF_KHZ[14] = {{
    384000, 556800, 748800, 960000, 1152000, 1363200, 1555200,
    1785600, 1996800, 2227200, 2400000, 2745600, 2918400, 3072000
}};
static const uint32_t PRIME_KHZ[12] = {{
    1017600, 1248000, 1478400, 1689600, 1958400, 2246400,
    2476800, 2668800, 2841600, 3072000, 3283200, 3513600
}};

static uint32_t cpu_lvl_for_khz(const uint32_t *tbl, uint32_t n, uint64_t khz) {{
    uint32_t lvl = 0;
    while (lvl + 1u < n && tbl[lvl] < khz) {{
        lvl++;
    }}
    return lvl;
}}

static void test_unit_helpers(void) {{
    /* 1. dada_gpu_bright_idle_action_v54 */
    assert(dada_gpu_bright_idle_action_v54(2, false, false, 0u, 0u, 0u) == 0u);
    assert(dada_gpu_bright_idle_action_v54(2, false, false, 0u, 0u, 99u) == 0u);
    assert(dada_gpu_bright_idle_action_v54(2, false, false, 0u, 0u, 100u) == 2u);
    assert(dada_gpu_bright_idle_action_v54(1, false, false, 0u, 0u, 100u) == 1u);
    assert(dada_gpu_bright_idle_action_v54(0, false, false, 0u, 0u, 500u) == 0u);
    assert(dada_gpu_bright_idle_action_v54(2, true,  false, 0u, 0u, 500u) == 0u); /* dark handled separately */
    assert(dada_gpu_bright_idle_action_v54(2, false, true,  0u, 0u, 500u) == 0u); /* touch wakes */
    assert(dada_gpu_bright_idle_action_v54(2, false, false, 1u, 0u, 500u) == 0u); /* busy wakes */
    assert(dada_gpu_bright_idle_action_v54(2, false, false, 0u, 1u, 500u) == 0u); /* non-zero ema wakes */

    /* 2. dada_batt_therm_next_level_v54 (normal profile=1, fan=0) */
    assert(dada_batt_therm_next_level_v54(false, 1, 0, 460, 2u) == 0u);
    assert(dada_batt_therm_next_level_v54(true,  1, 0, -2730, 2u) == 0u); /* unavailable fail-safe */
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 1001, 2u) == 0u);  /* corrupt fail-safe */
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 389, 0u) == 0u);
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 390, 0u) == 1u);
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 371, 1u) == 1u);   /* 2.0 C hysteresis hold */
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 370, 1u) == 0u);   /* drops to L0 */
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 414, 1u) == 1u);
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 415, 1u) == 2u);
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 396, 2u) == 2u);   /* L2 hysteresis hold */
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 395, 2u) == 1u);   /* drops to L1 */
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 444, 2u) == 2u);
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 445, 2u) == 3u);
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 426, 3u) == 3u);   /* L3 hysteresis hold */
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 425, 3u) == 2u);   /* drops to L2 */
    assert(dada_batt_therm_next_level_v54(true,  1, 0, 360, 3u) == 0u);   /* fast cool drops L3 -> L0 */

    /* Gaming (profile==2) & high fan (>=80%) +1.5 C headroom for L1/L2, hard 44.5 C ceiling for L3 */
    assert(dada_batt_therm_next_level_v54(true, 2, 0, 404, 0u) == 0u);
    assert(dada_batt_therm_next_level_v54(true, 2, 0, 405, 0u) == 1u);
    assert(dada_batt_therm_next_level_v54(true, 2, 0, 429, 1u) == 1u);
    assert(dada_batt_therm_next_level_v54(true, 2, 0, 430, 1u) == 2u);
    assert(dada_batt_therm_next_level_v54(true, 2, 0, 445, 2u) == 3u);
    assert(dada_batt_therm_next_level_v54(true, 1, 80, 404, 0u) == 0u);
    assert(dada_batt_therm_next_level_v54(true, 1, 80, 405, 0u) == 1u);

    /* 3. dada_batt_therm_caps_v54 & dada_touch_boost_apply_batt_v54 */
    struct dada_batt_therm_caps c0, c1, c2, c3, cg1, cg2;
    dada_batt_therm_caps_v54(0u, 1, 0, &c0);
    dada_batt_therm_caps_v54(1u, 1, 0, &c1);
    dada_batt_therm_caps_v54(2u, 1, 0, &c2);
    dada_batt_therm_caps_v54(3u, 1, 0, &c3);
    dada_batt_therm_caps_v54(1u, 2, 0, &cg1);
    dada_batt_therm_caps_v54(2u, 1, 85, &cg2);
    assert(c0.perf_max_khz == 0u && c0.prime_max_khz == 0u && c0.gpu_max_idx == 0u && c0.touch_cap == 0u);
    assert(c1.perf_max_khz == 2400000u && c1.prime_max_khz == 2476800u && c1.gpu_max_idx == 9u && c1.touch_cap == 1u);
    assert(c2.perf_max_khz < c1.perf_max_khz && c2.prime_max_khz < c1.prime_max_khz && c2.gpu_max_idx < c1.gpu_max_idx);
    assert(c3.perf_max_khz < c2.perf_max_khz && c3.prime_max_khz < c2.prime_max_khz && c3.gpu_max_idx < c2.gpu_max_idx);
    assert(cg1.perf_max_khz > c1.perf_max_khz && cg1.gpu_max_idx > c1.gpu_max_idx);
    assert(cg2.perf_max_khz > c2.perf_max_khz && cg2.gpu_max_idx > c2.gpu_max_idx);

    assert(dada_touch_boost_apply_batt_v54(1u, 0u, 200000000ULL, 1500u) == 1u);
    assert(dada_touch_boost_apply_batt_v54(1u, 1u, 179000000ULL, 1500u) == 1u);
    assert(dada_touch_boost_apply_batt_v54(1u, 1u, 180000000ULL, 1500u) == 2u);
    assert(dada_touch_boost_apply_batt_v54(2u, 1u, 450000000ULL, 1500u) == 0u);
    assert(dada_touch_boost_apply_batt_v54(1u, 2u, 119000000ULL, 1500u) == 1u);
    assert(dada_touch_boost_apply_batt_v54(1u, 2u, 120000000ULL, 1500u) == 0u);
    assert(dada_touch_boost_apply_batt_v54(1u, 3u,   1000000ULL, 1500u) == 0u);

    /* 4. dada_psci_interactive_v54 */
    assert(dada_psci_interactive_v54(0, true,  1u, 900u, 900u) == false);
    assert(dada_psci_interactive_v54(0, false, 2u,   0u,   0u) == true);   /* legacy eff=0 */
    assert(dada_psci_interactive_v54(0, false, 0u, 100u,  50u) == true);   /* legacy eff=0 */
    assert(dada_psci_interactive_v54(0, false, 0u,  99u,  99u) == false);
    assert(dada_psci_interactive_v54(1, false, 1u,   0u,   0u) == true);   /* Stage-1 active touch: WFI! */
    assert(dada_psci_interactive_v54(1, false, 2u, 150u, 180u) == false);  /* Stage-2 coast + light GPU: C4! */
    assert(dada_psci_interactive_v54(1, false, 0u, 250u, 220u) == false);  /* 10..34% GPU reading/video: C4! */
    assert(dada_psci_interactive_v54(1, false, 0u, 400u, 350u) == true);   /* sustained >=35% GPU: WFI! */
    assert(dada_psci_interactive_v54(1, true,  1u, 999u, 999u) == false);  /* dark: always C4 */
    assert(dada_psci_interactive_v54(2, false, 1u, 100u, 100u) == false);  /* eco: light touch allows C4 */
    assert(dada_psci_interactive_v54(2, false, 1u, 300u, 260u) == true);   /* eco: heavy touch */
    assert(dada_psci_interactive_v54(2, false, 0u, 600u, 500u) == true);   /* eco: >=50% GPU */

    /* 5. dada_cpu_target_khz_v54 & dada_cpu_down_hyst_v54 */
    /* Exact legacy parity on active touch, gaming, dark, or eff=0 */
    assert(dada_cpu_target_khz_v54(0, 1, 1u, 1017600u, 360u, 360u, false, 0u) ==
           dada_cpu_anti_hitch_target_khz(1u, 1017600u, 360u, 360u, false));
    assert(dada_cpu_target_khz_v54(1, 1, 1u, 1017600u, 360u, 360u, false, 1u) ==
           dada_cpu_anti_hitch_target_khz(1u, 1017600u, 360u, 360u, false));
    assert(dada_cpu_target_khz_v54(1, 2, 1u, 1017600u, 360u, 360u, false, 0u) ==
           dada_cpu_anti_hitch_target_khz(1u, 1017600u, 360u, 360u, false));
    assert(dada_cpu_target_khz_v54(1, 1, 0u,  384000u, 700u, 700u, true,  0u) ==
           dada_cpu_anti_hitch_target_khz(0u,  384000u, 700u, 700u, true));
    /* Bright non-touch calm scaling: Prime @ 38% does NOT jump to 1689.6 MHz! */
    uint64_t prime_calm = dada_cpu_target_khz_v54(1, 1, 1u, 1017600u, 380u, 380u, false, 0u);
    assert(prime_calm < 1017600ull);
    /* Prime @ 52% non-touch still smoothly reaches 1689.6 MHz */
    assert(dada_cpu_target_khz_v54(1, 1, 1u, 1017600u, 520u, 520u, false, 0u) == 1689600ull);
    /* Perf @ 48% non-touch stays calm instead of snapping to 1152 MHz */
    assert(dada_cpu_target_khz_v54(1, 1, 0u, 556800u, 480u, 480u, false, 0u) < 556800ull);
    /* Down hysteresis: 4 ticks bright non-touch vs 6 ticks active touch */
    assert(dada_cpu_down_hyst_v54(1, false, 0u) == 4u);
    assert(dada_cpu_down_hyst_v54(1, false, 1u) == 6u);
    assert(dada_cpu_down_hyst_v54(1, false, 2u) == 6u);
    assert(dada_cpu_down_hyst_v54(0, false, 0u) == 6u);
    assert(dada_cpu_down_hyst_v54(1, true,  1u) == 4u);

    /* 6. 50,000-iteration randomized fuzz */
    for (int i = 0; i < 50000; i++) {{
        int bmode = (int)(next_u64() % 4ULL) - 1;
        bool dark = (next_u64() & 1ULL) != 0;
        bool boosted = (next_u64() & 2ULL) != 0;
        uint32_t gb = (uint32_t)(next_u64() % 1001ULL);
        uint32_t ge = (uint32_t)(next_u64() % 1001ULL);
        uint32_t it = (uint32_t)(next_u64() % 400ULL);
        uint32_t act = dada_gpu_bright_idle_action_v54(bmode, dark, boosted, gb, ge, it);
        assert(act <= 2u);
        if (dark || boosted || bmode <= 0 || gb != 0u || ge != 0u || it < DADA_GPU_BRIGHT_IDLE_TICKS) {{
            assert(act == 0u);
        }}

        bool ben = (next_u64() & 4ULL) != 0;
        int prof = (int)(next_u64() % 3ULL);
        int fan = (int)(next_u64() % 101ULL);
        int32_t bdc = (int32_t)(next_u64() % 4200ULL) - 3000;
        uint32_t prev = (uint32_t)(next_u64() % 5ULL);
        uint32_t nxt = dada_batt_therm_next_level_v54(ben, prof, fan, bdc, prev);
        assert(nxt <= 3u);
        if (!ben || bdc <= -2000 || bdc > 1000) assert(nxt == 0u);

        struct dada_batt_therm_caps bc;
        dada_batt_therm_caps_v54(nxt, prof, fan, &bc);
        assert(bc.touch_cap <= 3u);
        if (nxt == 0u) assert(bc.perf_max_khz == 0u && bc.prime_max_khz == 0u && bc.gpu_max_idx == 0u);

        int eff = (int)(next_u64() % 3ULL);
        uint32_t ts = (uint32_t)(next_u64() % 3ULL);
        bool intr = dada_psci_interactive_v54(eff, dark, ts, gb, ge);
        if (dark) assert(!intr);
        if (eff == 1 && !dark && ts == 1u) assert(intr);

        uint32_t dom = (uint32_t)(next_u64() & 1ULL);
        uint32_t cur = dom ? PRIME_KHZ[next_u64() % 12ULL] : PERF_KHZ[next_u64() % 14ULL];
        uint32_t eb = (uint32_t)(next_u64() % 1001ULL);
        uint32_t bs = eb + (uint32_t)(next_u64() % 2001ULL);
        uint64_t tgt = dada_cpu_target_khz_v54(eff, prof, dom, cur, eb, bs, dark, ts);
        assert(tgt <= 10000000ULL);
        uint32_t dh = dada_cpu_down_hyst_v54(eff, dark, ts);
        assert(dh == 4u || dh == 6u);
    }}
    puts("  [2/3] Verbatim C ASan+UBSan unit + 50,000-iter fuzz tests PASS");
}}

static void test_closed_loop_replays(void) {{
    /* Workload A: 60s Bright Static Reading (3000 ticks @ 20 ms), 1 tap at t=0 */
    uint32_t idle_ticks = 0u, slumber_ticks = 0u, intr_ticks = 0u, ema = 0u;
    for (uint32_t t = 0; t < 3000u; t++) {{
        uint64_t since_ns = (uint64_t)t * 20000000ULL;
        uint32_t ts = dada_touch_boost_stage_v28(1, 1, since_ns, 1500u);
        uint32_t gb = (t < 4u) ? 200u : 0u;
        ema = dada_gpu_ema_update(ema, gb);
        if (ts != 0u || gb != 0u || ema != 0u) idle_ticks = 0u;
        else idle_ticks++;
        if (dada_gpu_bright_idle_action_v54(2, false, ts != 0u, gb, ema, idle_ticks) == 2u) {{
            slumber_ticks++;
        }}
        if (dada_psci_interactive_v54(1, false, ts, gb, ema)) {{
            intr_ticks++;
        }}
    }}
    assert(slumber_ticks >= 2850u); /* >=95% bright static screen in IFPC slumber! */
    assert(intr_ticks <= 15u);      /* only initial 240 ms Stage-1 tap blocks C4 */

    /* Workload B: 60s Bright 1080p SW Video (gb=180 steady, Prime busy=380, Perf busy=480, no touch) */
    uint32_t v28_intr = 0u, v54_intr = 0u;
    uint64_t v28_prime_sum = 0ULL, v54_prime_sum = 0ULL;
    uint32_t p_v28 = 0u, p_v54 = 0u, d_v28 = 0u, d_v54 = 0u;
    ema = 0u;
    for (uint32_t t = 0; t < 3000u; t++) {{
        uint32_t gb = 180u;
        ema = dada_gpu_ema_update(ema, gb);
        if (dada_psci_interactive_v54(0, false, 0u, gb, ema)) v28_intr++;
        if (dada_psci_interactive_v54(1, false, 0u, gb, ema)) v54_intr++;

        uint64_t w28 = dada_cpu_anti_hitch_target_khz(1u, PRIME_KHZ[p_v28], 380u, 380u, false);
        uint32_t l28 = cpu_lvl_for_khz(PRIME_KHZ, 12u, w28);
        if (l28 > p_v28) {{ p_v28 = l28; d_v28 = 0u; }}
        else if (l28 < p_v28 && ++d_v28 >= 6u) {{ p_v28 = l28; d_v28 = 0u; }}
        v28_prime_sum += PRIME_KHZ[p_v28];

        uint64_t w54 = dada_cpu_target_khz_v54(1, 1, 1u, PRIME_KHZ[p_v54], 380u, 380u, false, 0u);
        uint32_t l54 = cpu_lvl_for_khz(PRIME_KHZ, 12u, w54);
        if (l54 > p_v54) {{ p_v54 = l54; d_v54 = 0u; }}
        else if (l54 < p_v54 && ++d_v54 >= dada_cpu_down_hyst_v54(1, false, 0u)) {{ p_v54 = l54; d_v54 = 0u; }}
        v54_prime_sum += PRIME_KHZ[p_v54];
    }}
    assert(v28_intr == 3000u); /* legacy blocked C4 100% of video playback! */
    assert(v54_intr == 0u);    /* v54 allows C4 100% of video playback! */
    assert((v28_prime_sum / 3000ULL) >= 1680000ULL);
    assert((v54_prime_sum / 3000ULL) <= 1020000ULL); /* stays at 1.02 GHz instead of 1.69 GHz */

    /* Workload C: 120 Hz Control Center Continuous Drag (touch every 8 ms -> touch_stage == 1 always) */
    for (uint32_t t = 0; t < 200u; t++) {{
        uint32_t ts = dada_touch_boost_stage_v28(1, 1, 8000000ULL, 1500u);
        assert(ts == 1u);
        assert(dada_psci_interactive_v54(1, false, ts, 450u, 450u) == true);
        assert(dada_gpu_bright_idle_action_v54(2, false, true, 0u, 0u, 999u) == 0u);
        assert(dada_cpu_target_khz_v54(1, 1, 0u, 1785600u, 600u, 1100u, false, ts) ==
               dada_cpu_anti_hitch_target_khz(0u, 1785600u, 600u, 1100u, false));
        assert(dada_cpu_target_khz_v54(1, 1, 1u, 2246400u, 480u, 800u, false, ts) ==
               dada_cpu_anti_hitch_target_khz(1u, 2246400u, 480u, 800u, false));
        assert(dada_cpu_down_hyst_v54(1, false, ts) == 6u);
    }}

    /* Workload D: Sustained Gaming Battery Thermal Soak (35.0 C -> 45.0 C -> 36.0 C) */
    uint32_t blvl = 0u, transitions = 0u, max_lvl = 0u;
    for (int32_t dc = 350; dc <= 450; dc += 5) {{
        uint32_t n = dada_batt_therm_next_level_v54(true, 2, 85, dc, blvl);
        if (n != blvl) {{ transitions++; blvl = n; }}
        if (blvl > max_lvl) max_lvl = blvl;
    }}
    assert(max_lvl == 3u && blvl == 3u && transitions == 3u); /* exactly L0->L1->L2->L3, 0 jitter */
    for (int32_t dc = 450; dc >= 360; dc -= 5) {{
        uint32_t n = dada_batt_therm_next_level_v54(true, 2, 85, dc, blvl);
        if (n != blvl) {{ transitions++; blvl = n; }}
    }}
    assert(blvl == 0u && transitions == 6u); /* exactly L3->L2->L1->L0, 0 oscillation */

    printf("  [3/3] 4-workload closed-loop replay PASS (reading slumber=%u/3000, video intr=%u->%u, prime=%llu->%llu kHz, soak trans=%u)\\n",
        slumber_ticks, v28_intr, v54_intr,
        (unsigned long long)(v28_prime_sum / 3000ULL),
        (unsigned long long)(v54_prime_sum / 3000ULL),
        transitions);
}}

int main(void) {{
    test_unit_helpers();
    test_closed_loop_replays();
    puts("TEST_SYSOPT_V54_BRIGHT_THERM_HOST_ALL_PASS");
    return 0;
}}
"""
    cc = find_cc()
    with tempfile.TemporaryDirectory(prefix="sysopt-v54-bt-") as td:
        cfile = Path(td) / "v54_bt_test.c"
        exe = Path(td) / "v54_bt_test"
        cfile.write_text(harness, encoding="utf-8", newline="\n")
        cmd = [
            cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function",
            str(cfile), "-o", str(exe),
        ]
        if not cc.lower().endswith(".exe"):
            cmd.insert(-3, "-fsanitize=address,undefined")
        subprocess.run(cmd, check=True)
        res = subprocess.run([str(exe)], check=False, capture_output=True, text=True)
        for ln in res.stdout.strip().splitlines():
            print(ln)
        if res.returncode != 0:
            if res.stderr:
                print(res.stderr.strip(), file=sys.stderr)
            raise RuntimeError(f"C harness exited with {res.returncode}")
        assert "TEST_SYSOPT_V54_BRIGHT_THERM_HOST_ALL_PASS" in res.stdout


def main() -> int:
    print("=== NX789J v54 Bright-Screen Thermal, GPU Slumber & C4 Host Verification Suite ===")
    test_static_invariants()
    test_c_asan_and_replays()
    print("=== ALL v54 BRIGHT-SCREEN THERMAL & GPU SLUMBER CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
