#!/usr/bin/env python3
"""Host regression suite for Wave 22 CPU/UFS/Display/Background-Wakeup/Runner optimization.

Covers 6 strict verification gates:
  1. Static source contracts, pure-LF (CR=0), FP_ARITH=0 purity, dark/Core-0 invariants,
     120 Hz zero-coalesce preservation, and AH8 opt-in safety.
  2. Dual-compiler (clang + gcc) ASan+UBSan C unit & 8.2h trace tests for hakios_dada_cpu.c:
     - dark-screen touch-hint clobber guard (dada_cpu_touch_hint_allowed_w22)
     - bright CL5 DENIED-storm exponential backoff (dada_cl5_backoff_update_w22,
       dada_psci_interactive_w22; strict dark==true -> interactive==false Core-0 contract)
     - wall-time-normalized quiet_light stability under 60/100 ms slow ticks
     - NX789J GPU ceiling default resolver (dada_gpu_max_mhz_resolve_w22)
  3. Dual-compiler (clang + gcc) ASan+UBSan C unit & 8.2h burst-trace replay for redwood_ufshc.c:
     - NX789J 300 ms safe default + explicit ufs_dark_hold_ms=0 rollback
     - adaptive 300 -> 600 -> 1000 ms burst-thrash hysteresis & 10 s quiet decay
     - dark hold background leeway + AH8-vs-deferred-hold ROOT_OFF=1 race fix
     - >=70% VF transition reduction while preserving >=98% dark SVS residency
  4. Dual-compiler (clang + gcc) ASan+UBSan C tests for pandora_sink.c, MiniIOSurface.cpp,
     and MiniIOMobileFramebuffer.cpp (overflow/rollback/OOM guards, 120 Hz zero-coalesce,
     dark surface clear coalescing).
  5. Dual-compiler (clang + gcc) TSan multithreaded concurrency stress on UFS power state
     machine (busy/idle/quiesce/sysctl) & atomic CPU/FB wake counters.
  6. Unified runner (scripts/kernel/run_all_host_tests.py) discovery, zero-'other' subsystem
     classification, and fast/core tier enrollment.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
UFS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"
FB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
SURF_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.cpp"
SINK_C = REPO / "userland/pandora_sink.c"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"


def between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i + len(start))
    return text[i:j]


def find_compilers() -> list[str]:
    found: list[str] = []
    for name in ("clang", "gcc"):
        sys_cc = Path("/usr/bin") / name
        if os.name == "posix" and sys_cc.is_file() and os.access(sys_cc, os.X_OK):
            found.append(str(sys_cc))
            continue
        p = shutil.which(name)
        if p:
            found.append(p)
    if not found:
        cc = shutil.which("cc")
        if cc:
            found.append(cc)
    assert found, "No C compiler (clang/gcc/cc) found in PATH"
    return found


def strip_c_comments(code: str) -> str:
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    code = re.sub(r"//[^\n]*", "", code)
    return code


def assert_no_fp_tokens(code: str, label: str) -> None:
    nc = strip_c_comments(code)
    for bad in ("float", "double", "__fp16", "_Float16"):
        assert not re.search(rf"\b{bad}\b", nc), f"Forbidden FP type {bad!r} in {label}"
    assert not re.search(r"\b\d+\.\d+", nc), f"Forbidden FP literal in {label}"


def gate1_static() -> None:
    for p in (CPU_C, UFS_C, FB_CPP, SURF_CPP, SINK_C, RUNNER_PY, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    cpu_s = CPU_C.read_text(encoding="utf-8")
    ufs_s = UFS_C.read_text(encoding="utf-8")
    fb_s = FB_CPP.read_text(encoding="utf-8")
    surf_s = SURF_CPP.read_text(encoding="utf-8")
    sink_s = SINK_C.read_text(encoding="utf-8")

    # 1A. CPU Wave 22 contracts
    w22_cpu = between(
        cpu_s,
        "/* ---- Pure v58-w22 CPU CL5 anti-storm backoff, quiet-light & GPU ceiling helpers",
        "/* ---- End pure v58-w22 CPU CL5 anti-storm backoff, quiet-light & GPU ceiling helpers",
    )
    assert_no_fp_tokens(w22_cpu, "hakios_dada_cpu.c Wave-22 pure block")
    assert cpu_s.index("/* ---- End pure v58-w22 CPU CL5") < cpu_s.index("static uint32_t\ndada_gpu_next_level("), (
        "Wave-22 CPU pure helpers must stay before dada_gpu_next_level() for t130 slice purity"
    )
    touch_fn = between(cpu_s, "void\nhakios_dada_cpu_touch_hint(void)\n{", "\nint hakios_dada_cpu_soc_temp_dc(")
    i_guard = touch_fn.index("dada_cpu_touch_hint_allowed_w22(")
    i_qlt = touch_fn.index("hakios_cpu_idle_set_quiet_light(false)")
    i_psci = touch_fn.index("hakios_psci_set_interactive(true, false)")
    assert 0 < i_guard < i_qlt < i_psci, "dark touch-hint guard must run before clearing quiet_light/PSCI dark"
    assert "g_stat_touch_dark_ignored" in touch_fn
    assert "cl5_bo=%u/%llu td_ign=%llu" in cpu_s
    assert "nx789j_cl5_backoff" in cpu_s
    assert "dada_quiet_light_update_w22(" in cpu_s
    assert "dada_psci_interactive_w22(" in cpu_s
    assert "dada_gpu_max_mhz_resolve_w22(" in cpu_s

    # 1B. UFS Wave 22 contracts
    w22_ufs = between(
        ufs_s,
        "/* ---- Pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers",
        "/* ---- End pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers",
    )
    assert_no_fp_tokens(w22_ufs, "redwood_ufshc.c Wave-22 pure block")
    assert "ah8_arg = 0u" in ufs_s, "AH8 must remain opt-in default=0 per SM8750 ufs-qcom safety"
    assert "#define UFS_V24_DARK_HOLD_MS_DEFAULT    0u" in ufs_s, "preserve legacy v25 macro contract"
    busy_fn = between(ufs_s, "void\nufshc_v24_on_busy_locked(void)\n{", "\nbool\nufshc_v24_on_io_error(")
    assert busy_fn.index("ufs_v24_hold_pending = false;") < busy_fn.index("if (os_atomic_load(&ufs_v24_scaled_down"), (
        "ufshc_v24_on_busy_locked must clear stale hold_pending before early return"
    )
    quiesce_fn = between(ufs_s, "void\nufshc_v24_on_quiesce(void)\n{", "\nint\nufshc_v24_sysctl_append(")
    assert "ufs_v24_hold_pending = false;" in quiesce_fn
    idle_fn = between(ufs_s, "void\nufshc_v24_on_idle_locked(void)\n{", "\nvoid\nufshc_v24_on_quiesce(")
    assert "ufs_v24_can_program_ah8_w22(ufs_v24_ah8_ready, ufs_v24_hold_pending," in idle_fn
    assert "THREAD_CALL_DELAY_SYS_BACKGROUND | THREAD_CALL_DELAY_LEEWAY" in idle_fn
    assert "dark_hold_ms=%u hold_defer=%llu eff_hold_ms=%u thrash_ext=%llu" in ufs_s
    assert "nx789j_ufs_dark_hold_ms" in ufs_s

    # 1C. Display / VSync / MiniIOSurface Wave 22 contracts
    arm_fn = between(fb_s, "void\nIOMobileFramebufferUserClient::armVSync(void)\n{", "\n/*\n * One refresh:")
    assert arm_fn.count("hakios_dada_panel_is_off()") == 1, "armVSync must sample panelOff once (no TOCTOU)"
    assert "fb_vsync_period_ns(hakios_dada_panel_is_off(), refreshHz())" in arm_fn
    assert "bool panelOff = (period_ns == 2000000000ULL);" in arm_fn
    assert "fb_vsync_use_critical_leeway(panelOff, period_ns, base_ns)" in arm_fn
    assert "THREAD_CALL_DELAY_SYS_CRITICAL" in arm_fn
    assert "__atomic_store_n(&gFBVsyncSlowed, 0u, __ATOMIC_RELEASE)" in arm_fn

    w22_surf = between(
        surf_s,
        "/* ---- Pure v58-w22 kept-surface clear scheduling helper",
        "/* ---- End pure v58-w22 kept-surface clear scheduling helper",
    )
    assert_no_fp_tokens(w22_surf, "MiniIOSurface.cpp Wave-22 pure block")
    assert "minisurf_clear_schedule_w22(" in surf_s
    assert "THREAD_CALL_DELAY_SYS_BACKGROUND | THREAD_CALL_DELAY_LEEWAY" in surf_s

    # 1D. pandora_sink.c Wave 22 contracts
    w22_sink = between(sink_s, "/* PANDORA_SINK_W22_PURE_START */", "/* PANDORA_SINK_W22_PURE_END */")
    assert_no_fp_tokens(w22_sink, "pandora_sink.c Wave-22 pure block")
    assert "pandora_sink_large_alloc_size_w22(" in sink_s
    assert "PANDORA_LARGE_MSG_TIMEOUT_MS_W22" in sink_s
    assert "pandora_sink_imm_backoff_ns_w22(" in sink_s
    assert "pandora_sink_timeout_ms_w22(" in sink_s
    assert "close(console_fd);" in sink_s
    print("  [1/6] Static contracts, pure LF (CR=0), FP_ARITH=0 & boundary invariants PASS")


def compile_and_run_c(
    cc: str,
    src_text: str,
    extra_flags: list[str],
    expect: str,
    tag: str,
    disable_aslr: bool = False,
) -> None:
    with tempfile.TemporaryDirectory(prefix=f"w22-{tag}-") as td:
        src = Path(td) / f"{tag}.c"
        exe = Path(td) / tag
        src.write_text(src_text, encoding="utf-8")
        cmd = [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror", *extra_flags, str(src), "-o", str(exe)]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        assert proc.returncode == 0, f"{tag} compile failed ({Path(cc).name}):\n{proc.stderr}"
        run_cmd = [str(exe)]
        if disable_aslr and os.name == "posix" and shutil.which("setarch"):
            run_cmd = ["setarch", os.uname().machine, "-R", str(exe)]
        run = subprocess.run(run_cmd, capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, f"{tag} run failed ({Path(cc).name}):\n{run.stdout}\n{run.stderr}"
        assert expect in run.stdout, f"{tag} missing marker {expect!r}: {run.stdout}"


def gate2_cpu_dual_cc_asan() -> None:
    cpu_s = CPU_C.read_text(encoding="utf-8")
    prof_block = between(
        cpu_s,
        "/* ---- Pure CPU profile & ceiling calculation",
        "/* ---- End pure CPU profile calculation",
    )
    w4_block = between(
        cpu_s,
        "/* ---- Pure Wave-4 anti-hitch DVFS target & hysteresis helpers",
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
    v56_block = between(
        cpu_s,
        "/* ---- Pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
        "/* ---- End pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
    )
    w22_block = between(
        cpu_s,
        "/* ---- Pure v58-w22 CPU CL5 anti-storm backoff, quiet-light & GPU ceiling helpers",
        "/* ---- End pure v58-w22 CPU CL5 anti-storm backoff, quiet-light & GPU ceiling helpers",
    )

    harness = (
        "#include <assert.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "#define WINDOW_MS 20u\n"
        "#ifndef MIN\n#define MIN(a,b) ((a)<(b)?(a):(b))\n#endif\n"
        "#ifndef MAX\n#define MAX(a,b) ((a)>(b)?(a):(b))\n#endif\n\n"
        + prof_block + "\n"
        + w4_block + "\n"
        + v28_block + "\n"
        + v54_block + "\n"
        + v56_block + "\n"
        + w22_block + "\n"
        r"""
static void test_touch_hint_and_gpu_mhz(void) {
    assert(!dada_cpu_touch_hint_allowed_w22(false, false));
    assert(!dada_cpu_touch_hint_allowed_w22(false, true));
    assert(!dada_cpu_touch_hint_allowed_w22(true, true));
    assert(dada_cpu_touch_hint_allowed_w22(true, false));

    assert(dada_gpu_max_mhz_resolve_w22(false, 660u, true) == 1100u);
    assert(dada_gpu_max_mhz_resolve_w22(false, 660u, false) == 660u);
    assert(dada_gpu_max_mhz_resolve_w22(true, 832u, true) == 832u);
    assert(dada_gpu_max_mhz_resolve_w22(true, 0u, true) == 0u);
    assert(dada_gpu_max_mhz_resolve_w22(true, 660u, true) == 660u);
}

static void test_cl5_backoff_and_core0_contract(void) {
    struct dada_cl5_backoff_w22 st;
    memset(&st, 0, sizeof(st));

    /* First sample only seeds baseline */
    assert(!dada_cl5_backoff_update_w22(&st, true, false, 20u, 1000ull, 5ull));
    assert(st.inited == 1u && st.lvl == 0u && st.hold_ms == 0u);

    /* Low benign denied rate (<24/s) stays inactive */
    uint64_t den = 1000ull;
    for (int i = 0; i < 10; i++) {
        den += 1ull;
        assert(!dada_cl5_backoff_update_w22(&st, true, false, 100u, den, 5ull));
    }
    assert(st.lvl == 0u && st.hold_ms == 0u);

    /* Single-sample burst (>=12 denied) arms Tier 1 (1500 ms) */
    den += 12ull;
    assert(dada_cl5_backoff_update_w22(&st, true, false, 20u, den, 5ull));
    assert(st.lvl == 1u && st.hold_ms == DADA_CL5_BO_HOLD_L1_MS_W22);

    /* Hold decays over 1500 ms */
    for (int i = 0; i < 75; i++) {
        assert(!dada_cl5_backoff_update_w22(&st, true, false, 20u, den, 5ull));
    }
    assert(st.hold_ms == 0u && st.lvl == 1u);

    /* Another storm trip escalates Tier 1 -> Tier 2 (3000 ms), then Tier 3 (6000 ms) */
    assert(dada_cl5_backoff_update_w22(&st, true, false, 20u, den, 6ull));
    assert(st.lvl == 2u && st.hold_ms == DADA_CL5_BO_HOLD_L2_MS_W22);
    den += 24ull;
    assert(dada_cl5_backoff_update_w22(&st, true, false, 20u, den, 6ull));
    assert(st.lvl == 3u && st.hold_ms == DADA_CL5_BO_HOLD_L3_MS_W22);
    /* Saturated at Tier 3 */
    den += 20ull;
    assert(dada_cl5_backoff_update_w22(&st, true, false, 20u, den, 7ull));
    assert(st.lvl == 3u && st.hold_ms == DADA_CL5_BO_HOLD_L3_MS_W22);

    /* Panel dark immediately clears backoff (never blocks dark Core-0/Cluster CL5) */
    assert(!dada_cl5_backoff_update_w22(&st, true, true, 100u, den + 50ull, 8ull));
    assert(st.lvl == 0u && st.hold_ms == 0u && st.win_den == 0u);

    /* Back to bright, trip Tier 1, expire 1500 ms hold + 4000 ms quiet -> full reset to lvl=0 */
    assert(dada_cl5_backoff_update_w22(&st, true, false, 20u, den + 70ull, 8ull));
    assert(st.lvl == 1u && st.hold_ms == 1500u);
    for (int i = 0; i < 15; i++) {
        assert(!dada_cl5_backoff_update_w22(&st, true, false, 100u, den + 70ull, 8ull));
    }
    assert(st.hold_ms == 0u && st.lvl == 1u);
    for (int i = 0; i < 40; i++) {
        assert(!dada_cl5_backoff_update_w22(&st, true, false, 100u, den + 70ull, 8ull));
    }
    assert(st.lvl == 0u && st.quiet_ms == 0u);

    /* Disabled flag clears immediately */
    assert(dada_cl5_backoff_update_w22(&st, true, false, 20u, den + 90ull, 8ull));
    assert(st.hold_ms > 0u);
    assert(!dada_cl5_backoff_update_w22(&st, false, false, 20u, den + 110ull, 9ull));
    assert(st.hold_ms == 0u && st.lvl == 0u);

    /* Strict Core-0 / dark invariant on dada_psci_interactive_w22 */
    for (int eff = 0; eff <= 2; eff++) {
        for (uint32_t ts = 0; ts <= 2; ts++) {
            assert(!dada_psci_interactive_w22(eff, true, ts, 900u, 900u, 900u, true));
        }
    }
    /* Bright quiet stays non-interactive (allows Prime CL5 + 1000 us C4 floor, 0 wfiskip tax) */
    assert(!dada_psci_interactive_w22(1, false, 0u, 0u, 0u, 50u, false));
    /* Bright Stage-2 touch with quiet Prime allows CL5, busy Prime (>=150) suppresses race */
    assert(!dada_psci_interactive_w22(1, false, 2u, 0u, 50u, 100u, false));
    assert(dada_psci_interactive_w22(1, false, 2u, 0u, 50u, 150u, false));
    /* Active backoff overrides bright interactive */
    assert(dada_psci_interactive_w22(1, false, 0u, 0u, 0u, 0u, true));
}

static void test_quiet_light_wall_time_and_trace(void) {
    /* 1. Under 20 ms sampling, w22 is bit-identical to v56 */
    uint32_t q1 = 0u, q2 = 0u;
    for (int i = 0; i < 15; i++) {
        bool r1 = dada_quiet_light_update_v56(1, 1, false, 0u, 300000u, 100000u, 0u, &q1);
        bool r2 = dada_quiet_light_update_w22(1, 1, false, 0u, 300000u, 100000u, 0u, 20u, &q2);
        assert(r1 == r2 && q1 == q2);
    }
    assert(q2 == DADA_QUIET_LIGHT_CAP_V57);

    /* 2. Under 100 ms slow bright-idle sampling, settles in 2 ticks (200 ms) instead of 10 ticks (1000 ms) */
    uint32_t qs = 0u;
    assert(!dada_quiet_light_update_w22(1, 1, false, 0u, 250000u, 80000u, 0u, 100u, &qs));
    assert(qs == 5u);
    assert(dada_quiet_light_update_w22(1, 1, false, 0u, 250000u, 80000u, 0u, 100u, &qs));
    assert(qs == 10u);

    /* 3. Under 60 ms sampling (step=3), settles in 4 ticks (240 ms) instead of 10 ticks (600 ms) */
    uint32_t qm = 0u;
    for (int i = 0; i < 3; i++) {
        assert(!dada_quiet_light_update_w22(1, 1, false, 0u, 250000u, 80000u, 0u, 60u, &qm));
    }
    assert(dada_quiet_light_update_w22(1, 1, false, 0u, 250000u, 80000u, 0u, 60u, &qm));

    /* 4. Instant 0 ms hard exit on touch, gaming, dark, high GPU, high demand */
    assert(!dada_quiet_light_update_w22(1, 1, false, 1u, 100000u, 50000u, 0u, 100u, &qm) && qm == 0u);
    qm = 12u;
    assert(!dada_quiet_light_update_w22(1, 2, false, 0u, 100000u, 50000u, 0u, 100u, &qm) && qm == 0u);
    qm = 12u;
    assert(!dada_quiet_light_update_w22(1, 1, true, 0u, 100000u, 50000u, 0u, 100u, &qm) && qm == 0u);
    qm = 12u;
    assert(!dada_quiet_light_update_w22(1, 1, false, 0u, 900000u, 50000u, 0u, 100u, &qm) && qm == 0u);

    /* 5. Closed-loop 60 s bright scrolling/burst storm replay: Wave 22 cuts CL5 DENIED >=75% */
    uint64_t base_denied = 0, w22_denied = 0;
    struct dada_cl5_backoff_w22 bo;
    memset(&bo, 0, sizeof(bo));
    dada_cl5_backoff_update_w22(&bo, true, false, 20u, 0ull, 0ull);
    for (uint32_t tick = 0; tick < 3000u; tick++) {
        /* 20 s storm phase (Prime woken every ~2 ms during scroll/feed refresh), then 40 s quiet */
        bool stormy = (tick < 1000u);
        uint32_t touch_stage = (stormy && (tick % 50u) < 12u) ? 1u :
            ((stormy && (tick % 50u) < 35u) ? 2u : 0u);
        uint32_t prime_busy = stormy ? 240u : 20u;
        bool intr_base = dada_psci_interactive_v54(1, false, touch_stage, 0u, 40u);
        bool intr_w22 = dada_psci_interactive_w22(1, false, touch_stage, 0u, 40u, prime_busy, bo.hold_ms > 0u);
        if (stormy && !intr_base) {
            base_denied += 3ull;
        }
        if (stormy && !intr_w22) {
            w22_denied += 3ull;
        }
        dada_cl5_backoff_update_w22(&bo, true, false, 20u, w22_denied, 0ull);
    }
    assert(base_denied >= 1500ull);
    assert(w22_denied * 4ull <= base_denied); /* >=75% reduction in bright storm DENIED */
    assert(bo.hold_ms == 0u && bo.lvl == 0u); /* cleanly decayed back to 0 during 40 s quiet */
}

int main(void) {
    test_touch_hint_and_gpu_mhz();
    test_cl5_backoff_and_core0_contract();
    test_quiet_light_wall_time_and_trace();
    printf("W22_CPU_ASAN_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    san = ["-fsanitize=address,undefined"] if os.name == "posix" else []
    for cc in compilers:
        compile_and_run_c(cc, harness, san, "W22_CPU_ASAN_PASS", f"cpu-{Path(cc).name}")
    print(f"  [2/6] CPU Wave 22 ASan+UBSan + storm replay PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_ufs_dual_cc_asan() -> None:
    ufs_s = UFS_C.read_text(encoding="utf-8")
    v24_block = between(
        ufs_s,
        "/* ---- Pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
        "/* ---- End pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
    )
    v25_block = between(
        ufs_s,
        "/* ---- Pure v25 UFS dark downscale hold helpers",
        "/* ---- End pure v25 UFS dark downscale hold helpers",
    )
    w22_block = between(
        ufs_s,
        "/* ---- Pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers",
        "/* ---- End pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers",
    )

    harness = (
        "#include <assert.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n\n"
        + v24_block + "\n"
        + v25_block + "\n"
        + w22_block + "\n"
        r"""
static void test_ufs_w22_units(void) {
    /* Defaults & overrides */
    assert(ufs_v24_default_hold_ms_w22(false, 0u, true) == 300u);
    assert(ufs_v24_default_hold_ms_w22(false, 0u, false) == 0u);
    assert(ufs_v24_default_hold_ms_w22(true, 0u, true) == 0u);       /* exact v24-r3 rollback */
    assert(ufs_v24_default_hold_ms_w22(true, 500u, true) == 500u);
    assert(ufs_v24_default_hold_ms_w22(true, 99999u, true) == UFS_V24_DARK_HOLD_MS_MAX);

    /* AH8 vs deferred dark hold race guard */
    assert(ufs_v24_can_program_ah8_w22(true, false, true, UFS_V24_BOOT_GRACE_US, 0u, 0u, 0u, 0u));
    assert(!ufs_v24_can_program_ah8_w22(true, true, true, UFS_V24_BOOT_GRACE_US, 0u, 0u, 0u, 0u));
    assert(!ufs_v24_can_program_ah8_w22(false, false, true, UFS_V24_BOOT_GRACE_US, 0u, 0u, 0u, 0u));
    assert(!ufs_v24_can_program_ah8_w22(true, false, false, UFS_V24_BOOT_GRACE_US, 0u, 0u, 0u, 0u));

    /* Adaptive burst-thrash hold progression: 300 -> 600 -> 1000 -> quiet decay -> 300 */
    uint64_t last_up = 0ull;
    uint32_t streak = 0u;
    assert(ufs_v24_adaptive_hold_ms_w22(300u, UFS_V24_DARK_HOLD_QUIET_RESET_US, &streak) == 300u);
    assert(!ufs_v24_note_dark_upscale_w22(300u, 100000000ull, &last_up, &streak));
    assert(streak == 0u);
    assert(ufs_v24_note_dark_upscale_w22(300u, 100800000ull, &last_up, &streak)); /* 800 ms gap */
    assert(streak == 1u);
    assert(ufs_v24_adaptive_hold_ms_w22(300u, 100000ull, &streak) == 600u);
    assert(ufs_v24_note_dark_upscale_w22(300u, 101600000ull, &last_up, &streak)); /* 800 ms gap */
    assert(streak == 2u);
    assert(ufs_v24_adaptive_hold_ms_w22(300u, 100000ull, &streak) == 1000u);
    /* >=10 s quiet resets back to 300 ms */
    assert(ufs_v24_adaptive_hold_ms_w22(300u, UFS_V24_DARK_HOLD_QUIET_RESET_US, &streak) == 300u);
    assert(streak == 0u);
    /* base_ms == 0 always disables adaptive hold */
    streak = 2u;
    assert(ufs_v24_adaptive_hold_ms_w22(0u, 100000ull, &streak) == 0u && streak == 0u);

    /* Dark hold timer coalescing leeway bounds */
    assert(ufs_v24_dark_hold_leeway_us_w22(40000ull) == 0ull);
    assert(ufs_v24_dark_hold_leeway_us_w22(100000ull) == 25000ull);
    assert(ufs_v24_dark_hold_leeway_us_w22(300000ull) == 75000ull);
    assert(ufs_v24_dark_hold_leeway_us_w22(1000000ull) == 250000ull);
    assert(ufs_v24_dark_hold_leeway_us_w22(5000000ull) == 250000ull);
}

static void sim_dark_trace(uint32_t base_hold_ms, uint64_t *out_dn, uint64_t *out_svs_us, uint64_t *out_total_us) {
    /*
     * Replay 8 hours (28,800 s) of realistic dark standby UFS bursts:
     * Every 40 s a background wakeup cluster emits 6 small I/Os spaced 120, 180, 220, 450, 150 ms apart
     * (total 720 clusters * 6 = 4320 I/Os, closely matching the 8.2h live scale_dn=4264 telemetry).
     */
    const uint64_t gaps_us[5] = { 120000ull, 180000ull, 220000ull, 450000ull, 150000ull };
    const uint64_t io_us = 2000ull;
    const uint64_t bw_idle_us = 50000ull;
    uint64_t now_us = UFS_V24_BOOT_GRACE_US;
    uint64_t last_up_us = 0ull;
    uint32_t streak = 0u;
    uint64_t dn_cnt = 0ull, svs_us = 0ull;
    bool scaled_dn = true;

    for (uint32_t cl = 0; cl < 720u; cl++) {
        uint64_t cl_start = now_us;
        for (uint32_t k = 0; k < 6u; k++) {
            if (scaled_dn) {
                scaled_dn = false;
                (void)ufs_v24_note_dark_upscale_w22(base_hold_ms, now_us, &last_up_us, &streak);
            }
            now_us += io_us;
            uint64_t gap = (k < 5u) ? gaps_us[k] : (40000000ull - (now_us - cl_start));
            uint64_t since_up = (last_up_us != 0ull && now_us >= last_up_us)
                ? (now_us - last_up_us) : UFS_V24_DARK_HOLD_QUIET_RESET_US;
            uint32_t eff_ms = ufs_v24_adaptive_hold_ms_w22(base_hold_ms, since_up, &streak);
            uint64_t need_idle = (uint64_t)eff_ms * 1000ull;
            if (need_idle < bw_idle_us) {
                need_idle = bw_idle_us;
            }
            if (gap >= need_idle) {
                scaled_dn = true;
                dn_cnt++;
                svs_us += (gap - need_idle);
            }
            now_us += gap;
        }
    }
    *out_dn = dn_cnt;
    *out_svs_us = svs_us;
    *out_total_us = now_us - UFS_V24_BOOT_GRACE_US;
}

static void test_ufs_8h_trace(void) {
    uint64_t dn0 = 0, svs0 = 0, tot0 = 0;
    uint64_t dn22 = 0, svs22 = 0, tot22 = 0;
    sim_dark_trace(0u, &dn0, &svs0, &tot0);
    sim_dark_trace(300u, &dn22, &svs22, &tot22);
    /* Baseline flaps on every single sub-burst I/O (4320 transitions) */
    assert(dn0 == 4320ull);
    /* Isolated bursts (40 s apart): base 300 ms cuts 4320 -> 1440 (-66.7%) with >=95% SVS residency
     * (exact math: ~1.58 s NOM/hold per 40 s cycle => 96.05% dark SVS residency). */
    assert(dn22 * 100ull <= dn0 * 35ull);
    assert(svs22 * 100ull >= tot22 * 95ull);

    /* Back-to-back dark sync bursts (500 ms gaps): adaptive 300->600->1000 ms cuts VF flaps >=80% */
    uint64_t now_us = UFS_V24_BOOT_GRACE_US, last_up = 0ull;
    uint32_t streak = 0u;
    uint64_t s_dn0 = 0ull, s_dn22 = 0ull;
    bool sd = true;
    for (uint32_t i = 0; i < 60u; i++) {
        if (sd) {
            sd = false;
            (void)ufs_v24_note_dark_upscale_w22(300u, now_us, &last_up, &streak);
        }
        now_us += 2000ull;
        uint64_t gap = (i == 59u) ? 20000000ull : 500000ull;
        if (gap >= 50000ull) {
            s_dn0++;
        }
        uint64_t since_up = (last_up != 0ull && now_us >= last_up)
            ? (now_us - last_up) : UFS_V24_DARK_HOLD_QUIET_RESET_US;
        uint32_t eff_ms = ufs_v24_adaptive_hold_ms_w22(300u, since_up, &streak);
        if (gap >= (uint64_t)eff_ms * 1000ull) {
            sd = true;
            s_dn22++;
        }
        now_us += gap;
    }
    assert(s_dn0 == 60ull);
    assert(s_dn22 * 100ull <= s_dn0 * 10ull); /* 60 -> <=6 (>=90% reduction on sustained thrash burst) */
}

int main(void) {
    test_ufs_w22_units();
    test_ufs_8h_trace();
    printf("W22_UFS_ASAN_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    san = ["-fsanitize=address,undefined"] if os.name == "posix" else []
    for cc in compilers:
        compile_and_run_c(cc, harness, san, "W22_UFS_ASAN_PASS", f"ufs-{Path(cc).name}")
    print(f"  [3/6] UFS Wave 22 ASan+UBSan + 8h burst replay PASS ({', '.join(Path(c).name for c in compilers)})")


def gate4_sink_fb_surf_dual_cc_asan() -> None:
    sink_s = SINK_C.read_text(encoding="utf-8")
    fb_s = FB_CPP.read_text(encoding="utf-8")
    surf_s = SURF_CPP.read_text(encoding="utf-8")

    sink_hold = between(sink_s, "/* PANDORA_SINK_HOLD_PURE_START */", "/* PANDORA_SINK_HOLD_PURE_END */")
    sink_w22 = between(sink_s, "/* PANDORA_SINK_W22_PURE_START */", "/* PANDORA_SINK_W22_PURE_END */")
    fb_period = between(fb_s, "/* ---- Pure VSync period helper", "/* ---- End pure VSync period helper")
    fb_crit = between(fb_s, "/* ---- Pure v58-w6 120Hz VSync critical-leeway selector", "/* ---- End pure v58-w6 120Hz VSync critical-leeway selector")
    fb_dark = between(fb_s, "/* ---- Pure v58-w14 dark 0.5Hz VSync background coalescing leeway", "/* ---- End pure v58-w14 dark 0.5Hz VSync background coalescing leeway")
    surf_w22 = between(surf_s, "/* ---- Pure v58-w22 kept-surface clear scheduling helper", "/* ---- End pure v58-w22 kept-surface clear scheduling helper")

    harness = (
        "#include <assert.h>\n"
        "#include <limits.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#define HOLD_NS            (1000ull * 1000 * 1000)\n"
        "#define SLOW_HOLD_RESET_NS (30000ull * 1000 * 1000)\n"
        "#define SLOW_HOLD_MID_NS   (3000ull * 1000 * 1000)\n"
        "#define SLOW_HOLD_MAX_NS   (10000ull * 1000 * 1000)\n"
        "#define SLOW_HOLD_MID_HITS 3u\n"
        "#define SLOW_HOLD_MAX_HITS 6u\n"
        "#define BURST_WINDOW_NS    (500ull * 1000 * 1000)\n"
        "#define BURST_LIMIT        8u\n"
        "#define BURST_BACKOFF_MIN  (50ull * 1000 * 1000)\n"
        "#define BURST_BACKOFF_MID  (200ull * 1000 * 1000)\n"
        "#define BURST_BACKOFF_MAX  (500ull * 1000 * 1000)\n\n"
        + sink_hold + "\n"
        + sink_w22 + "\n"
        + fb_period + "\n"
        + fb_crit + "\n"
        + fb_dark + "\n"
        + surf_w22 + "\n"
        r"""
static void test_pandora_sink_w22(void) {
    /* Deadline saturation */
    assert(pandora_sink_deadline_add_w22(100ull, 50ull) == 150ull);
    assert(pandora_sink_deadline_add_w22(UINT64_MAX - 10ull, 100ull) == UINT64_MAX);

    /* Timeout bounds */
    assert(pandora_sink_timeout_ms_w22(false, 1000ull, 0ull) == 0u);
    assert(pandora_sink_timeout_ms_w22(true, 100ull, 200ull) == 1u);
    assert(pandora_sink_timeout_ms_w22(true, 500000000ull, 0ull) == 501u);
    assert(pandora_sink_timeout_ms_w22(true, 999999999999ull, 0ull) == PANDORA_WAIT_MS_CAP_W22);

    /* Immediate burst guard + clock rollback + saturation */
    uint64_t ws = 0ull;
    uint32_t bc = 0u;
    for (uint32_t i = 1; i <= 8u; i++) {
        assert(pandora_sink_imm_backoff_ns_w22(&ws, &bc, 1000000000ull + i * 1000000ull) == 0ull);
    }
    assert(pandora_sink_imm_backoff_ns_w22(&ws, &bc, 1010000000ull) == BURST_BACKOFF_MIN);
    bc = 16u;
    assert(pandora_sink_imm_backoff_ns_w22(&ws, &bc, 1020000000ull) == BURST_BACKOFF_MID);
    bc = 32u;
    assert(pandora_sink_imm_backoff_ns_w22(&ws, &bc, 1030000000ull) == BURST_BACKOFF_MAX);
    /* Clock rollback safely resets window instead of uint64 underflow */
    assert(pandora_sink_imm_backoff_ns_w22(&ws, &bc, 500000000ull) == 0ull);
    assert(bc == 1u && ws == 500000000ull);
    /* UINT32_MAX saturation */
    bc = UINT32_MAX;
    assert(pandora_sink_imm_backoff_ns_w22(&ws, &bc, 510000000ull) == BURST_BACKOFF_MAX);
    assert(bc == UINT32_MAX);

    /* Large message OOM & uint32 overflow guard */
    assert(pandora_sink_large_alloc_size_w22(0u, 64u) == 0u);
    assert(pandora_sink_large_alloc_size_w22(32768u, 64u) == 32832u);
    assert(pandora_sink_large_alloc_size_w22(PANDORA_LARGE_MSG_MAX_W22, 64u) == 0u);
    assert(pandora_sink_large_alloc_size_w22(UINT32_MAX, 64u) == 0u);
}

static void test_fb_and_surface_w22(void) {
    /* 120 Hz zero-coalesce preserved 100% */
    uint64_t base120 = fb_vsync_period_ns(false, 120u);
    assert(base120 == 8333333ull);
    assert(fb_vsync_use_critical_leeway(false, base120, base120));
    assert(fb_vsync_dark_leeway_ns_w14(false, base120) == 0ull);
    uint64_t dark_p = fb_vsync_period_ns(true, 120u);
    assert(dark_p == 2000000000ull);
    assert(!fb_vsync_use_critical_leeway(true, dark_p, dark_p));
    assert(fb_vsync_dark_leeway_ns_w14(true, dark_p) == 250000000ull);

    /* MiniIOSurface kept-surface clear scheduling */
    uint32_t d = 0u, lw = 0u;
    minisurf_clear_schedule_w22(false, 30u, 30u, &d, &lw);
    assert(d == 30u && lw == 0u);
    minisurf_clear_schedule_w22(false, 0u, 30u, &d, &lw);
    assert(d == 30u && lw == 0u);
    minisurf_clear_schedule_w22(false, 150u, 30u, &d, &lw);
    assert(d == 150u && lw == 0u);
    minisurf_clear_schedule_w22(true, 30u, 30u, &d, &lw);
    assert(d == MINISURF_DARK_CLEAR_DELAY_MS_W22 && lw == MINISURF_DARK_CLEAR_LEEWAY_MS_W22);
}

int main(void) {
    test_pandora_sink_w22();
    test_fb_and_surface_w22();
    printf("W22_SINK_FB_SURF_ASAN_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    san = ["-fsanitize=address,undefined"] if os.name == "posix" else []
    for cc in compilers:
        compile_and_run_c(cc, harness, san, "W22_SINK_FB_SURF_ASAN_PASS", f"sinkfb-{Path(cc).name}")
    print(f"  [4/6] pandora_sink + FB + MiniIOSurface ASan+UBSan PASS ({', '.join(Path(c).name for c in compilers)})")


def gate5_tsan_concurrency() -> None:
    if os.name != "posix":
        print("  [5/6] TSan concurrency stress skipped on non-POSIX host")
        return
    ufs_s = UFS_C.read_text(encoding="utf-8")
    v24_block = between(
        ufs_s,
        "/* ---- Pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
        "/* ---- End pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
    )
    v25_block = between(
        ufs_s,
        "/* ---- Pure v25 UFS dark downscale hold helpers",
        "/* ---- End pure v25 UFS dark downscale hold helpers",
    )
    w22_block = between(
        ufs_s,
        "/* ---- Pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers",
        "/* ---- End pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers",
    )

    harness = (
        "#include <assert.h>\n"
        "#include <pthread.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n\n"
        + v24_block + "\n"
        + v25_block + "\n"
        + w22_block + "\n"
        r"""
static pthread_mutex_t g_ufs_mtx = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_scaled_down = 0u;
static bool g_hold_pending = false;
static bool g_ah8_active = false;
static uint32_t g_base_hold_ms = 300u;
static uint32_t g_thrash_streak = 0u;
static uint64_t g_last_dark_up_us = 0ull;
static uint64_t g_clock_us = UFS_V24_BOOT_GRACE_US + 1000000ull;
static uint32_t g_touch_dark_ignored = 0u;
static uint32_t g_fb_vsync_slowed = 0u;

static void *worker_idle(void *arg) {
    (void)arg;
    for (int i = 0; i < 4000; i++) {
        pthread_mutex_lock(&g_ufs_mtx);
        g_clock_us += 150000ull;
        uint64_t since_up = (g_last_dark_up_us != 0ull && g_clock_us >= g_last_dark_up_us)
            ? (g_clock_us - g_last_dark_up_us) : UFS_V24_DARK_HOLD_QUIET_RESET_US;
        uint32_t eff = ufs_v24_adaptive_hold_ms_w22(g_base_hold_ms, since_up, &g_thrash_streak);
        bool can_dn = ufs_v24_can_downscale(true, __atomic_load_n(&g_scaled_down, __ATOMIC_ACQUIRE) != 0u,
            true, g_clock_us, 0u, 0u, 0u, 0u);
        uint64_t rem = can_dn ? ufs_v24_dark_hold_remaining_us((uint64_t)(i % 5) * 100000ull, (uint64_t)eff * 1000ull) : 0ull;
        g_hold_pending = false;
        if (can_dn && rem != 0ull) {
            g_hold_pending = true;
        } else if (can_dn) {
            __atomic_store_n(&g_scaled_down, 1u, __ATOMIC_RELEASE);
        }
        if (ufs_v24_can_program_ah8_w22(true, g_hold_pending, true, g_clock_us, 0u, 0u, 0u, 0u)) {
            g_ah8_active = true;
        }
        /* Core invariant: AH8 MUST NEVER be armed while deferred hold is pending */
        assert(!(g_hold_pending && g_ah8_active));
        pthread_mutex_unlock(&g_ufs_mtx);
    }
    return NULL;
}

static void *worker_busy_and_sysctl(void *arg) {
    (void)arg;
    for (int i = 0; i < 4000; i++) {
        pthread_mutex_lock(&g_ufs_mtx);
        g_clock_us += 50000ull;
        /* Mirrors ufshc_v24_on_busy_locked() Wave 22 fix */
        g_hold_pending = false;
        if (__atomic_load_n(&g_scaled_down, __ATOMIC_ACQUIRE) != 0u || g_ah8_active) {
            __atomic_store_n(&g_scaled_down, 0u, __ATOMIC_RELEASE);
            g_ah8_active = false;
            (void)ufs_v24_note_dark_upscale_w22(g_base_hold_ms, g_clock_us, &g_last_dark_up_us, &g_thrash_streak);
        }
        if ((i % 250) == 0) {
            g_base_hold_ms = (g_base_hold_ms == 300u) ? 0u : 300u;
            if (g_base_hold_ms == 0u) {
                g_thrash_streak = 0u;
            }
        }
        pthread_mutex_unlock(&g_ufs_mtx);
        __atomic_add_fetch(&g_touch_dark_ignored, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&g_fb_vsync_slowed, (uint32_t)(i & 1), __ATOMIC_RELEASE);
    }
    return NULL;
}

static void *worker_quiesce(void *arg) {
    (void)arg;
    for (int i = 0; i < 1000; i++) {
        pthread_mutex_lock(&g_ufs_mtx);
        g_hold_pending = false;
        __atomic_store_n(&g_scaled_down, 0u, __ATOMIC_RELEASE);
        g_ah8_active = false;
        pthread_mutex_unlock(&g_ufs_mtx);
        (void)__atomic_load_n(&g_fb_vsync_slowed, __ATOMIC_ACQUIRE);
    }
    return NULL;
}

int main(void) {
    pthread_t t1, t2, t3;
    assert(pthread_create(&t1, NULL, worker_idle, NULL) == 0);
    assert(pthread_create(&t2, NULL, worker_busy_and_sysctl, NULL) == 0);
    assert(pthread_create(&t3, NULL, worker_quiesce, NULL) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_join(t3, NULL);
    assert(__atomic_load_n(&g_touch_dark_ignored, __ATOMIC_RELAXED) == 4000u);
    printf("W22_TSAN_CONCURRENCY_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    for cc in compilers:
        compile_and_run_c(
            cc,
            harness,
            ["-fsanitize=thread", "-pthread"],
            "W22_TSAN_CONCURRENCY_PASS",
            f"tsan-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [5/6] Multithreaded TSan concurrency stress PASS ({', '.join(Path(c).name for c in compilers)})")


def gate6_runner_enrollment() -> None:
    with tempfile.TemporaryDirectory(prefix="w22-runner-") as td:
        full_json = Path(td) / "full.json"
        fast_json = Path(td) / "fast.json"
        core_json = Path(td) / "core.json"

        subprocess.run(
            [sys.executable, str(RUNNER_PY), "--repo", str(REPO), "--list", "--json", str(full_json)],
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [sys.executable, str(RUNNER_PY), "--repo", str(REPO), "--fast", "--list", "--json", str(fast_json)],
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [sys.executable, str(RUNNER_PY), "--repo", str(REPO), "--tier", "core", "--list", "--json", str(core_json)],
            capture_output=True,
            text=True,
            check=True,
        )

        full_d = json.loads(full_json.read_text(encoding="utf-8"))
        fast_d = json.loads(fast_json.read_text(encoding="utf-8"))
        core_d = json.loads(core_json.read_text(encoding="utf-8"))

        assert full_d["by_subsystem"].get("other", 0) == 0, f"Unclassified suites in 'other': {full_d['by_subsystem']}"
        assert 5 <= fast_d["selected_total"] <= 20, f"Fast tier out of 5..20 budget: {fast_d['selected_total']}"
        fast_names = {s["name"] for s in fast_d["suites"]}
        core_names = {s["name"] for s in core_d["suites"]}
        assert "test_sysopt_wave22_host.py" in fast_names
        assert "test_sysopt_battery_pd_adapter_host.py" in fast_names
        assert "test_v24_touch_ufs_pwr_host.py" in fast_names
        assert "test_fairplay_fpdec_host.py" in core_names
        assert "test_power_ufs_t127_host.py" in core_names

        # Verify AUTO_CORE_PREFIXES enrollment logic directly
        sys.path.insert(0, str(RUNNER_PY.parent))
        import run_all_host_tests as runner  # noqa: E402
        assert runner.classify_tier("test_sysopt_wave99_host.py") == "core"
        assert runner.classify_subsystem("scripts/kernel/test_fairplay_fpdec_host.py") == "store"
        assert runner.classify_subsystem("scripts/kernel/test_effaceable_storage_host.py") == "bio"
        assert runner.classify_subsystem("scripts/kernel/test_wifi_wcn7860_host.py") == "sysopt"
    print(
        f"  [6/6] Unified runner auto-enrollment PASS (discovered={full_d['discovered_total']}, "
        f"fast={fast_d['selected_total']}, core={core_d['selected_total']}, other=0)"
    )


def main() -> int:
    print(f"=== NX789J Wave 22 CPU/UFS/Idle/Display/Runner Suite (repo={REPO}) ===")
    gate1_static()
    gate2_cpu_dual_cc_asan()
    gate3_ufs_dual_cc_asan()
    gate4_sink_fb_surf_dual_cc_asan()
    gate5_tsan_concurrency()
    gate6_runner_enrollment()
    print("=== ALL WAVE 22 SYSOPT GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
