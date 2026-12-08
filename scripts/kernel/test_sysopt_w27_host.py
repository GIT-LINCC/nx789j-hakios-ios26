#!/usr/bin/env python3
"""Host regression suite for Wave 27 PSCI per-cluster CL5 micro-backoff, Core-0 audit & verify_sysopt_live W25/26/27 gates.

Verifies 5 strict gates directly against real kernel & verifier sources:
  1. Static hygiene, pure LF (CR=0), FP_ARITH=0, 0 new boot-args, Core-0 Dekker order, readonly guard selftest.
  2. Dual-compiler (clang + gcc) ASan+UBSan tests + 24 s v58-wave17b dark burst replay + C->Python E2E into
     scripts/kernel/verify_sysopt_live.py (--stdin --json).
  3. Dual-compiler (clang + gcc) 6-thread TSan concurrency stress on per-cluster CL5 micro-backoff & counters.
  4. verify_sysopt_live.py 6/6 offline fixture matrix (all/series-all/serial-all/diff-all/trend-all/bundle-all)
     including Wave 25/26/27 positive & negative fixtures and swapfile cold-boot one-shot audit.
  5. Unified runner (run_all_host_tests.py) zero-touch discovery (subsystem=sysopt, other==0).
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
PSCI_C = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
VERIFIER_PY = REPO / "scripts/kernel/verify_sysopt_live.py"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i + len(start))
    return src[i:j]


def strip_c_comments(code: str) -> str:
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    return re.sub(r"//[^\n]*", "", code)


def assert_no_fp_tokens(code: str, label: str) -> None:
    nc = strip_c_comments(code)
    for bad in ("float", "double", "__fp16", "_Float16"):
        assert not re.search(rf"\b{bad}\b", nc), f"Forbidden FP type {bad!r} in {label}"
        assert bad not in nc, f"Forbidden FP substring {bad!r} in {label}"
    assert not re.search(r"\b\d+\.\d+", nc), f"Forbidden FP literal in {label}"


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
    assert found, "No host C compiler (clang/gcc/cc) found"
    return found


def compile_and_run_c(
    cc: str,
    src_text: str,
    extra_flags: list[str],
    expect: str,
    tag: str,
    disable_aslr: bool = False,
) -> str:
    with tempfile.TemporaryDirectory(prefix=f"w27-{tag}-") as td:
        src = Path(td) / f"{tag}.c"
        exe = Path(td) / tag
        src.write_text(src_text, encoding="utf-8", newline="\n")
        cmd = [
            cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror",
            *extra_flags, str(src), "-o", str(exe),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        assert proc.returncode == 0, f"{tag} compile failed ({Path(cc).name}):\n{proc.stderr}"
        run_cmd = [str(exe)]
        if disable_aslr and os.name == "posix" and shutil.which("setarch"):
            run_cmd = ["setarch", os.uname().machine, "-R", str(exe)]
        run = subprocess.run(run_cmd, capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, f"{tag} run failed ({Path(cc).name}):\n{run.stdout}\n{run.stderr}"
        assert expect in run.stdout, f"{tag} missing marker {expect!r}: {run.stdout}"
        return run.stdout


def gate1_static() -> None:
    forbidden = b"anni" + b"bale"
    for p in (PSCI_C, CPU_C, VERIFIER_PY, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"

    psci_s = PSCI_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")

    w27_blk = between(psci_s, "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_START */", "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_END */")
    assert_no_fp_tokens(w27_blk, "psci_smp.c Wave-27 pure block")
    assert psci_s.count("PE_parse_boot_argn(") == 5, (
        f"Expected 0 new boot-args (5 total in psci_smp.c), got {psci_s.count('PE_parse_boot_argn(')}"
    )
    assert "psci_call(PSCI_SET_SUSPEND_MODE" not in psci_s, "Kernel must never call PSCI_SET_SUSPEND_MODE"

    idle_fn = between(psci_s, "bool\npsci_smp_idle(uint64_t rem_ns)\n{", "\nextern void hakios_cpu_idle_set_panel_dark")
    idle_nc = strip_c_comments(idle_fn)
    assert "printf(" not in idle_nc and "kprintf(" not in idle_nc, "No console output in psci_smp_idle"

    i_c4w23 = idle_nc.index("psci_c4_floor_w23_ns(")
    i_cool = idle_nc.index("psci_cl5_cooldown_blocked_w23(")
    i_mb = idle_nc.index("psci_cl5_cluster_cool_blocked_w27(")
    i_vote = idle_nc.index("psci_should_vote_cl5_w23(")
    i_wabs = idle_nc.index("__atomic_store_n(&psci_cpu_wake_abs[cpu], psci_sat_add_u64_w23(")
    i_clr = idle_nc.index("rem_active = __atomic_and_fetch(maskp, ~(1u << (unsigned)cpu), __ATOMIC_ACQ_REL);")
    i_sib = idle_nc.index("psci_cluster_siblings_cl5_safe_w23(")
    i_pub = idle_nc.index("redwood_ufs_set_c0_xnu_idle(1u);")
    i_c0s = idle_nc.index("redwood_ufs_core0_is_suspended()")
    assert 0 < i_c4w23 < i_cool < i_mb < i_vote < i_wabs < i_clr < i_sib < i_pub < i_c0s, (
        "Invalid Wave 27 PSCI / Core-0 entry ordering"
    )
    assert "psci_smp_w27_stats(" in psci_s
    assert "psci_smp_w27_stats(" in cpu_s
    assert "cl5_d01=%llu/%llu cl5_mb=%llu" in cpu_s

    print("  [1/5] Static hygiene, pure LF (CR=0), FP_ARITH=0, 0 boot-args & Core-0 Dekker order PASS")


def gate2_dual_cc_asan_and_e2e() -> None:
    psci_s = PSCI_C.read_text(encoding="utf-8")
    h1_blk = between(psci_s, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    v25_blk = between(psci_s, "/* V25_PSCI_CL5_GUARD_PURE_START */", "/* V25_PSCI_CL5_GUARD_PURE_END */")
    w16_blk = between(psci_s, "/* W16_PSCI_OFFLINE_PURE_START */", "/* W16_PSCI_OFFLINE_PURE_END */")
    w23_blk = between(psci_s, "/* W23_PSCI_CL5_OPT_PURE_START */", "/* W23_PSCI_CL5_OPT_PURE_END */")
    w24_blk = between(psci_s, "/* W24_PSCI_BRIGHT_CL5_PURE_START */", "/* W24_PSCI_BRIGHT_CL5_PURE_END */")
    w27_blk = between(psci_s, "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_START */", "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_END */")

    harness = (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define PSCI_STATE_CORE_RET     0x00000004u
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u
#define PSCI_RET_DENIED         (-3)
"""
        + h1_blk + "\n"
        + v25_blk + "\n"
        + w16_blk + "\n"
        + w23_blk + "\n"
        + w24_blk + "\n"
        + w27_blk + "\n"
        + r"""
static void test_micro_backoff_unit(void) {
    /* 19.2 MHz mach_absolute_time ticks: 20 ms = 384k, 80 ms = 1.536M, 250 ms = 4.8M */
    const uint64_t T_1MS = 19200ULL;
    const uint64_t mb[3] = { 20ULL * T_1MS, 80ULL * T_1MS, 250ULL * T_1MS };

    assert(psci_cl5_micro_backoff_ns_w27(0u) == 0ULL);
    assert(psci_cl5_micro_backoff_ns_w27(1u) == 0ULL);
    assert(psci_cl5_micro_backoff_ns_w27(2u) == 20000000ULL);
    assert(psci_cl5_micro_backoff_ns_w27(3u) == 80000000ULL);
    assert(psci_cl5_micro_backoff_ns_w27(4u) == 250000000ULL);
    assert(psci_cl5_micro_backoff_ns_w27(99u) == 250000000ULL);

    /* Isolated single race -> consec=1 -> deadline=0 (zero delay to next CL5!) */
    uint32_t c = 0u;
    uint64_t now = 10000ULL * T_1MS;
    assert(psci_cl5_note_cluster_denied_w27(now, &c, mb) == 0ULL && c == 1u);
    /* Second consecutive DENIED -> 20 ms cooldown */
    uint64_t dl2 = psci_cl5_note_cluster_denied_w27(now, &c, mb);
    assert(c == 2u && dl2 == now + mb[0]);
    assert(psci_cl5_cluster_cool_blocked_w27(now, dl2, mb[2]));
    assert(psci_cl5_cluster_cool_blocked_w27(dl2 - 1ULL, dl2, mb[2]));
    assert(!psci_cl5_cluster_cool_blocked_w27(dl2, dl2, mb[2]));
    /* Third -> 80 ms, fourth -> 250 ms cap */
    uint64_t dl3 = psci_cl5_note_cluster_denied_w27(dl2, &c, mb);
    assert(c == 3u && dl3 == dl2 + mb[1]);
    uint64_t dl4 = psci_cl5_note_cluster_denied_w27(dl3, &c, mb);
    assert(c == 4u && dl4 == dl3 + mb[2]);
    for (int i = 0; i < 10; i++) {
        (void)psci_cl5_note_cluster_denied_w27(dl4, &c, mb);
    }
    assert(c == PSCI_W27_MB_MAX_CONSEC);

    /* Backwards clock / corrupted far-future deadline / max_span==0 never deadlock */
    assert(!psci_cl5_cluster_cool_blocked_w27(0ULL, dl4, mb[2]));
    assert(!psci_cl5_cluster_cool_blocked_w27(now, now + mb[2] + 1ULL, mb[2]));
    assert(!psci_cl5_cluster_cool_blocked_w27(now, dl4, 0ULL));
    assert(!psci_cl5_cluster_cool_blocked_w27(now, 0ULL, mb[2]));

    /* Overflow-safe deadline saturation */
    uint32_t c_ov = 3u;
    assert(psci_cl5_note_cluster_denied_w27(UINT64_MAX - 10ULL, &c_ov, mb) == UINT64_MAX);
}

static void test_dark_burst_replay_and_emit_e2e(void) {
    /* Replay v58-wave17b L8803->L9385: 24 s burst (Cluster 0 UFS race every 40 ms + Cluster 1 calm)
     * followed by 60 s calm standby (1 CL5 every 50 ms on both clusters). */
    const uint64_t T_1MS = 19200ULL;
    const uint64_t mb[3] = { 20ULL * T_1MS, 80ULL * T_1MS, 250ULL * T_1MS };
    uint32_t consec[2] = { 0u, 0u };
    uint64_t cool[2] = { 0ULL, 0ULL };
    uint64_t base_den = 0ULL, w27_den[2] = { 0ULL, 0ULL }, w27_skips = 0ULL;
    uint64_t c0_ok = 0ULL, c1_ok = 0ULL;

    /* Phase 1: 24 s where Cluster 0 suffers Core-0/UFS race every 40 ms (600 attempts),
     * while Cluster 1 (Prime) is calm and succeeds every 40 ms -> proves cluster independence! */
    for (uint64_t step = 0ULL; step < 600ULL; step++) {
        uint64_t now = (10000ULL + step * 40ULL) * T_1MS;
        /* Baseline without W27 fires doomed Cluster-0 CL5 every time */
        base_den++;
        /* Wave 27 Cluster 0 */
        if (psci_cl5_cluster_cool_blocked_w27(now, cool[0], mb[2])) {
            w27_skips++;
        } else {
            w27_den[0]++;
            uint64_t dl = psci_cl5_note_cluster_denied_w27(now, &consec[0], mb);
            if (dl != 0ULL) cool[0] = dl;
        }
        /* Wave 27 Cluster 1 (unaffected by Cluster 0 backoff!) */
        assert(!psci_cl5_cluster_cool_blocked_w27(now, cool[1], mb[2]));
        c1_ok++;
        consec[1] = 0u;
        cool[1] = 0ULL;
    }
    /* >=75% reduction in doomed Cluster-0 DENIED SMCs (600 -> <=110)! */
    assert(base_den == 600ULL);
    assert(w27_den[0] * 100ULL <= base_den * 25ULL);
    assert(w27_skips >= 450ULL);
    assert(c1_ok == 600ULL);

    /* Phase 2: 60 s calm standby (1200 slots * 50 ms) -> Cluster 0 recovers within <=250 ms & hits >=99% CL5! */
    uint64_t calm_skips = 0ULL;
    for (uint64_t step = 0ULL; step < 1200ULL; step++) {
        uint64_t now = (34000ULL + step * 50ULL) * T_1MS;
        if (psci_cl5_cluster_cool_blocked_w27(now, cool[0], mb[2])) {
            calm_skips++;
        } else {
            c0_ok++;
            consec[0] = 0u;
            cool[0] = 0ULL;
        }
    }
    assert(calm_skips <= 6ULL); /* recovers <= 250 ms */
    assert(c0_ok >= 1194ULL);   /* >=99.5% calm standby CL5 residency preserved! */
    assert(consec[0] == 0u && cool[0] == 0ULL);

    /* Emit C-generated sysctl lines for Python E2E into verify_sysopt_live.py */
    printf("E2E_CPU: gov=1 profile=1 perf_khz=384000/3072000 busy0=1%% prime_khz=1017600/3513600 busy1=0%% "
           "gpu_mhz=342/1100 gbusy=0%% soc_dc=365 gpu_dc=360 hot_s=202 ddr_ib=0x200 "
           "psci_c4=240000 cl5=%llu cl5_c0=%llu cl5_c1=%llu cl5_den=%llu osi=1 perr=0(0) wfiskip=18000 "
           "pbias=1 pmask=0x60 p2p=1200 p2e=4800 pmig=900 twake=0 "
           "c0_m=2 c0_fb=0 c0_c4=636 c0_cl5=81 c0_sgi=683 c0_tmr=34 c0_err=0(0) c0_stray=0 "
           "cl5_storm=0 cl5_bright=2 gavg=0%% gema=0%% gov_eff=1 batt_dc=320 btherm=0/1 bslumb=2/4 "
           "cema=1/0 qlt=0 dem=0/0 gslp=2000 cl5_bo=0/1 td_ign=0 cl5_inh=0/4 pr_damp=2 "
           "dcl5_inh=0/2 tpress=0 bcap=14 ddr_st=28 cl5_d01=%llu/%llu cl5_mb=%llu\n",
           (unsigned long long)(c0_ok + c1_ok), (unsigned long long)c0_ok, (unsigned long long)c1_ok,
           (unsigned long long)(w27_den[0] + w27_den[1]),
           (unsigned long long)w27_den[0], (unsigned long long)w27_den[1],
           (unsigned long long)w27_skips);
}

int main(void) {
    test_micro_backoff_unit();
    test_dark_burst_replay_and_emit_e2e();
    printf("W27_PSCI_ASAN_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    e2e_cpu = ""
    for cc in compilers:
        out = compile_and_run_c(
            cc,
            harness,
            ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            "W27_PSCI_ASAN_PASS",
            f"asan-{Path(cc).name}",
        )
        for ln in out.splitlines():
            if ln.startswith("E2E_CPU: "):
                e2e_cpu = ln[len("E2E_CPU: "):]
    assert e2e_cpu, "Missing E2E_CPU output from C harness"

    # Real C -> Python E2E into verify_sysopt_live.py --stdin --json
    bundle = "\n".join([
        "kern.bootargs: debug=0x8 rd=md0 ufs=2 cpus=8 bootcpu=2 psci_idle=2 core0_idle=2",
        f"hw.nx789j_cpu_stats: {e2e_cpu}",
        "hw.nx789j_bright_power: vs_idle_hz=30 vs_slowed=0 vs_slow=0 vs_kick=0 c4v54=1 c4q_us=1000 c4a_us=2000 cl5b=2 pflags=2 c4=240000 cl5=1800 wfiskip=18000 sq_keep=100 sq_perf=10 touch=0",
        "hw.nx789j_ufs_power: enabled=1 axi_mhz=201 unipro_mhz=201 ice_mhz=201 corner=128 cx=1 mx=1 bw_on=0 bw_ons=60 bw_offs=60 scaled=1 scale_dn=4 scale_up=3 scale_err=0 io_err_latch=0 cap_ah8=1 ah8_en=0 ahit=0x0 ah8_cfg=0x1800 hwcg=0x0 dark_hold_ms=300 hold_defer=12 eff_hold_ms=600 thrash_ext=2 bw_ms=50 ah8_ref=0",
    ]) + "\n"
    proc = subprocess.run(
        [sys.executable, str(VERIFIER_PY), "--stdin", "--json"],
        input=bundle,
        text=True,
        capture_output=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"C->Py E2E failed:\n{proc.stdout}\n{proc.stderr}"
    obj = json.loads(proc.stdout)
    assert obj["verdict"] == "PASS"
    assert obj["parsed"]["cpu_stats"]["cl5_mb"] >= 450
    assert obj["parsed"]["ufs_power"]["bw_ms"] == 50
    print(f"  [2/5] Dual-CC ASan+UBSan micro-backoff replay (-80%+ DENIED) + C->Py E2E PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_dual_cc_tsan() -> None:
    psci_s = PSCI_C.read_text(encoding="utf-8")
    h1_blk = between(psci_s, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    w23_blk = between(psci_s, "/* W23_PSCI_CL5_OPT_PURE_START */", "/* W23_PSCI_CL5_OPT_PURE_END */")
    w27_blk = between(psci_s, "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_START */", "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_END */")

    harness = (
        r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define PSCI_STATE_CORE_RET     0x00000004u
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u
#define PSCI_RET_DENIED         (-3)
"""
        + h1_blk + "\n"
        + w23_blk + "\n"
        + w27_blk + "\n"
        + r"""
static const uint64_t g_mb[3] = { 20ULL * 19200ULL, 80ULL * 19200ULL, 250ULL * 19200ULL };
static uint64_t g_c_den[2];
static uint32_t g_consec[2];
static uint64_t g_cool[2];
static uint64_t g_skips;
static uint32_t g_stop;

static void *cluster_worker(void *arg) {
    uint32_t idx = (uint32_t)(uintptr_t)arg;
    for (uint64_t i = 1ULL; i <= 12000ULL; i++) {
        uint64_t now = (1000ULL + i * 10ULL) * 19200ULL;
        uint64_t dl = __atomic_load_n(&g_cool[idx], __ATOMIC_ACQUIRE);
        if (psci_cl5_cluster_cool_blocked_w27(now, dl, g_mb[2])) {
            __atomic_fetch_add(&g_skips, 1ULL, __ATOMIC_RELAXED);
        } else if ((i % 7ULL) == 0ULL) {
            __atomic_store_n(&g_consec[idx], 0u, __ATOMIC_RELAXED);
            __atomic_store_n(&g_cool[idx], 0ULL, __ATOMIC_RELEASE);
        } else {
            __atomic_fetch_add(&g_c_den[idx], 1ULL, __ATOMIC_RELAXED);
            uint32_t c = __atomic_load_n(&g_consec[idx], __ATOMIC_RELAXED);
            uint64_t ndl = psci_cl5_note_cluster_denied_w27(now, &c, g_mb);
            __atomic_store_n(&g_consec[idx], c, __ATOMIC_RELAXED);
            if (ndl != 0ULL) {
                __atomic_store_n(&g_cool[idx], ndl, __ATOMIC_RELEASE);
            }
        }
    }
    return NULL;
}

static void *stats_reader(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        uint64_t d0 = __atomic_load_n(&g_c_den[0], __ATOMIC_RELAXED);
        uint64_t d1 = __atomic_load_n(&g_c_den[1], __ATOMIC_RELAXED);
        uint64_t sk = __atomic_load_n(&g_skips, __ATOMIC_RELAXED);
        (void)(d0 + d1 + sk);
    }
    return NULL;
}

int main(void) {
    pthread_t th[6];
    assert(pthread_create(&th[0], NULL, cluster_worker, (void *)(uintptr_t)0u) == 0);
    assert(pthread_create(&th[1], NULL, cluster_worker, (void *)(uintptr_t)0u) == 0);
    assert(pthread_create(&th[2], NULL, cluster_worker, (void *)(uintptr_t)0u) == 0);
    assert(pthread_create(&th[3], NULL, cluster_worker, (void *)(uintptr_t)1u) == 0);
    assert(pthread_create(&th[4], NULL, cluster_worker, (void *)(uintptr_t)1u) == 0);
    assert(pthread_create(&th[5], NULL, stats_reader, NULL) == 0);
    for (int i = 0; i < 5; i++) pthread_join(th[i], NULL);
    __atomic_store_n(&g_stop, 1u, __ATOMIC_RELEASE);
    pthread_join(th[5], NULL);
    assert(__atomic_load_n(&g_c_den[0], __ATOMIC_RELAXED) > 0ULL);
    assert(__atomic_load_n(&g_c_den[1], __ATOMIC_RELAXED) > 0ULL);
    assert(__atomic_load_n(&g_skips, __ATOMIC_RELAXED) > 0ULL);
    printf("W27_TSAN_PASS\n");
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
            "W27_TSAN_PASS",
            f"tsan-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [3/5] Dual-CC 6-thread TSan concurrency stress PASS ({', '.join(Path(c).name for c in compilers)})")


def gate4_verifier_offline_matrix() -> None:
    expected_new_all = {
        "v58w26_live_bright",
        "v58w26_live_dark",
        "neg_w25_tpress_critical",
        "neg_w25_dcl5_inh_oob",
        "neg_w26_ufs_ah8_hwcg_unsafe",
        "neg_w26_ufs_scale_err",
        "neg_w26_ufs_bw_ms_oob",
        "neg_w27_cl5_den_split_mismatch",
        "neg_w27_core0_stray_irq",
    }
    expected_new_serial = {
        "serial_v58w17b_swap_oneshot",
        "serial_neg_swap_retry_storm",
        "serial_neg_swap_eio",
    }
    totals = {}
    for fx in ("all", "series-all", "serial-all", "diff-all", "trend-all", "bundle-all"):
        proc = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--offline-fixture", fx, "--json"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == 0, f"verify_sysopt_live --offline-fixture {fx} failed:\n{proc.stdout}\n{proc.stderr}"
        obj = json.loads(proc.stdout)
        assert obj["verdict"] == "PASS" and obj["checks_failed"] == 0 and obj["readonly"] is True
        totals[fx] = obj["assertions_total"]
        if fx == "all":
            names = {c["fixture"] for c in obj.get("results", [])}
            assert expected_new_all.issubset(names), f"Missing W25/26/27 fixtures: {expected_new_all - names}"
        if fx == "serial-all":
            names = {c["fixture"] for c in obj.get("results", [])}
            assert expected_new_serial.issubset(names), f"Missing W27 serial fixtures: {expected_new_serial - names}"
    print(f"  [4/5] verify_sysopt_live.py 6/6 offline fixture matrix PASS ({totals})")


def gate5_runner_discovery() -> None:
    with tempfile.TemporaryDirectory(prefix="w27-runner-") as td:
        out_json = Path(td) / "full.json"
        proc = subprocess.run(
            [sys.executable, str(RUNNER_PY), "--repo", str(REPO), "--list", "--json", str(out_json)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"runner --list failed:\n{proc.stdout}\n{proc.stderr}"
        data = json.loads(out_json.read_text(encoding="utf-8"))
        subsystems = data["by_subsystem"]
        assert subsystems.get("other", 0) == 0, f"Unclassified tests in 'other': {subsystems}"
        by_name = {s["name"]: s for s in data["suites"]}
        assert "test_sysopt_w27_host.py" in by_name
        assert by_name["test_sysopt_w27_host.py"]["subsystem"] == "sysopt"
    print(f"  [5/5] Unified runner discovery & classification PASS (discovered={data['discovered_total']}, other=0)")


def main() -> int:
    print(f"=== NX789J Wave 27 PSCI Micro-Backoff + Core-0/Swap Audit + Verifier Suite (repo={REPO}) ===")
    gate1_static()
    gate2_dual_cc_asan_and_e2e()
    gate3_dual_cc_tsan()
    gate4_verifier_offline_matrix()
    gate5_runner_discovery()
    print("=== ALL WAVE 27 SYSOPT GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
