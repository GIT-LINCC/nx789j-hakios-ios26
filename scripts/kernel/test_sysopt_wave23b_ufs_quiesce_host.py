#!/usr/bin/env python3
"""Wave 23b P0 Host Regression Suite: UFS Quiesce Atomic-Context Panic Fix & Runner Enrollment.

Verifies the live panic hotfix for:
  panic(cpu 0): Attempt to take mutex (_ufs_power_lock) with preemption disabled (2)
  call stack: _gic_irq_handler -> _psci_smp_stop_here -> _loader_return
              -> _redwood_ufs_close -> _ufshc_power_quiesce -> _ufshc_v24_on_quiesce

Gates:
  [1/4] Static hygiene (pure LF, FP_ARITH=0, atomic-branch zero-lock/RPMh/sleep/printf audit)
  [2/4] Dual-compiler (clang + gcc) ASan+UBSan functional & negative harness on REAL production code
  [3/4] Dual-compiler (clang + gcc) TSan concurrency stress (setarch -R)
  [4/4] Unified runner enrollment (test_cam_m3_udc_dehaze_rpc_host.py + Wave 23b auto-enrollment)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
UFSHC_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s


def find_compilers() -> list[str]:
    out: list[str] = []
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "clang", "gcc"):
        p = cand if Path(cand).is_file() else shutil.which(cand)
        if not p:
            continue
        rp = str(Path(p).resolve())
        if rp not in [str(Path(x).resolve()) for x in out]:
            base = Path(p).name
            if base.startswith("clang") and any(Path(x).name.startswith("clang") for x in out):
                continue
            if base.startswith("gcc") and any(Path(x).name.startswith("gcc") for x in out):
                continue
            out.append(p)
    assert out, "No host C compiler (clang/gcc) found"
    return out


def compile_and_run_c(
    cc: str,
    src_text: str,
    extra_flags: list[str],
    expect: str,
    tag: str,
    disable_aslr: bool = False,
) -> None:
    with tempfile.TemporaryDirectory(prefix=f"w23b-{tag}-") as td:
        src = Path(td) / f"{tag}.c"
        exe = Path(td) / tag
        src.write_text(src_text, encoding="utf-8")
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


def gate1_static() -> None:
    for p in (UFSHC_C, RUNNER_PY, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"
        raw.decode("utf-8")

    ufs_s = UFSHC_C.read_text(encoding="utf-8")
    ufs_nc = strip_c_comments(ufs_s)

    assert "#include <machine/machine_routines.h>" in ufs_nc
    assert "extern int get_preemption_level(void);" in ufs_nc

    w23b_pure = between(
        ufs_s,
        "/* ---- Pure v58-w23b UFS quiesce atomic-context safety helpers ---- */",
        "/* ---- End pure v58-w23b UFS quiesce atomic-context safety helpers ---- */",
    )
    w23b_nc = strip_c_comments(w23b_pure)
    assert "float" not in w23b_nc and "double" not in w23b_nc, "FP_ARITH=0 violation in w23b pure helpers"
    assert "ufs_v24_quiesce_is_atomic(" in w23b_nc
    assert "ufs_v24_quiesce_can_cancel_call(" in w23b_nc

    pq_fn = between(ufs_s, "void\nufshc_power_quiesce(void)\n{", "\nstatic int\nsysctl_nx789j_ufs_power(")
    pq_nc = strip_c_comments(pq_fn)
    assert "__atomic_store_n(&ufs_power_quiesced, true, __ATOMIC_RELEASE)" in pq_nc
    assert "ufshc_v24_quiesce_can_cancel_call" in pq_nc

    q_fn = between(ufs_s, "void\nufshc_v24_on_quiesce(void)\n{", "\nint\nufshc_v24_sysctl_append(")
    q_nc = strip_c_comments(q_fn)
    assert "ufs_v24_quiesce_is_atomic(get_preemption_level(), ml_get_interrupts_enabled())" in q_nc

    # Strict negative audit on the atomic branch of ufshc_v24_on_quiesce()
    atomic_branch = between(q_nc, "if (atomic_ctx)", "return;")
    for forbidden in (
        "lck_mtx_lock",
        "lck_mtx_unlock",
        "hakios_rpmh_",
        "ufs_v24_apply_upscale_locked",
        "ufs_v24_rcg_write_cfg",
        "sleep_us",
        "IOSleep",
        "printf",
        "hc_say",
        "thread_call_cancel",
    ):
        assert forbidden not in atomic_branch, f"FORBIDDEN {forbidden!r} inside atomic branch of ufshc_v24_on_quiesce()"
    assert "ufshc_v24_drain_doorbells_nolock();" in atomic_branch
    assert "ufshc_v24_restore_ah8_nolock();" in atomic_branch

    # Strict negative audit on redwood_ufs_quiesce()
    rw_q = ufs_s[ufs_s.index("void\nredwood_ufs_quiesce(void)"):]
    rw_q_nc = strip_c_comments(rw_q)
    for forbidden in ("lck_mtx_lock", "hakios_rpmh_", "sleep_us", "IOSleep", "printf(", "thread_call_cancel"):
        assert forbidden not in rw_q_nc, f"FORBIDDEN {forbidden!r} inside redwood_ufs_quiesce()"

    print("  [1/4] Static hygiene & atomic-context negative audit PASS")


def gate2_dual_cc_asan_ubsan() -> None:
    ufs_s = UFSHC_C.read_text(encoding="utf-8")

    w23b_pure = between(
        ufs_s,
        "/* ---- Pure v58-w23b UFS quiesce atomic-context safety helpers ---- */",
        "/* ---- End pure v58-w23b UFS quiesce atomic-context safety helpers ---- */",
    )
    pq_fn = between(
        ufs_s,
        "void\nufshc_power_quiesce(void)\n{",
        "\nstatic int\nsysctl_nx789j_ufs_power(",
    )
    drain_and_ah8 = between(
        ufs_s,
        "static void\nufshc_v24_drain_doorbells_nolock(void)\n{",
        "\nvoid\nufshc_v24_on_resident(",
    )
    on_io_err_fn = between(
        ufs_s,
        "bool\nufshc_v24_on_io_error(uint64_t status)\n{",
        "\nvoid\nufshc_v24_on_idle_locked(",
    )
    on_quiesce_fn = between(
        ufs_s,
        "void\nufshc_v24_on_quiesce(void)\n{",
        "\nint\nufshc_v24_sysctl_append(",
    )
    can_cancel_fn = between(
        ufs_s,
        "bool\nufshc_v24_quiesce_can_cancel_call(void)\n{",
        "\nstatic int\nsysctl_nx789j_ufs_dark_hold_ms(",
    )

    harness = (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uintptr_t vm_offset_t;
typedef void *thread_call_t;

#define UFSHC_UTRLDBR   0x58u
#define UFSHC_UTMRLDBR  0x78u
#define UFSHC_AHIT      0x18u
#define UFSHC_UFS_AH8_CFG 0x1e8u

#define os_atomic_load(p, m) __atomic_load_n((p), __ATOMIC_ACQUIRE)

/* Simulated XNU execution context */
static int mock_preempt_lvl = 0;
static bool mock_irqs_en = true;

int get_preemption_level(void) { return mock_preempt_lvl; }
static bool ml_get_interrupts_enabled(void) { return mock_irqs_en; }

/* Counters & strict panic-on-violation assertions (mirrors XNU lock_mtx.c:184) */
static int ufs_power_lock = 0;
static int locks_held = 0;
static unsigned mtx_lock_calls = 0;
static unsigned mtx_unlock_calls = 0;
static unsigned cancel_calls = 0;
static unsigned upscale_calls = 0;
static unsigned hc_say_calls = 0;
static unsigned yield_calls = 0;

static void lck_mtx_lock(int *l) {
    /* Exact replica of XNU lock_mtx.c:184 panic condition */
    assert(mock_preempt_lvl == 0 && "PANIC: Attempt to take mutex with preemption disabled");
    assert(mock_irqs_en && "PANIC: Attempt to take mutex with interrupts disabled");
    assert(*l == 0);
    *l = 1;
    locks_held++;
    mtx_lock_calls++;
}

static void lck_mtx_unlock(int *l) {
    assert(*l == 1);
    *l = 0;
    locks_held--;
    mtx_unlock_calls++;
}

static bool thread_call_cancel(thread_call_t c) {
    assert(c != NULL);
    assert(mock_preempt_lvl == 0 && mock_irqs_en && "PANIC: thread_call_cancel in atomic context");
    cancel_calls++;
    return true;
}

static void hc_say(const char *fmt, ...) {
    (void)fmt;
    assert(mock_preempt_lvl == 0 && mock_irqs_en && "hc_say called in atomic context");
    hc_say_calls++;
}

/* Simulated UFS MMIO & clock */
static uint64_t fake_us = 1000000ULL;
static uint32_t reg_utrldbr = 0u;
static uint32_t reg_utmrldbr = 0u;
static uint32_t reg_ahit = 0u;
static uint32_t reg_ah8_cfg = 0u;
static unsigned clear_db_after_yields = 0u;
static bool db_stuck = false;
static unsigned ah8_mmio_writes = 0u;

static uint64_t mach_absolute_time(void) { return fake_us; }
static uint64_t hc_us_since(uint64_t t0) { return fake_us - t0; }

static void mock_arm_yield(void) {
    yield_calls++;
    fake_us += 1000ULL; /* +1 ms per simulated yield */
    if (!db_stuck && clear_db_after_yields > 0u && yield_calls >= clear_db_after_yields) {
        reg_utrldbr = 0u;
        reg_utmrldbr = 0u;
    }
}
#define __builtin_arm_yield() mock_arm_yield()

static uint32_t ufs_v24_hc_rd(uint32_t reg) {
    switch (reg) {
    case UFSHC_UTRLDBR:   return reg_utrldbr;
    case UFSHC_UTMRLDBR:  return reg_utmrldbr;
    case UFSHC_AHIT:      return reg_ahit;
    case UFSHC_UFS_AH8_CFG: return reg_ah8_cfg;
    default:              return 0u;
    }
}

static void ufs_v24_hc_wr(uint32_t reg, uint32_t val) {
    if (reg == UFSHC_AHIT) {
        reg_ahit = val;
        ah8_mmio_writes++;
    } else if (reg == UFSHC_UFS_AH8_CFG) {
        reg_ah8_cfg = val;
        ah8_mmio_writes++;
    }
}

/* State matching redwood_ufshc.c */
static bool ufs_power_enabled = true;
static volatile bool ufs_power_quiesced = false;
static int dummy_idle_call_obj = 1;
static thread_call_t ufs_idle_call = &dummy_idle_call_obj;

static vm_offset_t ufs_v24_hc = (vm_offset_t)0x1000u;
static bool ufs_v24_scale_ready = true;
static uint32_t ufs_v24_scaled_down = 0u;
static uint64_t ufs_v24_scale_dn = 0u;
static uint32_t ufs_v24_io_err_latch = 0u;
static bool ufs_v24_hold_pending = false;
static bool ufs_v24_ah8_ready = true;
static volatile bool ufs_v24_ah8_active = false;
static uint32_t ufs_v24_boot_ahit = 0x0u;
static uint32_t ufs_v24_boot_ah8_cfg = 0x0u;
static uint32_t ufs_v24_cur_ahit = 0x0u;

static void ufs_v24_apply_upscale_locked(bool force_full) {
    assert(mock_preempt_lvl == 0 && mock_irqs_en && "PANIC: RPMh/RCG upscale called in atomic context");
    assert(ufs_power_lock == 1 && "upscale called without ufs_power_lock");
    if (force_full && __atomic_load_n(&ufs_v24_scaled_down, __ATOMIC_ACQUIRE) != 0u) {
        __atomic_store_n(&ufs_v24_scaled_down, 0u, __ATOMIC_RELEASE);
        upscale_calls++;
    }
}

/* Forward declarations matching weak hooks in redwood_ufshc.c */
extern bool ufshc_v24_quiesce_can_cancel_call(void) __attribute__((weak));
extern void ufshc_v24_on_quiesce(void) __attribute__((weak));

"""
        + pq_fn + "\n"
        + w23b_pure + "\n"
        + drain_and_ah8 + "\n"
        + on_io_err_fn + "\n"
        + on_quiesce_fn + "\n"
        + can_cancel_fn + "\n"
        + r"""
static void reset_state(bool dark_scaled, bool ah8_armed, uint32_t db_utrl, uint32_t db_utmrl) {
    ufs_power_enabled = true;
    ufs_power_quiesced = false;
    ufs_idle_call = &dummy_idle_call_obj;
    ufs_v24_hc = (vm_offset_t)0x1000u;
    ufs_v24_scale_ready = true;
    ufs_v24_scaled_down = dark_scaled ? 1u : 0u;
    ufs_v24_scale_dn = dark_scaled ? 5u : 0u;
    ufs_v24_io_err_latch = 0u;
    ufs_v24_hold_pending = true;
    ufs_v24_ah8_ready = true;
    ufs_v24_ah8_active = ah8_armed;
    ufs_v24_boot_ahit = 0x0u;
    ufs_v24_boot_ah8_cfg = 0x10u;
    ufs_v24_cur_ahit = ah8_armed ? 0x0805u : 0x0u;
    reg_ahit = ufs_v24_cur_ahit;
    reg_ah8_cfg = ah8_armed ? 0x11u : 0x10u;
    reg_utrldbr = db_utrl;
    reg_utmrldbr = db_utmrl;
    clear_db_after_yields = 0u;
    db_stuck = false;
    mtx_lock_calls = 0;
    mtx_unlock_calls = 0;
    cancel_calls = 0;
    upscale_calls = 0;
    hc_say_calls = 0;
    yield_calls = 0;
    ah8_mmio_writes = 0;
    fake_us = 2000000ULL;
    assert(locks_held == 0);
}

int main(void) {
    /* 1. Exhaustive pure helper truth table */
    int lvls[] = { -1, 0, 1, 2, 3 };
    for (unsigned i = 0; i < 5u; i++) {
        for (int irq = 0; irq <= 1; irq++) {
            bool expect_atomic = (lvls[i] != 0) || (irq == 0);
            assert(ufs_v24_quiesce_is_atomic(lvls[i], irq != 0) == expect_atomic);
            assert(ufs_v24_quiesce_can_cancel_call(lvls[i], irq != 0) == !expect_atomic);
        }
    }

    /* 2. Exact live panic repro: _gic_irq_handler -> _psci_smp_stop_here -> _loader_return
     *    preempt_lvl=2, irqs_en=false (and also preempt_lvl=2, irqs_en=true) while dark-scaled + AH8 armed */
    for (int irq = 0; irq <= 1; irq++) {
        reset_state(true, true, 0x00000003u, 0x0u);
        clear_db_after_yields = 3u;
        mock_preempt_lvl = 2;
        mock_irqs_en = (irq != 0);

        ufshc_power_quiesce();

        assert(ufs_power_quiesced == true);
        assert(ufs_v24_hold_pending == false);
        assert(mtx_lock_calls == 0u && mtx_unlock_calls == 0u && locks_held == 0);
        assert(cancel_calls == 0u);
        assert(upscale_calls == 0u);
        assert(hc_say_calls == 0u);
        assert(yield_calls == 3u);
        assert(reg_utrldbr == 0u && reg_utmrldbr == 0u);
        /* AH8 cleanly restored via pure MMIO */
        assert(ufs_v24_ah8_active == false);
        assert(reg_ahit == ufs_v24_boot_ahit && reg_ah8_cfg == ufs_v24_boot_ah8_cfg);
        assert(ah8_mmio_writes == 2u);
        /* VF pair strictly preserved (SVS + 201.5 MHz kept intact; no RCG raise without voltage) */
        assert(ufs_v24_scaled_down == 1u);
    }

    /* 3. Other atomic contexts: (preempt=0, irqs=false) and (preempt=1, irqs=true) */
    {
        int p_cases[2] = { 0, 1 };
        bool i_cases[2] = { false, true };
        for (int k = 0; k < 2; k++) {
            reset_state(true, true, 0x0u, 0x1u);
            clear_db_after_yields = 2u;
            mock_preempt_lvl = p_cases[k];
            mock_irqs_en = i_cases[k];

            ufshc_power_quiesce();

            assert(ufs_power_quiesced == true);
            assert(ufs_v24_hold_pending == false);
            assert(mtx_lock_calls == 0u && cancel_calls == 0u && upscale_calls == 0u);
            assert(yield_calls == 2u);
            assert(ufs_v24_ah8_active == false && reg_ahit == ufs_v24_boot_ahit);
        }
    }

    /* 4. Bounded 50 ms doorbell drain timeout when controller doorbell never clears */
    reset_state(true, true, 0xffffffffu, 0x0u);
    db_stuck = true;
    mock_preempt_lvl = 2;
    mock_irqs_en = false;
    ufshc_power_quiesce();
    assert(yield_calls == 50u); /* 50 * 1ms == 50000 us exact bound */
    assert(mtx_lock_calls == 0u && cancel_calls == 0u && upscale_calls == 0u);
    /* Must NOT write AHIT/AH8_CFG while doorbell is still non-zero */
    assert(ah8_mmio_writes == 0u && ufs_v24_ah8_active == true);

    /* 5. Normal preemptible shutdown (preempt=0, irqs=true): locked upscale + cancel + AH8 restore */
    reset_state(true, true, 0x00000001u, 0x0u);
    clear_db_after_yields = 1u;
    mock_preempt_lvl = 0;
    mock_irqs_en = true;
    ufshc_power_quiesce();
    assert(ufs_power_quiesced == true);
    assert(ufs_v24_hold_pending == false);
    assert(cancel_calls == 1u);
    assert(mtx_lock_calls == 1u && mtx_unlock_calls == 1u && locks_held == 0);
    assert(upscale_calls == 1u && ufs_v24_scaled_down == 0u);
    assert(ufs_v24_ah8_active == false && reg_ahit == ufs_v24_boot_ahit);

    /* 6. Real dual-CPU handoff sequence:
     *    CPU 3 (preempt=0, irqs=true) -> loader_return() -> redwood_ufs_close() -> ufshc_power_quiesce()
     *    CPU 0 (IRQ handler, preempt=2, irqs=false) -> psci_smp_stop_here() -> loader_return() -> ufshc_power_quiesce() */
    reset_state(true, true, 0x0u, 0x0u);
    mock_preempt_lvl = 0;
    mock_irqs_en = true;
    ufshc_power_quiesce();
    assert(cancel_calls == 1u && mtx_lock_calls == 1u && upscale_calls == 1u && ufs_v24_scaled_down == 0u);
    assert(ufs_v24_ah8_active == false);

    mock_preempt_lvl = 2;
    mock_irqs_en = false;
    ufshc_power_quiesce();
    /* Zero extra locks, zero extra cancels, zero extra upscales, zero MMIO writes on idempotent second pass */
    assert(cancel_calls == 1u && mtx_lock_calls == 1u && upscale_calls == 1u && ah8_mmio_writes == 2u);
    assert(locks_held == 0);

    /* 7. Negative test: ufshc_v24_on_io_error must NEVER acquire mutex in atomic context */
    reset_state(true, true, 0x0u, 0x0u);
    mock_preempt_lvl = 1;
    mock_irqs_en = true;
    assert(ufshc_v24_on_io_error(0xdeadULL) == false);
    assert(mtx_lock_calls == 0u && ufs_v24_io_err_latch == 0u);

    mock_preempt_lvl = 0;
    mock_irqs_en = false;
    assert(ufshc_v24_on_io_error(0xdeadULL) == false);
    assert(mtx_lock_calls == 0u && ufs_v24_io_err_latch == 0u);

    /* Preemptible io_error latches normally */
    mock_preempt_lvl = 0;
    mock_irqs_en = true;
    assert(ufshc_v24_on_io_error(0xdeadULL) == true);
    assert(mtx_lock_calls == 1u && mtx_unlock_calls == 1u && locks_held == 0);
    assert(ufs_v24_io_err_latch == 1u && ufs_v24_scaled_down == 0u && hc_say_calls == 1u);

    printf("W23B_UFS_QUIESCE_ASAN_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    for cc in compilers:
        compile_and_run_c(
            cc,
            harness,
            ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            "W23B_UFS_QUIESCE_ASAN_PASS",
            f"asan-{Path(cc).name}",
        )
    print(f"  [2/4] Dual-compiler ASan+UBSan functional & negative harness PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_dual_cc_tsan() -> None:
    ufs_s = UFSHC_C.read_text(encoding="utf-8")
    w23b_pure = between(
        ufs_s,
        "/* ---- Pure v58-w23b UFS quiesce atomic-context safety helpers ---- */",
        "/* ---- End pure v58-w23b UFS quiesce atomic-context safety helpers ---- */",
    )

    harness = (
        r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
"""
        + w23b_pure
        + r"""
static pthread_mutex_t g_ufs_mtx = PTHREAD_MUTEX_INITIALIZER;
static volatile bool g_quiesced = false;
static bool g_hold_pending = false;
static volatile bool g_ah8_active = false;
static uint32_t g_mmio_ahit = 0u;
static uint32_t g_mmio_cfg = 0u;

static void *worker_idle_cb(void *arg) {
    (void)arg;
    for (int i = 0; i < 6000; i++) {
        if (__atomic_load_n(&g_quiesced, __ATOMIC_ACQUIRE)) {
            continue;
        }
        pthread_mutex_lock(&g_ufs_mtx);
        if (!__atomic_load_n(&g_quiesced, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&g_hold_pending, (i & 1) != 0, __ATOMIC_RELEASE);
            __atomic_store_n(&g_ah8_active, (i & 1) == 0, __ATOMIC_RELEASE);
            __atomic_store_n(&g_mmio_ahit, (i & 1) == 0 ? 0x0805u : 0u, __ATOMIC_RELAXED);
        }
        pthread_mutex_unlock(&g_ufs_mtx);
    }
    return NULL;
}

static void *worker_busy(void *arg) {
    (void)arg;
    for (int i = 0; i < 6000; i++) {
        if (__atomic_load_n(&g_quiesced, __ATOMIC_ACQUIRE)) {
            continue;
        }
        pthread_mutex_lock(&g_ufs_mtx);
        if (!__atomic_load_n(&g_quiesced, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&g_hold_pending, false, __ATOMIC_RELEASE);
            __atomic_store_n(&g_ah8_active, false, __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&g_ufs_mtx);
    }
    return NULL;
}

static void *worker_atomic_quiesce(void *arg) {
    (void)arg;
    for (int i = 0; i < 2000; i++) {
        bool atomic_ctx = ufs_v24_quiesce_is_atomic((i & 1) ? 2 : 0, (i & 2) != 0);
        if (atomic_ctx) {
            /* Lockless atomic quiesce path */
            __atomic_store_n(&g_quiesced, true, __ATOMIC_RELEASE);
            __atomic_store_n(&g_hold_pending, false, __ATOMIC_RELEASE);
            if (__atomic_load_n(&g_ah8_active, __ATOMIC_ACQUIRE)) {
                __atomic_store_n(&g_mmio_ahit, 0u, __ATOMIC_RELAXED);
                __atomic_store_n(&g_mmio_cfg, 0x10u, __ATOMIC_RELAXED);
                __atomic_store_n(&g_ah8_active, false, __ATOMIC_RELEASE);
            }
        } else {
            pthread_mutex_lock(&g_ufs_mtx);
            __atomic_store_n(&g_quiesced, false, __ATOMIC_RELEASE);
            __atomic_store_n(&g_hold_pending, false, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&g_ufs_mtx);
        }
    }
    __atomic_store_n(&g_quiesced, true, __ATOMIC_RELEASE);
    __atomic_store_n(&g_hold_pending, false, __ATOMIC_RELEASE);
    return NULL;
}

int main(void) {
    pthread_t t1, t2, t3;
    assert(pthread_create(&t1, NULL, worker_idle_cb, NULL) == 0);
    assert(pthread_create(&t2, NULL, worker_busy, NULL) == 0);
    assert(pthread_create(&t3, NULL, worker_atomic_quiesce, NULL) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_join(t3, NULL);
    assert(__atomic_load_n(&g_quiesced, __ATOMIC_ACQUIRE) == true);
    assert(__atomic_load_n(&g_hold_pending, __ATOMIC_ACQUIRE) == false);
    printf("W23B_UFS_QUIESCE_TSAN_PASS\n");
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
            "W23B_UFS_QUIESCE_TSAN_PASS",
            f"tsan-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [3/4] Dual-compiler TSan concurrency stress PASS ({', '.join(Path(c).name for c in compilers)})")


def gate4_runner_enrollment() -> None:
    with tempfile.TemporaryDirectory(prefix="w23b-runner-") as td:
        full_json = Path(td) / "full.json"
        fast_json = Path(td) / "fast.json"
        core_json = Path(td) / "core.json"

        for args, out in (
            (["--list"], full_json),
            (["--fast", "--list"], fast_json),
            (["--tier", "core", "--list"], core_json),
        ):
            subprocess.run(
                [sys.executable, str(RUNNER_PY), "--repo", str(REPO), *args, "--json", str(out)],
                capture_output=True,
                text=True,
                check=True,
            )

        full_d = json.loads(full_json.read_text(encoding="utf-8"))
        fast_d = json.loads(fast_json.read_text(encoding="utf-8"))
        core_d = json.loads(core_json.read_text(encoding="utf-8"))

        assert full_d["by_subsystem"].get("other", 0) == 0, f"Unclassified suites in 'other': {full_d['by_subsystem']}"
        assert 5 <= fast_d["selected_total"] <= 20, f"Fast tier budget exceeded: {fast_d['selected_total']}"

        core_by_name = {s["name"]: s for s in core_d["suites"]}
        assert "test_cam_m3_udc_dehaze_rpc_host.py" in core_by_name, "test_cam_m3_udc_dehaze_rpc_host.py not in core tier"
        assert core_by_name["test_cam_m3_udc_dehaze_rpc_host.py"]["subsystem"] == "cam"
        assert core_by_name["test_cam_m3_udc_dehaze_rpc_host.py"]["needs_repo_arg"] is False

        assert "test_sysopt_wave23b_ufs_quiesce_host.py" in core_by_name, "Wave 23b suite not auto-enrolled in core tier"
        assert core_by_name["test_sysopt_wave23b_ufs_quiesce_host.py"]["subsystem"] == "sysopt"

    print(
        f"  [4/4] Unified runner enrollment PASS (discovered={full_d['discovered_total']}, "
        f"fast={fast_d['selected_total']}, core={core_d['selected_total']}, other=0)"
    )


def main() -> int:
    print(f"=== NX789J Wave 23b UFS Quiesce Atomic-Context Panic Fix Suite (repo={REPO}) ===")
    gate1_static()
    gate2_dual_cc_asan_ubsan()
    gate3_dual_cc_tsan()
    gate4_runner_enrollment()
    print("=== ALL WAVE 23B UFS QUIESCE GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
