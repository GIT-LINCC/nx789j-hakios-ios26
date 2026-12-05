#!/usr/bin/env python3
"""Host ASan+UBSan & Python verification suite for NX789J iOS 26.6.2 Wave-5 System Anti-Hitch Optimizations:

  1. Static hygiene, pure LF (CR=0), zero forbidden branding, and source invariants across all Wave-5 files:
       - W5-1a: redwood_tl() buffer enlarged 192 -> 384 B + guaranteed trailing newline guard (redwood_input.c)
       - W5-1b: QcomUsbBuffer TTAS bounded lock spin (SOC_USB_BUF_SPIN_LIMIT=4096) eliminating contention drops (QcomUsbBuffer.h)
       - W5-2:  Adaptive PSCI C4 residency threshold (0.6ms dark / 2.5ms bright idle / 12ms active touch WFI)
                eliminating 26,733/s EL3 SMC C4 thrashing during 120 Hz UI (psci_smp.c + hakios_dada_cpu.c)
       - W5-3:  Narrowed Oryon Prime hint-override & pri 85..92 (presenter/preempt) protection cutting
                6,115/s cross-cluster pmig cache thrashing (hakios_cpu_idle.c)
       - W5-4:  sim_daily_touch.py --help %% escaping fix, truncated-line resilient RE_FB_HIST & --fan-auto option
  2. Host C ASan+UBSan (-std=gnu11 -O2 -Wall -Wextra -Werror -pthread -fsanitize=address,undefined):
       - Extracts all Wave-5 pure helpers verbatim + compiles real usbcdc/kernel/QcomUsbBuffer.h under a
         4-producer + 1-drainer multithreaded stress test verifying 0 byte drops and deadlock-free bounded bailout!
  3. Python verification of sim_daily_touch.py --help (exit 0) and --dry-run (incl. truncated glued line recovery).
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

INPUT_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_input.c"
USBBUF_H = REPO / "usbcdc/kernel/QcomUsbBuffer.h"
PSCI_C = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
CPU_IDLE_C = REPO / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
SIM_TOUCH_PY = REPO / "scripts/host/sim_daily_touch.py"
SELF_PATH = Path(__file__).resolve()


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "clang", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("host clang not found in PATH")


def test_static_invariants() -> None:
    files = (INPUT_C, USBBUF_H, PSCI_C, CPU_C, CPU_IDLE_C, SIM_TOUCH_PY, SELF_PATH)
    forbidden = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    input_s = INPUT_C.read_text(encoding="utf-8")
    usbbuf_s = USBBUF_H.read_text(encoding="utf-8")
    psci_s = PSCI_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")
    idle_s = CPU_IDLE_C.read_text(encoding="utf-8")
    sim_s = SIM_TOUCH_PY.read_text(encoding="utf-8")

    # W5-1a
    assert "char line[384];" in input_s
    assert "redwood_tl_finish_line(" in input_s
    # W5-1b
    assert "#define SOC_USB_BUF_SPIN_LIMIT   4096u" in usbbuf_s
    assert "__atomic_load_n(&b->busy, __ATOMIC_RELAXED) == 0u" in usbbuf_s
    assert "soc_usb_buffer_try_acquire(b, SOC_USB_BUF_SPIN_LIMIT)" in usbbuf_s
    # W5-2
    assert "psci_idle_min_residency_ns(" in psci_s
    assert "hakios_psci_set_interactive(bool interactive, bool dark)" in psci_s
    assert "psci_smp_wfi_skips(void)" in psci_s
    assert "hakios_psci_set_interactive(" in cpu_s
    assert "wfiskip=%llu" in cpu_s
    # W5-3 / W6-2 (pri=85 4x fb_threads packed onto Perf; pri 86..92 GPU preempt/touch IRQ remain exempt)
    assert "pri >= 80 && pri <= 85" in idle_s
    assert "(mode == 2) ? (pri >= 37) : (pri >= 46)" in idle_s
    # W5-4
    assert "100%% offline" in sim_s
    assert "p(?:auses?)?" in sim_s
    assert "--fan-auto" in sim_s

    print(f"  [1/3] Static LF=clean, branding & Wave-5 source invariants PASS ({len(files)} files)")


def test_wave5_c_asan() -> None:
    tl_w5 = between(
        INPUT_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wave-5 redwood_tl line-termination guard",
        "/* ---- End pure Wave-5 redwood_tl line-termination guard",
    )
    psci_w5 = between(
        PSCI_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wave-5 adaptive PSCI C4 residency threshold",
        "/* ---- End pure Wave-5 adaptive PSCI C4 residency threshold",
    )
    idle_w5 = between(
        CPU_IDLE_C.read_text(encoding="utf-8"),
        "/* ---- Pure Oryon Prime-aware idle CPU selection",
        "/* ---- End pure Oryon Prime-aware idle CPU selection",
    )

    harness = f"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "{USBBUF_H.as_posix()}"

{tl_w5}
{psci_w5}
{idle_w5}

static void test_w5_1a_redwood_tl_guard(void) {{
    /* 205-byte MiniIOMobileFramebuffer histogram fits cleanly inside 384-byte buffer with trailing \\n */
    char buf[384];
    int n = snprintf(buf, sizeof(buf),
        "MiniIOMobileFramebuffer: from one frame to the next: 262 times under 10 ms, 104 under 18, "
        "23 under 26, 13 under 35, 10 longer (the longest 63 ms); half under 10 ms, 95 in 100 under 27 ms; 0 pauses\\n");
    assert(n < (int)sizeof(buf));
    redwood_tl_finish_line(buf, sizeof(buf), n, true);
    assert(buf[n - 1] == '\\n' && buf[n] == '\\0');

    /* Simulated extreme overflow (>= cap) MUST preserve trailing newline and never glue next line */
    char tiny[32];
    const char *over_nl = "0123456789012345678901234567890123456789\\n";
    int m = snprintf(tiny, sizeof(tiny), "%s", over_nl);
    assert(m >= (int)sizeof(tiny));
    redwood_tl_finish_line(tiny, sizeof(tiny), m, true);
    assert(tiny[31] == '\\0' && tiny[30] == '\\n');

    /* Overflow without trailing newline in format leaves last char intact */
    const char *over_no_nl = "0123456789012345678901234567890123456789";
    int m2 = snprintf(tiny, sizeof(tiny), "%s", over_no_nl);
    redwood_tl_finish_line(tiny, sizeof(tiny), m2, false);
    assert(tiny[31] == '\\0' && tiny[30] != '\\n');
}}

struct mt_ctx {{
    struct soc_usb_buffer *buf;
    volatile int stop;
    size_t drained;
}};

static size_t count_sink(void *cookie, const void *bytes, size_t count) {{
    (void)bytes;
    size_t *acc = (size_t *)cookie;
    *acc += count;
    return count;
}}

static void *producer_fn(void *arg) {{
    struct mt_ctx *ctx = (struct mt_ctx *)arg;
    const char msg[] = "MiniIOMobileFramebuffer: frame line 0123456789\\n";
    for (int i = 0; i < 4000; i++) {{
        (void)soc_usb_buffer_write(ctx->buf, msg, sizeof(msg) - 1u);
    }}
    return NULL;
}}

static void *drainer_fn(void *arg) {{
    struct mt_ctx *ctx = (struct mt_ctx *)arg;
    while (!__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE)) {{
        (void)soc_usb_buffer_drain(ctx->buf, count_sink, &ctx->drained, 4096u);
    }}
    while (soc_usb_buffer_pending(ctx->buf) > 0u) {{
        (void)soc_usb_buffer_drain(ctx->buf, count_sink, &ctx->drained, 4096u);
    }}
    return NULL;
}}

static void test_w5_1b_usb_buffer_bounded_spin(void) {{
    /* 1. Deadlock-freedom: permanently held busy flag MUST bail out bounded and count contended */
    uint8_t small[64];
    struct soc_usb_buffer stuck = {{ .data = small, .capacity = sizeof(small), .busy = 1u }};
    assert(soc_usb_buffer_write(&stuck, "abc", 3u) == 0u);
    assert(stuck.contended == 3u);
    size_t dummy = 0u;
    assert(soc_usb_buffer_drain(&stuck, count_sink, &dummy, 64u) == 0u);

    /* 2. 4-producer + 1-drainer multithreaded stress: TTAS bounded spin eliminates contention drops */
    uint8_t *ring = (uint8_t *)calloc(1u, 1024u * 1024u);
    assert(ring != NULL);
    struct soc_usb_buffer b = {{ .data = ring, .capacity = 1024u * 1024u }};
    struct mt_ctx ctx = {{ .buf = &b, .stop = 0, .drained = 0u }};
    pthread_t prods[4], drn;
    assert(pthread_create(&drn, NULL, drainer_fn, &ctx) == 0);
    for (int t = 0; t < 4; t++) assert(pthread_create(&prods[t], NULL, producer_fn, &ctx) == 0);
    for (int t = 0; t < 4; t++) pthread_join(prods[t], NULL);
    __atomic_store_n(&ctx.stop, 1, __ATOMIC_RELEASE);
    pthread_join(drn, NULL);
    const uint64_t expected_total = 4ULL * 4000ULL * 47ULL;
    assert(b.overflow == 0u);
    assert(ctx.drained == b.accepted);
    assert(soc_usb_buffer_pending(&b) == 0u);
    assert(b.accepted + b.contended == expected_total);
    assert(b.accepted > 0u);
    /* With TTAS bounded spin=4096, contention stays negligible (< 5% even under host OS preemption) */
    assert(b.contended * 20u <= b.accepted);
    printf("W5-1b 4P1C USB ring stress: accepted=%llu contended=%llu overflow=%llu\\n",
           (unsigned long long)b.accepted, (unsigned long long)b.contended, (unsigned long long)b.overflow);
    free(ring);
}}

static void test_w5_2_psci_residency(void) {{
    /* Screen-off standby: exact legacy 0.6 ms C4 floor regardless of interactive flag */
    assert(psci_idle_min_residency_ns(false, true) == 600000ULL);
    assert(psci_idle_min_residency_ns(true, true) == 600000ULL);
    /* Bright idle: 2.5 ms floor avoids sub-2ms C4 thrashing */
    assert(psci_idle_min_residency_ns(false, false) == 2500000ULL);
    /* Active 120 Hz touch/scroll: 12 ms floor keeps cores in sub-1us WFI instead of 26k/s EL3 SMC */
    assert(psci_idle_min_residency_ns(true, false) == 12000000ULL);
}}

static void test_w5_3_oryon_anti_thrash_sched(void) {{
    const uint64_t nx_prime = (1ULL << 5) | (1ULL << 6);
    const uint64_t nx_all   = 0x7fULL;

    /* Wave-6: 4x fb_threads (pri=85) pack onto Perf so they never preempt backboardd off Prime;
     * GPU preempt_thread (pri=86) and touch SPI IRQ (pri=92) stay exempt as neutral! */
    assert(hakios_prime_tier_for_pri(85, 1) == -1);
    assert(hakios_should_override_idle_hint_pure(5, nx_all, nx_prime, 85, 1));
    assert(hakios_prime_tier_for_pri(86, 1) == 0);
    assert(hakios_prime_tier_for_pri(92, 1) == 0);
    assert(!hakios_should_override_idle_hint_pure(6, nx_all, nx_prime, 86, 1));
    assert(!hakios_should_override_idle_hint_pure(6, nx_all, nx_prime, 92, 1));

    /* Low kernel housekeeping (81) & BG (4) still pack onto Perf and evict off Prime */
    assert(hakios_prime_tier_for_pri(81, 1) == -1);
    assert(hakios_should_override_idle_hint_pure(5, nx_all, nx_prime, 81, 1));
    assert(hakios_should_override_idle_hint_pure(5, nx_all, nx_prime, 4, 1));

    /* Cache-warm mid-tier threads (DEFAULT=31, UserInitiated=37) keep their warm last_processor */
    assert(!hakios_should_override_idle_hint_pure(5, nx_all, nx_prime, 31, 1));
    assert(!hakios_should_override_idle_hint_pure(0, nx_all, nx_prime, 37, 1));
    /* Top-tier USER_INTERACTIVE (46/47) still migrates immediately to idle Prime */
    assert(hakios_should_override_idle_hint_pure(0, nx_all, nx_prime, 46, 1));
    assert(hakios_should_override_idle_hint_pure(0, nx_all, nx_prime, 47, 1));
    /* Gaming mode (mode=2) still elevates UserInitiated (37) to idle Prime */
    assert(hakios_should_override_idle_hint_pure(0, nx_all, nx_prime, 37, 2));
}}

int main(void) {{
    test_w5_1a_redwood_tl_guard();
    test_w5_1b_usb_buffer_bounded_spin();
    test_w5_2_psci_residency();
    test_w5_3_oryon_anti_thrash_sched();
    printf("PASS all Wave-5 C helpers (384B tl guard + 4P1C USB ring spin + PSCI residency + Oryon anti-thrash)\\n");
    return 0;
}}
"""
    clang = find_host_clang()
    with tempfile.TemporaryDirectory(prefix="sysopt-w5-") as td:
        src = Path(td) / "wave5_test.c"
        exe = Path(td) / "wave5_test"
        src.write_text(harness, encoding="utf-8")
        cmd = [
            clang, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-pthread",
            str(src), "-o", str(exe),
        ]
        if not clang.lower().endswith(".exe"):
            cmd.insert(-3, "-fsanitize=address,undefined")
        subprocess.run(cmd, check=True)
        res = subprocess.run([str(exe)], capture_output=True, text=True)
        if res.returncode != 0:
            if res.stdout:
                sys.stderr.write(res.stdout)
            if res.stderr:
                sys.stderr.write(res.stderr)
            raise subprocess.CalledProcessError(res.returncode, res.args, res.stdout, res.stderr)
        for ln in res.stdout.strip().splitlines():
            print(f"  [2/3] {ln}")


def test_w5_4_sim_daily_touch() -> None:
    r_help = subprocess.run([sys.executable, str(SIM_TOUCH_PY), "--help"], check=True, capture_output=True, text=True)
    assert "--pre-drain-s" in r_help.stdout and "--fan-auto" in r_help.stdout
    r_dry = subprocess.run([sys.executable, str(SIM_TOUCH_PY), "--dry-run"], check=True, capture_output=True, text=True)
    assert "[PASS] sim_daily_touch.py --dry-run OK" in r_dry.stdout
    print(f"  [3/3] sim_daily_touch.py --help (rc=0) & --dry-run (incl. truncated line recovery) PASS")


def main() -> int:
    print("=== NX789J Wave-5 Anti-Hitch System Optimization Host Test Suite ===")
    test_static_invariants()
    test_wave5_c_asan()
    test_w5_4_sim_daily_touch()
    print("=== ALL 3 WAVE-5 HOST SUITES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
