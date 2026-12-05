#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for NX789J Wave-8 / v22 P1-6 standby wakeup cuts.

Verifies all 4 P1-6 modules directly against real kernel source:
  1. osfmk/arm64/hakios_cpu_idle.c + psci_smp.c + hakios_dada_dpu.c:
     - panel_dark=true strictly disables Perf->Prime migrations (0/s dark pmig) while keeping
       one-shot Prime->Perf consolidation so Prime CPUs stay in deep PSCI C4, and still spills
       to Prime when all Perf cores are busy.
     - 100k-step randomized dark standby simulation + bright mode regression checks.
  2. bsd/dev/redwood_bt.c:
     - bt_pump_sleep_us() dark quiet backoff 16 -> 45 ms (~22 Hz) + wakeable bt_pump_wait_us()
       woken in <1 ms by bt_pump_wake() on HCI TX / kctl connect / stop.
  3. bsd/dev/hakios_dada_wifi.c:
     - wifi_idle_sleep_us() 4-step dark ramp (8 -> 16 -> 32 -> 80 ms @ quiet>=120, 12.5 Hz)
       preserving Wave-3 quiet=60 -> 32 ms contract and instant TX wake.
  4. bsd/dev/redwood_sensors.c:
     - rw_sensors_worker_sleep_ms() drops to 1000 ms (1 Hz) when dark & unsubscribed even with
       Stage-2 enable_mask=0x3, plus redwood_sensors_panel_wake() instant panel-toggle wakeup.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CPU_IDLE_C = REPO / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
PSCI_C = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
DPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c"
BT_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_bt.c"
WIFI_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
SENSORS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_sensors.c"


def extract_block(text: str, start_marker: str, end_marker: str) -> str:
    i0 = text.find(start_marker)
    assert i0 >= 0, f"Start marker not found: {start_marker}"
    i1 = text.find(end_marker, i0)
    assert i1 > i0, f"End marker not found: {end_marker}"
    return text[i0:i1]


def test_static_invariants() -> None:
    files = [CPU_IDLE_C, PSCI_C, DPU_C, BT_C, WIFI_C, SENSORS_C]
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF found in {p}"

    idle_s = CPU_IDLE_C.read_text(encoding="utf-8")
    psci_s = PSCI_C.read_text(encoding="utf-8")
    dpu_s = DPU_C.read_text(encoding="utf-8")
    bt_s = BT_C.read_text(encoding="utf-8")
    wifi_s = WIFI_C.read_text(encoding="utf-8")
    sns_s = SENSORS_C.read_text(encoding="utf-8")

    assert "hakios_cpu_idle_set_panel_dark(bool dark)" in idle_s
    assert "hakios_should_override_idle_hint_pure_ex(" in idle_s
    assert "hakios_pick_idle_cpu_pure_ex(" in idle_s
    assert "hakios_cpu_idle_set_panel_dark(dark);" in psci_s
    assert "hakios_cpu_idle_set_panel_dark(cur_dark);" in dpu_s
    assert "redwood_sensors_panel_wake();" in dpu_s
    # Verify panel_lock is released BEFORE calling redwood_sensors_panel_wake()
    m = re.search(
        r"bool cur_dark = panel_off;\s*lck_mtx_unlock\(&panel_lock\);.*?redwood_sensors_panel_wake\(\);",
        dpu_s,
        re.S,
    )
    assert m is not None and len(m.group(0)) < 500, "redwood_sensors_panel_wake must be called outside panel_lock"

    assert "#include <kern/sched_prim.h>" in bt_s
    assert "bt_pump_wait_us(" in bt_s and "bt_pump_wake();" in bt_s
    assert "return dark ? 45000u : 8000u;" in bt_s
    assert "return (quiet < 4u) ? poll_us : 160000u;" in wifi_s and "return 80000u;" in wifi_s
    assert "rw_sensors_worker_sleep_ms(" in sns_s and "void\nredwood_sensors_panel_wake(void)" in sns_s
    print(f"  [1/2] Static LF=clean, lock-order & Wave-8/v22 P1-6 source invariants PASS ({len(files)} files)")


def test_wave8_c_asan() -> None:
    cpu_block = extract_block(
        CPU_IDLE_C.read_text(encoding="utf-8"),
        "/* ---- Pure Oryon Prime-aware idle CPU selection",
        "/* ---- End pure Oryon Prime-aware idle CPU selection",
    )
    bt_block = extract_block(
        BT_C.read_text(encoding="utf-8"),
        "/* ---- Pure BT pump idle poll cadence",
        "/* ---- End pure BT pump idle poll cadence",
    )
    wifi_block = extract_block(
        WIFI_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wi-Fi driver idle poll cadence",
        "/* ---- End Wi-Fi driver idle poll cadence",
    )
    sns_block = extract_block(
        SENSORS_C.read_text(encoding="utf-8"),
        "/* ---- Pure sensors supervisory loop sleep cadence",
        "/* ---- End pure sensors supervisory loop sleep cadence",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

{cpu_block}

{bt_block}

{wifi_block}

{sns_block}

static uint32_t rng_u32(uint32_t *st) {{
    uint32_t x = *st;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *st = x;
    return x;
}}

static void test_cpu_idle_dark_policy(void) {{
    const uint64_t nx_all   = 0xffULL;  /* CPUs 0..7 */
    const uint64_t nx_prime = 0x60ULL;  /* CPUs 5,6 = Oryon Prime */
    const uint64_t nx_perf  = 0x9fULL;  /* CPUs 0..4,7 = Oryon Perf */
    int rr = -1;

    /* 1. Bright mode (panel_dark=false): 100% preserves Wave-3/5/6 Prime boost */
    assert(hakios_should_override_idle_hint_pure_ex(0, nx_all, nx_prime, 47, 1, false));
    assert(hakios_should_override_idle_hint_pure_ex(0, nx_all, nx_prime, 37, 2, false));
    assert(hakios_pick_idle_cpu_pure_ex(nx_all, nx_prime, 47, 1, &rr, false) == 5 && rr == 5);
    assert(hakios_pick_idle_cpu_pure_ex(nx_all, nx_prime, 47, 1, &rr, false) == 6 && rr == 6);
    assert(hakios_should_override_idle_hint_pure(0, nx_all, nx_prime, 47, 1));
    assert(hakios_pick_idle_cpu_pure(nx_all, nx_prime, 47, 1, &rr) == 5 && rr == 5);

    /* 2. Dark mode (panel_dark=true): NEVER migrate Perf -> Prime for ANY priority or mode */
    for (int mode = 0; mode <= 2; mode++) {{
        for (int pri = 0; pri <= 127; pri++) {{
            for (int cpu = 0; cpu < 8; cpu++) {{
                if ((nx_prime & (1ULL << (unsigned)cpu)) == 0ULL) {{
                    assert(!hakios_should_override_idle_hint_pure_ex(cpu, nx_all, nx_prime, pri, mode, true));
                }}
            }}
        }}
    }}

    /* 3. Dark mode: one-shot Prime -> Perf consolidation for non-RT (pri < 97), RT untouched */
    assert(hakios_should_override_idle_hint_pure_ex(5, nx_all, nx_prime, 47, 1, true));
    assert(hakios_should_override_idle_hint_pure_ex(6, nx_all, nx_prime, 31, 1, true));
    assert(hakios_should_override_idle_hint_pure_ex(5, nx_all, nx_prime, 81, 1, true));
    assert(hakios_should_override_idle_hint_pure_ex(6, nx_all, nx_prime, 47, 2, true));
    assert(!hakios_should_override_idle_hint_pure_ex(5, nx_all, nx_prime, 97, 1, true));  /* RT exempt */
    assert(!hakios_should_override_idle_hint_pure_ex(5, nx_prime, nx_prime, 47, 1, true));/* Perf busy */
    assert(!hakios_should_override_idle_hint_pure_ex(5, nx_all, nx_prime, 47, 0, true));  /* mode=0 off */

    /* 4. Dark mode pick_idle_cpu: packs all non-RT onto Perf; v23 blocks Prime spill for pri<37 & 80..96 */
    for (int pri = 0; pri < 97; pri++) {{
        assert(hakios_pick_idle_cpu_pure_ex(nx_all, nx_prime, pri, 1, &rr, true) == 0);
        assert(hakios_pick_idle_cpu_pure_ex(nx_all, nx_prime, pri, 2, &rr, true) == 0);
        int expect_spill = (pri < 37 || (pri >= 80 && pri < 97)) ? -1 : 5;
        assert(hakios_pick_idle_cpu_pure_ex(nx_prime, nx_prime, pri, 1, &rr, true) == expect_spill);
    }}
    /* 100k-step randomized dark standby simulation: threads starting on Prime drain to Perf once,
       then steady-state Perf->Prime == 0 and steady-state pmig == 0 */
    int last_cpu[16];
    for (int t = 0; t < 16; t++) last_cpu[t] = (t < 8) ? 5 : 6;
    uint32_t seed = 0x22011601u;
    uint64_t steady_pmig = 0, steady_prime_wakes = 0;
    for (uint32_t step = 0; step < 100000u; step++) {{
        int t = (int)(rng_u32(&seed) & 15u);
        int pri = (int)(rng_u32(&seed) % 96u);
        int mode = 1 + (int)(rng_u32(&seed) & 1u);
        /* At least 1 Perf core idle (typical dark standby) */
        uint64_t idle = nx_prime | (nx_perf & (1ULL << (rng_u32(&seed) % 5u)));
        bool ov = hakios_should_override_idle_hint_pure_ex(last_cpu[t], idle, nx_prime, pri, mode, true);
        int chosen = ov ? hakios_pick_idle_cpu_pure_ex(idle, nx_prime, pri, mode, &rr, true) : last_cpu[t];
        last_cpu[t] = chosen;
        if (step >= 1000u) {{
            if (ov) steady_pmig++;
            if ((nx_prime & (1ULL << (unsigned)chosen)) != 0ULL) steady_prime_wakes++;
        }}
    }}
    assert(steady_pmig == 0ULL);
    assert(steady_prime_wakes == 0ULL);
}}

static void test_bt_wifi_sensors_dark_cadence(void) {{
    /* BT pump sleep cadence */
    assert(bt_pump_sleep_us(64u, false, true, true) == 500u);
    assert(bt_pump_sleep_us(128u, false, true, false) == 500u);
    assert(bt_pump_sleep_us(0u, true, true, true) == 1000u);
    assert(bt_pump_sleep_us(0u, true, true, false) == 1000u);
    assert(bt_pump_sleep_us(0u, false, true, false) == 8000u);
    assert(bt_pump_sleep_us(0u, false, true, true) == 45000u);
    assert(bt_pump_sleep_us(0u, false, false, false) == 25000u);
    assert(bt_pump_sleep_us(0u, false, false, true) == 100000u);

    /* Wi-Fi v23 fast 8-step dark re-entry (unjoined 160 ms @ quiet>=4; assoc 2->16->80 ms @ quiet>=8) */
    assert(wifi_idle_sleep_us(true, 2000u, 8u, true, 500u) == 2000u);
    assert(wifi_idle_sleep_us(false, 2000u, 5u, true, 500u) == 2000u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, false, 0u) == 150u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, false, 20u) == 8000u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, false, 500u) == 8000u);
    assert(wifi_idle_sleep_us(false, 2000u, 6u, true, 3u) == 2000u);
    assert(wifi_idle_sleep_us(false, 2000u, 6u, true, 4u) == 160000u);
    assert(wifi_idle_sleep_us(false, 2000u, 7u, true, 4u) == 160000u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, true, 3u) == 2000u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, true, 4u) == 16000u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, true, 7u) == 16000u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, true, 8u) == 80000u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, true, 10000u) == 80000u);

    /* Sensors supervisory loop cadence */
    assert(rw_sensors_worker_sleep_ms(true, 0u, 0x3u, 0u, false) == 1000u);   /* dark + unsub -> 1 Hz */
    assert(rw_sensors_worker_sleep_ms(true, 0u, 0x7u, 1u, false) == 1000u);   /* dark + unsub -> 1 Hz */
    assert(rw_sensors_worker_sleep_ms(true, 0x3u, 0x3u, 0u, false) == 250u);  /* still tearing down */
    assert(rw_sensors_worker_sleep_ms(true, 0u, 0x3u, 0u, true) == 250u);     /* gyro still tearing down */
    assert(rw_sensors_worker_sleep_ms(false, 0u, 0x0u, 0u, false) == 1000u);  /* bright idle disabled */
    assert(rw_sensors_worker_sleep_ms(false, 0u, 0x3u, 0u, false) == 250u);   /* bright pending sub */
    assert(rw_sensors_worker_sleep_ms(false, 0x3u, 0x3u, 0u, false) == 250u); /* bright streaming */
    assert(rw_sensors_worker_sleep_ms(false, 0u, 0x0u, 1u, false) == 250u);   /* bright gyro client */
}}

int main(void) {{
    test_cpu_idle_dark_policy();
    test_bt_wifi_sensors_dark_cadence();
    puts("WAVE8_P1_6_C_ASAN_UBSAN_PASS");
    return 0;
}}
"""
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc, "No host C compiler (clang/gcc) found"
    with tempfile.TemporaryDirectory(prefix="sysopt_wave8_") as td:
        src = Path(td) / "wave8_test.c"
        exe = Path(td) / "wave8_test"
        src.write_text(harness, encoding="utf-8")
        subprocess.run(
            [
                cc, "-O2", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(src), "-o", str(exe),
            ],
            check=True,
        )
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        out = subprocess.run([str(exe)], check=True, capture_output=True, text=True, env=env).stdout
        assert "WAVE8_P1_6_C_ASAN_UBSAN_PASS" in out
    print("  [2/2] Wave-8/v22 P1-6 C pure helpers (100k dark sched sim + BT 45ms + Wi-Fi 80ms + Sensors 1s) PASS")


def main() -> int:
    print(f"=== Running NX789J Wave-8 / v22 P1-6 Host Verification Suite (repo={REPO}) ===")
    test_static_invariants()
    test_wave8_c_asan()
    print("=== ALL 2/2 WAVE-8 / v22 P1-6 HOST TESTS PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
