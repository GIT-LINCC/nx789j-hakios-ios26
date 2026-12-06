#!/usr/bin/env python3
"""Host ASan+UBSan & Python verification suite for NX789J iOS 26.6.2 Wave-6 Optimizations:

  1. Static hygiene, pure LF (CR=0), zero forbidden branding, and Wave-6 source invariants:
       - W6-1: sim_daily_touch.py OP_RUN sysctl -w write path (/var/jb/usr/sbin/sysctl -> /usr/sbin/sysctl)
               + true per-window fb_driver_us_avg & incremental fb_copy_us_delta_avg metrics
       - W6-2: hakios_cpu_idle.c packs pri=85 (4x MiniIOMobileFramebuffer scanout copy threads) back onto
               Perf CPUs 0..4 while preserving pri=86 (GPU preempt) & pri=92 (touch SPI) exemption
       - W6-3: hakios_dada_cpu.c 2-core Oryon Prime DVFS anti-undershoot (35%..54% -> 1689.6 MHz,
               >=55% or busy_sum>=950 -> 2246.4 MHz; bright idle <35% -> 1017.6 MHz; dark untouched)
               + active-render PSCI WFI keepalive (!panel_dark && (boosted || gpu_busy >= 100u))
  2. Host C ASan+UBSan (-std=gnu11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined):
       - Verbatim extraction of Wave-6 hakios_cpu_idle.c & hakios_dada_cpu.c pure helpers with
         exact v16 telemetry scenarios + 20,000-iteration randomized invariants.
  3. Python verification of sim_daily_touch.py --help & --dry-run (mock HotClient OP_RUN + delta copy_us).
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

CPU_IDLE_C = REPO / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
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
    files = (CPU_IDLE_C, CPU_C, SIM_TOUCH_PY, SELF_PATH)
    forbidden = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    idle_s = CPU_IDLE_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")
    sim_s = SIM_TOUCH_PY.read_text(encoding="utf-8")

    # W6-1
    assert 'SYSCTL_BINS = ("/var/jb/usr/sbin/sysctl", "/usr/sbin/sysctl")' in sim_s
    assert "def _hot_sysctl_write(" in sim_s
    assert "fb_driver_us_avg" in sim_s and "fb_copy_us_delta_avg" in sim_s
    assert "applied_sysctls" in sim_s
    # W6-2
    assert "pri >= 80 && pri <= 85" in idle_s
    assert "pri >= 80 && pri <= 84" not in idle_s
    # W6-3
    assert "eff_busy >= 550u || busy_sum >= 950u" in cpu_s
    assert "eff_busy >= 350u || busy_sum >= 650u" in cpu_s
    assert (
        "hakios_psci_set_interactive(!panel_dark && (boosted || gpu_busy >= 100u), panel_dark);" in cpu_s
        or "dada_psci_interactive_v54(eff_mode, panel_dark, touch_stage, gpu_busy, gpu_ema)" in cpu_s
    )

    print(f"  [1/3] Static LF=clean, branding & Wave-6 source invariants PASS ({len(files)} files)")


def test_wave6_c_asan() -> None:
    idle_pure = between(
        CPU_IDLE_C.read_text(encoding="utf-8"),
        "/* ---- Pure Oryon Prime-aware idle CPU selection",
        "/* ---- End pure Oryon Prime-aware idle CPU selection",
    )
    cpu_w46 = between(
        CPU_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wave-4 anti-hitch DVFS target",
        "/* ---- End pure Wave-4 anti-hitch DVFS helpers",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

{idle_pure}
{cpu_w46}

static uint64_t rng = 0xd1b54a32d192ed03ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng = x;
    return x;
}}

static void test_w6_2_fb_threads_perf_isolation(void) {{
    const uint64_t nx_prime = (1ULL << 5) | (1ULL << 6);
    const uint64_t nx_all   = 0x7fULL;
    const uint64_t nx_only_prime = nx_prime;
    int rr = -1;

    /* 4x MiniIOMobileFramebuffer threads (pri=85) MUST pack onto Perf CPUs 0..4 in modes 1 & 2 */
    assert(hakios_prime_tier_for_pri(85, 1) == -1);
    assert(hakios_prime_tier_for_pri(85, 2) == -1);
    assert(hakios_pick_idle_cpu_pure(nx_all, nx_prime, 85, 1, &rr) == 0);
    assert(hakios_should_override_idle_hint_pure(5, nx_all, nx_prime, 85, 1));
    assert(hakios_should_override_idle_hint_pure(6, nx_all, nx_prime, 85, 2));
    /* Spill to Prime only when all 5 Perf cores are busy */
    assert(hakios_pick_idle_cpu_pure(nx_only_prime, nx_prime, 85, 1, &rr) == 5);
    assert(!hakios_should_override_idle_hint_pure(5, nx_only_prime, nx_prime, 85, 1));

    /* GPU preempt_thread (pri=86) & touch SPI IRQ (pri=92) MUST remain neutral/exempt */
    assert(hakios_prime_tier_for_pri(86, 1) == 0);
    assert(hakios_prime_tier_for_pri(86, 2) == 0);
    assert(hakios_prime_tier_for_pri(92, 1) == 0);
    assert(!hakios_should_override_idle_hint_pure(5, nx_all, nx_prime, 86, 1));
    assert(!hakios_should_override_idle_hint_pure(6, nx_all, nx_prime, 92, 1));

    /* backboardd (pri=47) keeps top-tier Prime affinity */
    rr = -1;
    assert(hakios_prime_tier_for_pri(47, 1) == 1);
    assert(hakios_pick_idle_cpu_pure(nx_all, nx_prime, 47, 1, &rr) == 5);
    assert(hakios_pick_idle_cpu_pure(nx_all, nx_prime, 47, 1, &rr) == 6);
    assert(hakios_should_override_idle_hint_pure(0, nx_all, nx_prime, 47, 1));
}}

static void test_w6_3_prime_dvfs_anti_undershoot(void) {{
    /* Exact v16 live scrolling points that previously got trapped at 1017.6 MHz (level 0/5):
     * c2_photos_scroll (36%), c1_photos_scroll (43%), c1_safari_scroll (45%), c1_settings_fling (49%), c1_cc_nc (52%) */
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 360u, 360u, false) == 1689600ull);
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 430u, 430u, false) == 1689600ull);
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 490u, 490u, false) == 1689600ull);
    assert(dada_cpu_anti_hitch_target_khz(1u, 1689600u, 490u, 490u, false) == 1689600ull); /* holds 1689.6 MHz without ping-pong */
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 520u, 520u, false) == 1689600ull);

    /* Dual-core Prime concurrent scroll (34% + 34% = 68% sum) -> 1689.6 MHz; heavy (>=55% or >=95% sum) -> 2246.4 MHz */
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 340u, 680u, false) == 1689600ull);
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 550u, 550u, false) == 2246400ull);
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 490u, 980u, false) == 2246400ull);
    assert(dada_cpu_anti_hitch_target_khz(1u, 1689600u, 550u, 550u, false) == 2246400ull);

    /* Bright idle / reading (1..34% single-core, sum < 650) MUST still drop cleanly to 1017.6 MHz floor! */
    assert(dada_cpu_anti_hitch_target_khz(1u, 1689600u, 30u, 30u, false) < 1017600ull);
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 150u, 150u, false) < 1017600ull);
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 340u, 340u, false) < 1017600ull);

    /* Dark screen (panel_dark=true) MUST stay 100% legacy (zero standby wake/power penalty!) */
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 490u, 980u, true) == (1017600ull * 490ull * 155ull / 100000ull));
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 600u, 1200u, true) == (1017600ull * 600ull * 155ull / 100000ull));

    /* 20,000 randomized stress cases */
    for (int i = 0; i < 20000; i++) {{
        uint32_t cur = 1017600u + (uint32_t)(next_u64() % 3072000u);
        uint32_t eb = (uint32_t)(next_u64() % 1001u);
        uint32_t bs = eb + (uint32_t)(next_u64() % 1001u);
        bool dark = (next_u64() & 1u) != 0;
        uint64_t t = dada_cpu_anti_hitch_target_khz(1u, cur, eb, bs, dark);
        if (!dark && (eb >= 550u || bs >= 950u)) {{
            assert(t >= 2246400ull);
        }} else if (!dark && (eb >= 350u || bs >= 650u)) {{
            assert(t >= 1689600ull);
        }}
        if (dark && eb <= 780u) {{
            assert(t == (uint64_t)cur * (uint64_t)eb * 155ull / 100000ull);
        }}
    }}
}}

int main(void) {{
    test_w6_2_fb_threads_perf_isolation();
    test_w6_3_prime_dvfs_anti_undershoot();
    printf("PASS all Wave-6 C helpers (pri=85 Perf packing + 2-core Prime DVFS anti-undershoot + 20,000 fuzz)\\n");
    return 0;
}}
"""
    clang = find_host_clang()
    with tempfile.TemporaryDirectory(prefix="sysopt-w6-") as td:
        src = Path(td) / "wave6_test.c"
        exe = Path(td) / "wave6_test"
        src.write_text(harness, encoding="utf-8")
        cmd = [
            clang, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function",
            str(src), "-o", str(exe),
        ]
        if not clang.lower().endswith(".exe"):
            cmd.insert(-3, "-fsanitize=address,undefined")
        subprocess.run(cmd, check=True)
        res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
        for ln in res.stdout.strip().splitlines():
            print(f"  [2/3] {ln}")


def test_w6_1_sim_daily_touch() -> None:
    r_help = subprocess.run([sys.executable, str(SIM_TOUCH_PY), "--help"], check=True, capture_output=True, text=True)
    assert "--fan-auto" in r_help.stdout and "--profile" in r_help.stdout
    r_dry = subprocess.run([sys.executable, str(SIM_TOUCH_PY), "--dry-run"], check=True, capture_output=True, text=True)
    assert "[PASS] sim_daily_touch.py --dry-run OK" in r_dry.stdout
    assert "OP_RUN sysctl -w" in r_dry.stdout and "delta copy_us" in r_dry.stdout
    print(f"  [3/3] {r_dry.stdout.strip()}")


def main() -> int:
    print("=== NX789J Wave-6 System Optimization Host Test Suite ===")
    test_static_invariants()
    test_wave6_c_asan()
    test_w6_1_sim_daily_touch()
    print("=== ALL 3 WAVE-6 HOST SUITES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
