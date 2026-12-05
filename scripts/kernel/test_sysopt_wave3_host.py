#!/usr/bin/env python3
"""Host ASan+UBSan & Python verification suite for NX789J iOS 26.6.2 Wave-3 optimizations:

  1. Static hygiene, pure LF (CR=0), zero forbidden branding, and source invariants across
     all 11 Wave-3 modified/added files:
       - W3-1: Oryon 6+2 single-pset Prime-aware idle CPU selection (hakios_cpu_idle.c +
               sysopt-wave3-sched-vm.patch + hw.nx789j_prime_bias sysctl)
       - W3-2: RedMagic fan init/quiesce wiring (redwood_input.c + loader_return.c)
       - W3-3: Governor dark-screen compute snap, profile-aware boost floor & telemetry window fix
       - W3-4: 120/144 Hz adaptive stale-surface wait budget & atomic acquire (MiniIOMobileFramebuffer.cpp)
       - W3-5: Screen-off/idle wakeup reduction (hakios_dada_wlan.c 60s dark scan + sysctl,
               hakios_dada_wifi.c 32ms deep dark idle, hakios_nx789j_touch.c 12ms/200ms adaptive,
               redwood_buttons.c 100ms dark poll)
       - W3-6: VM 64 KiB APFS decmpfs-aligned preheat_min_bytes (sysopt-wave3-sched-vm.patch)
       - W3-7: Jetsam V53 Daemon.Override protection for com.apple.MapKit.SnapshotService
  2. ASan+UBSan C Suite (-std=gnu11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined):
       - Extracts all 9 pure Wave-3 helpers verbatim from kernel C/C++ sources and runs
         exhaustive edge-case + 20,000-iteration randomized stress tests.
  3. Python W3-7 verification of sysopt_rootfs_patch.py Daemon + XPCService dual coverage.
"""
from __future__ import annotations

from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

CPU_IDLE_C = REPO / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
WAVE3_PATCH = REPO / "patches/xnu-12377/sysopt-wave3-sched-vm.patch"
INPUT_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_input.c"
LOADER_RET_C = REPO / "patches/xnu-12377/added/osfmk/arm64/loader_return.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
FB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
WLAN_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c"
WIFI_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
TOUCH_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_touch.c"
BUTTONS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_buttons.c"
ROOTFS_PATCH_PY = REPO / "scripts/pack/sysopt_rootfs_patch.py"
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
    files = (
        CPU_IDLE_C, WAVE3_PATCH, INPUT_C, LOADER_RET_C, CPU_C,
        FB_CPP, WLAN_C, WIFI_C, TOUCH_C, BUTTONS_C, ROOTFS_PATCH_PY, SELF_PATH,
    )
    forbidden = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    cpu_idle_s = CPU_IDLE_C.read_text(encoding="utf-8")
    patch_s = WAVE3_PATCH.read_text(encoding="utf-8")
    input_s = INPUT_C.read_text(encoding="utf-8")
    loader_s = LOADER_RET_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")
    fb_s = FB_CPP.read_text(encoding="utf-8")
    wlan_s = WLAN_C.read_text(encoding="utf-8")
    wifi_s = WIFI_C.read_text(encoding="utf-8")
    touch_s = TOUCH_C.read_text(encoding="utf-8")
    buttons_s = BUTTONS_C.read_text(encoding="utf-8")

    # W3-1
    assert "hakios_prime_cpu_mask(void)" in cpu_idle_s
    assert "hakios_should_override_idle_hint(" in patch_s
    assert "hakios_pick_idle_cpu(idle_map, thread->sched_pri, &pset->cpu_preferred_last_chosen);" in patch_s
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_prime_bias," in cpu_s
    assert "pbias=%d pmask=%#llx p2p=%llu p2e=%llu pmig=%llu" in cpu_s

    # W3-2
    assert "redwood_rm_fan_init();" in input_s
    assert loader_s.count("redwood_rm_fan_quiesce();") >= 3

    # W3-3
    assert "dada_gov_sleep_ms(dark_sleep, dark_ticks, last_max_cpu_busy, last_gpu_busy)" in cpu_s
    assert "dada_cpu_effective_boost_khz(" in cpu_s
    assert "stat_samples" in cpu_s and "stat_t0" in cpu_s

    # W3-4
    assert "uint8_t  staleStreak;" in fb_s
    assert "fb_stale_wait_budget_ms(refreshHz(), fShown[slot].staleStreak)" in fb_s
    assert "__atomic_load_n(&s->drawn, __ATOMIC_ACQUIRE)" in fb_s

    # W3-5
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_wifi_dark_scan_ms," in wlan_s
    assert "wlan_unjoined_scan_coalesce_ms(dark, wlan_dark_scan_ms)" in wlan_s
    assert "wifi_idle_sleep_us(poll_custom, poll_us, nw_wifi_stats.stage, dark, quiet)" in wifi_s
    assert "nx789j_touch_sleep_us(" in touch_s
    assert "redwood_buttons_poll_ms(dark, active_or_pending)" in buttons_s

    # W3-6
    assert "unsigned int preheat_min_bytes = (1024 * 64);" in patch_s

    print(f"  [1/3] Static LF=clean, branding & Wave-3 source invariants PASS ({len(files)} files)")


def test_wave3_c_asan() -> None:
    cpu_idle_pure = between(
        CPU_IDLE_C.read_text(encoding="utf-8"),
        "/* ---- Pure Oryon Prime-aware idle CPU selection",
        "/* ---- End pure Oryon Prime-aware idle CPU selection",
    )
    cpu_pure = between(
        CPU_C.read_text(encoding="utf-8"),
        "/* ---- Pure CPU profile & ceiling calculation",
        "/* ---- End pure CPU profile calculation",
    )
    fb_pure = between(
        FB_CPP.read_text(encoding="utf-8"),
        "/* ---- Pure adaptive stale-surface wait budget",
        "/* ---- End adaptive stale-surface wait budget",
    )
    wlan_pure = between(
        WLAN_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wi-Fi scan coalescing window",
        "/* ---- End pure Wi-Fi scan coalescing window",
    )
    wifi_pure = between(
        WIFI_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wi-Fi driver idle poll cadence",
        "/* ---- End Wi-Fi driver idle poll cadence",
    )
    touch_pure = between(
        TOUCH_C.read_text(encoding="utf-8"),
        "static inline uint32_t\nnx789j_touch_idle_fallback_us(",
        "\nstatic void\nnx789j_touch_thread(",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))

{cpu_idle_pure}
{cpu_pure}
{fb_pure}
{wlan_pure}
{wifi_pure}
{touch_pure}

static uint64_t rng = 0x9e3779b97f4a7c15ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng = x;
    return x;
}}

static void test_w3_1_oryon_prime_sched(void) {{
    const uint64_t nx_prime = (1ULL << 5) | (1ULL << 6);   /* SM8750 7-CPU bringup: CPUs 5,6 */
    const uint64_t nx_all   = 0x7fULL;                     /* CPUs 0..6 */
    const uint64_t nx_perf  = 0x1fULL;                     /* CPUs 0..4 */
    int rr = -1;

    /* Priority tier classification */
    assert(hakios_prime_tier_for_pri(4, 1) == -1);
    assert(hakios_prime_tier_for_pri(31, 1) == -1);
    assert(hakios_prime_tier_for_pri(37, 1) == 1);
    assert(hakios_prime_tier_for_pri(47, 1) == 1);
    assert(hakios_prime_tier_for_pri(79, 1) == 1);
    assert(hakios_prime_tier_for_pri(81, 1) == -1);        /* kernel housekeeping -> Perf */
    assert(hakios_prime_tier_for_pri(95, 1) == -1);
    assert(hakios_prime_tier_for_pri(97, 1) == 0);         /* RT untouched */
    assert(hakios_prime_tier_for_pri(31, 2) == 1);         /* gaming mode elevates DEFAULT(31) -> Prime */
    assert(hakios_prime_tier_for_pri(20, 2) == -1);
    assert(hakios_prime_tier_for_pri(47, 0) == 0);         /* mode 0 = stock off */

    /* Mode 0 (off): exact lsb_first, never overrides */
    assert(hakios_pick_idle_cpu_pure(nx_all, nx_prime, 47, 0, &rr) == 0);
    assert(!hakios_should_override_idle_hint_pure(0, nx_all, nx_prime, 47, 0));

    /* Mode 1 (balanced): UI/UserInitiated round-robins across Prime CPUs 5 <-> 6 */
    rr = -1;
    assert(hakios_pick_idle_cpu_pure(nx_all, nx_prime, 47, 1, &rr) == 5 && rr == 5);
    assert(hakios_pick_idle_cpu_pure(nx_all, nx_prime, 47, 1, &rr) == 6 && rr == 6);
    assert(hakios_pick_idle_cpu_pure(nx_all, nx_prime, 37, 1, &rr) == 5 && rr == 5);
    /* Spill to Perf when both Prime busy */
    assert(hakios_pick_idle_cpu_pure(nx_perf, nx_prime, 47, 1, &rr) == 0);
    /* Background & kernel timers pack onto Perf, spill to Prime only when all Perf busy */
    assert(hakios_pick_idle_cpu_pure(nx_all, nx_prime, 4, 1, &rr) == 0);
    assert(hakios_pick_idle_cpu_pure(nx_all, nx_prime, 81, 1, &rr) == 0);
    assert(hakios_pick_idle_cpu_pure(nx_prime, nx_prime, 4, 1, &rr) == 5);

    /* Hint override invariants */
    assert(hakios_should_override_idle_hint_pure(0, nx_all, nx_prime, 47, 1));   /* UI on Perf -> migrate to idle Prime */
    assert(!hakios_should_override_idle_hint_pure(5, nx_all, nx_prime, 47, 1));  /* UI already on Prime -> keep L1/L2 */
    assert(!hakios_should_override_idle_hint_pure(0, nx_perf, nx_prime, 47, 1)); /* Prime busy -> stay on Perf */
    assert(hakios_should_override_idle_hint_pure(5, nx_all, nx_prime, 81, 1));   /* Kernel timer on Prime -> move to Perf */
    assert(!hakios_should_override_idle_hint_pure(5, nx_prime, nx_prime, 81, 1));/* Perf all busy -> stay on Prime */
    assert(!hakios_should_override_idle_hint_pure(0, nx_all, nx_prime, 97, 1));  /* RT untouched */
    assert(!hakios_should_override_idle_hint_pure(0, nx_all, 0ULL, 47, 1));      /* homogeneous -> off */
    assert(!hakios_should_override_idle_hint_pure(-1, nx_all, nx_prime, 47, 1));
    assert(!hakios_should_override_idle_hint_pure(64, nx_all, nx_prime, 47, 1));

    /* Empty mask & 63-bit boundary */
    assert(hakios_pick_idle_cpu_pure(0ULL, nx_prime, 47, 1, &rr) == -1);
    rr = 63;
    assert(hakios_pick_idle_cpu_pure(1ULL << 63, 1ULL << 63, 47, 1, &rr) == 63);

    /* 20,000 randomized stress cases across arbitrary 64-bit masks & modes */
    for (int i = 0; i < 20000; i++) {{
        uint64_t idle = next_u64();
        uint64_t pm = next_u64();
        if (i % 7 == 0) pm = 0ULL;
        if (i % 11 == 0) idle &= 0xffULL;
        int pri = (int)(next_u64() % 128ULL);
        int mode = (int)(next_u64() % 3ULL);
        int cur = (int)(next_u64() % 66ULL) - 1; /* -1..64 */
        int picked = hakios_pick_idle_cpu_pure(idle, pm, pri, mode, &cur);
        if (idle == 0ULL) {{
            assert(picked == -1);
        }} else {{
            assert(picked >= 0 && picked < 64);
            assert(((idle >> (unsigned)picked) & 1ULL) != 0ULL);
            int tier = hakios_prime_tier_for_pri(pri, mode);
            if (mode != 0 && pm != 0ULL) {{
                if (tier > 0 && (idle & pm) != 0ULL) {{
                    assert(((pm >> (unsigned)picked) & 1ULL) != 0ULL);
                }}
                if (tier < 0 && (idle & ~pm) != 0ULL) {{
                    assert(((pm >> (unsigned)picked) & 1ULL) == 0ULL);
                }}
            }}
        }}
        int hint = (int)(next_u64() % 66ULL) - 1;
        bool ov = hakios_should_override_idle_hint_pure(hint, idle, pm, pri, mode);
        if (hint < 0 || hint >= 64 || mode == 0 || pm == 0ULL || idle == 0ULL) {{
            assert(!ov);
        }}
    }}
}}

static void test_w3_3_cpu_gov_and_boost(void) {{
    /* Governor dark-screen adaptive sleep */
    assert(dada_gov_sleep_ms(false, 100u, 0u, 0u) == 20u);
    assert(dada_gov_sleep_ms(true, 9u, 0u, 0u) == 20u);
    assert(dada_gov_sleep_ms(true, 10u, 0u, 0u) == 160u);
    assert(dada_gov_sleep_ms(true, 50u, 249u, 99u) == 160u);
    assert(dada_gov_sleep_ms(true, 50u, 250u, 0u) == 20u);   /* dark compute snaps to 20ms */
    assert(dada_gov_sleep_ms(true, 50u, 0u, 100u) == 20u);   /* dark GPU load snaps to 20ms */

    /* Profile-aware touch/foreground boost floor */
    assert(dada_cpu_effective_boost_khz(0, 2227200u, 0u) == 2227200u);
    assert(dada_cpu_effective_boost_khz(0, 2227200u, 1u) == 2227200u);
    assert(dada_cpu_effective_boost_khz(1, 2227200u, 0u) == 2572800u);
    assert(dada_cpu_effective_boost_khz(1, 2227200u, 1u) == 2841600u);
    assert(dada_cpu_effective_boost_khz(2, 2227200u, 0u) == 3072000u);
    assert(dada_cpu_effective_boost_khz(2, 2227200u, 1u) == 3513600u);
    assert(dada_cpu_effective_boost_khz(2, 0u, 1u) == 0u);          /* dadacpu_boost=0 honored */
    assert(dada_cpu_effective_boost_khz(1, 3800000u, 1u) == 3800000u);
}}

static void test_w3_4_fb_stale_wait(void) {{
    /* 120 / 144 Hz */
    assert(fb_stale_wait_budget_ms(120u, 0u) == 12u);
    assert(fb_stale_wait_budget_ms(144u, 0u) == 12u);
    assert(fb_stale_wait_budget_ms(120u, 1u) == 6u);
    assert(fb_stale_wait_budget_ms(120u, 2u) == 2u);
    assert(fb_stale_wait_budget_ms(120u, 255u) == 2u);
    /* 60 / 90 Hz */
    assert(fb_stale_wait_budget_ms(60u, 0u) == 24u);
    assert(fb_stale_wait_budget_ms(90u, 1u) == 12u);
    assert(fb_stale_wait_budget_ms(60u, 2u) == 2u);
    /* <= 30 Hz */
    assert(fb_stale_wait_budget_ms(30u, 0u) == 33u);
    assert(fb_stale_wait_budget_ms(30u, 1u) == 16u);
    assert(fb_stale_wait_budget_ms(30u, 2u) == 2u);
}}

static void test_w3_5_idle_wakeups(void) {{
    /* Wi-Fi unjoined scan coalescing */
    assert(wlan_unjoined_scan_coalesce_ms(false, 60000u) == 4500u);  /* bright always 4.5s */
    assert(wlan_unjoined_scan_coalesce_ms(true, 60000u) == 60000u);  /* dark default 60s */
    assert(wlan_unjoined_scan_coalesce_ms(true, 0u) == 4500u);       /* sysctl=0 -> legacy */
    assert(wlan_unjoined_scan_coalesce_ms(true, 999999u) == 300000u);/* clamped at 5 min */

    /* Wi-Fi driver loop cadence (v23 fast 8-step dark re-entry + 160 ms unjoined dark) */
    assert(wifi_idle_sleep_us(true, 2000u, 6u, true, 100u) == 2000u);
    assert(wifi_idle_sleep_us(false, 2000u, 5u, true, 100u) == 2000u);
    assert(wifi_idle_sleep_us(false, 2000u, 6u, false, 11u) == 2000u);
    assert(wifi_idle_sleep_us(false, 2000u, 6u, false, 12u) == 8000u);
    assert(wifi_idle_sleep_us(false, 2000u, 6u, true, 3u) == 2000u);
    assert(wifi_idle_sleep_us(false, 2000u, 6u, true, 4u) == 160000u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, true, 3u) == 2000u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, true, 4u) == 16000u);
    assert(wifi_idle_sleep_us(false, 2000u, 8u, true, 8u) == 80000u);

    /* Touch adaptive sleep (v23 1000 ms event-wakeable dark sleep) */
    assert(nx789j_touch_sleep_us(2000u, true, false, true, true, 500ULL) == 1000000u);
    assert(nx789j_touch_sleep_us(2000u, true, true, true, true, 0ULL) == 2000u);
    assert(nx789j_touch_sleep_us(2000u, false, true, true, true, 20000ULL) == 2000u);
    assert(nx789j_touch_sleep_us(2000u, false, false, true, true, 1999ULL) == 2000u);
    assert(nx789j_touch_sleep_us(2000u, false, false, true, true, 2001ULL) == 6000u);
    assert(nx789j_touch_sleep_us(2000u, false, false, true, true, 15000ULL) == 6000u);
    assert(nx789j_touch_sleep_us(2000u, false, false, true, true, 15001ULL) == 12000u);
    assert(nx789j_touch_sleep_us(2000u, false, false, false, true, 30000ULL) == 6000u);
    assert(nx789j_touch_sleep_us(2000u, false, false, true, false, 0ULL) == 12000u);
    assert(nx789j_touch_sleep_us(20000u, false, false, true, true, 30000ULL) == 20000u);
}}

int main(void) {{
    test_w3_1_oryon_prime_sched();
    test_w3_3_cpu_gov_and_boost();
    test_w3_4_fb_stale_wait();
    test_w3_5_idle_wakeups();
    printf("PASS all Wave-3 C helpers (20,000 sched stress + gov/boost + fb_stale + wifi/touch)\\n");
    return 0;
}}
"""
    clang = find_host_clang()
    with tempfile.TemporaryDirectory(prefix="sysopt-w3-") as td:
        src = Path(td) / "wave3_test.c"
        exe = Path(td) / "wave3_test"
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


def test_w3_7_jetsam_mapkit_daemon() -> None:
    sys.path.insert(0, str(ROOTFS_PATCH_PY.parent))
    import sysopt_rootfs_patch as srp  # noqa: PLC0415

    v53 = {
        "Version4": {
            "System": {"Default": {"Global": {}}, "Override": {"Global": {}}},
            "App": {"Default": {"Global": {}}, "Override": {"Global": {}}},
            "XPCService": {"Default": {"Global": {}}, "Override": {"Global": {"ActiveSoftMemoryLimit": 6}}},
            "Daemon": {
                "Default": {"Global": {}},
                "Override": {
                    "Global": {"ActiveSoftMemoryLimit": 6, "InactiveHardMemoryLimit": 6, "JetsamPriority": 40},
                    "com.apple.backboardd": {"ActiveSoftMemoryLimit": -1, "JetsamPriority": 170},
                },
            },
        }
    }
    raw = plistlib.dumps(v53, fmt=plistlib.FMT_BINARY)
    out, rep = srp.patch_jetsam_v53_plist(raw)
    parsed = plistlib.loads(out)["Version4"]
    dm = parsed["Daemon"]["Override"]["com.apple.MapKit.SnapshotService"]
    xm = parsed["XPCService"]["Override"]["com.apple.MapKit.SnapshotService"]
    assert dm["ActiveSoftMemoryLimit"] == 64 and dm["InactiveHardMemoryLimit"] == 48 and dm["JetsamPriority"] == 60
    assert xm["ActiveSoftMemoryLimit"] == 64 and xm["InactiveHardMemoryLimit"] == 48 and xm["JetsamPriority"] == 60
    assert parsed["Daemon"]["Override"]["com.apple.backboardd"]["JetsamPriority"] == 170
    out2, rep2 = srp.patch_jetsam_v53_plist(out)
    assert plistlib.loads(out2) == plistlib.loads(out)
    assert not any(rep2["changes"].values())
    print(f"  [3/3] W3-7 Jetsam V53 MapKit Daemon+XPCService dual protection PASS (daemons {rep['daemon_entries_orig']}->{rep['daemon_entries_new']})")


def main() -> int:
    print("=== NX789J Wave-3 System Optimization Host Test Suite ===")
    test_static_invariants()
    test_wave3_c_asan()
    test_w3_7_jetsam_mapkit_daemon()
    print("=== ALL 3 WAVE-3 HOST SUITES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
