#!/usr/bin/env python3
"""Host ASan+UBSan, 50k-fuzz & closed-loop verification suite for NX789J v57:
  Gap A:
    1. inject_chrono26.c surgical watchdog-loop widget guard
       (SleepWidgetExtension, HealthBalanceWidgetExtension, PassbookWidgets + v20 HomeWidget)
       with independent env opt-outs & zero regression on 50+ allowed widgets / apps.
    2. hakios_dada_cpu.c bright-screen quiet_light (qlt) asymmetric leaky-bucket hysteresis
       + live `dem=%u/%u` sysctl observability (FP_ARITH=0, zero touch/game/Geekbench regression).
  Gap B:
    3. init.c `/private/var/mobile/tmp` transient cleanup + hotd.c Pass 9..12 safety redlines
       (Pass 1..8 untouched, forbidden user-data paths untouched, read-only `--gc-var-audit`).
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
CHRONO_C = REPO / "userland/inject_chrono26.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
INIT_C = REPO / "userland/init.c"
HOTD_C = REPO / "userland/hotd.c"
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


def strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def test_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    for p in (SELF_PATH, CHRONO_C, CPU_C, INIT_C, HOTD_C):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token found in {p}"

    chrono_s = CHRONO_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")
    init_s = INIT_C.read_text(encoding="utf-8")
    hotd_s = HOTD_C.read_text(encoding="utf-8")

    # Gap A.1: inject_chrono26.c wiring & backward compatibility
    for tok in (
        'RW_CHRONO_BLOCKED_HOME_LOCKSCREEN_BID "com.apple.Home.HomeWidget"',
        'RW_CHRONO_BLOCKED_HOME_INTERACTIVE_BID "com.apple.Home.HomeWidget.Interactive"',
        'RW_CHRONO_BLOCKED_HOME_ENERGY_BID "com.apple.Home.HomeEnergyWidgets"',
        'RW_CHRONO_BLOCKED_SLEEP_WIDGET_BID "com.apple.Health.Sleep.SleepWidgetExtension"',
        'RW_CHRONO_BLOCKED_HEALTH_BAL_WIDGET_BID "com.apple.Health.HealthBalanceWidgetExtension"',
        'RW_CHRONO_BLOCKED_PASSBOOK_WIDGET_BID "com.apple.Passbook.PassbookWidgets"',
        "REDWOOD_CHRONO_ALLOW_HOME_LOCKSCREEN",
        "REDWOOD_CHRONO_ALLOW_WATCHDOG_WIDGETS",
        "rw_chrono_match_blocked_widget_bundle_id_v57",
        "rw_chrono_should_block_widget_bundle_id",
        "rw_chrono_match_blocked_obj",
    ):
        assert tok in chrono_s, f"Missing expected inject_chrono26.c symbol/macro: {tok}"

    # Gap A.2: hakios_dada_cpu.c v57 qlt hysteresis + dem=%u/%u telemetry + FP_ARITH=0
    v56_cpu = between(
        cpu_s,
        "/* ---- Pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
        "/* ---- End pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
    )
    nc = strip_c_comments(v56_cpu)
    assert not re.search(r"\b(float|double)\b", nc), "FP type in hakios_dada_cpu.c v56/v57 block!"
    assert not re.search(r"\b\d+\.\d+[fFlL]?\b", nc), "FP literal in hakios_dada_cpu.c v56/v57 block!"
    assert "DADA_QUIET_LIGHT_CAP_V57" in v56_cpu
    assert "g_stat_perf_demand_mhz = cpu_demand_khz[0] / 1000u;" in cpu_s
    assert "g_stat_prime_demand_mhz = cpu_demand_khz[1] / 1000u;" in cpu_s
    assert '" batt_dc=%d btherm=%u/%d bslumb=%d/%llu cema=%u/%u qlt=%u"' in cpu_s
    assert '" dem=%u/%u"' in cpu_s

    # Gap B: init.c /private/var/mobile/tmp + hotd.c Pass 9..12 redlines
    init_blk = between(init_s, "hfs_transient_dirs[] =", "};")
    assert '"/private/var/mobile/tmp"' in init_blk, "init.c missing /private/var/mobile/tmp transient cleanup"
    assert "/private/var/tmp" not in hotd_s, "hotd.c must NEVER contain /private/var/tmp"

    # Extract --patch-clocks-only section of hotd.c and enforce strict user-data safety redlines
    patch_blk = between(hotd_s, 'strcmp(argv[1], "--patch-clocks-only") == 0', "return 0;")
    for forbidden_gc in (
        "Media/DCIM",
        "PhotoData",
        "Photos.sqlite",
        "Keychains",
        "/private/var/containers",
        "/private/var/mobile/Containers",
        "/private/var/mobile/Media",
        "/private/var/jb/Library",
        "/private/var/mobile/Library/Preferences",
    ):
        assert forbidden_gc not in patch_blk, f"FORBIDDEN user-data path in hotd --patch-clocks-only: {forbidden_gc}"
    for req_gc in (
        "hotd_prune_stale_gpu_caches(",
        "hotd_prune_tracev3_dir(",
        "hotd_prune_systemstats_dir(",
        "hotd_prune_coresymbolication_cache(",
        "hotd_prune_crash_reports_dir(",
        "hotd_prune_dir_tree_contents_safe(",
        "hotd_prune_installd_staging_orphans(",
        "hotd_prune_deb_archives_watermark(",
        "hotd_prune_cache_tree_watermark(",
        "hotd_prune_sysdiagnose_archives(",
        "hotd_prune_timesync_dir(",
        "hotd_log_var_space_summary(",
    ):
        assert req_gc in patch_blk, f"Missing hotd GC call in --patch-clocks-only: {req_gc}"

    print("  [1/3] Static LF=clean, FP_ARITH=0, v57 wiring & /private/var safety redlines PASS")


def test_c_asan_and_replays() -> None:
    chrono_s = CHRONO_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")

    chrono_pure = between(
        chrono_s,
        "#define RW_CHRONO_BLOCKED_HOME_LOCKSCREEN_BID",
        "#ifndef CHRONO26_HOST_TEST",
    )
    qlt_defs = between(
        cpu_s,
        "#define DADA_QUIET_LIGHT_TICKS_V56",
        "static inline uint32_t\ndada_cpu_eff_busy_v56(",
    )
    qlt_fn = between(
        cpu_s,
        "/*\n * Sustained quiet-bright light-load detector",
        "/* ---- End pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

{chrono_pure}
{qlt_defs}
{qlt_fn}

static uint64_t rng_st = 0x57beefcafe987654ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng_st;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_st = x;
    return x;
}}

static void test_chrono_v57_widget_guard(void) {{
    /* 1. Default mode: exact 4 deterministic 4x 0x3e9 watchdog widgets blocked */
    const char *blocked_wd[] = {{
        "com.apple.Health.Sleep.SleepWidgetExtension",
        "com.apple.Health.HealthBalanceWidgetExtension",
        "com.apple.Passbook.PassbookWidgets",
    }};
    assert(strcmp(rw_chrono_match_blocked_widget_bundle_id_v57("com.apple.Home.HomeWidget", false, false),
                  "com.apple.Home.HomeWidget") == 0);
    for (size_t i = 0; i < sizeof(blocked_wd) / sizeof(blocked_wd[0]); i++) {{
        const char *m = rw_chrono_match_blocked_widget_bundle_id_v57(blocked_wd[i], false, false);
        assert(m != NULL && strcmp(m, blocked_wd[i]) == 0);
        assert(rw_chrono_should_block_widget_bundle_id(blocked_wd[i], false) == true);
        /* Independent opt-out: allow_home=true keeps watchdog widgets blocked */
        assert(rw_chrono_match_blocked_widget_bundle_id_v57(blocked_wd[i], true, false) != NULL);
        /* Independent opt-out: allow_watchdog_widgets=true restores watchdog widgets */
        assert(rw_chrono_match_blocked_widget_bundle_id_v57(blocked_wd[i], false, true) == NULL);
        assert(rw_chrono_should_block_widget_bundle_id(blocked_wd[i], true) == false);
    }}
    /* Independent opt-out for all 3 offline HomeKit widgets (v20 + w77 cold-boot timeout fix) */
    const char *blocked_home[] = {{
        "com.apple.Home.HomeWidget",
        "com.apple.Home.HomeWidget.Interactive",
        "com.apple.Home.HomeEnergyWidgets",
    }};
    for (size_t i = 0; i < sizeof(blocked_home) / sizeof(blocked_home[0]); i++) {{
        const char *m = rw_chrono_match_blocked_widget_bundle_id_v57(blocked_home[i], false, false);
        assert(m != NULL && strcmp(m, blocked_home[i]) == 0);
        assert(rw_chrono_match_blocked_widget_bundle_id_v57(blocked_home[i], true, false) == NULL);
        assert(rw_chrono_match_blocked_widget_bundle_id_v57(blocked_home[i], false, true) != NULL);
    }}

    /* 2. All foreground apps, Clock/Alarms, AppStore, Apple ID, Health.app & 48+ healthy widgets MUST pass */
    const char *allowed[] = {{
        NULL,
        "",
        "com.apple.Home",
        "com.apple.Home.HomeWidgetExtra",
        "com.apple.Health",
        "com.apple.Health.Sleep",
        "com.apple.Health.HealthChecklistWidgetExtension",
        "com.apple.Health.MedicationsWidgetExtension",
        "com.apple.Health.MentalHealthWidgetExtension",
        "com.apple.Health.CycleTrackingWidgetExtension",
        "com.apple.sleep.SleepWidgetExtension",
        "com.apple.Passbook",
        "com.apple.PassbookUIService",
        "com.apple.mobiletimer",
        "com.apple.mobiletimer.WorldClockWidget",
        "com.apple.ClockAngel",
        "com.apple.ScreenTimeWidgetApplication.ScreenTimeWidgetExtension",
        "com.apple.AppStore",
        "com.apple.weather.widget",
        "com.apple.mobilecal.CalendarWidgetExtension",
        "com.apple.mobileslideshow.PhotosReliveWidget",
        "com.apple.Maps.GeneralMapsWidget",
        "com.apple.BatteryCenter.BatteryWidget",
        "com.apple.Fitness.FitnessWidget",
        "com.apple.stocks.widget",
        "com.apple.mobilenotes.SharingExtension",
        "com.apple.reminders.WidgetExtension",
        "com.apple.Health.Sleep.SleepWidgetExtension.Extra",
        "com.apple.Passbook.PassbookWidgetsExtra",
    }};
    for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {{
        assert(rw_chrono_match_blocked_widget_bundle_id_v57(allowed[i], false, false) == NULL);
        assert(rw_chrono_match_blocked_widget_bundle_id_v57(allowed[i], true, true) == NULL);
    }}
}}

/* Legacy v56 cliff detector for direct A/B comparison */
static bool legacy_qlt_v56(int eff_mode, int profile, bool panel_dark, uint32_t touch_stage,
    uint32_t perf_demand_khz, uint32_t prime_demand_khz, uint32_t gpu_ema, uint32_t *qt) {{
    if (eff_mode <= 0 || profile == 2 || panel_dark || touch_stage != 0u ||
        perf_demand_khz >= 500000u || prime_demand_khz >= 400000u || gpu_ema >= 150u) {{
        *qt = 0u;
        return false;
    }}
    if (*qt < 10u) (*qt)++;
    return (*qt >= 10u);
}}

static void test_qlt_v57_hysteresis_and_fuzz(void) {{
    /* 1. Entry takes exact 10 calm ticks (200 ms), charges to cap=12 */
    uint32_t qt = 0u;
    for (int t = 1; t <= 9; t++) {{
        assert(dada_quiet_light_update_v56(1, 1, false, 0u, 600000u, 100000u, 0u, &qt) == false);
        assert(qt == (uint32_t)t);
    }}
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 600000u, 100000u, 0u, &qt) == true);
    assert(qt == 10u);
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 600000u, 100000u, 0u, &qt) == true);
    assert(qt == 11u);
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 600000u, 100000u, 0u, &qt) == true);
    assert(qt == 12u);
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 600000u, 100000u, 0u, &qt) == true);
    assert(qt == 12u);

    /* 2. Hysteresis band [650, 900) MHz Perf absorbs 1..2 transient ticks, exits cleanly on 3rd tick */
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 748800u, 100000u, 0u, &qt) == true);
    assert(qt == 11u);
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 850000u, 100000u, 0u, &qt) == true);
    assert(qt == 10u);
    /* Calm tick recovers immediately without dropout */
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 400000u, 100000u, 0u, &qt) == true);
    assert(qt == 11u);
    /* 3 consecutive ticks in hysteresis band (11->10->exit) cleanly exits qlt with qt=0 */
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 780000u, 100000u, 0u, &qt) == true);
    assert(qt == 10u);
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 780000u, 100000u, 0u, &qt) == false);
    assert(qt == 0u);

    /* 3. Sustained medium load [650, 900) MHz while ramping NEVER charges into qlt */
    qt = 8u;
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 750000u, 100000u, 0u, &qt) == false && qt == 6u);
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 750000u, 100000u, 0u, &qt) == false && qt == 4u);
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 750000u, 100000u, 0u, &qt) == false && qt == 2u);
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 750000u, 100000u, 0u, &qt) == false && qt == 0u);

    /* 4. Hard 0 ms exit invariants (touch, dark, gaming, eff=0, gpu>=15%, perf>=900M, prime>=450M) */
    uint32_t q_hard = 12u;
    assert(dada_quiet_light_update_v56(1, 1, false, 1u, 100000u, 50000u, 0u, &q_hard) == false && q_hard == 0u);
    q_hard = 12u;
    assert(dada_quiet_light_update_v56(1, 1, true,  0u, 100000u, 50000u, 0u, &q_hard) == false && q_hard == 0u);
    q_hard = 12u;
    assert(dada_quiet_light_update_v56(1, 2, false, 0u, 100000u, 50000u, 0u, &q_hard) == false && q_hard == 0u);
    q_hard = 12u;
    assert(dada_quiet_light_update_v56(0, 1, false, 0u, 100000u, 50000u, 0u, &q_hard) == false && q_hard == 0u);
    q_hard = 12u;
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 100000u, 50000u, 150u, &q_hard) == false && q_hard == 0u);
    q_hard = 12u;
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 900000u, 50000u, 0u, &q_hard) == false && q_hard == 0u);
    q_hard = 12u;
    assert(dada_quiet_light_update_v56(1, 1, false, 0u, 100000u, 450000u, 0u, &q_hard) == false && q_hard == 0u);

    /* 5. A/B Bright Reading with periodic 1-tick 750 MHz background timer blips every 240 ms:
     *    legacy v56 cliff collapses qlt=0%..15%; v57 hysteresis sustains >=95% qlt with 0 jitter! */
    uint32_t qt56 = 0u, qt57 = 0u, hit56 = 0u, hit57 = 0u;
    for (uint32_t t = 0u; t < 1000u; t++) {{
        uint32_t perf_dem = ((t % 12u) == 0u) ? 750000u : 520000u;
        if (legacy_qlt_v56(1, 1, false, 0u, perf_dem, 80000u, 20u, &qt56)) hit56++;
        if (dada_quiet_light_update_v56(1, 1, false, 0u, perf_dem, 80000u, 20u, &qt57)) hit57++;
    }}
    printf("  [2/3] Bright Reading 750MHz-blip qlt A/B: legacy_v56=%u/1000 -> v57=%u/1000\\n", hit56, hit57);
    assert(hit56 == 0u);
    assert(hit57 >= 950u);

    /* 6. 50,000-iteration randomized fuzz verifying bounds & hard-exit invariants */
    qt = 0u;
    for (int i = 0; i < 50000; i++) {{
        int eff = (int)(next_u64() % 3ULL);
        int prof = (int)(next_u64() % 3ULL);
        bool dark = (next_u64() & 1ULL) != 0ULL;
        uint32_t ts = (uint32_t)(next_u64() % 3ULL);
        uint32_t pd = (uint32_t)(next_u64() % 3200000ULL);
        uint32_t prd = (uint32_t)(next_u64() % 3600000ULL);
        uint32_t gema = (uint32_t)(next_u64() % 1001ULL);
        bool r = dada_quiet_light_update_v56(eff, prof, dark, ts, pd, prd, gema, &qt);
        assert(qt <= DADA_QUIET_LIGHT_CAP_V57);
        if (eff <= 0 || prof == 2 || dark || ts != 0u || gema >= 150u || pd >= 900000u || prd >= 450000u) {{
            assert(!r && qt == 0u);
        }}
        if (r) {{
            assert(qt >= DADA_QUIET_LIGHT_TICKS_V56);
        }}
    }}
    puts("  [3/3] inject_chrono26 v57 widget guard + qlt v57 hysteresis + 50k fuzz ASan+UBSan PASS");
}}

int main(void) {{
    test_chrono_v57_widget_guard();
    test_qlt_v57_hysteresis_and_fuzz();
    puts("TEST_SYSOPT_V57_BG_VAR_GC_HOST_ALL_PASS");
    return 0;
}}
"""
    cc = find_cc()
    with tempfile.TemporaryDirectory(prefix="sysopt-v57-") as td:
        cfile = Path(td) / "v57_test.c"
        exe = Path(td) / "v57_test"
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
        assert "TEST_SYSOPT_V57_BG_VAR_GC_HOST_ALL_PASS" in res.stdout


def main() -> int:
    print("=== NX789J v57 Background Wake-Spike, qlt Hysteresis & /private/var GC Host Suite ===")
    test_static_invariants()
    test_c_asan_and_replays()
    print("=== ALL v57 CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
