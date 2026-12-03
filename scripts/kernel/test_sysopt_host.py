#!/usr/bin/env python3
"""Host ASan+UBSan unit tests for Wave-1 system-wide optimizations (opt/sys-tuning):
  1. PSCI idle patch & psci_smp.c single-init + CL5 pre-disable invariants
  2. hakios_dada_cpu.c pure-integer CPU profile/ceiling tables (Balanced/Perf/Gaming + overrides)
  3. redwood_rm_fan.c dual-sensor (battery + SoC TSENS) hysteresis curve, 40ms tach math & safety invariants
  4. MiniIOMobileFramebuffer.cpp non-temporal scanoutStreamCopy equivalence & bounds under ASan
  5. hakios_dada_wifi.c noise filter (never drops ol_cpr/RDDM/stuck; respects verbose=1) & apple80211 cap
  6. hakios_nx789j_touch.c edge-latched idle fallback cadence (100ms vs 16ms)
  7. userland/init.c fast-boot self-test gating
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

PSCI_PATCH = ROOT / "patches/xnu-12377/psci-idle-cpu-sysopt.patch"
PSCI_C = ROOT / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
CPU_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
FAN_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_rm_fan.c"
FB_CPP = ROOT / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
WIFI_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
A80211_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_apple80211.c"
TOUCH_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_touch.c"
INIT_C = ROOT / "userland/init.c"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def main() -> int:
    files = [PSCI_PATCH, PSCI_C, CPU_C, FAN_C, FB_CPP, WIFI_C, A80211_C, TOUCH_C, INIT_C, Path(__file__)]
    forbidden_brand = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden_brand not in raw.lower(), f"forbidden branding in {p}"
    print(f"[1/4] Pure LF (CR=0) & branding checks PASS ({len(files)} files)")

    psci_patch = PSCI_PATCH.read_text("utf-8")
    psci_c = PSCI_C.read_text("utf-8")
    cpu_c = CPU_C.read_text("utf-8")
    fan_c = FAN_C.read_text("utf-8")
    fb_cpp = FB_CPP.read_text("utf-8")
    wifi_c = WIFI_C.read_text("utf-8")
    a80211_c = A80211_C.read_text("utf-8")
    touch_c = TOUCH_C.read_text("utf-8")
    init_c = INIT_C.read_text("utf-8")

    # Source invariants
    assert "psci_smp_idle(rem_ns)" in psci_patch
    assert "if (psci_smp_init_done) {" in psci_c
    assert "if (psci_idle_mode >= 2u && osi_rc != 0)" in psci_c
    assert "static volatile int      g_cpu_profile;" in cpu_c  # BSS 0 = balanced default
    assert "int\nhakios_dada_cpu_soc_temp_dc(void)" in cpu_c
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_cpu_profile," in cpu_c
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_cpu_stats," in cpu_c
    assert "static volatile int      g_target_duty;" in fan_c
    assert "static volatile int      g_auto_mode;" in fan_c  # BSS 0 = OFF silent boot
    assert "if (ppid == PPID_PM8550_FLASH)" in fan_c
    assert "#define FAN_TACH_WINDOW_MS      40u" in fan_c
    assert "fan_wait_interruptible(" in fan_c
    assert "fan_dual_thermal_curve_duty(" in fan_c
    assert "ldnp %0, %1, [%8]" in fb_cpp
    assert "stnp %0, %1, [%9]" in fb_cpp
    assert "dc civac, %0" in fb_cpp
    assert "kernel_thread_start_priority(&IOMobileFramebuffer::presenterMain, this, 85, &thread)" in fb_cpp
    assert "dadawifi_verbose" in wifi_c
    assert "ol_cpr(line);" in wifi_c
    assert "if (!is_set && request->req_type == 11)" in a80211_c
    assert "nx789j_touch_idle_fallback_us(int_latched)" in touch_c
    assert 'if (init_selftest_enabled(boot_arg("init_selftest")))' in init_c
    print("[2/4] Source safety & zero-regression invariants PASS")

    cpu_pure = between(
        cpu_c,
        "/* ---- Pure CPU profile & ceiling calculation",
        "/* ---- End pure CPU profile calculation",
    )
    fan_pure = between(
        fan_c,
        "/* ---- Pure LPG frequency & duty calculation",
        "/* ---- Driver state & SPMI safety helpers",
    )
    fb_pure = between(
        fb_cpp,
        "/* ---- Pure non-temporal scanout streaming copy",
        "/* ---- End scanoutStreamCopy",
    )
    wifi_pure = between(
        wifi_c,
        "/* ---- Pure Wi-Fi log noise filter",
        "/* ---- End Wi-Fi log noise filter",
    )
    touch_pure = between(
        touch_c,
        "static inline uint32_t\nnx789j_touch_idle_fallback_us(",
        "\nstatic void\nnx789j_touch_thread(",
    )
    init_pure = between(
        init_c,
        "static int\ninit_selftest_enabled(",
        "\nint\nmain(",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define LPG_SUBTYPE_PWM         0x0bu
#define LPG_SUBTYPE_HI_RES_PWM  0x0cu
#define FAN_PWM_PERIOD_NS       40000ULL
#define FAN_TACH_PULSES_PER_REV 3u

static bool has(const char *s, const char *sub) {{
    return strstr(s, sub) != NULL;
}}

{cpu_pure}
{fan_pure}
{fb_pure}
{wifi_pure}
{touch_pure}
{init_pure}

static void test_cpu_profiles(void) {{
    /* Real SM8750 CPUCP SCMI frequency tables observed in com6_live.log */
    const uint32_t perf_tbl[16] = {{
        384000, 556800, 748800, 960000, 1152000, 1363200, 1555200, 1785600,
        1977600, 2227200, 2400000, 2572800, 2841600, 3072000, 3321600, 3532800
    }};
    const uint32_t prime_tbl[16] = {{
        1017600, 1267200, 1497600, 1689600, 1958400, 2246400, 2534400, 2841600,
        3072000, 3302400, 3513600, 3724800, 3916800, 4089600, 4204800, 4320000
    }};
    struct dada_cpu_profile_cfg cfg;

    /* Profile 0 (Balanced default): exact legacy 2.4 GHz ceiling + 85/80/95 C split CPU thermals */
    dada_cpu_profile_params(0, 2400000u, 0u, 0u, 750, 700, 850, true, &cfg);
    assert(cfg.perf_max_khz == 2400000u && cfg.prime_max_khz == 2400000u);
    assert(cfg.cpu_hot_dc == 850 && cfg.cpu_cool_dc == 800 && cfg.cpu_too_hot_dc == 950);
    assert(dada_cpu_level_for_max_khz(perf_tbl, 16, 15, cfg.perf_max_khz) == 10u);
    assert(dada_cpu_level_for_max_khz(prime_tbl, 16, 13, cfg.prime_max_khz) == 5u);

    /* Profile 1 (Perf): 3.07 GHz Perf (L13) + 3.51 GHz Prime (L10), 90/83/98 C */
    dada_cpu_profile_params(1, 2400000u, 0u, 0u, 750, 700, 850, true, &cfg);
    assert(cfg.perf_max_khz == 3072000u && cfg.prime_max_khz == 3532800u);
    assert(cfg.cpu_hot_dc == 900 && cfg.cpu_cool_dc == 830 && cfg.cpu_too_hot_dc == 980);
    assert(dada_cpu_level_for_max_khz(perf_tbl, 16, 15, cfg.perf_max_khz) == 13u);
    assert(dada_cpu_level_for_max_khz(prime_tbl, 16, 13, cfg.prime_max_khz) == 10u);

    /* Profile 2 (Gaming): full sustained 3.5328 GHz Perf (L15) + 4.0896 GHz Prime (L13), never boost L14/L15 */
    dada_cpu_profile_params(2, 2400000u, 0u, 0u, 750, 700, 850, true, &cfg);
    assert(cfg.perf_max_khz == 3532800u && cfg.prime_max_khz == 4089600u);
    assert(cfg.cpu_hot_dc == 950 && cfg.cpu_cool_dc == 870 && cfg.cpu_too_hot_dc == 1020);
    assert(dada_cpu_level_for_max_khz(perf_tbl, 16, 15, cfg.perf_max_khz) == 15u);
    assert(dada_cpu_level_for_max_khz(prime_tbl, 16, 13, cfg.prime_max_khz) == 13u);

    /* Per-cluster overrides + safety bounds */
    dada_cpu_profile_params(2, 2400000u, 1977600u, 4320000u, 750, 700, 850, true, &cfg);
    assert(dada_cpu_level_for_max_khz(perf_tbl, 16, 15, cfg.perf_max_khz) == 8u);
    assert(dada_cpu_level_for_max_khz(prime_tbl, 16, 13, cfg.prime_max_khz) == 13u); /* clamped to hw_sustained! */
    assert(dada_cpu_level_for_max_khz(perf_tbl, 0, 0, 2400000u) == 0u);
    assert(dada_cpu_level_for_max_khz(perf_tbl, 16, 15, 100000u) == 0u);
}}

static void test_fan_dual_sensor_and_tach(void) {{
    /* LPG 9-bit PWM calculation sanity */
    struct fan_lpg_cfg lcfg;
    assert(fan_lpg_calc_freq(LPG_SUBTYPE_PWM, FAN_PWM_PERIOD_NS, &lcfg));
    assert(lcfg.pwm_max == 511u && fan_lpg_calc_duty(&lcfg, 0u, FAN_PWM_PERIOD_NS) == 0u);
    assert(fan_lpg_calc_duty(&lcfg, 100u, FAN_PWM_PERIOD_NS) == 511u);

    /* 40 ms tach window: 23 edges in 40 ms -> 11500 RPM; 40 edges -> 20000 RPM */
    assert(fan_tach_calc_rpm(23u, 40u) == 11500u);
    assert(fan_tach_calc_rpm(40u, 40u) == 20000u);
    assert(fan_tach_calc_rpm(57u, 100u) == 11400u);
    assert(fan_tach_calc_rpm(10u, 0u) == 0u);

    /* Mode 0 always OFF */
    assert(fan_soc_thermal_curve_duty(0, 900, 100) == 0);
    /* Corrupt / uninitialized SoC temp fails safe to 0% */
    assert(fan_soc_thermal_curve_duty(2, -2730, 80) == 0);
    assert(fan_soc_thermal_curve_duty(2, 1400, 80) == 0);

    /* Mode 1 (Quiet SoC curve: 68/76/82 C, 4.0 C hysteresis) */
    assert(fan_soc_thermal_curve_duty(1, 679, 0) == 0);
    assert(fan_soc_thermal_curve_duty(1, 680, 0) == 40);
    assert(fan_soc_thermal_curve_duty(1, 650, 40) == 40);   /* hold */
    assert(fan_soc_thermal_curve_duty(1, 640, 40) == 0);    /* stop <= 64.0 C */
    assert(fan_soc_thermal_curve_duty(1, 760, 40) == 70);
    assert(fan_soc_thermal_curve_duty(1, 725, 70) == 70);
    assert(fan_soc_thermal_curve_duty(1, 719, 70) == 40);
    assert(fan_soc_thermal_curve_duty(1, 820, 70) == 100);
    assert(fan_soc_thermal_curve_duty(1, 785, 100) == 100);
    assert(fan_soc_thermal_curve_duty(1, 779, 100) == 70);

    /* Mode 2 (Perf/Gaming SoC curve: 58/66/74 C, 4.0 C hysteresis) */
    assert(fan_soc_thermal_curve_duty(2, 579, 0) == 0);
    assert(fan_soc_thermal_curve_duty(2, 580, 0) == 50);
    assert(fan_soc_thermal_curve_duty(2, 550, 50) == 50);
    assert(fan_soc_thermal_curve_duty(2, 540, 50) == 0);
    assert(fan_soc_thermal_curve_duty(2, 660, 50) == 80);
    assert(fan_soc_thermal_curve_duty(2, 740, 80) == 100);

    /* Dual-sensor independent hysteresis fusion */
    int bd = 0, sd = 0;
    /* Cool battery (30 C) + hot SoC gaming burst (68 C) -> immediately ramps to 80% */
    assert(fan_dual_thermal_curve_duty(2, 300, 680, &bd, &sd) == 80 && bd == 0 && sd == 80);
    /* Battery warms to 40 C (80%), SoC drops to 50 C (0%) -> battery keeps fan at 80% */
    assert(fan_dual_thermal_curve_duty(2, 400, 500, &bd, &sd) == 80 && bd == 80 && sd == 0);
    /* Both cool -> clean stop */
    assert(fan_dual_thermal_curve_duty(2, 320, 500, &bd, &sd) == 0 && bd == 0 && sd == 0);
}}

static void test_scanout_stream_copy(void) {{
    const size_t sizes[] = {{ 0, 1, 7, 15, 16, 63, 64, 65, 127, 128, 191, 4864, 4864 * 3 + 17 }};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {{
        size_t len = sizes[i];
        size_t alloc_sz = (len + 128u + 63u) & ~(size_t)63u;
        uint8_t *src_buf = aligned_alloc(64, alloc_sz);
        uint8_t *dst_buf = aligned_alloc(64, alloc_sz);
        assert(src_buf != NULL && dst_buf != NULL);
        for (size_t k = 0; k < alloc_sz; k++) {{
            src_buf[k] = (uint8_t)((k * 131u + i * 17u) & 0xffu);
            dst_buf[k] = 0xa5u;
        }}
        /* Aligned copy + guard bytes */
        scanoutStreamCopy(dst_buf + 64, src_buf + 64, len);
        for (size_t k = 0; k < 64; k++) assert(dst_buf[k] == 0xa5u);
        for (size_t k = 0; k < len; k++) assert(dst_buf[64 + k] == src_buf[64 + k]);
        for (size_t k = 64 + len; k < alloc_sz; k++) assert(dst_buf[k] == 0xa5u);

        /* Unaligned offset +3 copy */
        memset(dst_buf, 0x5au, alloc_sz);
        scanoutStreamCopy(dst_buf + 67, src_buf + 65, len);
        for (size_t k = 0; k < 67; k++) assert(dst_buf[k] == 0x5au);
        for (size_t k = 0; k < len; k++) assert(dst_buf[67 + k] == src_buf[65 + k]);
        for (size_t k = 67 + len; k < alloc_sz; k++) assert(dst_buf[k] == 0x5au);

        free(src_buf);
        free(dst_buf);
    }}
}}

static void test_wifi_touch_init_helpers(void) {{
    /* Wi-Fi noise filter suppresses high-volume chatter when verbose=false, allows when verbose=true */
    assert(wifi_log_is_chatter("scan event foreign channel freq 5180", false) == true);
    assert(wifi_log_is_chatter("chan info vdev_id 0 freq 2412", false) == true);
    assert(wifi_log_is_chatter("WMI set sta ps vdev 0", false) == true);
    assert(wifi_log_is_chatter("Assign MSI to user: ce0", false) == true);
    assert(wifi_log_is_chatter("scan event foreign channel freq 5180", true) == false);
    /* Always-chatter remains muted */
    assert(wifi_log_is_chatter("rx ce pipe 1", true) == true);
    /* Critical diagnostics & OL CPR / RDDM are NEVER suppressed */
    assert(wifi_log_is_chatter("ol cpr: VDDD_WLCX_0P9 wake 920 sleep 800", false) == false);
    assert(wifi_log_is_chatter("MHI_CB_EE_RDDM entered", false) == false);
    assert(wifi_log_is_chatter("stuck: CE0 ring timeout", false) == false);
    assert(wifi_log_is_chatter("link up bss 00:11:22:33:44:55", false) == false);

    /* Touch idle fallback cadence */
    assert(nx789j_touch_idle_fallback_us(true) == 100000u);
    assert(nx789j_touch_idle_fallback_us(false) == 16000u);

    /* init.c fast-boot self-test gating */
    assert(init_selftest_enabled(NULL) == 0);
    assert(init_selftest_enabled("") == 0);
    assert(init_selftest_enabled("0") == 0);
    assert(init_selftest_enabled("10") == 0);
    assert(init_selftest_enabled("1") == 1);
}}

int main(void) {{
    test_cpu_profiles();
    test_fan_dual_sensor_and_tach();
    test_scanout_stream_copy();
    test_wifi_touch_init_helpers();
    puts("TEST_SYSOPT_HOST_ALL_PASS");
    return 0;
}}
"""
    cc = os.environ.get("HOST_CC", "/usr/bin/clang")
    with tempfile.TemporaryDirectory(prefix="sysopt_host_") as td:
        src = Path(td) / "test_sysopt.c"
        exe = Path(td) / "test_sysopt"
        src.write_text(harness, encoding="utf-8")
        cmd = [
            cc, "-std=gnu11", "-O2", "-g",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            str(src), "-o", str(exe),
        ]
        print("[3/4] Compiling ASan+UBSan harness:", " ".join(cmd), flush=True)
        subprocess.run(cmd, check=True)
        out = subprocess.check_output([str(exe)], text=True)
        assert "TEST_SYSOPT_HOST_ALL_PASS" in out, out
        print("[4/4]", out.strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
