#!/usr/bin/env python3
"""Host ASan+UBSan unit tests for Step 41 (trial-129):
  1. RedMagic active cooling fan opt-in hysteresis thermal curves (quiet=1, perf=2, off=0 default)
  2. Fail-safe invalid temperature handling, manual precedence, screen-off pause, PPID 0x1ee hard-skip
  3. LPG 9-bit PWM frequency/duty math & Hall tachometer RPM calculation
  4. XPC sink plist safety invariants (zero hijack of bluetoothd/BTAudioHALPlugin/CommCenter)
"""
from __future__ import annotations

import os
import plistlib
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FAN_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_rm_fan.c"
XPC_PLIST = ROOT / "userland/com.redwood.xpc-sink.plist"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def main() -> int:
    fan = FAN_C.read_text(encoding="utf-8")

    # Static safety invariants on redwood_rm_fan.c
    assert "static volatile int      g_target_duty;" in fan
    assert "static volatile int      g_auto_mode = 2;" in fan  # Wave-58: stock-aligned Smart Auto default (0 HW writes during boot grace)
    assert "fan_boot_grace_suppress_w58(" in fan
    assert "if (ppid == PPID_PM8550_FLASH)" in fan
    assert "hakios_dada_panel_is_off()" in fan
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_fan_auto," in fan

    # XPC sink plist safety invariants
    pl = plistlib.loads(XPC_PLIST.read_bytes())
    ms = set(pl.get("MachServices", {}).keys())
    imm = set(pl.get("ImmediateRejectServices", []))
    # Must NEVER hijack real Bluetooth, Audio, or CommCenter services
    for forbidden in (
        "com.apple.BTAudioHALPlugin.xpc",
        "com.apple.bluetooth.xpc",
        "com.apple.server.bluetooth",
        "com.apple.coremedia.endpointmanager.xpc",
        "com.apple.commcenter.xpc",
        "com.apple.commcenter.coretelephony.xpc",
        "com.apple.accessibility.AXSpringBoardServer",
    ):
        assert forbidden not in ms, f"forbidden MachService in xpc-sink: {forbidden}"
    # Synchronous pruned-daemon XPCs remain in ImmediateRejectServices (0 ms non-blocking!)
    for required in (
        "com.apple.cloudd",
        "com.apple.kvsd",
        "com.apple.biome.access.system",
        "com.apple.biome.access.user",
    ):
        assert required in ms, f"missing {required} in MachServices"
        assert required in imm, f"missing {required} in ImmediateRejectServices"
    # Wave-101: async background stormers stay in MachServices with adaptive hold (NOT ImmediateReject)
    for held_only in (
        "com.apple.CarPlayApp.non-launching-service",
        "com.apple.analyticsd",
        "com.apple.powerlog.plxpclogger.xpc",
    ):
        assert held_only in ms, f"missing {held_only} in MachServices"
        assert held_only not in imm, f"Wave-101 stormer {held_only} must NOT be in ImmediateRejectServices"

    pure_lpg = between(
        fan,
        "/* ---- Pure LPG frequency & duty calculation",
        "/* ---- Driver state & SPMI safety helpers",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define LPG_SUBTYPE_PWM         0x0bu
#define LPG_SUBTYPE_HI_RES_PWM  0x0cu
#define FAN_PWM_PERIOD_NS       40000ULL
#define FAN_TACH_PULSES_PER_REV 3u

{pure_lpg}

int main(void) {{
    /* 1. LPG 9-bit stock frequency & duty linearity */
    struct fan_lpg_cfg cfg;
    assert(fan_lpg_calc_freq(LPG_SUBTYPE_PWM, FAN_PWM_PERIOD_NS, &cfg));
    assert(cfg.pwm_max == 511u && cfg.clk_sel == 3u && cfg.size_clk_reg == 0x07u);
    assert(fan_lpg_calc_duty(&cfg, 0u, FAN_PWM_PERIOD_NS) == 0u);
    assert(fan_lpg_calc_duty(&cfg, 50u, FAN_PWM_PERIOD_NS) >= 250u && fan_lpg_calc_duty(&cfg, 50u, FAN_PWM_PERIOD_NS) <= 260u);
    assert(fan_lpg_calc_duty(&cfg, 100u, FAN_PWM_PERIOD_NS) == 511u);
    assert(fan_tach_calc_rpm(57u, 100u) == 11400u);

    /* 2. Mode 0 (default OFF): always 0% regardless of temperature */
    assert(fan_thermal_curve_duty(0, 500, 0) == 0);
    assert(fan_thermal_curve_duty(0, 500, 100) == 0);

    /* 3. Invalid/corrupt temperatures fail safe to 0% */
    assert(fan_thermal_curve_duty(1, -2730, 0) == 0);
    assert(fan_thermal_curve_duty(2, -2730, 80) == 0);
    assert(fan_thermal_curve_duty(2, 1500, 80) == 0);

    /* 4. Mode 1 (Quiet curve: 38/42/45 C with 2.0 C hysteresis) */
    assert(fan_thermal_curve_duty(1, 379, 0) == 0);
    assert(fan_thermal_curve_duty(1, 380, 0) == 40);
    assert(fan_thermal_curve_duty(1, 365, 40) == 40);   /* hysteresis hold */
    assert(fan_thermal_curve_duty(1, 360, 40) == 0);    /* clean stop at <=36.0 C */
    assert(fan_thermal_curve_duty(1, 420, 40) == 70);
    assert(fan_thermal_curve_duty(1, 405, 70) == 70);   /* hysteresis hold */
    assert(fan_thermal_curve_duty(1, 399, 70) == 40);   /* step down */
    assert(fan_thermal_curve_duty(1, 450, 70) == 100);
    assert(fan_thermal_curve_duty(1, 435, 100) == 100); /* hysteresis hold */
    assert(fan_thermal_curve_duty(1, 429, 100) == 70);  /* step down */

    /* 5. Mode 2 (Performance curve: 35/39/42 C with 2.0 C hysteresis) */
    assert(fan_thermal_curve_duty(2, 349, 0) == 0);
    assert(fan_thermal_curve_duty(2, 350, 0) == 50);
    assert(fan_thermal_curve_duty(2, 335, 50) == 50);
    assert(fan_thermal_curve_duty(2, 330, 50) == 0);
    assert(fan_thermal_curve_duty(2, 390, 50) == 80);
    assert(fan_thermal_curve_duty(2, 375, 80) == 80);
    assert(fan_thermal_curve_duty(2, 369, 80) == 50);
    assert(fan_thermal_curve_duty(2, 420, 80) == 100);
    assert(fan_thermal_curve_duty(2, 405, 100) == 100);
    assert(fan_thermal_curve_duty(2, 399, 100) == 80);

    /* 6. Wave-58 stock-aligned boot grace: 0 HW writes for 15 s unless manual or emergency heat */
    assert(fan_boot_grace_suppress_w58(0ULL, 0, false));
    assert(fan_boot_grace_suppress_w58(14999999999ULL, 0, false));
    assert(!fan_boot_grace_suppress_w58(15000000000ULL, 0, false));
    assert(!fan_boot_grace_suppress_w58(1000000000ULL, 45, false));
    assert(!fan_boot_grace_suppress_w58(1000000000ULL, 0, true));

    /* 7. Wave-58 dark-screen passive cooling & true high-power fast-charge gating */
    assert(!fan_is_real_fast_charging_w58(4, true, false));   /* 5V/500mA USB-C SDP != fast charge */
    assert(fan_is_real_fast_charging_w58(4, true, true));     /* >=10W PD/PPS == fast charge */
    assert(!fan_is_real_fast_charging_w58(7, true, true));    /* not charging state -> false */
    assert(fan_is_real_fast_charging_w58(3, false, false));   /* fallback when batt helper absent */
    {{
        bool ba = false, sa = false;
        /* Dark screen + non-fast-charge: passive at 38.0 C batt / 55.0 C SoC (0% vs old 65%) */
        assert(fan_adaptive_thermal_duty_w58(2, 380, 550, true, false, 1, &ba, &sa) == 0 && !ba && !sa);
        /* Dark screen + non-fast-charge: spins up at 40.0 C batt (35%), stops cleanly at <=37.5 C */
        assert(fan_adaptive_thermal_duty_w58(2, 400, 550, true, false, 1, &ba, &sa) == 35 && ba);
        assert(fan_adaptive_thermal_duty_w58(2, 380, 550, true, false, 1, &ba, &sa) == 35 && ba);
        assert(fan_adaptive_thermal_duty_w58(2, 375, 550, true, false, 1, &ba, &sa) == 0 && !ba);
        /* Dark screen + non-fast-charge: SoC 70.0 C spins up (35%), stops at <=62.0 C */
        assert(fan_adaptive_thermal_duty_w58(2, 340, 700, true, false, 1, &ba, &sa) == 35 && sa);
        assert(fan_adaptive_thermal_duty_w58(2, 340, 620, true, false, 1, &ba, &sa) == 0 && !sa);
        /* Screen ON: retains full stock-aligned Smart Auto curve (35.0 C -> 40%) */
        assert(fan_adaptive_thermal_duty_w58(2, 350, 450, false, false, 1, &ba, &sa) == 40 && ba);
        ba = false; sa = false;
        /* Dark screen + real fast charge (>=10W): retains proactive fast-charge cooling (34.0 C -> 40%) */
        assert(fan_adaptive_thermal_duty_w58(2, 340, 450, true, true, 1, &ba, &sa) == 40 && ba);
        /* Dark screen overheat safety: ALWAYS 100% */
        assert(fan_adaptive_thermal_duty_w58(2, 410, 500, true, false, 2, &ba, &sa) == 100);
        /* Dark screen passive standby cadence: 10 s at <=37 C / <=60 C */
        assert(fan_loop_wait_ms_w58(true, false, false, 2, 0, 360, 520, false) == 10000u);
        assert(fan_loop_wait_ms_w58(true, false, false, 2, 0, 385, 520, false) == 5000u);
    }}

    puts("TEST_FAN_T129_HOST_ALL_PASS");
    return 0;
}}
"""
    cc = os.environ.get("HOST_CC", "/usr/bin/clang")
    with tempfile.TemporaryDirectory(prefix="t129_fan_host_") as td:
        src = Path(td) / "test_fan_t129.c"
        exe = Path(td) / "test_fan_t129"
        src.write_text(harness, encoding="utf-8")
        cmd = [
            cc, "-std=gnu11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror",
            str(src), "-o", str(exe),
        ]
        print("$", " ".join(cmd), flush=True)
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
