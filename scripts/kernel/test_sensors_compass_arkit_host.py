#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for NX789J Compass & Measure/ARKit IMU stack.

Covers all layers cleanly offline (zero device contact, zero local WSL):
  [1/5] Pure LF (CR=0), py_compile & static safety redlines across owned files.
  [2/5] Kernel redwood_sensors.{c,h} on-demand IMU ring ABI, high-rate accel/mag
        selection, effective rate escalation/release, and v26 dark-screen 5000 ms preservation.
  [3/5] libredwood26_sensors.dylib virtual HID bridge pure helpers (3 HID services:
        accel 0xFF00/3, gyro 0xFF00/9, compass 0xFF0C/4; ReportInterval->Hz; unit conversions).
  [4/5] inject_location26.c NX789J ak0991x Z-offset tolerance & 3D hard-iron convergence,
        anomaly rejection, 23G90 CMDeviceMotion 88B+16B ABI, and exact CoreMotion
        sub_19c617228 quaternion->gravity roundtrip across all 4 Shepperd branches.
  [5/5] verify_sensors_arkit_live.py offline fixtures (all/series-all/serial-all), real C->Py
        E2E, mock COM7 readonly whitelist guard, zero-CDN HTML/MD XSS escape, and real
        fleet_dashboard.py auto-discovery & verdict normalization E2E.
"""
from __future__ import annotations

import importlib.util
import json
import os
import platform
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SENSORS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_sensors.c"
SENSORS_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_sensors.h"
BRIDGE_PY = REPO / "scripts/userland/build_sensors_bridge_t114.py"
LOC_C = REPO / "userland/inject_location26.c"
LOC_TEST_PY = REPO / "scripts/kernel/test_location_t117_host.py"
VERIFY_PY = REPO / "scripts/kernel/verify_sensors_arkit_live.py"
FLEET_PY = REPO / "scripts/cam_eval/fleet_dashboard.py"
THIS_PY = Path(__file__).resolve()


def pick_host_compilers() -> list[tuple[str, str]]:
    """Discover available host C compilers (preferring both clang-18/clang and gcc for dual-compiler cross-checks)."""
    found: list[tuple[str, str]] = []
    seen_real: set[str] = set()
    for group in (
        ("clang-18", ("/usr/bin/clang-18", "clang-18", "/usr/bin/clang", "clang")),
        ("gcc", ("/usr/bin/gcc", "gcc")),
    ):
        glabel, cands = group
        for cand in cands:
            resolved = cand if (cand.startswith("/") and Path(cand).is_file()) else shutil.which(cand)
            if not resolved:
                continue
            real = str(Path(resolved).resolve())
            if real in seen_real:
                continue
            seen_real.add(real)
            lbl = Path(resolved).name if glabel.startswith("clang") else "gcc"
            found.append((lbl, resolved))
            break
    if not found:
        cc = shutil.which("cc") or ("/usr/bin/cc" if Path("/usr/bin/cc").is_file() else None)
        if cc:
            found.append(("cc", cc))
    if not found:
        raise RuntimeError("No host C compiler found")
    return found


def pick_host_cc() -> str:
    return pick_host_compilers()[0][1]


def run_asan_c(cc: str, code: str, extra_srcs: list[Path] | None = None, inc_dirs: list[Path] | None = None) -> str:
    with tempfile.TemporaryDirectory(prefix="nx789j_compass_arkit_") as td:
        src = Path(td) / "harness.c"
        exe = Path(td) / "harness"
        src.write_text(code, encoding="utf-8", newline="\n")
        cmd = [
            cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-ffp-contract=off",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer",
        ]
        for inc in (inc_dirs or []):
            cmd.extend(["-I", str(inc)])
        cmd.append(str(src))
        for es in (extra_srcs or []):
            cmd.append(str(es))
        cmd.extend(["-lm", "-o", str(exe)])
        r = subprocess.run(cmd, capture_output=True, text=True)
        assert r.returncode == 0, f"Host compile failed ({cc}):\nCMD: {' '.join(cmd)}\nSTDERR:\n{r.stderr}"
        env = dict(
            os.environ,
            ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
            UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1",
        )
        run = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        assert run.returncode == 0, f"ASan+UBSan run failed ({cc}):\nSTDOUT:\n{run.stdout}\nSTDERR:\n{run.stderr}"
        return run.stdout.strip()


def run_dual_asan_c(
    compilers: list[tuple[str, str]],
    code: str,
    extra_srcs: list[Path] | None = None,
    inc_dirs: list[Path] | None = None,
) -> tuple[str, list[str]]:
    """Run strict ASan+UBSan under all discovered host compilers and assert identical output across toolchains."""
    outs: list[tuple[str, str]] = []
    for name, cc in compilers:
        outs.append((name, run_asan_c(cc, code, extra_srcs=extra_srcs, inc_dirs=inc_dirs)))
    ref_name, ref_out = outs[0]
    for name, out in outs[1:]:
        assert out == ref_out, f"Dual-compiler output divergence ({ref_name} vs {name}):\n{ref_name}: {ref_out!r}\n{name}: {out!r}"
    return ref_out, [n for n, _ in outs]


def run_tsan_c(
    compilers: list[tuple[str, str]],
    code: str,
    inc_dirs: list[Path] | None = None,
) -> tuple[str, list[str]]:
    """Run 4-thread ThreadSanitizer (-fsanitize=thread) across all discovered host compilers (zero data races/deadlocks)."""
    outs: list[tuple[str, str]] = []
    setarch_bin = shutil.which("setarch") if sys.platform.startswith("linux") else None
    mach = platform.machine() or "x86_64"
    for name, cc in compilers:
        with tempfile.TemporaryDirectory(prefix="nx789j_tsan_") as td:
            src = Path(td) / "tsan_harness.c"
            exe = Path(td) / "tsan_harness"
            src.write_text(code, encoding="utf-8", newline="\n")
            cmd = [
                cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-pthread", "-fsanitize=thread", "-fno-omit-frame-pointer",
            ]
            for inc in (inc_dirs or []):
                cmd.extend(["-I", str(inc)])
            cmd.extend([str(src), "-lm", "-o", str(exe)])
            r = subprocess.run(cmd, capture_output=True, text=True)
            assert r.returncode == 0, f"TSan compile failed ({name}):\nCMD: {' '.join(cmd)}\nSTDERR:\n{r.stderr}"
            env = dict(
                os.environ,
                TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1",
            )
            exec_cmd = [setarch_bin, mach, "-R", str(exe)] if setarch_bin else [str(exe)]
            run = subprocess.run(exec_cmd, capture_output=True, text=True, env=env)
            assert run.returncode == 0, f"TSan run failed ({name}):\nSTDOUT:\n{run.stdout}\nSTDERR:\n{run.stderr}"
            outs.append((name, run.stdout.strip()))
    return outs[0][1], [n for n, _ in outs]


def gate1_static_and_lf() -> None:
    print("[1/5] Checking pure LF (CR=0), py_compile & static safety redlines...")
    for p in (SENSORS_C, SENSORS_H, BRIDGE_PY, LOC_C, LOC_TEST_PY, VERIFY_PY, THIS_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
    with tempfile.TemporaryDirectory(prefix="nx789j_pycompile_") as td:
        for pyf in (BRIDGE_PY, LOC_TEST_PY, VERIFY_PY, THIS_PY):
            py_compile.compile(str(pyf), cfile=str(Path(td) / (pyf.stem + ".pyc")), doraise=True)

    bridge_txt = BRIDGE_PY.read_text(encoding="utf-8")
    for tok in (
        "IOHIDEventCreateGyroEvent",
        "IOHIDEventCreateCompassEvent",
        "IOHIDEventCreateVendorDefinedEvent",
        "IOHIDEventCreateProximtyEvent",
        "Redwood gyro",
        "Redwood compass",
        "Redwood fusion",
        "Redwood proximity",
        "Placement",
        "NeedsHostState",
        "DetectionMode",
        "ProximityDetectionMode",
        "rw_sensors_bks_prox_mode_to_detection_mode",
        "rw_sensors_prox_mode_to_want",
        "rw_sensors_prox_ctl_wake_dark",
        "RW_HID_PAGE_APPLE_SENSOR",
        "RW_HID_USAGE_FUSION",
        "0xFF0C",
        "ReportInterval",
        "RW_SNSIOC_ACCEL_CTL",
        "RW_SNSIOC_GYRO_CTL",
        "RW_SNSIOC_MAG_CTL",
        "RW_SNSIOC_PROX_CTL",
        "rw_sensors_imu_poll_sleep_us",
        "rw_sensors_imu_backoff_step",
        "rw_sensors_pump_sleep_us",
        "RW_IMU_POLL_PROX_ONLY_US",
        "rw_sensors_imu_rearm_step",
        "rw_sensors_prox_to_hid_mask",
        "rw_sensors_slot_desired_hz",
        "rw_sensors_mono_ts",
        "rw_sensors_fusion_dt_s",
        "rw_sensors_burst_should_catchup",
        "rw_sensors_normalize_interval_us",
        "g_imu_rearm_hint",
    ):
        assert tok in bridge_txt, f"Missing expected bridge token {tok!r}"
    assert "/System/Library/PrivateFrameworks/" not in bridge_txt, "PrivateFrameworks hard link forbidden"

    loc_txt = LOC_C.read_text(encoding="utf-8")
    nocmt = re.sub(r"/\*.*?\*/", "", loc_txt, flags=re.S)
    nocmt = re.sub(r"//.*", "", nocmt)
    for bad in ("ml_io_unmap", "0x1ee", "s7i", "/dev/sdf", "modemst1", "modemst2"):
        assert bad not in nocmt, f"Forbidden token {bad!r} in inject_location26.c"
    for tok in (
        "RW_LOC_SNSIOC_MAG_CTL",
        "RW_LOC_SNSIOC_G_MAG_BATCH",
        "RW_LOC_SNSIOC_G_ACCEL_BATCH",
        "initWithDeviceMotion:internal:timestamp:",
        "rw_loc_verify_dm_type_encoding",
        "rw_compass_compute_device_motion",
        "rw_loc_compass_backoff_step",
        "rw_loc_compass_rearm_step",
        "rw_loc_normalize_heading_orient",
        "native_seen",
    ):
        assert tok in nocmt, f"Missing expected inject_location26 token {tok!r}"
    print("  PASS: 7 owned files pure LF (CR=0), py_compile OK, zero forbidden hardware/PrivateFrameworks refs")


def gate2_kernel_imu_rings(compilers: list[tuple[str, str]]) -> None:
    print("[2/5] Testing kernel redwood_sensors.{c,h} on-demand IMU rings, dark-screen & dual-compiler + 8T TSan...")
    code = f'#include "{SENSORS_C.as_posix()}"\n' + r'''
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

_Static_assert(RW_GYRO_RING_SIZE == 128u, "RW_GYRO_RING_SIZE bumped to 128 for 208 Hz VIO");
_Static_assert(sizeof(struct rw_gyro_sample) == 24u, "rw_gyro_sample 24 B");
_Static_assert(sizeof(struct rw_gyro_ctl) == 16u, "rw_gyro_ctl 16 B");
_Static_assert(sizeof(struct rw_gyro_batch) == 784u, "rw_gyro_batch 784 B");
_Static_assert(sizeof(struct rw_mag_sample) == 24u, "rw_mag_sample 24 B");
_Static_assert(sizeof(struct rw_mag_ctl) == 16u, "rw_mag_ctl 16 B");
_Static_assert(sizeof(struct rw_mag_batch) == 784u, "rw_mag_batch 784 B");
_Static_assert(sizeof(struct rw_accel_sample) == 24u, "rw_accel_sample 24 B");
_Static_assert(sizeof(struct rw_accel_ctl) == 16u, "rw_accel_ctl 16 B");
_Static_assert(sizeof(struct rw_accel_batch) == 784u, "rw_accel_batch 784 B");
_Static_assert(sizeof(struct rw_prox_ctl) == 16u, "rw_prox_ctl 16 B");

int main(void) {
    /* 1. High-rate accel selection against real SM8750 bmi26x advertised rates */
    struct rw_ssc_attr_info bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.rate_count = 6u;
    bmi.rates_milli_hz[0] = 13000u;
    bmi.rates_milli_hz[1] = 26000u;
    bmi.rates_milli_hz[2] = 52000u;
    bmi.rates_milli_hz[3] = 104000u;
    bmi.rates_milli_hz[4] = 208000u;
    bmi.rates_milli_hz[5] = 416000u;
    assert(rw_ssc_pick_accel_high_rate_milli_hz(&bmi, 20u) == 26000u);
    assert(rw_ssc_pick_accel_high_rate_milli_hz(&bmi, 100u) == 104000u);
    assert(rw_ssc_pick_accel_high_rate_milli_hz(&bmi, 200u) == 208000u);
    assert(rw_ssc_pick_accel_high_rate_milli_hz(&bmi, 0u) == 13000u);
    assert(rw_ssc_pick_accel_high_rate_milli_hz(&bmi, 500u) == 208000u);
    assert(rw_ssc_pick_accel_high_rate_milli_hz(NULL, 100u) == 100000u);

    /* 2. Magnetometer rate selection against real SM8750 ak0991x advertised rates */
    struct rw_ssc_attr_info ak;
    memset(&ak, 0, sizeof(ak));
    ak.rate_count = 4u;
    ak.rates_milli_hz[0] = 10000u;
    ak.rates_milli_hz[1] = 20000u;
    ak.rates_milli_hz[2] = 50000u;
    ak.rates_milli_hz[3] = 100000u;
    assert(rw_ssc_pick_mag_rate_milli_hz(&ak, 10u) == 10000u);
    assert(rw_ssc_pick_mag_rate_milli_hz(&ak, 50u) == 50000u);
    assert(rw_ssc_pick_mag_rate_milli_hz(&ak, 100u) == 100000u);
    assert(rw_ssc_pick_mag_rate_milli_hz(&ak, 0u) == 50000u);
    assert(rw_ssc_pick_mag_rate_milli_hz(&ak, 1u) == 10000u);
    assert(rw_ssc_pick_mag_rate_milli_hz(&ak, 300u) == 100000u);
    assert(rw_ssc_pick_mag_rate_milli_hz(NULL, 50u) == 50000u);

    /* 3. Effective accel & mag Hz escalation + zero-idle release */
    assert(rw_sensors_effective_accel_hz(20u, 0u, 0u) == 20u);
    assert(rw_sensors_effective_accel_hz(20u, 1u, 100u) == 100u);
    assert(rw_sensors_effective_accel_hz(20u, 2u, 200u) == 200u);
    assert(rw_sensors_effective_accel_hz(20u, 1u, 10u) == 20u); /* never drops below base_hz */
    assert(rw_sensors_effective_accel_hz(20u, 0u, 200u) == 20u); /* releases back to 20 Hz */

    assert(rw_sensors_effective_mag_hz(false, 0u, 0u) == 0u);
    assert(rw_sensors_effective_mag_hz(true, 0u, 0u) == 10u);
    assert(rw_sensors_effective_mag_hz(false, 1u, 50u) == 50u);
    assert(rw_sensors_effective_mag_hz(false, 1u, 100u) == 100u);
    assert(rw_sensors_effective_mag_hz(false, 1u, 0u) == 50u);
    assert(rw_sensors_effective_mag_hz(false, 0u, 100u) == 0u);

    /* 4. v26 dark-screen 5000 ms coalesced standby strictly preserved */
    uint32_t base_dark = rw_sensors_worker_sleep_ms(true, 0u, RW_SENSOR_EN_DEFAULT_STAGE2, 0u, false);
    assert(base_dark == 1000u);
    assert(rw_sensors_worker_sleep_ms_v26(base_dark, true, 0u, false, true) == 5000u);
    /* Even if a userland client left refs>0 when screen went dark, once kernel unsubs (sub=0, gyro=0), dark sleep is 5000 ms */
    uint32_t base_dark_refs = rw_sensors_worker_sleep_ms(true, 0u, RW_SENSOR_EN_DEFAULT_STAGE2, 2u, false);
    assert(rw_sensors_worker_sleep_ms_v26(base_dark_refs, true, 0u, false, true) == 5000u);

    /* 4b. Wave 9: Dark-screen-aware MAG/GYRO/ACCEL ctl re-arm & on-demand PROX guard */
    {
        uint32_t refs = 0u, thz = 0u;
        uint64_t lp = 0ULL;
        /* Bright acquire wakes worker immediately */
        assert(rw_sensors_ctl_apply_dark_aware(1u, 50u, 5u, 100u, 50u, false, &refs, &thz, &lp, 1000ULL) == true);
        assert(refs == 1u && thz == 50u && lp == 1000ULL);
        /* Bright steady keepalive at same rate refreshes poll timestamp with ZERO spurious wakeup */
        assert(rw_sensors_ctl_apply_dark_aware(2u, 50u, 5u, 100u, 50u, false, &refs, &thz, &lp, 2000ULL) == false);
        assert(refs == 1u && thz == 50u && lp == 2000ULL);
        /* Bright rate escalation (50 -> 100 Hz) wakes worker without leaking extra ref */
        assert(rw_sensors_ctl_apply_dark_aware(2u, 100u, 5u, 100u, 50u, false, &refs, &thz, &lp, 2500ULL) == true);
        assert(refs == 1u && thz == 100u);
        /* Simulate kernel stale-watchdog clearing refs while screen is dark */
        refs = 0u; thz = 0u;
        /* Dark keepalive (enable=2) MUST NOT resurrect stale refs or wake worker (preserves 5000 ms standby!) */
        assert(rw_sensors_ctl_apply_dark_aware(2u, 50u, 5u, 100u, 50u, true, &refs, &thz, &lp, 8000ULL) == false);
        assert(refs == 0u && thz == 0u);
        /* Screen wakes (!dark): next keepalive (enable=2) immediately re-arms mag stream & wakes worker! */
        assert(rw_sensors_ctl_apply_dark_aware(2u, 50u, 5u, 100u, 50u, false, &refs, &thz, &lp, 9000ULL) == true);
        assert(refs == 1u && thz == 50u && lp == 9000ULL);
        /* Dark release decrements cleanly without waking dark-suspended worker */
        assert(rw_sensors_ctl_apply_dark_aware(0u, 0u, 5u, 100u, 50u, true, &refs, &thz, &lp, 10000ULL) == false);
        assert(refs == 0u && thz == 0u);

        /* On-demand proximity: normal dark standby = ALWAYS false (sub=0x0); active call wake_dark = true */
        assert(rw_sensors_want_prox(true,  true,  false, 0u, false) == false);
        assert(rw_sensors_want_prox(true,  true,  true,  0u, false) == false);
        assert(rw_sensors_want_prox(true,  true,  false, 1u, false) == false);
        assert(rw_sensors_want_prox(true,  true,  false, 1u, true)  == true);
        assert(rw_sensors_want_prox(true,  false, true,  1u, true)  == false); /* svc down -> false */
        assert(rw_sensors_want_prox(false, true,  false, 0u, false) == false);
        assert(rw_sensors_want_prox(false, true,  false, 1u, false) == true);
        assert(rw_sensors_want_prox(false, true,  true,  0u, false) == true);
    }

    /* 4c. Wave 10: QTimer 19.2 MHz sync & zero-drop batch window dual-compiler verification */
    {
        struct rw_qtimer_sync qs;
        uint64_t g_last = 0ULL, a_last = 0ULL;
        const uint64_t dt_208 = 92308ULL;
        const uint64_t q0 = 0x2000000000ULL;
        const uint64_t off = 123456789ULL;
        rw_qtimer_sync_init(&qs);
        for (uint64_t b = 0; b < 6ULL; b++) {
            uint64_t t_arr = q0 + (b * 4ULL + 3ULL) * dt_208 + off + 9600ULL;
            uint64_t ts[4];
            for (unsigned k = 0u; k < 4u; k++) {
                ts[k] = rw_qtimer_sync_map(&qs, q0 + (b * 4ULL + k) * dt_208, t_arr, &g_last);
            }
            if (b >= 1ULL) {
                for (unsigned k = 1u; k < 4u; k++) {
                    uint64_t d = ts[k] - ts[k - 1u];
                    assert(d >= dt_208 - 100ULL && d <= dt_208 + 100ULL);
                }
            }
        }
        uint64_t q_sync = q0 + 24ULL * dt_208;
        uint64_t tg = rw_qtimer_sync_map(&qs, q_sync, q_sync + off + 9600ULL, &g_last);
        uint64_t ta = rw_qtimer_sync_map(&qs, q_sync + 10ULL, q_sync + off + 15000ULL, &a_last);
        assert(ta > tg && (ta - tg) <= 35ULL);
        uint32_t drop = 0u;
        uint64_t st = 0ULL, nx = 0ULL;
        assert(rw_sensors_batch_window(10ULL, 60ULL, 128u, 32u, &drop, &st, &nx) == 32u);
        assert(st == 10ULL && nx == 42ULL && drop == 0u);
        assert(rw_sensors_batch_window(nx, 60ULL, 128u, 32u, &drop, &st, &nx) == 18u);
        assert(st == 42ULL && nx == 60ULL && drop == 0u);

        /* Wave 12: Stage 1 accel lost-wakeup race & bounded retry cap dual-compiler check */
        bool disc[RW_SENSOR_COUNT] = { false, true, true, true, true };
        bool done[RW_SENSOR_COUNT] = { false, false, true, true, true };
        uint8_t tries[RW_SENSOR_COUNT] = { 0u, 0u, 1u, 1u, 1u };
        assert(rw_sensors_missing_attr_mask(disc, done, tries, RW_SENSOR_ATTR_MAX_TRIES) == (1u << RW_SENSOR_GYRO));
        done[RW_SENSOR_GYRO] = true;
        disc[RW_SENSOR_ACCEL] = true;
        assert(rw_sensors_missing_attr_mask(disc, done, tries, RW_SENSOR_ATTR_MAX_TRIES) == (1u << RW_SENSOR_ACCEL));
        tries[RW_SENSOR_ACCEL] = RW_SENSOR_ATTR_MAX_TRIES;
        assert(rw_sensors_missing_attr_mask(disc, done, tries, RW_SENSOR_ATTR_MAX_TRIES) == 0u);

        /* Wave 13: Fresh-subscribe gyro/mag batch window suppresses stale Run-1 replay */
        assert(rw_sensors_batch_window_fresh(0ULL, 5000ULL, 5000ULL, 128u, 32u, &drop, &st, &nx) == 0u);
        assert(st == 5000ULL && nx == 5000ULL && drop == 0u);
        assert(rw_sensors_batch_window_fresh(0ULL, 5006ULL, 5000ULL, 128u, 32u, &drop, &st, &nx) == 6u);
        assert(st == 5000ULL && nx == 5006ULL && drop == 0u);
        assert(rw_sensors_batch_window_fresh(5006ULL, 5046ULL, 5000ULL, 128u, 32u, &drop, &st, &nx) == 32u);
        assert(st == 5006ULL && nx == 5038ULL && drop == 0u);

        /* Wave 15: Continuous-clock sleep bridging + online mag hard/soft-iron calibrator dual-compiler check */
        struct rw_qtimer_sync qsc;
        uint64_t cg_last = 0ULL;
        const uint64_t sleep_ticks = 600ULL * 19200000ULL;
        rw_qtimer_sync_init(&qsc);
        uint64_t t_pre = rw_qtimer_sync_map_cont(&qsc, q0, q0 + off + 9600ULL, q0 + off + 9600ULL, &cg_last);
        uint64_t q_after = q0 + sleep_ticks + dt_208;
        uint64_t c_after = q_after + off + 9600ULL;
        uint64_t t_post = rw_qtimer_sync_map_cont(&qsc, q_after, c_after, c_after - sleep_ticks, &cg_last);
        assert(t_post > t_pre && qsc.resync_count == 0u && qsc.sleep_bridge_count == 1u);

        struct rw_mag_cal mcal;
        int32_t mox = 0, moy = 0, moz = 0, macc = 0;
        static const int32_t kC8[8] = { 45000, 31820, 0, -31820, -45000, -31820, 0, 31820 };
        static const int32_t kS8[8] = { 0, 31820, 45000, 31820, 0, -31820, -45000, -31820 };
        rw_mag_cal_init(&mcal);
        for (int r = 0; r < 4; r++) {
            for (int i = 0; i < 8; i++) {
                assert(rw_mag_cal_update(&mcal, -20500 + (kC8[i] * 130) / 100,
                    32900 + (kS8[i] * 80) / 100, 168700, &mox, &moy, &moz, &macc));
            }
        }
        assert(mcal.level == 2u && moz >= -5000 && moz <= 5000);
        assert(!rw_mag_cal_update(&mcal, 480000, 0, 168700, &mox, &moy, &moz, &macc));
        assert(mcal.spike_rejects == 1u && mcal.env_resets == 0u);
        /* Wave 16: Calibrated rapid 180-deg instant flip passes shell gate with 0 extra rejects/resets */
        assert(rw_mag_cal_update(&mcal, -20500 + (45000 * 130) / 100, 32900, 168700, &mox, &moy, &moz, &macc));
        int32_t pre_x = mox;
        assert(rw_mag_cal_update(&mcal, -20500 - (45000 * 130) / 100, 32900, 168700, &mox, &moy, &moz, &macc));
        assert(mcal.spike_rejects == 1u && mcal.env_resets == 0u && mox < -30000 && pre_x > 30000);
        /* Wave 97: Stationary zero-drift guard (1024 desk-still noisy samples MUST NOT shrink bounds or drag bias!) */
        int32_t saved_bx = mcal.bias_mut[0], saved_by = mcal.bias_mut[1], saved_bz = mcal.bias_mut[2];
        int32_t saved_minx = mcal.min_mut[0], saved_maxx = mcal.max_mut[0];
        for (int s = 0; s < 1024; s++) {
            int32_t jitter = ((s & 1) ? 400 : -400);
            assert(rw_mag_cal_update(&mcal, -20500 - (45000 * 130) / 100 + jitter, 32900 - jitter, 168700 + jitter,
                &mox, &moy, &moz, &macc));
        }
        assert(mcal.bias_mut[0] == saved_bx && mcal.bias_mut[1] == saved_by && mcal.bias_mut[2] == saved_bz);
        assert(mcal.min_mut[0] == saved_minx && mcal.max_mut[0] == saved_maxx);

        /* Wave 97: QSH sns_cal_event (msg_id=1022) pure-integer decode + Sc = CM*((S.*SF)-B) verification */
        {
            int32_t qv = 0;
            assert(rw_f32_bits_to_q16(0x3F800000u, &qv) && qv == 65536);
            assert(rw_f32_bits_to_q16(0xBF000000u, &qv) && qv == -32768);
            assert(rw_f32_bits_to_q16(0x00000000u, &qv) && qv == 0);
            assert(!rw_f32_bits_to_q16(0x7FC00000u, &qv)); /* NaN */
            assert(!rw_f32_bits_to_q16(0x47000000u, &qv)); /* 32768.0 >= INT32_MAX/65536 overflow */

            /* Packed sns_cal_event: bias=(-16.5, 31.0, 168.5), scale=(1.0, 1.0, 1.0), status=3, cal_id=7 */
            uint8_t pb[64];
            size_t p = 0u;
            uint32_t b_bits[3] = { 0xC1840000u, 0x41F80000u, 0x43288000u }; /* -16.5f, 31.0f, 168.5f */
            uint32_t s_bits[3] = { 0x3F800000u, 0x3F800000u, 0x3F800000u }; /* 1.0f, 1.0f, 1.0f */
            pb[p++] = (1u << 3) | 2u; pb[p++] = 12u;
            for (int i = 0; i < 3; i++) {
                pb[p++] = (uint8_t)(b_bits[i] & 0xFFu); pb[p++] = (uint8_t)((b_bits[i] >> 8) & 0xFFu);
                pb[p++] = (uint8_t)((b_bits[i] >> 16) & 0xFFu); pb[p++] = (uint8_t)((b_bits[i] >> 24) & 0xFFu);
            }
            pb[p++] = (2u << 3) | 2u; pb[p++] = 12u;
            for (int i = 0; i < 3; i++) {
                pb[p++] = (uint8_t)(s_bits[i] & 0xFFu); pb[p++] = (uint8_t)((s_bits[i] >> 8) & 0xFFu);
                pb[p++] = (uint8_t)((s_bits[i] >> 16) & 0xFFu); pb[p++] = (uint8_t)((s_bits[i] >> 24) & 0xFFu);
            }
            pb[p++] = (4u << 3) | 0u; pb[p++] = 3u;
            pb[p++] = (5u << 3) | 5u; pb[p++] = 7u; pb[p++] = 0u; pb[p++] = 0u; pb[p++] = 0u;

            struct rw_ssc_cal_event cev;
            assert(rw_ssc_pb_decode_cal_event(pb, p, &cev));
            assert(cev.has_bias && cev.bias_milli[0] == -16500 && cev.bias_milli[1] == 31000 && cev.bias_milli[2] == 168500);
            assert(cev.has_scale && cev.scale_q16[0] == 65536 && cev.scale_q16[1] == 65536 && cev.scale_q16[2] == 65536);
            assert(cev.has_status && cev.status == 3 && cev.has_cal_id && cev.cal_id == 7u);

            struct rw_qsh_cal_state qst;
            rw_qsh_cal_init(&qst);
            assert(rw_qsh_cal_ingest(&qst, &cev, 1000000));
            assert(qst.valid && qst.status == 3);
            int32_t qx = 0, qy = 0, qz = 0;
            assert(rw_qsh_cal_apply_3d(&qst, -16500, 61000, 128500, 5000000, &qx, &qy, &qz));
            assert(qx == 0 && qy == 30000 && qz == -40000);

            /* Wave-99: off-diagonal axis-swap comp_matrix + 9-axis rotv Q16.16 decoder (FP_ARITH=0) */
            struct rw_ssc_cal_event cev_rot;
            memset(&cev_rot, 0, sizeof(cev_rot));
            cev_rot.has_bias = true;
            cev_rot.has_comp_matrix = true;
            /* 90 deg XY rotation matrix [[0, -1, 0], [1, 0, 0], [0, 0, 1]] (diagonal sum = 1, zero on X/Y) */
            cev_rot.comp_q16[1] = -65536;
            cev_rot.comp_q16[3] =  65536;
            cev_rot.comp_q16[8] =  65536;
            cev_rot.has_status = true;
            cev_rot.status = 3;
            assert(rw_qsh_cal_ingest(&qst, &cev_rot, 1000000));
            assert(qst.has_comp_matrix);
            assert(rw_qsh_cal_apply_3d(&qst, 10000, 20000, -30000, 5000000, &qx, &qy, &qz));
            assert(qx == -20000 && qy == 10000 && qz == -30000);

            struct rw_ssc_std_event rev;
            struct rw_rotv_sample rv;
            memset(&rev, 0, sizeof(rev));
            rev.count = 5u;
            /* Flat facing East (90 deg CW around +Z -> q=(0, 0, -0.70710678, +0.70710678)) */
            rev.raw_f32[0] = 0x00000000u; /* 0.0f */
            rev.raw_f32[1] = 0x00000000u; /* 0.0f */
            rev.raw_f32[2] = 0xbf3504f3u; /* -0.70710678f */
            rev.raw_f32[3] = 0x3f3504f3u; /* +0.70710678f */
            rev.raw_f32[4] = 0x3dcccccdU; /* 0.1f rad */
            for (int k = 0; k < 5; k++) rev.val_valid[k] = true;
            rev.val_milli[4] = 100;
            rev.has_accuracy = true;
            rev.accuracy = 3;
            assert(rw_ssc_std_to_rotv_q16(&rev, &rv));
            assert(rv.qx_q16 == 0 && rv.qy_q16 == 0);
            assert(rv.qz_q16 < -46335 && rv.qz_q16 > -46347);
            assert(rv.qw_q16 >  46335 && rv.qw_q16 <  46347);
            assert(rv.acc_mrad == 100 && rv.status == 3);
            /* Zero quaternion and NaN must be rejected */
            rev.raw_f32[2] = 0u; rev.raw_f32[3] = 0u;
            assert(!rw_ssc_std_to_rotv_q16(&rev, &rv));
            rev.raw_f32[3] = 0x7fc00000u;
            assert(!rw_ssc_std_to_rotv_q16(&rev, &rv));
        }
        assert(rw_sensors_worker_sleep_ms_w16(false, 0x3u, 0x3u, 0u, false, false, false, false, true) == 1000u);
        assert(rw_sensors_worker_sleep_ms_w16(true,  0x0u, 0x3u, 0u, false, false, false, false, true) == 5000u);
        assert(!rw_als_cold_boot_ready(0u, 1u, true, 20000ULL, 1000ULL, 1000ULL));
    }

    /* 5. 50,000-step deterministic xorshift64 strict ASan+UBSan Fuzz on kernel rate/escalation/dark/mount/orient/PB */
    {
        uint64_t rng = 0xC0FFEE123456789BULL;
        struct rw_orient_fsm fsm;
        int32_t mat[9];
        rw_orient_fsm_init(&fsm);
        rw_ssc_mount_matrix_identity(mat);
        uint32_t dark_checks = 0u, orient_changes = 0u, pb_decoded = 0u;
        uint64_t digest = 1469598103934665603ULL;
        for (uint32_t step = 0; step < 50000u; step++) {
            struct rw_ssc_attr_info attr;
            memset(&attr, 0, sizeof(attr));
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            uint32_t rc = (uint32_t)(rng % (RW_SSC_MAX_ATTR_RATES + 4u));
            attr.rate_count = rc;
            for (uint32_t j = 0; j < RW_SSC_MAX_ATTR_RATES; j++) {
                rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                attr.rates_milli_hz[j] = (uint32_t)((rng & 0x7FFFFu) * 10u);
            }
            uint32_t target_hz = (step % 61u == 0u) ? 0u : ((step % 59u == 0u) ? 0xFFFFFFFFu : (uint32_t)(rng % 500u));
            uint32_t base_hz = 1u + (uint32_t)((rng >> 9) % 100u);
            uint32_t refs = (uint32_t)((rng >> 17) & 3u);
            bool sys_mag = ((rng >> 19) & 1u) != 0u;
            bool dark = ((rng >> 20) & 1u) != 0u;
            uint32_t sub = dark ? 0u : (uint32_t)((rng >> 21) & 0x1Fu);

            uint32_t r_al = rw_ssc_pick_accel_rate_milli_hz(&attr, target_hz);
            uint32_t r_ah = rw_ssc_pick_accel_high_rate_milli_hz(&attr, target_hz);
            uint32_t r_gy = rw_ssc_pick_gyro_rate_milli_hz(&attr, target_hz);
            uint32_t r_mg = rw_ssc_pick_mag_rate_milli_hz(&attr, target_hz);
            assert(r_al > 0u && r_ah > 0u && r_gy > 0u && r_mg > 0u);

            uint32_t clamped_base = (base_hz < RW_SENSOR_ACCEL_HZ_MIN) ? RW_SENSOR_ACCEL_HZ_MIN :
                                    (base_hz > RW_SENSOR_ACCEL_HZ_MAX) ? RW_SENSOR_ACCEL_HZ_MAX : base_hz;
            uint32_t eff_a = rw_sensors_effective_accel_hz(base_hz, refs, target_hz);
            assert(eff_a >= clamped_base && eff_a <= RW_SENSOR_ACCEL_HIGH_HZ_MAX);
            if (refs == 0u) assert(eff_a == clamped_base);
            uint32_t eff_m = rw_sensors_effective_mag_hz(sys_mag, refs, target_hz);
            if (!sys_mag && refs == 0u) assert(eff_m == 0u);
            if (sys_mag || refs > 0u) assert(eff_m > 0u);

            uint32_t base_slp = rw_sensors_worker_sleep_ms(dark, sub, RW_SENSOR_EN_DEFAULT_STAGE2, refs, false);
            uint32_t v26_slp = rw_sensors_worker_sleep_ms_v26(base_slp, dark, sub, false, true);
            if (dark && sub == 0u) {
                assert(v26_slp == 5000u);
                dark_checks++;
            }

            int32_t ox = 0, oy = 0, oz = 0;
            int32_t mx = (int32_t)((int32_t)(rng & 0xFFFFu) - 32768);
            int32_t my = (int32_t)((int32_t)((rng >> 16) & 0xFFFFu) - 32768);
            int32_t mz = (int32_t)((int32_t)((rng >> 32) & 0xFFFFu) - 32768);
            rw_ssc_apply_mount_matrix_mg(mat, mx, my, mz, &ox, &oy, &oz);
            rw_ssc_apply_mount_matrix_mrad(mat, mx, my, mz, &ox, &oy, &oz);

            uint32_t new_o = 0u;
            if (rw_orient_fsm_update(&fsm, mx / 16, my / 16, mz / 16, (uint64_t)step * 100ULL, &new_o)) {
                assert(new_o >= 1u && new_o <= 4u);
                orient_changes++;
            }

            uint8_t pb_buf[24];
            size_t pb_len = (size_t)(rng % sizeof(pb_buf));
            for (size_t b = 0; b < pb_len; b++) {
                pb_buf[b] = (uint8_t)((rng >> ((b & 7u) * 8u)) ^ (b * 37u));
            }
            struct rw_ssc_std_event sev;
            if (rw_ssc_pb_decode_std_sensor_event(pb_buf, pb_len, &sev)) {
                pb_decoded++;
            }
            digest ^= (uint64_t)r_al ^ ((uint64_t)r_ah << 11) ^ ((uint64_t)eff_a << 22) ^ ((uint64_t)v26_slp << 33) ^ (uint64_t)(uint32_t)ox;
            digest *= 1099511628211ULL;
        }
        assert(dark_checks > 10000u);
        printf("  PASS: kernel IMU ring ABI, bmi26x/ak0991x rate selectors, escalation, dark 5000 ms & 50,000-step strict Fuzz verified (digest=0x%016" PRIx64 ", orient=%u, pb=%u)\n",
               digest, orient_changes, pb_decoded);
    }
    return 0;
}
'''
    out, tcs = run_dual_asan_c(compilers, code, inc_dirs=[SENSORS_C.parent])

    tsan_code = f'#include "{SENSORS_C.as_posix()}"\n' + r'''
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct shared_ctx {
    pthread_mutex_t mu;
    struct rw_orient_fsm fsm;
    struct rw_qtimer_sync qtsync;
    uint64_t stream_last[8];
    int32_t mat[9];
    uint32_t orient_hits;
};

struct worker_arg {
    struct shared_ctx *ctx;
    uint32_t tid;
    uint32_t steps;
    uint32_t dark_hits;
};

static void *kernel_worker(void *p) {
    struct worker_arg *wa = (struct worker_arg *)p;
    uint64_t rng = 0xA11CE00000000001ULL ^ ((uint64_t)(wa->tid + 1u) * 0x9E3779B97F4A7C15ULL);
    for (uint32_t i = 0; i < wa->steps; i++) {
        struct rw_ssc_attr_info attr;
        memset(&attr, 0, sizeof(attr));
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        attr.rate_count = 4u;
        attr.rates_milli_hz[0] = 20000u;
        attr.rates_milli_hz[1] = 50000u;
        attr.rates_milli_hz[2] = 100000u;
        attr.rates_milli_hz[3] = 200000u;
        uint32_t target = 10u + (uint32_t)(rng % 250u);
        assert(rw_ssc_pick_accel_high_rate_milli_hz(&attr, target) > 0u);
        assert(rw_ssc_pick_mag_rate_milli_hz(&attr, target) > 0u);
        assert(rw_sensors_effective_accel_hz(20u, (uint32_t)(rng & 3u), target) >= 20u);
        {
            bool d[RW_SENSOR_COUNT] = { true, true, true, true, true };
            bool a[RW_SENSOR_COUNT] = { (rng & 1u) != 0u, true, true, true, true };
            uint8_t tr[RW_SENSOR_COUNT] = { (uint8_t)((rng >> 2) & 3u), 1u, 1u, 1u, 1u };
            uint32_t mm = rw_sensors_missing_attr_mask(d, a, tr, RW_SENSOR_ATTR_MAX_TRIES);
            assert((mm & ~1u) == 0u);
        }
        bool dark = ((rng >> 10) & 1u) != 0u;
        uint32_t sub = dark ? 0u : 0x3u;
        uint32_t slp = rw_sensors_worker_sleep_ms_v26(
            rw_sensors_worker_sleep_ms(dark, sub, RW_SENSOR_EN_DEFAULT_STAGE2, 1u, false),
            dark, sub, false, true);
        if (dark) {
            assert(slp == 5000u);
            wa->dark_hits++;
        }
        int32_t ox = 0, oy = 0, oz = 0;
        int32_t ax = (int32_t)((rng & 0x7FFu) - 1024);
        int32_t ay = (int32_t)(((rng >> 11) & 0x7FFu) - 1024);
        int32_t az = (int32_t)(((rng >> 22) & 0x7FFu) - 1024);
        rw_ssc_apply_mount_matrix_mg(wa->ctx->mat, ax, ay, az, &ox, &oy, &oz);
        if ((i & 3u) == 0u) {
            uint32_t new_o = 0u;
            uint64_t qts = 0x1000000000ULL + (uint64_t)(i + 1u) * 92308ULL;
            uint64_t now_a = qts + 50000000ULL + (rng & 0xFFFFULL);
            pthread_mutex_lock(&wa->ctx->mu);
            uint64_t prev_ts = wa->ctx->stream_last[wa->tid];
            uint64_t mapped_ts = rw_qtimer_sync_map(&wa->ctx->qtsync, qts, now_a, &wa->ctx->stream_last[wa->tid]);
            assert(mapped_ts > prev_ts);
            if (rw_orient_fsm_update(&wa->ctx->fsm, ox, oy, oz, (uint64_t)(i * 4u + wa->tid) * 50ULL, &new_o)) {
                wa->ctx->orient_hits++;
            }
            pthread_mutex_unlock(&wa->ctx->mu);
        }
    }
    return NULL;
}

int main(void) {
    struct shared_ctx ctx;
    pthread_mutex_init(&ctx.mu, NULL);
    rw_orient_fsm_init(&ctx.fsm);
    rw_qtimer_sync_init(&ctx.qtsync);
    memset(ctx.stream_last, 0, sizeof(ctx.stream_last));
    rw_ssc_mount_matrix_identity(ctx.mat);
    ctx.orient_hits = 0u;

    pthread_t th[8];
    struct worker_arg wa[8];
    for (uint32_t t = 0; t < 8u; t++) {
        wa[t].ctx = &ctx;
        wa[t].tid = t;
        wa[t].steps = 5000u;
        wa[t].dark_hits = 0u;
        assert(pthread_create(&th[t], NULL, kernel_worker, &wa[t]) == 0);
    }
    uint32_t total_dark = 0u;
    for (uint32_t t = 0; t < 8u; t++) {
        assert(pthread_join(th[t], NULL) == 0);
        total_dark += wa[t].dark_hits;
    }
    pthread_mutex_destroy(&ctx.mu);
    assert(total_dark > 10000u);
    printf("TSAN_KERNEL_8T_40K_OK");
    return 0;
}
'''
    _, tsan_tcs = run_tsan_c(compilers, tsan_code, inc_dirs=[SENSORS_C.parent])
    print(f"{out} [dual-UBSan={'+'.join(tcs)}, 8T-TSan-40k={'+'.join(tsan_tcs)}]")


def gate3_sensors_bridge_helpers(compilers: list[tuple[str, str]]) -> None:
    print("[3/5] Testing libredwood26_sensors.dylib 4-service HID bridge, adaptive backoff, SPU fusion & dual-compiler + 8T TSan...")
    spec = importlib.util.spec_from_file_location("build_sensors_bridge_t114", str(BRIDGE_PY))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    bridge_c_src = mod.SENSORS_BRIDGE_T114_C

    with tempfile.TemporaryDirectory(prefix="nx789j_bridge_hdr_") as btd:
        hdr = Path(btd) / "sensors_bridge_t114_inc.c"
        hdr.write_text(bridge_c_src, encoding="utf-8", newline="\n")
        code = f'#define RW_SENSORS_BRIDGE_HOST_TEST 1\n#include "{hdr.as_posix()}"\n' + r'''
#include <assert.h>
#include <math.h>
#include <stdio.h>

int main(void) {
    /* Wave 13: ReportInterval disable sentinels (0, -1, INT32_MAX, UINT32_MAX, >=60s) -> 0 (zero idle power) */
    assert(rw_sensors_normalize_interval_us(0LL) == 0u);
    assert(rw_sensors_normalize_interval_us(-1LL) == 0u);
    assert(rw_sensors_normalize_interval_us((int64_t)INT32_MAX) == 0u);
    assert(rw_sensors_normalize_interval_us((int64_t)UINT32_MAX) == 0u);
    assert(rw_sensors_normalize_interval_us(RW_SENSORS_INTERVAL_DISABLE_US) == 0u);
    assert(rw_sensors_normalize_interval_us(5000LL) == 5000u);
    assert(rw_sensors_normalize_interval_us(20000000LL) == 10000000u);
    assert(rw_sensors_interval_us_to_hz(rw_sensors_normalize_interval_us((int64_t)UINT32_MAX), 50u, 200u) == 0u);
    assert(rw_sensors_interval_us_to_hz(rw_sensors_normalize_interval_us(5000LL), 50u, 200u) == 200u);

    /* ReportInterval (us) -> bounded Hz (0 -> 0 zero-idle!) */
    assert(rw_sensors_interval_us_to_hz(0u, 20u, 200u) == 0u);
    assert(rw_sensors_interval_us_to_hz(5000u, 20u, 200u) == 200u);
    assert(rw_sensors_interval_us_to_hz(10000u, 20u, 200u) == 100u);
    assert(rw_sensors_interval_us_to_hz(20000u, 10u, 100u) == 50u);
    assert(rw_sensors_interval_us_to_hz(100000u, 10u, 100u) == 10u);
    assert(rw_sensors_interval_us_to_hz(1000u, 50u, 200u) == 200u);   /* clamp high */
    assert(rw_sensors_interval_us_to_hz(500000u, 50u, 200u) == 50u);  /* clamp low */

    /* Unit conversions verified against 23G90 CoreMotion + ARKitCore */
    assert(fabs(rw_sensors_mg_to_apple_g(1000) - (-1.0)) < 1e-9);
    assert(fabs(rw_sensors_mg_to_apple_g(-1000) - 1.0) < 1e-9);
    assert(fabs(rw_sensors_mrad_to_apple_rad(1570) - 1.57) < 1e-9);
    assert(fabs(rw_sensors_mrad_to_apple_rad(-500) - (-0.5)) < 1e-9);
    assert(fabs(rw_sensors_mut_to_apple_ut(-20500) - (-20.5)) < 1e-9);
    assert(fabs(rw_sensors_mut_to_apple_ut(168700) - 168.7) < 1e-9);

    /* Existing orientation, process gating & EDR 1.0x clamp helpers preserved */
    assert(rw_sensors_is_target_process("backboardd"));
    assert(rw_sensors_is_target_process("SpringBoard"));
    assert(!rw_sensors_is_target_process("Compass"));
    assert(rw_sensors_is_valid_orient(1u) && rw_sensors_is_valid_orient(4u));
    assert(!rw_sensors_is_valid_orient(0u));
    assert(rw_sensors_orient_to_hid_usage(1u) == 0x65u);
    assert(rw_sensors_orient_to_hid_usage(4u) == 0x68u);
    assert(rw_sensors_orient_to_hid_usage(0u) == 0x64u);
    assert(strcmp(rw_sensors_orient_label(1u), "portrait") == 0);
    assert(!rw_bb_edr_clamp_disabled(NULL) && rw_bb_edr_clamp_disabled("1"));
    assert(rw_bb_clamp_edr_headroom(1.2f) == 1.0f);
    assert(rw_bb_clamp_edr_headroom(0.8f) == 0.8f);

    /* 4. Exact 23G90 CLSensorFusionServiceSPU {0xFF0C, 5} 52 B type-3 report, 6-DoF gravity & 50,000-step Fuzz */
    assert(sizeof(struct rw_spu_fusion_report_v3) == 52u);
    assert(rw_sensors_effective_slot_hz(0u, 100u) == 100u);
    assert(rw_sensors_effective_slot_hz(200u, 100u) == 200u);
    assert(rw_sensors_effective_slot_hz(0u, 0u) == 0u);
    {
        /* Verify 10 diverse 3D postures + antipodal face-down match 0x19c63f850 gravity with ~0 userAccel */
        const int32_t postures[][3] = {
            {    0,    0,  1000 }, /* flat face-up */
            {    0,    0, -1000 }, /* antipodal face-down */
            {    0, 1000,     0 }, /* upright portrait */
            {    0,-1000,     0 }, /* upside-down */
            { 1000,    0,     0 }, /* landscape left */
            {-1000,    0,     0 }, /* landscape right */
            {  500,  500,   707 }, /* diagonal 3D tilt */
            { -420,  640,  -643 }, /* inverted diagonal */
            {  300, -900,   316 }, /* steep portrait */
            {  -12,  -45,  -998 }, /* almost face-down */
        };
        for (size_t i = 0; i < sizeof(postures) / sizeof(postures[0]); i++) {
            struct rw_fusion6_state fst;
            struct rw_spu_fusion_report_v3 rep;
            float gx, gy, gz;
            rw_fusion6_init(&fst);
            rw_fusion6_feed_accel(&fst, postures[i][0], postures[i][1], postures[i][2]);
            assert(fst.initialized);
            rw_fusion6_step_gyro(&fst, 0, 0, 0, 0.01f, &rep);
            assert(rep.type == 3u && rep.status == 0x0100u && rep.client_id == 1ULL);
            float qn = sqrtf(rep.qx*rep.qx + rep.qy*rep.qy + rep.qz*rep.qz + rep.qw*rep.qw);
            assert(fabsf(qn - 1.0f) < 1e-4f);
            rw_fusion6_gravity(rep.qx, rep.qy, rep.qz, rep.qw, &gx, &gy, &gz);
            double exp_x = rw_sensors_mg_to_apple_g(postures[i][0]);
            double exp_y = rw_sensors_mg_to_apple_g(postures[i][1]);
            double exp_z = rw_sensors_mg_to_apple_g(postures[i][2]);
            double en = sqrt(exp_x*exp_x + exp_y*exp_y + exp_z*exp_z);
            assert(fabs(gx - exp_x / en) < 1e-3);
            assert(fabs(gy - exp_y / en) < 1e-3);
            assert(fabs(gz - exp_z / en) < 1e-3);
            assert(fabsf(rep.ax) < 5e-3f && fabsf(rep.ay) < 5e-3f && fabsf(rep.az) < 5e-3f);
        }
        /* Verify 90-degree gyro pitch integration around +X from flat face-up */
        struct rw_fusion6_state rot;
        struct rw_spu_fusion_report_v3 rrep;
        float rgx, rgy, rgz;
        rw_fusion6_init(&rot);
        rot.has_accel = false; /* pure gyro integration check */
        for (int step = 0; step < 100; step++) {
            /* +pi/2 rad over 1.0 s (100 steps @ 0.01s -> 1571 mrad/s) */
            rw_fusion6_step_gyro(&rot, 1571, 0, 0, 0.01f, &rrep);
        }
        rw_fusion6_gravity(rrep.qx, rrep.qy, rrep.qz, rrep.qw, &rgx, &rgy, &rgz);
        assert(fabsf(rgx) < 0.02f && fabsf(rgy - (-1.0f)) < 0.02f && fabsf(rgz) < 0.02f);

        /* 50,000-step deterministic xorshift64 ASan+UBSan fuzz on 6-DoF SPU fusion */
        struct rw_fusion6_state fz;
        uint64_t rng = 0x5EED123498765432ULL;
        rw_fusion6_init(&fz);
        for (uint32_t step = 0; step < 50000u; step++) {
            struct rw_spu_fusion_report_v3 frep;
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            if ((step & 3u) == 0u) {
                int32_t ax = (int32_t)((rng & 0x1FFFu) - 4096u);
                int32_t ay = (int32_t)(((rng >> 13) & 0x1FFFu) - 4096u);
                int32_t az = (int32_t)(((rng >> 26) & 0x1FFFu) - 4096u);
                rw_fusion6_feed_accel(&fz, ax, ay, az);
            }
            if ((step % 5000u) == 4999u) {
                rw_fusion6_init(&fz); /* simulate Measure stop/restart reset */
            }
            int32_t gx_m = (int32_t)(((rng >> 5) & 0x3FFFu) - 8192u);
            int32_t gy_m = (int32_t)(((rng >> 19) & 0x3FFFu) - 8192u);
            int32_t gz_m = (int32_t)(((rng >> 33) & 0x3FFFu) - 8192u);
            float dt = ((step % 97u) == 0u) ? -0.1f : (((step % 89u) == 0u) ? 5.0f : (0.001f + (float)(rng & 0x3Fu) * 0.0005f));
            rw_fusion6_step_gyro(&fz, gx_m, gy_m, gz_m, dt, &frep);
            float qn = sqrtf(frep.qx*frep.qx + frep.qy*frep.qy + frep.qz*frep.qz + frep.qw*frep.qw);
            assert(frep.type == 3u && frep.status == 0x0100u);
            assert(qn > 0.999f && qn < 1.001f);
            assert(isfinite(frep.ax) && isfinite(frep.ay) && isfinite(frep.az));
            assert(isfinite(frep.rx) && isfinite(frep.ry) && isfinite(frep.rz));
        }
        /* Adversarial extreme INT32_MIN/INT32_MAX & NaN/Inf dt_s under strict -fno-sanitize-recover=undefined */
        {
            struct rw_fusion6_state ext;
            struct rw_spu_fusion_report_v3 erep;
            rw_fusion6_init(&ext);
            rw_fusion6_feed_accel(&ext, INT32_MIN, INT32_MAX, 0);
            rw_fusion6_feed_accel(&ext, 0, 0, 1000);
            rw_fusion6_step_gyro(&ext, INT32_MIN, INT32_MAX, 0, (float)NAN, &erep);
            rw_fusion6_step_gyro(&ext, 0, 0, 0, (float)INFINITY, &erep);
            rw_fusion6_step_gyro(&ext, 0, 0, 0, -(float)INFINITY, &erep);
            float eqn = sqrtf(erep.qx*erep.qx + erep.qy*erep.qy + erep.qz*erep.qz + erep.qw*erep.qw);
            assert(isfinite(eqn) && eqn > 0.999f && eqn < 1.001f);
        }
        /* Wave 8: Adaptive empty-batch dark-screen backoff state machine unit + saturation + rebound tests */
        {
            uint32_t streak = 0u;
            /* Active streaming: stays 10 ms forever */
            for (int k = 0; k < 50; k++) {
                assert(rw_sensors_imu_backoff_step(&streak, true, false) == RW_IMU_POLL_ACTIVE_US);
                assert(streak == 0u);
            }
            /* Consecutive empty batches: 1..9 -> 10ms, 10..24 -> 100ms, >=25 -> 250ms (saturated at 1000) */
            for (uint32_t k = 1u; k <= 35u; k++) {
                uint32_t slp = rw_sensors_imu_backoff_step(&streak, false, false);
                assert(streak == k);
                if (k < 10u) {
                    assert(slp == RW_IMU_POLL_ACTIVE_US);
                } else if (k < 25u) {
                    assert(slp == RW_IMU_POLL_IDLE_MID_US);
                } else {
                    assert(slp == RW_IMU_POLL_IDLE_DEEP_US);
                }
            }
            /* Saturation check: never overflows uint32 */
            streak = 999u;
            assert(rw_sensors_imu_backoff_step(&streak, false, false) == RW_IMU_POLL_IDLE_DEEP_US);
            assert(streak == 1000u);
            assert(rw_sensors_imu_backoff_step(&streak, false, false) == RW_IMU_POLL_IDLE_DEEP_US);
            assert(streak == 1000u);
            /* Immediate rebound on first sample arrival */
            assert(rw_sensors_imu_backoff_step(&streak, true, false) == RW_IMU_POLL_ACTIVE_US);
            assert(streak == 0u);
            /* Immediate rebound on g_imu_cond wakeup signal */
            streak = 50u;
            assert(rw_sensors_imu_backoff_step(&streak, false, true) == RW_IMU_POLL_ACTIVE_US);
            assert(streak == 0u);
            /* NULL pointer safety */
            assert(rw_sensors_imu_backoff_step(NULL, false, false) == RW_IMU_POLL_ACTIVE_US);
            assert(rw_sensors_imu_poll_sleep_us(UINT32_MAX) == RW_IMU_POLL_IDLE_DEEP_US);
        }
        /* Wave 9 + Wave 11: Proximity HID mask, exact 23G90 DetectionMode mapping, unified slot desired_hz & re-arm */
        {
            assert(rw_sensors_prox_to_hid_mask(true) == RW_HID_PROX_MASK_RECEIVER);
            assert(rw_sensors_prox_to_hid_mask(false) == 0u);
            assert(rw_sensors_slot_desired_hz(20000u, 10u, 100u, true,  true,  false, 0u) == 50u);
            assert(rw_sensors_slot_desired_hz(20000u, 10u, 100u, false, true,  false, 0u) == 0u);
            assert(rw_sensors_slot_desired_hz(20000u, 10u, 100u, true,  false, false, 0u) == 0u);
            /* 23G90 0x1000c67c4 table: off(0)/passive(1)/monitoring(4)/passivePocket(5) -> 0 refs (zero dark power!) */
            assert(rw_sensors_bks_prox_mode_to_detection_mode(0u, false) == RW_PROX_DMODE_OFF);
            assert(rw_sensors_bks_prox_mode_to_detection_mode(1u, false) == RW_PROX_DMODE_PASSIVE);
            assert(rw_sensors_bks_prox_mode_to_detection_mode(2u, false) == RW_PROX_DMODE_MONITORING);
            assert(rw_sensors_bks_prox_mode_to_detection_mode(3u, false) == RW_PROX_DMODE_ACTIVE);
            assert(rw_sensors_bks_prox_mode_to_detection_mode(6u, false) == RW_PROX_DMODE_ACTIVE);
            assert(rw_sensors_bks_prox_mode_to_detection_mode(12u, false) == RW_PROX_DMODE_MONITORING);
            assert(rw_sensors_bks_prox_mode_to_detection_mode(13u, false) == RW_PROX_DMODE_PASSIVE_POCKET);
            assert(rw_sensors_bks_prox_mode_to_detection_mode(0u, true) == RW_PROX_DMODE_POCKET);
            assert(rw_sensors_slot_desired_hz(0u,     1u,  2u,   true,  true,  true,  RW_PROX_DMODE_OFF) == 0u);
            assert(rw_sensors_slot_desired_hz(0u,     1u,  2u,   true,  true,  true,  RW_PROX_DMODE_PASSIVE) == 0u);
            assert(rw_sensors_slot_desired_hz(0u,     1u,  2u,   true,  true,  true,  RW_PROX_DMODE_MONITORING) == 0u);
            assert(rw_sensors_slot_desired_hz(0u,     1u,  2u,   true,  true,  true,  RW_PROX_DMODE_PASSIVE_POCKET) == 0u);
            assert(rw_sensors_slot_desired_hz(0u,     1u,  2u,   true,  true,  true,  RW_PROX_DMODE_POCKET) == RW_PROX_WANT_BRIGHT);
            assert(rw_sensors_slot_desired_hz(0u,     1u,  2u,   true,  true,  true,  RW_PROX_DMODE_ACTIVE) == RW_PROX_WANT_ACTIVE_DARK);
            assert(rw_sensors_slot_desired_hz(0u,     1u,  2u,   true,  false, true,  RW_PROX_DMODE_ACTIVE) == 0u);
            assert(rw_sensors_slot_desired_hz(100000u,1u,  2u,   true,  true,  true,  RW_PROX_DMODE_OFF) == RW_PROX_WANT_BRIGHT);
            assert(rw_sensors_prox_ctl_wake_dark(RW_PROX_WANT_NONE) == 0u);
            assert(rw_sensors_prox_ctl_wake_dark(RW_PROX_WANT_BRIGHT) == 0u);
            assert(rw_sensors_prox_ctl_wake_dark(RW_PROX_WANT_ACTIVE_DARK) == 1u);
            /* Wave 14: atomic 1-ioctl active<->pocket transition & clean NEAR->FAR reset on disable */
            assert(rw_sensors_prox_ctl_enable_for_transition(RW_PROX_WANT_NONE, RW_PROX_WANT_BRIGHT) == 1u);
            assert(rw_sensors_prox_ctl_enable_for_transition(RW_PROX_WANT_NONE, RW_PROX_WANT_ACTIVE_DARK) == 1u);
            assert(rw_sensors_prox_ctl_enable_for_transition(RW_PROX_WANT_ACTIVE_DARK, RW_PROX_WANT_BRIGHT) == 2u);
            assert(rw_sensors_prox_ctl_enable_for_transition(RW_PROX_WANT_BRIGHT, RW_PROX_WANT_ACTIVE_DARK) == 2u);
            assert(rw_sensors_prox_ctl_enable_for_transition(RW_PROX_WANT_ACTIVE_DARK, RW_PROX_WANT_NONE) == 0u);
            assert(rw_sensors_prox_ctl_enable_for_transition(RW_PROX_WANT_BRIGHT, RW_PROX_WANT_NONE) == 0u);
            assert(rw_sensors_prox_needs_far_reset(RW_PROX_WANT_ACTIVE_DARK, RW_PROX_WANT_NONE, true) == true);
            assert(rw_sensors_prox_needs_far_reset(RW_PROX_WANT_BRIGHT, RW_PROX_WANT_NONE, true) == true);
            assert(rw_sensors_prox_needs_far_reset(RW_PROX_WANT_ACTIVE_DARK, RW_PROX_WANT_NONE, false) == false);
            assert(rw_sensors_prox_needs_far_reset(RW_PROX_WANT_ACTIVE_DARK, RW_PROX_WANT_BRIGHT, true) == false);
            assert(rw_sensors_prox_needs_far_reset(RW_PROX_WANT_NONE, RW_PROX_WANT_NONE, true) == false);

            /* Verify re-arm fires at 8, 25, then every 16 polls forever (no saturation lockup after 4 min!) */
            uint32_t rem = 0u, fires = 0u;
            for (uint32_t k = 1u; k <= 500u; k++) {
                bool f = rw_sensors_imu_rearm_step(&rem, false);
                if (k == 8u || k == 25u || (k > 25u && ((k - 25u) % 16u) == 0u)) {
                    assert(f == true);
                    fires++;
                } else {
                    assert(f == false);
                }
            }
            assert(fires > 30u);
            assert(rw_sensors_imu_rearm_step(&rem, true) == false && rem == 0u);
        }
        /* Wave 77: Bright-screen SPU stationary coalescing & exact rate decimation */
        {
            /* 1. Strict client gating: ONLY <=50 Hz accel/fusion (no mag, no raw gyro, no >50 Hz ARKit/Measure) */
            assert(rw_sensors_allow_stationary_coalesce(50u, 0u, 0u, 0u) == true);
            assert(rw_sensors_allow_stationary_coalesce(0u, 0u, 0u, 50u) == true);
            assert(rw_sensors_allow_stationary_coalesce(50u, 0u, 0u, 50u) == true);
            assert(rw_sensors_allow_stationary_coalesce(20u, 0u, 0u, 0u) == true);
            assert(rw_sensors_allow_stationary_coalesce(0u, 0u, 0u, 0u) == false);
            assert(rw_sensors_allow_stationary_coalesce(100u, 0u, 0u, 0u) == false); /* ARKit/Measure accel */
            assert(rw_sensors_allow_stationary_coalesce(0u, 0u, 0u, 100u) == false); /* ARKit/Measure fusion */
            assert(rw_sensors_allow_stationary_coalesce(50u, 50u, 0u, 0u) == false); /* direct raw gyro */
            assert(rw_sensors_allow_stationary_coalesce(50u, 0u, 10u, 0u) == false); /* Compass mag */

            /* 2. Stationary FSM: enters after 2.0 s desk noise, exits on first >55 mg or >45 mrad/s sample */
            struct rw_imu_still_state st;
            rw_sensors_still_reset(&st);
            assert(rw_sensors_still_observe_accel(&st, -25, 31, -1005) == false);
            assert(st.has_ref && !st.stationary);
            for (int t = 0; t < 99; t++) {
                assert(rw_sensors_still_observe_accel(&st, -25 + (t % 7) - 3, 31 + (t % 5) - 2, -1005 + (t % 9) - 4) == false);
                assert(rw_sensors_still_observe_gyro(&st, 2, -1, 1) == false);
                assert(rw_sensors_still_advance(&st, 20u, false) == false);
            }
            /* 100th 20ms step reaches 2000 ms -> stationary == true */
            assert(rw_sensors_still_advance(&st, 20u, false) == true);
            assert(st.stationary == true);
            assert(rw_sensors_active_poll_us(50u, true) == RW_IMU_POLL_STATIONARY_US);
            assert(rw_sensors_active_poll_us(50u, false) == RW_IMU_POLL_LOW_RATE_US);
            assert(rw_sensors_active_poll_us(100u, false) == RW_IMU_POLL_ACTIVE_US);
            /* Slight pickup tilt (>55 mg L1) immediately breaks stationary! */
            assert(rw_sensors_still_observe_accel(&st, 40, 31, -1005) == true);
            assert(st.stationary == false && st.still_ms == 0u);
            /* Gyro twist (>45 mrad/s L1) breaks stationary! */
            st.stationary = true; st.still_ms = RW_IMU_STILL_ENTER_MS;
            assert(rw_sensors_still_observe_gyro(&st, 20, -20, 10) == true);
            assert(st.stationary == false && st.still_ms == 0u);
            /* Extreme INT32_MIN/INT32_MAX overflow safety under strict UBSan */
            assert(rw_sensors_still_observe_accel(&st, INT32_MIN, INT32_MAX, INT32_MIN) == true);
            assert(rw_sensors_still_observe_gyro(&st, INT32_MIN, INT32_MAX, 0) == true);

            /* 3. Exact rate decimation: 200 Hz HW stream decimated to 50 Hz (~50/s, not 200/s) */
            uint64_t last_d = 0ULL;
            uint32_t sent_50 = 0u;
            for (uint64_t step = 0; step < 200ULL; step++) {
                /* 24 MHz timer: 5 ms = 120000 ticks, numer=125, denom=3 */
                uint64_t ts = 1000000ULL + step * 120000ULL;
                if (rw_sensors_dispatch_due(ts, &last_d, 50u, 125u, 3u)) {
                    sent_50++;
                }
            }
            assert(sent_50 >= 48u && sent_50 <= 53u);
            /* 200 Hz client passes 100% of samples untouched */
            last_d = 0ULL;
            uint32_t sent_200 = 0u;
            for (uint64_t step = 0; step < 200ULL; step++) {
                uint64_t ts = 1000000ULL + step * 120000ULL;
                if (rw_sensors_dispatch_due(ts, &last_d, 200u, 125u, 3u)) {
                    sent_200++;
                }
            }
            assert(sent_200 == 200u);
        }
        /* Wave 10: Strict per-slot monotonic timestamp guard, bounded burst catch-up & 208 Hz batched 90-deg VIO */
        {
            uint64_t last_ts = 0ULL;
            assert(rw_sensors_mono_ts(1000ULL, 2000ULL, &last_ts) == 1000ULL && last_ts == 1000ULL);
            assert(rw_sensors_mono_ts(0ULL, 2000ULL, &last_ts) == 2000ULL && last_ts == 2000ULL);
            assert(rw_sensors_mono_ts(2000ULL, 2500ULL, &last_ts) == 2001ULL && last_ts == 2001ULL);
            assert(rw_sensors_mono_ts(1500ULL, 2500ULL, &last_ts) == 2002ULL && last_ts == 2002ULL);
            last_ts = ~0ULL;
            assert(rw_sensors_mono_ts(100ULL, 200ULL, &last_ts) == ~0ULL && last_ts == ~0ULL);
            assert(rw_sensors_mono_ts(500ULL, 600ULL, NULL) == 500ULL);

            uint32_t ccnt = 0u;
            assert(rw_sensors_burst_should_catchup(false, &ccnt) == false && ccnt == 0u);
            for (uint32_t k = 1u; k <= RW_IMU_BURST_CATCHUP_MAX; k++) {
                assert(rw_sensors_burst_should_catchup(true, &ccnt) == true && ccnt == k);
            }
            /* Capped at RW_IMU_BURST_CATCHUP_MAX -> yields cleanly then resets */
            assert(rw_sensors_burst_should_catchup(true, &ccnt) == false && ccnt == 0u);
            assert(rw_sensors_burst_should_catchup(true, &ccnt) == true && ccnt == 1u);
            assert(rw_sensors_burst_should_catchup(false, &ccnt) == false && ccnt == 0u);
            assert(rw_sensors_burst_should_catchup(true, NULL) == true);
            assert(rw_sensors_burst_should_catchup(false, NULL) == false);

            /* 52 batches x 4 samples @ 208 Hz (19.2 MHz ticks, 625/12 ns/tick) -> exact 90-deg pitch rotation */
            struct rw_fusion6_state b_rot;
            struct rw_spu_fusion_report_v3 b_rep;
            float bgx = 0.0f, bgy = 0.0f, bgz = 0.0f;
            uint64_t slot_ts = 0ULL;
            uint64_t qbase = 1000000000ULL;
            const uint64_t dt_208 = 92308ULL;
            rw_fusion6_init(&b_rot);
            b_rot.has_accel = false;
            for (uint32_t s = 0u; s < 208u; s++) {
                uint64_t ts = rw_sensors_mono_ts(qbase + (uint64_t)s * dt_208, 0ULL, &slot_ts);
                float dt_s = rw_sensors_fusion_dt_s(b_rot.last_ts_abs, ts, 208u, 625u, 12u);
                b_rot.last_ts_abs = ts;
                rw_fusion6_step_gyro(&b_rot, 1571, 0, 0, dt_s, &b_rep);
            }
            rw_fusion6_gravity(b_rep.qx, b_rep.qy, b_rep.qz, b_rep.qw, &bgx, &bgy, &bgz);
            assert(fabsf(bgx) < 0.02f && fabsf(bgy - (-1.0f)) < 0.02f && fabsf(bgz) < 0.02f);

            /* Wave 15: Sleep/resume >100 ms gap falls back to nominal 1/hz instead of integrating 50 ms jump */
            float dt_gap = rw_sensors_fusion_dt_s(1000000000ULL, 1000000000ULL + 5ULL * 19200000ULL, 200u, 625u, 12u);
            assert(fabsf(dt_gap - 0.005f) < 1e-6f);
            float dt_ok = rw_sensors_fusion_dt_s(1000000000ULL, 1000000000ULL + 92308ULL, 208u, 625u, 12u);
            assert(fabsf(dt_ok - 0.0048077f) < 1e-5f);
            assert(fabsf(rw_sensors_fusion_dt_s(1000ULL, 1000ULL, 100u, 625u, 12u) - 0.01f) < 1e-6f);
            assert(fabsf(rw_sensors_fusion_dt_s(1000ULL, 2000ULL, 100u, 625u, 0u) - 0.01f) < 1e-6f);

            /* Wave 16: Prox-only bright idle sleeps 3000 ms (0.33 Hz) instead of 10..250 ms polling */
            uint32_t es_p = 7u;
            assert(rw_sensors_pump_sleep_us(&es_p, false, false, true) == RW_IMU_POLL_PROX_ONLY_US);
            assert(es_p == 0u);
            assert(rw_sensors_pump_sleep_us(&es_p, true, true, true) == RW_IMU_POLL_ACTIVE_US);
            assert(rw_sensors_pump_sleep_us(&es_p, true, false, false) == RW_IMU_POLL_ACTIVE_US && es_p == 1u);
        }
    }

    printf("  PASS: 4-service HID bridge, adaptive empty-batch backoff, 23G90 SPU 52 B fusion & 50,000-step strict Fuzz verified\n");
    return 0;
}
'''
        out, tcs = run_dual_asan_c(compilers, code)

        tsan_bridge = f'#define RW_SENSORS_BRIDGE_HOST_TEST 1\n#include "{hdr.as_posix()}"\n' + r'''
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <time.h>

struct spu_shared {
    pthread_mutex_t mu;
    pthread_cond_t  cond;
    struct rw_fusion6_state fst;
    struct rw_spu_fusion_report_v3 latest;
    uint32_t seq;
    uint32_t imu_gen;
    uint32_t seen_gen;
    uint32_t empty_streak;
    uint32_t wake_rebounds;
    bool     stop_waiter;
};

struct spu_warg {
    struct spu_shared *sh;
    uint32_t tid;
    uint32_t steps;
    uint32_t ok_cnt;
};

static void *spu_worker(void *p) {
    struct spu_warg *wa = (struct spu_warg *)p;
    uint64_t rng = 0x50F0510000000001ULL ^ ((uint64_t)(wa->tid + 1u) * 0xBF58476D1CE4E5B9ULL);
    for (uint32_t i = 0; i < wa->steps; i++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        assert(rw_sensors_interval_us_to_hz(10000u, 20u, 200u) == 100u);
        assert(rw_sensors_effective_slot_hz(0u, 100u) == 100u);
        if (wa->tid == 0u) {
            struct rw_spu_fusion_report_v3 rep;
            int32_t ax = (int32_t)((rng & 0xFFFu) - 2048);
            int32_t ay = (int32_t)(((rng >> 12) & 0xFFFu) - 2048);
            int32_t az = 1000 + (int32_t)(((rng >> 24) & 0x3FFu) - 512);
            int32_t gx = (int32_t)(((rng >> 6) & 0x1FFFu) - 4096);
            int32_t gy = (int32_t)(((rng >> 19) & 0x1FFFu) - 4096);
            int32_t gz = (int32_t)(((rng >> 32) & 0x1FFFu) - 4096);
            pthread_mutex_lock(&wa->sh->mu);
            if ((i & 3u) == 0u) {
                rw_fusion6_feed_accel(&wa->sh->fst, ax, ay, az);
            }
            rw_fusion6_step_gyro(&wa->sh->fst, gx, gy, gz, 0.01f, &rep);
            wa->sh->latest = rep;
            wa->sh->seq++;
            if ((i & 63u) == 0u) {
                wa->sh->imu_gen++;
                pthread_cond_signal(&wa->sh->cond);
            }
            pthread_mutex_unlock(&wa->sh->mu);
            wa->ok_cnt++;
        } else if (wa->tid == 1u) {
            /* Exercise adaptive empty-batch backoff + g_imu_cond wakeup rebound under TSan */
            uint32_t local_st = 30u;
            assert(rw_sensors_imu_poll_sleep_us(local_st) == RW_IMU_POLL_IDLE_DEEP_US);
            pthread_mutex_lock(&wa->sh->mu);
            bool woken = (wa->sh->seen_gen != wa->sh->imu_gen);
            if (woken) {
                wa->sh->seen_gen = wa->sh->imu_gen;
                wa->sh->wake_rebounds++;
            }
            uint32_t slp = rw_sensors_imu_backoff_step(&wa->sh->empty_streak, (i & 31u) == 0u, woken);
            assert(slp == RW_IMU_POLL_ACTIVE_US || slp == RW_IMU_POLL_IDLE_MID_US || slp == RW_IMU_POLL_IDLE_DEEP_US);
            if (woken) {
                assert(wa->sh->empty_streak == 0u && slp == RW_IMU_POLL_ACTIVE_US);
            }
            pthread_mutex_unlock(&wa->sh->mu);
            wa->ok_cnt++;
        } else {
            struct rw_spu_fusion_report_v3 snap;
            pthread_mutex_lock(&wa->sh->mu);
            snap = wa->sh->latest;
            pthread_mutex_unlock(&wa->sh->mu);
            float gx = 0.0f, gy = 0.0f, gz = 0.0f;
            rw_fusion6_gravity(snap.qx, snap.qy, snap.qz, snap.qw, &gx, &gy, &gz);
            float qn = sqrtf(snap.qx*snap.qx + snap.qy*snap.qy + snap.qz*snap.qz + snap.qw*snap.qw);
            assert(isfinite(qn) && qn > 0.99f && qn < 1.01f);
            assert(isfinite(gx) && isfinite(gy) && isfinite(gz));
            wa->ok_cnt++;
        }
    }
    return NULL;
}

/* Dedicated real pthread_cond_timedwait 250ms backoff -> immediate signal wakeup rebound test */
static void *timedwait_rebound_sleeper(void *p) {
    struct spu_shared *sh = (struct spu_shared *)p;
    uint32_t streak = 30u;
    uint32_t seen = 0u;
    for (int round = 0; round < 16; round++) {
        uint32_t slp = rw_sensors_imu_backoff_step(&streak, false, false);
        assert(slp == RW_IMU_POLL_IDLE_DEEP_US);
        struct timespec abs_ts;
        clock_gettime(CLOCK_REALTIME, &abs_ts);
        uint64_t nsec = (uint64_t)abs_ts.tv_nsec + (uint64_t)slp * 1000ULL;
        abs_ts.tv_sec += (time_t)(nsec / 1000000000ULL);
        abs_ts.tv_nsec = (long)(nsec % 1000000000ULL);
        pthread_mutex_lock(&sh->mu);
        sh->empty_streak = streak;
        pthread_cond_signal(&sh->cond); /* tell signaller we are armed */
        while (seen == sh->imu_gen && !sh->stop_waiter) {
            (void)pthread_cond_timedwait(&sh->cond, &sh->mu, &abs_ts);
        }
        if (seen != sh->imu_gen) {
            seen = sh->imu_gen;
            assert(rw_sensors_imu_backoff_step(&streak, false, true) == RW_IMU_POLL_ACTIVE_US);
            assert(streak == 0u);
            sh->wake_rebounds++;
        }
        pthread_mutex_unlock(&sh->mu);
        streak = 30u;
    }
    return NULL;
}

int main(void) {
    struct spu_shared sh;
    pthread_mutex_init(&sh.mu, NULL);
    pthread_cond_init(&sh.cond, NULL);
    rw_fusion6_init(&sh.fst);
    rw_fusion6_feed_accel(&sh.fst, 0, 0, 1000);
    rw_fusion6_step_gyro(&sh.fst, 0, 0, 0, 0.01f, &sh.latest);
    sh.seq = 1u;
    sh.imu_gen = 0u;
    sh.seen_gen = 0u;
    sh.empty_streak = 0u;
    sh.wake_rebounds = 0u;
    sh.stop_waiter = false;

    pthread_t th[8];
    struct spu_warg wa[8];
    for (uint32_t t = 0; t < 8u; t++) {
        wa[t].sh = &sh;
        wa[t].tid = t;
        wa[t].steps = 3750u;
        wa[t].ok_cnt = 0u;
        assert(pthread_create(&th[t], NULL, spu_worker, &wa[t]) == 0);
    }
    uint32_t total = 0u;
    for (uint32_t t = 0; t < 8u; t++) {
        assert(pthread_join(th[t], NULL) == 0);
        total += wa[t].ok_cnt;
    }
    assert(total == 30000u && sh.seq == 3751u);

    /* Real pthread_cond_timedwait wakeup-rebound timing verification (16 rounds x 250ms timeout MUST complete fast via signal!) */
    sh.imu_gen = 0u;
    sh.wake_rebounds = 0u;
    sh.empty_streak = 0u;
    sh.stop_waiter = false;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pthread_t sleeper;
    assert(pthread_create(&sleeper, NULL, timedwait_rebound_sleeper, &sh) == 0);
    for (int r = 0; r < 16; r++) {
        pthread_mutex_lock(&sh.mu);
        while (sh.empty_streak < 25u) {
            pthread_cond_wait(&sh.cond, &sh.mu);
        }
        sh.empty_streak = 0u;
        sh.imu_gen++;
        pthread_cond_signal(&sh.cond);
        pthread_mutex_unlock(&sh.mu);
    }
    assert(pthread_join(sleeper, NULL) == 0);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double elapsed_ms = (double)(t1.tv_sec - t0.tv_sec) * 1000.0 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
    assert(sh.wake_rebounds == 16u);
    assert(elapsed_ms < 1500.0); /* 16 x 250ms = 4000ms without immediate wakeup! */

    pthread_cond_destroy(&sh.cond);
    pthread_mutex_destroy(&sh.mu);
    printf("TSAN_SPU_8T_30K_REBOUND_OK");
    return 0;
}
'''
        _, tsan_tcs = run_tsan_c(compilers, tsan_bridge)
        print(f"{out} [dual-UBSan={'+'.join(tcs)}, 8T-TSan-30k+rebound={'+'.join(tsan_tcs)}]")


def gate4_compass_and_devicemotion(compilers: list[tuple[str, str]]) -> None:
    print("[4/5] Testing inject_location26.c NX789J Z-offset Compass, CoreMotion ABI & dual-compiler + 8T TSan...")
    code = f'#define RW_LOCATION_HOST_TEST 1\n#include "{LOC_C.as_posix()}"\n' + r'''
#include <assert.h>

static void assert_near(double got, double want, double tol, const char *tag) {
    if (fabs(got - want) > tol) {
        fprintf(stderr, "FAIL %s: got=%.6f want=%.6f diff=%.6f > tol=%.6f\n",
                tag, got, want, fabs(got - want), tol);
        abort();
    }
}

static void assert_near_deg(double got, double want, double tol, const char *tag) {
    double diff = rw_angular_diff_deg(got, want);
    if (diff > tol) {
        fprintf(stderr, "FAIL %s: got=%.2f want=%.2f diff=%.2f > tol=%.2f\n",
                tag, got, want, diff, tol);
        abort();
    }
}

/* Exact 23G90 CoreMotion sub_19c617228 quaternion->fGravity implementation */
static void coremotion_sub_19c617228_gravity(struct rw_cm_quat q, double out_g[3]) {
    out_g[0] = -2.0 * (q.x * q.z - q.w * q.y);
    out_g[1] = -2.0 * (q.y * q.z + q.w * q.x);
    out_g[2] = -(1.0 - 2.0 * (q.x * q.x + q.y * q.y));
}

int main(void) {
    /* 1. Real 23G90 CMDeviceMotion initWithDeviceMotion:internal:timestamp: type-encoding check */
    assert(rw_loc_verify_dm_type_encoding(
        "@128@0:8{?={?=dddd}{?=fff}{?=fff}{?=fff}iBBBfBBi}16{?=f{?=fff}}104d120"));
    assert(!rw_loc_verify_dm_type_encoding("@128@0:8{?={?=ffff}}16{?=f{?=fff}}104d120"));
    assert(!rw_loc_verify_dm_type_encoding(NULL));

    /* 2. Real live NX789J v58-wave5 ak0991x reading: mag_ut=(-20.5, 32.9, 168.7, a=3) -> |B|=173.1 uT */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading ch;
        struct rw_cm_device_motion_arg dm;
        struct rw_cm_device_motion_internal_arg dmi;
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        assert(rw_compass_update_mag_mut(&st, -20500, 32900, 168700, 3));
        /* Must arm adaptive hard-iron tracking even though accuracy == 3 (173.1 > 80 uT) */
        assert(st.minmax_init == true);
        /* Must immediately produce valid heading (B_horiz=38.76 uT in [10, 150]) instead of dead needle! */
        assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000000.0, &ch));
        /* atan2(-(-20.5), 32.9) = atan2(20.5, 32.9) ~= 31.93 deg */
        assert_near_deg(ch.magneticHeading, 31.93, 1.0, "live_nx789j_z_offset_immediate");
        assert(ch.calibration == 1);
        assert(rw_compass_compute_device_motion(&st, false, &dm, &dmi));
        assert_near_deg(dm.heading, 31.93, 1.0, "live_nx789j_dm_heading");
        assert(dm.magneticFieldCalibrationLevel == 1);
        assert(dm.isInitialized == 1u);
        double g_cm[3];
        coremotion_sub_19c617228_gravity(dm.quaternion, g_cm);
        assert_near(g_cm[0],  0.0, 1e-5, "nx789j_flat_gx");
        assert_near(g_cm[1],  0.0, 1e-5, "nx789j_flat_gy");
        assert_near(g_cm[2], -1.0, 1e-5, "nx789j_flat_gz");
    }

    /* 3. Adaptive 3D hard-iron convergence with NX789J-like +169 uT Z offset & accuracy==3 */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading ch;
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        /* Simulate figure-8 rotation sweeping X, Y, Z around true B=50 uT + bias (+10, -15, +169) uT */
        for (int a = 0; a < 360; a += 15) {
            double r = (double)a * M_PI / 180.0;
            double mx = 30.0 * cos(r) + 10.0;
            double my = 30.0 * sin(r) - 15.0;
            double mz = 40.0 * sin(r) + 169.0;
            assert(rw_compass_update_mag_mut(&st, (int32_t)(mx * 1000), (int32_t)(my * 1000), (int32_t)(mz * 1000), 3));
        }
        assert(st.bias_valid);
        assert_near(st.bias_m[0],  10.0, 1.0, "hi3d_bx");
        assert_near(st.bias_m[1], -15.0, 1.0, "hi3d_by");
        assert_near(st.bias_m[2], 169.0, 1.0, "hi3d_bz");
        /* After convergence, flat South (0, -30, -40) + bias -> clean Earth envelope -> cal==3! */
        for (int k = 0; k < 25; k++) {
            assert(rw_compass_update_mag_mut(&st, 10000, -45000, 129000, 3));
            assert(rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000100.0 + k, &ch));
        }
        assert_near_deg(ch.magneticHeading, 180.0, 1.5, "hi3d_south_after_cal");
        assert(ch.calibration == 3);
    }

    /* 4. Anomaly rejection: 0 uT, 500 uT, and pure horizontal 200 uT must ALL be rejected */
    {
        struct rw_compass_state st;
        struct rw_cl_client_heading ch;
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        assert(!rw_compass_update_mag_mut(&st, 0, 0, 0, 3));
        assert(!rw_compass_update_mag_mut(&st, 500000, 0, 0, 3));
        /* Pure horizontal 200 uT is accepted by raw<=350 ceiling, then rejected by b_horiz>150 guard */
        assert(rw_compass_update_mag_mut(&st, 200000, 0, 0, 3));
        assert(!rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000200.0, &ch));
        /* Wave 9: Verify 350 uT raw Z-offset ceiling alignment (320 uT Z-bias accepted, 360 uT rejected) */
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        assert(rw_compass_update_mag_mut(&st, -20000, 32000, 315000, 3));
        assert(!rw_compass_update_mag_mut(&st, 0, 0, 360000, 3));
    }

    /* 4b. Wave 9: Compass adaptive backoff, eternal post-freeze re-arm & headingOrientation normalization */
    {
        uint32_t cst = 0u, crem = 0u, cfires = 0u;
        assert(rw_loc_compass_backoff_step(&cst, true) == RW_LOC_POLL_ACTIVE_US && cst == 0u);
        for (uint32_t k = 1u; k <= 400u; k++) {
            uint32_t slp = rw_loc_compass_backoff_step(&cst, false);
            if (k < 10u) {
                assert(slp == RW_LOC_POLL_ACTIVE_US);
            } else if (k < 25u) {
                assert(slp == RW_LOC_POLL_MID_US);
            } else {
                assert(slp == RW_LOC_POLL_DEEP_US);
            }
            bool rf = rw_loc_compass_rearm_step(&crem, false);
            if (k == 6u || k == 25u || (k > 25u && ((k - 25u) % 12u) == 0u)) {
                assert(rf == true);
                cfires++;
            } else {
                assert(rf == false);
            }
        }
        assert(cfires > 30u);
        assert(rw_loc_compass_backoff_step(&cst, true) == RW_LOC_POLL_ACTIVE_US && cst == 0u);
        assert(rw_loc_compass_rearm_step(&crem, true) == false && crem == 0u);

        assert(rw_loc_normalize_heading_orient(1) == RW_CL_ORIENT_PORTRAIT);
        assert(rw_loc_normalize_heading_orient(2) == RW_CL_ORIENT_UPSIDE_DOWN);
        assert(rw_loc_normalize_heading_orient(3) == RW_CL_ORIENT_LANDSCAPE_LEFT);
        assert(rw_loc_normalize_heading_orient(4) == RW_CL_ORIENT_LANDSCAPE_RIGHT);
        assert(rw_loc_normalize_heading_orient(0) == RW_CL_ORIENT_PORTRAIT);
        assert(rw_loc_normalize_heading_orient(5) == RW_CL_ORIENT_PORTRAIT);
        assert(rw_loc_normalize_heading_orient(-1) == RW_CL_ORIENT_PORTRAIT);
    }

    /* 5. Exact 23G90 CoreMotion sub_19c617228 gravity roundtrip across 10 diverse 3D postures */
    {
        const struct {
            int32_t ax, ay, az;
            int32_t mx, my, mz;
            double want_heading;
            const char *name;
        } cases[] = {
            /* Flat face-up N/E/S/W */
            {    0,    0,  1000,      0,  30000, -40000,   0.0, "flat_N" },
            {    0,    0,  1000, -30000,      0, -40000,  90.0, "flat_E" },
            {    0,    0,  1000,      0, -30000, -40000, 180.0, "flat_S" },
            {    0,    0,  1000,  30000,      0, -40000, 270.0, "flat_W" },
            /* Upright portrait (camera/-Z facing N/E/S/W) */
            {    0, 1000,     0,      0, -40000, -30000,   0.0, "upright_N" },
            {    0, 1000,     0, -30000, -40000,      0,  90.0, "upright_E" },
            {    0, 1000,     0,      0, -40000,  30000, 180.0, "upright_S" },
            {    0, 1000,     0,  30000, -40000,      0, 270.0, "upright_W" },
            /* Landscape-left (+X up, screen facing sky? No, +X up, -Z North, +Y West) */
            { 1000,    0,     0, -40000,      0, -30000, 270.0, "land_left" },
            /* Tilted 35 deg pitch facing East */
            {    0,  574,   819, -30000, -22943, -32766,  90.0, "pitch35_E" },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct rw_compass_state st;
            struct rw_cm_device_motion_arg dm;
            struct rw_cm_device_motion_internal_arg dmi;
            rw_compass_init(&st);
            rw_compass_update_accel_mg(&st, cases[i].ax, cases[i].ay, cases[i].az);
            assert(rw_compass_update_mag_mut(&st, cases[i].mx, cases[i].my, cases[i].mz, 3));
            assert(rw_compass_compute_device_motion(&st, false, &dm, &dmi));
            double qn = sqrt(dm.quaternion.w * dm.quaternion.w + dm.quaternion.x * dm.quaternion.x +
                             dm.quaternion.y * dm.quaternion.y + dm.quaternion.z * dm.quaternion.z);
            assert_near(qn, 1.0, 1e-6, cases[i].name);
            double gnorm = sqrt((double)cases[i].ax * cases[i].ax +
                                (double)cases[i].ay * cases[i].ay +
                                (double)cases[i].az * cases[i].az);
            double want_g[3] = { -(double)cases[i].ax / gnorm, -(double)cases[i].ay / gnorm, -(double)cases[i].az / gnorm };
            double got_g[3];
            coremotion_sub_19c617228_gravity(dm.quaternion, got_g);
            assert_near(got_g[0], want_g[0], 1e-4, cases[i].name);
            assert_near(got_g[1], want_g[1], 1e-4, cases[i].name);
            assert_near(got_g[2], want_g[2], 1e-4, cases[i].name);
            assert_near_deg(dm.heading, cases[i].want_heading, 1.0, cases[i].name);
            assert(dmi.headingAccuracy > 0.0f && dmi.headingAccuracy <= 25.0f);
        }
    }

    /* 6. TrueNorth referenceFrame uses WMM-2025 declination when location is known */
    {
        struct rw_compass_state st;
        struct rw_cm_device_motion_arg dm_mag, dm_true;
        struct rw_cm_device_motion_internal_arg dmi;
        rw_compass_init(&st);
        rw_compass_update_accel_mg(&st, 0, 0, 1000);
        rw_compass_update_location(&st, 39.9, 116.4); /* Beijing ~ -7.3 deg */
        assert(rw_compass_update_mag_mut(&st, 0, 30000, -40000, 3));
        assert(rw_compass_compute_device_motion(&st, false, &dm_mag, &dmi));
        assert(rw_compass_compute_device_motion(&st, true, &dm_true, &dmi));
        assert_near_deg(dm_mag.heading, 0.0, 0.5, "dm_beijing_mag");
        double decl = rw_wmm2025_declination_deg(39.9, 116.4);
        assert_near_deg(dm_true.heading, rw_wrap_deg360(decl), 0.5, "dm_beijing_true");
    }

    /* 7. 50,000-step deterministic xorshift64 strict ASan+UBSan Fuzz on Compass Z-offset / 3D Hard-Iron / WMM-2025 / CoreMotion ABI */
    {
        struct rw_compass_state fz;
        uint64_t rng = 0xD15EA5E987654321ULL;
        uint32_t valid_headings = 0u, valid_dm = 0u;
        rw_compass_init(&fz);
        for (uint32_t step = 0; step < 50000u; step++) {
            struct rw_cl_client_heading ch;
            struct rw_cm_device_motion_arg dm;
            struct rw_cm_device_motion_internal_arg dmi;
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            if ((step % 4000u) == 0u) {
                rw_compass_init(&fz);
            }
            int32_t ax, ay, az;
            if ((step % 251u) == 0u) {
                ax = INT32_MIN; ay = INT32_MAX; az = 0;
            } else {
                ax = (int32_t)((rng & 0xFFFu) - 2048u);
                ay = (int32_t)(((rng >> 12) & 0xFFFu) - 2048u);
                az = (int32_t)(((rng >> 24) & 0xFFFu) - 2048u);
            }
            rw_compass_update_accel_mg(&fz, ax, ay, az);

            if ((step % 500u) == 0u) {
                double lat = -90.0 + (double)(rng % 18001u) * 0.01;
                double lon = -180.0 + (double)((rng >> 16) % 36001u) * 0.01;
                rw_compass_update_location(&fz, lat, lon);
                double dec = rw_wmm2025_declination_deg(lat, lon);
                assert(isfinite(dec) && dec >= -180.0 && dec <= 180.0);
            }

            int32_t mx, my, mz;
            if ((step % 199u) == 0u) {
                mx = 0; my = 0; mz = 0;
            } else if ((step % 197u) == 0u) {
                mx = 600000; my = -600000; mz = 600000;
            } else {
                /* Mix realistic NX789J +169 uT Z-offset samples with arbitrary 3D vectors */
                mx = (int32_t)(((rng >> 4) % 120001u) - 60000u);
                my = (int32_t)(((rng >> 21) % 120001u) - 60000u);
                mz = (int32_t)(((rng >> 38) % 240001u) - 40000u);
            }
            int32_t acc_lv = (int32_t)(rng & 3u);
            (void)rw_compass_update_mag_mut(&fz, mx, my, mz, acc_lv);

            int orient = 1 + (int)((rng >> 2) & 3u);
            if (rw_compass_compute_heading(&fz, orient, 780000000.0 + (double)step * 0.02, &ch)) {
                assert(isfinite(ch.magneticHeading) && ch.magneticHeading >= 0.0 && ch.magneticHeading < 360.0);
                assert(isfinite(ch.trueHeading) && ch.trueHeading >= -1.0 && ch.trueHeading < 360.0);
                assert(isfinite(ch.accuracy) && ch.accuracy >= 0.0);
                valid_headings++;
            }
            bool use_true = ((rng >> 6) & 1u) != 0u;
            if (rw_compass_compute_device_motion(&fz, use_true, &dm, &dmi)) {
                double qn = sqrt(dm.quaternion.w * dm.quaternion.w + dm.quaternion.x * dm.quaternion.x +
                                 dm.quaternion.y * dm.quaternion.y + dm.quaternion.z * dm.quaternion.z);
                assert(isfinite(qn) && fabs(qn - 1.0) < 1e-4);
                assert(isfinite(dm.heading) && dm.heading >= 0.0 && dm.heading < 360.0);
                double g_out[3];
                coremotion_sub_19c617228_gravity(dm.quaternion, g_out);
                double gn = sqrt(g_out[0]*g_out[0] + g_out[1]*g_out[1] + g_out[2]*g_out[2]);
                assert(isfinite(gn) && fabs(gn - 1.0) < 1e-3);
                valid_dm++;
            }
        }
        assert(valid_headings > 5000u && valid_dm > 5000u);
    }

    printf("  PASS: NX789J Z-offset Compass, 3D hard-iron, 10-posture CoreMotion gravity, ABI & 50,000-step strict Fuzz verified\n");
    return 0;
}
'''
    out, tcs = run_dual_asan_c(compilers, code, inc_dirs=[LOC_C.parent])

    tsan_loc = f'#define RW_LOCATION_HOST_TEST 1\n#include "{LOC_C.as_posix()}"\n' + r'''
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>

struct loc_shared {
    pthread_mutex_t mu;
    struct rw_compass_state st;
    uint32_t updates;
};

struct loc_warg {
    struct loc_shared *sh;
    uint32_t tid;
    uint32_t steps;
    uint32_t ok_cnt;
};

static void *loc_worker(void *p) {
    struct loc_warg *wa = (struct loc_warg *)p;
    uint64_t rng = 0xC044A55000000001ULL ^ ((uint64_t)(wa->tid + 1u) * 0x94D049BB133111EBULL);
    for (uint32_t i = 0; i < wa->steps; i++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        assert(rw_loc_verify_dm_type_encoding(
            "@128@0:8{?={?=dddd}{?=fff}{?=fff}{?=fff}iBBBfBBi}16{?=f{?=fff}}104d120"));
        double dec = rw_wmm2025_declination_deg(39.9 + (double)(rng & 7u) * 0.1, 116.4);
        assert(isfinite(dec) && dec >= -180.0 && dec <= 180.0);
        if (wa->tid == 0u) {
            int32_t mx = -20500 + (int32_t)((rng & 0x3FFu) - 512);
            int32_t my = 32900 + (int32_t)(((rng >> 10) & 0x3FFu) - 512);
            int32_t mz = 168700 + (int32_t)(((rng >> 20) & 0x3FFu) - 512);
            pthread_mutex_lock(&wa->sh->mu);
            rw_compass_update_accel_mg(&wa->sh->st, 12, 45, 998);
            (void)rw_compass_update_mag_mut(&wa->sh->st, mx, my, mz, 3);
            if ((i & 0xFFu) == 0u) {
                rw_compass_update_location(&wa->sh->st, 39.9, 116.4);
            }
            wa->sh->updates++;
            pthread_mutex_unlock(&wa->sh->mu);
            wa->ok_cnt++;
        } else {
            struct rw_compass_state snap;
            struct rw_cl_client_heading ch;
            struct rw_cm_device_motion_arg dm;
            struct rw_cm_device_motion_internal_arg dmi;
            pthread_mutex_lock(&wa->sh->mu);
            snap = wa->sh->st;
            pthread_mutex_unlock(&wa->sh->mu);
            if (rw_compass_compute_heading(&snap, RW_CL_ORIENT_PORTRAIT, 780000000.0 + (double)i * 0.02, &ch)) {
                assert(isfinite(ch.magneticHeading) && ch.magneticHeading >= 0.0 && ch.magneticHeading < 360.0);
            }
            if (rw_compass_compute_device_motion(&snap, (i & 1u) != 0u, &dm, &dmi)) {
                assert(isfinite(dm.heading) && dm.heading >= 0.0 && dm.heading < 360.0);
            }
            wa->ok_cnt++;
        }
    }
    return NULL;
}

int main(void) {
    struct loc_shared sh;
    pthread_mutex_init(&sh.mu, NULL);
    rw_compass_init(&sh.st);
    rw_compass_update_accel_mg(&sh.st, 0, 0, 1000);
    assert(rw_compass_update_mag_mut(&sh.st, -20500, 32900, 168700, 3));
    sh.updates = 1u;

    pthread_t th[8];
    struct loc_warg wa[8];
    for (uint32_t t = 0; t < 8u; t++) {
        wa[t].sh = &sh;
        wa[t].tid = t;
        wa[t].steps = 3750u;
        wa[t].ok_cnt = 0u;
        assert(pthread_create(&th[t], NULL, loc_worker, &wa[t]) == 0);
    }
    uint32_t total = 0u;
    for (uint32_t t = 0; t < 8u; t++) {
        assert(pthread_join(th[t], NULL) == 0);
        total += wa[t].ok_cnt;
    }
    pthread_mutex_destroy(&sh.mu);
    assert(total == 30000u && sh.updates == 3751u);
    printf("TSAN_COMPASS_8T_30K_OK");
    return 0;
}
'''
    _, tsan_tcs = run_tsan_c(compilers, tsan_loc, inc_dirs=[LOC_C.parent])
    print(f"{out} [dual-UBSan={'+'.join(tcs)}, 8T-TSan-30k={'+'.join(tsan_tcs)}]")


def gate5_verify_live_and_fleet_e2e(cc: str) -> None:
    print("[5/5] Testing verify_sensors_arkit_live.py, C->Py E2E, mock COM7, XSS & fleet_dashboard...")
    assert VERIFY_PY.is_file(), f"Missing {VERIFY_PY}"

    def run_verifier(args: list[str], stdin_text: str | None = None) -> tuple[int, dict]:
        proc = subprocess.run(
            [sys.executable, str(VERIFY_PY)] + args,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.stdout.strip(), f"Empty stdout (rc={proc.returncode}): stderr={proc.stderr}"
        obj = json.loads(proc.stdout)
        return proc.returncode, obj

    # 1. All 3 deterministic offline suites + HTML/MD zero-CDN reports
    with tempfile.TemporaryDirectory(prefix="nx789j_verify_e2e_") as td:
        tdp = Path(td)
        rc_all, j_all = run_verifier([
            "--offline-fixture", "all", "--json",
            "--report-html", str(tdp / "all.html"),
            "--report-md", str(tdp / "all.md"),
        ])
        assert rc_all == 0 and j_all["verdict"] == "PASS", f"all failed: {j_all}"
        assert j_all["schema"] == "nx789j.sensors_arkit.verify.v1"
        assert j_all["readonly"] is True and j_all["lun5_touched"] is False and j_all["zero_pii_ok"] is True
        assert j_all["checks_failed"] == 0 and j_all["readonly_guard_checks"] >= 20
        assert "live-v58-wave6-compass" in j_all["profiles"]
        assert "live-v58-wave7-dark-standby" in j_all["profiles"]
        assert "live-v58-wave8-measure" in j_all["profiles"]
        assert "live-v58-wave13-dark" in j_all["profiles"]
        assert "live-v58-wave17b-arkit-qt" in j_all["profiles"]
        assert "live-v58-wave17b-dark-standby" in j_all["profiles"]
        assert "live-v58-wave19-bright-idle-0gyro" in j_all["profiles"]
        assert j_all["negative_guards"].get("fault-bright-suspended") == "CAUGHT"
        assert j_all["negative_guards"].get("fault-hid-65292-5-not-ready") == "CAUGHT"
        assert j_all["negative_guards"].get("fault-qtimer-fallback-active") == "CAUGHT"
        assert j_all["negative_guards"].get("fault-dark-prox-ref-leak") == "CAUGHT"
        assert j_all["negative_guards"].get("fault-dark-gyro-ref-leak") == "CAUGHT"
        assert all(v == "CAUGHT" for v in j_all["negative_guards"].values())

        rc_ser, j_ser = run_verifier([
            "--offline-fixture", "series-all", "--json",
            "--report-html", str(tdp / "series.html"),
            "--report-md", str(tdp / "series.md"),
        ])
        assert rc_ser == 0 and j_ser["verdict"] == "PASS", f"series-all failed: {j_ser}"
        assert j_ser["schema"] == "nx789j.sensors_arkit.series.v1"
        assert all(v == "CAUGHT" for v in j_ser["negative_guards"].values())

        rc_log, j_log = run_verifier([
            "--offline-fixture", "serial-all", "--json",
            "--report-html", str(tdp / "serial.html"),
            "--report-md", str(tdp / "serial.md"),
        ])
        assert rc_log == 0 and j_log["verdict"] == "PASS", f"serial-all failed: {j_log}"
        assert j_log["schema"] == "nx789j.sensors_arkit.serial.v1"
        assert "live_v58_wave9_com6_progressive" in j_log["scenarios"]
        assert "live_v58_wave13_com6_boot" in j_log["scenarios"]
        assert "live_v58_wave17b_com6_boot" in j_log["scenarios"]
        assert "live_v58_wave19_quiet_com6_boot" in j_log["scenarios"]
        for req_ng in (
            "fault_vhid_null_4th_fusion_ptr",
            "fault_wave11_prox_null_ptr",
            "fault_wave11_prox_placement_crash",
            "fault_wave12_accel_missing_attrs",
            "fault_wave13_embedded_haptic_dropped_5",
            "fault_real_lun5_write",
            "fault_piggyback_0x1ee_with_zero_lun5",
            "fault_partial_4of5_suids",
        ):
            assert j_log["negative_guards"].get(req_ng) == "CAUGHT", j_log["negative_guards"]
        assert all(v == "CAUGHT" for v in j_log["negative_guards"].values())

        # Wave 14: Read-only hw.nx789j_haptic_stats regression suite + inline positive/negative CLI + signed bundle
        rc_hap, j_hap = run_verifier([
            "--offline-fixture", "haptic-all", "--json",
            "--report-html", str(tdp / "haptic.html"),
            "--report-md", str(tdp / "haptic.md"),
            "--export-bundle", str(tdp / "bundle_haptic"),
            "--wave-name", "v58-wave19",
        ])
        assert rc_hap == 0 and j_hap["verdict"] == "PASS", f"haptic-all failed: {j_hap}"
        assert j_hap["schema"] == "nx789j.sensors_arkit.haptic.v1"
        assert j_hap["checks_failed"] == 0 and len(j_hap["negative_guards"]) == 6
        assert j_hap["negative_guards"].get("fault_v58_wave17b_dropped_5") == "CAUGHT"
        assert all(v == "CAUGHT" for v in j_hap["negative_guards"].values())
        rc_hvb, j_hvb = run_verifier(["--verify-bundle", str(tdp / "bundle_haptic"), "--require-pass", "--json"])
        assert rc_hvb == 0 and j_hvb["verdict"] == "PASS" and j_hvb["checks_passed"] == 8, j_hvb
        rc_hbad, j_hbad = run_verifier([
            "--haptic-stats",
            "mode=5 sm8750=1 found=1 chip=0x9270 nwav=127 ready=1 ahs=1 broken=0 taps=0 loops=1 capped=0 "
            "dropped=5 thresh=640 frames=17408 last_peak=6232 last_gain=0x2a linear=1 last_str=21 last_hz=129 "
            "last_wav=12 periods=55 off_res=54 pdrop=0 tail=0 icache=58/12",
            "--json",
        ])
        assert rc_hbad == 1 and j_hbad["verdict"] == "FAIL", f"dropped=5 not caught: {j_hbad}"

        rc_dif, j_dif = run_verifier([
            "--offline-fixture", "diff-all", "--json",
            "--report-html", str(tdp / "diff.html"),
            "--report-md", str(tdp / "diff.md"),
        ])
        assert rc_dif == 0 and j_dif["verdict"] == "PASS", f"diff-all failed: {j_dif}"
        assert j_dif["schema"] == "nx789j.sensors_arkit.diff.v1"
        assert "live_v58_w6_to_w8_measure_recovered" in j_dif["scenarios"]
        assert "signed_bundles_verified_compare" in j_dif["scenarios"]
        assert j_dif["negative_guards"].get("reg_v58_w8_to_w6_measure_lost") == "CAUGHT"
        assert j_dif["negative_guards"].get("reg_signed_compare_tampered_cand") == "CAUGHT"
        assert all(v == "CAUGHT" for v in j_dif["negative_guards"].values())

        rc_trd, j_trd = run_verifier([
            "--offline-fixture", "trend-all", "--json",
            "--report-html", str(tdp / "trend.html"),
            "--report-md", str(tdp / "trend.md"),
            "--csv-out", str(tdp / "trend.csv"),
        ])
        assert rc_trd == 0 and j_trd["verdict"] == "PASS", f"trend-all failed: {j_trd}"
        assert j_trd["schema"] == "nx789j.sensors_arkit.trend.v1"
        assert "trend_dir_signed_dedup_verified" in j_trd["scenarios"]
        assert j_trd["checks_failed"] == 0 and len(j_trd["negative_guards"]) == 5
        assert j_trd["negative_guards"].get("trend_reg_tampered_signed_bundle") == "CAUGHT"
        assert all(v == "CAUGHT" for v in j_trd["negative_guards"].values())
        csv_raw = (tdp / "trend.csv").read_bytes()
        assert b"\r" not in csv_raw and b"v58-wave8" in csv_raw

        rc_bnd, j_bnd = run_verifier([
            "--offline-fixture", "bundle-all", "--json",
            "--report-html", str(tdp / "bundle.html"),
            "--report-md", str(tdp / "bundle.md"),
        ])
        assert rc_bnd == 0 and j_bnd["verdict"] == "PASS", f"bundle-all failed: {j_bnd}"
        assert j_bnd["schema"] == "nx789j.sensors_arkit.bundle_verify.v1"
        assert "bundle_trend_all" in j_bnd["scenarios"]
        assert j_bnd["checks_failed"] == 0 and len(j_bnd["negative_guards"]) == 8
        assert j_bnd["negative_guards"].get("tamper_resigned_trend_csv_semantic_drift") == "CAUGHT"
        assert all(v == "CAUGHT" for v in j_bnd["negative_guards"].values())

        # Direct --compare & --trend CLI positive (RC=0) & regression (RC=2) verification
        base_f = tdp / "base.json"
        cand_ok_f = tdp / "cand_ok.json"
        cand_bad_f = tdp / "cand_bad.json"
        base_f.write_text(json.dumps(j_all), encoding="utf-8")
        cand_ok_f.write_text(json.dumps(j_all), encoding="utf-8")
        bad_obj = dict(j_all, checks_failed=1, verdict="FAIL", overall_pass=False)
        cand_bad_f.write_text(json.dumps(bad_obj), encoding="utf-8")
        rc_cmp_ok, j_cmp_ok = run_verifier(["--compare", str(base_f), str(cand_ok_f), "--json"])
        assert rc_cmp_ok == 0 and j_cmp_ok["verdict"] == "PASS"
        rc_cmp_bad, j_cmp_bad = run_verifier(["--compare", str(base_f), str(cand_bad_f), "--json"])
        assert rc_cmp_bad == 2 and j_cmp_bad["verdict"] == "REGRESSED"
        assert "VERDICT_REGRESSION" in j_cmp_bad["blocking_reasons"]

        rc_tr_ok, j_tr_ok = run_verifier(["--trend", f"w6={cand_bad_f}", f"w8={cand_ok_f}", "--json"])
        assert rc_tr_ok == 0 and j_tr_ok["verdict"] == "PASS" and j_tr_ok["wave_count"] == 2, j_tr_ok
        rc_tr_bad, j_tr_bad = run_verifier(["--trend", f"w8={cand_ok_f}", f"w9={cand_bad_f}", "--json"])
        assert rc_tr_bad == 2 and j_tr_bad["verdict"] == "REGRESSED", j_tr_bad

        # --trend-dir natural-wave-order auto-discovery + same-wave signed-preferred dedup + --verify-signed-inputs
        tdir = tdp / "trend_hist"
        tdir.mkdir()
        (tdir / "v58-wave10.json").write_text(json.dumps(j_all), encoding="utf-8", newline="\n")
        (tdir / "v58-wave6.json").write_text(json.dumps(bad_obj), encoding="utf-8", newline="\n")
        # Plant a duplicate flat JSON for v58-wave7 (stale FAIL) alongside a verified signed PASS bundle_w7 -> signed bundle MUST win!
        (tdir / "V58_wave07.json").write_text(json.dumps(bad_obj), encoding="utf-8", newline="\n")
        (tdir / "v58-wave8.json").write_text(json.dumps(j_all), encoding="utf-8", newline="\n")
        rc_b7, _ = run_verifier([
            "--offline-fixture", "all", "--export-bundle", str(tdir / "bundle_w7"),
            "--wave-name", "v58-wave7", "--json",
        ])
        assert rc_b7 == 0
        tdir_bundle = tdp / "trend_dir_signed"
        rc_td, j_td = run_verifier([
            "--trend-dir", str(tdir), "--verify-signed-inputs",
            "--csv-out", str(tdp / "trend_dir.csv"),
            "--export-bundle", str(tdir_bundle), "--wave-name", "v58-wave10", "--json",
        ])
        assert rc_td == 0 and j_td["verdict"] == "PASS" and j_td["waves"] == ["v58-wave6", "v58-wave7", "v58-wave8", "v58-wave10"], j_td
        assert j_td["signed_inputs_verified"] == 1 and j_td["dedup_dropped"] == 1 and not j_td["input_integrity_errors"], j_td
        assert b"\r" not in (tdp / "trend_dir.csv").read_bytes()
        rc_tdv, j_tdv = run_verifier(["--verify-bundle", str(tdir_bundle), "--require-pass", "--json"])
        assert rc_tdv == 0 and j_tdv["verdict"] == "PASS" and j_tdv["checks_passed"] == 8, j_tdv

        # Explicit --trend & --compare with signed bundle dirs + --verify-signed-inputs
        rc_b8, _ = run_verifier([
            "--offline-fixture", "all", "--export-bundle", str(tdp / "bundle_w8_explicit"),
            "--wave-name", "v58-wave8", "--json",
        ])
        assert rc_b8 == 0
        rc_tx, j_tx = run_verifier([
            "--trend", str(tdir / "bundle_w7"), str(tdp / "bundle_w8_explicit"),
            "--verify-signed-inputs", "--json",
        ])
        assert rc_tx == 0 and j_tx["verdict"] == "PASS" and j_tx["signed_inputs_verified"] == 2, j_tx
        rc_cmps, j_cmps = run_verifier([
            "--compare", str(tdir / "bundle_w7"), str(tdp / "bundle_w8_explicit"),
            "--verify-signed-inputs", "--json",
        ])
        assert rc_cmps == 0 and j_cmps["verdict"] == "PASS" and j_cmps["signed_inputs_verified"] == 2, j_cmps

        # 1-byte tamper in bundle_w7 MUST fail closed RC=2 under --verify-signed-inputs for --trend-dir, --trend, AND --compare!
        (tdir / "V58_wave07.json").write_text(json.dumps(j_all), encoding="utf-8", newline="\n")
        b7_html = bytearray((tdir / "bundle_w7" / "report.html").read_bytes())
        b7_html[-2] ^= 0x20
        (tdir / "bundle_w7" / "report.html").write_bytes(bytes(b7_html))
        rc_tdb, j_tdb = run_verifier(["--trend-dir", str(tdir), "--verify-signed-inputs", "--json"])
        assert rc_tdb == 2 and j_tdb["overall_pass"] is False and any("SIGNED_INPUT_TAMPERED" in b for b in j_tdb["blocking_reasons"]), j_tdb
        rc_txb, j_txb = run_verifier(["--trend", str(tdir / "bundle_w7"), str(tdp / "bundle_w8_explicit"), "--verify-signed-inputs", "--json"])
        assert rc_txb == 2 and j_txb["overall_pass"] is False, j_txb
        rc_cmpsb, j_cmpsb = run_verifier(["--compare", str(tdir / "bundle_w7"), str(tdp / "bundle_w8_explicit"), "--verify-signed-inputs", "--json"])
        assert rc_cmpsb == 2 and j_cmpsb["overall_pass"] is False and "SIGNED_INPUT_TAMPERED" in j_cmpsb["blocking_reasons"], j_cmpsb

        empty_tdir = tdp / "empty_tdir"
        empty_tdir.mkdir()
        rc_tde, j_tde = run_verifier(["--trend-dir", str(empty_tdir), "--json"])
        assert rc_tde == 2 and j_tde["verdict"] == "FAIL", j_tde
        rc_tdc, j_tdc = run_verifier(["--trend-dir", str(tdir), "--trend", str(base_f), str(cand_ok_f), "--json"])
        assert rc_tdc == 2 and j_tdc["verdict"] == "FAIL", j_tdc

        # Direct --export-bundle + --verify-bundle [--require-pass] CLI across all 5 report types
        tree_dir = tdp / "signed_tree"
        for sub_name, fx_name in (
            ("sensors_all", "all"),
            ("sensors_series", "series-all"),
            ("sensors_serial", "serial-all"),
            ("sensors_diff", "diff-all"),
            ("sensors_trend", "trend-all"),
        ):
            bsub = tree_dir / sub_name
            rc_ex, _ = run_verifier([
                "--offline-fixture", fx_name, "--export-bundle", str(bsub),
                "--wave-name", "v58-wave5", "--json",
            ])
            assert rc_ex == 0, f"export-bundle failed for {fx_name}"
            rc_vb, j_vb = run_verifier(["--verify-bundle", str(bsub), "--require-pass", "--json"])
            assert rc_vb == 0 and j_vb["verdict"] == "PASS" and j_vb["checks_passed"] == 8, j_vb
        assert (tree_dir / "sensors_trend" / "trend.csv").is_file()
        # CLI tamper guard (RC=2) + mutually-exclusive flag guard (RC=2)
        tamper_dir = tdp / "tamper_cli"
        rc_tex, _ = run_verifier(["--offline-fixture", "all", "--export-bundle", str(tamper_dir), "--json"])
        assert rc_tex == 0
        (tamper_dir / "rogue_cli.txt").write_text("rogue\n", encoding="utf-8", newline="\n")
        rc_tvb, j_tvb = run_verifier(["--verify-bundle", str(tamper_dir), "--require-pass", "--json"])
        assert rc_tvb == 2 and j_tvb["verdict"] == "FAIL", j_tvb
        rc_mx, j_mx = run_verifier(["--verify-bundle", str(tamper_dir), "--export-bundle", str(tamper_dir), "--json"])
        assert rc_mx == 2 and j_mx["verdict"] == "FAIL", j_mx

        for rp in (tdp / "all.html", tdp / "series.html", tdp / "serial.html", tdp / "diff.html", tdp / "trend.html", tdp / "bundle.html",
                   tdp / "all.md", tdp / "series.md", tdp / "serial.md", tdp / "diff.md", tdp / "trend.md", tdp / "bundle.md"):
            raw = rp.read_bytes()
            assert b"\r" not in raw, f"CR found in generated report {rp.name}"
            txt = raw.decode("utf-8")
            if rp.suffix == ".html":
                assert "http://" not in txt and "https://" not in txt, f"External URL in {rp.name}"
                assert "<script" not in txt.lower(), f"Script tag in {rp.name}"
        assert "<svg " in (tdp / "series.html").read_text(encoding="utf-8"), "Inline SVG missing from series.html"
        assert "<svg " in (tdp / "diff.html").read_text(encoding="utf-8"), "Inline SVG missing from diff.html"
        assert "<svg " in (tdp / "trend.html").read_text(encoding="utf-8"), "Inline SVG missing from trend.html"

        # 2. Explicit HTML XSS escaping check via module import
        spec = importlib.util.spec_from_file_location("verify_sensors_arkit_live_mod", str(VERIFY_PY))
        assert spec and spec.loader
        vmod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vmod)
        xss_html = vmod.render_report_html({
            "schema": "nx789j.sensors_arkit.verify.v1",
            "mode": '<script>alert("xss")</script>',
            "verdict": "FAIL",
            "readonly": True,
            "checks_passed": 0,
            "checks_failed": 1,
            "checks": [{"name": "<b>chk</b>", "ok": False, "detail": '<img src=x onerror="alert(1)">'}],
            "failures": ['<script>evil()</script>'],
        })
        assert "<script" not in xss_html.lower()
        assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in xss_html
        assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in xss_html

        # 3. Mock COM7 single-shot & series readonly whitelist enforcement
        cmd_log = tdp / "mock_hot_cmds.log"
        cnt_file = tdp / "mock_hot_cnt.txt"
        mock_hot = tdp / "mock_hot.py"
        mock_hot.write_text(
            "import pathlib, sys\n"
            f"log = pathlib.Path({str(cmd_log)!r})\n"
            f"cntp = pathlib.Path({str(cnt_file)!r})\n"
            "n = int(cntp.read_text()) if cntp.exists() else 0\n"
            "cntp.write_text(str(n + 1))\n"
            "with log.open('a', encoding='utf-8') as f:\n"
            "    f.write(' '.join(sys.argv[1:]) + '\\n')\n"
            "ind = 2000 + n * 400\n"
            "ac = 1000 + n * 200\n"
            "gc = 500 + n * 100\n"
            "mc = 200 + n * 50\n"
            "print(\n"
            "    f'state=streaming svc=400@5:21 en=0x3 sub=0x13 hz=20 dark=0 reg=1 '\n"
            "    f'tx=24/0 resp=24 ind={ind} bad=0 qerr=0(0x0/0x0) '\n"
            "    f'suids=[accel:e2170123456789ab:1111222233334444(n=1,st=0,c={ac}) '\n"
            "    f'gyro:b5120123456789ab:5555666677778888(n=1,st=0,c={gc}) '\n"
            "    f'als:30f10123456789ab:9999aaaabbbbcccc(n=1,st=1,c=20) '\n"
            "    f'prox:99a00123456789ab:ddddeeeeffff0001(n=1,st=1,c=0) '\n"
            "    f'mag:77c40123456789ab:0123456789abcdef(n=1,st=0,c={mc})] '\n"
            "    f'accel_mg=(12,-998,45,a=3) raw_mps2=(117,-9790,441) '\n"
            "    f'orient=portrait(1,chg=1,tst=0) lux=120.00(a=3,bl=0/0/0,hold=0,xt=0) prox=na '\n"
            "    f'mag_ut=(-20.5,32.9,168.7,a=3) gyro_mrad=(4,-3,1,a=3,refs=1,seq={gc}) '\n"
            "    f'imu_refs=(a=1@100,m=1@50) '\n"
            "    f'rpc=running(dom=1,lr=1,lrc=0/0x0,ovf=0,att=0x0,reg=0x0,rev=412,std=390,rerr=0(0:0x0:0x0),pst=1/155)'\n"
            ")\n",
            encoding="utf-8",
            newline="\n",
        )
        rc_c1, j_c1 = run_verifier(["--com7", "COM7", "--hot-py", str(mock_hot), "--timeout", "10", "--json"])
        assert rc_c1 == 0 and j_c1["verdict"] == "PASS" and j_c1["mode"] == "live-com7"
        rc_c3, j_c3 = run_verifier([
            "--com7", "COM7", "--com7-series", "3", "--interval-ms", "10",
            "--hot-py", str(mock_hot), "--timeout", "10", "--json",
        ])
        assert rc_c3 == 0 and j_c3["verdict"] == "PASS" and j_c3["sample_count"] == 3
        logged_cmds = [ln.strip() for ln in cmd_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(logged_cmds) == 4, f"Expected 1+3 mock hot queries, got {logged_cmds}"
        for lc in logged_cmds:
            assert lc == "--port COM7 sysctl hw.nx789j_sensor_stats", f"Unexpected hot.py cmd: {lc!r}"

        # Reject unsafe ports, invalid series counts & invalid retry bounds with RC=2 (0 subprocesses spawned)
        for bad_args in (
            ["--com7", "COM7;reboot", "--hot-py", str(mock_hot)],
            ["--com7", "COM7", "--com7-series", "1", "--hot-py", str(mock_hot)],
            ["--com7", "COM7", "--com7-series", "0", "--hot-py", str(mock_hot)],
            ["--com7", "COM7", "--com7-series", "61", "--hot-py", str(mock_hot)],
            ["--com7", "COM7", "--com7-retries", "-1", "--hot-py", str(mock_hot)],
            ["--com7", "COM7", "--com7-retries", "4", "--hot-py", str(mock_hot)],
            ["--com7", "COM7", "--retry-delay-ms", "-1", "--hot-py", str(mock_hot)],
            ["--com7", "COM7", "--retry-delay-ms", "9999", "--hot-py", str(mock_hot)],
        ):
            brc, bobj = run_verifier(bad_args)
            assert brc == 2 and bobj["verdict"] == "FAIL", f"Expected RC=2 for {bad_args}, got rc={brc}"

        # Flaky transient serial-busy retry recovery (2 busy failures -> 3rd succeeds)
        flaky_cnt = tdp / "flaky_cnt.txt"
        mock_flaky = tdp / "mock_hot_flaky.py"
        mock_flaky.write_text(
            "import pathlib, sys\n"
            f"p = pathlib.Path({str(flaky_cnt)!r})\n"
            "n = int(p.read_text()) if p.exists() else 0\n"
            "p.write_text(str(n + 1))\n"
            "if n < 2:\n"
            "    sys.stderr.write('SerialException: Access is denied (COM7 busy)\\n')\n"
            "    sys.exit(1)\n"
            "print('state=suspended svc=400@5:21 en=0x3 sub=0x0 hz=20 dark=1 reg=1 tx=24/0 resp=24 ind=7272 bad=0 qerr=0(0x0/0x0) '\n"
            "      'suids=[accel:e2170123456789ab:1111222233334444(n=1,st=0,c=6243) gyro:b5120123456789ab:5555666677778888(n=1,st=0,c=144) '\n"
            "      'als:30f10123456789ab:9999aaaabbbbcccc(n=1,st=1,c=20) prox:99a00123456789ab:ddddeeeeffff0001(n=1,st=1,c=0) '\n"
            "      'mag:77c40123456789ab:0123456789abcdef(n=1,st=0,c=885)] accel_mg=(12,45,998,a=3) raw_mps2=(117,441,9790) '\n"
            "      'orient=portrait(1,chg=1,tst=0) lux=0.00(a=3,bl=0/0/0,hold=0,xt=0) prox=na '\n"
            "      'rpc=running(dom=1,lr=1,lrc=0/0x0,ovf=0,att=0x0,reg=0x0,rev=1746,std=1700,rerr=1(16:0x24:0x14),pst=1/321)')\n",
            encoding="utf-8",
            newline="\n",
        )
        rc_fl0, j_fl0 = run_verifier(["--com7", "COM7", "--hot-py", str(mock_flaky), "--com7-retries", "0", "--json"])
        assert rc_fl0 == 2 and j_fl0["verdict"] == "FAIL", f"Expected RC=2 with retries=0: {j_fl0}"
        flaky_cnt.write_text("0", encoding="utf-8")
        live_bdir = tdp / "live_subbundle"
        rc_fl2, j_fl2 = run_verifier([
            "--com7", "COM7", "--hot-py", str(mock_flaky), "--com7-retries", "2", "--retry-delay-ms", "10",
            "--export-bundle", str(live_bdir), "--wave-name", "v58-wave8-live", "--json",
        ])
        assert rc_fl2 == 0 and j_fl2["verdict"] == "PASS", f"Expected retry recovery PASS: {j_fl2}"
        assert j_fl2["com7_attempts"] == 3 and j_fl2["com7_retries_used"] == 2
        assert j_fl2["com7_transport"]["retried"] is True
        rc_lvb, j_lvb = run_verifier(["--verify-bundle", str(live_bdir), "--require-pass", "--json"])
        assert rc_lvb == 0 and j_lvb["verdict"] == "PASS" and j_lvb["checks_passed"] == 8, j_lvb

        # Real contract FAIL (qerr=5, rc=0) must NEVER be retried even when --com7-retries 3 is set
        fail_cnt = tdp / "fail_cnt.txt"
        mock_contract_fail = tdp / "mock_hot_contract_fail.py"
        mock_contract_fail.write_text(
            "import pathlib\n"
            f"p = pathlib.Path({str(fail_cnt)!r})\n"
            "n = int(p.read_text()) if p.exists() else 0\n"
            "p.write_text(str(n + 1))\n"
            "print('state=streaming svc=400@5:21 en=0x3 sub=0x3 hz=20 dark=0 reg=1 tx=24/0 resp=24 ind=1000 bad=0 qerr=5(0x1/0x2) '\n"
            "      'suids=[accel:e2170123456789ab:1111222233334444(n=1,st=0,c=500) gyro:b5120123456789ab:5555666677778888(n=1,st=0,c=0) '\n"
            "      'als:30f10123456789ab:9999aaaabbbbcccc(n=1,st=1,c=10) prox:99a00123456789ab:ddddeeeeffff0001(n=1,st=1,c=0) '\n"
            "      'mag:77c40123456789ab:0123456789abcdef(n=1,st=0,c=0)] accel_mg=(12,-998,45,a=3) '\n"
            "      'orient=portrait(1,chg=1,tst=0) lux=100.00(a=3,bl=0/0/0,hold=0,xt=0) prox=na '\n"
            "      'rpc=running(dom=1,lr=1,lrc=0/0x0,ovf=0,att=0x0,reg=0x0,rev=412,std=390,rerr=0(0:0x0:0x0),pst=1/155)')\n",
            encoding="utf-8",
            newline="\n",
        )
        rc_cf, j_cf = run_verifier([
            "--com7", "COM7", "--hot-py", str(mock_contract_fail), "--com7-retries", "3", "--retry-delay-ms", "10", "--json",
        ])
        assert rc_cf == 1 and j_cf["verdict"] == "FAIL", f"Expected RC=1 contract FAIL: {j_cf}"
        assert j_cf["com7_attempts"] == 1 and j_cf["com7_retries_used"] == 0
        assert int(fail_cnt.read_text(encoding="utf-8").strip()) == 1, "Contract FAIL must NEVER be retried!"

        # 4. Real C -> Python E2E (compile real kernel & Compass math, emit hw.nx789j_sensor_stats, verify via stdin)
        c_e2e = r'''
#define RW_LOCATION_HOST_TEST 1
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include "redwood_sensors.h"
#include "inject_location26.c"

int main(void) {
    struct rw_compass_state st;
    struct rw_cl_client_heading h;
    rw_compass_init(&st);
    rw_compass_update_accel_mg(&st, 12, 45, 998);
    assert(rw_compass_update_mag_mut(&st, 20700, 39100, 207900, 3));
    assert(rw_compass_compute_heading(&st, 1, 1000.0, &h));
    assert(h.magneticHeading >= 0.0 && h.magneticHeading < 360.0 && h.accuracy > 0.0);

    /* Emit 4 realistic frames (boot -> compass -> measure -> dark standby) */
    const char *rpc = "rpc=running(dom=1,lr=1,lrc=0/0x0,ovf=0,att=0x0,reg=0x0,rev=412,std=390,rerr=0(0:0x0:0x0),pst=1/155)";
    printf("state=streaming svc=400@5:21 en=0x3 sub=0x3 hz=20 dark=0 reg=1 tx=20/0 resp=20 ind=1000 bad=0 qerr=0(0x0/0x0) "
           "suids=[accel:e2170123456789ab:1111222233334444(n=1,st=0,c=500) gyro:b5120123456789ab:5555666677778888(n=1,st=0,c=0) "
           "als:30f10123456789ab:9999aaaabbbbcccc(n=1,st=1,c=10) prox:99a00123456789ab:ddddeeeeffff0001(n=1,st=1,c=0) "
           "mag:77c40123456789ab:0123456789abcdef(n=1,st=0,c=0)] accel_mg=(12,-998,45,a=3) orient=portrait(1,chg=1,tst=0) "
           "lux=110.00(a=3,bl=0/0/0,hold=0,xt=0) prox=na %s\n", rpc);
    printf("state=streaming svc=400@5:21 en=0x3 sub=0x13 hz=20 dark=0 reg=1 tx=22/0 resp=22 ind=1800 bad=0 qerr=0(0x0/0x0) "
           "suids=[accel:e2170123456789ab:1111222233334444(n=1,st=0,c=700) gyro:b5120123456789ab:5555666677778888(n=1,st=0,c=0) "
           "als:30f10123456789ab:9999aaaabbbbcccc(n=1,st=1,c=14) prox:99a00123456789ab:ddddeeeeffff0001(n=1,st=1,c=0) "
           "mag:77c40123456789ab:0123456789abcdef(n=1,st=0,c=240)] accel_mg=(12,-998,45,a=3) orient=portrait(1,chg=1,tst=0) "
           "lux=110.00(a=3,bl=0/0/0,hold=0,xt=0) prox=na mag_ut=(-20.5,32.9,168.7,a=3) imu_refs=(a=0@20,m=1@50) %s\n", rpc);
    printf("state=streaming svc=400@5:21 en=0x3 sub=0x3 hz=20 dark=0 reg=1 tx=26/0 resp=26 ind=4600 bad=0 qerr=0(0x0/0x0) "
           "suids=[accel:e2170123456789ab:1111222233334444(n=1,st=0,c=2100) gyro:b5120123456789ab:5555666677778888(n=1,st=0,c=1400) "
           "als:30f10123456789ab:9999aaaabbbbcccc(n=1,st=1,c=16) prox:99a00123456789ab:ddddeeeeffff0001(n=1,st=1,c=0) "
           "mag:77c40123456789ab:0123456789abcdef(n=1,st=0,c=240)] accel_mg=(12,-998,45,a=3) orient=portrait(1,chg=1,tst=0) "
           "lux=110.00(a=3,bl=0/0/0,hold=0,xt=0) prox=na gyro_mrad=(6,-3,2,a=3,refs=1,seq=1400) imu_refs=(a=1@100,m=0@0) %s\n", rpc);
    printf("state=suspended svc=400@5:21 en=0x3 sub=0x0 hz=20 dark=1 reg=1 tx=28/0 resp=28 ind=4600 bad=0 qerr=0(0x0/0x0) "
           "suids=[accel:e2170123456789ab:1111222233334444(n=1,st=0,c=2100) gyro:b5120123456789ab:5555666677778888(n=1,st=0,c=1400) "
           "als:30f10123456789ab:9999aaaabbbbcccc(n=1,st=1,c=16) prox:99a00123456789ab:ddddeeeeffff0001(n=1,st=1,c=0) "
           "mag:77c40123456789ab:0123456789abcdef(n=1,st=0,c=240)] accel_mg=(12,-998,45,a=3) orient=portrait(1,chg=1,tst=0) "
           "lux=110.00(a=3,bl=0/0/0,hold=0,xt=0) prox=na %s\n", rpc);
    return 0;
}
'''
        c_lines = run_asan_c(cc, c_e2e, inc_dirs=[SENSORS_H.parent, LOC_C.parent]).splitlines()
        assert len(c_lines) == 4
        rc_e1, j_e1 = run_verifier(["--stdin", "--profile", "compass", "--json"], stdin_text=c_lines[1] + "\n")
        assert rc_e1 == 0 and j_e1["verdict"] == "PASS", f"C->Py compass E2E failed: {j_e1}"
        assert j_e1["parsed"]["mag_horiz_ut"] is not None and j_e1["parsed"]["mag_horiz_ut"] > 20.0

        rc_es, j_es = run_verifier(["--series-stdin", "--require-dark-closure", "--json"], stdin_text="\n".join(c_lines) + "\n")
        assert rc_es == 0 and j_es["verdict"] == "PASS" and j_es["sample_count"] == 4

        tampered = "\n".join([c_lines[0], c_lines[3].replace("sub=0x0", "sub=0x3")]) + "\n"
        rc_et, j_et = run_verifier(["--series-stdin", "--require-dark-closure", "--json"], stdin_text=tampered)
        assert rc_et == 1 and j_et["verdict"] == "FAIL", f"Tampered dark leak not caught: {j_et}"

        # 5. Real fleet_dashboard.py auto-discovery & normalization E2E
        if FLEET_PY.is_file():
            import types as _types
            fspec = importlib.util.spec_from_file_location("fleet_dashboard_e2e", str(FLEET_PY))
            assert fspec and fspec.loader
            fmod = importlib.util.module_from_spec(fspec)
            prev_eval_iq = sys.modules.get("eval_iq")
            stubbed = False
            try:
                try:
                    fspec.loader.exec_module(fmod)
                except ModuleNotFoundError as mnf:
                    if mnf.name not in ("numpy", "PIL", "eval_iq"):
                        raise
                    sys.modules["eval_iq"] = _types.ModuleType("eval_iq")
                    stubbed = True
                    fmod = importlib.util.module_from_spec(fspec)
                    fspec.loader.exec_module(fmod)
            finally:
                if stubbed:
                    if prev_eval_iq is None:
                        sys.modules.pop("eval_iq", None)
                    else:
                        sys.modules["eval_iq"] = prev_eval_iq

            dci_vars = fmod.discover_offline_ci_jobs.__code__.co_varnames
            dci_kw = {}
            if "include_diffs" in dci_vars:
                dci_kw["include_diffs"] = True
            if "include_bundles" in dci_vars:
                dci_kw["include_bundles"] = True
            if "include_trends" in dci_vars:
                dci_kw["include_trends"] = True
            ci_jobs = fmod.discover_offline_ci_jobs(REPO, **dci_kw)
            ci_tags = {j["tag"] for j in ci_jobs}
            for want in (
                "scripts/kernel/verify_sensors_arkit_live.py:all",
                "scripts/kernel/verify_sensors_arkit_live.py:series-all",
                "scripts/kernel/verify_sensors_arkit_live.py:serial-all",
            ):
                assert want in ci_tags, f"fleet_dashboard missed offline CI job {want}; found={sorted(ci_tags)}"
            if "include_diffs" in dci_vars:
                assert "scripts/kernel/verify_sensors_arkit_live.py:diff-all" in ci_tags
            if "include_bundles" in dci_vars:
                assert "scripts/kernel/verify_sensors_arkit_live.py:bundle-all" in ci_tags
            if "include_trends" in dci_vars:
                assert "scripts/kernel/verify_sensors_arkit_live.py:trend-all" in ci_tags
            if hasattr(fmod, "normalize_subsystem_diff"):
                drow = fmod.normalize_subsystem_diff(j_dif, source="diff-all")
                assert drow is not None and drow["domain"] == "sensors_arkit" and drow["verdict"] == "PASS" and not drow["blocking_reasons"], drow
                drow_bad = fmod.normalize_subsystem_diff(j_cmp_bad, source="cmp-bad")
                assert drow_bad is not None and drow_bad["verdict"] == "REGRESSED" and "VERDICT_REGRESSION" in drow_bad["blocking_reasons"], drow_bad
            if hasattr(fmod, "normalize_bundle_audit"):
                brow = fmod.normalize_bundle_audit(j_bnd, source="bundle-all")
                assert brow is not None and brow["domain"] == "sensors_arkit" and brow["verdict"] == "PASS" and brow["neg_guards_caught"] == 8, brow
            if hasattr(fmod, "normalize_subsystem_trend"):
                trow = fmod.normalize_subsystem_trend(j_trd, source="trend-all")
                assert trow is not None and trow["domain"] == "sensors_arkit" and trow["verdict"] == "PASS" and trow["overall_pass"] is True and trow["neg_guards_caught"] == 5 and not trow["safety_breaches"], trow
                trow_bad = fmod.normalize_subsystem_trend(j_tr_bad, source="trend-bad")
                assert trow_bad is not None and trow_bad["overall_pass"] is False, trow_bad
            if hasattr(fmod, "verify_bundle_tree"):
                tres = fmod.verify_bundle_tree(tree_dir, require_pass=True)
                assert tres["overall_pass"] is True and tres["bundles_total"] == 5 and tres["bundles_pass"] == 5 and tres["checks_passed"] == 35 and tres["checks_failed"] == 0, tres
                # Prove verify_bundle_tree catches 1-byte tamper in any signed sub-bundle
                t_mod = bytearray((tree_dir / "sensors_diff" / "verdict.json").read_bytes())
                t_mod[2] ^= 0x20
                (tree_dir / "sensors_diff" / "verdict.json").write_bytes(bytes(t_mod))
                tres_bad = fmod.verify_bundle_tree(tree_dir, require_pass=True)
                assert tres_bad["overall_pass"] is False and tres_bad["bundles_fail"] == 1, tres_bad

            dlv_vars = fmod.discover_live_com7_jobs.__code__.co_varnames
            dlv_kw = {}
            if "export_subbundles_dir" in dlv_vars:
                dlv_kw["export_subbundles_dir"] = tdp / "fleet_subbundles"
            live_jobs = fmod.discover_live_com7_jobs(
                REPO, "COM7", hot_py=mock_hot, include_series=3, interval_ms=50,
                timeout_s=15, only_filter=["sensors_arkit"], **dlv_kw,
            )
            live_tags = {j["tag"] for j in live_jobs}
            assert "scripts/kernel/verify_sensors_arkit_live.py:com7" in live_tags
            assert "scripts/kernel/verify_sensors_arkit_live.py:com7-series" in live_tags
            if "export_subbundles_dir" in dlv_vars:
                for lj in live_jobs:
                    assert "--export-bundle" in lj["args"], f"fleet_dashboard did not inject --export-bundle: {lj}"

            fake_serial = tdp / "com6.log"
            fake_serial.write_text("sensors: Stage 1\n", encoding="utf-8")
            ser_jobs = fmod.discover_serial_log_jobs(REPO, fake_serial)
            ser_tags = {j["tag"] for j in ser_jobs}
            assert "scripts/kernel/verify_sensors_arkit_live.py:serial-log" in ser_tags

            for raw_j, expect_key in (
                (j_all, "sensors_arkit"),
                (j_ser, "sensors_arkit_series"),
                (j_log, "sensors_arkit_serial"),
            ):
                row = fmod.normalize_subsystem_verdict(raw_j, source=expect_key)
                assert row is not None, f"fleet_dashboard failed to normalize {expect_key}"
                assert row["key"] == expect_key, f"key mismatch: {row['key']} != {expect_key}"
                assert row["status"] == "PASS" and row["readonly"] is True and not row["safety_breaches"], row

    print(
        f"  PASS: verify_sensors_arkit_live.py (all={j_all['checks_passed']}, "
        f"series={j_ser['checks_passed']}, serial={j_log['checks_passed']}, "
        f"diff={j_dif['checks_passed']}, trend={j_trd['checks_passed']}, bundle={j_bnd['checks_passed']}), "
        "C->Py E2E, --compare/--trend-dir --verify-signed-inputs + Gate 8 CSV audit, mock COM7 RO+retries, XSS escape & fleet_dashboard 9/9 + verify_bundle_tree(5/5=35/35) verified"
    )


def main() -> int:
    compilers = pick_host_compilers()
    cc = compilers[0][1]
    print(f"[INFO] Host compilers discovered: {', '.join(f'{n} ({p})' for n, p in compilers)}")
    gate1_static_and_lf()
    gate2_kernel_imu_rings(compilers)
    gate3_sensors_bridge_helpers(compilers)
    gate4_compass_and_devicemotion(compilers)
    gate5_verify_live_and_fleet_e2e(cc)
    print(f"\nALL 5/5 COMPASS & MEASURE/ARKIT IMU HOST VERIFICATION GATES PASSED! (250k steps/tc x {len(compilers)} toolchains)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
