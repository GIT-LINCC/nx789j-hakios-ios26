#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for NX789J Compass & Measure/ARKit IMU stack.

Covers all three layers cleanly offline (zero device contact, zero local WSL):
  [1/4] Pure LF (CR=0) & static safety redlines across owned files.
  [2/4] Kernel redwood_sensors.{c,h} on-demand IMU ring ABI, high-rate accel/mag
        selection, effective rate escalation/release, and v26 dark-screen 5000 ms preservation.
  [3/4] libredwood26_sensors.dylib virtual HID bridge pure helpers (3 HID services:
        accel 0xFF00/3, gyro 0xFF00/9, compass 0xFF0C/4; ReportInterval->Hz; unit conversions).
  [4/4] inject_location26.c NX789J ak0991x Z-offset tolerance & 3D hard-iron convergence,
        anomaly rejection, 23G90 CMDeviceMotion 88B+16B ABI, and exact CoreMotion
        sub_19c617228 quaternion->gravity roundtrip across all 4 Shepperd branches.
"""
from __future__ import annotations

import importlib.util
import os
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
THIS_PY = Path(__file__).resolve()


def pick_host_cc() -> str:
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "clang", "gcc", "cc"):
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("No host C compiler found")


def run_asan_c(cc: str, code: str, extra_srcs: list[Path] | None = None, inc_dirs: list[Path] | None = None) -> str:
    with tempfile.TemporaryDirectory(prefix="nx789j_compass_arkit_") as td:
        src = Path(td) / "harness.c"
        exe = Path(td) / "harness"
        src.write_text(code, encoding="utf-8", newline="\n")
        cmd = [
            cc, "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        ]
        for inc in (inc_dirs or []):
            cmd.extend(["-I", str(inc)])
        cmd.append(str(src))
        for es in (extra_srcs or []):
            cmd.append(str(es))
        cmd.extend(["-lm", "-o", str(exe)])
        r = subprocess.run(cmd, capture_output=True, text=True)
        assert r.returncode == 0, f"Host compile failed:\nCMD: {' '.join(cmd)}\nSTDERR:\n{r.stderr}"
        env = dict(
            os.environ,
            ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
            UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1",
        )
        run = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        assert run.returncode == 0, f"ASan+UBSan run failed:\nSTDOUT:\n{run.stdout}\nSTDERR:\n{run.stderr}"
        return run.stdout.strip()


def gate1_static_and_lf() -> None:
    print("[1/4] Checking pure LF (CR=0) & static safety redlines...")
    for p in (SENSORS_C, SENSORS_H, BRIDGE_PY, LOC_C, THIS_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    bridge_txt = BRIDGE_PY.read_text(encoding="utf-8")
    for tok in (
        "IOHIDEventCreateGyroEvent",
        "IOHIDEventCreateCompassEvent",
        "Redwood gyro",
        "Redwood compass",
        "RW_HID_PAGE_APPLE_SENSOR",
        "0xFF0C",
        "ReportInterval",
        "RW_SNSIOC_ACCEL_CTL",
        "RW_SNSIOC_GYRO_CTL",
        "RW_SNSIOC_MAG_CTL",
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
        "native_seen",
    ):
        assert tok in nocmt, f"Missing expected inject_location26 token {tok!r}"
    print("  PASS: 5 owned files pure LF (CR=0), zero forbidden hardware/PrivateFrameworks refs")


def gate2_kernel_imu_rings(cc: str) -> None:
    print("[2/4] Testing kernel redwood_sensors.{c,h} on-demand IMU rings & dark-screen preservation...")
    code = f'#include "{SENSORS_C.as_posix()}"\n' + r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(struct rw_gyro_sample) == 24u, "rw_gyro_sample 24 B");
_Static_assert(sizeof(struct rw_gyro_ctl) == 16u, "rw_gyro_ctl 16 B");
_Static_assert(sizeof(struct rw_gyro_batch) == 784u, "rw_gyro_batch 784 B");
_Static_assert(sizeof(struct rw_mag_sample) == 24u, "rw_mag_sample 24 B");
_Static_assert(sizeof(struct rw_mag_ctl) == 16u, "rw_mag_ctl 16 B");
_Static_assert(sizeof(struct rw_mag_batch) == 784u, "rw_mag_batch 784 B");
_Static_assert(sizeof(struct rw_accel_sample) == 24u, "rw_accel_sample 24 B");
_Static_assert(sizeof(struct rw_accel_ctl) == 16u, "rw_accel_ctl 16 B");
_Static_assert(sizeof(struct rw_accel_batch) == 784u, "rw_accel_batch 784 B");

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

    printf("  PASS: kernel IMU ring ABI, bmi26x/ak0991x rate selectors, escalation & dark 5000 ms verified\n");
    return 0;
}
'''
    out = run_asan_c(cc, code, inc_dirs=[SENSORS_C.parent])
    print(out)


def gate3_sensors_bridge_helpers(cc: str) -> None:
    print("[3/4] Testing libredwood26_sensors.dylib 3-service HID bridge pure helpers...")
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

    printf("  PASS: virtual HID bridge ReportInterval->Hz & accel/gyro/compass unit helpers verified\n");
    return 0;
}
'''
        out = run_asan_c(cc, code)
        print(out)


def gate4_compass_and_devicemotion(cc: str) -> None:
    print("[4/4] Testing inject_location26.c NX789J Z-offset Compass & 23G90 CMDeviceMotion ABI...")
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
        /* Pure horizontal 200 uT is accepted by raw<=300 ceiling, then rejected by b_horiz>150 guard */
        assert(rw_compass_update_mag_mut(&st, 200000, 0, 0, 3));
        assert(!rw_compass_compute_heading(&st, RW_CL_ORIENT_PORTRAIT, 780000200.0, &ch));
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

    printf("  PASS: NX789J Z-offset Compass, 3D hard-iron, 10-posture CoreMotion gravity & ABI verified\n");
    return 0;
}
'''
    out = run_asan_c(cc, code, inc_dirs=[LOC_C.parent])
    print(out)


def main() -> int:
    cc = pick_host_cc()
    gate1_static_and_lf()
    gate2_kernel_imu_rings(cc)
    gate3_sensors_bridge_helpers(cc)
    gate4_compass_and_devicemotion(cc)
    print("\nALL 4/4 COMPASS & MEASURE/ARKIT IMU HOST VERIFICATION GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
