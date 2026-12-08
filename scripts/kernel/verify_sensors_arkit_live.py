#!/usr/bin/env python3
"""Strictly read-only, zero-write live & offline verifier for NX789J Sensors, Compass & Measure/ARKit.

Validates:
  - Kernel `hw.nx789j_sensor_stats` (redwood_sensors.c): QRTR svc 400, 5/5 SUIDs
    (accel/gyro/als/prox/mag), zero qerr/bad/tx_err, FastRPC sensorspd registry health,
    on-demand `imu_refs=(a=N@Hz,m=N@Hz)` & `gyro_mrad=(...,refs=N,seq=S)` escalation/release,
    NX789J ak0991x horizontal geomagnetic envelope (Z hard-iron offset tolerant), and
    dark-screen `dark=1 -> sub=0x0` zero-power standby invariant.
  - Userland `libredwood26_sensors.dylib` 4-service built-in virtual HID bridge
    (`Redwood motion`, `Redwood gyro`, `Redwood compass`, `Redwood fusion`) &
    `libredwood26_location.dylib` Compass/CoreMotion native-yielding readiness.
  - Multi-sample time-series monotonicity & ref-release closure (`nx789j.sensors_arkit.series.v1`).
  - COM6 boot/serial log replay audit (`nx789j.sensors_arkit.serial.v1`).
  - Cross-wave regression comparison (`--compare`, `diff-all`, `nx789j.sensors_arkit.diff.v1`).
  - Bounded transient COM7 retry (`--com7-retries 0..3`) & self-contained tamper-evident signed
    archive bundles (`--export-bundle`, `--verify-bundle`, `bundle-all`,
    `nx789j.sensors_arkit.bundle.v1` / `nx789j.sensors_arkit.bundle_verify.v1`).

Zero hardware writes, zero `sysctl -w`, zero `rwtouch`, zero `LUN 5` / `0x1ee` / `s7i` contact.
Auto-discovered by `scripts/cam_eval/fleet_dashboard.py` (`--run-all-offline-ci --include-diffs --include-bundles`,
`--run-live-com7 --export-subbundles-dir`, `--verify-bundle-tree`, `--serial-log`).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import json
import math
import pathlib
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERIFY_SCHEMA = "nx789j.sensors_arkit.verify.v1"
SERIES_SCHEMA = "nx789j.sensors_arkit.series.v1"
SERIAL_SCHEMA = "nx789j.sensors_arkit.serial.v1"
HAPTIC_SCHEMA = "nx789j.sensors_arkit.haptic.v1"
DIFF_SCHEMA = "nx789j.sensors_arkit.diff.v1"
TREND_SCHEMA = "nx789j.sensors_arkit.trend.v1"
BUNDLE_SCHEMA = "nx789j.sensors_arkit.bundle.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.sensors_arkit.bundle_verify.v1"

REQUIRED_SUIDS = ("accel", "gyro", "als", "prox", "mag")
REQUIRED_VHID_SERVICES = ("Redwood motion", "Redwood gyro", "Redwood compass", "Redwood fusion")

LIVE_PORT_RE = re.compile(r"^(?:COM\d{1,3}|/dev/(?:tty(?:USB|ACM|S)\d+|(?:tty|cu)\.[A-Za-z0-9._-]+))$", re.I)
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

ALLOWED_READONLY_HOT_CMDS: Tuple[Tuple[str, ...], ...] = (
    ("sysctl", "-n", "hw.nx789j_sensor_stats"),
    ("sysctl", "-n", "hw.nx789j_sensor_enable"),
    ("sysctl", "-n", "hw.nx789j_sensor_accel_hz"),
    ("sysctl", "hw.nx789j_sensor_stats"),
    ("sysctl", "-n", "hw.nx789j_haptic_stats"),
    ("sysctl", "hw.nx789j_haptic_stats"),
    ("ls", "-l", "/dev/redwood-sensors"),
)

FORBIDDEN_CMD_TOKENS: Tuple[str, ...] = (
    "sysctl -w",
    "-w ",
    "sensor_enable=",
    "sensor_accel_hz=",
    "orient_test=",
    "haptic_thresh=",
    "rwtouch",
    "launchctl",
    "kill ",
    "killall",
    "reboot",
    "nvram",
    "fastboot",
    "0x1ee",
    "s7i",
    "/dev/sdf",
    "lun5",
    ">",
    ">>",
    "|",
    ";",
    "&",
    "`",
    "$(",
    "rm ",
    "dd ",
)


def assert_valid_serial_port(port: str) -> None:
    if not port or not LIVE_PORT_RE.match(port.strip()):
        raise ValueError(f"Invalid or unsafe serial port identifier: {port!r}")


def assert_readonly_command(cmd_tokens: Sequence[str]) -> None:
    """Strict read-only command whitelist + forbidden token guard (fail-closed)."""
    if not cmd_tokens:
        raise RuntimeError("Empty command rejected by readonly guard")
    toks = tuple(str(t).strip() for t in cmd_tokens if str(t).strip())
    joined = " ".join(toks)
    low = joined.lower()
    for bad in FORBIDDEN_CMD_TOKENS:
        if bad in low:
            raise RuntimeError(f"Readonly guard rejected forbidden token {bad!r} in command: {joined!r}")
    if toks not in ALLOWED_READONLY_HOT_CMDS:
        raise RuntimeError(f"Readonly guard rejected non-whitelisted command: {joined!r}")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text or "")


def parse_sensor_stats(raw_text: str) -> Dict[str, Any]:
    """Parse exact `hw.nx789j_sensor_stats` output emitted by redwood_sensors.c."""
    clean = strip_ansi(raw_text).replace("\x00", "").strip()
    # Unwrap optional `status=0: ...` or `hw.nx789j_sensor_stats: ...` prefix
    for ln in clean.splitlines():
        s = ln.strip()
        if "state=" in s and "suids=[" in s:
            s = re.sub(r"^(?:status=\d+:\s*|hw\.nx789j_sensor_stats\s*[:=]\s*)", "", s)
            clean = s
            break

    out: Dict[str, Any] = {
        "raw_present": ("state=" in clean and "suids=[" in clean),
        "state": None,
        "svc_id": None,
        "svc_node": None,
        "svc_port": None,
        "en_mask": None,
        "sub_mask": None,
        "accel_hz": None,
        "dark": None,
        "reg": None,
        "tx_ok": None,
        "tx_err": None,
        "resp": None,
        "ind": None,
        "bad": None,
        "qerr": None,
        "last_qmi_err": None,
        "last_sns_err": None,
        "suids": {},
        "accel_mg": None,
        "orient": None,
        "orient_val": None,
        "orient_chg": None,
        "orient_tst": None,
        "lux": None,
        "mag_ut": None,
        "mag_acc": None,
        "mag_norm_ut": None,
        "mag_xy_ut": None,
        "mag_horiz_ut": None,
        "mag_cal": None,
        "gyro_mrad": None,
        "gyro_acc": None,
        "gyro_refs": 0,
        "gyro_seq": 0,
        "imu_refs": {"accel_refs": 0, "accel_hz": 0, "mag_refs": 0, "mag_hz": 0},
        "prox_refs": 0,
        "prox_wake_dark": 0,
        "qtsync": None,
        "qtsync_sleep_bridges": 0,
        "rpc": {},
    }
    if not out["raw_present"]:
        return out

    m = re.search(
        r"\bstate=([A-Za-z0-9_]+)\s+svc=(\d+)@(\d+):(\d+)\s+en=(0x[0-9a-fA-F]+|\d+)\s+"
        r"sub=(0x[0-9a-fA-F]+|\d+)\s+hz=(\d+)\s+dark=(\d+)\s+reg=(\d+)\s+"
        r"tx=(\d+)/(\d+)\s+resp=(\d+)\s+ind=(\d+)\s+bad=(\d+)\s+"
        r"qerr=(\d+)\((0x[0-9a-fA-F]+|\d+)/(0x[0-9a-fA-F]+|\d+)\)",
        clean,
    )
    if m:
        out["state"] = m.group(1)
        out["svc_id"] = int(m.group(2))
        out["svc_node"] = int(m.group(3))
        out["svc_port"] = int(m.group(4))
        out["en_mask"] = int(m.group(5), 0)
        out["sub_mask"] = int(m.group(6), 0)
        out["accel_hz"] = int(m.group(7))
        out["dark"] = int(m.group(8))
        out["reg"] = int(m.group(9))
        out["tx_ok"] = int(m.group(10))
        out["tx_err"] = int(m.group(11))
        out["resp"] = int(m.group(12))
        out["ind"] = int(m.group(13))
        out["bad"] = int(m.group(14))
        out["qerr"] = int(m.group(15))
        out["last_qmi_err"] = int(m.group(16), 0)
        out["last_sns_err"] = int(m.group(17), 0)

    ms = re.search(r"suids=\[([^\]]*)\]", clean)
    if ms:
        body = ms.group(1)
        for sm in re.finditer(
            r"\b(accel|gyro|als|prox|mag):(?:none|([0-9a-fA-F]{16}):([0-9a-fA-F]{16})\(n=(\d+),st=(\d+),c=(\d+)\))",
            body,
        ):
            name = sm.group(1)
            if sm.group(2) is None:
                out["suids"][name] = {"discovered": False, "samples": 0}
            else:
                out["suids"][name] = {
                    "discovered": True,
                    "high": sm.group(2).lower(),
                    "low": sm.group(3).lower(),
                    "suid_count": int(sm.group(4)),
                    "stream_type": int(sm.group(5)),
                    "samples": int(sm.group(6)),
                }

    ma = re.search(r"accel_mg=\((-?\d+),(-?\d+),(-?\d+),a=(-?\d+)\)", clean)
    if ma:
        out["accel_mg"] = [int(ma.group(1)), int(ma.group(2)), int(ma.group(3)), int(ma.group(4))]

    mo = re.search(r"orient=([a-z_]+)\((\d+),chg=(\d+),tst=(\d+)\)", clean)
    if mo:
        out["orient"] = mo.group(1)
        out["orient_val"] = int(mo.group(2))
        out["orient_chg"] = int(mo.group(3))
        out["orient_tst"] = int(mo.group(4))

    ml = re.search(r"lux=(\d+(?:\.\d+)?)\(a=(-?\d+),", clean)
    if ml:
        out["lux"] = float(ml.group(1))

    mm = re.search(r"mag_ut=\((-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?),a=(-?\d+)\)", clean)
    if mm:
        mx, my, mz = float(mm.group(1)), float(mm.group(2)), float(mm.group(3))
        out["mag_ut"] = [mx, my, mz]
        out["mag_acc"] = int(mm.group(4))
        bnorm = math.sqrt(mx * mx + my * my + mz * mz)
        out["mag_norm_ut"] = round(bnorm, 2)
        out["mag_xy_ut"] = round(math.sqrt(mx * mx + my * my), 2)
        if out["accel_mg"] is not None:
            ax, ay, az = out["accel_mg"][0], out["accel_mg"][1], out["accel_mg"][2]
            gn = math.sqrt(ax * ax + ay * ay + az * az)
            if gn > 100.0:
                gx, gy, gz = ax / gn, ay / gn, az / gn
                b_up = mx * gx + my * gy + mz * gz
                out["mag_horiz_ut"] = round(math.sqrt(max(0.0, bnorm * bnorm - b_up * b_up)), 2)

    mg = re.search(r"gyro_mrad=\((-?\d+),(-?\d+),(-?\d+),a=(-?\d+),refs=(\d+),seq=(\d+)\)", clean)
    if mg:
        out["gyro_mrad"] = [int(mg.group(1)), int(mg.group(2)), int(mg.group(3))]
        out["gyro_acc"] = int(mg.group(4))
        out["gyro_refs"] = int(mg.group(5))
        out["gyro_seq"] = int(mg.group(6))

    mr = re.search(r"imu_refs=\(a=(\d+)@(\d+),m=(\d+)@(\d+)\)", clean)
    if mr:
        out["imu_refs"] = {
            "accel_refs": int(mr.group(1)),
            "accel_hz": int(mr.group(2)),
            "mag_refs": int(mr.group(3)),
            "mag_hz": int(mr.group(4)),
        }

    mp = re.search(r"prox_refs=\(r=(\d+),wd=(\d+)\)", clean)
    if mp:
        out["prox_refs"] = int(mp.group(1))
        out["prox_wake_dark"] = int(mp.group(2))

    mqt = re.search(r"qt=\(ok=(\d+),rs=(\d+),cl=(\d+),fb=(\d+)\)", clean)
    if mqt:
        out["qtsync"] = {
            "ok": int(mqt.group(1)),
            "resync": int(mqt.group(2)),
            "clamp": int(mqt.group(3)),
            "fallback": int(mqt.group(4)),
        }
    mqtsb = re.search(r"\bqtsb=(\d+)\b", clean)
    if mqtsb:
        out["qtsync_sleep_bridges"] = int(mqtsb.group(1))

    mmcal = re.search(r"mcal=\(lv=(\d+),sp=(\d+),rst=(\d+),sc=(-?\d+)/(-?\d+)/(-?\d+)\)", clean)
    if mmcal:
        out["mag_cal"] = {
            "level": int(mmcal.group(1)),
            "spike_rejects": int(mmcal.group(2)),
            "env_resets": int(mmcal.group(3)),
            "scale_q12": [int(mmcal.group(4)), int(mmcal.group(5)), int(mmcal.group(6))],
        }

    mrpc = re.search(
        r"rpc=([A-Za-z0-9_]+)\(dom=(\d+),lr=(\d+),lrc=(-?\d+)/(0x[0-9a-fA-F]+|\d+),ovf=(\d+),"
        r"att=(0x[0-9a-fA-F]+|\d+),reg=(0x[0-9a-fA-F]+|\d+),rev=(\d+),std=(\d+),"
        r"rerr=(\d+)\([^)]*\),pst=(\d+)/(\d+)",
        clean,
    )
    if mrpc:
        out["rpc"] = {
            "state": mrpc.group(1),
            "domain_api": int(mrpc.group(2)),
            "listener_running": int(mrpc.group(3)),
            "exit_trc": int(mrpc.group(4)),
            "exit_dsp": int(mrpc.group(5), 0),
            "overflow_cnt": int(mrpc.group(6)),
            "attach_rc": int(mrpc.group(7), 0),
            "reg_rc": int(mrpc.group(8), 0),
            "rev_total": int(mrpc.group(9)),
            "apps_std_calls": int(mrpc.group(10)),
            "rev_err_cnt": int(mrpc.group(11)),
            "persist_mounted": int(mrpc.group(12)),
            "persist_reg_files": int(mrpc.group(13)),
        }

    return out


def verify_sensor_snapshot(
    raw_text: str,
    profile: str = "any",
    extra_log: str = "",
) -> Dict[str, Any]:
    """Verify one `hw.nx789j_sensor_stats` snapshot (+ optional backboardd/Compass/Measure log)."""
    parsed = parse_sensor_stats(raw_text)
    combined_log = strip_ansi((raw_text or "") + "\n" + (extra_log or ""))
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def add_check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    add_check("stats_parsed", parsed["raw_present"] and parsed["state"] is not None, f"state={parsed['state']}")
    if not parsed["raw_present"] or parsed["state"] is None:
        return {
            "schema": VERIFY_SCHEMA,
            "readonly": True,
            "lun5_touched": False,
            "zero_pii_ok": True,
            "mode": "single-shot",
            "profile": profile,
            "verdict": "FAIL",
            "overall_pass": False,
            "checks_passed": 0,
            "checks_failed": len(checks),
            "checks": checks,
            "failures": failures,
            "warnings": warnings,
            "parsed": parsed,
        }

    dark = parsed["dark"]
    sub = parsed["sub_mask"] or 0
    # Live v58-wave7 (#1158): during dark-screen standby (dark=1, sub=0x0), redwood_sensors
    # legitimately transitions to state=suspended (zero SSC power). Screen-on (dark=0) still
    # strictly requires streaming/ready so unexpected suspend is caught fail-closed.
    state_ok = (parsed["state"] in ("streaming", "ready")) or (
        parsed["state"] == "suspended" and dark == 1 and sub == 0
    )
    add_check("qrtr_svc_400_online", parsed["svc_id"] == 400 and (parsed["svc_node"] or 0) > 0, f"svc={parsed['svc_id']}@{parsed['svc_node']}:{parsed['svc_port']}")
    add_check("driver_state_healthy", state_ok, f"state={parsed['state']} dark={dark} sub={hex(sub)}")
    add_check("registry_found", parsed["reg"] == 1, f"reg={parsed['reg']}")

    missing_suids = [s for s in REQUIRED_SUIDS if not parsed["suids"].get(s, {}).get("discovered")]
    add_check("all_5_suids_discovered", len(missing_suids) == 0, f"missing={missing_suids}" if missing_suids else "5/5 accel/gyro/als/prox/mag")

    add_check("zero_qmi_errors", parsed["qerr"] == 0, f"qerr={parsed['qerr']}({hex(parsed['last_qmi_err'] or 0)}/{hex(parsed['last_sns_err'] or 0)})")
    add_check("zero_bad_packets", parsed["bad"] == 0, f"bad={parsed['bad']}")
    add_check("zero_tx_errors", parsed["tx_err"] == 0, f"tx={parsed['tx_ok']}/{parsed['tx_err']}")
    add_check("orient_test_override_off", (parsed["orient_tst"] or 0) == 0, f"orient={parsed['orient']} tst={parsed['orient_tst']}")

    rpc = parsed["rpc"]
    if rpc:
        # SM8750 sensorspd reliably probes 1 optional missing .so on boot (rerr=1(16:0x24:0x14) across ~1746 rev calls);
        # verified on live v58-wave6 (#1094): allow rev_err_cnt <= 2 when rpc=running, ovf=0, pst=1.
        rpc_ok = (
            rpc.get("state") == "running"
            and rpc.get("overflow_cnt", 1) == 0
            and rpc.get("rev_err_cnt", 99) <= 2
            and rpc.get("persist_mounted", 0) == 1
        )
        add_check(
            "fastrpc_sensorspd_healthy",
            rpc_ok,
            f"rpc={rpc.get('state')} ovf={rpc.get('overflow_cnt')} rerr={rpc.get('rev_err_cnt')} pst={rpc.get('persist_mounted')}/{rpc.get('persist_reg_files')}",
        )
    else:
        add_check("fastrpc_sensorspd_healthy", False, "rpc section missing from hw.nx789j_sensor_stats")

    # Dark-screen power invariant: dark=1 MUST unsubscribe all SSC sensors (sub=0x0) and hold 0 on-demand refs
    dark = parsed["dark"]
    sub = parsed["sub_mask"] or 0
    if dark == 1:
        a_refs = parsed["imu_refs"]["accel_refs"]
        g_refs = parsed["gyro_refs"]
        m_refs = parsed["imu_refs"]["mag_refs"]
        p_refs = parsed["prox_refs"]
        add_check(
            "dark_screen_zero_sub",
            sub == 0 and a_refs == 0 and g_refs == 0 and m_refs == 0 and p_refs == 0,
            f"dark=1 sub={hex(sub)} refs=(a={a_refs},g={g_refs},m={m_refs},p={p_refs}) (must be sub=0x0 & refs=0 for 5000ms standby)",
        )
    else:
        add_check("bright_screen_accel_subscribed", (sub & 0x1) != 0, f"dark=0 sub={hex(sub)}")

    # Wave 10 QTimer (19.2 MHz) -> mach_absolute_time() VIO clock-sync health when reported
    if parsed["qtsync"] is not None:
        qt = parsed["qtsync"]
        imu_samples = sum(parsed["suids"].get(k, {}).get("samples", 0) for k in ("accel", "gyro", "mag"))
        if dark == 0 and imu_samples > 0:
            qt_ok = (qt["ok"] == 1 and qt["fallback"] == 0 and qt["resync"] <= 10)
        else:
            qt_ok = (qt["fallback"] == 0 and qt["resync"] <= 10)
        add_check(
            "qtimer_vio_sync_healthy",
            qt_ok,
            f"qt=(ok={qt['ok']},rs={qt['resync']},cl={qt['clamp']},fb={qt['fallback']}) dark={dark}",
        )

    # Magnetometer envelope guard when mag_ut is present:
    # Matches inject_location26.c RW_COMPASS_RAW_MAX_UT=350 uT; tolerates NX789J's ~169 uT
    # device-local Z hard-iron offset across ALL postures (flat OR upright) while rejecting
    # stuck-zero (<5 uT), total saturation (>350 uT), or X/Y axis saturation (|B_xy| > 180 uT).
    if parsed["mag_ut"] is not None:
        bn = parsed["mag_norm_ut"] or 0.0
        bxy = parsed["mag_xy_ut"] if parsed["mag_xy_ut"] is not None else 0.0
        mag_ok = (5.0 <= bn <= 350.0) and (bxy <= 180.0)
        add_check("mag_field_envelope", mag_ok, f"|B|={bn} uT, |B_xy|={bxy} uT (NX789J Z-offset posture-invariant)")

    # Wave 15 online magnetometer hard/soft-iron calibrator stability guard (when reported)
    if parsed["mag_cal"] is not None:
        mc = parsed["mag_cal"]
        scales = mc["scale_q12"]
        mcal_ok = (
            0 <= mc["level"] <= 3
            and all(2662 <= s <= 6349 for s in scales)
            and mc["env_resets"] <= 50
        )
        add_check(
            "mag_cal_stability",
            mcal_ok,
            f"lv={mc['level']} sp={mc['spike_rejects']} rst={mc['env_resets']} sc={scales}",
        )

    # Profile-specific assertions
    prof = profile.lower()
    if prof in ("compass", "compass-active"):
        mag_c = parsed["suids"].get("mag", {}).get("samples", 0)
        m_refs = parsed["imu_refs"]["mag_refs"]
        add_check("compass_mag_active", mag_c > 0 and parsed["mag_ut"] is not None and ((sub & 0x10) != 0 or m_refs > 0), f"mag_c={mag_c} sub={hex(sub)} m_refs={m_refs}")
    elif prof in ("measure", "measure-arkit-active", "arkit"):
        a_hz = parsed["imu_refs"]["accel_hz"]
        a_refs = parsed["imu_refs"]["accel_refs"]
        g_refs = parsed["gyro_refs"]
        g_c = parsed["suids"].get("gyro", {}).get("samples", 0)
        a_c = parsed["suids"].get("accel", {}).get("samples", 0)
        add_check("arkit_6dof_imu_active", a_refs > 0 and a_hz >= 100 and g_refs > 0 and g_c > 0 and a_c > 0, f"accel={a_refs}@{a_hz}Hz(c={a_c}) gyro_refs={g_refs}(c={g_c})")
    elif prof in ("dark", "dark-standby"):
        add_check("dark_profile_expected", dark == 1 and sub == 0, f"dark={dark} sub={hex(sub)}")

    # Optional userland/oslog error checks (including live Measure #1093 OSLog signatures)
    bad_log_pats = (
        ("arkit_empty_formats", r"supportedVideoFormats is empty|Code=200.*ARWorldTracking"),
        ("arkit_overcost_or_sensor_fail", r"AVFoundationErrorDomain\s+Code=-11872|com\.apple\.arkit\.error\s+Code=102"),
        ("hid_service_missing", r"CLIoHidInterface.*(?:no service matched.*(?:65280.*9|65292.*4|65292.*5)|Service for device with usage pair.*(?:65280.*9|65292.*4|65292.*5).*is not ready)"),
        ("hid_property_giveup", r"CLIoHidInterface.*Could not set all properties after too many retries"),
        ("prox_placement_crash", r"ignoring discrete prox service[^\n]*not top placement|NSNull\s+applyUIMode:"),
        ("smmu_or_panic", r"SMMU fault|panic\(cpu"),
        ("forbidden_hw_touch", r"\b0x1ee\b|\bs7i\b|/dev/sdf"),
    )
    for cname, pat in bad_log_pats:
        hit = re.search(pat, combined_log, re.I)
        if hit:
            add_check(cname, False, f"Matched error in log: {hit.group(0)!r}")

    # Positive userland HID bridge markers if present in combined log (4/4 built-in services)
    hid_markers = [t for t in REQUIRED_VHID_SERVICES if t in combined_log]
    if hid_markers and len(hid_markers) < len(REQUIRED_VHID_SERVICES):
        add_check("vhid_4_services_complete", False, f"Partial virtual HID registration: {hid_markers} (need 4/4 incl. Redwood fusion)")

    c_pass = sum(1 for c in checks if c["ok"])
    c_fail = len(checks) - c_pass
    verdict = "PASS" if c_fail == 0 else "FAIL"
    return {
        "schema": VERIFY_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "single-shot",
        "profile": profile,
        "verdict": verdict,
        "overall_pass": c_fail == 0,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "checks": checks,
        "failures": failures,
        "warnings": warnings,
        "parsed": parsed,
    }


def parse_haptic_stats(raw_text: str) -> Dict[str, Any]:
    """Parse strictly read-only `hw.nx789j_haptic_stats` emitted by redwood_haptic.c."""
    clean = strip_ansi(raw_text or "").replace("\x00", "").strip()
    line = ""
    for ln in clean.splitlines():
        s = ln.strip()
        if "chip=" in s and "dropped=" in s and "thresh=" in s:
            line = re.sub(r"^(?:status=\d+:\s*|hw\.nx789j_haptic_stats\s*[:=]\s*)", "", s)
            break

    out: Dict[str, Any] = {
        "raw_present": bool(line),
        "mode": None,
        "sm8750": None,
        "found": None,
        "chip": None,
        "nwav": None,
        "ready": None,
        "ahs": None,
        "broken": None,
        "taps": None,
        "loops": None,
        "capped": None,
        "dropped": None,
        "thresh": None,
        "frames": None,
        "last_peak": None,
        "last_gain": None,
        "linear": None,
        "last_str": None,
        "last_hz": None,
        "last_wav": None,
        "periods": None,
        "off_res": None,
        "pdrop": None,
        "tail": None,
        "icache_hits": None,
        "icache_misses": None,
    }
    if not line:
        return out

    for key in (
        "mode", "sm8750", "found", "chip", "nwav", "ready", "ahs", "broken",
        "taps", "loops", "capped", "dropped", "thresh", "frames", "last_peak",
        "last_gain", "linear", "last_str", "last_hz", "last_wav",
        "periods", "off_res", "pdrop", "tail",
    ):
        m = re.search(rf"\b{key}=(0x[0-9a-fA-F]+|\d+)\b", line)
        if m:
            out[key] = int(m.group(1), 0)
    mic = re.search(r"\bicache=(\d+)/(\d+)\b", line)
    if mic:
        out["icache_hits"] = int(mic.group(1))
        out["icache_misses"] = int(mic.group(2))
    return out


def verify_haptic_snapshot(raw_text: str, label: str = "haptic-stats") -> Dict[str, Any]:
    """Read-only Wave 13/14 AW86927 `hw.nx789j_haptic_stats` regression gate (zero writes)."""
    parsed = parse_haptic_stats(raw_text)
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def add_check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    add_check(
        "haptic_stats_parsed",
        parsed["raw_present"] and parsed["chip"] is not None and parsed["dropped"] is not None,
        f"chip={hex(parsed['chip']) if parsed['chip'] is not None else None} ready={parsed['ready']}",
    )
    if not parsed["raw_present"] or parsed["chip"] is None:
        return {
            "schema": HAPTIC_SCHEMA,
            "readonly": True,
            "lun5_touched": False,
            "zero_pii_ok": True,
            "mode": label,
            "verdict": "FAIL",
            "overall_pass": False,
            "checks_passed": 0,
            "checks_failed": len(checks),
            "checks": checks,
            "failures": failures,
            "warnings": warnings,
            "parsed": parsed,
        }

    add_check(
        "haptic_chip_aw86927",
        parsed["sm8750"] == 1 and parsed["found"] == 1 and parsed["chip"] == 0x9270 and (parsed["nwav"] or 0) >= 1,
        f"sm8750={parsed['sm8750']} found={parsed['found']} chip={hex(parsed['chip'])} nwav={parsed['nwav']}",
    )
    add_check(
        "haptic_ready_and_ahs_published",
        parsed["ready"] == 1 and parsed["ahs"] == 1 and parsed["broken"] == 0,
        f"ready={parsed['ready']} ahs={parsed['ahs']} broken={parsed['broken']}",
    )
    add_check(
        "haptic_linear_and_thresh_640",
        parsed["linear"] == 1 and parsed["thresh"] == 640,
        f"linear={parsed['linear']} thresh={parsed['thresh']}",
    )
    add_check(
        "haptic_zero_dropped_and_pdrop",
        parsed["dropped"] == 0 and (parsed["pdrop"] or 0) == 0,
        f"dropped={parsed['dropped']} pdrop={parsed['pdrop']} tail={parsed['tail']}",
    )
    add_check(
        "haptic_zero_capped",
        (parsed["capped"] or 0) == 0,
        f"capped={parsed['capped']} taps={parsed['taps']} loops={parsed['loops']}",
    )
    lg = parsed["last_gain"] if parsed["last_gain"] is not None else 0
    add_check(
        "haptic_gain_in_safe_envelope",
        0 <= lg <= 0x80,
        f"last_gain={hex(lg)} (cap 0x80)",
    )

    c_pass = sum(1 for c in checks if c["ok"])
    c_fail = len(checks) - c_pass
    return {
        "schema": HAPTIC_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": label,
        "verdict": "PASS" if c_fail == 0 else "FAIL",
        "overall_pass": c_fail == 0,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "checks": checks,
        "failures": failures,
        "warnings": warnings,
        "parsed": parsed,
    }


def parse_series_stream(text: str) -> List[Dict[str, Any]]:
    """Parse JSON array, NDJSON, or `--- SAMPLE ---` / per-line `hw.nx789j_sensor_stats` stream."""
    clean = strip_ansi(text).strip()
    if not clean:
        return []
    # 1. JSON array
    if clean.startswith("["):
        arr = json.loads(clean)
        if isinstance(arr, list):
            out = []
            for idx, item in enumerate(arr):
                if isinstance(item, str):
                    out.append({"index": idx, "raw": item})
                elif isinstance(item, dict):
                    out.append({"index": idx, "raw": str(item.get("stats") or item.get("raw") or ""), "profile": str(item.get("profile") or "any"), "ts_ms": item.get("ts_ms")})
            return out
    # 2. NDJSON
    lines = [ln.strip() for ln in clean.splitlines() if ln.strip()]
    if lines and all(ln.startswith("{") and ln.endswith("}") for ln in lines):
        out = []
        for idx, ln in enumerate(lines):
            item = json.loads(ln)
            out.append({"index": idx, "raw": str(item.get("stats") or item.get("raw") or ""), "profile": str(item.get("profile") or "any"), "ts_ms": item.get("ts_ms")})
        return out
    # 3. `--- SAMPLE ---` or bare lines containing `state=` and `suids=[`
    if re.search(r"^[-=]{3,}\s*SAMPLE", clean, re.M):
        chunks = re.split(r"^[-=]{3,}\s*SAMPLE[^\n]*$", clean, flags=re.M)
        return [{"index": i, "raw": c.strip(), "profile": "any"} for i, c in enumerate(chunks) if c.strip()]
    return [{"index": i, "raw": ln, "profile": "any"} for i, ln in enumerate(lines) if "state=" in ln and "suids=[" in ln]


def verify_sensor_series(
    samples: Sequence[Dict[str, Any]],
    scenario_name: str = "series",
    require_dark_closure: bool = False,
) -> Dict[str, Any]:
    """Validate cross-frame counter monotonicity, zero error growth & ref-release closure."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []
    frames: List[Dict[str, Any]] = []

    def add_check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    add_check("series_min_samples", len(samples) >= 2, f"sample_count={len(samples)} (need >= 2)")
    if len(samples) < 2:
        return {
            "schema": SERIES_SCHEMA,
            "readonly": True,
            "lun5_touched": False,
            "zero_pii_ok": True,
            "mode": scenario_name,
            "sample_count": len(samples),
            "verdict": "FAIL",
            "overall_pass": False,
            "checks_passed": 0,
            "checks_failed": len(checks),
            "checks": checks,
            "failures": failures,
            "warnings": warnings,
            "frames": frames,
        }

    all_frames_ok = True
    bad_frames: List[int] = []
    for idx, s in enumerate(samples):
        res = verify_sensor_snapshot(str(s.get("raw") or ""), profile=str(s.get("profile") or "any"))
        frames.append({
            "index": idx,
            "verdict": res["verdict"],
            "dark": res["parsed"]["dark"],
            "sub_mask": res["parsed"]["sub_mask"],
            "ind": res["parsed"]["ind"],
            "accel_c": res["parsed"]["suids"].get("accel", {}).get("samples", 0),
            "gyro_c": res["parsed"]["suids"].get("gyro", {}).get("samples", 0),
            "mag_c": res["parsed"]["suids"].get("mag", {}).get("samples", 0),
            "accel_refs": res["parsed"]["imu_refs"]["accel_refs"],
            "accel_hz": res["parsed"]["imu_refs"]["accel_hz"] or (res["parsed"]["accel_hz"] or 0),
            "gyro_refs": res["parsed"]["gyro_refs"],
            "mag_refs": res["parsed"]["imu_refs"]["mag_refs"],
            "prox_refs": res["parsed"]["prox_refs"],
            "qerr": res["parsed"]["qerr"],
            "bad": res["parsed"]["bad"],
            "tx_err": res["parsed"]["tx_err"],
            "rpc_ovf": res["parsed"]["rpc"].get("overflow_cnt", 0),
            "rpc_rerr": res["parsed"]["rpc"].get("rev_err_cnt", 0),
            "qt_fb": (res["parsed"]["qtsync"] or {}).get("fallback", 0),
        })
        if not res["overall_pass"]:
            all_frames_ok = False
            bad_frames.append(idx)

    add_check("series_all_frames_pass", all_frames_ok, f"failed_frames={bad_frames}" if bad_frames else f"{len(frames)}/{len(frames)} PASS")

    # Monotonic counter checks & zero error growth
    mono_errs: List[str] = []
    err_growth: List[str] = []
    stall_errs: List[str] = []
    for i in range(1, len(frames)):
        prev, cur = frames[i - 1], frames[i]
        for k in ("ind", "accel_c", "gyro_c", "mag_c"):
            pv, cv = prev.get(k) or 0, cur.get(k) or 0
            if cv < pv:
                mono_errs.append(f"f{i}.{k}:{pv}->{cv}")
        for ek in ("qerr", "bad", "tx_err", "rpc_ovf", "rpc_rerr", "qt_fb"):
            pv, cv = prev.get(ek) or 0, cur.get(ek) or 0
            if cv > pv:
                err_growth.append(f"f{i}.{ek}:{pv}->{cv}")
        # If gyro remained actively subscribed across two consecutive bright frames, gyro_c must advance
        if prev["dark"] == 0 and cur["dark"] == 0 and prev["gyro_refs"] > 0 and cur["gyro_refs"] > 0:
            if cur["gyro_c"] <= prev["gyro_c"]:
                stall_errs.append(f"f{i}.gyro_stalled(c={cur['gyro_c']})")
        # If mag remained actively subscribed across two consecutive bright frames, mag_c must advance
        if prev["dark"] == 0 and cur["dark"] == 0 and prev["mag_refs"] > 0 and cur["mag_refs"] > 0:
            if cur["mag_c"] <= prev["mag_c"]:
                stall_errs.append(f"f{i}.mag_stalled(c={cur['mag_c']})")

    add_check("series_monotonic_counters", len(mono_errs) == 0, "; ".join(mono_errs) if mono_errs else "ind/accel/gyro/mag strictly non-decreasing")
    add_check("series_zero_error_growth", len(err_growth) == 0, "; ".join(err_growth) if err_growth else "delta(qerr/bad/tx_err/ovf/rerr)==0")
    add_check("series_active_imu_streaming", len(stall_errs) == 0, "; ".join(stall_errs) if stall_errs else "active gyro/mag counters advance cleanly")

    # Closure check: if sequence ends in dark standby or require_dark_closure, verify zero refs & sub==0x0
    last = frames[-1]
    if require_dark_closure or last["dark"] == 1:
        clean_close = (
            last["dark"] == 1
            and (last["sub_mask"] or 0) == 0
            and last["accel_refs"] == 0
            and last["gyro_refs"] == 0
            and last["mag_refs"] == 0
            and last["prox_refs"] == 0
        )
        add_check(
            "series_dark_ref_release_closure",
            clean_close,
            f"final dark={last['dark']} sub={hex(last['sub_mask'] or 0)} refs=(a={last['accel_refs']},g={last['gyro_refs']},m={last['mag_refs']},p={last['prox_refs']})",
        )

    c_pass = sum(1 for c in checks if c["ok"])
    c_fail = len(checks) - c_pass
    return {
        "schema": SERIES_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": scenario_name,
        "sample_count": len(frames),
        "verdict": "PASS" if c_fail == 0 else "FAIL",
        "overall_pass": c_fail == 0,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "checks": checks,
        "failures": failures,
        "warnings": warnings,
        "frames": frames,
        "deltas": {
            "ind": (frames[-1]["ind"] or 0) - (frames[0]["ind"] or 0),
            "accel": frames[-1]["accel_c"] - frames[0]["accel_c"],
            "gyro": frames[-1]["gyro_c"] - frames[0]["gyro_c"],
            "mag": frames[-1]["mag_c"] - frames[0]["mag_c"],
        },
    }


def verify_serial_log(log_text: str, label: str = "serial-log") -> Dict[str, Any]:
    """Read-only COM6 boot & runtime serial log audit for sensors, HID bridge, Compass & ARKit."""
    clean = strip_ansi(log_text or "")
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def add_check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    add_check("serial_log_nonempty", len(clean.strip()) > 0, f"bytes={len(clean)}")
    # Kernel SSC sensors bring-up milestones (exact redwood_sensors.c COM6 format)
    has_stage1 = bool(re.search(r"sensors:.*(?:Stage 1|Stage 2|FastRPC sensorspd active|SUID|discovered|streaming)", clean, re.I))
    add_check("kernel_sensors_bringup", has_stage1, "sensors Stage 1/2 milestone present" if has_stage1 else "missing kernel sensors bring-up log")

    found_matches = [int(x) for x in re.findall(r"sensors:.*Stage 1 RO discovery done[^\n]*found=(\d+)/5", clean)]
    max_found = max(found_matches) if found_matches else 0
    suid_types = {
        stype
        for stype, hi, lo in re.findall(
            r"sensors:\s+(accel|gyro|ambient_light|proximity|mag)\s+suid=([0-9a-fA-F]{16}):([0-9a-fA-F]{16})\s+\(n=[1-9]\d*\)",
            clean,
        )
        if hi != "0" * 16 or lo != "0" * 16
    }
    if found_matches or suid_types:
        eff_found = max(max_found, len(suid_types))
        add_check(
            "kernel_stage1_5_of_5_suids",
            eff_found == 5,
            f"effective={eff_found}/5 (stage1_max={max_found}/5, suid_dump={len(suid_types)}/5, stages={len(found_matches)})",
        )

    # 4-service built-in virtual HID bridge registration in backboardd (+ optional Wave 11 prox=0x... handle):
    # Accept either named product lines (all 4/4) or real COM6 backboardd pointer tuple
    # `[redwood26-sensors] ready dev=N vhid=0x.../0x.../0x.../0x... [prox=0x...]` (all non-null).
    present_vhid = [svc for svc in REQUIRED_VHID_SERVICES if svc in clean]
    m_vhid_ptrs = re.search(
        r"\[redwood26-sensors\]\s+ready\b[^\n]*\bvhid=(0x[0-9a-fA-F]+(?:/0x[0-9a-fA-F]+)*)",
        clean,
    )
    m_prox_ptr = re.search(
        r"\[redwood26-sensors\]\s+ready\b[^\n]*\bprox=(0x[0-9a-fA-F]+)",
        clean,
    )
    if present_vhid:
        missing_vhid = [svc for svc in REQUIRED_VHID_SERVICES if svc not in clean]
        add_check("backboardd_4_vhid_services", len(missing_vhid) == 0, f"missing={missing_vhid}" if missing_vhid else "4/4 motion+gyro+compass+fusion registered")
    elif m_vhid_ptrs:
        ptrs = m_vhid_ptrs.group(1).split("/")
        nonzero_ptrs = [p for p in ptrs if int(p, 16) != 0]
        ok_ptrs = len(ptrs) == 4 and len(nonzero_ptrs) == 4
        add_check(
            "backboardd_4_vhid_services",
            ok_ptrs,
            f"4/4 non-null vhid handles ({m_vhid_ptrs.group(1)})" if ok_ptrs else f"incomplete/null vhid handles ({m_vhid_ptrs.group(1)})",
        )
    else:
        add_check("backboardd_4_vhid_services", True, "kernel-only COM6 log (userland backboardd markers not expected)")

    if m_prox_ptr:
        prox_ok = int(m_prox_ptr.group(1), 16) != 0
        add_check(
            "backboardd_prox_vhid_nonnull",
            prox_ok,
            f"prox={m_prox_ptr.group(1)} (Placement=1 top discrete prox)" if prox_ok else f"prox={m_prox_ptr.group(1)} (NULL proximity vhid handle)",
        )

    # Wave 12 Stage 1 accel attribute completeness audit (name!="?", vendor!="?", rates>0)
    accel_dumps = re.findall(
        r'sensors:\s+accel\s+suid=[0-9a-fA-F]{16}:[0-9a-fA-F]{16}\s+\(n=\d+\)\s+'
        r'name="([^"]*)"\s+vendor="([^"]*)"\s+st=(\d+)\s+rates=(\d+)',
        clean,
    )
    accel_attrs_complete: Optional[bool] = None
    if accel_dumps:
        aname, avendor, ast, arates = accel_dumps[-1]
        accel_attrs_complete = bool(aname and aname != "?" and avendor and avendor != "?" and int(arates) > 0)
        is_wave12_plus = (m_prox_ptr is not None) or (max_found == 5)
        detail = f'name="{aname}" vendor="{avendor}" st={ast} rates={arates}'
        if is_wave12_plus:
            add_check("kernel_accel_attrs_complete", accel_attrs_complete, detail)
        elif not accel_attrs_complete:
            warnings.append(f"legacy_accel_attrs_incomplete: {detail}")

    # Forbidden boot / runtime errors
    forbidden_pats = (
        ("zero_fastrpc_init_failure", r"FastRPC listener init2 failed|FastRPC INIT_ATTACH\(SENSORS_PD\) failed|FastRPC default_listener register failed"),
        ("zero_qrtr_svc400_timeout", r"QRTR service 400 not observed"),
        ("zero_smmu_fault", r"SMMU fault|FastRPC SMMU map failed|sgfsr=0x[1-9a-fA-F]"),
        ("zero_kernel_panic", r"panic\(cpu|Debugger message: panic"),
        ("zero_arkit_empty_formats", r"supportedVideoFormats is empty|ARWorldTrackingConfiguration.*Code=200|AVFoundationErrorDomain\s+Code=-11872|com\.apple\.arkit\.error\s+Code=102"),
        ("zero_hid_65292_5_not_ready", r"Service for device with usage pair \{65292,\s*5\} is not ready"),
        ("zero_prox_placement_crash", r"ignoring discrete prox service[^\n]*not top placement|NSNull\s+applyUIMode:"),
    )
    for cname, pat in forbidden_pats:
        m = re.search(pat, clean, re.I)
        add_check(cname, m is None, f"Matched: {m.group(0)!r}" if m else "clean")

    # Line-scoped, per-phrase scrubbed forbidden-HW audit:
    # Allows legitimate kernel safety declarations (e.g. `ZERO LUN5 writes`, `0x1ee hard-skipped`,
    # `s7i/shared_rails untouched`, and the legitimate PM8550 flash LED `torch:` driver line)
    # without allowing a benign phrase to mask a real forbidden touch on the same line.
    hw_bad_match: Optional[str] = None
    _hw_touch_re = re.compile(
        r"\b0x1ee\b|\bs7i\b|/dev/(?:block/)?sdf\b|\bLUN\s*5\s+writes?\b|\bLUN\s*5\b[^\n]*\b(?:mutat|corrupt|written|dirty)\b",
        re.I,
    )
    _hw_safe_phrases = (
        re.compile(r"\b(?:zero|no|0)\s+LUN\s*5\s+writes?\b", re.I),
        re.compile(r"\bLUN\s*5\s+write\s+denied\b", re.I),
        re.compile(r"\b0x1ee\s+hard-?skipped\b", re.I),
        re.compile(r"\bs7i(?:/[\w.-]+)?\s+untouched\b", re.I),
        re.compile(r"\bwlan_pdc[^\s,;)]*s7i\.v\w*", re.I),
    )
    _torch_line_re = re.compile(r"^\s*(?:\[[^\]]+\]\s*)?torch:\s", re.I)
    for ln in clean.splitlines():
        s = ln
        if _torch_line_re.match(s):
            s = re.sub(r"\b0x1ee\b", "", s, flags=re.I)
        for safe_re in _hw_safe_phrases:
            s = safe_re.sub("", s)
        m_hw = _hw_touch_re.search(s)
        if m_hw:
            hw_bad_match = m_hw.group(0)
            break
    add_check("zero_forbidden_hw_touch", hw_bad_match is None, f"Matched: {hw_bad_match!r}" if hw_bad_match else "clean")

    # Audit any embedded `hw.nx789j_sensor_stats` lines inside the serial log
    embedded_stats = [ln for ln in clean.splitlines() if "state=" in ln and "suids=[" in ln]
    if embedded_stats:
        emb_ok = True
        emb_bad: List[str] = []
        for idx, ln in enumerate(embedded_stats):
            r = verify_sensor_snapshot(ln)
            if not r["overall_pass"]:
                emb_ok = False
                emb_bad.append(f"line#{idx}({'; '.join(r['failures'][:2])})")
        add_check("embedded_sensor_stats_healthy", emb_ok, "; ".join(emb_bad) if emb_bad else f"{len(embedded_stats)} embedded snapshot(s) PASS")

    # Audit any embedded Wave 13/14 `hw.nx789j_haptic_stats` lines inside the serial log
    embedded_haptic = [ln for ln in clean.splitlines() if "chip=" in ln and "dropped=" in ln and "thresh=" in ln]
    if embedded_haptic:
        hap_ok = True
        hap_bad: List[str] = []
        for idx, ln in enumerate(embedded_haptic):
            hr = verify_haptic_snapshot(ln, label=f"embedded-haptic#{idx}")
            if not hr["overall_pass"]:
                hap_ok = False
                hap_bad.append(f"line#{idx}({'; '.join(hr['failures'][:2])})")
        add_check("embedded_haptic_stats_healthy", hap_ok, "; ".join(hap_bad) if hap_bad else f"{len(embedded_haptic)} embedded haptic snapshot(s) PASS")

    c_pass = sum(1 for c in checks if c["ok"])
    c_fail = len(checks) - c_pass
    return {
        "schema": SERIAL_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": label,
        "verdict": "PASS" if c_fail == 0 else "FAIL",
        "overall_pass": c_fail == 0,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "checks": checks,
        "failures": failures,
        "warnings": warnings,
        "embedded_stats_count": len(embedded_stats),
        "accel_attrs_complete": accel_attrs_complete,
        "compass_bridge_armed": ("CoreMotion fallback armed" in clean or "CoreLocation heading bridge armed" in clean),
    }


# ---- Deterministic Offline Fixtures (Single-Shot, Time-Series, Serial Log + Tamper Guards) ----

def _mk_stats(
    *,
    state: str = "streaming",
    svc: str = "400@5:21",
    en: str = "0x3",
    sub: str = "0x3",
    hz: int = 20,
    dark: int = 0,
    reg: int = 1,
    tx_ok: int = 24,
    tx_err: int = 0,
    resp: int = 24,
    ind: int = 4000,
    bad: int = 0,
    qerr: int = 0,
    accel_c: int = 2000,
    gyro_c: int = 0,
    als_c: int = 20,
    prox_c: int = 0,
    mag_c: int = 0,
    mag_missing: bool = False,
    accel_mg: str = "(12,-998,45,a=3)",
    orient: str = "portrait(1,chg=1,tst=0)",
    mag_ut: Optional[str] = "(-20.5,32.9,168.7,a=3)",
    mcal: Optional[str] = None,
    gyro_mrad: Optional[str] = None,
    imu_refs: Optional[str] = None,
    prox_refs: Optional[str] = None,
    qt: Optional[str] = None,
    qtsb: Optional[int] = None,
    rpc_ovf: int = 0,
    rpc_rerr: int = 0,
    rpc_pst: str = "1/155",
) -> str:
    mag_tok = "mag:none" if mag_missing else f"mag:77c40123456789ab:0123456789abcdef(n=1,st=0,c={mag_c})"
    parts = [
        f"state={state} svc={svc} en={en} sub={sub} hz={hz} dark={dark} reg={reg}",
        f"tx={tx_ok}/{tx_err} resp={resp} ind={ind} bad={bad} qerr={qerr}(0x0/0x0)",
        f"suids=[accel:e2170123456789ab:1111222233334444(n=1,st=0,c={accel_c})"
        f" gyro:b5120123456789ab:5555666677778888(n=1,st=0,c={gyro_c})"
        f" als:30f10123456789ab:9999aaaabbbbcccc(n=1,st=1,c={als_c})"
        f" prox:99a00123456789ab:ddddeeeeffff0001(n=1,st=1,c={prox_c})"
        f" {mag_tok}]",
        f"accel_mg={accel_mg} raw_mps2=(117,-9790,441)",
        f"orient={orient}",
        "lux=142.30(a=3,bl=0/0/0,hold=0,xt=0)",
        "prox=na",
    ]
    if mag_ut is not None:
        parts.append(f"mag_ut={mag_ut}")
    if mcal is not None:
        parts.append(f"mcal={mcal}")
    if gyro_mrad is not None:
        parts.append(f"gyro_mrad={gyro_mrad}")
    if imu_refs is not None:
        parts.append(f"imu_refs={imu_refs}")
    if prox_refs is not None:
        parts.append(f"prox_refs={prox_refs}")
    if qt is not None:
        parts.append(f"qt={qt}")
    if qtsb is not None:
        parts.append(f"qtsb={qtsb}")
    parts.append(
        f"rpc=running(dom=1,lr=1,lrc=0/0x0,ovf={rpc_ovf},att=0x0,reg=0x0,rev=412,std=390,"
        f"rerr={rpc_rerr}(0:0x0:0x0),pst={rpc_pst},uc=1,j=5,op=160/0,st=160/0,rd=400,wr=0,dr=2,"
        f"um=-,lp=/persist/sensors/registry/registry/bmi26x_0_platform.accel.fac_cal.bias,lm=-)"
    )
    return " ".join(parts)


def get_single_fixtures() -> Dict[str, Tuple[str, str, str, bool]]:
    """Return name -> (stats_line, extra_log, profile, expect_pass)."""
    all4 = "Redwood motion Redwood gyro Redwood compass Redwood fusion"
    return {
        "boot-idle": (_mk_stats(ind=1200, accel_c=600, mag_ut=None), all4, "any", True),
        "compass-active": (
            _mk_stats(sub="0x13", ind=3500, accel_c=1800, mag_c=420, mag_ut="(-20.5,32.9,168.7,a=3)", imu_refs="(a=0@20,m=1@50)"),
            all4 + " CoreMotion fallback armed",
            "compass",
            True,
        ),
        "live-v58-wave6-compass": (
            _mk_stats(
                sub="0x13", ind=7272, accel_c=6243, gyro_c=144, mag_c=885,
                accel_mg="(12,45,998,a=3)", mag_ut="(20.7,39.1,207.9,a=3)",
                gyro_mrad="(-2,-1,-1,a=3,refs=1,seq=144)", imu_refs="(a=0@20,m=1@50)",
                rpc_rerr=1, rpc_pst="1/321",
            ),
            all4,
            "compass",
            True,
        ),
        "measure-arkit-active": (
            _mk_stats(sub="0x3", ind=9200, accel_c=4200, gyro_c=4180, gyro_mrad="(12,-8,4,a=3,refs=1,seq=4180)", imu_refs="(a=1@100,m=0@0)"),
            all4,
            "measure",
            True,
        ),
        "live-v58-wave8-measure": (
            _mk_stats(
                sub="0x3", ind=5200, accel_c=3100, gyro_c=1557, mag_c=885, mag_ut=None,
                accel_mg="(12,-998,45,a=3)", gyro_mrad="(11,-6,3,a=3,refs=1,seq=1557)",
                imu_refs="(a=1@100,m=0@0)", rpc_rerr=1, rpc_pst="1/321",
            ),
            all4,
            "measure",
            True,
        ),
        "dark-standby": (
            _mk_stats(state="suspended", sub="0x0", dark=1, ind=9200, accel_c=4200, gyro_c=4180, mag_ut=None),
            "",
            "dark",
            True,
        ),
        "live-v58-wave7-dark-standby": (
            _mk_stats(
                state="suspended", sub="0x0", dark=1, ind=7272, accel_c=6243, gyro_c=144, mag_c=885,
                mag_ut=None, rpc_rerr=1, rpc_pst="1/321",
            ),
            "",
            "dark",
            True,
        ),
        "live-v58-wave13-dark": (
            _mk_stats(
                state="suspended", svc="400@5:18", sub="0x0", dark=1, ind=4415,
                accel_c=3626, gyro_c=0, als_c=331, mag_c=0,
                accel_mg="(28,54,992,a=3)", mag_ut=None, rpc_rerr=1, rpc_pst="1/321",
            ),
            "",
            "dark",
            True,
        ),
        "live-v58-wave17b-arkit-qt": (
            _mk_stats(
                sub="0x3", svc="400@5:18", ind=14200, accel_c=6400, gyro_c=6380, mag_c=0, mag_ut=None,
                accel_mg="(12,-998,45,a=3)", gyro_mrad="(11,-6,3,a=3,refs=1,seq=6380)",
                imu_refs="(a=1@200,m=0@0)", qt="(ok=1,rs=0,cl=0,fb=0)", rpc_rerr=0, rpc_pst="1/321",
            ),
            all4,
            "measure",
            True,
        ),
        "live-v58-wave17b-dark-standby": (
            _mk_stats(
                state="suspended", svc="400@5:18", sub="0x0", dark=1, ind=14200,
                accel_c=6400, gyro_c=6380, als_c=420, mag_c=0, mag_ut=None,
                qt="(ok=0,rs=0,cl=0,fb=0)", rpc_rerr=0, rpc_pst="1/321",
            ),
            "",
            "dark",
            True,
        ),
        "live-v58-wave19-bright-idle-0gyro": (
            _mk_stats(
                sub="0x3", svc="400@5:18", ind=8000, accel_c=4000, gyro_c=0, als_c=200, mag_c=0,
                mag_ut=None, qt="(ok=1,rs=0,cl=0,fb=0)", rpc_rerr=0, rpc_pst="1/321",
            ),
            all4,
            "any",
            True,
        ),
        "live-v58-wave19-compass-mcal-qtsb": (
            _mk_stats(
                sub="0x13", svc="400@5:18", ind=12400, accel_c=6000, gyro_c=0, als_c=240, mag_c=960,
                mag_ut="(-20.5,32.9,168.7,a=3)", mcal="(lv=3,sp=3,rst=0,sc=3680/4510/4096)",
                imu_refs="(a=0@20,m=1@50)", qt="(ok=1,rs=0,cl=0,fb=0)", qtsb=2,
                rpc_rerr=0, rpc_pst="1/321",
            ),
            all4 + " CoreMotion fallback armed",
            "compass",
            True,
        ),
        "fault-bright-suspended": (_mk_stats(state="suspended", dark=0, sub="0x3"), "", "any", False),
        "fault-mag-cal-scale-corrupt": (
            _mk_stats(
                sub="0x13", mag_c=200, mag_ut="(-20.5,32.9,168.7,a=3)",
                mcal="(lv=3,sp=0,rst=0,sc=9999/4096/4096)", imu_refs="(a=0@20,m=1@50)",
            ),
            all4,
            "compass",
            False,
        ),
        "fault-qtimer-fallback-active": (
            _mk_stats(sub="0x3", ind=4000, accel_c=2000, gyro_c=1200, qt="(ok=0,rs=0,cl=0,fb=12)"),
            "",
            "any",
            False,
        ),
        "fault-dark-prox-ref-leak": (
            _mk_stats(state="suspended", sub="0x0", dark=1, prox_refs="(r=1,wd=1)", mag_ut=None),
            "",
            "dark",
            False,
        ),
        "fault-dark-gyro-ref-leak": (
            _mk_stats(state="suspended", sub="0x0", dark=1, gyro_mrad="(0,0,0,a=3,refs=1,seq=100)", mag_ut=None),
            "",
            "dark",
            False,
        ),
        "fault-missing-mag-suid": (_mk_stats(mag_missing=True), "", "any", False),
        "fault-qerr-spike": (_mk_stats(qerr=3), "", "any", False),
        "fault-bad-packets": (_mk_stats(bad=2), "", "any", False),
        "fault-dark-sub-leak": (_mk_stats(dark=1, sub="0x3"), "", "dark", False),
        "fault-fastrpc-ovf": (_mk_stats(rpc_ovf=1), "", "any", False),
        "fault-fastrpc-rerr-spike": (_mk_stats(rpc_rerr=5), "", "any", False),
        "fault-arkit-empty-formats": (_mk_stats(), "ARKitCore: supportedVideoFormats is empty Code=200", "any", False),
        "fault-hid-65292-5-not-ready": (_mk_stats(), "[CLIoHidInterface] Service for device with usage pair {65292, 5} is not ready", "any", False),
        "fault-arkit-overcost-11872": (_mk_stats(), "AVFoundationErrorDomain Code=-11872 com.apple.arkit.error Code=102", "any", False),
        "fault-mag-saturated-500ut": (_mk_stats(sub="0x13", mag_c=10, mag_ut="(500.0,0.0,0.0,a=3)"), "", "compass", False),
    }


def run_readonly_guard_self_test() -> Tuple[int, List[str]]:
    """Verify readonly command whitelist accepts all 5 allowed cmds and rejects 15 write attacks."""
    errs: List[str] = []
    tested = 0
    for ok_cmd in ALLOWED_READONLY_HOT_CMDS:
        tested += 1
        try:
            assert_readonly_command(ok_cmd)
        except Exception as exc:
            errs.append(f"allowed_rejected({ok_cmd}): {exc}")

    bad_cmds = (
        ("sysctl", "-w", "hw.nx789j_sensor_enable=31"),
        ("sysctl", "hw.nx789j_sensor_enable=0"),
        ("sysctl", "hw.nx789j_sensor_orient_test=3"),
        ("sysctl", "-w", "hw.nx789j_haptic_thresh=200"),
        ("sysctl", "hw.nx789j_haptic_thresh=200"),
        ("rwtouch", "tap", "0.5", "0.5"),
        ("launchctl", "kickstart", "-k", "system/com.apple.backboardd"),
        ("kill", "-9", "1"),
        ("reboot",),
        ("nvram", "boot-args=foo"),
        ("dd", "if=/dev/zero", "of=/dev/sdf"),
        ("sysctl", "-n", "hw.nx789j_sensor_stats", ">", "/tmp/out"),
        ("sysctl", "-n", "hw.nx789j_sensor_stats;", "reboot"),
        ("echo", "0x1ee"),
        ("cat", "/dev/sdf"),
        ("rm", "-rf", "/private/var"),
        ("sysctl", "-n", "hw.nx789j_sensor_stats", "|", "sh"),
    )
    for bc in bad_cmds:
        tested += 1
        try:
            assert_readonly_command(bc)
            errs.append(f"forbidden_accepted({bc})")
        except RuntimeError:
            pass
    return tested, errs


def run_offline_single_suite(name: str = "all") -> Dict[str, Any]:
    fixtures = get_single_fixtures()
    if name != "all":
        if name not in fixtures:
            raise KeyError(f"Unknown offline fixture: {name!r}")
        st, lg, prof, _ = fixtures[name]
        return verify_sensor_snapshot(st, profile=prof, extra_log=lg)

    profiles_out: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    failures: List[str] = []
    assertions_total = 0

    for fname, (st, lg, prof, expect_pass) in fixtures.items():
        res = verify_sensor_snapshot(st, profile=prof, extra_log=lg)
        assertions_total += res["checks_passed"] + res["checks_failed"]
        if expect_pass:
            profiles_out[fname] = {"verdict": res["verdict"], "checks": res["checks_passed"]}
            if not res["overall_pass"]:
                failures.append(f"fixture {fname} failed unexpectedly: {res['failures']}")
        else:
            caught = not res["overall_pass"]
            neg_guards[fname] = "CAUGHT" if caught else "MISSED"
            if not caught:
                failures.append(f"negative fixture {fname} was NOT caught!")

    ro_cnt, ro_errs = run_readonly_guard_self_test()
    assertions_total += ro_cnt
    failures.extend(ro_errs)

    c_fail = len(failures)
    return {
        "schema": VERIFY_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "offline-all",
        "verdict": "PASS" if c_fail == 0 else "FAIL",
        "overall_pass": c_fail == 0,
        "checks_passed": assertions_total if c_fail == 0 else max(0, assertions_total - c_fail),
        "checks_failed": c_fail,
        "assertions_total": assertions_total,
        "readonly_guard_checks": ro_cnt,
        "profiles": profiles_out,
        "negative_guards": neg_guards,
        "failures": failures,
        "warnings": [],
    }


def run_offline_series_suite() -> Dict[str, Any]:
    # Healthy 1: Bright -> Compass -> Measure 6-DoF -> Idle -> Dark Standby closure (6 frames)
    lifecycle = [
        {"raw": _mk_stats(ind=1000, accel_c=500, gyro_c=0, mag_c=0, mag_ut=None), "profile": "any"},
        {"raw": _mk_stats(sub="0x13", ind=1600, accel_c=700, gyro_c=0, mag_c=150, mag_ut="(-20.5,32.9,168.7,a=3)", imu_refs="(a=0@20,m=1@50)"), "profile": "compass"},
        {"raw": _mk_stats(sub="0x13", ind=2300, accel_c=950, gyro_c=0, mag_c=310, mag_ut="(-19.8,33.4,168.5,a=3)", imu_refs="(a=0@20,m=1@50)"), "profile": "compass"},
        {"raw": _mk_stats(sub="0x3", ind=4800, accel_c=2100, gyro_c=1200, mag_c=310, gyro_mrad="(10,-5,2,a=3,refs=1,seq=1200)", imu_refs="(a=1@100,m=0@0)"), "profile": "measure"},
        {"raw": _mk_stats(sub="0x3", ind=7400, accel_c=3300, gyro_c=2450, mag_c=310, gyro_mrad="(-4,7,-1,a=3,refs=1,seq=2450)", imu_refs="(a=1@100,m=0@0)"), "profile": "measure"},
        {"raw": _mk_stats(state="suspended", sub="0x0", dark=1, ind=7400, accel_c=3300, gyro_c=2450, mag_c=310, mag_ut=None), "profile": "dark"},
    ]
    # Healthy 2: Steady 200 Hz ARKit VIO soak (4 frames)
    arkit_soak = [
        {"raw": _mk_stats(sub="0x3", ind=1000 + i * 600, accel_c=500 + i * 300, gyro_c=500 + i * 300, gyro_mrad=f"(5,{-i},2,a=3,refs=1,seq={500 + i * 300})", imu_refs="(a=1@200,m=0@0)"), "profile": "measure"}
        for i in range(4)
    ]

    # Negative tamper series (5 cases)
    neg_cases: Dict[str, Tuple[List[Dict[str, Any]], bool]] = {
        "tamper_counter_regress": (
            [
                {"raw": _mk_stats(ind=2000, accel_c=1000), "profile": "any"},
                {"raw": _mk_stats(ind=1900, accel_c=950), "profile": "any"},
            ],
            False,
        ),
        "tamper_qerr_growth": (
            [
                {"raw": _mk_stats(ind=2000, accel_c=1000, qerr=0), "profile": "any"},
                {"raw": _mk_stats(ind=2400, accel_c=1200, qerr=2), "profile": "any"},
            ],
            False,
        ),
        "tamper_dark_sub_leak": (
            [
                {"raw": _mk_stats(ind=2000, accel_c=1000), "profile": "any"},
                {"raw": _mk_stats(dark=1, sub="0x13", ind=2000, accel_c=1000), "profile": "dark"},
            ],
            True,
        ),
        "tamper_gyro_stalled": (
            [
                {"raw": _mk_stats(sub="0x3", ind=2000, accel_c=1000, gyro_c=500, gyro_mrad="(1,2,3,a=3,refs=1,seq=500)", imu_refs="(a=1@100,m=0@0)"), "profile": "measure"},
                {"raw": _mk_stats(sub="0x3", ind=2500, accel_c=1300, gyro_c=500, gyro_mrad="(1,2,3,a=3,refs=1,seq=500)", imu_refs="(a=1@100,m=0@0)"), "profile": "measure"},
            ],
            False,
        ),
        "tamper_dark_ref_leak": (
            [
                {"raw": _mk_stats(sub="0x13", ind=2000, accel_c=1000, mag_c=50, imu_refs="(a=0@20,m=1@50)"), "profile": "compass"},
                {"raw": _mk_stats(sub="0x0", dark=1, ind=2000, accel_c=1000, mag_c=50, imu_refs="(a=0@20,m=1@50)"), "profile": "dark"},
            ],
            True,
        ),
    }

    scenarios_out: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    failures: List[str] = []
    assertions_total = 0

    for sname, frames, req_dark in (("lifecycle_compass_arkit_dark", lifecycle, True), ("arkit_vio_200hz_soak", arkit_soak, False)):
        r = verify_sensor_series(frames, scenario_name=sname, require_dark_closure=req_dark)
        assertions_total += r["checks_passed"] + r["checks_failed"]
        scenarios_out[sname] = {"verdict": r["verdict"], "samples": r["sample_count"], "checks": r["checks_passed"], "deltas": r["deltas"]}
        if not r["overall_pass"]:
            failures.append(f"series {sname} failed: {r['failures']}")

    for nname, (frames, req_dark) in neg_cases.items():
        r = verify_sensor_series(frames, scenario_name=nname, require_dark_closure=req_dark)
        assertions_total += r["checks_passed"] + r["checks_failed"]
        caught = not r["overall_pass"]
        neg_guards[nname] = "CAUGHT" if caught else "MISSED"
        if not caught:
            failures.append(f"negative series {nname} was NOT caught!")

    c_fail = len(failures)
    return {
        "schema": SERIES_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "series-all",
        "sample_count": len(lifecycle) + len(arkit_soak),
        "verdict": "PASS" if c_fail == 0 else "FAIL",
        "overall_pass": c_fail == 0,
        "checks_passed": assertions_total if c_fail == 0 else max(0, assertions_total - c_fail),
        "checks_failed": c_fail,
        "assertions_total": assertions_total,
        "scenarios": scenarios_out,
        "negative_guards": neg_guards,
        "failures": failures,
        "warnings": [],
        "frames": verify_sensor_series(lifecycle, "lifecycle", True)["frames"],
    }


def run_offline_serial_suite() -> Dict[str, Any]:
    good_boot = (
        "\x1b[32m[1.42] sensors: Stage 1 discovered 5/5 SUIDs (accel, gyro, als, prox, mag)\x1b[0m\n"
        "[1.48] sensors: Stage 2 auto-enabled (en=0x3, dark-standby=5000ms)\n"
        "[4.12] [redwood26-sensors] vhid attached: Redwood motion {0xFF00,0x0003}\n"
        "[4.13] [redwood26-sensors] vhid attached: Redwood gyro {0xFF00,0x0009}\n"
        "[4.14] [redwood26-sensors] vhid attached: Redwood compass {0xFF0C,0x0004}\n"
        "[4.15] [redwood26-sensors] vhid attached: Redwood fusion {0xFF0C,0x0005}\n"
        "[6.20] [redwood26-location] Compass CoreLocation heading bridge armed (hooks=7, abi88=1)\n"
        "[6.21] [redwood26-location] Compass CoreMotion fallback armed (hooks=7, dm_abi=1)\n"
        + _mk_stats(sub="0x13", ind=2200, accel_c=1100, mag_c=180, imu_refs="(a=0@20,m=1@50)") + "\n"
    )
    good_measure = (
        "[1.40] sensors: streaming svc=400@5:21\n"
        "[4.10] [redwood26-sensors] Redwood motion / Redwood gyro / Redwood compass / Redwood fusion ready\n"
        "[12.0] [redwood26-sensors] imu slot=0 hz=0->100\n"
        "[12.0] [redwood26-sensors] imu slot=1 hz=0->200\n"
        + _mk_stats(sub="0x3", ind=6100, accel_c=3100, gyro_c=3000, gyro_mrad="(8,-2,1,a=3,refs=1,seq=3000)", imu_refs="(a=1@100,m=0@0)") + "\n"
    )
    good_kernel_com6 = (
        "[1.20] sensors: FastRPC sensorspd active (dom=1, ext4=1, json=5, reg_files=155, dma=0x82000000)\n"
        "[1.42] sensors: Stage 1 RO discovery done (svc 400@5:21, registry=1, found=5/5, tx=14 resp=14 ind=12 err=0)\n"
        "[1.48] sensors: Stage 2 auto-enabled (en=0x3, found=5/5, panel-off zero-power armed)\n"
        "[1.49] sensors: subscribed accel (stage2, 20000 mHz)\n"
    )
    good_v58_wave8_measure = (
        "[1.42] sensors: Stage 1 RO discovery done (svc 400@5:21, registry=1, found=5/5, tx=14 resp=14 ind=12 err=0)\n"
        "[4.10] [redwood26-sensors] ready: Redwood motion / Redwood gyro / Redwood compass / Redwood fusion\n"
        "[38.2] [redwood26-sensors] imu slot=0 hz=0->100\n"
        "[38.2] [redwood26-sensors] imu slot=1 hz=0->100\n"
        + _mk_stats(
            sub="0x3", ind=5200, accel_c=3100, gyro_c=1557, mag_c=885, mag_ut=None,
            accel_mg="(12,-998,45,a=3)", gyro_mrad="(11,-6,3,a=3,refs=1,seq=1557)",
            imu_refs="(a=1@100,m=0@0)", rpc_rerr=1, rpc_pst="1/321",
        ) + "\n"
    )
    good_v58_wave9_com6_progressive = (
        "[0.15] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)\n"
        "[0.24] torch: level 3 (SM8750 SPMI v7 / PM8550 0x1ee): iOS /dev/redwood-torch service\n"
        "[0.25] torch: channel 617 is PM8550 flash LED (ppid 0x1ee, map 0x101ee00); written by system 0, which is us\n"
        "[0.26] rm-fan: ready (OFF at boot, 0 hw writes; pwm190=a611/o0; 0x1ee hard-skipped)\n"
        "[0.27] periph-rm: 0x1ee HARD-SKIPPED (flash LED)\n"
        "[0.31] bt: powered down (BT_EN=0 only, s7i/shared_rails untouched, err=0)\n"
        "[1.20] sensors: FastRPC sensorspd active (dom=1, ext4=1, json=52, reg_files=321, dma=0xb9808000)\n"
        "[1.25] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=0, found=0/5, tx=11 resp=11 ind=11 err=0)\n"
        "[1.30] mpss-m1: === START M1+M2 RESIDENT+UIM/NAS MPSS MODE (mode=6, ZERO LUN5 writes) ===\n"
        "[1.35] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=1, found=1/5, tx=12 resp=12 ind=14 err=0)\n"
        "[1.40] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=1, found=3/5, tx=14 resp=14 ind=18 err=0)\n"
        "[1.45] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=1, found=4/5, tx=16 resp=16 ind=21 err=0)\n"
        "sensors:   accel         suid=424d9ff8d50e42b6:e8118510b84e37ce (n=1) name=\"?\" vendor=\"?\" st=0 rates=0 plc=0(0,0,0,0)\n"
        "sensors:   gyro          suid=424d9ff8d50e42b6:e8118510b84e3a76 (n=1) name=\"bmi26x\" vendor=\"BOSCH\" st=0 rates=3 plc=12(100,100,100,0)\n"
        "sensors:   ambient_light suid=4895ecea146f6a22:2a462eac2a9a1172 (n=1) name=\"stk_stk3a7x\" vendor=\"sensortek\" st=1 rates=3 plc=0(0,0,0,0)\n"
        "sensors:   proximity     suid=4895ecea14996a44:2a462eac2a9a1477 (n=1) name=\"stk_stk3a7x\" vendor=\"sensortek\" st=1 rates=0 plc=0(0,0,0,0)\n"
        "sensors:   mag           suid=ebd5604d09d379bc:a54dcf30ec041e0f (n=1) name=\"ak0991x\" vendor=\"akm\" st=0 rates=5 plc=12(0,0,0,0)\n"
        "[1.46] sensors: subscribed accel (continuous, 20000 mHz)\n"
        "[4.12] [redwood26-sensors] ready dev=14 vhid=0x1020a2120/0x1020a2f80/0x1020a3480/0x1020a3d40\n"
        "[6.20] [redwood26-location] Compass CoreLocation heading bridge armed (hooks=7, abi88=1)\n"
        "[6.21] [redwood26-location] Compass CoreMotion fallback armed (hooks=7, dm_abi=1)\n"
    )
    good_v58_wave13_com6_boot = (
        "[0.14] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)\n"
        "[0.23] torch: level 3 (SM8750 SPMI v7 / PM8550 0x1ee): iOS /dev/redwood-torch service\n"
        "[0.25] rm-fan: ready (OFF at boot, 0 hw writes; pwm190=a611/o0; 0x1ee hard-skipped)\n"
        "[0.26] periph-rm: 0x1ee HARD-SKIPPED (flash LED)\n"
        "[0.30] bt: powered down (BT_EN=0 only, s7i/shared_rails untouched, err=0)\n"
        "[1.18] sensors: FastRPC sensorspd active (dom=1, ext4=1, json=52, reg_files=321, dma=0xb9808000)\n"
        "[1.22] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=0, found=0/5, tx=11 resp=11 ind=11 err=0)\n"
        "[1.28] mpss-m1: === START M1+M2 RESIDENT+UIM/NAS MPSS MODE (mode=6, ZERO LUN5 writes) ===\n"
        "[1.32] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=1, found=1/5, tx=12 resp=12 ind=14 err=0)\n"
        "[1.36] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=1, found=3/5, tx=14 resp=14 ind=18 err=0)\n"
        "[1.41] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=1, found=4/5, tx=16 resp=16 ind=21 err=0)\n"
        "sensors:   accel         suid=424d9ff8d50e42b6:e8118510b84e37ce (n=1) name=\"?\" vendor=\"?\" st=0 rates=0 plc=0(0,0,0,0)\n"
        "sensors:   gyro          suid=424d9ff8d50e42b6:e8118510b84e3a76 (n=1) name=\"bmi26x\" vendor=\"BOSCH\" st=0 rates=3 plc=12(100,100,100,0)\n"
        "sensors:   ambient_light suid=4895ecea146f6a22:2a462eac2a9a1172 (n=1) name=\"stk_stk3a7x\" vendor=\"sensortek\" st=1 rates=3 plc=0(0,0,0,0)\n"
        "sensors:   proximity     suid=4895ecea14996a44:2a462eac2a9a1477 (n=1) name=\"stk_stk3a7x\" vendor=\"sensortek\" st=1 rates=0 plc=0(0,0,0,0)\n"
        "sensors:   mag           suid=ebd5604d09d379bc:a54dcf30ec041e0f (n=1) name=\"ak0991x\" vendor=\"akm\" st=0 rates=5 plc=12(0,0,0,0)\n"
        "[1.42] sensors: subscribed accel (continuous, 20000 mHz)\n"
        "[4.05] [redwood26-sensors] ready dev=8 vhid=0x10c09ca00/0x10d09bca0/0x10c09c780/0x10d248000\n"
        "[4.10] [redwood26-sensors] imu slot=0 hz=0->20\n"
        "[18.0] sensors: unsubscribed accel (panel-off)\n"
        "[18.0] sensors: unsubscribed ambient_light (panel-off)\n"
        "[24.0] [redwood26-sensors] imu slot=0 hz=20->0\n"
    )
    good_v58_wave17b_com6_boot = (
        "[1.18] sensors: FastRPC sensorspd active (dom=1, ext4=1, json=52, reg_files=321, dma=0xb9808000)\n"
        "[1.42] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=1, found=5/5, tx=17 resp=17 ind=22 err=0)\n"
        "sensors:   accel         suid=424d9ff8d50e42b6:e8118510b84e37ce (n=1) name=\"bmi26x\" vendor=\"BOSCH\" st=0 rates=3 plc=12(100,100,100,0)\n"
        "sensors:   gyro          suid=424d9ff8d50e42b6:e8118510b84e3a76 (n=1) name=\"bmi26x\" vendor=\"BOSCH\" st=0 rates=3 plc=12(100,100,100,0)\n"
        "sensors:   ambient_light suid=4895ecea146f6a22:2a462eac2a9a1172 (n=1) name=\"stk_stk3a7x\" vendor=\"sensortek\" st=1 rates=3 plc=0(0,0,0,0)\n"
        "sensors:   proximity     suid=4895ecea14996a44:2a462eac2a9a1477 (n=1) name=\"stk_stk3a7x\" vendor=\"sensortek\" st=1 rates=0 plc=0(0,0,0,0)\n"
        "sensors:   mag           suid=ebd5604d09d379bc:a54dcf30ec041e0f (n=1) name=\"ak0991x\" vendor=\"akm\" st=0 rates=5 plc=12(0,0,0,0)\n"
        "[1.43] sensors: subscribed accel (continuous, 26000 mHz)\n"
        "[4.05] [redwood26-sensors] ready dev=8 vhid=0x10c09ca00/0x10d09bca0/0x10c09c780/0x10d248000 prox=0x10d248900\n"
        + _mk_stats(
            sub="0x3", svc="400@5:18", ind=3200, accel_c=1600, gyro_c=0, als_c=40, mag_c=0,
            mag_ut=None, qt="(ok=1,rs=0,cl=0,fb=0)", rpc_rerr=0, rpc_pst="1/321",
        ) + "\n"
    )
    good_v58_wave19_quiet_com6_boot = (
        "[0.25] haptic: level 5 (sm8750=1 sda=72 scl=73 rst=178 int=177): the motor for iOS\n"
        "[0.27] haptic: the chip at 0x5a is 0x9270, an AW86927\n"
        "[0.29] haptic: 23 registers differ from what Android leaves in them\n"
        "[0.30] haptic: Android's NX789J configuration is written\n"
        "[0.32] haptic: Android's waveforms are in the chip's RAM and read back as written\n"
        "[0.33] haptic: ready: /dev/redwood-haptic, AW86927 LRA 167.2 Hz\n"
        "[0.34] haptic: AppleHapticsSupport published\n"
        "[0.40] MiniAppleARMBacklight: ready dbv 16..3515 (start=900, 104.803 nits), calibration 5/140/400 nits\n"
        "[1.18] sensors: FastRPC sensorspd active (dom=1, ext4=1, json=52, reg_files=321, dma=0xb9808000)\n"
        "[1.42] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=1, found=5/5, tx=17 resp=17 ind=22 err=0)\n"
        "sensors:   accel         suid=424d9ff8d50e42b6:e8118510b84e37ce (n=1) name=\"bmi26x\" vendor=\"BOSCH\" st=0 rates=3 plc=12(100,100,100,0)\n"
        "sensors:   gyro          suid=424d9ff8d50e42b6:e8118510b84e3a76 (n=1) name=\"bmi26x\" vendor=\"BOSCH\" st=0 rates=3 plc=12(100,100,100,0)\n"
        "sensors:   ambient_light suid=4895ecea146f6a22:2a462eac2a9a1172 (n=1) name=\"stk_stk3a7x\" vendor=\"sensortek\" st=1 rates=3 plc=0(0,0,0,0)\n"
        "sensors:   proximity     suid=4895ecea14996a44:2a462eac2a9a1477 (n=1) name=\"stk_stk3a7x\" vendor=\"sensortek\" st=1 rates=0 plc=0(0,0,0,0)\n"
        "sensors:   mag           suid=ebd5604d09d379bc:a54dcf30ec041e0f (n=1) name=\"ak0991x\" vendor=\"akm\" st=0 rates=5 plc=12(0,0,0,0)\n"
        "[1.43] sensors: subscribed accel (continuous, 26000 mHz)\n"
        "[4.05] [redwood26-sensors] ready dev=8 vhid=0x10c09ca00/0x10d09bca0/0x10c09c780/0x10d248000 prox=0x10d248900\n"
        + _mk_stats(
            sub="0x3", svc="400@5:18", ind=3200, accel_c=1600, gyro_c=0, als_c=40, mag_c=0,
            mag_ut=None, qt="(ok=1,rs=0,cl=0,fb=0)", rpc_rerr=0, rpc_pst="1/321",
        ) + "\n"
        + "mode=5 sm8750=1 found=1 chip=0x9270 nwav=127 ready=1 ahs=1 broken=0 taps=0 loops=1 capped=0 "
          "dropped=0 thresh=640 frames=17408 last_peak=6232 last_gain=0x2a linear=1 last_str=21 last_hz=129 "
          "last_wav=12 periods=55 off_res=54 pdrop=0 tail=16 icache=58/12\n"
    )
    neg_logs = {
        "fault_wave13_embedded_haptic_dropped_5": good_v58_wave19_quiet_com6_boot.replace("dropped=0 ", "dropped=5 ", 1),
        "fault_missing_4service_hid": "[1.4] sensors: Stage 1 discovered 5/5\n[4.1] Redwood motion Redwood gyro Redwood compass ready\n",
        "fault_vhid_null_4th_fusion_ptr": "[1.42] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=1, found=5/5, tx=16 resp=16 ind=21 err=0)\n[4.12] [redwood26-sensors] ready dev=14 vhid=0x1020a2120/0x1020a2f80/0x1020a3480/0x0\n",
        "fault_wave11_prox_null_ptr": "[1.42] sensors: Stage 1 RO discovery done (svc 400@5:18, registry=1, found=5/5, tx=17 resp=17 ind=22 err=0)\n[4.12] [redwood26-sensors] ready dev=14 vhid=0x1020a2120/0x1020a2f80/0x1020a3480/0x1020a3d40 prox=0x0\n",
        "fault_wave11_prox_placement_crash": good_v58_wave17b_com6_boot + "[4.15] backboardd: ignoring discrete prox service 10000042 not top placement\n",
        "fault_wave12_accel_missing_attrs": good_v58_wave17b_com6_boot.replace(
            'name="bmi26x" vendor="BOSCH" st=0 rates=3', 'name="?" vendor="?" st=0 rates=0', 1
        ),
        "fault_hid_65292_5_not_ready": good_measure + "[14.2] [CLIoHidInterface] Service for device with usage pair {65292, 5} is not ready\n",
        "fault_partial_4of5_suids": "[1.42] sensors: Stage 1 RO discovery done (svc 400@5:21, registry=1, found=4/5, tx=14 resp=14 ind=10 err=0)\n",
        "fault_fastrpc_init_fail": good_boot + "[1.9] sensors: FastRPC listener init2 failed (trc=-5 dsp=0x2)\n",
        "fault_smmu_fault": good_boot + "[5.2] arm-smmu: SMMU fault sid=0x1003 sgfsr=0x2\n",
        "fault_arkit_empty_formats": good_measure + "[14.1] ARKitCore: supportedVideoFormats is empty\n",
        "fault_forbidden_hw_touch": good_boot + "[2.0] debug write 0x1ee reg\n",
        "fault_real_lun5_write": good_boot + "[3.1] error: unauthorized LUN 5 write on /dev/sdf\n",
        "fault_piggyback_0x1ee_with_zero_lun5": good_boot + "[3.2] mpss-m1: (ZERO LUN5 writes) debug write 0x1ee reg\n",
    }

    scenarios_out: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    failures: List[str] = []
    assertions_total = 0

    for name, txt in (
        ("boot_compass_ansi", good_boot),
        ("boot_measure_arkit", good_measure),
        ("boot_kernel_only_com6", good_kernel_com6),
        ("live_v58_wave8_measure_oslog", good_v58_wave8_measure),
        ("live_v58_wave9_com6_progressive", good_v58_wave9_com6_progressive),
        ("live_v58_wave13_com6_boot", good_v58_wave13_com6_boot),
        ("live_v58_wave17b_com6_boot", good_v58_wave17b_com6_boot),
        ("live_v58_wave19_quiet_com6_boot", good_v58_wave19_quiet_com6_boot),
    ):
        r = verify_serial_log(txt, label=name)
        assertions_total += r["checks_passed"] + r["checks_failed"]
        scenarios_out[name] = {"verdict": r["verdict"], "checks": r["checks_passed"], "embedded_stats": r["embedded_stats_count"]}
        if not r["overall_pass"]:
            failures.append(f"serial {name} failed: {r['failures']}")

    for nname, txt in neg_logs.items():
        r = verify_serial_log(txt, label=nname)
        assertions_total += r["checks_passed"] + r["checks_failed"]
        caught = not r["overall_pass"]
        neg_guards[nname] = "CAUGHT" if caught else "MISSED"
        if not caught:
            failures.append(f"negative serial {nname} was NOT caught!")

    c_fail = len(failures)
    return {
        "schema": SERIAL_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "serial-all",
        "verdict": "PASS" if c_fail == 0 else "FAIL",
        "overall_pass": c_fail == 0,
        "checks_passed": assertions_total if c_fail == 0 else max(0, assertions_total - c_fail),
        "checks_failed": c_fail,
        "assertions_total": assertions_total,
        "scenarios": scenarios_out,
        "negative_guards": neg_guards,
        "failures": failures,
        "warnings": [],
    }


def run_offline_haptic_suite() -> Dict[str, Any]:
    """Deterministic Wave 13/14 `hw.nx789j_haptic_stats` positive + negative regression suite."""
    pos_cases = {
        "wave13_charger_clean_0drop": (
            "mode=5 sm8750=1 found=1 chip=0x9270 nwav=127 ready=1 ahs=1 broken=0 taps=0 loops=1 capped=0 "
            "dropped=0 thresh=640 frames=17408 last_peak=6232 last_gain=0x2a linear=1 last_str=21 last_hz=129 "
            "last_wav=12 periods=55 off_res=54 pdrop=0 tail=16 icache=58/12"
        ),
        "wave14_idle_boot_ready": (
            "hw.nx789j_haptic_stats: mode=5 sm8750=1 found=1 chip=0x9270 nwav=127 ready=1 ahs=1 broken=0 "
            "taps=0 loops=0 capped=0 dropped=0 thresh=640 frames=0 last_peak=0 last_gain=0x00 linear=1 "
            "last_str=0 last_hz=0 last_wav=0 periods=0 off_res=0 pdrop=0 tail=0 icache=0/0"
        ),
        "wave14_taps_icache_hot": (
            "mode=5 sm8750=1 found=1 chip=0x9270 nwav=127 ready=1 ahs=1 broken=0 taps=12 loops=2 capped=0 "
            "dropped=0 thresh=640 frames=40960 last_peak=14200 last_gain=0x68 linear=1 last_str=52 last_hz=167 "
            "last_wav=4 periods=80 off_res=10 pdrop=0 tail=24 icache=140/18"
        ),
    }
    base_ok = pos_cases["wave13_charger_clean_0drop"]
    neg_cases = {
        "fault_v58_wave17b_dropped_5": base_ok.replace("dropped=0 ", "dropped=5 ", 1),
        "fault_pdrop_nonzero": base_ok.replace("pdrop=0 ", "pdrop=3 ", 1),
        "fault_chip_broken": base_ok.replace("broken=0 ", "broken=1 ", 1),
        "fault_wrong_chip_id": base_ok.replace("found=1 chip=0x9270", "found=0 chip=0x0000", 1),
        "fault_thresh_tampered": base_ok.replace("thresh=640 ", "thresh=200 ", 1),
        "fault_capped_motor_runaway": base_ok.replace("capped=0 ", "capped=1 ", 1),
    }

    scenarios_out: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    failures: List[str] = []
    assertions_total = 0

    for name, raw in pos_cases.items():
        r = verify_haptic_snapshot(raw, label=name)
        assertions_total += r["checks_passed"] + r["checks_failed"]
        scenarios_out[name] = {"verdict": r["verdict"], "checks": r["checks_passed"]}
        if not r["overall_pass"]:
            failures.append(f"haptic {name} failed: {r['failures']}")

    for nname, raw in neg_cases.items():
        r = verify_haptic_snapshot(raw, label=nname)
        assertions_total += r["checks_passed"] + r["checks_failed"]
        caught = not r["overall_pass"]
        neg_guards[nname] = "CAUGHT" if caught else "MISSED"
        if not caught:
            failures.append(f"negative haptic {nname} was NOT caught!")

    c_fail = len(failures)
    return {
        "schema": HAPTIC_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "haptic-all",
        "verdict": "PASS" if c_fail == 0 else "FAIL",
        "overall_pass": c_fail == 0,
        "checks_passed": assertions_total if c_fail == 0 else max(0, assertions_total - c_fail),
        "checks_failed": c_fail,
        "assertions_total": assertions_total,
        "scenarios": scenarios_out,
        "negative_guards": neg_guards,
        "failures": failures,
        "warnings": [],
    }


# ---- Cross-Wave Read-Only Regression Comparison (--compare / diff-all) ----

def _verdict_rank(obj: Dict[str, Any]) -> int:
    v = str(obj.get("verdict") or ("PASS" if obj.get("overall_pass") else "FAIL")).upper()
    if v in ("PASS", "OK", "CLEAN"):
        return 2
    if v in ("WARN", "WARNING", "DEGRADED"):
        return 1
    return 0


def _load_compare_input(
    path: pathlib.Path,
    *,
    side: str,
    verify_signed_inputs: bool = False,
    audit_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Load one `--compare` endpoint (flat JSON or signed bundle dir / verdict.json) with optional 8-gate pre-verification."""
    if audit_meta is not None:
        audit_meta.setdefault("signed_inputs_verified", 0)
        audit_meta.setdefault("input_integrity_errors", [])

    bdir: Optional[pathlib.Path] = None
    vpath = path
    if path.is_dir() and not path.is_symlink():
        bdir = path
        vpath = path / "verdict.json"
    elif path.is_file() and not path.is_symlink() and path.name == "verdict.json":
        if (path.parent / "bundle_manifest.json").exists() or (path.parent / "SHA256SUMS.txt").exists():
            bdir = path.parent

    if bdir is not None and verify_signed_inputs:
        vres = verify_sensors_bundle(bdir, require_pass=False)
        if not vres.get("overall_pass"):
            top = (vres.get("failures") or ["bundle_verify_failed"])[0]
            err = f"SIGNED_INPUT_TAMPERED:{side}:{bdir.name}({top})"
            if audit_meta is not None:
                audit_meta["input_integrity_errors"].append(err)
            try:
                return json.loads(vpath.read_text(encoding="utf-8"))
            except Exception:
                return {}
        if audit_meta is not None:
            audit_meta["signed_inputs_verified"] += 1

    return json.loads(vpath.read_text(encoding="utf-8"))


def compare_sensor_reports(
    base: Dict[str, Any],
    cand: Dict[str, Any],
    label: str = "compare",
    *,
    verify_signed_inputs: bool = False,
    signed_inputs_verified: int = 0,
    input_integrity_errors: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Compare baseline vs candidate nx789j.sensors_arkit.{verify,series,serial}.v1 reports.

    Fail-closed on any safety breach, signed-input tamper, verdict regression, check failure increase,
    SUID loss, QMI/bad/tx_err/ovf growth, dark-screen standby violation, or missed tamper guard.
    """
    checks: List[Dict[str, Any]] = []
    blocking: List[str] = []
    improvements: List[str] = []
    integ_errs = list(input_integrity_errors or [])

    def add_chk(name: str, ok: bool, detail: str, reason_code: Optional[str] = None) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            blocking.append(reason_code or f"{name}: {detail}")

    if verify_signed_inputs or integ_errs:
        add_chk(
            "signed_inputs_integrity",
            len(integ_errs) == 0,
            f"verified_bundles={signed_inputs_verified}" if not integ_errs else "; ".join(integ_errs[:3]),
            "SIGNED_INPUT_TAMPERED",
        )

    b_schema = str(base.get("schema") or "")
    c_schema = str(cand.get("schema") or "")
    valid_schemas = (VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA)
    schema_ok = (b_schema in valid_schemas) and (c_schema == b_schema)
    add_chk("schema_family_match", schema_ok, f"base={b_schema!r} cand={c_schema!r}", "SCHEMA_MISMATCH")

    # Hard safety invariants (never regress)
    add_chk("safety_readonly", cand.get("readonly") is not False, f"readonly={cand.get('readonly')}", "SAFETY_NON_READONLY")
    add_chk("safety_lun5_untouched", cand.get("lun5_touched") is not True, f"lun5_touched={cand.get('lun5_touched')}", "SAFETY_LUN5_TOUCHED")
    add_chk("safety_zero_pii", cand.get("zero_pii_ok") is not False, f"zero_pii_ok={cand.get('zero_pii_ok')}", "SAFETY_PII_LEAK")

    b_rank, c_rank = _verdict_rank(base), _verdict_rank(cand)
    add_chk("verdict_non_regressed", c_rank >= b_rank and c_rank >= 2, f"base={base.get('verdict')} -> cand={cand.get('verdict')}", "VERDICT_REGRESSION")
    if c_rank > b_rank:
        improvements.append(f"VERDICT_IMPROVED({base.get('verdict')}->{cand.get('verdict')})")

    b_fail = int(base.get("checks_failed") or 0)
    c_fail = int(cand.get("checks_failed") or 0)
    b_pass = int(base.get("checks_passed") or 0)
    c_pass = int(cand.get("checks_passed") or 0)
    add_chk("checks_failed_non_increased", c_fail <= b_fail and c_fail == 0, f"failed: {b_fail} -> {c_fail}", "CHECKS_FAILED_INCREASED")
    add_chk("assertions_non_shrunk", c_pass >= b_pass, f"passed: {b_pass} -> {c_pass}", "ASSERTIONS_DROPPED")
    if c_fail < b_fail:
        improvements.append(f"FAILURES_REDUCED({b_fail}->{c_fail})")
    if c_pass > b_pass:
        improvements.append(f"ASSERTIONS_ADDED({b_pass}->{c_pass})")

    # Negative tamper guard preservation (never CAUGHT -> MISSED)
    b_neg = base.get("negative_guards") if isinstance(base.get("negative_guards"), dict) else {}
    c_neg = cand.get("negative_guards") if isinstance(cand.get("negative_guards"), dict) else {}
    missed_guards = [k for k, v in c_neg.items() if str(v).upper() != "CAUGHT"]
    dropped_guards = [k for k in b_neg if k not in c_neg]
    add_chk(
        "negative_guards_preserved",
        len(missed_guards) == 0 and len(dropped_guards) == 0,
        f"missed={missed_guards} dropped={dropped_guards}" if (missed_guards or dropped_guards) else f"{len(c_neg)} guard(s) CAUGHT",
        "NEGATIVE_GUARD_MISSED",
    )

    # Parsed telemetry comparison for single-shot verify reports
    bp = base.get("parsed") if isinstance(base.get("parsed"), dict) else {}
    cp = cand.get("parsed") if isinstance(cand.get("parsed"), dict) else {}
    if bp and cp:
        b_suids = sum(1 for s in REQUIRED_SUIDS if (bp.get("suids") or {}).get(s, {}).get("discovered"))
        c_suids = sum(1 for s in REQUIRED_SUIDS if (cp.get("suids") or {}).get(s, {}).get("discovered"))
        add_chk("suids_5of5_preserved", c_suids >= b_suids and c_suids == 5, f"suids: {b_suids}/5 -> {c_suids}/5", "SUID_COUNT_REGRESSION")

        for field, rcode in (("qerr", "QERR_REGRESSION"), ("bad", "BAD_PKT_REGRESSION"), ("tx_err", "TX_ERR_REGRESSION")):
            bv = int(bp.get(field) or 0)
            cv = int(cp.get(field) or 0)
            add_chk(f"{field}_non_increased", cv <= bv and cv == 0, f"{field}: {bv} -> {cv}", rcode)

        b_ovf = int((bp.get("rpc") or {}).get("overflow_cnt") or 0)
        c_ovf = int((cp.get("rpc") or {}).get("overflow_cnt") or 0)
        add_chk("fastrpc_ovf_zero", c_ovf <= b_ovf and c_ovf == 0, f"rpc.ovf: {b_ovf} -> {c_ovf}", "FASTRPC_OVF_REGRESSION")

        c_dark = cp.get("dark")
        c_sub = int(cp.get("sub_mask") or 0)
        add_chk("dark_standby_preserved", not (c_dark == 1 and c_sub != 0), f"cand dark={c_dark} sub={hex(c_sub)}", "DARK_STANDBY_REGRESSION")

        b_fails_txt = " ".join(str(x) for x in (base.get("failures") or []))
        c_imu = cp.get("imu_refs") or {}
        if (
            ("hid_service_missing" in b_fails_txt or "arkit_overcost_or_sensor_fail" in b_fails_txt or "arkit_6dof_imu_active" in b_fails_txt)
            and c_fail == 0
            and int(cp.get("gyro_refs") or 0) > 0
            and int(c_imu.get("accel_hz") or 0) >= 100
        ):
            improvements.append("MEASURE_ARKIT_6DOF_RECOVERED")

    # Series delta sanity
    if b_schema == SERIES_SCHEMA and c_schema == SERIES_SCHEMA:
        b_sc = int(base.get("sample_count") or 0)
        c_sc = int(cand.get("sample_count") or 0)
        add_chk("series_coverage_preserved", c_sc >= min(2, b_sc), f"samples: {b_sc} -> {c_sc}", "SERIES_SAMPLES_DROPPED")

    passed_cnt = sum(1 for c in checks if c["ok"])
    failed_cnt = len(checks) - passed_cnt
    ok = failed_cnt == 0
    return {
        "schema": DIFF_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": label,
        "base_schema": b_schema,
        "cand_schema": c_schema,
        "verdict": "PASS" if ok else "REGRESSED",
        "overall_pass": ok,
        "checks_passed": passed_cnt,
        "checks_failed": failed_cnt,
        "base_checks_passed": b_pass,
        "cand_checks_passed": c_pass,
        "base_checks_failed": b_fail,
        "cand_checks_failed": c_fail,
        "signed_inputs_verified": signed_inputs_verified,
        "input_integrity_errors": integ_errs,
        "blocking_reasons": blocking,
        "failures": list(blocking),
        "improvements": improvements,
        "warnings": [],
        "checks": checks,
    }


def run_offline_diff_suite() -> Dict[str, Any]:
    """Run deterministic cross-wave regression suite (5 positive incl. v58-w6->w8 Measure recovery + 7 negative guards)."""
    base_single = verify_sensor_snapshot(_mk_stats(sub="0x13", ind=3500, accel_c=1800, mag_c=420, mag_ut="(-20.5,32.9,168.7,a=3)", imu_refs="(a=0@20,m=1@50)"), profile="compass")
    cand_live = verify_sensor_snapshot(_mk_stats(sub="0x13", ind=7272, accel_c=6243, gyro_c=144, mag_c=885, accel_mg="(12,45,998,a=3)", mag_ut="(20.7,39.1,207.9,a=3)", gyro_mrad="(-2,-1,-1,a=3,refs=1,seq=144)", imu_refs="(a=0@20,m=1@50)", rpc_rerr=1, rpc_pst="1/321"), profile="compass")
    base_dark = verify_sensor_snapshot(_mk_stats(state="suspended", sub="0x0", dark=1, ind=7200, accel_c=6000, mag_ut=None), profile="dark")
    cand_w7_dark = verify_sensor_snapshot(_mk_stats(state="suspended", sub="0x0", dark=1, ind=7272, accel_c=6243, gyro_c=144, mag_c=885, mag_ut=None, rpc_rerr=1, rpc_pst="1/321"), profile="dark")
    base_w6_measure_fail = verify_sensor_snapshot(
        _mk_stats(sub="0x3", ind=3200, accel_c=1600, gyro_c=0, mag_c=885, mag_ut=None, imu_refs="(a=0@20,m=0@0)", rpc_rerr=1, rpc_pst="1/321"),
        profile="measure",
        extra_log="[CLIoHidInterface] Service for device with usage pair {65292, 5} is not ready\nAVFoundationErrorDomain Code=-11872",
    )
    cand_w8_measure = verify_sensor_snapshot(
        _mk_stats(sub="0x3", ind=5200, accel_c=3100, gyro_c=1557, mag_c=885, mag_ut=None, accel_mg="(12,-998,45,a=3)", gyro_mrad="(11,-6,3,a=3,refs=1,seq=1557)", imu_refs="(a=1@100,m=0@0)", rpc_rerr=1, rpc_pst="1/321"),
        profile="measure",
        extra_log="Redwood motion Redwood gyro Redwood compass Redwood fusion",
    )
    base_all = run_offline_single_suite("all")
    base_series = run_offline_series_suite()

    pos_cases = (
        ("identical_single", base_single, base_single),
        ("wave1_to_live_v58_wave6", base_single, cand_live),
        ("dark_to_live_v58_wave7_dark", base_dark, cand_w7_dark),
        ("live_v58_w6_to_w8_measure_recovered", base_w6_measure_fail, cand_w8_measure),
        ("series_regression_clean", base_series, base_series),
    )

    cand_qerr = verify_sensor_snapshot(_mk_stats(sub="0x13", mag_c=100, qerr=2), profile="compass")
    cand_suid_lost = verify_sensor_snapshot(_mk_stats(mag_missing=True), profile="any")
    cand_dark_leak = verify_sensor_snapshot(_mk_stats(dark=1, sub="0x3"), profile="dark")
    cand_lun5 = dict(base_single, lun5_touched=True)
    cand_neg_missed = dict(base_all, negative_guards=dict(base_all["negative_guards"], **{"fault-qerr-spike": "MISSED"}))
    cand_schema_mismatch = dict(base_series)

    neg_cases = (
        ("reg_qerr_spike", base_single, cand_qerr),
        ("reg_suid_lost", base_single, cand_suid_lost),
        ("reg_dark_standby_leak", base_single, cand_dark_leak),
        ("reg_v58_w8_to_w6_measure_lost", cand_w8_measure, base_w6_measure_fail),
        ("reg_lun5_safety_breach", base_single, cand_lun5),
        ("reg_neg_guard_missed", base_all, cand_neg_missed),
        ("reg_schema_mismatch", base_single, cand_schema_mismatch),
    )

    scenarios_out: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    failures: List[str] = []
    assertions_total = 0

    for name, b, c in pos_cases:
        r = compare_sensor_reports(b, c, label=name)
        assertions_total += r["checks_passed"] + r["checks_failed"]
        scenarios_out[name] = {"verdict": r["verdict"], "checks": r["checks_passed"]}
        if not r["overall_pass"]:
            failures.append(f"diff positive {name} failed: {r['blocking_reasons']}")

    for name, b, c in neg_cases:
        r = compare_sensor_reports(b, c, label=name)
        assertions_total += r["checks_passed"] + r["checks_failed"]
        caught = not r["overall_pass"]
        neg_guards[name] = "CAUGHT" if caught else "MISSED"
        if not caught:
            failures.append(f"diff negative {name} was NOT caught!")

    # Dual-end signed-bundle compare + 8-gate --verify-signed-inputs tamper guard
    with tempfile.TemporaryDirectory(prefix="sensors_diff_signed_") as td:
        tdp = pathlib.Path(td)
        b_dir = tdp / "base_bundle"
        c_dir = tdp / "cand_bundle"
        export_sensors_bundle(base_single, b_dir, wave_name="v58-wave6")
        export_sensors_bundle(cand_live, c_dir, wave_name="v58-wave13")

        m_ok: Dict[str, Any] = {}
        b_ld = _load_compare_input(b_dir, side="base", verify_signed_inputs=True, audit_meta=m_ok)
        c_ld = _load_compare_input(c_dir, side="cand", verify_signed_inputs=True, audit_meta=m_ok)
        r_sok = compare_sensor_reports(
            b_ld, c_ld, label="signed_bundles_verified_compare",
            verify_signed_inputs=True,
            signed_inputs_verified=m_ok.get("signed_inputs_verified", 0),
            input_integrity_errors=m_ok.get("input_integrity_errors", []),
        )
        assertions_total += r_sok["checks_passed"] + r_sok["checks_failed"]
        scenarios_out["signed_bundles_verified_compare"] = {
            "verdict": r_sok["verdict"],
            "checks": r_sok["checks_passed"],
            "signed_verified": r_sok["signed_inputs_verified"],
        }
        if not (r_sok["overall_pass"] and r_sok["signed_inputs_verified"] == 2):
            failures.append(f"diff signed_bundles_verified_compare failed: {r_sok}")

        # Negative guard: 1-byte tamper in candidate signed bundle must fail closed SIGNED_INPUT_TAMPERED
        c_raw = bytearray((c_dir / "report.html").read_bytes())
        c_raw[-2] ^= 0x20
        (c_dir / "report.html").write_bytes(bytes(c_raw))
        m_bad: Dict[str, Any] = {}
        b_ld2 = _load_compare_input(b_dir, side="base", verify_signed_inputs=True, audit_meta=m_bad)
        c_ld2 = _load_compare_input(c_dir, side="cand", verify_signed_inputs=True, audit_meta=m_bad)
        r_sbad = compare_sensor_reports(
            b_ld2, c_ld2, label="reg_signed_compare_tampered_cand",
            verify_signed_inputs=True,
            signed_inputs_verified=m_bad.get("signed_inputs_verified", 0),
            input_integrity_errors=m_bad.get("input_integrity_errors", []),
        )
        assertions_total += r_sbad["checks_passed"] + r_sbad["checks_failed"]
        caught_s = (not r_sbad["overall_pass"]) and ("SIGNED_INPUT_TAMPERED" in r_sbad["blocking_reasons"])
        neg_guards["reg_signed_compare_tampered_cand"] = "CAUGHT" if caught_s else "MISSED"
        if not caught_s:
            failures.append(f"diff negative reg_signed_compare_tampered_cand was NOT caught: {r_sbad}")

    c_fail = len(failures)
    return {
        "schema": DIFF_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "diff-all",
        "verdict": "PASS" if c_fail == 0 else "REGRESSED",
        "overall_pass": c_fail == 0,
        "checks_passed": assertions_total if c_fail == 0 else max(0, assertions_total - c_fail),
        "checks_failed": c_fail,
        "assertions_total": assertions_total,
        "base_checks_passed": base_all["checks_passed"],
        "cand_checks_passed": base_all["checks_passed"],
        "scenarios": scenarios_out,
        "negative_guards": neg_guards,
        "blocking_reasons": list(failures),
        "failures": failures,
        "improvements": [],
        "warnings": [],
    }


# ---- Multi-Wave Read-Only Evolution Trend Engine (--trend / trend-all) ----

def _parse_labeled_trend_arg(spec: str) -> Tuple[str, pathlib.Path]:
    """Parse `[LABEL=]PATH` while keeping Windows drive letters (`C:\\...`) intact."""
    if "=" in spec:
        lbl, rest = spec.split("=", 1)
        if lbl.strip() and rest.strip():
            return lbl.strip(), pathlib.Path(rest.strip())
    p = pathlib.Path(spec)
    return p.stem, p


def _natural_wave_sort_key(label: str) -> Tuple[Tuple[int, Any], ...]:
    """Natural alphanumeric sort key so `v58-wave6 < v58-wave7 < v58-wave8 < v58-wave10`."""
    parts = re.split(r"(\d+)", str(label or ""))
    return tuple((0, int(tok)) if tok.isdigit() else (1, tok.lower()) for tok in parts if tok != "")


def _canonical_wave_key(label: str) -> str:
    """Canonical wave key for same-wave dual-source dedup (`V58_wave07` == `v58-wave7`)."""
    s = re.sub(r"[\s_]+", "-", str(label or "").strip().lower())
    s = re.sub(r"\d+", lambda m: str(int(m.group(0))), s)
    return s


def _load_single_trend_input(
    path: pathlib.Path,
    label_override: Optional[str] = None,
    *,
    verify_signed_inputs: bool = False,
    audit_meta: Optional[Dict[str, Any]] = None,
) -> Tuple[str, Dict[str, Any]]:
    """Load one `--trend` input (flat JSON or signed bundle dir / verdict.json) with optional 7-gate pre-verification."""
    if audit_meta is not None:
        audit_meta.setdefault("signed_inputs_verified", 0)
        audit_meta.setdefault("dedup_dropped", 0)
        audit_meta.setdefault("input_integrity_errors", [])

    bdir: Optional[pathlib.Path] = None
    vpath = path
    if path.is_dir() and not path.is_symlink():
        bdir = path
        vpath = path / "verdict.json"
    elif path.is_file() and not path.is_symlink() and path.name == "verdict.json":
        if (path.parent / "bundle_manifest.json").exists() or (path.parent / "SHA256SUMS.txt").exists():
            bdir = path.parent

    if bdir is not None and verify_signed_inputs:
        vres = verify_sensors_bundle(bdir, require_pass=False)
        if not vres.get("overall_pass"):
            top = (vres.get("failures") or ["bundle_verify_failed"])[0]
            err = f"SIGNED_INPUT_TAMPERED:{bdir.name}({top})"
            if audit_meta is not None:
                audit_meta["input_integrity_errors"].append(err)
            raise ValueError(err)
        if audit_meta is not None:
            audit_meta["signed_inputs_verified"] += 1

    obj = json.loads(vpath.read_text(encoding="utf-8"))
    lbl = label_override or ""
    if not lbl and bdir is not None:
        mp = bdir / "bundle_manifest.json"
        if mp.is_file() and not mp.is_symlink():
            try:
                mobj = json.loads(mp.read_text(encoding="utf-8"))
                if isinstance(mobj, dict) and str(mobj.get("wave_name") or "").strip():
                    lbl = str(mobj["wave_name"]).strip()
            except Exception:
                pass
        if not lbl:
            lbl = bdir.name
    if not lbl:
        lbl = str(obj.get("wave_name") or vpath.stem).strip() or vpath.stem
    return lbl, obj


def discover_trend_snapshots(
    trend_dir: pathlib.Path,
    *,
    verify_signed_inputs: bool = False,
    audit_meta: Optional[Dict[str, Any]] = None,
) -> List[Tuple[str, Dict[str, Any]]]:
    """Recursively discover valid Sensors/ARKit wave snapshots or signed bundle verdicts in natural wave order.

    Same-wave dual-source dedup strictly prefers verified signed bundles (priority=2) over flat JSON (priority=1).
    When `verify_signed_inputs=True`, every signed bundle under `trend_dir` undergoes 7-gate `verify_sensors_bundle()`
    first; any 1-byte tamper / corrupt manifest fails closed (`SIGNED_INPUT_TAMPERED`) and NEVER falls back to flat JSON.
    """
    if not trend_dir.is_dir() or trend_dir.is_symlink():
        raise ValueError(f"--trend-dir is not a valid directory: {trend_dir}")
    valid_schemas = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA}
    meta: Dict[str, Any] = audit_meta if audit_meta is not None else {}
    meta.setdefault("signed_inputs_verified", 0)
    meta.setdefault("dedup_dropped", 0)
    meta.setdefault("input_integrity_errors", [])

    # 1. Discover every signed bundle directory first so missing/corrupt verdict.json cannot be silently skipped.
    bundle_dirs: List[pathlib.Path] = []
    seen_bdirs: set[pathlib.Path] = set()
    for marker in ("bundle_manifest.json", "SHA256SUMS.txt"):
        for mp in sorted(trend_dir.rglob(marker)):
            if not mp.is_file() or mp.is_symlink():
                continue
            bd = mp.parent
            if bd.is_symlink() or bd in seen_bdirs:
                continue
            seen_bdirs.add(bd)
            bundle_dirs.append(bd)

    tampered_bundle_dirs: set[pathlib.Path] = set()
    verified_bundle_dirs: set[pathlib.Path] = set()
    for bd in sorted(bundle_dirs, key=lambda p: p.as_posix()):
        if verify_signed_inputs:
            vres = verify_sensors_bundle(bd, require_pass=False)
            if not vres.get("overall_pass"):
                top = (vres.get("failures") or ["bundle_verify_failed"])[0]
                meta["input_integrity_errors"].append(f"SIGNED_INPUT_TAMPERED:{bd.name}({top})")
                tampered_bundle_dirs.add(bd)
            else:
                verified_bundle_dirs.add(bd)
                meta["signed_inputs_verified"] += 1
        else:
            verified_bundle_dirs.add(bd)

    # 2. Collect candidate wave snapshots (priority=2 for signed bundle verdict.json, priority=1 for flat JSON).
    # Tuple: (priority, natural_key, posix_path, label, obj)
    by_wave: Dict[str, Tuple[int, Tuple[Tuple[int, Any], ...], str, str, Dict[str, Any]]] = {}
    for fp in sorted(trend_dir.rglob("*.json")):
        if not fp.is_file() or fp.is_symlink():
            continue
        if fp.name in ("bundle_manifest.json",) or fp.name.endswith("_SEALED_KEY.json"):
            continue
        is_bundle_verdict = (fp.name == "verdict.json") and (fp.parent in seen_bdirs)
        if is_bundle_verdict and fp.parent in tampered_bundle_dirs:
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict) or str(obj.get("schema") or "") not in valid_schemas:
            continue
        lbl = ""
        if is_bundle_verdict:
            mp = fp.parent / "bundle_manifest.json"
            if mp.is_file() and not mp.is_symlink():
                try:
                    mobj = json.loads(mp.read_text(encoding="utf-8"))
                    if isinstance(mobj, dict) and str(mobj.get("wave_name") or "").strip():
                        lbl = str(mobj["wave_name"]).strip()
                except Exception:
                    pass
            if not lbl:
                lbl = fp.parent.name
        if not lbl:
            lbl = str(obj.get("wave_name") or fp.stem).strip() or fp.stem
        prio = 2 if is_bundle_verdict else 1
        wkey = _canonical_wave_key(lbl)
        cand = (prio, _natural_wave_sort_key(lbl), fp.as_posix(), lbl, obj)
        prev = by_wave.get(wkey)
        if prev is None:
            by_wave[wkey] = cand
        else:
            meta["dedup_dropped"] += 1
            if prio > prev[0] or (prio == prev[0] and cand[2] < prev[2]):
                by_wave[wkey] = cand

    ordered = sorted(by_wave.values(), key=lambda item: (item[1], item[2]))
    return [(item[3], item[4]) for item in ordered]


def compute_sensors_trend(
    entries: Sequence[Tuple[str, Dict[str, Any]]],
    label: str = "trend",
    *,
    verify_signed_inputs: bool = False,
    signed_inputs_verified: int = 0,
    dedup_dropped: int = 0,
    input_integrity_errors: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Build chronological multi-wave Sensors/Compass/ARKit evolution ledger (`nx789j.sensors_arkit.trend.v1`).

    Fail-closed on any safety breach (non-readonly / LUN 5 / PII), signed-input integrity error,
    verdict regression (PASS->FAIL), SUID loss, QMI/bad/tx_err/ovf growth, dark-standby violation,
    or final wave FAIL. Allows healthy recovery transitions (e.g. v58-w6 Measure FAIL -> v58-w8 Measure PASS).
    """
    integ_errs = list(input_integrity_errors or [])
    if len(entries) < 2 and not integ_errs:
        raise ValueError(f"--trend requires at least 2 chronological wave reports, got {len(entries)}")

    points: List[Dict[str, Any]] = []
    regressions: List[Dict[str, str]] = []
    blocking: List[str] = []
    improvements: List[str] = []
    checks: List[Dict[str, Any]] = []
    safety_breaches = 0
    any_lun5 = False
    all_zero_pii = True
    valid_schemas = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA}

    def add_reg(code: str, detail: str) -> None:
        regressions.append({"code": code, "detail": detail})
        blocking.append(f"{code}: {detail}")

    for ierr in integ_errs:
        add_reg("SIGNED_INPUT_TAMPERED", ierr)

    for idx, (wave_lbl, obj) in enumerate(entries):
        if not isinstance(obj, dict):
            raise ValueError(f"Wave {wave_lbl!r} payload is not a JSON object")
        sch = str(obj.get("schema") or "")
        if sch not in valid_schemas:
            add_reg("TREND_SCHEMA_INVALID", f"{wave_lbl}: unsupported schema {sch!r}")
        ro_ok = obj.get("readonly") is not False
        lun5 = bool(obj.get("lun5_touched", False))
        pii_ok = obj.get("zero_pii_ok") is not False
        saf_ok = ro_ok and (not lun5) and pii_ok
        if lun5:
            any_lun5 = True
        if not pii_ok:
            all_zero_pii = False
        if not saf_ok:
            safety_breaches += 1
            add_reg("TREND_SAFETY_BREACH", f"{wave_lbl}: readonly={ro_ok} lun5={lun5} zero_pii={pii_ok}")

        rank = _verdict_rank(obj)
        ok = rank >= 2 and int(obj.get("checks_failed") or 0) == 0 and saf_ok
        c_pass = int(obj.get("checks_passed") or 0)
        c_fail = int(obj.get("checks_failed") or 0)
        p = obj.get("parsed") if isinstance(obj.get("parsed"), dict) else {}
        suids_n = sum(1 for s in REQUIRED_SUIDS if (p.get("suids") or {}).get(s, {}).get("discovered")) if p else None
        imu_r = p.get("imu_refs") if isinstance(p.get("imu_refs"), dict) else {}
        accel_hz = int(imu_r.get("accel_hz") or p.get("accel_hz") or 0) if p else None
        gyro_seq = int(p.get("gyro_seq") or 0) if p else None
        mag_c = int((p.get("suids") or {}).get("mag", {}).get("samples") or 0) if p else None
        dark = p.get("dark") if p else None
        sub_mask = p.get("sub_mask") if p else None
        qerr = int(p.get("qerr") or 0) if p else 0
        bad = int(p.get("bad") or 0) if p else 0
        tx_err = int(p.get("tx_err") or 0) if p else 0
        rpc_ovf = int((p.get("rpc") or {}).get("overflow_cnt") or 0) if p else 0

        if dark == 1 and (sub_mask or 0) != 0:
            add_reg("TREND_DARK_STANDBY_LEAK", f"{wave_lbl}: dark=1 sub={hex(sub_mask or 0)}")

        step_status = "BASELINE"
        if idx > 0:
            prev = points[-1]
            if rank < prev["rank"]:
                step_status = "REGRESSED"
                add_reg("TREND_VERDICT_REGRESSION", f"{prev['wave']}({prev['verdict']})->{wave_lbl}({obj.get('verdict')})")
            elif rank > prev["rank"]:
                step_status = "IMPROVED"
                improvements.append(f"VERDICT_RECOVERED({prev['wave']}->{wave_lbl})")
            else:
                step_status = "STEADY" if ok else "HOLD"
            if prev["suids_discovered"] is not None and suids_n is not None and suids_n < prev["suids_discovered"]:
                step_status = "REGRESSED"
                add_reg("TREND_SUID_LOSS", f"{prev['wave']}({prev['suids_discovered']}/5)->{wave_lbl}({suids_n}/5)")
            for fld, val, prev_val, code in (
                ("qerr", qerr, prev["qerr"], "TREND_QERR_GROWTH"),
                ("bad", bad, prev["bad"], "TREND_BAD_PKT_GROWTH"),
                ("tx_err", tx_err, prev["tx_err"], "TREND_TX_ERR_GROWTH"),
                ("rpc_ovf", rpc_ovf, prev["rpc_ovf"], "TREND_FASTRPC_OVF_GROWTH"),
            ):
                if val > prev_val:
                    step_status = "REGRESSED"
                    add_reg(code, f"{prev['wave']}({prev_val})->{wave_lbl}({val})")
            if prev["overall_pass"] and ok and c_pass > prev["checks_passed"]:
                if step_status == "STEADY":
                    step_status = "IMPROVED"
                improvements.append(f"ASSERTIONS_GREW({prev['wave']}:{prev['checks_passed']}->{wave_lbl}:{c_pass})")
            if prev["overall_pass"] and ok and c_pass < prev["checks_passed"] and prev["schema"] == sch and prev["mode"] == str(obj.get("mode") or ""):
                step_status = "REGRESSED"
                add_reg("TREND_ASSERTIONS_DROPPED", f"{prev['wave']}({prev['checks_passed']})->{wave_lbl}({c_pass})")

        points.append({
            "wave": wave_lbl,
            "schema": sch,
            "mode": str(obj.get("mode") or ""),
            "verdict": str(obj.get("verdict") or ("PASS" if ok else "FAIL")),
            "overall_pass": ok,
            "rank": rank,
            "checks_passed": c_pass,
            "checks_failed": c_fail,
            "suids_discovered": suids_n,
            "accel_hz": accel_hz,
            "gyro_seq": gyro_seq,
            "mag_c": mag_c,
            "dark": dark,
            "sub_mask": sub_mask,
            "qerr": qerr,
            "bad": bad,
            "tx_err": tx_err,
            "rpc_ovf": rpc_ovf,
            "safety_ok": saf_ok,
            "step_status": step_status,
        })

    if points and not points[-1]["overall_pass"]:
        add_reg("TREND_LATEST_WAVE_FAILED", f"latest wave {points[-1]['wave']} verdict={points[-1]['verdict']}")
    elif not points:
        add_reg("TREND_LATEST_WAVE_FAILED", "no valid waves survived signed-input verification")

    # Structured check entries
    checks.append({"name": "trend_min_2_waves", "ok": len(points) >= 2, "detail": f"waves={len(points)}"})
    checks.append({"name": "trend_zero_safety_breaches", "ok": safety_breaches == 0, "detail": f"breaches={safety_breaches}"})
    checks.append({
        "name": "trend_latest_wave_pass",
        "ok": bool(points and points[-1]["overall_pass"]),
        "detail": f"latest={points[-1]['wave']}({points[-1]['verdict']})" if points else "latest=none",
    })
    checks.append({"name": "trend_zero_regressions", "ok": len(regressions) == 0, "detail": f"regressions={len(regressions)} improvements={len(improvements)}"})
    if verify_signed_inputs or integ_errs:
        checks.append({
            "name": "trend_signed_inputs_integrity",
            "ok": len(integ_errs) == 0,
            "detail": (
                f"verified_bundles={signed_inputs_verified} dedup_dropped={dedup_dropped}"
                if not integ_errs
                else f"tampered={len(integ_errs)} ({integ_errs[0]})"
            ),
        })

    net_delta = (points[-1]["checks_passed"] - points[0]["checks_passed"]) if len(points) >= 2 else 0
    waves_pass = sum(1 for pt in points if pt["overall_pass"])
    waves_fail = len(points) - waves_pass
    overall_pass = len(points) >= 2 and len(regressions) == 0 and len(integ_errs) == 0 and safety_breaches == 0 and points[-1]["overall_pass"]
    c_pass = sum(1 for c in checks if c["ok"])
    c_fail = len(checks) - c_pass
    return {
        "schema": TREND_SCHEMA,
        "readonly": True,
        "lun5_touched": any_lun5,
        "zero_pii_ok": all_zero_pii,
        "mode": label,
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "overall_pass": overall_pass,
        "wave_count": len(points),
        "total_waves": len(points),
        "waves_pass": waves_pass,
        "waves_fail": waves_fail,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "net_assertions_delta": net_delta,
        "total_safety_breaches_ever": safety_breaches,
        "signed_inputs_verified": signed_inputs_verified,
        "dedup_dropped": dedup_dropped,
        "input_integrity_errors": integ_errs,
        "blocking_reasons": blocking,
        "regressions": regressions,
        "improvements": improvements,
        "failures": list(blocking),
        "warnings": [],
        "waves": [pt["wave"] for pt in points],
        "points": points,
        "checks": checks,
    }


def render_trend_csv(trend: Dict[str, Any]) -> str:
    """Render RFC-4180 pure-LF CSV evolution ledger for `--trend` / `trend.csv`."""
    cols = (
        "wave", "schema", "verdict", "overall_pass", "checks_passed", "checks_failed",
        "suids_discovered", "accel_hz", "gyro_seq", "mag_c", "dark", "qerr", "bad",
        "tx_err", "rpc_ovf", "safety_ok", "step_status",
    )

    def _cell(val: Any) -> str:
        s = "" if val is None else str(val)
        if any(ch in s for ch in (",", '"', "\n", "\r")):
            return '"' + s.replace('"', '""') + '"'
        return s

    lines = [",".join(cols)]
    for pt in (trend.get("points") or []):
        lines.append(",".join(_cell(pt.get(c)) for c in cols))
    return "\n".join(lines).replace("\r\n", "\n") + "\n"


def run_offline_trend_suite() -> Dict[str, Any]:
    """Run deterministic multi-wave trend suite (2 positive evolutions incl. v58-w6->w7->w8 + 4 tamper guards)."""
    w6_meas_fail = verify_sensor_snapshot(
        _mk_stats(sub="0x3", ind=3200, accel_c=1600, gyro_c=0, mag_c=885, mag_ut=None, imu_refs="(a=0@20,m=0@0)", rpc_rerr=1, rpc_pst="1/321"),
        profile="measure",
        extra_log="[CLIoHidInterface] Service for device with usage pair {65292, 5} is not ready\nAVFoundationErrorDomain Code=-11872",
    )
    w7_dark = verify_sensor_snapshot(
        _mk_stats(state="suspended", sub="0x0", dark=1, ind=7272, accel_c=6243, gyro_c=144, mag_c=885, mag_ut=None, rpc_rerr=1, rpc_pst="1/321"),
        profile="dark",
    )
    w8_meas_pass = verify_sensor_snapshot(
        _mk_stats(sub="0x3", ind=5200, accel_c=3100, gyro_c=1557, mag_c=885, mag_ut=None, accel_mg="(12,-998,45,a=3)", gyro_mrad="(11,-6,3,a=3,refs=1,seq=1557)", imu_refs="(a=1@100,m=0@0)", rpc_rerr=1, rpc_pst="1/321"),
        profile="measure",
        extra_log="Redwood motion Redwood gyro Redwood compass Redwood fusion",
    )

    all_cur = run_offline_single_suite("all")
    all_w2 = dict(all_cur, checks_passed=max(1, all_cur["checks_passed"] - 36))
    all_w3 = dict(all_cur, checks_passed=max(1, all_cur["checks_passed"] - 12))

    pos_cases = (
        ("v58_w6_to_w7_to_w8_measure_recovery", [("v58-wave6", w6_meas_fail), ("v58-wave7", w7_dark), ("v58-wave8", w8_meas_pass)]),
        ("steady_3wave_offline_all_growth", [("v58-wave2", all_w2), ("v58-wave3", all_w3), ("v58-wave5", all_cur)]),
    )

    w_suid_lost = verify_sensor_snapshot(_mk_stats(mag_missing=True), profile="any")
    w_dark_leak = verify_sensor_snapshot(_mk_stats(dark=1, sub="0x3"), profile="dark")
    w_lun5 = dict(w8_meas_pass, lun5_touched=True)

    neg_cases = (
        ("trend_reg_verdict_drop", [("v58-wave7", w7_dark), ("v58-wave8", w8_meas_pass), ("v58-bad", w6_meas_fail)]),
        ("trend_reg_safety_lun5_breach", [("v58-wave7", w7_dark), ("v58-bad-lun5", w_lun5)]),
        ("trend_reg_suid_lost", [("v58-wave7", w7_dark), ("v58-bad-suid", w_suid_lost)]),
        ("trend_reg_dark_sub_leak", [("v58-wave7", w7_dark), ("v58-bad-dark", w_dark_leak)]),
    )

    scenarios_out: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    failures: List[str] = []
    assertions_total = 0
    primary_points: List[Dict[str, Any]] = []

    for name, seq in pos_cases:
        r = compute_sensors_trend(seq, label=name)
        assertions_total += r["checks_passed"] + r["checks_failed"]
        if not primary_points:
            primary_points = r["points"]
        scenarios_out[name] = {
            "verdict": r["verdict"],
            "checks": r["checks_passed"],
            "waves": r["wave_count"],
            "net_delta": r["net_assertions_delta"],
        }
        if not r["overall_pass"]:
            failures.append(f"trend positive {name} failed: {r['blocking_reasons']}")

    for name, seq in neg_cases:
        r = compute_sensors_trend(seq, label=name)
        assertions_total += r["checks_passed"] + r["checks_failed"]
        caught = not r["overall_pass"]
        neg_guards[name] = "CAUGHT" if caught else "MISSED"
        if not caught:
            failures.append(f"trend negative {name} was NOT caught!")

    # Dual-source signed-preferred dedup & 7-gate --verify-signed-inputs tamper guard
    with tempfile.TemporaryDirectory(prefix="sensors_trend_dedup_") as td:
        tdp = pathlib.Path(td)
        clean_dir = tdp / "clean_dual"
        clean_dir.mkdir()
        (clean_dir / "v58-wave6.json").write_text(json.dumps(w6_meas_fail), encoding="utf-8", newline="\n")
        # Deliberately plant a stale flat JSON for v58-wave7 alongside a verified signed bundle for v58-wave7
        (clean_dir / "v58-wave7.json").write_text(json.dumps(w6_meas_fail), encoding="utf-8", newline="\n")
        export_sensors_bundle(w7_dark, clean_dir / "bundle_w7", wave_name="v58-wave7")
        export_sensors_bundle(w8_meas_pass, clean_dir / "bundle_w8", wave_name="v58-wave8")

        meta_ok: Dict[str, Any] = {}
        ent_ok = discover_trend_snapshots(clean_dir, verify_signed_inputs=True, audit_meta=meta_ok)
        r_dedup = compute_sensors_trend(
            ent_ok,
            label="trend_dir_signed_dedup_verified",
            verify_signed_inputs=True,
            signed_inputs_verified=meta_ok.get("signed_inputs_verified", 0),
            dedup_dropped=meta_ok.get("dedup_dropped", 0),
            input_integrity_errors=meta_ok.get("input_integrity_errors", []),
        )
        dedup_ok = (
            r_dedup["overall_pass"]
            and r_dedup["waves"] == ["v58-wave6", "v58-wave7", "v58-wave8"]
            and r_dedup["signed_inputs_verified"] == 2
            and r_dedup["dedup_dropped"] == 1
        )
        assertions_total += r_dedup["checks_passed"] + r_dedup["checks_failed"]
        scenarios_out["trend_dir_signed_dedup_verified"] = {
            "verdict": r_dedup["verdict"],
            "checks": r_dedup["checks_passed"],
            "waves": r_dedup["wave_count"],
            "signed_verified": r_dedup["signed_inputs_verified"],
            "dedup_dropped": r_dedup["dedup_dropped"],
        }
        if not dedup_ok:
            failures.append(f"trend_dir_signed_dedup_verified failed: {r_dedup}")

        # Negative guard: 1-byte tamper in signed bundle_w7 must fail closed (NEVER fall back to flat v58-wave7.json!)
        tamper_dir = tdp / "tamper_dual"
        tamper_dir.mkdir()
        (tamper_dir / "v58-wave6.json").write_text(json.dumps(w6_meas_fail), encoding="utf-8", newline="\n")
        (tamper_dir / "v58-wave7.json").write_text(json.dumps(w7_dark), encoding="utf-8", newline="\n")
        export_sensors_bundle(w7_dark, tamper_dir / "bundle_w7", wave_name="v58-wave7")
        export_sensors_bundle(w8_meas_pass, tamper_dir / "bundle_w8", wave_name="v58-wave8")
        vraw = bytearray((tamper_dir / "bundle_w7" / "report.html").read_bytes())
        vraw[-2] ^= 0x20
        (tamper_dir / "bundle_w7" / "report.html").write_bytes(bytes(vraw))

        meta_bad: Dict[str, Any] = {}
        ent_bad = discover_trend_snapshots(tamper_dir, verify_signed_inputs=True, audit_meta=meta_bad)
        r_tbad = compute_sensors_trend(
            ent_bad,
            label="trend_reg_tampered_signed_bundle",
            verify_signed_inputs=True,
            signed_inputs_verified=meta_bad.get("signed_inputs_verified", 0),
            dedup_dropped=meta_bad.get("dedup_dropped", 0),
            input_integrity_errors=meta_bad.get("input_integrity_errors", []),
        )
        assertions_total += r_tbad["checks_passed"] + r_tbad["checks_failed"]
        tamper_caught = (not r_tbad["overall_pass"]) and any("SIGNED_INPUT_TAMPERED" in b for b in r_tbad["blocking_reasons"])
        neg_guards["trend_reg_tampered_signed_bundle"] = "CAUGHT" if tamper_caught else "MISSED"
        if not tamper_caught:
            failures.append(f"trend negative trend_reg_tampered_signed_bundle was NOT caught: {r_tbad}")

    c_fail = len(failures)
    return {
        "schema": TREND_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "trend-all",
        "verdict": "PASS" if c_fail == 0 else "REGRESSED",
        "overall_pass": c_fail == 0,
        "wave_count": len(primary_points),
        "total_waves": len(primary_points),
        "waves_pass": sum(1 for pt in primary_points if pt["overall_pass"]),
        "waves_fail": sum(1 for pt in primary_points if not pt["overall_pass"]),
        "checks_passed": assertions_total if c_fail == 0 else max(0, assertions_total - c_fail),
        "checks_failed": c_fail,
        "assertions_total": assertions_total,
        "net_assertions_delta": (primary_points[-1]["checks_passed"] - primary_points[0]["checks_passed"]) if primary_points else 0,
        "total_safety_breaches_ever": 0,
        "blocking_reasons": list(failures),
        "regressions": [],
        "improvements": ["v58-wave6->v58-wave8: Measure/ARKit FAIL->PASS"],
        "scenarios": scenarios_out,
        "negative_guards": neg_guards,
        "waves": [pt["wave"] for pt in primary_points],
        "points": primary_points,
        "failures": failures,
        "warnings": [],
    }


# ---- Live COM7 Strict Read-Only Collection (with Bounded Transient Retry) ----

def is_transient_com7_error(
    rc: int,
    stdout: str,
    stderr: str,
    timed_out: bool = False,
) -> bool:
    """Return True ONLY for transient serial-busy/timeout/transport errors; NEVER retry bad CLI/RO guards."""
    if timed_out:
        return True
    blob = ((stderr or "") + "\n" + (stdout or "")).lower()
    non_transient = (
        "syntaxerror",
        "indentationerror",
        "modulenotfounderror",
        "importerror",
        "filenotfounderror",
        "no such file or directory",
        "unrecognized arguments",
        "invalid choice",
        "refusing",
        "readonly guard",
    )
    if any(tok in blob for tok in non_transient):
        return False
    if not blob.strip():
        return True
    transient_tokens = (
        "busy",
        "access is denied",
        "permissionerror",
        "serialexception",
        "clearcommerror",
        "timed out",
        "timeout",
        "hotr",
        "crc",
        "eof",
        "broken pipe",
        "disconnected",
        "in use",
        "device not ready",
    )
    return rc != 0 and any(tok in blob for tok in transient_tokens)


def validate_com7_retry_args(com7_retries: int, retry_delay_ms: int) -> None:
    if com7_retries < 0 or com7_retries > 3:
        raise ValueError(f"--com7-retries must be in [0, 3], got {com7_retries}")
    if retry_delay_ms < 0 or retry_delay_ms > 5000:
        raise ValueError(f"--retry-delay-ms must be in [0, 5000], got {retry_delay_ms}")


def run_hot_readonly_ex(
    port: str,
    hot_py: pathlib.Path,
    cmd_tokens: Sequence[str],
    timeout_s: int = 15,
    com7_retries: int = 0,
    retry_delay_ms: int = 250,
) -> Tuple[str, int, int]:
    """Run one strictly read-only hot.py query with bounded transient retry; returns (stdout, attempts, retries_used)."""
    assert_valid_serial_port(port)
    assert_readonly_command(cmd_tokens)
    validate_com7_retry_args(com7_retries, retry_delay_ms)
    if not hot_py.is_file():
        raise RuntimeError(f"hot.py not found: {hot_py}")

    if cmd_tokens[0] == "sysctl":
        key = cmd_tokens[-1]
        argv = [sys.executable, str(hot_py), "--port", port, "sysctl", key]
    else:
        argv = [sys.executable, str(hot_py), "--port", port, "run", " ".join(cmd_tokens)]

    last_err = ""
    for attempt in range(1, com7_retries + 2):
        timed_out = False
        rc = 0
        out_s = ""
        err_s = ""
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s)
            rc = proc.returncode
            out_s = proc.stdout or ""
            err_s = proc.stderr or ""
            if rc == 0 and out_s.strip():
                return out_s, attempt, attempt - 1
            if rc == 0 and not out_s.strip():
                last_err = f"hot.py readonly query returned empty output on {port}"
                rc = 1
            else:
                last_err = f"hot.py readonly query failed (rc={rc}): {(err_s or out_s).strip()[:200]}"
        except subprocess.TimeoutExpired:
            timed_out = True
            rc = 124
            last_err = f"hot.py readonly query timed out (>{timeout_s}s) on {port}"

        if attempt <= com7_retries and is_transient_com7_error(rc, out_s, err_s, timed_out=timed_out):
            if retry_delay_ms > 0:
                time.sleep(min(5.0, (retry_delay_ms * attempt) / 1000.0))
            continue
        raise RuntimeError(f"{last_err} (attempts={attempt}, retries={attempt - 1})")
    raise RuntimeError(last_err or "hot.py readonly query failed")


def run_hot_readonly(
    port: str,
    hot_py: pathlib.Path,
    cmd_tokens: Sequence[str],
    timeout_s: int = 15,
    com7_retries: int = 0,
    retry_delay_ms: int = 250,
) -> str:
    out, _, _ = run_hot_readonly_ex(
        port, hot_py, cmd_tokens, timeout_s=timeout_s,
        com7_retries=com7_retries, retry_delay_ms=retry_delay_ms,
    )
    return out


def run_live_com7(
    port: str,
    hot_py: pathlib.Path,
    timeout_s: int = 15,
    profile: str = "any",
    com7_retries: int = 0,
    retry_delay_ms: int = 250,
) -> Dict[str, Any]:
    raw, attempts, retries_used = run_hot_readonly_ex(
        port, hot_py, ("sysctl", "-n", "hw.nx789j_sensor_stats"),
        timeout_s=timeout_s, com7_retries=com7_retries, retry_delay_ms=retry_delay_ms,
    )
    res = verify_sensor_snapshot(raw, profile=profile)
    res["mode"] = "live-com7"
    res["port"] = port
    res["com7_attempts"] = attempts
    res["com7_retries_used"] = retries_used
    res["com7_transport"] = {
        "port": port,
        "retries_configured": com7_retries,
        "attempts": attempts,
        "retries_used": retries_used,
        "retried": retries_used > 0,
    }
    return res


def run_live_com7_series(
    port: str,
    hot_py: pathlib.Path,
    count: int,
    interval_ms: int = 500,
    timeout_s: int = 15,
    com7_retries: int = 0,
    retry_delay_ms: int = 250,
) -> Dict[str, Any]:
    if count < 2 or count > 60:
        raise ValueError(f"--com7-series must be in [2, 60], got {count}")
    if interval_ms < 10 or interval_ms > 30000:
        raise ValueError(f"--interval-ms must be in [10, 30000], got {interval_ms}")
    validate_com7_retry_args(com7_retries, retry_delay_ms)
    samples: List[Dict[str, Any]] = []
    total_attempts = 0
    total_retries = 0
    for i in range(count):
        raw, att, ru = run_hot_readonly_ex(
            port, hot_py, ("sysctl", "-n", "hw.nx789j_sensor_stats"),
            timeout_s=timeout_s, com7_retries=com7_retries, retry_delay_ms=retry_delay_ms,
        )
        total_attempts += att
        total_retries += ru
        samples.append({"index": i, "raw": raw, "profile": "any", "ts_ms": int(time.monotonic() * 1000)})
        if i + 1 < count:
            time.sleep(interval_ms / 1000.0)
    res = verify_sensor_series(samples, scenario_name="live-com7-series")
    res["port"] = port
    res["com7_attempts"] = total_attempts
    res["com7_retries_used"] = total_retries
    res["com7_transport"] = {
        "port": port,
        "retries_configured": com7_retries,
        "attempts": total_attempts,
        "retries_used": total_retries,
        "retried": total_retries > 0,
    }
    return res


# ---- Self-Contained Read-Only Tamper-Evident Signed Archive Bundle ----

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_safe_bundle_relpath(rel_path: str) -> bool:
    """Reject empty paths, traversal (`..`), absolute paths, backslashes, or Windows drive letters."""
    if not rel_path or rel_path.startswith("/") or "\\" in rel_path or ":" in rel_path:
        return False
    parts = pathlib.PurePosixPath(rel_path).parts
    if not parts or any(p in ("", ".", "..") for p in parts):
        return False
    return True


def export_sensors_bundle(
    report: Dict[str, Any],
    bundle_dir: pathlib.Path,
    wave_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Export pure-LF signed archive bundle (verdict.json, report.{html,md}, bundle_manifest.json, SHA256SUMS.txt)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    rep_bytes = (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    html_bytes = render_report_html(report).encode("utf-8")
    md_bytes = render_report_markdown(report).encode("utf-8")

    files_to_write: List[Tuple[str, bytes]] = [
        ("verdict.json", rep_bytes),
        ("report.html", html_bytes),
        ("report.md", md_bytes),
    ]
    if report.get("schema") == TREND_SCHEMA and isinstance(report.get("points"), list) and report.get("points"):
        files_to_write.append(("trend.csv", render_trend_csv(report).encode("utf-8")))
    artifacts: List[Dict[str, Any]] = []
    for rel, raw in files_to_write:
        (bundle_dir / rel).write_bytes(raw)
        artifacts.append({"path": rel, "bytes": len(raw), "sha256": _sha256_bytes(raw)})

    readonly_ok = report.get("readonly") is not False
    lun5_touched = bool(report.get("lun5_touched", False))
    zero_pii_ok = report.get("zero_pii_ok") is not False
    safety_ok = readonly_ok and (not lun5_touched) and zero_pii_ok
    overall_pass = bool(report.get("overall_pass"))

    manifest: Dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "readonly": True,
        "lun5_touched": lun5_touched,
        "zero_pii_ok": zero_pii_ok,
        "safety_invariants_ok": safety_ok,
        "wave_name": wave_name or str(report.get("wave_name") or "latest"),
        "report_schema": str(report.get("schema") or VERIFY_SCHEMA),
        "mode": str(report.get("mode") or "unknown"),
        "verdict": str(report.get("verdict") or ("PASS" if overall_pass else "FAIL")),
        "overall_pass": overall_pass,
        "checks_passed": int(report.get("checks_passed") or 0),
        "checks_failed": int(report.get("checks_failed") or 0),
        "artifact_count": len(artifacts) + 1,  # includes bundle_manifest.json
        "artifacts": artifacts,
    }
    man_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    (bundle_dir / "bundle_manifest.json").write_bytes(man_bytes)

    sum_entries = sorted(
        [(a["path"], a["sha256"]) for a in artifacts]
        + [("bundle_manifest.json", _sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    sums_text = "".join(f"{h}  {p}\n" for p, h in sum_entries)
    (bundle_dir / "SHA256SUMS.txt").write_text(sums_text, encoding="utf-8", newline="\n")
    return manifest


def verify_sensors_bundle(
    bundle_dir: pathlib.Path,
    require_pass: bool = False,
) -> Dict[str, Any]:
    """Strictly read-only 8-check anti-tamper auditor (`nx789j.sensors_arkit.bundle_verify.v1`)."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def add_chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    core_files = ("verdict.json", "report.html", "report.md", "bundle_manifest.json", "SHA256SUMS.txt")
    dir_ok = bundle_dir.is_dir() and not bundle_dir.is_symlink()
    root_res = bundle_dir.resolve() if dir_ok else None

    # 1. Core files & manifest structure
    man: Dict[str, Any] = {}
    man_ok = False
    missing_core: List[str] = []
    if dir_ok:
        missing_core = [f for f in core_files if not (bundle_dir / f).is_file()]
        mp = bundle_dir / "bundle_manifest.json"
        if mp.is_file() and not mp.is_symlink():
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                man_ok = (
                    isinstance(man, dict)
                    and man.get("schema") == BUNDLE_SCHEMA
                    and man.get("readonly") is True
                    and isinstance(man.get("artifacts"), list)
                    and len(man.get("artifacts", [])) >= 3
                )
            except Exception:
                man_ok = False
    add_chk(
        "bundle_manifest_and_core_valid",
        dir_ok and man_ok and len(missing_core) == 0,
        f"dir_ok={dir_ok} manifest_ok={man_ok} missing_core={missing_core}",
    )

    # 2. Cryptographic SHA256SUMS.txt + path-traversal guard + manifest bijection
    sums_errs: List[str] = []
    man_errs: List[str] = []
    listed_sums: Dict[str, str] = {}
    sums_path = bundle_dir / "SHA256SUMS.txt"
    if dir_ok and sums_path.is_file() and not sums_path.is_symlink():
        lines = [ln for ln in sums_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        if not lines:
            sums_errs.append("EMPTY_SHA256SUMS")
        for ln in lines:
            parts = ln.split("  ", 1)
            if len(parts) != 2:
                sums_errs.append(f"MALFORMED:{ln[:48]}")
                continue
            exp_hex, rel = parts[0].strip().lower(), parts[1].strip()
            if not re.fullmatch(r"[0-9a-f]{64}", exp_hex):
                sums_errs.append(f"BAD_HEX:{rel}")
                continue
            if not _is_safe_bundle_relpath(rel):
                sums_errs.append(f"UNSAFE_PATH:{rel}")
                continue
            if rel in listed_sums:
                sums_errs.append(f"DUPLICATE:{rel}")
                continue
            listed_sums[rel] = exp_hex
            target = bundle_dir / rel
            if target.is_symlink() or not target.is_file():
                sums_errs.append(f"MISSING_OR_SYMLINK:{rel}")
                continue
            if root_res is not None and root_res not in target.resolve().parents:
                sums_errs.append(f"PATH_ESCAPE:{rel}")
                continue
            if _sha256_bytes(target.read_bytes()) != exp_hex:
                sums_errs.append(f"SHA256_MISMATCH:{rel}")
        if "bundle_manifest.json" not in listed_sums:
            sums_errs.append("MANIFEST_NOT_SIGNED")
    else:
        sums_errs.append("MISSING_SHA256SUMS_TXT")

    if dir_ok and man_ok:
        man_paths = set()
        for art in man.get("artifacts", []):
            if not isinstance(art, dict):
                man_errs.append("BAD_ART_ENTRY")
                continue
            rel = str(art.get("path") or "")
            if not _is_safe_bundle_relpath(rel):
                man_errs.append(f"UNSAFE_ART_PATH:{rel}")
                continue
            man_paths.add(rel)
            fp = bundle_dir / rel
            if fp.is_symlink() or not fp.is_file():
                man_errs.append(f"MISSING_ART:{rel}")
                continue
            raw = fp.read_bytes()
            if len(raw) != int(art.get("bytes") or -1) or _sha256_bytes(raw) != str(art.get("sha256") or "").lower():
                man_errs.append(f"ART_MISMATCH:{rel}")
        expected_sum_keys = man_paths | {"bundle_manifest.json"}
        if set(listed_sums.keys()) != expected_sum_keys:
            man_errs.append(f"BIJECTION_DRIFT(sums={len(listed_sums)},man={len(expected_sum_keys)})")
        if int(man.get("artifact_count") or -1) != len(expected_sum_keys):
            man_errs.append("ARTIFACT_COUNT_MISMATCH")
    else:
        man_errs.append("MANIFEST_INVALID")

    add_chk(
        "sha256sums_and_manifest_verified",
        len(sums_errs) == 0 and len(man_errs) == 0,
        f"sums_errs={sums_errs[:4]} man_errs={man_errs[:4]}",
    )

    # 3. Zero untracked rogue files & zero symlinks
    untracked: List[str] = []
    symlinks: List[str] = []
    if dir_ok:
        for fp in sorted(bundle_dir.rglob("*")):
            rel = fp.relative_to(bundle_dir).as_posix()
            if fp.is_symlink():
                symlinks.append(rel)
                continue
            if not fp.is_file() or rel == "SHA256SUMS.txt":
                continue
            if rel not in listed_sums:
                untracked.append(rel)
    add_chk(
        "no_untracked_files_or_symlinks",
        dir_ok and len(untracked) == 0 and len(symlinks) == 0,
        f"untracked={untracked[:4]} symlinks={symlinks[:4]}",
    )

    # 4. Pure LF (CR=0) across all text artifacts
    cr_files: List[str] = []
    text_exts = {".json", ".html", ".md", ".txt", ".csv"}
    if dir_ok:
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and not fp.is_symlink() and fp.suffix.lower() in text_exts:
                if b"\r" in fp.read_bytes():
                    cr_files.append(fp.relative_to(bundle_dir).as_posix())
    add_chk(
        "pure_lf_all_text_artifacts",
        dir_ok and len(cr_files) == 0,
        f"cr_files={cr_files[:4]}",
    )

    # 5. HTML zero-CDN & XSS safety
    html_issues: List[str] = []
    html_cnt = 0
    if dir_ok:
        for fp in sorted(bundle_dir.rglob("*.html")):
            if not fp.is_file() or fp.is_symlink():
                continue
            html_cnt += 1
            rel = fp.relative_to(bundle_dir).as_posix()
            txt = fp.read_text(encoding="utf-8", errors="replace")
            low = txt.lower()
            if not txt.startswith("<!DOCTYPE html>"):
                html_issues.append(f"{rel}:missing_doctype")
            if "http://" in low or "https://" in low:
                html_issues.append(f"{rel}:external_url")
            if "<script" in low:
                html_issues.append(f"{rel}:script_tag")
    add_chk(
        "html_zero_cdn_and_xss_safe",
        dir_ok and html_cnt >= 1 and len(html_issues) == 0,
        f"html_checked={html_cnt} issues={html_issues[:4]}",
    )

    # 6. JSON contracts readonly & zero forbidden hardware / PII leaks
    json_issues: List[str] = []
    verdict_obj: Dict[str, Any] = {}
    valid_rep_schemas = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA, HAPTIC_SCHEMA, DIFF_SCHEMA, TREND_SCHEMA}
    if dir_ok:
        for fp in sorted(bundle_dir.rglob("*.json")):
            if not fp.is_file() or fp.is_symlink():
                continue
            rel = fp.relative_to(bundle_dir).as_posix()
            try:
                obj = json.loads(fp.read_text(encoding="utf-8"))
                if not isinstance(obj, dict) or obj.get("readonly") is False:
                    json_issues.append(f"{rel}:not_readonly")
                if rel == "verdict.json":
                    verdict_obj = obj
                    if obj.get("schema") not in valid_rep_schemas:
                        json_issues.append(f"verdict.json:bad_schema({obj.get('schema')})")
                    if obj.get("lun5_touched") is True:
                        json_issues.append("verdict.json:lun5_touched")
                    if obj.get("zero_pii_ok") is False:
                        json_issues.append("verdict.json:zero_pii_false")
            except Exception as exc:
                json_issues.append(f"{rel}:parse_err({exc})")
    add_chk(
        "json_contracts_readonly_and_zero_pii",
        dir_ok and bool(verdict_obj) and len(json_issues) == 0,
        f"verdict_schema={verdict_obj.get('schema')} issues={json_issues[:4]}",
    )

    # 7. Safety invariants & optional --require-pass verdict gate
    saf_ok = bool(man.get("safety_invariants_ok")) and (man.get("lun5_touched") is not True) and (man.get("zero_pii_ok") is not False) if man_ok else False
    man_pass = bool(man.get("overall_pass")) if man_ok else False
    ver_pass = bool(verdict_obj.get("overall_pass")) if verdict_obj else False
    gate_ok = saf_ok and ((man_pass and ver_pass) if require_pass else True)
    add_chk(
        "safety_invariants_and_verdict_gate",
        gate_ok,
        f"safety_ok={saf_ok} man_pass={man_pass} ver_pass={ver_pass} require_pass={require_pass}",
    )

    # 8. Cross-artifact verdict.json <-> trend.csv semantic parity (catches forged re-signed CSV drift)
    csv_path = bundle_dir / "trend.csv" if dir_ok else None
    is_trend_with_pts = (
        isinstance(verdict_obj, dict)
        and verdict_obj.get("schema") == TREND_SCHEMA
        and isinstance(verdict_obj.get("points"), list)
        and len(verdict_obj["points"]) > 0
    )
    if not dir_ok or not verdict_obj:
        add_chk("bundle_trend_csv_semantic_match", False, "verdict_unavailable")
    elif is_trend_with_pts:
        csv_errs: List[str] = []
        if csv_path is None or csv_path.is_symlink() or not csv_path.is_file():
            csv_errs.append("MISSING_TREND_CSV")
        else:
            raw_csv = csv_path.read_bytes()
            if b"\r" in raw_csv:
                csv_errs.append("CSV_CR_FOUND")
            try:
                got_rows = list(csv.reader(io.StringIO(raw_csv.decode("utf-8"))))
                exp_rows = list(csv.reader(io.StringIO(render_trend_csv(verdict_obj))))
                if not got_rows or got_rows[0] != exp_rows[0]:
                    csv_errs.append("CSV_HEADER_MISMATCH")
                elif len(got_rows) != len(exp_rows):
                    csv_errs.append(f"CSV_ROW_COUNT_MISMATCH(got={len(got_rows) - 1},exp={len(exp_rows) - 1})")
                else:
                    for ridx in range(1, len(exp_rows)):
                        if got_rows[ridx] != exp_rows[ridx]:
                            csv_errs.append(f"CSV_ROW_{ridx}_SEMANTIC_DRIFT")
                            break
            except Exception as exc:
                csv_errs.append(f"CSV_PARSE_ERR({exc})")
        add_chk(
            "bundle_trend_csv_semantic_match",
            len(csv_errs) == 0,
            f"rows={len(verdict_obj['points'])} exact parity" if not csv_errs else "; ".join(csv_errs[:3]),
        )
    else:
        rogue_csv = csv_path is not None and csv_path.exists()
        add_chk(
            "bundle_trend_csv_semantic_match",
            not rogue_csv,
            "unexpected trend.csv in non-trend bundle" if rogue_csv else "not applicable (non-trend bundle)",
        )

    c_pass = sum(1 for c in checks if c["ok"])
    c_fail = len(checks) - c_pass
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "verify-bundle",
        "bundle_dir": str(bundle_dir),
        "wave_name": man.get("wave_name") if man_ok else None,
        "verdict": "PASS" if c_fail == 0 else "FAIL",
        "overall_pass": c_fail == 0,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "artifact_count": int(man.get("artifact_count") or 0) if man_ok else 0,
        "failures": failures,
        "warnings": [],
        "checks": checks,
    }


def _resign_bundle_for_tamper_test(bundle_dir: pathlib.Path) -> None:
    """Helper used ONLY by offline anti-tamper self-tests to prove CRLF/XSS guards fire even if re-signed."""
    man = json.loads((bundle_dir / "bundle_manifest.json").read_text(encoding="utf-8"))
    new_arts = []
    for art in man["artifacts"]:
        rel = art["path"]
        raw = (bundle_dir / rel).read_bytes()
        new_arts.append({"path": rel, "bytes": len(raw), "sha256": _sha256_bytes(raw)})
    man["artifacts"] = new_arts
    man_bytes = (json.dumps(man, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    (bundle_dir / "bundle_manifest.json").write_bytes(man_bytes)
    entries = sorted(
        [(a["path"], a["sha256"]) for a in new_arts] + [("bundle_manifest.json", _sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    (bundle_dir / "SHA256SUMS.txt").write_text("".join(f"{h}  {p}\n" for p, h in entries), encoding="utf-8", newline="\n")


def run_offline_bundle_suite() -> Dict[str, Any]:
    """Run deterministic signed-bundle export + 7-check anti-tamper self-test suite (4 positive + 7 tamper traps)."""
    scenarios_out: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    failures: List[str] = []
    assertions_total = 0

    with tempfile.TemporaryDirectory(prefix="nx789j_sensors_bundle_ci_") as td:
        root = pathlib.Path(td)

        # 5 positive signed bundles across all 5 verifier report schemas (5 * 7 = 35 checks)
        pos_reports = (
            ("bundle_verify_all", run_offline_single_suite("all")),
            ("bundle_series_all", run_offline_series_suite()),
            ("bundle_serial_all", run_offline_serial_suite()),
            ("bundle_diff_all", run_offline_diff_suite()),
            ("bundle_trend_all", run_offline_trend_suite()),
        )
        for sname, rep in pos_reports:
            bdir = root / sname
            export_sensors_bundle(rep, bdir, wave_name="v58-wave4-ci")
            vres = verify_sensors_bundle(bdir, require_pass=True)
            assertions_total += vres["checks_passed"] + vres["checks_failed"]
            scenarios_out[sname] = {
                "verdict": vres["verdict"],
                "checks": vres["checks_passed"],
                "artifacts": vres["artifact_count"],
            }
            if not vres["overall_pass"]:
                failures.append(f"positive bundle {sname} failed: {vres['failures']}")

        # Archive of a real FAIL verdict must pass cryptographic integrity (require_pass=False)
        fail_rep = run_offline_single_suite("fault-qerr-spike")
        fail_bdir = root / "bundle_fail_archive"
        export_sensors_bundle(fail_rep, fail_bdir, wave_name="v58-fail-archive")
        vres_fail_ok = verify_sensors_bundle(fail_bdir, require_pass=False)
        assertions_total += vres_fail_ok["checks_passed"] + vres_fail_ok["checks_failed"]
        scenarios_out["bundle_fail_verdict_integrity"] = {
            "verdict": vres_fail_ok["verdict"],
            "checks": vres_fail_ok["checks_passed"],
            "artifacts": vres_fail_ok["artifact_count"],
        }
        if not vres_fail_ok["overall_pass"]:
            failures.append(f"fail-archive integrity failed: {vres_fail_ok['failures']}")

        # 7 independent anti-tamper negative traps (ALL must be CAUGHT)
        base_rep = pos_reports[0][1]

        def _check_trap(tname: str, res: Dict[str, Any], expect_failed_check: str) -> None:
            nonlocal assertions_total
            assertions_total += 1
            failed_names = {c["name"] for c in res.get("checks", []) if not c.get("ok")}
            caught = (not res["overall_pass"]) and (expect_failed_check in failed_names)
            neg_guards[tname] = "CAUGHT" if caught else "MISSED"
            if not caught:
                failures.append(f"tamper trap {tname} MISSED (expected {expect_failed_check}, failed={sorted(failed_names)})")

        # Trap 1: 1-byte tamper in verdict.json
        t1 = root / "trap_1byte"
        export_sensors_bundle(base_rep, t1)
        raw1 = bytearray((t1 / "verdict.json").read_bytes())
        raw1[2] ^= 0x20
        (t1 / "verdict.json").write_bytes(bytes(raw1))
        _check_trap("tamper_1byte_verdict_json", verify_sensors_bundle(t1, require_pass=True), "sha256sums_and_manifest_verified")

        # Trap 2: Rogue untracked file dropped into bundle
        t2 = root / "trap_rogue"
        export_sensors_bundle(base_rep, t2)
        (t2 / "rogue.txt").write_text("untracked\n", encoding="utf-8", newline="\n")
        _check_trap("tamper_rogue_untracked_file", verify_sensors_bundle(t2, require_pass=True), "no_untracked_files_or_symlinks")

        # Trap 3: Re-signed CRLF injection in report.md
        t3 = root / "trap_crlf"
        export_sensors_bundle(base_rep, t3)
        (t3 / "report.md").write_bytes((t3 / "report.md").read_bytes().replace(b"\n", b"\r\n"))
        _resign_bundle_for_tamper_test(t3)
        _check_trap("tamper_resigned_crlf_injection", verify_sensors_bundle(t3, require_pass=True), "pure_lf_all_text_artifacts")

        # Trap 4: Re-signed HTML <script> + external URL injection
        t4 = root / "trap_html_xss"
        export_sensors_bundle(base_rep, t4)
        (t4 / "report.html").write_text(
            (t4 / "report.html").read_text(encoding="utf-8") + "<script>alert(1)</script>https://evil.example/\n",
            encoding="utf-8", newline="\n",
        )
        _resign_bundle_for_tamper_test(t4)
        _check_trap("tamper_resigned_html_script_cdn", verify_sensors_bundle(t4, require_pass=True), "html_zero_cdn_and_xss_safe")

        # Trap 5: Path traversal entry in SHA256SUMS.txt
        t5 = root / "trap_traversal"
        export_sensors_bundle(base_rep, t5)
        (t5 / "SHA256SUMS.txt").write_text(
            (t5 / "SHA256SUMS.txt").read_text(encoding="utf-8") + ("0" * 64) + "  ../escape.txt\n",
            encoding="utf-8", newline="\n",
        )
        _check_trap("tamper_path_traversal_sums", verify_sensors_bundle(t5, require_pass=True), "sha256sums_and_manifest_verified")

        # Trap 6: FAIL verdict bundle rejected under --require-pass
        _check_trap("tamper_fail_bundle_require_pass", verify_sensors_bundle(fail_bdir, require_pass=True), "safety_invariants_and_verdict_gate")

        # Trap 7: Missing bundle directory
        _check_trap("tamper_missing_bundle_dir", verify_sensors_bundle(root / "does_not_exist", require_pass=True), "bundle_manifest_and_core_valid")

        # Trap 8: Re-signed trend.csv semantic drift vs verdict.json (must be caught by Gate 8 even when hashes match!)
        t8 = root / "trap_resigned_csv_drift"
        export_sensors_bundle(pos_reports[4][1], t8, wave_name="v58-wave8-csv-drift")
        csv_txt = (t8 / "trend.csv").read_text(encoding="utf-8")
        assert ",FAIL,False," in csv_txt, "expected FAIL row in trend-all CSV fixture"
        (t8 / "trend.csv").write_text(csv_txt.replace(",FAIL,False,", ",PASS,True,", 1), encoding="utf-8", newline="\n")
        _resign_bundle_for_tamper_test(t8)
        _check_trap("tamper_resigned_trend_csv_semantic_drift", verify_sensors_bundle(t8, require_pass=True), "bundle_trend_csv_semantic_match")

    c_fail = len(failures)
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "bundle-all",
        "verdict": "PASS" if c_fail == 0 else "FAIL",
        "overall_pass": c_fail == 0,
        "checks_passed": assertions_total if c_fail == 0 else max(0, assertions_total - c_fail),
        "checks_failed": c_fail,
        "assertions_total": assertions_total,
        "scenarios": scenarios_out,
        "negative_guards": neg_guards,
        "failures": failures,
        "warnings": [],
    }


# ---- Zero-CDN Offline HTML5 & Markdown Diagnostic Reports ----

def _svg_imu_series(frames: Sequence[Dict[str, Any]]) -> str:
    if len(frames) < 2:
        return ""
    w, h, pad = 640, 180, 32
    xs = [pad + (w - 2 * pad) * i / max(1, len(frames) - 1) for i in range(len(frames))]
    ymax = max(1, max((f.get("accel_c") or 0) for f in frames), max((f.get("gyro_c") or 0) for f in frames), max((f.get("mag_c") or 0) for f in frames))

    def poly(key: str, color: str) -> str:
        pts = " ".join(f"{xs[i]:.1f},{h - pad - (h - 2 * pad) * ((f.get(key) or 0) / ymax):.1f}" for i, f in enumerate(frames))
        return f'<polyline fill="none" stroke="{color}" stroke-width="2.2" points="{pts}"/>'

    return (
        f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        f'style="background:#0f172a;border-radius:8px;max-width:100%">'
        f'<line x1="{pad}" y1="{h - pad}" x2="{w - pad}" y2="{h - pad}" stroke="#334155"/>'
        f'<line x1="{pad}" y1="{pad}" x2="{pad}" y2="{h - pad}" stroke="#334155"/>'
        + poly("accel_c", "#38bdf8")
        + poly("gyro_c", "#a78bfa")
        + poly("mag_c", "#34d399")
        + f'<text x="{pad + 8}" y="18" fill="#38bdf8" font-size="11">Accel</text>'
        + f'<text x="{pad + 60}" y="18" fill="#a78bfa" font-size="11">Gyro</text>'
        + f'<text x="{pad + 108}" y="18" fill="#34d399" font-size="11">Mag (max={ymax})</text>'
        + "</svg>"
    )


def _svg_diff_bars(report: Dict[str, Any]) -> str:
    if report.get("schema") != DIFF_SCHEMA:
        return ""
    bp = int(report.get("base_checks_passed") or 0)
    cp = int(report.get("cand_checks_passed") or 0)
    mx = max(1, bp, cp)
    bw = int(round(360.0 * bp / mx))
    cw = int(round(360.0 * cp / mx))
    ccol = "#22c55e" if report.get("overall_pass") else "#ef4444"
    return (
        '<svg viewBox="0 0 520 96" width="520" height="96" '
        'style="background:#0f172a;border-radius:8px;max-width:100%">'
        f'<text x="12" y="34" fill="#94a3b8" font-size="12">Base ({bp})</text>'
        f'<rect x="115" y="20" width="{bw}" height="20" rx="4" fill="#38bdf8"/>'
        f'<text x="12" y="72" fill="#94a3b8" font-size="12">Cand ({cp})</text>'
        f'<rect x="115" y="58" width="{cw}" height="20" rx="4" fill="{ccol}"/>'
        "</svg>"
    )


def _svg_trend_chart(points: Sequence[Dict[str, Any]]) -> str:
    if len(points) < 2:
        return ""
    esc = lambda v: html.escape(str(v), quote=True)
    w, h, pad = 640, 180, 36
    xs = [pad + (w - 2 * pad) * i / max(1, len(points) - 1) for i in range(len(points))]
    ymax = max(1, max(int(pt.get("checks_passed") or 0) for pt in points))
    pts = []
    dots = []
    labels = []
    for i, pt in enumerate(points):
        val = int(pt.get("checks_passed") or 0)
        x = xs[i]
        y = h - pad - (h - 2 * pad) * (val / ymax)
        pts.append(f"{x:.1f},{y:.1f}")
        col = "#22c55e" if pt.get("overall_pass") else "#ef4444"
        dots.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{col}"/>')
        labels.append(f'<text x="{x:.1f}" y="{h - 10}" text-anchor="middle" fill="#94a3b8" font-size="10">{esc(pt.get("wave"))}</text>')
    return (
        f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        f'style="background:#0f172a;border-radius:8px;max-width:100%">'
        f'<line x1="{pad}" y1="{h - pad}" x2="{w - pad}" y2="{h - pad}" stroke="#334155"/>'
        f'<line x1="{pad}" y1="{pad}" x2="{pad}" y2="{h - pad}" stroke="#334155"/>'
        f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.4" points="{" ".join(pts)}"/>'
        + "".join(dots)
        + "".join(labels)
        + f'<text x="{pad + 8}" y="20" fill="#38bdf8" font-size="11">Assertions Passed Across Waves (max={ymax})</text>'
        + "</svg>"
    )


def render_report_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# NX789J Sensors, Compass & Measure/ARKit Verification Report",
        f"- **Schema**: `{report.get('schema')}` | **Mode**: `{report.get('mode')}` | **Verdict**: **{report.get('verdict')}**",
        f"- **Readonly**: `{report.get('readonly')}` | **LUN 5 Touched**: `{report.get('lun5_touched')}` | **Checks**: `{report.get('checks_passed')}/{report.get('checks_failed')}` (pass/fail)",
        "",
    ]
    if report.get("failures"):
        lines.append("## Failures")
        for f in report["failures"]:
            lines.append(f"- {f}")
        lines.append("")
    if isinstance(report.get("points"), list) and report["points"]:
        lines.extend(["## Multi-Wave Trend", "| Wave | Verdict | Checks (P/F) | SUIDs | Accel Hz | Gyro Seq | Step |", "| --- | :---: | :---: | :---: | ---: | ---: | :---: |"])
        for pt in report["points"]:
            lines.append(
                f"| `{pt.get('wave')}` | **{pt.get('verdict')}** | {pt.get('checks_passed')}/{pt.get('checks_failed')} "
                f"| {pt.get('suids_discovered') if pt.get('suids_discovered') is not None else '-'} "
                f"| {pt.get('accel_hz') if pt.get('accel_hz') is not None else '-'} "
                f"| {pt.get('gyro_seq') if pt.get('gyro_seq') is not None else '-'} | {pt.get('step_status')} |"
            )
        lines.append("")
    if isinstance(report.get("checks"), list) and report["checks"]:
        lines.extend(["## Checks", "| Check | Status | Detail |", "| --- | :---: | --- |"])
        for c in report["checks"]:
            lines.append(f"| `{c.get('name')}` | **{'PASS' if c.get('ok') else 'FAIL'}** | {c.get('detail')} |")
        lines.append("")
    if isinstance(report.get("profiles"), dict) and report["profiles"]:
        lines.extend(["## Offline Profiles", "| Profile | Verdict | Checks |", "| --- | :---: | ---: |"])
        for k, v in report["profiles"].items():
            lines.append(f"| `{k}` | **{v.get('verdict')}** | {v.get('checks')} |")
        lines.append("")
    if isinstance(report.get("scenarios"), dict) and report["scenarios"]:
        lines.extend(["## Scenarios", "| Scenario | Verdict | Checks |", "| --- | :---: | ---: |"])
        for k, v in report["scenarios"].items():
            lines.append(f"| `{k}` | **{v.get('verdict')}** | {v.get('checks')} |")
        lines.append("")
    if isinstance(report.get("negative_guards"), dict) and report["negative_guards"]:
        lines.extend(["## Negative Tamper Guards", "| Guard | Result |", "| --- | :---: |"])
        for k, v in report["negative_guards"].items():
            lines.append(f"| `{k}` | **{v}** |")
        lines.append("")
    return "\n".join(lines).replace("\r\n", "\n")


def render_report_html(report: Dict[str, Any]) -> str:
    esc = lambda v: html.escape(str(v), quote=True)
    verdict = str(report.get("verdict") or "FAIL")
    badge_bg = "#16a34a" if verdict == "PASS" else "#dc2626"
    svg = _svg_imu_series(report.get("frames") or []) or _svg_trend_chart(report.get("points") or []) or _svg_diff_bars(report)

    rows: List[str] = []
    for c in (report.get("checks") or []):
        ok = bool(c.get("ok"))
        rows.append(
            f"<tr><td><code>{esc(c.get('name'))}</code></td>"
            f"<td style='color:{'#22c55e' if ok else '#f87171'};font-weight:700'>{'PASS' if ok else 'FAIL'}</td>"
            f"<td>{esc(c.get('detail'))}</td></tr>"
        )
    for pt in (report.get("points") or []):
        rows.append(
            f"<tr><td><code>wave:{esc(pt.get('wave'))}</code></td>"
            f"<td><b>{esc(pt.get('verdict'))}</b></td>"
            f"<td>checks={esc(pt.get('checks_passed'))}/{esc(pt.get('checks_failed'))} step={esc(pt.get('step_status'))}</td></tr>"
        )
    for k, v in (report.get("profiles") or {}).items():
        rows.append(f"<tr><td><code>profile:{esc(k)}</code></td><td><b>{esc(v.get('verdict'))}</b></td><td>checks={esc(v.get('checks'))}</td></tr>")
    for k, v in (report.get("scenarios") or {}).items():
        rows.append(f"<tr><td><code>scenario:{esc(k)}</code></td><td><b>{esc(v.get('verdict'))}</b></td><td>checks={esc(v.get('checks'))}</td></tr>")
    for k, v in (report.get("negative_guards") or {}).items():
        rows.append(f"<tr><td><code>neg:{esc(k)}</code></td><td><b>{esc(v)}</b></td><td>negative tamper guard</td></tr>")

    fail_html = ""
    if report.get("failures"):
        items = "".join(f"<li>{esc(f)}</li>" for f in report["failures"])
        fail_html = f"<section><h2>Failures</h2><ul style='color:#fca5a5'>{items}</ul></section>"

    doc = (
        "<!DOCTYPE html>\n<html lang='en'>\n<head>\n<meta charset='utf-8'/>\n"
        "<title>NX789J Sensors &amp; ARKit Verification</title>\n"
        "<style>body{font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0;margin:24px}"
        "table{border-collapse:collapse;width:100%;margin-top:12px}th,td{border:1px solid #1e293b;padding:8px;text-align:left}"
        "th{background:#1e293b}.kpi{display:inline-block;background:#1e293b;padding:10px 16px;border-radius:8px;margin:6px 8px 6px 0}"
        "code{color:#93c5fd}</style>\n</head>\n<body>\n"
        f"<h1>NX789J Sensors, Compass &amp; Measure/ARKit Audit "
        f"<span style='background:{badge_bg};padding:4px 10px;border-radius:6px;font-size:16px'>{esc(verdict)}</span></h1>\n"
        f"<div class='kpi'>Schema: <code>{esc(report.get('schema'))}</code></div>"
        f"<div class='kpi'>Mode: <b>{esc(report.get('mode'))}</b></div>"
        f"<div class='kpi'>Readonly: <b>{esc(report.get('readonly'))}</b></div>"
        f"<div class='kpi'>Checks: <b>{esc(report.get('checks_passed'))}/{esc(report.get('checks_failed'))}</b></div>\n"
        + (f"<section><h2>Telemetry &amp; Evolution Chart</h2>{svg}</section>\n" if svg else "")
        + fail_html
        + "<table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>\n"
        + "\n".join(rows)
        + "\n</tbody></table>\n</body>\n</html>\n"
    )
    return doc.replace("\r\n", "\n")


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Read-only NX789J Sensors, Compass & Measure/ARKit live/offline verifier.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    p.add_argument(
        "--offline-fixture",
        help="Run deterministic offline fixtures:\n  all | series-all | serial-all | haptic-all | diff-all | trend-all | bundle-all |\n  boot-idle | compass-active | live-v58-wave6-compass | live-v58-wave7-dark-standby | live-v58-wave8-measure | measure-arkit-active | dark-standby",
    )
    p.add_argument("--compare", nargs=2, metavar=("BASE", "CAND"), type=pathlib.Path, help="Read-only cross-wave regression comparison across flat JSON or signed bundle dirs (exit 2 on regression)")
    p.add_argument("--trend", nargs="+", metavar="[LABEL=]JSON", help="Read-only chronological multi-wave trend ledger (exit 2 on regression)")
    p.add_argument("--trend-dir", type=pathlib.Path, default=None, help="Recursively discover wave JSON / signed bundle verdicts in natural wave order for --trend (signed bundles preferred on same-wave dedup)")
    p.add_argument("--verify-signed-inputs", action="store_true", help="With --compare / --trend / --trend-dir, enforce 8-gate verify_sensors_bundle() pre-verification on all signed bundles (fail-closed RC=2 on any tamper)")
    p.add_argument("--csv-out", type=pathlib.Path, default=None, help="Write RFC-4180 pure-LF CSV evolution ledger (for --trend / --trend-dir / trend-all)")
    p.add_argument("--verify-bundle", type=pathlib.Path, default=None, help="Read-only 8-check anti-tamper audit of a signed bundle dir (exit 2 on fail)")
    p.add_argument("--export-bundle", type=pathlib.Path, default=None, help="Export self-contained pure-LF signed archive bundle (verdict/HTML/MD/manifest/SHA256SUMS.txt)")
    p.add_argument("--require-pass", action="store_true", help="With --verify-bundle, also require bundle_manifest.overall_pass == true")
    p.add_argument("--wave-name", default=None, help="Optional wave label recorded in bundle_manifest.json (for --export-bundle)")
    p.add_argument("--stdin", action="store_true", help="Read single hw.nx789j_sensor_stats snapshot from stdin")
    p.add_argument("--stats-file", type=pathlib.Path, help="Read single hw.nx789j_sensor_stats snapshot from file")
    p.add_argument("--haptic-stats", default=None, help="Verify inline hw.nx789j_haptic_stats snapshot (read-only)")
    p.add_argument("--haptic-file", type=pathlib.Path, default=None, help="Read hw.nx789j_haptic_stats snapshot from file (or - for stdin)")
    p.add_argument("--series-file", type=pathlib.Path, help="Read multi-sample time-series (JSON/NDJSON/SAMPLE) from file")
    p.add_argument("--series-stdin", action="store_true", help="Read multi-sample time-series from stdin")
    p.add_argument("--serial-log", type=pathlib.Path, help="Read COM6 boot/runtime serial log file for replay audit")
    p.add_argument("--com7", help="Readonly live COM7 port (e.g. COM7)")
    p.add_argument("--com7-series", type=int, default=None, help="Collect N sequential readonly COM7 samples (2..60)")
    p.add_argument("--com7-retries", type=int, default=0, help="Bounded retries (0..3) on transient COM7 serial-busy/timeout errors (default: 0)")
    p.add_argument("--retry-delay-ms", type=int, default=250, help="Linear backoff base delay ms for --com7-retries (0..5000, default: 250)")
    p.add_argument("--interval-ms", type=int, default=500, help="Delay between --com7-series samples in ms (10..30000)")
    p.add_argument("--hot-py", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[1] / "host/hot.py", help="Path to scripts/host/hot.py")
    p.add_argument("--timeout", type=int, default=15, help="Per-command COM7 timeout in seconds")
    p.add_argument("--profile", default="any", help="Expected profile: any | compass | measure | dark")
    p.add_argument("--require-dark-closure", action="store_true", help="Require final series frame to be dark=1 sub=0x0 refs=0")
    p.add_argument("--json", action="store_true", help="Emit strict RFC 8259 JSON to stdout (default)")
    p.add_argument("--json-out", type=pathlib.Path, help="Write JSON verdict to path")
    p.add_argument("--report-html", type=pathlib.Path, help="Write zero-CDN offline HTML5 report to path")
    p.add_argument("--report-md", type=pathlib.Path, help="Write Markdown report to path")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    exit_code_on_fail = 1
    try:
        validate_com7_retry_args(args.com7_retries, args.retry_delay_ms)
        if args.verify_bundle is not None:
            if args.com7 or args.com7_series is not None or args.export_bundle is not None or args.compare is not None or args.trend is not None or args.trend_dir is not None:
                raise ValueError("--verify-bundle cannot be combined with --com7 / --export-bundle / --compare / --trend / --trend-dir")
            exit_code_on_fail = 2
            report = verify_sensors_bundle(args.verify_bundle, require_pass=args.require_pass)
        elif args.trend is not None or args.trend_dir is not None:
            if args.trend is not None and args.trend_dir is not None:
                raise ValueError("--trend and --trend-dir are mutually exclusive")
            if args.com7 or args.com7_series is not None or args.compare is not None:
                raise ValueError("--trend / --trend-dir cannot be combined with --com7 / --com7-series / --compare")
            exit_code_on_fail = 2
            if args.trend_dir is not None:
                audit_meta: Dict[str, Any] = {}
                entries = discover_trend_snapshots(
                    args.trend_dir,
                    verify_signed_inputs=args.verify_signed_inputs,
                    audit_meta=audit_meta,
                )
                report = compute_sensors_trend(
                    entries,
                    label=f"trend-dir:{args.trend_dir.name}",
                    verify_signed_inputs=args.verify_signed_inputs,
                    signed_inputs_verified=audit_meta.get("signed_inputs_verified", 0),
                    dedup_dropped=audit_meta.get("dedup_dropped", 0),
                    input_integrity_errors=audit_meta.get("input_integrity_errors", []),
                )
            else:
                audit_meta = {}
                entries = []
                for spec in args.trend:
                    lbl_ov = None
                    if "=" in spec:
                        lpart, rpart = spec.split("=", 1)
                        if lpart.strip() and rpart.strip():
                            lbl_ov = lpart.strip()
                            fp = pathlib.Path(rpart.strip())
                        else:
                            fp = pathlib.Path(spec)
                    else:
                        fp = pathlib.Path(spec)
                    entries.append(
                        _load_single_trend_input(
                            fp,
                            label_override=lbl_ov,
                            verify_signed_inputs=args.verify_signed_inputs,
                            audit_meta=audit_meta,
                        )
                    )
                report = compute_sensors_trend(
                    entries,
                    label="trend",
                    verify_signed_inputs=args.verify_signed_inputs,
                    signed_inputs_verified=audit_meta.get("signed_inputs_verified", 0),
                    dedup_dropped=audit_meta.get("dedup_dropped", 0),
                    input_integrity_errors=audit_meta.get("input_integrity_errors", []),
                )
        elif args.compare is not None:
            if args.com7 or args.com7_series is not None:
                raise ValueError("--compare cannot be combined with --com7 / --com7-series")
            exit_code_on_fail = 2
            cmp_meta: Dict[str, Any] = {}
            base_obj = _load_compare_input(
                args.compare[0], side="base",
                verify_signed_inputs=args.verify_signed_inputs, audit_meta=cmp_meta,
            )
            cand_obj = _load_compare_input(
                args.compare[1], side="cand",
                verify_signed_inputs=args.verify_signed_inputs, audit_meta=cmp_meta,
            )
            report = compare_sensor_reports(
                base_obj, cand_obj,
                label=f"compare:{args.compare[0].name}->{args.compare[1].name}",
                verify_signed_inputs=args.verify_signed_inputs,
                signed_inputs_verified=cmp_meta.get("signed_inputs_verified", 0),
                input_integrity_errors=cmp_meta.get("input_integrity_errors", []),
            )
        elif args.offline_fixture:
            fx = args.offline_fixture.strip()
            if fx == "series-all":
                report = run_offline_series_suite()
            elif fx == "serial-all":
                report = run_offline_serial_suite()
            elif fx == "haptic-all":
                report = run_offline_haptic_suite()
            elif fx == "diff-all":
                exit_code_on_fail = 2
                report = run_offline_diff_suite()
            elif fx == "trend-all":
                exit_code_on_fail = 2
                report = run_offline_trend_suite()
            elif fx == "bundle-all":
                exit_code_on_fail = 2
                report = run_offline_bundle_suite()
            else:
                report = run_offline_single_suite(fx)
        elif args.haptic_stats is not None:
            report = verify_haptic_snapshot(args.haptic_stats, label="haptic-inline")
        elif args.haptic_file is not None:
            txt = sys.stdin.read() if str(args.haptic_file) == "-" else args.haptic_file.read_text(encoding="utf-8", errors="replace")
            report = verify_haptic_snapshot(txt, label=str(args.haptic_file.name))
        elif args.serial_log is not None:
            txt = sys.stdin.read() if str(args.serial_log) == "-" else args.serial_log.read_text(encoding="utf-8", errors="replace")
            report = verify_serial_log(txt, label=str(args.serial_log.name))
        elif args.series_file is not None or args.series_stdin:
            txt = sys.stdin.read() if args.series_stdin else args.series_file.read_text(encoding="utf-8", errors="replace")
            samples = parse_series_stream(txt)
            report = verify_sensor_series(samples, scenario_name="series-input", require_dark_closure=args.require_dark_closure)
        elif args.com7:
            if args.com7_series is not None:
                report = run_live_com7_series(
                    args.com7, args.hot_py, args.com7_series, args.interval_ms, args.timeout,
                    com7_retries=args.com7_retries, retry_delay_ms=args.retry_delay_ms,
                )
            else:
                report = run_live_com7(
                    args.com7, args.hot_py, args.timeout, profile=args.profile,
                    com7_retries=args.com7_retries, retry_delay_ms=args.retry_delay_ms,
                )
        elif args.stdin:
            report = verify_sensor_snapshot(sys.stdin.read(), profile=args.profile)
        elif args.stats_file is not None:
            report = verify_sensor_snapshot(args.stats_file.read_text(encoding="utf-8", errors="replace"), profile=args.profile)
        else:
            report = run_offline_single_suite("all")
    except (ValueError, KeyError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        err_obj = {
            "schema": BUNDLE_VERIFY_SCHEMA if args.verify_bundle is not None else (TREND_SCHEMA if (args.trend is not None or args.trend_dir is not None) else VERIFY_SCHEMA),
            "readonly": True,
            "lun5_touched": False,
            "zero_pii_ok": True,
            "verdict": "FAIL",
            "overall_pass": False,
            "checks_passed": 0,
            "checks_failed": 1,
            "failures": [str(exc)],
        }
        print(json.dumps(err_obj, indent=2, ensure_ascii=False))
        return 2

    out_json = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(out_json, encoding="utf-8", newline="\n")
    if args.report_html is not None:
        args.report_html.parent.mkdir(parents=True, exist_ok=True)
        args.report_html.write_text(render_report_html(report), encoding="utf-8", newline="\n")
    if args.report_md is not None:
        args.report_md.parent.mkdir(parents=True, exist_ok=True)
        args.report_md.write_text(render_report_markdown(report), encoding="utf-8", newline="\n")
    if args.csv_out is not None and report.get("schema") == TREND_SCHEMA:
        args.csv_out.parent.mkdir(parents=True, exist_ok=True)
        args.csv_out.write_text(render_trend_csv(report), encoding="utf-8", newline="\n")
    if args.export_bundle is not None:
        export_sensors_bundle(report, args.export_bundle, wave_name=args.wave_name)

    print(out_json, end="")
    if report.get("overall_pass"):
        return 0
    return exit_code_on_fail


if __name__ == "__main__":
    raise SystemExit(main())
