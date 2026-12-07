#!/usr/bin/env python3
"""Strictly read-only, zero-write live & offline verifier for NX789J Sensors, Compass & Measure/ARKit.

Validates:
  - Kernel `hw.nx789j_sensor_stats` (redwood_sensors.c): QRTR svc 400, 5/5 SUIDs
    (accel/gyro/als/prox/mag), zero qerr/bad/tx_err, FastRPC sensorspd registry health,
    on-demand `imu_refs=(a=N@Hz,m=N@Hz)` & `gyro_mrad=(...,refs=N,seq=S)` escalation/release,
    NX789J ak0991x horizontal geomagnetic envelope (Z hard-iron offset tolerant), and
    dark-screen `dark=1 -> sub=0x0` zero-power standby invariant.
  - Userland `libredwood26_sensors.dylib` 3-service built-in virtual HID bridge
    (`Redwood motion`, `Redwood gyro`, `Redwood compass`) & `libredwood26_location.dylib`
    Compass/CoreMotion native-yielding readiness.
  - Multi-sample time-series monotonicity & ref-release closure (`nx789j.sensors_arkit.series.v1`).
  - COM6 boot/serial log replay audit (`nx789j.sensors_arkit.serial.v1`).

Zero hardware writes, zero `sysctl -w`, zero `rwtouch`, zero `LUN 5` / `0x1ee` / `s7i` contact.
Auto-discovered by `scripts/cam_eval/fleet_dashboard.py` (`--run-all-offline-ci`, `--run-live-com7`, `--serial-log`).
"""
from __future__ import annotations

import argparse
import html
import json
import math
import pathlib
import re
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERIFY_SCHEMA = "nx789j.sensors_arkit.verify.v1"
SERIES_SCHEMA = "nx789j.sensors_arkit.series.v1"
SERIAL_SCHEMA = "nx789j.sensors_arkit.serial.v1"
DIFF_SCHEMA = "nx789j.sensors_arkit.diff.v1"

REQUIRED_SUIDS = ("accel", "gyro", "als", "prox", "mag")
REQUIRED_VHID_SERVICES = ("Redwood motion", "Redwood gyro", "Redwood compass", "Redwood fusion")

LIVE_PORT_RE = re.compile(r"^(?:COM\d{1,3}|/dev/(?:tty(?:USB|ACM|S)\d+|(?:tty|cu)\.[A-Za-z0-9._-]+))$", re.I)
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

ALLOWED_READONLY_HOT_CMDS: Tuple[Tuple[str, ...], ...] = (
    ("sysctl", "-n", "hw.nx789j_sensor_stats"),
    ("sysctl", "-n", "hw.nx789j_sensor_enable"),
    ("sysctl", "-n", "hw.nx789j_sensor_accel_hz"),
    ("sysctl", "hw.nx789j_sensor_stats"),
    ("ls", "-l", "/dev/redwood-sensors"),
)

FORBIDDEN_CMD_TOKENS: Tuple[str, ...] = (
    "sysctl -w",
    "-w ",
    "sensor_enable=",
    "sensor_accel_hz=",
    "orient_test=",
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
        "gyro_mrad": None,
        "gyro_acc": None,
        "gyro_refs": 0,
        "gyro_seq": 0,
        "imu_refs": {"accel_refs": 0, "accel_hz": 0, "mag_refs": 0, "mag_hz": 0},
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

    # Dark-screen power invariant: dark=1 MUST unsubscribe all SSC sensors (sub=0x0)
    dark = parsed["dark"]
    sub = parsed["sub_mask"] or 0
    if dark == 1:
        add_check("dark_screen_zero_sub", sub == 0, f"dark=1 sub={hex(sub)} (must be 0x0 for 5000ms standby)")
    else:
        add_check("bright_screen_accel_subscribed", (sub & 0x1) != 0, f"dark=0 sub={hex(sub)}")

    # Magnetometer envelope guard when mag_ut is present:
    # Matches inject_location26.c RW_COMPASS_RAW_MAX_UT=350 uT; tolerates NX789J's ~169 uT
    # device-local Z hard-iron offset across ALL postures (flat OR upright) while rejecting
    # stuck-zero (<5 uT), total saturation (>350 uT), or X/Y axis saturation (|B_xy| > 180 uT).
    if parsed["mag_ut"] is not None:
        bn = parsed["mag_norm_ut"] or 0.0
        bxy = parsed["mag_xy_ut"] if parsed["mag_xy_ut"] is not None else 0.0
        mag_ok = (5.0 <= bn <= 350.0) and (bxy <= 180.0)
        add_check("mag_field_envelope", mag_ok, f"|B|={bn} uT, |B_xy|={bxy} uT (NX789J Z-offset posture-invariant)")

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
            "qerr": res["parsed"]["qerr"],
            "bad": res["parsed"]["bad"],
            "tx_err": res["parsed"]["tx_err"],
            "rpc_ovf": res["parsed"]["rpc"].get("overflow_cnt", 0),
            "rpc_rerr": res["parsed"]["rpc"].get("rev_err_cnt", 0),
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
        for ek in ("qerr", "bad", "tx_err", "rpc_ovf", "rpc_rerr"):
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
        )
        add_check(
            "series_dark_ref_release_closure",
            clean_close,
            f"final dark={last['dark']} sub={hex(last['sub_mask'] or 0)} refs=(a={last['accel_refs']},g={last['gyro_refs']},m={last['mag_refs']})",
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

    m_found = re.search(r"sensors:.*Stage 1 RO discovery done[^\n]*found=(\d+)/5", clean)
    if m_found:
        f_cnt = int(m_found.group(1))
        add_check("kernel_stage1_5_of_5_suids", f_cnt == 5, f"found={f_cnt}/5")

    # 4-service built-in virtual HID bridge registration in backboardd:
    # Pure COM6 kernel logs do not carry backboardd stderr; if any userland HID marker appears,
    # require all 4/4 (motion + gyro + compass + fusion) so partial registration is caught fail-closed.
    present_vhid = [svc for svc in REQUIRED_VHID_SERVICES if svc in clean]
    if present_vhid:
        missing_vhid = [svc for svc in REQUIRED_VHID_SERVICES if svc not in clean]
        add_check("backboardd_4_vhid_services", len(missing_vhid) == 0, f"missing={missing_vhid}" if missing_vhid else "4/4 motion+gyro+compass+fusion registered")
    else:
        add_check("backboardd_4_vhid_services", True, "kernel-only COM6 log (userland backboardd markers not expected)")

    # Forbidden boot / runtime errors
    forbidden_pats = (
        ("zero_fastrpc_init_failure", r"FastRPC listener init2 failed|FastRPC INIT_ATTACH\(SENSORS_PD\) failed|FastRPC default_listener register failed"),
        ("zero_qrtr_svc400_timeout", r"QRTR service 400 not observed"),
        ("zero_smmu_fault", r"SMMU fault|FastRPC SMMU map failed|sgfsr=0x[1-9a-fA-F]"),
        ("zero_kernel_panic", r"panic\(cpu|Debugger message: panic"),
        ("zero_arkit_empty_formats", r"supportedVideoFormats is empty|ARWorldTrackingConfiguration.*Code=200|AVFoundationErrorDomain\s+Code=-11872|com\.apple\.arkit\.error\s+Code=102"),
        ("zero_hid_65292_5_not_ready", r"Service for device with usage pair \{65292,\s*5\} is not ready"),
        ("zero_forbidden_hw_touch", r"\b0x1ee\b|\bs7i\b|/dev/sdf|LUN\s*5\s*write"),
    )
    for cname, pat in forbidden_pats:
        m = re.search(pat, clean, re.I)
        add_check(cname, m is None, f"Matched: {m.group(0)!r}" if m else "clean")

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
    gyro_mrad: Optional[str] = None,
    imu_refs: Optional[str] = None,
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
    if gyro_mrad is not None:
        parts.append(f"gyro_mrad={gyro_mrad}")
    if imu_refs is not None:
        parts.append(f"imu_refs={imu_refs}")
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
        "fault-bright-suspended": (_mk_stats(state="suspended", dark=0, sub="0x3"), "", "any", False),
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
    neg_logs = {
        "fault_missing_4service_hid": "[1.4] sensors: Stage 1 discovered 5/5\n[4.1] Redwood motion Redwood gyro Redwood compass ready\n",
        "fault_hid_65292_5_not_ready": good_measure + "[14.2] [CLIoHidInterface] Service for device with usage pair {65292, 5} is not ready\n",
        "fault_partial_4of5_suids": "[1.42] sensors: Stage 1 RO discovery done (svc 400@5:21, registry=1, found=4/5, tx=14 resp=14 ind=10 err=0)\n",
        "fault_fastrpc_init_fail": good_boot + "[1.9] sensors: FastRPC listener init2 failed (trc=-5 dsp=0x2)\n",
        "fault_smmu_fault": good_boot + "[5.2] arm-smmu: SMMU fault sid=0x1003 sgfsr=0x2\n",
        "fault_arkit_empty_formats": good_measure + "[14.1] ARKitCore: supportedVideoFormats is empty\n",
        "fault_forbidden_hw_touch": good_boot + "[2.0] debug write 0x1ee reg\n",
    }

    scenarios_out: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    failures: List[str] = []
    assertions_total = 0

    for name, txt in (
        ("boot_compass_ansi", good_boot),
        ("boot_measure_arkit", good_measure),
        ("boot_kernel_only_com6", good_kernel_com6),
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


# ---- Cross-Wave Read-Only Regression Comparison (--compare / diff-all) ----

def _verdict_rank(obj: Dict[str, Any]) -> int:
    v = str(obj.get("verdict") or ("PASS" if obj.get("overall_pass") else "FAIL")).upper()
    if v in ("PASS", "OK", "CLEAN"):
        return 2
    if v in ("WARN", "WARNING", "DEGRADED"):
        return 1
    return 0


def compare_sensor_reports(
    base: Dict[str, Any],
    cand: Dict[str, Any],
    label: str = "compare",
) -> Dict[str, Any]:
    """Compare baseline vs candidate nx789j.sensors_arkit.{verify,series,serial}.v1 reports.

    Fail-closed on any safety breach, verdict regression, check failure increase,
    SUID loss, QMI/bad/tx_err/ovf growth, dark-screen standby violation, or missed tamper guard.
    """
    checks: List[Dict[str, Any]] = []
    blocking: List[str] = []
    improvements: List[str] = []

    def add_chk(name: str, ok: bool, detail: str, reason_code: Optional[str] = None) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            blocking.append(reason_code or f"{name}: {detail}")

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
        "blocking_reasons": blocking,
        "failures": list(blocking),
        "improvements": improvements,
        "warnings": [],
        "checks": checks,
    }


def run_offline_diff_suite() -> Dict[str, Any]:
    """Run deterministic cross-wave regression suite (3 positive + 6 negative tamper guards)."""
    base_single = verify_sensor_snapshot(_mk_stats(sub="0x13", ind=3500, accel_c=1800, mag_c=420, mag_ut="(-20.5,32.9,168.7,a=3)", imu_refs="(a=0@20,m=1@50)"), profile="compass")
    cand_live = verify_sensor_snapshot(_mk_stats(sub="0x13", ind=7272, accel_c=6243, gyro_c=144, mag_c=885, accel_mg="(12,45,998,a=3)", mag_ut="(20.7,39.1,207.9,a=3)", gyro_mrad="(-2,-1,-1,a=3,refs=1,seq=144)", imu_refs="(a=0@20,m=1@50)", rpc_rerr=1, rpc_pst="1/321"), profile="compass")
    base_dark = verify_sensor_snapshot(_mk_stats(state="suspended", sub="0x0", dark=1, ind=7200, accel_c=6000, mag_ut=None), profile="dark")
    cand_w7_dark = verify_sensor_snapshot(_mk_stats(state="suspended", sub="0x0", dark=1, ind=7272, accel_c=6243, gyro_c=144, mag_c=885, mag_ut=None, rpc_rerr=1, rpc_pst="1/321"), profile="dark")
    base_all = run_offline_single_suite("all")
    base_series = run_offline_series_suite()

    pos_cases = (
        ("identical_single", base_single, base_single),
        ("wave1_to_live_v58_wave6", base_single, cand_live),
        ("dark_to_live_v58_wave7_dark", base_dark, cand_w7_dark),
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


# ---- Live COM7 Strict Read-Only Collection ----

def run_hot_readonly(port: str, hot_py: pathlib.Path, cmd_tokens: Sequence[str], timeout_s: int = 15) -> str:
    assert_valid_serial_port(port)
    assert_readonly_command(cmd_tokens)
    if cmd_tokens[0] == "sysctl":
        key = cmd_tokens[-1]
        argv = [sys.executable, str(hot_py), "--port", port, "sysctl", key]
    else:
        argv = [sys.executable, str(hot_py), "--port", port, "run", " ".join(cmd_tokens)]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s)
    if proc.returncode != 0:
        raise RuntimeError(f"hot.py readonly query failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()[:200]}")
    return proc.stdout


def run_live_com7(port: str, hot_py: pathlib.Path, timeout_s: int = 15, profile: str = "any") -> Dict[str, Any]:
    raw = run_hot_readonly(port, hot_py, ("sysctl", "-n", "hw.nx789j_sensor_stats"), timeout_s=timeout_s)
    res = verify_sensor_snapshot(raw, profile=profile)
    res["mode"] = "live-com7"
    res["port"] = port
    return res


def run_live_com7_series(
    port: str,
    hot_py: pathlib.Path,
    count: int,
    interval_ms: int = 500,
    timeout_s: int = 15,
) -> Dict[str, Any]:
    if count < 2 or count > 60:
        raise ValueError(f"--com7-series must be in [2, 60], got {count}")
    if interval_ms < 10 or interval_ms > 30000:
        raise ValueError(f"--interval-ms must be in [10, 30000], got {interval_ms}")
    samples: List[Dict[str, Any]] = []
    for i in range(count):
        raw = run_hot_readonly(port, hot_py, ("sysctl", "-n", "hw.nx789j_sensor_stats"), timeout_s=timeout_s)
        samples.append({"index": i, "raw": raw, "profile": "any", "ts_ms": int(time.monotonic() * 1000)})
        if i + 1 < count:
            time.sleep(interval_ms / 1000.0)
    res = verify_sensor_series(samples, scenario_name="live-com7-series")
    res["port"] = port
    return res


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
    svg = _svg_imu_series(report.get("frames") or []) or _svg_diff_bars(report)

    rows: List[str] = []
    for c in (report.get("checks") or []):
        ok = bool(c.get("ok"))
        rows.append(
            f"<tr><td><code>{esc(c.get('name'))}</code></td>"
            f"<td style='color:{'#22c55e' if ok else '#f87171'};font-weight:700'>{'PASS' if ok else 'FAIL'}</td>"
            f"<td>{esc(c.get('detail'))}</td></tr>"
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
        + (f"<section><h2>IMU Sample Counter Timeline</h2>{svg}</section>\n" if svg else "")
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
        help="Run deterministic offline fixtures:\n  all | series-all | serial-all | diff-all | boot-idle | compass-active | live-v58-wave6-compass | measure-arkit-active | dark-standby",
    )
    p.add_argument("--compare", nargs=2, metavar=("BASE_JSON", "CAND_JSON"), type=pathlib.Path, help="Read-only cross-wave regression comparison (exit 2 on regression)")
    p.add_argument("--stdin", action="store_true", help="Read single hw.nx789j_sensor_stats snapshot from stdin")
    p.add_argument("--stats-file", type=pathlib.Path, help="Read single hw.nx789j_sensor_stats snapshot from file")
    p.add_argument("--series-file", type=pathlib.Path, help="Read multi-sample time-series (JSON/NDJSON/SAMPLE) from file")
    p.add_argument("--series-stdin", action="store_true", help="Read multi-sample time-series from stdin")
    p.add_argument("--serial-log", type=pathlib.Path, help="Read COM6 boot/runtime serial log file for replay audit")
    p.add_argument("--com7", help="Readonly live COM7 port (e.g. COM7)")
    p.add_argument("--com7-series", type=int, default=None, help="Collect N sequential readonly COM7 samples (2..60)")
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
    is_compare = False
    try:
        if args.compare is not None:
            if args.com7 or args.com7_series is not None:
                raise ValueError("--compare cannot be combined with --com7 / --com7-series")
            is_compare = True
            base_obj = json.loads(args.compare[0].read_text(encoding="utf-8"))
            cand_obj = json.loads(args.compare[1].read_text(encoding="utf-8"))
            report = compare_sensor_reports(base_obj, cand_obj, label=f"compare:{args.compare[0].name}->{args.compare[1].name}")
        elif args.offline_fixture:
            fx = args.offline_fixture.strip()
            if fx == "series-all":
                report = run_offline_series_suite()
            elif fx == "serial-all":
                report = run_offline_serial_suite()
            elif fx == "diff-all":
                is_compare = True
                report = run_offline_diff_suite()
            else:
                report = run_offline_single_suite(fx)
        elif args.serial_log is not None:
            txt = sys.stdin.read() if str(args.serial_log) == "-" else args.serial_log.read_text(encoding="utf-8", errors="replace")
            report = verify_serial_log(txt, label=str(args.serial_log.name))
        elif args.series_file is not None or args.series_stdin:
            txt = sys.stdin.read() if args.series_stdin else args.series_file.read_text(encoding="utf-8", errors="replace")
            samples = parse_series_stream(txt)
            report = verify_sensor_series(samples, scenario_name="series-input", require_dark_closure=args.require_dark_closure)
        elif args.com7:
            if args.com7_series is not None:
                report = run_live_com7_series(args.com7, args.hot_py, args.com7_series, args.interval_ms, args.timeout)
            else:
                report = run_live_com7(args.com7, args.hot_py, args.timeout, profile=args.profile)
        elif args.stdin:
            report = verify_sensor_snapshot(sys.stdin.read(), profile=args.profile)
        elif args.stats_file is not None:
            report = verify_sensor_snapshot(args.stats_file.read_text(encoding="utf-8", errors="replace"), profile=args.profile)
        else:
            report = run_offline_single_suite("all")
    except (ValueError, KeyError, RuntimeError) as exc:
        err_obj = {
            "schema": VERIFY_SCHEMA,
            "readonly": True,
            "verdict": "FAIL",
            "overall_pass": False,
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

    print(out_json, end="")
    if report.get("overall_pass"):
        return 0
    return 2 if is_compare else 1


if __name__ == "__main__":
    raise SystemExit(main())
