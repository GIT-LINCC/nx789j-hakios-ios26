#!/usr/bin/env python3
"""Zero-write automated acceptance verifier for NX789J cooling fan (Wave 6-12).

Strictly READ-ONLY: NEVER writes hw.nx789j_fan_{duty,auto,invert} or any PMIC/TLMM
register. Consumes `rw-fanctl json`, `rw-fanctl diag`, and optional raw
`hw.nx789j_fan_stats` output to validate:
  - RFC 8259 `nx789j.fan.v1` JSON schema & strict field types/ranges
  - Boot-idle zero-write invariant (starts=0, stops=0, duty=0, spmi_errors=0, g210=0/0)
  - Wave-6..11 state-machine invariants (mode-aware acoustic slew slopes, low-batt <=65%
    auto cap + overheat bypass, active stall fail-closed power cut, non-fatal low-RPM
    degradation, wear/thrash telemetry)
  - 100% parity between `rw-fanctl json` and `rw-fanctl diag` outputs
  - Multi-sample time-series invariants (--series / --series-stdin / --com7-series)

Modes:
  --offline-fixture <all|series|boot-idle|auto-running|low-batt-cap|stalled|degraded|thrash-guarded|fault>
  --stdin [--diag-file PATH] [--raw-stats STR] [--expect-profile PROFILE]
  --json-file PATH [--diag-file PATH] [--raw-stats-file PATH] [--expect-profile PROFILE]
  --series PATH [--interval-ms MS] [--assume-unplugged]
  --series-stdin [--interval-ms MS] [--assume-unplugged]
  --com7 COM7 [--hot-py PATH] [--expect-profile PROFILE]
  --com7-series N [--port COM7] [--interval-ms MS] [--hot-py PATH] [--series-out PATH]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

VERIFY_SCHEMA = "nx789j.fan.verify.v1"
TELEM_SCHEMA = "nx789j.fan.v1"

VALID_STATUSES = {"OK", "DEGRADED", "STALLED", "FAULT", "UNAVAILABLE"}
VALID_MODES = {"off", "quiet", "auto", "low", "mid", "max", "manual"}
VALID_PROFILES = (
    "any",
    "boot-idle",
    "auto-running",
    "low-batt-cap",
    "stalled",
    "degraded",
    "thrash-guarded",
    "fault",
)

BOOL_KEYS = (
    "ready",
    "broken",
    "stalled",
    "degraded",
    "running",
    "dark_pause",
    "ramping",
    "fast_charging",
    "low_batt_cap",
)
INT_KEYS = (
    "duty",
    "want_duty",
    "target_duty",
    "auto_mode",
    "auto_duty",
    "rpm",
    "starts",
    "stops",
    "spin_min",
    "stall_kicks",
    "stall_recov",
    "thrash_suppressed",
    "spmi_errors",
)
NULLABLE_INT_KEYS = ("soc_dc", "batt_dc", "batt_soc")

# Strictly read-only commands used in --com7 mode (never write sysctls or invoke setuid write paths).
READONLY_JSON_CMD = (
    "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl json; "
    "else /var/jb/usr/libexec/rw-fanctl json; fi"
)
READONLY_DIAG_CMD = (
    "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl diag; "
    "else /var/jb/usr/libexec/rw-fanctl diag; fi"
)
READONLY_STATS_CMD = "sysctl -n hw.nx789j_fan_stats"
ALLOWED_READONLY_COM7_CMDS = frozenset({
    READONLY_JSON_CMD,
    READONLY_DIAG_CMD,
    READONLY_STATS_CMD,
})


def _is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def expected_advice(data: dict[str, Any]) -> str:
    if not data.get("valid") or not data.get("ready"):
        return "driver_not_ready"
    if data.get("broken"):
        return "spmi_hardware_fault_fail_closed"
    if data.get("stalled"):
        return "rotor_blocked_cut_power_run_off_to_reset"
    if data.get("degraded"):
        return "low_rpm_at_high_duty_inspect_intake_dust"
    if data.get("thrash_suppressed", 0) > 0:
        return "healthy_toggle_thrash_guarded"
    return "healthy"


def parse_diag_text(diag_text: str) -> dict[str, Any]:
    """Parse `rw-fanctl diag` multi-line output into normalized fields for cross-check."""
    out: dict[str, Any] = {"has_header": False}
    for raw_line in diag_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line == "NX789J Cooling Fan Diagnostics":
            out["has_header"] = True
            continue
        if line.startswith("status="):
            for tok in line.split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    out[k] = v
        elif line.startswith("pwm:"):
            for tok in line[4:].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    out[f"pwm_{k}"] = v.rstrip("%")
        elif line.startswith("tach:"):
            for tok in line[5:].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    out[f"tach_{k}"] = v
        elif line.startswith("thermal:"):
            for tok in line[8:].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    out[f"thermal_{k}"] = v
        elif line.startswith("wear:"):
            for tok in line[5:].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    out[f"wear_{k}"] = v
        elif line.startswith("advice="):
            out["advice"] = line.split("=", 1)[1].strip()
    return out


def extract_json_and_diag_from_stream(text: str) -> tuple[str, str | None, str | None]:
    """Split combined stdin capture into (json_line, optional_diag_text, optional_raw_stats)."""
    lines = text.splitlines()
    json_line: str | None = None
    diag_lines: list[str] = []
    raw_stats: str | None = None
    in_diag = False

    for line in lines:
        s = line.strip()
        if not s:
            if in_diag:
                in_diag = False
            continue
        if json_line is None and s.startswith("{") and s.endswith("}"):
            json_line = s
            continue
        if s == "NX789J Cooling Fan Diagnostics":
            in_diag = True
            diag_lines = [s]
            continue
        if in_diag:
            diag_lines.append(s)
            if s.startswith("advice="):
                in_diag = False
            continue
        if raw_stats is None and "ready=" in s and "broken=" in s and "duty=" in s and "rpm=" in s:
            raw_stats = s

    if json_line is None:
        raise ValueError("No JSON object line found in input stream")
    diag_text = "\n".join(diag_lines) if diag_lines else None
    return json_line, diag_text, raw_stats


def verify_telemetry(
    json_text: str,
    diag_text: str | None = None,
    raw_stats: str | None = None,
    expect_profile: str = "any",
) -> dict[str, Any]:
    """Validate fan telemetry JSON (+ optional diag & raw stats) and return structured verdict."""
    checks: list[dict[str, Any]] = []

    def add_check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    try:
        data = json.loads(json_text)
    except Exception as exc:
        add_check("json_parse", False, f"Invalid RFC 8259 JSON: {exc}")
        return _finalize_verdict(expect_profile, checks, None)

    if not isinstance(data, dict):
        add_check("json_object", False, f"Expected JSON object, got {type(data).__name__}")
        return _finalize_verdict(expect_profile, checks, None)

    add_check("json_parse", True, "RFC 8259 object decoded")
    add_check("schema_version", data.get("schema") == TELEM_SCHEMA, f"schema={data.get('schema')!r}")
    add_check("valid_flag", isinstance(data.get("valid"), bool) and data.get("valid") is True,
              f"valid={data.get('valid')!r}")

    if data.get("valid") is not True:
        return _finalize_verdict(expect_profile, checks, data)

    # 1. Strict types & physical ranges
    bad_bools = [k for k in BOOL_KEYS if not isinstance(data.get(k), bool)]
    add_check("bool_fields_strict", len(bad_bools) == 0,
              "all 9 bool fields strict" if not bad_bools else f"bad bools: {bad_bools}")

    bad_ints = [k for k in INT_KEYS if not _is_strict_int(data.get(k))]
    add_check("int_fields_strict", len(bad_ints) == 0,
              "all 13 int fields strict" if not bad_ints else f"bad ints: {bad_ints}")

    bad_nullables = [
        k for k in NULLABLE_INT_KEYS
        if data.get(k) is not None and not _is_strict_int(data.get(k))
    ]
    add_check("nullable_int_fields_strict", len(bad_nullables) == 0,
              "all 3 nullable ints valid" if not bad_nullables else f"bad nullables: {bad_nullables}")

    status = data.get("status")
    mode = data.get("mode")
    advice = data.get("advice")
    add_check("enum_status", status in VALID_STATUSES, f"status={status!r}")
    add_check("enum_mode", mode in VALID_MODES, f"mode={mode!r}")

    if bad_bools or bad_ints or bad_nullables:
        return _finalize_verdict(expect_profile, checks, data)

    range_errs: list[str] = []
    for k in ("duty", "want_duty", "target_duty", "auto_duty"):
        if not (0 <= data[k] <= 100):
            range_errs.append(f"{k}={data[k]}")
    if not (0 <= data["auto_mode"] <= 2):
        range_errs.append(f"auto_mode={data['auto_mode']}")
    if not (0 <= data["rpm"] <= 60000):
        range_errs.append(f"rpm={data['rpm']}")
    for k in ("starts", "stops", "spin_min", "stall_kicks", "stall_recov", "thrash_suppressed", "spmi_errors"):
        if data[k] < 0:
            range_errs.append(f"{k}={data[k]}")
    if data["soc_dc"] is not None and not (-200 < data["soc_dc"] <= 1300):
        range_errs.append(f"soc_dc={data['soc_dc']}")
    if data["batt_dc"] is not None and not (-2000 < data["batt_dc"] <= 1200):
        range_errs.append(f"batt_dc={data['batt_dc']}")
    if data["batt_soc"] is not None and not (0 <= data["batt_soc"] <= 100):
        range_errs.append(f"batt_soc={data['batt_soc']}")
    add_check("physical_ranges", len(range_errs) == 0,
              "all ranges within bounds" if not range_errs else ", ".join(range_errs))

    # 2. Core health & state-machine invariants
    if not data["ready"]:
        exp_status = "UNAVAILABLE"
    elif data["broken"]:
        exp_status = "FAULT"
    elif data["stalled"]:
        exp_status = "STALLED"
    elif data["degraded"]:
        exp_status = "DEGRADED"
    else:
        exp_status = "OK"
    add_check("status_matches_flags", status == exp_status, f"got={status} expected={exp_status}")
    exp_adv = expected_advice(data)
    add_check("advice_matches_state", advice == exp_adv, f"got={advice} expected={exp_adv}")

    add_check("v54_dark_pause_removed", data["dark_pause"] is False, f"dark_pause={data['dark_pause']}")
    add_check("wear_starts_ge_stops", data["starts"] >= data["stops"],
              f"starts={data['starts']} stops={data['stops']}")

    # Fault fail-closed invariant
    if data["broken"]:
        fault_ok = (not data["running"]) and data["duty"] == 0 and (not data["ramping"])
        add_check("fault_fail_closed", fault_ok,
                  f"running={data['running']} duty={data['duty']} ramping={data['ramping']}")

    # Wave-7 stall fail-closed invariant
    if data["stalled"]:
        stall_ok = (
            (not data["running"])
            and data["duty"] == 0
            and data["want_duty"] == 0
            and (not data["ramping"])
            and data["stall_kicks"] >= 2
        )
        add_check("wave7_stall_fail_closed", stall_ok,
                  f"running={data['running']} duty={data['duty']} want={data['want_duty']} kicks={data['stall_kicks']}")

    # Wave-9 low-battery gentle cap invariant
    if data["low_batt_cap"]:
        soc_dc = data["soc_dc"]
        batt_dc = data["batt_dc"]
        emergency = (soc_dc is not None and soc_dc >= 860) or (batt_dc is not None and batt_dc >= 440)
        cap_ok = (
            (not data["fast_charging"])
            and data["auto_mode"] in (1, 2)
            and data["target_duty"] == 0
            and (data["batt_soc"] is None or data["batt_soc"] <= 17)
            and (emergency or (data["auto_duty"] <= 65 and data["want_duty"] <= 65))
        )
        add_check("wave9_low_batt_cap", cap_ok,
                  f"batt_soc={data['batt_soc']} chgr={data['fast_charging']} auto_duty={data['auto_duty']} want={data['want_duty']} emergency={emergency}")

    # 3. Optional dual-source cross-check against `rw-fanctl diag`
    if diag_text is not None:
        d = parse_diag_text(diag_text)
        mismatches: list[str] = []
        if not d.get("has_header"):
            mismatches.append("missing_header")
        expected_diag_pairs = {
            "status": str(data["status"]),
            "mode": str(data["mode"]),
            "ready": "1" if data["ready"] else "0",
            "broken": "1" if data["broken"] else "0",
            "stalled": "1" if data["stalled"] else "0",
            "degraded": "1" if data["degraded"] else "0",
            "low_batt_cap": "1" if data["low_batt_cap"] else "0",
            "pwm_active": str(data["duty"]),
            "pwm_want": str(data["want_duty"]),
            "pwm_target": str(data["target_duty"]),
            "pwm_auto": str(data["auto_mode"]),
            "pwm_auto_duty": str(data["auto_duty"]),
            "tach_rpm": str(data["rpm"]),
            "wear_starts": str(data["starts"]),
            "wear_stops": str(data["stops"]),
            "wear_spin_min": str(data["spin_min"]),
            "wear_kicks": str(data["stall_kicks"]),
            "wear_recov": str(data["stall_recov"]),
            "wear_thrash": str(data["thrash_suppressed"]),
            "wear_spmi_err": str(data["spmi_errors"]),
            "advice": str(data["advice"]),
        }
        for k, exp_v in expected_diag_pairs.items():
            got_v = d.get(k)
            if got_v != exp_v:
                mismatches.append(f"{k}:{got_v}!={exp_v}")
        add_check("diag_json_parity", len(mismatches) == 0,
                  "21/21 diag fields match JSON" if not mismatches else "; ".join(mismatches[:8]))

    # 4. Profile-specific assertions
    if expect_profile == "boot-idle":
        boot_ok = (
            status == "OK"
            and mode == "off"
            and (not data["running"])
            and data["duty"] == 0
            and data["want_duty"] == 0
            and data["target_duty"] == 0
            and data["auto_mode"] == 0
            and data["rpm"] == 0
            and data["starts"] == 0
            and data["stops"] == 0
            and data["spmi_errors"] == 0
        )
        add_check("profile_boot_idle_zero_write", boot_ok,
                  f"mode={mode} duty={data['duty']} starts={data['starts']} stops={data['stops']} spmi_err={data['spmi_errors']}")
        if raw_stats is not None:
            gpio_low = "g210=0/0" in raw_stats and "broken=0" in raw_stats and "stall=0" in raw_stats
            add_check("boot_idle_tlmm_g210_low", gpio_low, "g210=0/0 verified" if gpio_low else raw_stats[:120])
    elif expect_profile == "auto-running":
        ok = status == "OK" and mode in ("auto", "quiet") and data["running"] and data["duty"] > 0
        add_check("profile_auto_running", ok, f"status={status} mode={mode} running={data['running']} duty={data['duty']}")
    elif expect_profile == "low-batt-cap":
        ok = data["low_batt_cap"] is True and data["auto_duty"] <= 65 and (not data["fast_charging"])
        add_check("profile_low_batt_cap", ok, f"low_batt_cap={data['low_batt_cap']} auto_duty={data['auto_duty']} batt_soc={data['batt_soc']}")
    elif expect_profile == "stalled":
        ok = status == "STALLED" and data["stalled"] and (not data["running"]) and data["duty"] == 0
        add_check("profile_stalled", ok, f"status={status} stalled={data['stalled']} duty={data['duty']}")
    elif expect_profile == "degraded":
        ok = status == "DEGRADED" and data["degraded"] and (not data["stalled"]) and (not data["broken"])
        add_check("profile_degraded", ok, f"status={status} degraded={data['degraded']} rpm={data['rpm']}")
    elif expect_profile == "thrash-guarded":
        ok = status == "OK" and data["thrash_suppressed"] > 0 and advice == "healthy_toggle_thrash_guarded"
        add_check("profile_thrash_guarded", ok, f"thrash={data['thrash_suppressed']} advice={advice}")
    elif expect_profile == "fault":
        ok = status == "FAULT" and data["broken"] and (not data["running"]) and data["duty"] == 0
        add_check("profile_fault", ok, f"status={status} broken={data['broken']} duty={data['duty']}")

    return _finalize_verdict(expect_profile, checks, data)


def _finalize_verdict(
    profile: str,
    checks: list[dict[str, Any]],
    telemetry: dict[str, Any] | None,
) -> dict[str, Any]:
    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if failed == 0 and passed > 0 else "FAIL",
        "readonly": True,
        "profile": profile,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "telemetry": telemetry,
    }


MONOTONIC_SERIES_KEYS = (
    "starts",
    "stops",
    "spin_min",
    "stall_kicks",
    "stall_recov",
    "thrash_suppressed",
    "spmi_errors",
)


def parse_series_stream(text: str) -> list[str]:
    """Parse NDJSON lines or a JSON array of telemetry objects into raw JSON strings."""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        arr = json.loads(stripped)
        if not isinstance(arr, list):
            raise ValueError("Series JSON input must be a list or NDJSON stream")
        return [json.dumps(item, separators=(",", ":")) for item in arr]
    lines: list[str] = []
    for raw in stripped.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("{") and s.endswith("}"):
            lines.append(s)
        else:
            raise ValueError(f"Unexpected non-JSON line in series stream: {s[:80]!r}")
    return lines


def verify_series(
    json_lines: list[str],
    sample_interval_ms: int = 500,
    assume_unplugged: bool = False,
) -> dict[str, Any]:
    """Validate multi-sample time-series telemetry invariants (Wave 11)."""
    checks: list[dict[str, Any]] = []

    def add_check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    add_check("series_min_samples", len(json_lines) >= 2, f"samples={len(json_lines)}")
    if len(json_lines) < 2:
        return {
            "schema": VERIFY_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "mode": "series",
            "sample_count": len(json_lines),
            "checks_passed": sum(1 for c in checks if c["ok"]),
            "checks_failed": sum(1 for c in checks if not c["ok"]),
            "checks": checks,
        }

    parsed: list[dict[str, Any]] = []
    bad_samples: list[str] = []
    for idx, jline in enumerate(json_lines):
        res = verify_telemetry(jline, None, None, expect_profile="any")
        if res["verdict"] != "PASS" or not isinstance(res.get("telemetry"), dict):
            failed_names = [c["name"] for c in res.get("checks", []) if not c["ok"]]
            bad_samples.append(f"#{idx}:{failed_names}")
        else:
            parsed.append(res["telemetry"])
    add_check(
        "series_per_sample_valid",
        len(bad_samples) == 0,
        f"{len(parsed)}/{len(json_lines)} samples valid" if not bad_samples else "; ".join(bad_samples[:5]),
    )
    if bad_samples:
        return {
            "schema": VERIFY_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "mode": "series",
            "sample_count": len(json_lines),
            "checks_passed": sum(1 for c in checks if c["ok"]),
            "checks_failed": sum(1 for c in checks if not c["ok"]),
            "checks": checks,
        }

    ticks = max(1, (sample_interval_ms + 499) // 500)
    mono_errs: list[str] = []
    slew_errs: list[str] = []
    hyst_errs: list[str] = []
    stall_errs: list[str] = []
    max_up_seen = 0
    max_dn_seen = 0

    for i in range(1, len(parsed)):
        prev = parsed[i - 1]
        cur = parsed[i]

        # 1. Monotonic lifetime counters (never regress within a boot session)
        for k in MONOTONIC_SERIES_KEYS:
            if cur[k] < prev[k]:
                mono_errs.append(f"t{i}.{k}:{prev[k]}->{cur[k]}")

        # 2. Mode-aware Wave-11 duty slew bounds on running-to-running transitions
        prev_d = prev["duty"]
        cur_d = cur["duty"]
        if prev_d > 0 and cur_d > 0 and not cur["broken"] and not cur["stalled"]:
            emg = (
                (cur["soc_dc"] is not None and cur["soc_dc"] >= 860)
                or (cur["batt_dc"] is not None and cur["batt_dc"] >= 440)
            )
            if cur["target_duty"] > 0:
                lim_up, lim_dn = 10 * ticks, 8 * ticks
            elif cur["auto_mode"] == 1:
                lim_up, lim_dn = 5 * ticks, 4 * ticks
            else:
                lim_up, lim_dn = 12 * ticks, 6 * ticks
            if emg:
                lim_up = 20 * ticks
            delta = cur_d - prev_d
            if delta > max_up_seen:
                max_up_seen = delta
            if -delta > max_dn_seen:
                max_dn_seen = -delta
            if delta > lim_up or -delta > lim_dn:
                slew_errs.append(
                    f"t{i}:duty {prev_d}->{cur_d} (d={delta:+d}, lim=+{lim_up}/-{lim_dn}, mode={cur['mode']})"
                )

        # 3. Low-battery 15%..18% hysteresis consistency in auto modes
        if (
            prev["auto_mode"] in (1, 2)
            and cur["auto_mode"] in (1, 2)
            and not prev["fast_charging"]
            and not cur["fast_charging"]
            and cur["batt_soc"] is not None
        ):
            soc = cur["batt_soc"]
            prev_soc = prev["batt_soc"]
            if prev["low_batt_cap"] and not cur["low_batt_cap"] and soc <= 17:
                if assume_unplugged or (prev_soc is not None and soc <= prev_soc):
                    hyst_errs.append(f"t{i}:low_batt_cap dropped at soc={soc}% (<18% hysteresis)")
            if assume_unplugged and not prev["low_batt_cap"] and cur["low_batt_cap"] and soc > 15:
                hyst_errs.append(f"t{i}:low_batt_cap engaged prematurely at soc={soc}% (>15%)")

        # 4. Stall latch integrity (cannot silently clear without OFF or restart)
        if prev["stalled"] and not cur["stalled"]:
            if cur["mode"] != "off" and cur["starts"] == prev["starts"]:
                stall_errs.append(f"t{i}:stalled cleared without OFF/restart (mode={cur['mode']})")

    add_check(
        "series_monotonic_counters",
        len(mono_errs) == 0,
        f"7 lifetime counters monotonic across {len(parsed)} samples" if not mono_errs else "; ".join(mono_errs[:6]),
    )
    add_check(
        "series_duty_slew_bound",
        len(slew_errs) == 0,
        f"slew bounded (max +{max_up_seen}%/-{max_dn_seen}%, ticks={ticks})" if not slew_errs else "; ".join(slew_errs[:6]),
    )
    add_check(
        "series_low_batt_hysteresis",
        len(hyst_errs) == 0,
        "15%..18% hysteresis consistent" if not hyst_errs else "; ".join(hyst_errs[:6]),
    )
    add_check(
        "series_stall_latch_integrity",
        len(stall_errs) == 0,
        "stall latch transitions valid" if not stall_errs else "; ".join(stall_errs[:6]),
    )

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    transitions = sum(1 for i in range(1, len(parsed)) if parsed[i]["status"] != parsed[i - 1]["status"])
    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if failed == 0 and passed > 0 else "FAIL",
        "readonly": True,
        "mode": "series",
        "sample_count": len(parsed),
        "sample_interval_ms": sample_interval_ms,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "summary": {
            "duty_min": min(s["duty"] for s in parsed),
            "duty_max": max(s["duty"] for s in parsed),
            "rpm_min": min(s["rpm"] for s in parsed),
            "rpm_max": max(s["rpm"] for s in parsed),
            "max_up_delta": max_up_seen,
            "max_down_delta": max_dn_seen,
            "status_transitions": transitions,
            "final_status": parsed[-1]["status"],
            "final_spin_min": parsed[-1]["spin_min"],
        },
    }


def _make_series_fixtures() -> tuple[dict[str, tuple[list[str], bool]], list[tuple[str, list[str], bool]]]:
    """Build deterministic Wave-11 positive & negative time-series fixtures."""
    base_obj = json.loads(_make_fixture("boot-idle")[0])

    def mk(**kw: Any) -> str:
        d = dict(base_obj)
        d.update(kw)
        return json.dumps(d, separators=(",", ":"))

    # Positive 1: Quiet Auto (+5%/-4%) cold start -> climb -> gentle cooldown -> stop
    s_quiet = [
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=0, running=False, starts=0, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=35, running=True, ramping=True, rpm=7200, starts=1, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=40, running=True, ramping=True, rpm=8400, starts=1, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=45, running=True, ramping=True, rpm=9600, starts=1, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=50, running=True, ramping=True, rpm=10800, starts=1, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=55, running=True, ramping=False, rpm=12000, starts=1, stops=0, spin_min=1),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=51, running=True, ramping=True, rpm=11000, starts=1, stops=0, spin_min=1),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=47, running=True, ramping=True, rpm=10100, starts=1, stops=0, spin_min=1),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=43, running=True, ramping=True, rpm=9100, starts=1, stops=0, spin_min=2),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=39, running=True, ramping=True, rpm=8200, starts=1, stops=0, spin_min=2),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=35, running=True, ramping=True, rpm=7300, starts=1, stops=0, spin_min=2),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=0, running=False, ramping=False, rpm=0, starts=1, stops=1, spin_min=2),
    ]

    # Positive 2: Low-battery 15%..18% hysteresis hold + clean release at 18%
    s_lowbatt = [
        mk(mode="auto", auto_mode=2, auto_duty=80, want_duty=80, duty=75, running=True, ramping=True, rpm=15800, batt_soc=17, low_batt_cap=False, starts=2, stops=1, spin_min=5),
        mk(mode="auto", auto_mode=2, auto_duty=65, want_duty=65, duty=69, running=True, ramping=True, rpm=14600, batt_soc=15, low_batt_cap=True, starts=2, stops=1, spin_min=5),
        mk(mode="auto", auto_mode=2, auto_duty=65, want_duty=65, duty=65, running=True, ramping=False, rpm=14100, batt_soc=16, low_batt_cap=True, starts=2, stops=1, spin_min=6),
        mk(mode="auto", auto_mode=2, auto_duty=65, want_duty=65, duty=65, running=True, ramping=False, rpm=14100, batt_soc=17, low_batt_cap=True, starts=2, stops=1, spin_min=6),
        mk(mode="auto", auto_mode=2, auto_duty=80, want_duty=80, duty=73, running=True, ramping=True, rpm=15400, batt_soc=18, low_batt_cap=False, starts=2, stops=1, spin_min=7),
    ]

    # Positive 3: Smart Auto high-load +12% surge + stall fail-closed -> explicit OFF reset
    s_smart_stall = [
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=35, running=True, ramping=True, rpm=7400, starts=3, stops=2, spin_min=10),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=47, running=True, ramping=True, rpm=10000, starts=3, stops=2, spin_min=10),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=59, running=True, ramping=True, rpm=12600, starts=3, stops=2, spin_min=10),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=71, running=True, ramping=True, rpm=15200, starts=3, stops=2, spin_min=11),
        mk(status="STALLED", advice="rotor_blocked_cut_power_run_off_to_reset", mode="auto", auto_mode=2, auto_duty=100, want_duty=0, duty=0, running=False, ramping=False, rpm=0, stalled=True, stall_kicks=2, starts=3, stops=3, spin_min=11),
        mk(status="OK", advice="healthy", mode="off", auto_mode=0, auto_duty=0, want_duty=0, duty=0, running=False, ramping=False, rpm=0, stalled=False, stall_kicks=2, starts=3, stops=3, spin_min=11),
    ]

    pos = {
        "series_quiet_ramp_and_cooldown": (s_quiet, False),
        "series_low_batt_hysteresis": (s_lowbatt, True),
        "series_smart_highload_and_stall": (s_smart_stall, False),
    }

    # Negative tamper series (must FAIL cleanly!)
    neg_wear = [
        mk(mode="auto", auto_mode=2, auto_duty=60, want_duty=60, duty=60, running=True, rpm=13000, starts=4, stops=3, spin_min=10),
        mk(mode="auto", auto_mode=2, auto_duty=60, want_duty=60, duty=60, running=True, rpm=13000, starts=4, stops=3, spin_min=9),
    ]
    neg_slew = [
        mk(mode="quiet", auto_mode=1, auto_duty=80, want_duty=80, duty=45, running=True, ramping=True, rpm=9600, starts=1, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=80, want_duty=80, duty=80, running=True, ramping=False, rpm=17000, starts=1, stops=0),
    ]
    neg_hyst = [
        mk(mode="auto", auto_mode=2, auto_duty=65, want_duty=65, duty=65, running=True, rpm=14000, batt_soc=15, low_batt_cap=True, starts=2, stops=1),
        mk(mode="auto", auto_mode=2, auto_duty=80, want_duty=80, duty=73, running=True, ramping=True, rpm=15500, batt_soc=16, low_batt_cap=False, starts=2, stops=1),
    ]
    neg = [
        ("tamper_series_wear_regression", neg_wear, False),
        ("tamper_series_slew_jump", neg_slew, False),
        ("tamper_series_lowbatt_chatter", neg_hyst, True),
    ]
    return pos, neg


def run_offline_series_suite() -> dict[str, Any]:
    pos, neg = _make_series_fixtures()
    all_ok = True
    total_passed = 0
    total_failed = 0
    series_results: dict[str, Any] = {}
    for name, (lines, unp) in pos.items():
        r = verify_series(lines, sample_interval_ms=500, assume_unplugged=unp)
        series_results[name] = {
            "verdict": r["verdict"],
            "sample_count": r["sample_count"],
            "checks_passed": r["checks_passed"],
            "checks_failed": r["checks_failed"],
        }
        total_passed += r["checks_passed"]
        total_failed += r["checks_failed"]
        if r["verdict"] != "PASS":
            all_ok = False

    neg_results: dict[str, str] = {}
    for name, lines, unp in neg:
        r = verify_series(lines, sample_interval_ms=500, assume_unplugged=unp)
        caught = r["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-series",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "series": series_results,
        "negative_guards": neg_results,
    }


def _make_fixture(profile: str) -> tuple[str, str, str | None]:
    """Deterministic offline mock fixtures covering all Wave 6-9 operational states."""
    base: dict[str, Any] = {
        "schema": TELEM_SCHEMA,
        "valid": True,
        "status": "OK",
        "advice": "healthy",
        "mode": "off",
        "ready": True,
        "broken": False,
        "stalled": False,
        "degraded": False,
        "running": False,
        "dark_pause": False,
        "ramping": False,
        "fast_charging": False,
        "low_batt_cap": False,
        "duty": 0,
        "want_duty": 0,
        "target_duty": 0,
        "auto_mode": 0,
        "auto_duty": 0,
        "rpm": 0,
        "soc_dc": 420,
        "batt_dc": 310,
        "batt_soc": 78,
        "starts": 0,
        "stops": 0,
        "spin_min": 0,
        "stall_kicks": 0,
        "stall_recov": 0,
        "thrash_suppressed": 0,
        "spmi_errors": 0,
    }
    raw_stats: str | None = None

    if profile == "boot-idle":
        raw_stats = (
            "ready=1 broken=0 duty=0 target=0 auto=0 auto_duty=0 running=0 dark_pause=0 "
            "rpm=0 pulses=0 starts=0 stops=0 c210=0x100 g210=0/0 batt_dc=310 soc_dc=420 "
            "err=0 want=0 ramp=0 chgr=0 stall=0 kicks=0 recov=0 degraded=0 spin_min=0 "
            "thrash=0 lowbatt=0 batt_soc=78"
        )
    elif profile == "auto-running":
        base.update(
            mode="auto", running=True, duty=62, want_duty=62, auto_mode=2, auto_duty=62,
            rpm=13400, soc_dc=685, batt_dc=388, starts=4, stops=3, spin_min=18,
        )
    elif profile == "low-batt-cap":
        base.update(
            mode="auto", running=True, low_batt_cap=True, duty=65, want_duty=65,
            auto_mode=2, auto_duty=65, rpm=14200, soc_dc=730, batt_dc=402,
            batt_soc=14, starts=8, stops=7, spin_min=31,
        )
    elif profile == "stalled":
        base.update(
            status="STALLED", advice="rotor_blocked_cut_power_run_off_to_reset",
            mode="mid", stalled=True, running=False, duty=0, want_duty=0,
            target_duty=75, rpm=0, soc_dc=650, batt_dc=385,
            starts=5, stops=5, spin_min=12, stall_kicks=2, stall_recov=0,
        )
    elif profile == "degraded":
        base.update(
            status="DEGRADED", advice="low_rpm_at_high_duty_inspect_intake_dust",
            mode="mid", degraded=True, running=True, duty=75, want_duty=75,
            target_duty=75, rpm=5800, soc_dc=690, batt_dc=390,
            starts=14, stops=13, spin_min=42,
        )
    elif profile == "thrash-guarded":
        base.update(
            advice="healthy_toggle_thrash_guarded", mode="auto", running=True,
            duty=50, want_duty=50, auto_mode=2, auto_duty=50, rpm=11200,
            starts=9, stops=8, spin_min=15, thrash_suppressed=3,
        )
    elif profile == "fault":
        base.update(
            status="FAULT", advice="spmi_hardware_fault_fail_closed",
            mode="off", broken=True, running=False, duty=0, want_duty=0,
            spmi_errors=4, starts=2, stops=2, spin_min=1,
        )
    else:
        raise ValueError(f"Unknown offline fixture profile: {profile}")

    soc_s = "n/a" if base["soc_dc"] is None else f"{base['soc_dc'] / 10:.1f}°C"
    batt_s = "n/a" if base["batt_dc"] is None else f"{base['batt_dc'] / 10:.1f}°C"
    bsoc_i = -1 if base["batt_soc"] is None else base["batt_soc"]
    diag = (
        "NX789J Cooling Fan Diagnostics\n"
        f"status={base['status']} mode={base['mode']} ready={int(base['ready'])} "
        f"broken={int(base['broken'])} stalled={int(base['stalled'])} "
        f"degraded={int(base['degraded'])} low_batt_cap={int(base['low_batt_cap'])}\n"
        f"pwm: active={base['duty']}% want={base['want_duty']}% target={base['target_duty']}% "
        f"auto={base['auto_mode']} auto_duty={base['auto_duty']}% "
        f"ramp={int(base['ramping'])} chgr_fast={int(base['fast_charging'])}\n"
        f"tach: rpm={base['rpm']} running={int(base['running'])} dark_pause={int(base['dark_pause'])}\n"
        f"thermal: soc={soc_s} batt={batt_s} batt_soc={bsoc_i}\n"
        f"wear: starts={base['starts']} stops={base['stops']} spin_min={base['spin_min']} "
        f"kicks={base['stall_kicks']} recov={base['stall_recov']} "
        f"thrash={base['thrash_suppressed']} spmi_err={base['spmi_errors']}\n"
        f"advice={base['advice']}\n"
    )
    return json.dumps(base, separators=(",", ":")), diag, raw_stats


def run_offline_suite(fixture: str) -> dict[str, Any]:
    if fixture == "series":
        return run_offline_series_suite()
    if fixture != "all":
        jtxt, dtxt, rtxt = _make_fixture(fixture)
        return verify_telemetry(jtxt, dtxt, rtxt, expect_profile=fixture)

    profiles = (
        "boot-idle",
        "auto-running",
        "low-batt-cap",
        "stalled",
        "degraded",
        "thrash-guarded",
        "fault",
    )
    results: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    for prof in profiles:
        jtxt, dtxt, rtxt = _make_fixture(prof)
        res = verify_telemetry(jtxt, dtxt, rtxt, expect_profile=prof)
        results[prof] = {
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False

    # Negative tamper checks (must FAIL cleanly!)
    tamper_cases = []
    # 1) Boot-idle with non-zero hardware starts must FAIL
    bad_boot = json.loads(_make_fixture("boot-idle")[0])
    bad_boot["starts"] = 1
    tamper_cases.append(("tamper_boot_nonzero_starts", json.dumps(bad_boot), None, "boot-idle"))
    # 2) Stalled while still running must FAIL
    bad_stall = json.loads(_make_fixture("stalled")[0])
    bad_stall["running"] = True
    bad_stall["duty"] = 75
    tamper_cases.append(("tamper_stalled_still_running", json.dumps(bad_stall), None, "stalled"))
    # 3) Low-batt cap exceeded (>65%) without overheat must FAIL
    bad_lb = json.loads(_make_fixture("low-batt-cap")[0])
    bad_lb["auto_duty"] = 85
    bad_lb["want_duty"] = 85
    tamper_cases.append(("tamper_low_batt_exceeded", json.dumps(bad_lb), None, "low-batt-cap"))
    # 4) JSON vs diag status mismatch must FAIL
    j_ok, d_ok, _ = _make_fixture("auto-running")
    tamper_cases.append(("tamper_diag_mismatch", j_ok, d_ok.replace("status=OK", "status=FAULT"), "auto-running"))

    neg_results: dict[str, str] = {}
    for name, jt, dt, prof in tamper_cases:
        r = verify_telemetry(jt, dt, None, expect_profile=prof)
        caught = r["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    series_suite = run_offline_series_suite()
    total_passed += series_suite["checks_passed"]
    total_failed += series_suite["checks_failed"]
    if series_suite["verdict"] != "PASS":
        all_ok = False
    neg_results.update(series_suite["negative_guards"])

    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "profiles": results,
        "series": series_suite["series"],
        "negative_guards": neg_results,
    }


def _find_hot_py(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return p
        raise FileNotFoundError(f"Specified hot.py not found: {explicit}")
    repo_root = Path(__file__).resolve().parents[2]
    for cand in (
        repo_root / "scripts" / "hot.py",
        repo_root / "tools" / "hot.py",
        Path("hot.py"),
    ):
        if cand.is_file():
            return cand
    raise FileNotFoundError("hot.py not found; pass --hot-py PATH or use --stdin")


def _run_readonly_com7_cmd(hot_py: Path, port: str, cmd: str, timeout_s: int) -> str:
    """Execute a strictly allowlisted read-only command via hot.py over COM7 (zero writes ever)."""
    if cmd not in ALLOWED_READONLY_COM7_CMDS:
        raise RuntimeError(f"Refusing non-allowlisted / non-readonly command: {cmd}")
    proc = subprocess.run(
        [sys.executable, str(hot_py), "--port", port, "exec", cmd],
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"COM7 read-only command failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def _extract_first_json_line(text: str) -> str | None:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            return s
    return None


def run_com7_live(port: str, hot_py_arg: str | None, expect_profile: str, timeout_s: int) -> dict[str, Any]:
    """Read-only live capture over COM7 for Coordinator's post-flash harness."""
    hot_py = _find_hot_py(hot_py_arg)
    json_out = _run_readonly_com7_cmd(hot_py, port, READONLY_JSON_CMD, timeout_s)
    diag_out = _run_readonly_com7_cmd(hot_py, port, READONLY_DIAG_CMD, timeout_s)
    stats_out = _run_readonly_com7_cmd(hot_py, port, READONLY_STATS_CMD, timeout_s)

    jline = _extract_first_json_line(json_out)
    if jline is None:
        return _finalize_verdict(
            expect_profile,
            [{"name": "com7_json_capture", "ok": False, "detail": f"No JSON in output: {json_out[:160]!r}"}],
            None,
        )
    raw_stats = None
    for line in stats_out.splitlines():
        s = line.strip()
        if "ready=" in s and "duty=" in s:
            raw_stats = s
            break
    return verify_telemetry(jline, diag_out, raw_stats, expect_profile=expect_profile)


def run_com7_series_live(
    count: int,
    port: str,
    interval_ms: int,
    hot_py_arg: str | None,
    timeout_s: int,
    assume_unplugged: bool = False,
    series_out: str | None = None,
) -> dict[str, Any]:
    """Read-only live multi-sample time-series capture over COM7 (Wave 12)."""
    if count < 2 or count > 60:
        raise ValueError(f"--com7-series count must be in 2..60, got {count}")
    if interval_ms < 10 or interval_ms > 30000:
        raise ValueError(f"--interval-ms must be in 10..30000, got {interval_ms}")

    hot_py = _find_hot_py(hot_py_arg)
    samples: list[str] = []
    for i in range(count):
        t0 = time.monotonic()
        raw_out = _run_readonly_com7_cmd(hot_py, port, READONLY_JSON_CMD, timeout_s)
        jline = _extract_first_json_line(raw_out)
        if jline is None:
            return {
                "schema": VERIFY_SCHEMA,
                "verdict": "FAIL",
                "readonly": True,
                "mode": "com7-series",
                "port": port,
                "requested_samples": count,
                "captured_samples": len(samples),
                "interval_ms": interval_ms,
                "checks_passed": 0,
                "checks_failed": 1,
                "checks": [
                    {
                        "name": "com7_series_capture",
                        "ok": False,
                        "detail": f"Sample #{i} contained no JSON: {raw_out[:160]!r}",
                    }
                ],
            }
        samples.append(jline)
        if i + 1 < count:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            rem_s = (interval_ms - elapsed_ms) / 1000.0
            if rem_s > 0.0:
                time.sleep(rem_s)

    if series_out:
        Path(series_out).write_text("\n".join(samples) + "\n", encoding="utf-8", newline="\n")

    verdict = verify_series(samples, sample_interval_ms=interval_ms, assume_unplugged=assume_unplugged)
    verdict["mode"] = "com7-series"
    verdict["port"] = port
    verdict["requested_samples"] = count
    verdict["captured_samples"] = len(samples)
    verdict["interval_ms"] = interval_ms
    return verdict


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-write NX789J cooling fan acceptance verifier (Wave 6-12).")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--offline-fixture",
        choices=("all", "series", "boot-idle", "auto-running", "low-batt-cap", "stalled", "degraded", "thrash-guarded", "fault"),
        help="Run deterministic offline fixture verification (host CI).",
    )
    src.add_argument("--stdin", action="store_true", help="Read rw-fanctl json (+ optional diag/raw stats) from stdin.")
    src.add_argument("--json-file", help="Path to captured `rw-fanctl json` output file.")
    src.add_argument("--series", metavar="PATH", help="Path to NDJSON or JSON-array time-series capture of `rw-fanctl json`.")
    src.add_argument("--series-stdin", action="store_true", help="Read NDJSON or JSON-array time-series capture from stdin.")
    src.add_argument("--com7", help="Serial port (e.g. COM7) for Coordinator's strictly read-only live verification.")
    src.add_argument(
        "--com7-series",
        type=int,
        metavar="N",
        help="Collect N strictly read-only live JSON samples via COM7 and run time-series invariant checks (2..60).",
    )

    ap.add_argument("--port", default="COM7", help="Serial port for --com7-series mode (default: COM7).")
    ap.add_argument("--diag-file", help="Optional path to captured `rw-fanctl diag` output for dual-source parity check.")
    ap.add_argument("--raw-stats", help="Optional raw `hw.nx789j_fan_stats` line for GPIO g210=0/0 boot verification.")
    ap.add_argument("--raw-stats-file", help="Optional path to raw `hw.nx789j_fan_stats` line.")
    ap.add_argument(
        "--interval-ms",
        "--sample-interval-ms",
        dest="interval_ms",
        type=int,
        default=500,
        help="Sampling interval in ms for --series / --com7-series slew scaling (default: 500).",
    )
    ap.add_argument("--assume-unplugged", action="store_true", help="Enforce strict unplugged 15%%..18%% low-batt hysteresis in series modes.")
    ap.add_argument("--series-out", help="Optional path to save captured NDJSON stream in --com7-series mode.")
    ap.add_argument("--hot-py", help="Explicit path to hot.py (for --com7 / --com7-series mode).")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout in seconds for COM7 modes.")
    ap.add_argument(
        "--expect-profile",
        choices=VALID_PROFILES,
        default="any",
        help="Expected operational profile to enforce.",
    )
    ap.add_argument("--json-out", help="Optional path to write the strict JSON verdict.")
    args = ap.parse_args(argv)

    try:
        if args.offline_fixture:
            verdict = run_offline_suite(args.offline_fixture)
        elif args.com7_series is not None:
            verdict = run_com7_series_live(
                count=args.com7_series,
                port=args.port,
                interval_ms=args.interval_ms,
                hot_py_arg=args.hot_py,
                timeout_s=args.timeout,
                assume_unplugged=args.assume_unplugged,
                series_out=args.series_out,
            )
        elif args.series:
            lines = parse_series_stream(Path(args.series).read_text(encoding="utf-8"))
            verdict = verify_series(lines, sample_interval_ms=args.interval_ms, assume_unplugged=args.assume_unplugged)
        elif args.series_stdin:
            lines = parse_series_stream(sys.stdin.read())
            verdict = verify_series(lines, sample_interval_ms=args.interval_ms, assume_unplugged=args.assume_unplugged)
        elif args.stdin:
            stream = sys.stdin.read()
            jline, diag_inline, stats_inline = extract_json_and_diag_from_stream(stream)
            diag_txt = Path(args.diag_file).read_text(encoding="utf-8") if args.diag_file else diag_inline
            raw_stats = args.raw_stats or (
                Path(args.raw_stats_file).read_text(encoding="utf-8").strip() if args.raw_stats_file else stats_inline
            )
            verdict = verify_telemetry(jline, diag_txt, raw_stats, expect_profile=args.expect_profile)
        elif args.json_file:
            jline = Path(args.json_file).read_text(encoding="utf-8").strip()
            diag_txt = Path(args.diag_file).read_text(encoding="utf-8") if args.diag_file else None
            raw_stats = args.raw_stats or (
                Path(args.raw_stats_file).read_text(encoding="utf-8").strip() if args.raw_stats_file else None
            )
            verdict = verify_telemetry(jline, diag_txt, raw_stats, expect_profile=args.expect_profile)
        else:
            verdict = run_com7_live(args.com7, args.hot_py, args.expect_profile, args.timeout)
    except Exception as exc:
        verdict = {
            "schema": VERIFY_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "error": str(exc),
        }
        out_s = json.dumps(verdict, ensure_ascii=False, indent=2) + "\n"
        if args.json_out:
            Path(args.json_out).write_text(out_s, encoding="utf-8", newline="\n")
        sys.stdout.write(out_s)
        return 2

    out_s = json.dumps(verdict, ensure_ascii=False, indent=2) + "\n"
    if args.json_out:
        Path(args.json_out).write_text(out_s, encoding="utf-8", newline="\n")
    sys.stdout.write(out_s)
    return 0 if verdict.get("verdict") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
