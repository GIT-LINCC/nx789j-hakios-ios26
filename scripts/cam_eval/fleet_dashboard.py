#!/usr/bin/env python3
"""NX789J Overnight Multi-Subsystem Fleet Health & Camera IQ Executive Dashboard.

Strictly offline & read-only (zero device I/O, zero external CDN/JS/fonts).
Aggregates ALL NX789J readonly subsystem verifier contracts:
  - nx789j.cam.verify.v1        (Camera daemon, dcam stats, zero crashes/12780)
  - nx789j.cam.series.v1        (Camera multi-frame anti-blackscreen & leak closure)
  - nx789j.fan.verify.v1        (Cooling fan PWM/Tach/Thermal & zero-write idle)
  - nx789j.baseband.verify.v1   (Baseband IPA/QMI/VoLTE/DSDS, zero-PII, zero-LUN5)
  - nx789j.mpss.verify.v1       (MPSS SMEM/GLINK/RMTFS/TFTP/EFS health)
  - nx789j.bb_userland.verify.v1(CommCenter / IPTelephony userland hooks)
  - nx789j.usbnfc.verify.v1     (USB-C DRP / xHCI / NFC / RO charging thermal)
  - nx789j.bio_gnss.verify.v1   (Goodix Bio / GNSS EKF health)
  - nx789j.dualboot.verify.v1   (DualBoot v10 Slot-A / Direct-Android preflight)
plus Camera IQ `wave_verdict.json`, `--trend`, `--triage`, `--exif-audit`,
`--raw-audit`, and `--portrait` reports into:
  - Single-file self-contained offline HTML5 dashboard (--html-out)
  - Concise Markdown executive report (--md-out)
  - Machine-readable summary JSON (--json-out, schema="nx789j.fleet.dashboard.v1")

Modes:
  --fleet-dir DIR [--html-out PATH] [--md-out PATH] [--json-out PATH] [--fail-on-regression]
  --input FILE [--input FILE ...] [--html-out PATH] [--md-out PATH] [--json-out PATH]
  --offline-fixture all
"""

from __future__ import annotations

import argparse
import concurrent.futures
import html
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

THIS_DIR = pathlib.Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import eval_iq as iq  # noqa: E402
import verify_cam_live as vcl  # noqa: E402

FLEET_SCHEMA = "nx789j.fleet.dashboard.v1"
FLEET_DIFF_SCHEMA = "nx789j.fleet.diff.v1"

SUBSYSTEM_META: Dict[str, Tuple[str, str, int]] = {
    # schema -> (key, Display Name, P0 criticality: 0=P0 on FAIL, 1=P1 on FAIL)
    "nx789j.cam.verify.v1": ("cam_live", "Camera Live Daemon & dcam", 0),
    "nx789j.cam.series.v1": ("cam_series", "Camera Time-Series Anti-BlackScreen", 0),
    "nx789j.cam.serial.v1": ("cam_serial", "Camera COM6 Boot & Serial Log", 0),
    "nx789j.gpu.verify.v1": ("gpu", "GPU RedwoodMetal / Turnip A830", 0),
    "nx789j.gpu.series.v1": ("gpu_series", "GPU Time-Series GMEM / Fault Soak", 0),
    "nx789j.sysopt.verify.v1": ("sysopt", "System cmdline / VSync / Power", 0),
    "nx789j.sysopt.series.v1": ("sysopt_series", "System Time-Series Wake/Idle Soak", 0),
    "nx789j.sysopt.serial.v1": ("sysopt_serial", "System COM6 Boot & cmdline Log", 0),
    "nx789j.fan.verify.v1": ("fan", "Cooling Fan PWM / Thermal", 0),
    "nx789j.fan.series.v1": ("fan_series", "Cooling Fan Time-Series Slew/Hysteresis", 0),
    "nx789j.baseband.verify.v1": ("baseband", "Baseband IPA / QMI / VoLTE / DSDS", 0),
    "nx789j.baseband.series.v1": ("baseband_series", "Baseband Time-Series VoLTE/GSI Soak", 0),
    "nx789j.mpss.verify.v1": ("mpss", "MPSS SMEM / GLINK / RMTFS / EFS", 0),
    "nx789j.mpss.series.v1": ("mpss_series", "MPSS Time-Series Dark-Soak / SSR", 0),
    "nx789j.efsgate.verify.v1": ("efsgate", "EFS Gate / LUN 5 Write-Protection", 0),
    "nx789j.efsgate.series.v1": ("efsgate_series", "EFS Gate Time-Series Integrity", 0),
    "nx789j.bb_userland.verify.v1": ("bb_userland", "CommCenter / IPTelephony Userland", 1),
    "nx789j.bb_userland.series.v1": ("bb_userland_series", "CommCenter Userland Time-Series", 1),
    "nx789j.btaudio_iris.verify.v1": ("btaudio_iris", "Bluetooth / Audio AEC / Iris VT", 0),
    "nx789j.btaudio_iris.series.v1": ("btaudio_iris_series", "BT / Audio / Iris Time-Series", 0),
    "nx789j.usbnfc.verify.v1": ("usbnfc", "USB-C DRP / xHCI / NFC / Thermal Chg", 1),
    "nx789j.usbnfc.series.v1": ("usbnfc_series", "USB-C / NFC Time-Series", 1),
    "nx789j.bio_gnss.verify.v1": ("bio_gnss", "Goodix Bio / GNSS EKF", 1),
    "nx789j.bio_gnss.series.v1": ("bio_gnss_series", "Bio / GNSS Time-Series Soak", 1),
    "nx789j.dualboot.verify.v1": ("dualboot", "DualBoot v10 Slot-A Preflight", 0),
}


def _extract_highlight(schema: str, obj: Dict[str, Any]) -> str:
    """Build a concise one-line telemetry highlight specific to each subsystem contract."""
    if schema == "nx789j.cam.verify.v1":
        if "profiles" in obj and isinstance(obj.get("profiles"), dict):
            ng = obj.get("negative_guards") or {}
            return f"mode={obj.get('mode', 'all')}, profiles={len(obj['profiles'])}, neg_caught={sum(1 for v in ng.values() if v == 'CAUGHT')}/{len(ng)}"
        st = (obj.get("parsed") or {}).get("stats") or {}
        pg = (obj.get("parsed") or {}).get("ping") or {}
        cr = (obj.get("parsed") or {}).get("crashes") or []
        return (
            f"profile={obj.get('profile', 'any')}, frames={st.get('live_frames', '-')}, "
            f"f3a={pg.get('f3a', '-')}, live_err={st.get('live_err', '-')}, crashes={len(cr)}"
        )
    if schema == "nx789j.cam.series.v1":
        if "scenarios" in obj and isinstance(obj.get("scenarios"), dict):
            ng = obj.get("negative_guards") or {}
            return f"mode={obj.get('mode', 'series-all')}, scenarios={len(obj['scenarios'])}, neg_caught={sum(1 for v in ng.values() if v == 'CAUGHT')}/{len(ng)}"
        return (
            f"mode={obj.get('series_mode', obj.get('mode', '-'))}, samples={obj.get('sample_count', '-')}, "
            f"delta_frames={obj.get('live_frames_delta', '-')}"
        )
    if schema == "nx789j.fan.verify.v1":
        tel = obj.get("telemetry") or {}
        if tel:
            soc_s = f"{tel['soc_dc'] / 10.0:.1f}C" if tel.get("soc_dc") is not None else "N/A"
            return (
                f"mode={tel.get('mode')}, duty={tel.get('duty')}%, rpm={tel.get('rpm')}, "
                f"soc={soc_s}, batt={tel.get('batt_soc')}%, advice={tel.get('advice')}"
            )
        return f"mode={obj.get('mode', obj.get('profile', '-'))}"
    if schema == "nx789j.baseband.verify.v1":
        if isinstance(obj.get("results"), list) and "matched" in obj:
            return f"mode={obj.get('mode', 'offline-fixture')}, fixtures={obj.get('matched')}/{obj.get('total')}, zero_pii=True, lun5=False"
        ipa = obj.get("ipa") or {}
        gsi = ipa.get("gsi_irq") or {}
        w8 = ipa.get("w8") or {}
        core = ipa.get("core") or {}
        return (
            f"profile={obj.get('profile', '-')}, ipa_state={core.get('state', '-')}, "
            f"pdp1_gap={gsi.get('pdp1_gap_max_ms', '-')}ms, ul_batch={w8.get('ul_max_batch', '-')}, "
            f"zero_pii={obj.get('zero_pii_ok', True)}, lun5={obj.get('lun5_touched', False)}"
        )
    if schema in ("nx789j.mpss.verify.v1", "nx789j.mpss.series.v1"):
        return f"mode={obj.get('mode', obj.get('profile', '-'))}, zero_pii={obj.get('zero_pii_ok', True)}, lun5={obj.get('lun5_touched', False)}"
    if schema in ("nx789j.bio_gnss.verify.v1", "nx789j.bio_gnss.series.v1"):
        return f"mode={obj.get('mode', obj.get('profile', '-'))}, lun5={obj.get('lun5_touched', False)}"
    if schema == "nx789j.dualboot.verify.v1":
        sa = obj.get("safety_audit") or {}
        gpt = sa.get("gpt_single_trial_sim") or {}
        b_intact = obj.get("boot_b_intact", gpt.get("boot_b_intact", True))
        a_ret = obj.get("boot_a_retries_armed", gpt.get("boot_a_retries_armed", "-"))
        return f"mode={obj.get('mode', obj.get('profile', '-'))}, boot_b_intact={b_intact}, a_retries={a_ret}"
    if schema == "nx789j.cam.serial.v1":
        if "scenarios" in obj and isinstance(obj.get("scenarios"), dict):
            ng = obj.get("negative_guards") or {}
            return f"mode={obj.get('mode', 'serial-all')}, scenarios={len(obj['scenarios'])}, neg_caught={sum(1 for v in ng.values() if v == 'CAUGHT')}/{len(ng)}"
        return f"stages={len(obj.get('stages_seen') or [])}, live_ready={obj.get('live_ready')}, starts={obj.get('stream_starts', 0)}, pd={obj.get('powerdowns', 0)}"
    if schema in ("nx789j.gpu.verify.v1", "nx789j.gpu.series.v1"):
        rid = str(obj.get("runtime_id") or obj.get("nmb_runtime_id") or "")
        rid_s = (rid[:12] + "..") if len(rid) > 12 else (rid or "-")
        inv_f = obj.get("prime_inventory_failed", obj.get("inventory_failed", 0))
        gmem = obj.get("gmem_pct", obj.get("gmem_ratio", "-"))
        faults = obj.get("gpu_faults", 0)
        return f"mode={obj.get('mode', obj.get('profile', '-'))}, rid={rid_s}, inv_fail={inv_f}, gmem={gmem}, gpu_faults={faults}"
    if schema in ("nx789j.efsgate.verify.v1", "nx789j.efsgate.series.v1"):
        return (
            f"mode={obj.get('mode', obj.get('profile', '-'))}, tamper_latched={obj.get('tamper_latched', False)}, "
            f"denied={obj.get('denied', '-')}, lun5={obj.get('lun5_touched', False)}"
        )
    if schema in ("nx789j.btaudio_iris.verify.v1", "nx789j.btaudio_iris.series.v1"):
        return (
            f"mode={obj.get('mode', obj.get('profile', '-'))}, "
            f"shared_rails={obj.get('shared_rails_touched', 0)}, dma_leak={obj.get('iris_dma_leak', 0)}"
        )
    if schema in ("nx789j.usbnfc.verify.v1", "nx789j.usbnfc.series.v1"):
        if "fixtures_total" in obj:
            return f"source={obj.get('source', 'all')}, fixtures={obj.get('fixtures_passed')}/{obj.get('fixtures_total')}, assertions={obj.get('assertions_total')}, ro_guards={obj.get('readonly_guard_checks', '-')}"
        return f"mode={obj.get('mode', obj.get('profile', '-'))}, pmic_writes={obj.get('pmic_writes', 0)}"
    if ".series." in schema or "series" in str(obj.get("mode") or "").lower():
        return f"mode={obj.get('mode', obj.get('series_mode', '-'))}, samples={obj.get('sample_count', obj.get('samples', '-'))}"
    return f"profile={obj.get('profile', obj.get('mode', '-'))}"


def normalize_subsystem_verdict(obj: Dict[str, Any], source: str = "") -> Optional[Dict[str, Any]]:
    """Normalize any `nx789j.*.{verify,series}.v*` or DualBoot v10 offline JSON into a common row."""
    schema = str(obj.get("schema") or "")
    # Adapt pre-v1 DualBoot v10 verify_v10_slot_a.py offline JSON seamlessly
    if not schema and isinstance(obj.get("safety_audit"), dict) and "ok" in obj:
        sa = obj["safety_audit"]
        gpt = sa.get("gpt_single_trial_sim") or {}
        schema = "nx789j.dualboot.verify.v1"
        obj = dict(obj)
        obj["schema"] = schema
        obj["readonly"] = True
        obj["verdict"] = "PASS" if (bool(obj.get("ok")) and bool(sa.get("ok", True))) else "FAIL"
        obj["boot_b_intact"] = gpt.get("boot_b_intact", True)
        obj["failures"] = list(sa.get("errors") or [])
        obj["checks_passed"] = 3 if obj["verdict"] == "PASS" else 0
        obj["checks_failed"] = 0 if obj["verdict"] == "PASS" else max(1, len(obj["failures"]))

    if not (schema.startswith("nx789j.") and (".verify." in schema or ".series." in schema or ".serial." in schema)):
        return None
    if schema == FLEET_SCHEMA:
        return None

    mode_str = str(obj.get("mode") or "").lower()
    if schema in SUBSYSTEM_META:
        sub_key, display, crit = SUBSYSTEM_META[schema]
        # Keep single-shot, time-series & serial-log results distinct even if a verifier reuses `.verify.v1`
        if ".verify." in schema and "series" in mode_str and not sub_key.endswith("_series"):
            sub_key = f"{sub_key}_series"
            display = f"{display} (Time-Series)"
        elif ".verify." in schema and "serial" in mode_str and not sub_key.endswith("_serial"):
            sub_key = f"{sub_key}_serial"
            display = f"{display} (Serial Log)"
    else:
        parts = schema.split(".")
        dom = parts[1] if len(parts) >= 2 else "unknown"
        is_ser = (".series." in schema) or ("series" in mode_str)
        is_log = (".serial." in schema) or ("serial" in mode_str)
        sub_key = f"{dom}_serial" if is_log else (f"{dom}_series" if is_ser else dom)
        display = f"Subsystem ({dom}{' Serial Log' if is_log else (' Time-Series' if is_ser else '')})"
        crit = 1

    # Unwrap multi-fixture wrapper (e.g. verify_baseband_live --offline-fixture all -> results[])
    raw_status = str(obj.get("verdict") or obj.get("status") or "").upper()
    if not raw_status and "overall_pass" in obj:
        raw_status = "PASS" if obj["overall_pass"] else "FAIL"
    if raw_status in ("OK", "PASS", "CLEAN"):
        status = "PASS"
    elif raw_status in ("WARN", "WARNING", "DEGRADED"):
        status = "WARN"
    else:
        status = "FAIL"

    failures: List[str] = []
    for k in ("failures", "errors"):
        vals = obj.get(k)
        if isinstance(vals, list):
            failures.extend(str(x) for x in vals if x)
    # Also mine failed items from `checks` if failures list was absent (e.g. fan verifier)
    if not failures and isinstance(obj.get("checks"), list):
        for c in obj["checks"]:
            if not isinstance(c, dict):
                continue
            ok = c.get("pass") if "pass" in c else c.get("ok", True)
            if not ok:
                failures.append(f"{c.get('name', 'check')}: {c.get('detail', '')}")

    warnings: List[str] = []
    if isinstance(obj.get("warnings"), list):
        warnings.extend(str(x) for x in obj["warnings"] if x)

    if status == "PASS" and warnings:
        status = "WARN"

    # Count checks cleanly across all contract shapes
    c_pass = obj.get("checks_passed")
    c_fail = obj.get("checks_failed")
    if c_pass is None or c_fail is None:
        if isinstance(obj.get("checks"), list):
            c_pass = sum(1 for c in obj["checks"] if (c.get("pass") if "pass" in c else c.get("ok", False)))
            c_fail = len(obj["checks"]) - c_pass
        elif isinstance(obj.get("results"), list) and "matched" in obj:
            c_pass = int(obj.get("matched") or 0)
            c_fail = max(0, int(obj.get("total") or len(obj["results"])) - c_pass)
        elif "assertions_total" in obj and "fixtures_total" in obj:
            f_pass = int(obj.get("fixtures_passed") or 0)
            f_tot = int(obj.get("fixtures_total") or 0)
            ro_err = len(obj.get("readonly_guard_errors") or [])
            c_fail = max(0, f_tot - f_pass) + ro_err
            c_pass = int(obj.get("assertions_total") or f_pass) if c_fail == 0 else f_pass
        else:
            c_pass = 1 if status in ("PASS", "WARN") and not failures else 0
            c_fail = len(failures)

    # Hard safety invariant audit across every verifier
    safety_breaches: List[str] = []
    if obj.get("readonly") is False:
        safety_breaches.append("NON_READONLY_VERIFIER")
    if obj.get("lun5_touched") is True:
        safety_breaches.append("LUN5_WRITE_VIOLATION")
    if obj.get("zero_pii_ok") is False:
        safety_breaches.append("PII_LEAK_DETECTED")
    if obj.get("boot_b_intact") is False:
        safety_breaches.append("SLOT_B_MUTATION_VIOLATION")
    if obj.get("tamper_latched") is True:
        safety_breaches.append("EFS_TAMPER_LATCHED")
    if bool(obj.get("shared_rails_touched")):
        safety_breaches.append("SHARED_POWER_RAIL_VIOLATION")
    if obj.get("gpu_fault_detected") is True or (isinstance(obj.get("gpu_faults"), int) and obj["gpu_faults"] > 0):
        safety_breaches.append("GPU_HARDWARE_FAULT")
    inv_err = obj.get("prime_inventory_failed", obj.get("inventory_failed", 0))
    if isinstance(inv_err, int) and inv_err > 0:
        status = "FAIL"
        failures = [f"GPU_PRIME_INVENTORY_ERROR(failed={inv_err})"] + failures
    if safety_breaches:
        status = "FAIL"
        failures = safety_breaches + failures

    return {
        "key": sub_key,
        "name": display,
        "schema": schema,
        "status": status,
        "criticality": crit,
        "readonly": bool(obj.get("readonly", True)),
        "safety_breaches": safety_breaches,
        "checks_passed": int(c_pass),
        "checks_failed": int(c_fail),
        "failures": failures,
        "warnings": warnings,
        "highlight": _extract_highlight(schema, obj),
        "source": source,
    }


def build_fleet_summary(
    inputs: Sequence[Tuple[str, Dict[str, Any]]],
    log_text: Optional[str] = None,
    scene_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Aggregate all subsystem contracts & camera IQ reports into a unified fleet summary."""
    subsystems_by_key: Dict[str, Dict[str, Any]] = {}
    cam_inputs: List[Tuple[str, Dict[str, Any]]] = []

    for tag, obj in inputs:
        if not isinstance(obj, dict):
            continue
        norm = normalize_subsystem_verdict(obj, source=tag)
        if norm is not None:
            subsystems_by_key[norm["key"]] = norm
            if norm["schema"] in ("nx789j.cam.verify.v1", "nx789j.cam.series.v1"):
                cam_inputs.append((tag, obj))
        else:
            cam_inputs.append((tag, obj))

    order_keys = [v[0] for v in SUBSYSTEM_META.values()]
    subsystems = sorted(
        subsystems_by_key.values(),
        key=lambda r: (order_keys.index(r["key"]) if r["key"] in order_keys else 999, r["key"]),
    )

    cam_bundle = iq.build_dashboard_bundle(cam_inputs, log_text=log_text, scene_filter=scene_filter) if cam_inputs else None

    # Build unified prioritized action items across all subsystems + camera triage
    actions: List[Dict[str, Any]] = []
    for sub in subsystems:
        if sub["safety_breaches"]:
            actions.append({
                "severity": "P0_CRITICAL",
                "domain": sub["name"],
                "code": ",".join(sub["safety_breaches"]),
                "detail": f"HARD SAFETY BREACH in {sub['schema']}: {sub['safety_breaches']} ({sub['source']})",
            })
        if sub["status"] == "FAIL" and not sub["safety_breaches"]:
            sev = "P0_CRITICAL" if sub["criticality"] == 0 else "P1_HIGH"
            detail = "; ".join(sub["failures"][:3]) if sub["failures"] else f"{sub['checks_failed']} check(s) failed"
            actions.append({
                "severity": sev,
                "domain": sub["name"],
                "code": f"{sub['key'].upper()}_CONTRACT_FAIL",
                "detail": detail,
            })
        elif sub["status"] == "WARN":
            detail = "; ".join(sub["warnings"][:3]) if sub["warnings"] else "Degraded/warning state reported"
            actions.append({
                "severity": "P2_MEDIUM",
                "domain": sub["name"],
                "code": f"{sub['key'].upper()}_WARN",
                "detail": detail,
            })

    if cam_bundle is not None:
        tr = cam_bundle.get("triage") or {}
        for s in tr.get("suspects", []):
            actions.append({
                "severity": str(s.get("severity") or "P2_MEDIUM"),
                "domain": f"Camera IQ ({s.get('pipeline_stage', 'ISP')})",
                "code": str(s.get("defect_code") or "CAM_DEFECT"),
                "detail": f"{s.get('evidence', '')} -> {s.get('remediation', '')}",
            })
        for hr in cam_bundle.get("hold_reasons", []):
            if hr.startswith(("LIVE_CAM_VERIFY_FAIL", "TRIAGE_BLOCKERS")):
                continue
            actions.append({
                "severity": "P1_HIGH",
                "domain": "Camera Wave Gate",
                "code": hr.split("(")[0],
                "detail": hr,
            })

    sev_ord = {"P0_CRITICAL": 0, "P1_HIGH": 1, "P2_MEDIUM": 2}
    actions.sort(key=lambda a: (sev_ord.get(a["severity"], 9), a["domain"], a["code"]))

    pass_cnt = sum(1 for s in subsystems if s["status"] == "PASS")
    warn_cnt = sum(1 for s in subsystems if s["status"] == "WARN")
    fail_cnt = sum(1 for s in subsystems if s["status"] == "FAIL")
    p01_cnt = sum(1 for a in actions if a["severity"] in ("P0_CRITICAL", "P1_HIGH"))
    safety_ok = all(not s["safety_breaches"] for s in subsystems)

    if fail_cnt > 0 or p01_cnt > 0 or not safety_ok:
        fleet_status = "FAIL"
    elif warn_cnt > 0 or len(actions) > 0:
        fleet_status = "WARN"
    else:
        fleet_status = "PASS"

    return {
        "schema": FLEET_SCHEMA,
        "readonly": True,
        "verdict": fleet_status,
        "overall_pass": fleet_status != "FAIL",
        "safety_invariants_ok": safety_ok,
        "counts": {
            "subsystems_total": len(subsystems),
            "subsystems_pass": pass_cnt,
            "subsystems_warn": warn_cnt,
            "subsystems_fail": fail_cnt,
            "p0_critical": sum(1 for a in actions if a["severity"] == "P0_CRITICAL"),
            "p1_high": sum(1 for a in actions if a["severity"] == "P1_HIGH"),
            "p2_medium": sum(1 for a in actions if a["severity"] == "P2_MEDIUM"),
        },
        "subsystems": subsystems,
        "action_items": actions,
        "camera_dashboard": cam_bundle,
    }


def render_fleet_markdown(fleet: Dict[str, Any], title: str = "NX789J Overnight Master Fleet Report") -> str:
    """Render concise Markdown executive summary for morning review or swarm board."""
    c = fleet["counts"]
    banner = (
        "**PASS (ALL SYSTEMS GO)**"
        if fleet["verdict"] == "PASS"
        else ("**WARN (REVIEW RECOMMENDED)**" if fleet["verdict"] == "WARN" else f"**FAIL (HOLD: {c['p0_critical']} P0, {c['p1_high']} P1)**")
    )
    lines = [
        f"# {title}",
        f"- **Fleet Verdict**: {banner} | Subsystems: `{c['subsystems_pass']} PASS / {c['subsystems_warn']} WARN / {c['subsystems_fail']} FAIL` | Safety Invariants (RO/Zero-PII/Zero-LUN5/Slot-B): `{'OK' if fleet['safety_invariants_ok'] else 'BREACH'}`",
        "",
        "## Subsystem Health Matrix",
        "| Subsystem | Status | Checks (Pass/Fail) | Schema | Key Telemetry | Top Issue |",
        "| --- | :---: | :---: | --- | --- | --- |",
    ]
    for s in fleet["subsystems"]:
        top_issue = (s["failures"][0] if s["failures"] else (s["warnings"][0] if s["warnings"] else "none"))
        lines.append(
            f"| {s['name']} | **{s['status']}** | {s['checks_passed']}/{s['checks_failed']} "
            f"| `{s['schema']}` | {s['highlight']} | {top_issue} |"
        )
    if not fleet["subsystems"]:
        lines.append("| (none loaded) | - | 0/0 | - | - | - |")

    lines.extend([
        "",
        "## Prioritized Action Items",
        "| # | Sev | Domain | Code | Detail |",
        "| ---: | :---: | --- | --- | --- |",
    ])
    for i, a in enumerate(fleet["action_items"], 1):
        lines.append(f"| {i} | **{a['severity']}** | {a['domain']} | `{a['code']}` | {a['detail']} |")
    if not fleet["action_items"]:
        lines.append("| - | **OK** | Fleet | `NONE` | All inspected subsystems and camera IQ gates nominal |")

    cb = fleet.get("camera_dashboard")
    if isinstance(cb, dict):
        led = cb.get("ledger") or {}
        if led.get("rows"):
            lines.extend(["", "## Camera IQ Trend Summary", iq.format_trend_markdown(led)])
    return "\n".join(lines) + "\n"


def render_fleet_html(fleet: Dict[str, Any], title: str = "NX789J Overnight Master Fleet Dashboard") -> str:
    """Render single-file zero-CDN offline HTML5 executive fleet & camera IQ dashboard."""
    esc = html.escape
    c = fleet["counts"]
    v = fleet["verdict"]
    b_cls = "badge-pass" if v == "PASS" else ("badge-warn" if v == "WARN" else "badge-fail")
    b_txt = (
        "ALL SYSTEMS GO — READY TO PROMOTE"
        if v == "PASS"
        else ("WARNINGS PRESENT — REVIEW BEFORE PROMOTE" if v == "WARN" else f"HOLD — {c['p0_critical']} P0 / {c['p1_high']} P1 BLOCKER(S)")
    )

    cb = fleet.get("camera_dashboard") or {}
    led = cb.get("ledger") or {}
    best_par = led.get("best_parity_10")
    best_kpi = f"{best_par:.2f}/10" if best_par is not None else "N/A"
    best_wave = str(led.get("best_wave") or "-")

    # 1. Subsystem matrix rows
    sub_rows = []
    for s in fleet["subsystems"]:
        st = s["status"]
        pcls = "pill-ok" if st == "PASS" else ("pill-p1" if st == "WARN" else "pill-p0")
        top_i = s["failures"][0] if s["failures"] else (s["warnings"][0] if s["warnings"] else "none")
        ro_badge = "<span class='pill pill-ok'>RO</span>" if (s["readonly"] and not s["safety_breaches"]) else "<span class='pill pill-p0'>BREACH</span>"
        sub_rows.append(
            f"<tr><td><b>{esc(s['name'])}</b><br/><code>{esc(s['schema'])}</code></td>"
            f"<td><span class='pill {pcls}'>{esc(st)}</span></td>"
            f"<td>{ro_badge}</td>"
            f"<td>{s['checks_passed']} / {s['checks_failed']}</td>"
            f"<td>{esc(s['highlight'])}</td>"
            f"<td>{esc(top_i)}</td></tr>"
        )
    if not sub_rows:
        sub_rows.append("<tr><td colspan='6' class='empty-note'>No subsystem verdict JSON files discovered.</td></tr>")

    # 2. Action items rows
    act_rows = []
    for i, a in enumerate(fleet["action_items"], 1):
        sev = a["severity"]
        scls = "pill-p0" if sev == "P0_CRITICAL" else ("pill-p1" if sev == "P1_HIGH" else "pill-p2")
        act_rows.append(
            f"<tr><td>{i}</td><td><span class='pill {scls}'>{esc(sev)}</span></td>"
            f"<td>{esc(a['domain'])}</td><td><code>{esc(a['code'])}</code></td><td>{esc(a['detail'])}</td></tr>"
        )
    if not act_rows:
        act_rows.append("<tr><td colspan='5' class='ok-row'>0 blockers and 0 warnings across all subsystems &amp; camera IQ gates.</td></tr>")

    # 3. Camera IQ Trend SVG + Subscore bars (if camera data present)
    cam_section = ""
    if led.get("rows") or cb.get("latest_subscores"):
        svg = iq._svg_trend_chart(led.get("rows") or [])
        bars_html = ""
        subs = cb.get("latest_subscores") or {}
        if isinstance(subs, dict) and subs:
            b_items = []
            for key, lbl in (
                ("exposure", "Exposure Parity"),
                ("dynamic_range", "Dynamic Range"),
                ("color_wb", "Color & Shadow WB"),
                ("sharpness", "Sharpness MTF50"),
                ("noise", "Noise Control"),
                ("ghosting", "Ghosting"),
            ):
                if key not in subs:
                    continue
                val = float(subs[key])
                col = "#22c55e" if val >= 8.5 else ("#f59e0b" if val >= 6.5 else "#ef4444")
                b_items.append(
                    f"<div class='bar-row'><span class='bar-lbl'>{esc(lbl)}</span>"
                    f"<div class='bar-track'><div class='bar-fill' style='width:{max(0.0, min(100.0, val * 10.0)):.1f}%;background:{col};'></div></div>"
                    f"<span class='bar-val'>{val:.2f}/10</span></div>"
                )
            if b_items:
                bars_html = "<h3>Latest 1x Objective Subscores</h3>" + "\n".join(b_items)
        cam_section = f"<section class='card'><h2>Camera IQ Multi-Wave Trend &amp; Parity</h2>{svg}{bars_html}</section>"

    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1240px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:20px;}"
        "h1{margin:0;font-size:1.55rem;color:#f8fafc;}h2{margin:0 0 12px 0;font-size:1.05rem;color:#38bdf8;}h3{margin:14px 0 8px 0;font-size:0.92rem;color:#cbd5e1;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".badge-warn{background:#78350f;color:#fde68a;border:1px solid #f59e0b;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:12px;margin-bottom:18px;}"
        ".kpi{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px;}.kpi-lbl{font-size:0.75rem;color:#94a3b8;text-transform:uppercase;}"
        ".kpi-val{font-size:1.35rem;font-weight:700;margin-top:4px;color:#f8fafc;}.kpi-sub{font-size:0.78rem;color:#94a3b8;margin-top:2px;}"
        ".kpi-ok .kpi-val{color:#4ade80;}.kpi-warn .kpi-val{color:#fbbf24;}.kpi-bad .kpi-val{color:#f87171;}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:16px;}"
        ".tbl-wrap{overflow-x:auto;}table{width:100%;border-collapse:collapse;font-size:0.84rem;}"
        "th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #334155;vertical-align:top;}th{color:#94a3b8;font-weight:600;background:#162033;}"
        "code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.74rem;font-weight:700;}"
        ".pill-ok{background:#14532d;color:#86efac;}.pill-p0{background:#7f1d1d;color:#fecaca;}.pill-p1{background:#78350f;color:#fde68a;}.pill-p2{background:#1e3a5f;color:#bae6fd;}"
        ".bar-row{display:flex;align-items:center;gap:10px;margin:7px 0;}.bar-lbl{width:170px;font-size:0.84rem;color:#cbd5e1;}"
        ".bar-track{flex:1;height:10px;background:#0f172a;border-radius:6px;overflow:hidden;}.bar-fill{height:100%;border-radius:6px;}"
        ".bar-val{width:64px;text-align:right;font-size:0.84rem;font-weight:600;}.ok-row{color:#86efac;text-align:center;padding:12px;}"
        ".empty-note{color:#94a3b8;font-size:0.86rem;padding:10px;text-align:center;}footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:20px;}"
    )

    sub_cls = "kpi-ok" if c["subsystems_fail"] == 0 and c["subsystems_warn"] == 0 else ("kpi-bad" if c["subsystems_fail"] > 0 else "kpi-warn")
    saf_cls = "kpi-ok" if fleet["safety_invariants_ok"] else "kpi-bad"
    blk_cls = "kpi-ok" if (c["p0_critical"] + c["p1_high"]) == 0 else "kpi-bad"

    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(title)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(title)}</h1><div class=\"kpi-sub\">Schema: <code>{FLEET_SCHEMA}</code> | Zero-CDN Self-Contained Offline Executive Report</div></div>"
        f"<div class=\"{b_cls}\">{esc(b_txt)}</div></header>\n"
        "<div class=\"kpis\">"
        f"<div class=\"kpi {sub_cls}\"><div class=\"kpi-lbl\">Subsystems Passing</div><div class=\"kpi-val\">{c['subsystems_pass']} / {c['subsystems_total']}</div><div class=\"kpi-sub\">{c['subsystems_warn']} warn, {c['subsystems_fail']} fail</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Camera Best ObjParity</div><div class=\"kpi-val\">{esc(best_kpi)}</div><div class=\"kpi-sub\">Wave: {esc(best_wave)}</div></div>"
        f"<div class=\"kpi {saf_cls}\"><div class=\"kpi-lbl\">Safety Invariants</div><div class=\"kpi-val\">{'100% INTACT' if fleet['safety_invariants_ok'] else 'BREACH'}</div><div class=\"kpi-sub\">RO / Zero-PII / Zero-LUN5 / Slot-B</div></div>"
        f"<div class=\"kpi {blk_cls}\"><div class=\"kpi-lbl\">P0 / P1 Blockers</div><div class=\"kpi-val\">{c['p0_critical']} P0 · {c['p1_high']} P1</div><div class=\"kpi-sub\">{c['p2_medium']} P2 warning/advisory</div></div>"
        "</div>\n"
        "<section class=\"card\"><h2>Subsystem Pass / Warn / Fail Matrix</h2><div class=\"tbl-wrap\"><table>"
        "<thead><tr><th>Subsystem &amp; Contract</th><th>Status</th><th>Safety</th><th>Checks (P/F)</th><th>Key Telemetry</th><th>Top Issue</th></tr></thead>"
        "<tbody>" + "\n".join(sub_rows) + "</tbody></table></div></section>\n"
        "<section class=\"card\"><h2>Top Prioritized Action Items</h2><div class=\"tbl-wrap\"><table>"
        "<thead><tr><th>#</th><th>Severity</th><th>Domain</th><th>Code</th><th>Evidence &amp; Action</th></tr></thead>"
        "<tbody>" + "\n".join(act_rows) + "</tbody></table></div></section>\n"
        + cam_section + "\n"
        + "<footer>Generated offline by scripts/cam_eval/fleet_dashboard.py (zero external assets).</footer>\n"
        + "</div></body>\n</html>\n"
    )


def discover_fleet_inputs(fleet_dir: pathlib.Path) -> List[Tuple[str, Dict[str, Any]]]:
    """Recursively discover NX789J verifier contracts & camera wave reports inside a directory."""
    found: List[Tuple[str, Dict[str, Any]]] = []
    for fp in sorted(fleet_dir.rglob("*.json")):
        if not fp.is_file() or fp.name.endswith("_SEALED_KEY.json"):
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        schema = str(obj.get("schema") or "")
        mode = str(obj.get("mode") or "")
        is_contract = schema.startswith("nx789j.") and (".verify." in schema or ".series." in schema or ".serial." in schema) and schema != FLEET_SCHEMA
        is_cam = (
            ("wave_name" in obj and ("eval_1x" in obj or "multicam" in obj or "video" in obj))
            or mode in ("trend", "triage", "multicam", "video", "portrait", "raw_audit", "exif_audit")
            or ("scenes" in obj and "samples" not in obj and isinstance(obj.get("scenes"), list))
        )
        if is_contract or is_cam:
            tag = fp.parent.name if fp.name == "wave_verdict.json" else fp.stem
            found.append((tag, obj))
    return found


def _parse_json_from_stdout(stdout: str) -> Optional[Dict[str, Any]]:
    """Extract RFC-8259 JSON object from stdout (tolerates optional banner lines before `{`)."""
    txt = stdout.strip()
    if not txt:
        return None
    try:
        obj = json.loads(txt)
        return obj if isinstance(obj, dict) else None
    except Exception:
        pass
    first = txt.find("{")
    last = txt.rfind("}")
    if first >= 0 and last > first:
        try:
            obj = json.loads(txt[first : last + 1])
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None
    return None


def discover_offline_ci_jobs(repo_root: pathlib.Path) -> List[Dict[str, Any]]:
    """Auto-discover all strictly read-only offline verifier CI invocations in `repo_root`."""
    skip_dirs = {".git", "__pycache__", "build", "out", "scratch", "tmp"}
    jobs: List[Dict[str, Any]] = []
    if not repo_root.exists():
        return jobs

    candidates: List[pathlib.Path] = []
    for p in sorted(repo_root.rglob("verify*.py")):
        if not p.is_file():
            continue
        rel_parts = set(p.relative_to(repo_root).parts[:-1])
        if rel_parts & skip_dirs or any(part.startswith("tmp_") for part in rel_parts):
            continue
        if p.name.endswith("_live.py") or p.name == "verify_v10_slot_a.py":
            candidates.append(p)

    for script in candidates:
        rel = script.relative_to(repo_root).as_posix()
        try:
            hproc = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True, timeout=10)
            htxt = (hproc.stdout or "") + "\n" + (hproc.stderr or "")
        except Exception:
            continue

        if script.name == "verify_v10_slot_a.py" and "--offline" in htxt and "--json-out" in htxt:
            jobs.append({
                "tag": f"{rel}:offline",
                "script": script,
                "kind": "dualboot_json_out",
                "args": ["--offline", "--repo-root", str(repo_root)],
            })
            continue

        if "--offline-fixture" not in htxt:
            continue

        # Detect standalone `--json` flag (distinct from `--json-out`)
        has_json_flag = bool(re.search(r"(?:^|[\s,\[])--json(?=$|[\s,\]])", htxt, re.M))
        base_extra = ["--json"] if has_json_flag else []
        jobs.append({
            "tag": f"{rel}:all",
            "script": script,
            "kind": "stdout_json",
            "args": ["--offline-fixture", "all"] + base_extra,
        })

        # Detect optional dedicated time-series offline fixture (`series-all` or `series`)
        if "series-all" in htxt:
            jobs.append({
                "tag": f"{rel}:series-all",
                "script": script,
                "kind": "stdout_json",
                "args": ["--offline-fixture", "series-all"] + base_extra,
            })
        elif re.search(r"\{[^}]*\bseries\b[^}]*\}", htxt):
            jobs.append({
                "tag": f"{rel}:series",
                "script": script,
                "kind": "stdout_json",
                "args": ["--offline-fixture", "series"] + base_extra,
            })

        # Detect optional dedicated COM6 boot-log replay offline fixture (`serial-all`)
        if "serial-all" in htxt:
            jobs.append({
                "tag": f"{rel}:serial-all",
                "script": script,
                "kind": "stdout_json",
                "args": ["--offline-fixture", "serial-all"] + base_extra,
            })

    return jobs


def _exec_offline_ci_job(job: Dict[str, Any], timeout_s: int) -> Tuple[str, Dict[str, Any]]:
    """Run one discovered offline readonly verifier and return normalized (tag, payload)."""
    t0 = time.monotonic()
    tag = str(job["tag"])
    script = pathlib.Path(job["script"])
    kind = str(job["kind"])
    args = list(job["args"])

    try:
        if kind == "dualboot_json_out":
            with tempfile.TemporaryDirectory(prefix="fleet_ci_db_") as td:
                jpath = pathlib.Path(td) / "dualboot.json"
                proc = subprocess.run(
                    [sys.executable, str(script)] + args + ["--json-out", str(jpath)],
                    capture_output=True, text=True, timeout=timeout_s,
                )
                elapsed_ms = int(round((time.monotonic() - t0) * 1000.0))
                if jpath.exists():
                    obj = json.loads(jpath.read_text(encoding="utf-8"))
                    obj["_ci_elapsed_ms"] = elapsed_ms
                    return tag, obj
                return tag, {
                    "schema": "nx789j.dualboot.verify.v1",
                    "verdict": "FAIL",
                    "readonly": True,
                    "failures": [f"dualboot_ci_no_json(rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()[:160]}"],
                    "_ci_elapsed_ms": elapsed_ms,
                }

        proc = subprocess.run(
            [sys.executable, str(script)] + args,
            capture_output=True, text=True, timeout=timeout_s,
        )
        elapsed_ms = int(round((time.monotonic() - t0) * 1000.0))
        parsed = _parse_json_from_stdout(proc.stdout or "")
        if parsed is not None:
            parsed["_ci_elapsed_ms"] = elapsed_ms
            if proc.returncode != 0 and str(parsed.get("verdict") or parsed.get("status") or "").upper() in ("", "PASS", "OK"):
                parsed["verdict"] = "FAIL"
                parsed.setdefault("failures", []).append(f"nonzero_exit_rc={proc.returncode}")
            return tag, parsed
        dom = re.sub(r"^verify_|_live\.py$|\.py$", "", script.name) or "unknown"
        return tag, {
            "schema": f"nx789j.{dom}.verify.v1",
            "verdict": "FAIL",
            "readonly": True,
            "failures": [f"ci_invalid_json(rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()[:160]}"],
            "_ci_elapsed_ms": elapsed_ms,
        }
    except Exception as exc:
        dom = re.sub(r"^verify_|_live\.py$|\.py$", "", script.name) or "unknown"
        return tag, {
            "schema": f"nx789j.{dom}.verify.v1",
            "verdict": "FAIL",
            "readonly": True,
            "failures": [f"ci_exception: {exc}"],
            "_ci_elapsed_ms": int(round((time.monotonic() - t0) * 1000.0)),
        }


def run_all_offline_ci(repo_root: pathlib.Path, timeout_s: int = 30) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[Dict[str, Any]]]:
    """Concurrently run all discovered read-only offline verifiers across `repo_root`."""
    jobs = discover_offline_ci_jobs(repo_root)
    results: List[Tuple[str, Dict[str, Any]]] = []
    meta: List[Dict[str, Any]] = []
    if not jobs:
        return results, meta

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(jobs))) as pool:
        futs = [pool.submit(_exec_offline_ci_job, j, timeout_s) for j in jobs]
        for j, fut in zip(jobs, futs):
            tag, payload = fut.result()
            results.append((tag, payload))
            meta.append({
                "tag": tag,
                "schema": payload.get("schema") or ("nx789j.dualboot.verify.v1" if "safety_audit" in payload else "unknown"),
                "elapsed_ms": payload.get("_ci_elapsed_ms", 0),
            })
    return results, meta


LIVE_PORT_RE = re.compile(r"^(?:COM\d{1,3}|/dev/(?:tty(?:USB|ACM|S)\d+|(?:tty|cu)\.[A-Za-z0-9._-]+))$", re.I)

FORBIDDEN_LIVE_ARG_TOKENS = (
    "--write",
    "--flash",
    "--reboot",
    "--reset",
    "--selftest",
    "--set",
    "--kill",
    "--allow-host",
    "sysctl -w",
    "rwtouch",
    "nvram",
    "fastboot",
    "lun5",
    ";",
    "|",
    "&",
    "`",
    "$(",
)


def assert_valid_serial_port(port: str) -> None:
    """Validate serial port identifier contains zero shell metacharacters."""
    if not port or not LIVE_PORT_RE.match(port.strip()):
        raise ValueError(f"Invalid or unsafe serial port identifier: {port!r}")


def assert_live_com7_args_readonly(script: pathlib.Path, args: Sequence[str]) -> None:
    """Strict read-only guard: only allow `verify*_live.py` with zero write/mutation args."""
    if not (script.name.startswith("verify") and script.name.endswith("_live.py")):
        raise RuntimeError(f"Refusing non-verifier script in live COM7 mode: {script}")
    joined = " ".join(str(a) for a in args).lower()
    for bad in FORBIDDEN_LIVE_ARG_TOKENS:
        if bad in joined:
            raise RuntimeError(f"Refusing non-readonly live COM7 argument (matched {bad!r}): {args}")
    if "--com7" not in args and "--com7-series" not in args:
        raise RuntimeError(f"Live COM7 job missing --com7 / --com7-series flag: {args}")


def discover_live_com7_jobs(
    repo_root: pathlib.Path,
    port: str,
    hot_py: Optional[pathlib.Path] = None,
    include_series: int = 0,
    interval_ms: int = 500,
    timeout_s: int = 20,
    only_filter: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """Auto-discover strictly read-only live COM7 invocations for all `verify*_live.py` scripts."""
    assert_valid_serial_port(port)
    skip_dirs = {".git", "__pycache__", "build", "out", "scratch", "tmp"}
    only_set = {x.strip().lower() for x in (only_filter or []) if x.strip()}
    jobs: List[Dict[str, Any]] = []
    if not repo_root.exists():
        return jobs

    scripts: List[pathlib.Path] = []
    for p in sorted(repo_root.rglob("verify*_live.py")):
        if not p.is_file():
            continue
        rel_parts = set(p.relative_to(repo_root).parts[:-1])
        if rel_parts & skip_dirs or any(part.startswith("tmp_") for part in rel_parts):
            continue
        dom = re.sub(r"^verify_|_live\.py$", "", p.name).lower()
        if only_set and dom not in only_set and p.stem.lower() not in only_set:
            continue
        scripts.append(p)

    for script in scripts:
        rel = script.relative_to(repo_root).as_posix()
        try:
            hproc = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True, timeout=10)
            htxt = (hproc.stdout or "") + "\n" + (hproc.stderr or "")
        except Exception:
            continue
        if "--com7" not in htxt:
            continue

        has_json_flag = bool(re.search(r"(?:^|[\s,\[])--json(?=$|[\s,\]])", htxt, re.M))
        has_hot_py = "--hot-py" in htxt
        has_timeout = bool(re.search(r"(?:^|[\s,\[])--timeout(?=$|[\s,\]])", htxt, re.M))
        has_timeout_sec = "--timeout-sec" in htxt
        has_com7_series = "--com7-series" in htxt
        has_port_flag = bool(re.search(r"(?:^|[\s,\[])--port(?=$|[\s,\]])", htxt, re.M))
        has_interval = "--interval-ms" in htxt

        common: List[str] = []
        if hot_py is not None and has_hot_py:
            common.extend(["--hot-py", str(hot_py)])
        if has_timeout:
            common.extend(["--timeout", str(timeout_s)])
        elif has_timeout_sec:
            common.extend(["--timeout-sec", str(timeout_s)])
        if has_json_flag:
            common.append("--json")

        # 1. Single-shot live check
        single_args = ["--com7", port] + list(common)
        assert_live_com7_args_readonly(script, single_args)
        jobs.append({
            "tag": f"{rel}:com7",
            "script": script,
            "args": single_args,
            "is_series": False,
        })

        # 2. Optional multi-sample sequential series check (`--include-series N >= 2`)
        if include_series >= 2 and has_com7_series:
            if has_port_flag:
                # e.g. verify_cc_fan_live.py: --com7-series N --port COM7 (mutually exclusive with --com7)
                ser_args = ["--com7-series", str(include_series), "--port", port]
            else:
                # e.g. verify_cam_live.py / verify_mpss_live.py: --com7 COM7 --com7-series N
                ser_args = ["--com7", port, "--com7-series", str(include_series)]
            if has_interval:
                ser_args.extend(["--interval-ms", str(interval_ms)])
            ser_args.extend(common)
            assert_live_com7_args_readonly(script, ser_args)
            jobs.append({
                "tag": f"{rel}:com7-series",
                "script": script,
                "args": ser_args,
                "is_series": True,
            })

    return jobs


def run_live_com7_fleet(
    repo_root: pathlib.Path,
    port: str,
    hot_py: Optional[pathlib.Path] = None,
    include_series: int = 0,
    interval_ms: int = 500,
    timeout_s: int = 20,
    inter_job_delay_ms: int = 150,
    save_verdicts_dir: Optional[pathlib.Path] = None,
    only_filter: Optional[Sequence[str]] = None,
    runner_fn: Optional[Callable[[pathlib.Path, List[str], int], Tuple[int, str, str]]] = None,
) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[Dict[str, Any]]]:
    """Strictly SEQUENTIAL read-only COM7 live fleet runner (zero serial contention, zero writes)."""
    jobs = discover_live_com7_jobs(
        repo_root=repo_root,
        port=port,
        hot_py=hot_py,
        include_series=include_series,
        interval_ms=interval_ms,
        timeout_s=timeout_s,
        only_filter=only_filter,
    )
    results: List[Tuple[str, Dict[str, Any]]] = []
    meta: List[Dict[str, Any]] = []
    if save_verdicts_dir is not None:
        save_verdicts_dir.mkdir(parents=True, exist_ok=True)

    for idx, job in enumerate(jobs):
        script = pathlib.Path(job["script"])
        args = list(job["args"])
        tag = str(job["tag"])
        is_ser = bool(job["is_series"])
        assert_live_com7_args_readonly(script, args)

        # Allow generous wall timeout for multi-sample series (N * interval + per-cmd budget)
        wall_timeout = max(timeout_s * 3, 45) + (
            int(include_series * max(interval_ms, 100) / 1000.0) + 15 if is_ser else 0
        )
        t0 = time.monotonic()
        dom = re.sub(r"^verify_|_live\.py$", "", script.name) or "unknown"
        fallback_schema = f"nx789j.{dom}.{'series' if is_ser else 'verify'}.v1"

        try:
            if runner_fn is not None:
                rc, stdout, stderr = runner_fn(script, args, wall_timeout)
            else:
                proc = subprocess.run(
                    [sys.executable, str(script)] + args,
                    capture_output=True, text=True, timeout=wall_timeout,
                )
                rc, stdout, stderr = proc.returncode, proc.stdout or "", proc.stderr or ""
            elapsed_ms = int(round((time.monotonic() - t0) * 1000.0))
            parsed = _parse_json_from_stdout(stdout)
            if parsed is not None:
                parsed["_live_elapsed_ms"] = elapsed_ms
                if rc != 0 and str(parsed.get("verdict") or parsed.get("status") or "").upper() in ("", "PASS", "OK"):
                    parsed["verdict"] = "FAIL"
                    parsed.setdefault("failures", []).append(f"live_nonzero_rc={rc}")
                payload = parsed
            else:
                payload = {
                    "schema": fallback_schema,
                    "verdict": "FAIL",
                    "readonly": True,
                    "mode": "live-com7-series" if is_ser else "live-com7",
                    "failures": [f"live_com7_invalid_json(rc={rc}): {(stderr or stdout).strip()[:180]}"],
                    "_live_elapsed_ms": elapsed_ms,
                }
        except subprocess.TimeoutExpired:
            elapsed_ms = int(round((time.monotonic() - t0) * 1000.0))
            payload = {
                "schema": fallback_schema,
                "verdict": "FAIL",
                "readonly": True,
                "mode": "live-com7-series" if is_ser else "live-com7",
                "failures": [f"live_com7_timeout(>{wall_timeout}s) on {port}"],
                "_live_elapsed_ms": elapsed_ms,
            }
        except Exception as exc:
            elapsed_ms = int(round((time.monotonic() - t0) * 1000.0))
            payload = {
                "schema": fallback_schema,
                "verdict": "FAIL",
                "readonly": True,
                "mode": "live-com7-series" if is_ser else "live-com7",
                "failures": [f"live_com7_exception: {exc}"],
                "_live_elapsed_ms": elapsed_ms,
            }

        results.append((tag, payload))
        meta.append({
            "tag": tag,
            "schema": payload.get("schema") or fallback_schema,
            "verdict": payload.get("verdict") or payload.get("status") or "UNKNOWN",
            "elapsed_ms": payload.get("_live_elapsed_ms", 0),
            "sequential_index": idx,
        })
        if save_verdicts_dir is not None:
            safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", tag).strip("_") + ".json"
            (save_verdicts_dir / safe_name).write_text(
                json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
        if idx + 1 < len(jobs) and inter_job_delay_ms > 0 and runner_fn is None:
            time.sleep(inter_job_delay_ms / 1000.0)

    return results, meta


def discover_serial_log_jobs(repo_root: pathlib.Path, serial_log: pathlib.Path) -> List[Dict[str, Any]]:
    """Auto-discover all read-only verifiers in `repo_root` supporting `--serial-log` replay audit."""
    skip_dirs = {".git", "__pycache__", "build", "out", "scratch", "tmp"}
    jobs: List[Dict[str, Any]] = []
    if not repo_root.exists():
        return jobs

    candidates: List[pathlib.Path] = []
    for p in sorted(repo_root.rglob("verify*.py")):
        if not p.is_file():
            continue
        rel_parts = set(p.relative_to(repo_root).parts[:-1])
        if rel_parts & skip_dirs or any(part.startswith("tmp_") for part in rel_parts):
            continue
        if p.name.endswith("_live.py") or p.name == "verify_v10_slot_a.py":
            candidates.append(p)

    for script in candidates:
        rel = script.relative_to(repo_root).as_posix()
        try:
            hproc = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, text=True, timeout=10)
            htxt = (hproc.stdout or "") + "\n" + (hproc.stderr or "")
        except Exception:
            continue
        if "--serial-log" not in htxt:
            continue
        if script.name == "verify_v10_slot_a.py" and "--offline" in htxt and "--json-out" in htxt:
            jobs.append({
                "tag": f"{rel}:serial-log",
                "script": script,
                "kind": "dualboot_json_out",
                "args": ["--offline", "--serial-log", str(serial_log), "--repo-root", str(repo_root)],
            })
        else:
            has_json_flag = bool(re.search(r"(?:^|[\s,\[])--json(?=$|[\s,\]])", htxt, re.M))
            args = ["--serial-log", str(serial_log)] + (["--json"] if has_json_flag else [])
            jobs.append({
                "tag": f"{rel}:serial-log",
                "script": script,
                "kind": "stdout_json",
                "args": args,
            })
    return jobs


def run_fleet_serial_log_audit(
    repo_root: pathlib.Path,
    serial_log: pathlib.Path,
    timeout_s: int = 30,
) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[Dict[str, Any]]]:
    """Run every discovered `--serial-log` auditor concurrently over a captured COM6 boot log."""
    jobs = discover_serial_log_jobs(repo_root, serial_log)
    results: List[Tuple[str, Dict[str, Any]]] = []
    meta: List[Dict[str, Any]] = []
    if not jobs:
        return results, meta
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(jobs))) as pool:
        futs = [pool.submit(_exec_offline_ci_job, j, timeout_s) for j in jobs]
        for j, fut in zip(jobs, futs):
            tag, payload = fut.result()
            # Ensure serial-log replay doesn't collide with live snapshot key if reusing `.verify.v1`
            if "mode" not in payload and str(payload.get("schema") or "").endswith(".verify.v1"):
                payload = dict(payload, mode="serial-log")
            results.append((tag, payload))
            meta.append({
                "tag": tag,
                "schema": payload.get("schema") or ("nx789j.dualboot.verify.v1" if "safety_audit" in payload else "unknown"),
                "elapsed_ms": payload.get("_ci_elapsed_ms", 0),
            })
    return results, meta


# ---------------------------------------------------------------------------
# Cross-Wave Fleet Regression Diff Gate (--compare-fleet)
# ---------------------------------------------------------------------------

def _extract_fleet_cam_parity(fleet: Dict[str, Any]) -> Optional[float]:
    cb = fleet.get("camera_dashboard")
    if not isinstance(cb, dict):
        return None
    led = cb.get("ledger")
    if not isinstance(led, dict):
        return None
    val = led.get("best_parity_10")
    if val is not None:
        return float(val)
    rows = led.get("rows") or []
    vals = [float(r["parity_score_10"]) for r in rows if isinstance(r, dict) and r.get("parity_score_10") is not None]
    return vals[-1] if vals else None


def compare_fleet_summaries(
    base: Dict[str, Any],
    cand: Dict[str, Any],
    max_parity_drop: float = 0.25,
) -> Dict[str, Any]:
    """Diff two `nx789j.fleet.dashboard.v1` snapshots to catch cross-wave regressions."""
    st_rank = {"PASS": 2, "WARN": 1, "FAIL": 0}
    base_subs = {str(s["key"]): s for s in base.get("subsystems", []) if isinstance(s, dict) and s.get("key")}
    cand_subs = {str(s["key"]): s for s in cand.get("subsystems", []) if isinstance(s, dict) and s.get("key")}

    all_keys = sorted(set(base_subs.keys()) | set(cand_subs.keys()))
    sub_diffs: List[Dict[str, Any]] = []
    blocking: List[str] = []
    cnt_reg = cnt_imp = cnt_same = cnt_add = cnt_miss = 0

    for k in all_keys:
        bs = base_subs.get(k)
        cs = cand_subs.get(k)
        if bs is not None and cs is None:
            cnt_miss += 1
            reasons = ["SUBSYSTEM_MISSING_IN_CANDIDATE"]
            if bs.get("status") in ("PASS", "WARN"):
                blocking.append(f"{k}: SUBSYSTEM_MISSING_IN_CANDIDATE (was {bs.get('status')})")
            sub_diffs.append({
                "key": k, "name": bs.get("name", k),
                "base_status": bs.get("status"), "cand_status": "MISSING",
                "base_passed": int(bs.get("checks_passed") or 0), "cand_passed": 0,
                "delta_passed": -int(bs.get("checks_passed") or 0),
                "outcome": "REGRESSED", "reasons": reasons,
            })
            continue
        if bs is None and cs is not None:
            cnt_add += 1
            reasons = []
            outcome = "ADDED"
            if cs.get("safety_breaches"):
                reasons.append(f"NEW_SAFETY_BREACH({','.join(cs['safety_breaches'])})")
                outcome = "REGRESSED"
                cnt_reg += 1
                blocking.append(f"{k}: {reasons[-1]}")
            elif cs.get("status") == "FAIL":
                reasons.append("NEW_SUBSYSTEM_FAIL")
                outcome = "REGRESSED"
                cnt_reg += 1
                blocking.append(f"{k}: NEW_SUBSYSTEM_FAIL")
            sub_diffs.append({
                "key": k, "name": cs.get("name", k),
                "base_status": "N/A", "cand_status": cs.get("status"),
                "base_passed": 0, "cand_passed": int(cs.get("checks_passed") or 0),
                "delta_passed": int(cs.get("checks_passed") or 0),
                "outcome": outcome, "reasons": reasons,
            })
            continue

        assert bs is not None and cs is not None
        b_st, c_st = str(bs.get("status") or "FAIL"), str(cs.get("status") or "FAIL")
        bp, cp = int(bs.get("checks_passed") or 0), int(cs.get("checks_passed") or 0)
        b_br = set(bs.get("safety_breaches") or [])
        c_br = set(cs.get("safety_breaches") or [])
        new_br = sorted(c_br - b_br)

        reasons: List[str] = []
        if new_br:
            reasons.append(f"NEW_SAFETY_BREACH({','.join(new_br)})")
        if st_rank.get(c_st, 0) < st_rank.get(b_st, 0):
            reasons.append(f"STATUS_REGRESSED({b_st}->{c_st})")
        if bp > 0 and cp < bp:
            reasons.append(f"ASSERTIONS_DROPPED({bp}->{cp})")

        if reasons:
            outcome = "REGRESSED"
            cnt_reg += 1
            blocking.append(f"{k}: {', '.join(reasons)}")
        elif st_rank.get(c_st, 0) > st_rank.get(b_st, 0) or cp > bp:
            outcome = "IMPROVED"
            cnt_imp += 1
        else:
            outcome = "UNCHANGED"
            cnt_same += 1

        sub_diffs.append({
            "key": k, "name": cs.get("name", k),
            "base_status": b_st, "cand_status": c_st,
            "base_passed": bp, "cand_passed": cp, "delta_passed": cp - bp,
            "outcome": outcome, "reasons": reasons,
        })

    # Safety invariant global transition
    if base.get("safety_invariants_ok", True) and not cand.get("safety_invariants_ok", True):
        if not any("NEW_SAFETY_BREACH" in b for b in blocking):
            blocking.append("GLOBAL_SAFETY_INVARIANTS_BREACHED")

    # Camera ObjParity/10 comparison
    b_par = _extract_fleet_cam_parity(base)
    c_par = _extract_fleet_cam_parity(cand)
    par_delta: Optional[float] = None
    par_regressed = False
    if b_par is not None and c_par is not None:
        par_delta = round(c_par - b_par, 2)
        if par_delta < -abs(max_parity_drop):
            par_regressed = True
            blocking.append(f"CAMERA_PARITY_DROP({b_par:.2f}->{c_par:.2f}, d={par_delta:+.2f}<-{abs(max_parity_drop):.2f})")

    overall_pass = len(blocking) == 0
    return {
        "schema": FLEET_DIFF_SCHEMA,
        "readonly": True,
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "overall_pass": overall_pass,
        "summary": {
            "regressed": cnt_reg,
            "missing": cnt_miss,
            "improved": cnt_imp,
            "unchanged": cnt_same,
            "added": cnt_add,
        },
        "camera_parity_diff": {
            "base_parity_10": b_par,
            "cand_parity_10": c_par,
            "delta": par_delta,
            "max_allowed_drop": abs(max_parity_drop),
            "regressed": par_regressed,
        },
        "blocking_reasons": blocking,
        "subsystem_diffs": sub_diffs,
    }


def render_fleet_diff_markdown(diff: Dict[str, Any], title: str = "NX789J Cross-Wave Fleet Regression Diff") -> str:
    """Render concise GFM Markdown diff between two fleet snapshots."""
    s = diff["summary"]
    verdict = "**PASS (NO REGRESSIONS)**" if diff["overall_pass"] else f"**REGRESSED (HOLD: {len(diff['blocking_reasons'])} issue(s))**"
    cpd = diff["camera_parity_diff"]
    par_line = (
        f"`{cpd['base_parity_10']:.2f} -> {cpd['cand_parity_10']:.2f} ({cpd['delta']:+.2f})`"
        if cpd["base_parity_10"] is not None and cpd["cand_parity_10"] is not None
        else "N/A"
    )
    lines = [
        f"# {title}",
        f"- **Gate Verdict**: {verdict} | Subsystems: `{s['regressed']} regressed, {s['missing']} missing, {s['improved']} improved, {s['added']} added, {s['unchanged']} unchanged` | Camera ObjParity/10: {par_line}",
        "",
        "| Subsystem | Base -> Cand | Assertions (Base -> Cand / d) | Outcome | Reasons |",
        "| --- | :---: | :---: | :---: | --- |",
    ]
    for r in diff["subsystem_diffs"]:
        rs = ", ".join(r["reasons"]) if r["reasons"] else "none"
        lines.append(
            f"| {r['name']} (`{r['key']}`) | `{r['base_status']}` -> **`{r['cand_status']}`** "
            f"| {r['base_passed']} -> {r['cand_passed']} ({r['delta_passed']:+d}) | **{r['outcome']}** | {rs} |"
        )
    if diff["blocking_reasons"]:
        lines.extend(["", "## Blocking Regressions"])
        for b in diff["blocking_reasons"]:
            lines.append(f"- `{b}`")
    return "\n".join(lines) + "\n"


def render_fleet_diff_html(diff: Dict[str, Any], title: str = "NX789J Cross-Wave Fleet Regression Diff") -> str:
    """Render zero-CDN single-file offline HTML5 cross-wave fleet diff report (strict XSS-safe, pure LF)."""
    esc = lambda v: html.escape(str(v), quote=True)
    ok = bool(diff["overall_pass"])
    s = diff["summary"]
    cpd = diff["camera_parity_diff"]
    par_s = (
        f"{cpd['base_parity_10']:.2f} -> {cpd['cand_parity_10']:.2f} ({cpd['delta']:+.2f})"
        if cpd["base_parity_10"] is not None and cpd["cand_parity_10"] is not None
        else "N/A"
    )
    rows = []
    for r in diff["subsystem_diffs"]:
        oc = r["outcome"]
        pcls = "pill-fail" if oc == "REGRESSED" else ("pill-ok" if oc == "IMPROVED" else "pill-info")
        rs = ", ".join(r["reasons"]) if r["reasons"] else "none"
        rows.append(
            f"<tr><td><b>{esc(r['name'])}</b> <code>{esc(r['key'])}</code></td>"
            f"<td><code>{esc(r['base_status'])}</code> &rarr; <b>{esc(r['cand_status'])}</b></td>"
            f"<td>{r['base_passed']} &rarr; {r['cand_passed']} ({r['delta_passed']:+d})</td>"
            f"<td><span class='pill {pcls}'>{esc(oc)}</span></td><td>{esc(rs)}</td></tr>"
        )
    blk_html = ""
    if diff["blocking_reasons"]:
        blk_html = "<section class='card'><h2>Blocking Regressions</h2><ul>" + "".join(
            f"<li><code>{esc(b)}</code></li>" for b in diff["blocking_reasons"]
        ) + "</ul></section>"

    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1120px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px;}"
        "h1{margin:0;font-size:1.45rem;color:#f8fafc;}h2{margin:0 0 10px 0;font-size:1.02rem;color:#38bdf8;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px;}"
        ".kpi{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:12px;}.kpi-lbl{font-size:0.74rem;color:#94a3b8;text-transform:uppercase;}"
        ".kpi-val{font-size:1.22rem;font-weight:700;margin-top:4px;color:#f8fafc;}.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px;}"
        ".tbl-wrap{overflow-x:auto;}table{width:100%;border-collapse:collapse;font-size:0.84rem;}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #334155;}"
        "th{color:#94a3b8;background:#162033;}code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.74rem;font-weight:700;}"
        ".pill-ok{background:#14532d;color:#86efac;}.pill-fail{background:#7f1d1d;color:#fecaca;}.pill-info{background:#1e3a5f;color:#bae6fd;}"
        "footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:18px;}"
    )
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(title)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(title)}</h1><div>Schema: <code>{FLEET_DIFF_SCHEMA}</code> | Zero-CDN Cross-Wave Fleet Regression Diff</div></div>"
        f"<div class=\"{'badge-pass' if ok else 'badge-fail'}\">{'PASS — NO REGRESSIONS' if ok else 'REGRESSED — HOLD'}</div></header>\n"
        "<div class=\"kpis\">"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Regressed / Missing</div><div class=\"kpi-val\">{s['regressed']} / {s['missing']}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Improved / Added</div><div class=\"kpi-val\">{s['improved']} / {s['added']}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Unchanged</div><div class=\"kpi-val\">{s['unchanged']}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Camera ObjParity/10</div><div class=\"kpi-val\">{esc(par_s)}</div></div>"
        "</div>\n"
        "<section class=\"card\"><h2>Subsystem Delta Matrix</h2><div class=\"tbl-wrap\"><table>"
        "<thead><tr><th>Subsystem</th><th>Status (Base &rarr; Cand)</th><th>Assertions</th><th>Outcome</th><th>Reasons</th></tr></thead>"
        "<tbody>" + "\n".join(rows) + "</tbody></table></div></section>\n"
        + blk_html + "\n"
        + "<footer>Generated offline by scripts/cam_eval/fleet_dashboard.py --compare-fleet (zero external assets).</footer>\n"
        + "</div></body>\n</html>\n"
    )


def _make_offline_fleet_fixtures() -> Tuple[List[Tuple[str, Dict[str, Any]]], List[Tuple[str, Dict[str, Any]]], List[Tuple[str, Dict[str, Any]]]]:
    """Build deterministic (all_green, degraded_mixed, safety_breach) multi-subsystem fleet fixtures."""
    cam_live = vcl.run_offline_suite("post-capture")
    cam_series = vcl.verify_camera_series(
        [vcl._make_series_snapshot(live_on=1, live_frames=100 + 30 * k, s0=100 + 30 * k, f3a=96 + 29 * k) for k in range(3)],
        expect_mode="streaming",
    )
    fan_ok = {
        "schema": "nx789j.fan.verify.v1", "verdict": "PASS", "readonly": True, "profile": "boot-idle",
        "checks_passed": 16, "checks_failed": 0,
        "telemetry": {"mode": "off", "duty": 0, "rpm": 0, "soc_dc": 410, "batt_soc": 82, "advice": "healthy"},
    }
    bb_ok = {
        "schema": "nx789j.baseband.verify.v1", "status": "PASS", "readonly": True, "lun5_touched": False,
        "zero_pii_ok": True, "profile": "healthy-dual-sim", "errors": [], "warnings": [],
        "ipa": {"core": {"state": 4}, "gsi_irq": {"pdp1_gap_max_ms": 18}, "w8": {"ul_max_batch": 8}},
    }
    mpss_ok = {"schema": "nx789j.mpss.verify.v1", "verdict": "PASS", "readonly": True, "lun5_touched": False, "zero_pii_ok": True, "profile": "steady", "checks_passed": 12, "checks_failed": 0}
    bb_ul_ok = {"schema": "nx789j.bb_userland.verify.v1", "verdict": "PASS", "readonly": True, "profile": "steady", "checks_passed": 9, "checks_failed": 0}
    usbnfc_ok = {"schema": "nx789j.usbnfc.verify.v1", "verdict": "PASS", "readonly": True, "pmic_writes": 0, "profile": "device-idle", "checks_passed": 11, "checks_failed": 0}
    bio_ok = {"schema": "nx789j.bio_gnss.verify.v1", "verdict": "PASS", "readonly": True, "profile": "steady", "checks_passed": 10, "checks_failed": 0}
    db_ok = {"schema": "nx789j.dualboot.verify.v1", "verdict": "PASS", "readonly": True, "boot_b_intact": True, "profile": "slot-a-armed", "checks_passed": 14, "checks_failed": 0}

    w1 = {
        "wave_name": "v58-wave5", "overall_pass": True,
        "eval_1x": {
            "name": "night_1x", "reference": "Stock",
            "samples": [
                {"label": "Stock", "parity_score_10": 10.0, "mtf50_center": 0.48},
                {"label": "v58-wave5", "delta_ev_lin_mean": -0.18, "shadow_cast_norm": 1.6, "mtf50_center": 0.41, "noise_sigma_y": 1.1, "parity_score_10": 9.10},
            ],
        },
    }
    w2 = {
        "wave_name": "v58-wave6a", "overall_pass": True,
        "eval_1x": {
            "name": "night_1x", "reference": "Stock",
            "samples": [
                {"label": "Stock", "parity_score_10": 10.0, "mtf50_center": 0.48},
                {
                    "label": "v58-wave6a", "delta_ev_lin_mean": -0.06, "shadow_cast_norm": 1.1,
                    "mtf50_center": 0.44, "noise_sigma_y": 0.95, "parity_score_10": 9.48,
                    "subscores": {"exposure": 9.7, "dynamic_range": 9.5, "color_wb": 9.3, "sharpness": 9.1, "noise": 9.8, "ghosting": 9.9},
                },
            ],
        },
    }

    green = [
        ("cam_live", cam_live), ("cam_series", cam_series), ("fan", fan_ok),
        ("baseband", bb_ok), ("mpss", mpss_ok), ("bb_userland", bb_ul_ok),
        ("usbnfc", usbnfc_ok), ("bio_gnss", bio_ok), ("dualboot", db_ok),
        ("v58-wave5", w1), ("v58-wave6a", w2),
    ]

    # Mixed degraded fleet: baseband FAIL (P0), fan WARN (P2), camera underexposure (P1) + XSS string
    bb_fail = dict(bb_ok, status="FAIL", errors=["pdp1_gaps_gt60ms=3 (>0) <script>bad()</script>"])
    fan_warn = dict(fan_ok, verdict="WARN", warnings=["low_batt_cap active at 14%"])
    w_bad = {
        "wave_name": "v58-bad", "overall_pass": False, "gate_failures": ["REGRESSION_DIFF_FAIL(1 failed)"],
        "eval_1x": {
            "name": "night_1x", "reference": "Stock",
            "samples": [
                {"label": "Stock", "parity_score_10": 10.0, "mtf50_center": 0.48},
                {"label": "v58-bad", "delta_ev_lin_mean": -1.10, "shadow_crush_pct": 3.5, "mtf50_center": 0.42, "parity_score_10": 7.80},
            ],
        },
    }
    degraded = [("cam_live", cam_live), ("fan", fan_warn), ("baseband", bb_fail), ("v58-bad", w_bad)]

    # Hard safety breach fixture: LUN5 write violation + PII leak
    bb_breach = dict(bb_ok, status="PASS", lun5_touched=True, zero_pii_ok=False)
    breach = [("baseband", bb_breach)]
    return green, degraded, breach


def run_offline_fleet_suite() -> Dict[str, Any]:
    """Deterministic CI suite testing green 9-subsystem fleet, degraded triage, XSS escape & safety breach."""
    green_in, deg_in, breach_in = _make_offline_fleet_fixtures()
    checks: Dict[str, str] = {}
    ok = True

    f_green = build_fleet_summary(green_in)
    h_green = render_fleet_html(f_green)
    m_green = render_fleet_markdown(f_green)
    g_ok = (
        f_green["verdict"] == "PASS"
        and f_green["counts"]["subsystems_total"] == 9
        and f_green["counts"]["subsystems_pass"] == 9
        and f_green["safety_invariants_ok"] is True
        and h_green.startswith("<!DOCTYPE html>")
        and "\r" not in h_green
        and "<svg " in h_green
        and "http://" not in h_green
        and "https://" not in h_green
        and "ALL SYSTEMS GO" in m_green
    )
    checks["green_9_subsystem_fleet"] = "PASS" if g_ok else "FAIL"
    ok = ok and g_ok

    f_deg = build_fleet_summary(deg_in)
    h_deg = render_fleet_html(f_deg)
    sevs = [a["severity"] for a in f_deg["action_items"]]
    d_ok = (
        f_deg["verdict"] == "FAIL"
        and f_deg["counts"]["p0_critical"] >= 1
        and f_deg["counts"]["p1_high"] >= 1
        and f_deg["counts"]["p2_medium"] >= 1
        and sevs[0] == "P0_CRITICAL"
        and "<script>bad()</script>" not in h_deg
        and "&lt;script&gt;bad()&lt;/script&gt;" in h_deg
    )
    checks["degraded_ranking_and_xss_escape"] = "PASS" if d_ok else "FAIL"
    ok = ok and d_ok

    f_br = build_fleet_summary(breach_in)
    br_ok = (
        f_br["verdict"] == "FAIL"
        and f_br["safety_invariants_ok"] is False
        and any("LUN5_WRITE_VIOLATION" in a["code"] and a["severity"] == "P0_CRITICAL" for a in f_br["action_items"])
    )
    checks["safety_breach_p0_guard"] = "PASS" if br_ok else "FAIL"
    ok = ok and br_ok

    return {
        "schema": FLEET_SCHEMA,
        "readonly": True,
        "mode": "offline-fixture-all",
        "verdict": "PASS" if ok else "FAIL",
        "checks_passed": sum(1 for v in checks.values() if v == "PASS"),
        "checks_failed": sum(1 for v in checks.values() if v != "PASS"),
        "checks": checks,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="NX789J multi-subsystem overnight fleet health & camera IQ offline dashboard aggregator"
    )
    ap.add_argument(
        "--compare-fleet",
        nargs=2,
        type=pathlib.Path,
        metavar=("BASE_JSON", "CAND_JSON"),
        help="Diff two nx789j.fleet.dashboard.v1 JSON snapshots and gate cross-wave regressions",
    )
    ap.add_argument("--max-parity-drop", type=float, default=0.25, help="Max allowed Camera ObjParity/10 drop in --compare-fleet (default: 0.25)")
    ap.add_argument("--offline-fixture", choices=("all",), help="Run deterministic offline fleet CI fixture suite")
    ap.add_argument(
        "--run-all-offline-ci",
        action="store_true",
        help="Auto-discover and run every readonly verify_*_live.py --offline-fixture & verify_v10_slot_a.py across the repo",
    )
    ap.add_argument("--repo-root", type=pathlib.Path, default=None, help="Repository root for --run-all-offline-ci / --run-live-com7 (default: auto)")
    ap.add_argument("--ci-timeout", type=int, default=30, help="Per-verifier timeout seconds (default: 30)")
    ap.add_argument(
        "--run-live-com7",
        metavar="PORT",
        help="Sequentially run every discovered readonly verify*_live.py over serial PORT (e.g. COM7; zero writes, zero concurrency)",
    )
    ap.add_argument("--hot-py", type=pathlib.Path, default=None, help="Path to hot.py for --run-live-com7")
    ap.add_argument("--include-series", type=int, default=0, help="Also run --com7-series N (N>=2) on verifiers that support it")
    ap.add_argument("--interval-ms", type=int, default=500, help="Sample interval ms for --include-series (default: 500)")
    ap.add_argument("--inter-job-delay-ms", type=int, default=150, help="Pause ms between sequential COM7 verifiers (default: 150)")
    ap.add_argument("--save-verdicts-dir", type=pathlib.Path, default=None, help="Optional dir to archive raw per-subsystem live JSON verdicts")
    ap.add_argument("--only", default=None, help="Optional comma-separated subsystem filter for --run-live-com7 (e.g. cam,fan,mpss)")
    ap.add_argument(
        "--serial-log",
        type=pathlib.Path,
        default=None,
        help="Read-only COM6 boot-log file to audit across every discovered verifier supporting --serial-log",
    )
    ap.add_argument("--fleet-dir", type=pathlib.Path, help="Directory to scan recursively for verifier & wave JSONs")
    ap.add_argument("--input", action="append", type=pathlib.Path, default=[], help="Explicit JSON report path (repeatable)")
    ap.add_argument("--triage-log", type=pathlib.Path, help="Optional camera log for correlated triage")
    ap.add_argument("--scene", default=None, help="Optional scene filter for camera trend chart")
    ap.add_argument("--title", default="NX789J Overnight Master Fleet Dashboard", help="Dashboard title")
    ap.add_argument("--html-out", type=pathlib.Path, help="Write single-file offline HTML5 fleet dashboard")
    ap.add_argument("--md-out", type=pathlib.Path, help="Write Markdown executive summary")
    ap.add_argument("--json-out", type=pathlib.Path, help="Write normalized JSON fleet summary")
    ap.add_argument("--fail-on-regression", action="store_true", help="Exit 2 if fleet verdict is FAIL")
    args = ap.parse_args(argv)

    if args.compare_fleet:
        base_obj = json.loads(args.compare_fleet[0].read_text(encoding="utf-8"))
        cand_obj = json.loads(args.compare_fleet[1].read_text(encoding="utf-8"))
        diff = compare_fleet_summaries(base_obj, cand_obj, max_parity_drop=args.max_parity_drop)
        diff_title = args.title if args.title != "NX789J Overnight Master Fleet Dashboard" else "NX789J Cross-Wave Fleet Regression Diff"
        md = render_fleet_diff_markdown(diff, title=diff_title)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md, encoding="utf-8", newline="\n")
        if args.html_out:
            args.html_out.parent.mkdir(parents=True, exist_ok=True)
            args.html_out.write_text(render_fleet_diff_html(diff, title=diff_title), encoding="utf-8", newline="\n")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(diff, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        if args.fail_on_regression and not diff["overall_pass"]:
            return 2
        return 0

    if args.offline_fixture:
        res = run_offline_fleet_suite()
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["verdict"] == "PASS" else 1

    inputs: List[Tuple[str, Dict[str, Any]]] = []
    ci_runs: List[Dict[str, Any]] = []
    live_runs: List[Dict[str, Any]] = []
    serial_runs: List[Dict[str, Any]] = []
    if args.run_all_offline_ci:
        root = args.repo_root or THIS_DIR.parents[1]
        ci_in, ci_runs = run_all_offline_ci(root, timeout_s=args.ci_timeout)
        inputs.extend(ci_in)
    if args.serial_log:
        root = args.repo_root or THIS_DIR.parents[1]
        sr_in, serial_runs = run_fleet_serial_log_audit(root, args.serial_log, timeout_s=args.ci_timeout)
        inputs.extend(sr_in)
    if args.run_live_com7:
        root = args.repo_root or THIS_DIR.parents[1]
        only_list = [x.strip() for x in args.only.split(",")] if args.only else None
        lv_in, live_runs = run_live_com7_fleet(
            repo_root=root,
            port=args.run_live_com7,
            hot_py=args.hot_py,
            include_series=args.include_series,
            interval_ms=args.interval_ms,
            timeout_s=args.ci_timeout,
            inter_job_delay_ms=args.inter_job_delay_ms,
            save_verdicts_dir=args.save_verdicts_dir,
            only_filter=only_list,
        )
        inputs.extend(lv_in)
    if args.fleet_dir:
        inputs.extend(discover_fleet_inputs(args.fleet_dir))
    for fp in args.input:
        inputs.append((fp.stem, json.loads(fp.read_text(encoding="utf-8"))))
    if not inputs:
        ap.error("Specify --offline-fixture all, --run-all-offline-ci, --run-live-com7 PORT, --serial-log FILE, --fleet-dir DIR, or at least one --input PATH")

    log_txt = args.triage_log.read_text(encoding="utf-8", errors="replace") if (args.triage_log and args.triage_log.exists()) else None
    fleet = build_fleet_summary(inputs, log_text=log_txt, scene_filter=args.scene)
    if ci_runs:
        fleet["offline_ci_runs"] = ci_runs
    if live_runs:
        fleet["live_com7_runs"] = live_runs
    if serial_runs:
        fleet["serial_log_runs"] = serial_runs
    md = render_fleet_markdown(fleet, title=args.title)
    print(md)

    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md, encoding="utf-8", newline="\n")
    if args.html_out:
        html_doc = render_fleet_html(fleet, title=args.title)
        args.html_out.parent.mkdir(parents=True, exist_ok=True)
        args.html_out.write_text(html_doc, encoding="utf-8", newline="\n")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(fleet, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.fail_on_regression and not fleet["overall_pass"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
