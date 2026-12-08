#!/usr/bin/env python3
"""
Wave 27 Read-Only GNSS End-to-End Verification Script (Offline Replay + Live RO Capture).

Strictly READ-ONLY:
  - ZERO writes to sysctls, /dev/redwood-gps ioctls, UFS LUN 5 (/dev/sdf), or Slot B.
  - Validates `hw.nx789j_gps_probe` & `redwood_gnssd --diag-ro` telemetry contracts.
  - Default mode (no arguments) runs full deterministic offline self-test suite, including
    verbatim live v58-wave17b SM8750 real-silicon probe replay and negative fail-closed guards.

Usage:
  python3 scripts/kernel/test_gps_gnss_ro_verify_host.py
  python3 scripts/kernel/test_gps_gnss_ro_verify_host.py --probe-str "<hw.nx789j_gps_probe>" [--diag-str "<GNSSD_RO_DIAG>"] [--json]
  python3 scripts/kernel/test_gps_gnss_ro_verify_host.py --probe-file /path/to/capture.txt [--json]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

RE_GPS_PROBE = re.compile(
    r"state=(?P<state>\w+)\s+"
    r"subsys=mpss\((?P<subsys>\w+)\)\s+"
    r"lun5_touched=(?P<lun5>\d+)\s+"
    r"efs=(?P<efs>\w+)\s+"
    r"loc=(?P<loc_found>\d+)\((?P<loc_node>\d+):(?P<loc_port>\d+),v(?P<loc_ver>\d+)\.(?P<loc_inst>\d+)\)\s+"
    r"cdfw=(?P<cdfw>\d+)\s+slim=(?P<slim>\d+)\s+dms_op=(?P<dms_op>-?\d+)\s+"
    r"ro\(tx=0x(?P<ro_tx>[0-9a-fA-F]+),resp=0x(?P<ro_resp>[0-9a-fA-F]+),"
    r"ind=0x(?P<ro_ind>[0-9a-fA-F]+),off=0x(?P<ro_off>[0-9a-fA-F]+)\)\s+"
    r"supp=(?P<supp_b>\d+)B\(ss=(?P<supp_ss>\d+)\)\s+"
    r"lock=(?P<lock_s>\w+)\((?P<lock_v>\d+)\)\s+"
    r"opmode=(?P<op_s>\w+)\((?P<op_v>\d+)\)\s+"
    r"nmea=0x(?P<nmea>[0-9a-fA-F]+)\s+"
    r"orbits=(?P<orb_file>\d+)/(?P<orb_part>\d+)\(valid=(?P<orb_vh>\d+)h,"
    r"xtra=(?P<xtra_ack>\d+)/(?P<xtra_tot>\d+)\)\s+"
    r"assist\(utc=(?P<a_utc>\d+),pos=(?P<a_pos>\d+)\)\s+"
    r"eng=(?P<eng>\w+)\s+s2=(?P<s2>\d+)\s+"
    r"rx=(?P<rx_ok>\d+)/(?P<rx_bad>\d+)\s+"
    r"tx=(?P<tx_ok>\d+)/(?P<tx_err>\d+)\s+"
    r"fix=(?P<fix_ok>\d+)/(?P<fix_ind>\d+)\s+"
    r"ttff=(?P<ttff>\d+)ms\s+"
    r"areq=(?P<areq>\d+)\s+"
    r"xto=(?P<xto>\d+)\s+"
    r"pos=\((?P<lat>-?\d+),(?P<lon>-?\d+),u=(?P<hunc>-?\d+)mm,alt=(?P<alt>-?\d+)mm\)\s+"
    r"sv=\((?P<sv_trk>\d+)/(?P<sv_vis>\d+),snr=(?P<snr>-?\d+)mdb\)\s+"
    r"duty=\((?P<duty_ms>\d+)ms,acc=(?P<duty_acc>\d+)\)\s+"
    r"ring\(r=(?P<ring_act>\d+)/(?P<ring_max>\d+),drop=(?P<ring_drop>\d+)\)"
)

RE_GNSSD_DIAG = re.compile(
    r"GNSSD_RO_DIAG:\s+"
    r"loc_found=(?P<loc_found>\d+)\s+"
    r"stage2=(?P<stage2>\d+)\s+"
    r"lun5_touched=(?P<lun5>\d+)\s+"
    r"fix_cnt=(?P<fix_cnt>\d+)\s+"
    r"duty_active=\((?P<da_ms>\d+)ms,acc=(?P<da_acc>\d+)\)\s+"
    r"duty_indoor_lp=\((?P<dlp_ms>\d+)ms,acc=(?P<dlp_acc>\d+)\)\s+"
    r"poll_ms=\(idle=(?P<p_idle>\d+),move=(?P<p_move>\d+),zupt=(?P<p_zupt>\d+),lp=(?P<p_lp>\d+)\)\s+"
    r"ekf_zupt_ok=(?P<zupt_ok>\d+)\s+"
    r"ekf_cov_floor_ok=(?P<cov_ok>\d+)\s+"
    r"ekf_canyon_ok=(?P<canyon_ok>\d+)\s+"
    r"ekf_tunnel_ok=(?P<tunnel_ok>\d+)\s+"
    r"canyon_scale=(?P<cyn_open>[0-9.]+)/(?P<cyn_sev>[0-9.]+)\s+"
    r"tunnel_max_step=(?P<tun_step>[0-9.]+)m"
    r"(?:\s+ekf_mp_ok=(?P<mp_ok>\d+)\s+ondemand_zero_wake=(?P<zero_wake>\d+))?"
)

VALID_ONLINE_STATES = frozenset({"ro_ok_online", "streaming_no_fix", "fix_acquired"})

# Verbatim SM8750 real-silicon capture from v58-wave17b (2026-12-08)
V58_WAVE17B_LIVE_PROBE = (
    "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
    "loc=1(0:129,v2.0) cdfw=1 slim=1 dms_op=-1 ro(tx=0x1f,resp=0x17,ind=0x7,off=0x0) "
    "supp=22B(ss=1) lock=none(1) opmode=standalone(4) nmea=0x0 "
    "orbits=0/0(valid=0h,xtra=0/0) assist(utc=0,pos=0) eng=unk s2=0 "
    "rx=8/0 tx=5/0 fix=0/0 ttff=0ms areq=0 xto=0 "
    "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) "
    "ring(r=0/4,drop=0) ro_diag(supp=0x17,s2=0x3f,e3=94,i3=-1,e4=0,i4=3)"
)

WAVE27_DIAG_SAMPLE = (
    "GNSSD_RO_DIAG: loc_found=1 stage2=0 lun5_touched=0 fix_cnt=0 "
    "duty_active=(1000ms,acc=3) duty_indoor_lp=(5000ms,acc=1) "
    "poll_ms=(idle=1000,move=200,zupt=500,lp=1000) ekf_zupt_ok=1 ekf_cov_floor_ok=1 "
    "ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.61/2.15 tunnel_max_step=4.20m "
    "ekf_mp_ok=1 ondemand_zero_wake=1"
)


def evaluate_ro_capture(probe_text: str, diag_text: str | None = None,
                        require_idle_zero_clients: bool = False) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    m = RE_GPS_PROBE.search(probe_text or "")
    add("probe_parse", m is not None, "matched hw.nx789j_gps_probe" if m else "unparseable probe line")
    parsed: dict[str, Any] = {}
    if m is not None:
        g = m.groupdict()
        lun5 = int(g["lun5"])
        loc_found = int(g["loc_found"])
        rx_bad = int(g["rx_bad"])
        tx_err = int(g["tx_err"])
        s2 = int(g["s2"])
        ring_act = int(g["ring_act"])
        ring_max = int(g["ring_max"])
        ring_drop = int(g["ring_drop"])
        ro_tx = int(g["ro_tx"], 16)
        ro_resp = int(g["ro_resp"], 16)
        ro_ind = int(g["ro_ind"], 16)
        ro_off = int(g["ro_off"], 16)
        parsed = {
            "state": g["state"],
            "subsys": g["subsys"],
            "lun5_touched": lun5,
            "efs": g["efs"],
            "loc_found": loc_found,
            "loc_port": int(g["loc_port"]),
            "ro_tx": ro_tx,
            "ro_resp": ro_resp,
            "ro_ind": ro_ind,
            "ro_off": ro_off,
            "s2": s2,
            "rx_bad": rx_bad,
            "tx_err": tx_err,
            "ring_act": ring_act,
            "ring_max": ring_max,
            "ring_drop": ring_drop,
        }
        add("lun5_zero_touch", lun5 == 0 and g["efs"] == "ram_shadow_ro",
            f"lun5_touched={lun5} efs={g['efs']}")
        add("mpss_loc_online", loc_found == 1 and g["state"] in VALID_ONLINE_STATES and ro_off == 0,
            f"state={g['state']} loc={loc_found} ro_off=0x{ro_off:x}")
        add("ro_handshake_clean", ro_tx == 0x1F and (ro_resp & 0x07) == 0x07 and (ro_ind & 0x07) == 0x07,
            f"ro(tx=0x{ro_tx:x},resp=0x{ro_resp:x},ind=0x{ro_ind:x})")
        add("zero_wire_errors", rx_bad == 0 and tx_err == 0 and ring_drop == 0 and ring_max == 4,
            f"rx_bad={rx_bad} tx_err={tx_err} ring={ring_act}/{ring_max} drop={ring_drop}")
        if require_idle_zero_clients:
            add("idle_zero_clients", s2 == 0 and ring_act == 0,
                f"s2={s2} ring_act={ring_act}")

    if diag_text:
        dm = RE_GNSSD_DIAG.search(diag_text)
        add("diag_parse", dm is not None, "matched GNSSD_RO_DIAG" if dm else "unparseable diag line")
        if dm is not None:
            dg = dm.groupdict()
            add("diag_lun5_zero", int(dg["lun5"]) == 0, f"lun5_touched={dg['lun5']}")
            add("diag_ekf_core",
                int(dg["zupt_ok"]) == 1 and int(dg["cov_ok"]) == 1 and
                int(dg["canyon_ok"]) == 1 and int(dg["tunnel_ok"]) == 1,
                f"zupt={dg['zupt_ok']} cov={dg['cov_ok']} cyn={dg['canyon_ok']} tun={dg['tunnel_ok']}")
            if dg.get("mp_ok") is not None:
                add("diag_w27_mp_zero_wake",
                    int(dg["mp_ok"]) == 1 and int(dg["zero_wake"]) == 1,
                    f"ekf_mp_ok={dg['mp_ok']} ondemand_zero_wake={dg['zero_wake']}")

    failed = [c for c in checks if not c["ok"]]
    return {
        "schema": "nx789j.gnss.ro_verify.w27.v1",
        "verdict": "PASS" if not failed else "FAIL",
        "checks_passed": len(checks) - len(failed),
        "checks_failed": len(failed),
        "parsed": parsed,
        "checks": checks,
    }


def run_offline_selftest() -> int:
    # 1. Exact live v58-wave17b real-silicon idle-ready replay + Wave 27 diag
    r_ok = evaluate_ro_capture(V58_WAVE17B_LIVE_PROBE, WAVE27_DIAG_SAMPLE, require_idle_zero_clients=True)
    assert r_ok["verdict"] == "PASS" and r_ok["checks_failed"] == 0, f"live baseline failed: {r_ok}"

    # 2. Negative guard: lun5_touched=1 MUST FAIL
    r_lun5 = evaluate_ro_capture(V58_WAVE17B_LIVE_PROBE.replace("lun5_touched=0", "lun5_touched=1"))
    assert r_lun5["verdict"] == "FAIL", "lun5_touched=1 must fail"

    # 3. Negative guard: rx_bad > 0 or ring drop > 0 MUST FAIL
    r_bad = evaluate_ro_capture(V58_WAVE17B_LIVE_PROBE.replace("rx=8/0", "rx=8/1"))
    assert r_bad["verdict"] == "FAIL", "rx_bad=1 must fail"
    r_drop = evaluate_ro_capture(V58_WAVE17B_LIVE_PROBE.replace("drop=0", "drop=2"))
    assert r_drop["verdict"] == "FAIL", "ring drop=2 must fail"

    # 4. Negative guard: idle check fails if stage2 left active (s2=1)
    r_leak = evaluate_ro_capture(V58_WAVE17B_LIVE_PROBE.replace("s2=0", "s2=1"), require_idle_zero_clients=True)
    assert r_leak["verdict"] == "FAIL", "s2=1 must fail idle zero-client gate"

    # 5. Negative guard: ekf_mp_ok=0 or ondemand_zero_wake=0 MUST FAIL
    r_mp = evaluate_ro_capture(V58_WAVE17B_LIVE_PROBE, WAVE27_DIAG_SAMPLE.replace("ekf_mp_ok=1", "ekf_mp_ok=0"))
    assert r_mp["verdict"] == "FAIL", "ekf_mp_ok=0 must fail"

    # 6. Pure LF check on self
    assert b"\r" not in Path(__file__).read_bytes(), "CR found in verifier script"

    print(
        f"GNSS_RO_VERIFY_SELFTEST_PASS (live_v58w17b_checks={r_ok['checks_passed']}/"
        f"{r_ok['checks_passed'] + r_ok['checks_failed']}, neg_guards=5/5, lun5=0)"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only NX789J GNSS probe & --diag-ro verifier (Wave 27)")
    ap.add_argument("--probe-str", help="Captured `sysctl -n hw.nx789j_gps_probe` string")
    ap.add_argument("--diag-str", help="Optional captured `redwood_gnssd --diag-ro` string")
    ap.add_argument("--probe-file", type=Path, help="Read-only capture file containing probe/diag output")
    ap.add_argument("--require-idle", action="store_true", help="Enforce s2=0 and ring r=0/4 idle state")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON output")
    args = ap.parse_args()

    if not args.probe_str and not args.probe_file:
        return run_offline_selftest()

    probe_txt = args.probe_str or ""
    diag_txt = args.diag_str
    if args.probe_file is not None:
        raw = args.probe_file.read_text(encoding="utf-8", errors="replace")
        if not probe_txt:
            probe_txt = raw
        if diag_txt is None and "GNSSD_RO_DIAG:" in raw:
            diag_txt = raw

    rep = evaluate_ro_capture(probe_txt, diag_txt, require_idle_zero_clients=args.require_idle)
    if args.json:
        print(json.dumps(rep, indent=2, sort_keys=True))
    else:
        print(f"GNSS_RO_VERIFY: {rep['verdict']} ({rep['checks_passed']}/{rep['checks_passed'] + rep['checks_failed']})")
        for c in rep["checks"]:
            print(f"  [{'PASS' if c['ok'] else 'FAIL'}] {c['name']}: {c['detail']}")
    return 0 if rep["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
