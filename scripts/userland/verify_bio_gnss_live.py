#!/usr/bin/env python3
"""Zero-write automated acceptance verifier for NX789J Bio (Goodix F1/F2 + QTEE) & GNSS (Wave 6-7).

Strictly READ-ONLY: NEVER writes sysctls, NEVER mutates /private/var/hakios/bio/ or goodix/,
NEVER touches Android /data/vendor/goodix/, NEVER touches LUN 5 (sdf) or Slot B, and NEVER
invokes TZ SPI MMIO (0x88c000).

Consumes output from:
  - `redwood_bio_ctl probe-qtee`
  - `redwood_bio_ctl fp-f2-status`
  - `sysctl -n hw.nx789j_gps_probe`
  - Optional `sysctl -n hw.nx789j_fp_probe`
  - Optional `redwood_gnssd --diag-ro`

Validates:
  - QTEE RO SMCCC capability invariants (probed=1, smcinvoke=0x32000600, shm_bridge=0x02000c1e,
    apploader_uid=0x7a, dma_max<=0xffffffff <4GiB, sep_apple_pay=0, balanced spi_clk refcount)
  - Phase F2 & UFP lockout invariants (boot-default OFF, /private/var/hakios/goodix/ isolation,
    /data/vendor/goodix/ forbidden, 5-strike lockout consistency)
  - GNSS QMI_LOC invariants (lun5_touched=0, efs=ram_shadow_ro, valid state machine, per-PID
    4-slot ring health, TTFF & WGS-84 coordinate/SV bounds, adaptive duty cycle, EKF ZUPT &
    covariance floor self-check)
  - Cross-source parity across probe-qtee, fp-f2-status, hw.nx789j_fp_probe, and gnssd diag.

Modes:
  --offline-fixture <all|boot-safe|qtee-ready|gps-fix|gps-indoor-lp|degraded-offline>
  --stdin [--expect-profile PROFILE] [--json-out PATH]
  --probe-qtee-file PATH / --fp-f2-file PATH / --gps-probe-file PATH [optional files]
  --com7 COM7 [--hot-py PATH] [--timeout SEC] [--expect-profile PROFILE] [--json-out PATH]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

VERIFY_SCHEMA = "nx789j.bio_gnss.verify.v1"

VALID_GPS_STATES = {
    "uninit",
    "idle",
    "waiting_loc",
    "loc_discovered",
    "ro_probing",
    "ro_blocked_offline",
    "ro_ok_offline",
    "ro_ok_online",
    "streaming_no_fix",
    "fix_acquired",
}

VALID_PROFILES = (
    "any",
    "boot-safe",
    "qtee-ready",
    "gps-fix",
    "gps-indoor-lp",
    "degraded-offline",
)

EXPECTED_SMCINVOKE_ID = 0x32000600
EXPECTED_SHM_BRIDGE_ID = 0x02000C1E
EXPECTED_APPLOADER_UID = 0x7A
MAX_QTEE_DMA_PHYS = 0xFFFFFFFF
EXPECTED_IOS_GOODIX_STORE = "/private/var/hakios/goodix/"
EXPECTED_UFP_MAX_STRIKES = 5
EXPECTED_GPS_MAX_READERS = 4

# Strictly read-only commands used in --com7 mode.
READONLY_PROBE_QTEE_CMD = (
    "if [ -x /redwood/bin/redwood_bio_ctl ]; then /redwood/bin/redwood_bio_ctl probe-qtee; "
    "else redwood_bio_ctl probe-qtee; fi"
)
READONLY_FP_F2_STATUS_CMD = (
    "if [ -x /redwood/bin/redwood_bio_ctl ]; then /redwood/bin/redwood_bio_ctl fp-f2-status; "
    "else redwood_bio_ctl fp-f2-status; fi"
)
READONLY_GPS_PROBE_CMD = "sysctl -n hw.nx789j_gps_probe"
READONLY_FP_PROBE_CMD = "sysctl -n hw.nx789j_fp_probe"
READONLY_GNSSD_DIAG_CMD = (
    "if [ -x /redwood/bin/redwood_gnssd ] && grep -qa GNSSD_RO_DIAG /redwood/bin/redwood_gnssd 2>/dev/null; "
    "then /redwood/bin/redwood_gnssd --diag-ro; fi"
)

FORBIDDEN_CMD_TOKENS = (
    "sysctl -w",
    "enroll-face",
    "clear-face",
    "unlock-face",
    "unlock-ufp",
    "mode ",
    "lockscreen on",
    "lockscreen off",
    "anisette ",
    "dd ",
    "rm ",
    " >",
    "/data/vendor/goodix",
    "/dev/block/sdf",
    "modemst",
    "0x88c000",
)

RE_QTEE_CAPS = re.compile(
    r"QTEE_CAPS:\s+"
    r"probed=(?P<probed>\d+)\s+"
    r"smcinvoke\(0x(?P<smc_id>[0-9a-fA-F]+)\)=(?P<smc_avail>\d+)\s+"
    r"shm_bridge\(0x(?P<shm_id>[0-9a-fA-F]+)\)=(?P<shm_avail>\d+)\s+"
    r"apploader_uid=0x(?P<uid>[0-9a-fA-F]+)\s+"
    r"dma_max=0x(?P<dma_max>[0-9a-fA-F]+)\s+"
    r"spi_clk\(ref=(?P<ref>\d+),en=(?P<en>\d+),dis=(?P<dis>\d+)\)\s+"
    r"sep_apple_pay=(?P<sep>\d+)"
)

RE_FP_F2_OPTIN = re.compile(
    r"fp_f2_optin:\s+(?P<optin>on|off)\b.*?\bstore=(?P<store>\S+)"
)

RE_UFP_LOCKOUT = re.compile(
    r"ufp_lockout:\s+"
    r"strikes=(?P<strikes>\d+)/(?P<max_strikes>\d+)\s+"
    r"locked(?:_out)?=(?P<locked>\d+)\s+"
    r"verifies=(?P<verifies>\d+)\s+"
    r"(?:hbm_timeouts|hbm_to)=(?P<hbm_to>\d+)"
)

RE_FP_PROBE = re.compile(
    r"phase=(?P<phase>\S+)\s+"
    r"model=(?P<model>\S+)\s+"
    r"spi_boundary=(?P<boundary>\w+)\(qup=(?P<qup>\d+),hz=(?P<hz>\d+)\)\s+"
    r"qsee_ta=(?P<ta>\S+)\((?P<ta_bytes>\d+)B\)\s+"
    r"sep_apple_pay=(?P<sep>\d+)\s+"
    r"gpios\(pwr=(?P<gpwr>\d+),rst=(?P<grst>\d+),irq=(?P<girq>\d+)\)\s+"
    r"ufp=\((?P<ux>\d+),(?P<uy>\d+),r=(?P<ur>\d+)\)\s+"
    r"pwr=(?P<pwr>\w+)\s+finger=(?P<finger>\w+)\s+"
    r"hbm\(en=(?P<hbm_en>\d+),act=(?P<hbm_act>\d+),dbv=0x(?P<dbv>[0-9a-fA-F]+),"
    r"max=(?P<hbm_max>\d+)ms,on=(?P<hbm_on>\d+),to=(?P<hbm_to>\d+)\)\s+"
    r"irq\(low=(?P<irq_low>\d+),cnt=(?P<irq_cnt>\d+)\)\s+"
    r"rst=(?P<rst>\d+)\s+down=(?P<down>\d+)\s+hold=(?P<hold>\d+)\s+"
    r"tz_denied=(?P<tz_denied>\d+)"
    r"(?:\s+qtee\(probed=(?P<q_probed>\d+),smc=(?P<q_smc>\d+),shm=(?P<q_shm>\d+)\)\s+"
    r"spi_clk=(?P<clk_en>\d+)/(?P<clk_dis>\d+))?"
)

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
    r"sv=\((?P<sv_trk>\d+)/(?P<sv_vis>\d+),snr=(?P<snr>-?\d+)mdb\)"
    r"(?:\s+duty=\((?P<duty_ms>\d+)ms,acc=(?P<duty_acc>\d+)\))?"
    r"(?:\s+ring\(r=(?P<ring_act>\d+)/(?P<ring_max>\d+),drop=(?P<ring_drop>\d+)\))?"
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
    r"ekf_cov_floor_ok=(?P<cov_ok>\d+)"
)


def parse_qtee_caps(text: str) -> dict[str, Any] | None:
    m = RE_QTEE_CAPS.search(text)
    if not m:
        return None
    return {
        "probed": int(m.group("probed")),
        "smcinvoke_call_id": int(m.group("smc_id"), 16),
        "smcinvoke_avail": int(m.group("smc_avail")),
        "shm_bridge_create_id": int(m.group("shm_id"), 16),
        "shm_bridge_avail": int(m.group("shm_avail")),
        "apploader_uid": int(m.group("uid"), 16),
        "dma_max_phys": int(m.group("dma_max"), 16),
        "spi_clk_ref": int(m.group("ref")),
        "spi_clk_en": int(m.group("en")),
        "spi_clk_dis": int(m.group("dis")),
        "sep_apple_pay": int(m.group("sep")),
    }


def parse_fp_f2_status(text: str) -> dict[str, Any] | None:
    m_opt = RE_FP_F2_OPTIN.search(text)
    m_lck = RE_UFP_LOCKOUT.search(text)
    if not m_opt and not m_lck:
        return None
    out: dict[str, Any] = {}
    if m_opt:
        out["optin"] = m_opt.group("optin")
        out["store"] = m_opt.group("store").rstrip(";,)")
    if m_lck:
        out["strikes"] = int(m_lck.group("strikes"))
        out["max_strikes"] = int(m_lck.group("max_strikes"))
        out["locked"] = int(m_lck.group("locked"))
        out["verifies"] = int(m_lck.group("verifies"))
        out["hbm_timeouts"] = int(m_lck.group("hbm_to"))
    embedded_qtee = parse_qtee_caps(text)
    if embedded_qtee is not None:
        out["embedded_qtee"] = embedded_qtee
    return out


def parse_fp_probe(text: str) -> dict[str, Any] | None:
    m = RE_FP_PROBE.search(text)
    if not m:
        return None
    out: dict[str, Any] = {
        "phase": m.group("phase"),
        "model": m.group("model"),
        "spi_boundary": m.group("boundary"),
        "qup_id": int(m.group("qup")),
        "spi_max_hz": int(m.group("hz")),
        "qsee_ta": m.group("ta"),
        "qsee_ta_bytes": int(m.group("ta_bytes")),
        "sep_apple_pay": int(m.group("sep")),
        "gpio_pwr": int(m.group("gpwr")),
        "gpio_rst": int(m.group("grst")),
        "gpio_irq": int(m.group("girq")),
        "ufp_x": int(m.group("ux")),
        "ufp_y": int(m.group("uy")),
        "ufp_r": int(m.group("ur")),
        "pwr": m.group("pwr"),
        "finger": m.group("finger"),
        "hbm_en": int(m.group("hbm_en")),
        "hbm_act": int(m.group("hbm_act")),
        "hbm_dbv": int(m.group("dbv"), 16),
        "hbm_max_ms": int(m.group("hbm_max")),
        "hbm_on": int(m.group("hbm_on")),
        "hbm_to": int(m.group("hbm_to")),
        "tz_denied": int(m.group("tz_denied")),
    }
    if m.group("q_probed") is not None:
        out["qtee_probed"] = int(m.group("q_probed"))
        out["qtee_smc"] = int(m.group("q_smc"))
        out["qtee_shm"] = int(m.group("q_shm"))
        out["spi_clk_en"] = int(m.group("clk_en"))
        out["spi_clk_dis"] = int(m.group("clk_dis"))
    return out


def parse_gps_probe(text: str) -> dict[str, Any] | None:
    m = RE_GPS_PROBE.search(text)
    if not m:
        return None
    out: dict[str, Any] = {
        "state": m.group("state"),
        "subsys": m.group("subsys"),
        "lun5_touched": int(m.group("lun5")),
        "efs": m.group("efs"),
        "loc_found": int(m.group("loc_found")),
        "loc_node": int(m.group("loc_node")),
        "loc_port": int(m.group("loc_port")),
        "loc_ver": int(m.group("loc_ver")),
        "loc_inst": int(m.group("loc_inst")),
        "cdfw": int(m.group("cdfw")),
        "slim": int(m.group("slim")),
        "dms_op": int(m.group("dms_op")),
        "ro_tx": int(m.group("ro_tx"), 16),
        "ro_resp": int(m.group("ro_resp"), 16),
        "ro_ind": int(m.group("ro_ind"), 16),
        "ro_off": int(m.group("ro_off"), 16),
        "supp_bytes": int(m.group("supp_b")),
        "supports_start_stop": int(m.group("supp_ss")),
        "lock_str": m.group("lock_s"),
        "lock_val": int(m.group("lock_v")),
        "opmode_str": m.group("op_s"),
        "opmode_val": int(m.group("op_v")),
        "nmea_mask": int(m.group("nmea"), 16),
        "orbits_max_file": int(m.group("orb_file")),
        "orbits_max_part": int(m.group("orb_part")),
        "orbits_valid_hours": int(m.group("orb_vh")),
        "xtra_parts_acked": int(m.group("xtra_ack")),
        "xtra_total_parts": int(m.group("xtra_tot")),
        "assist_utc": int(m.group("a_utc")),
        "assist_pos": int(m.group("a_pos")),
        "engine": m.group("eng"),
        "stage2_active": int(m.group("s2")),
        "rx_ok": int(m.group("rx_ok")),
        "rx_bad": int(m.group("rx_bad")),
        "tx_ok": int(m.group("tx_ok")),
        "tx_err": int(m.group("tx_err")),
        "fix_valid": int(m.group("fix_ok")),
        "fix_ind": int(m.group("fix_ind")),
        "ttff_ms": int(m.group("ttff")),
        "assist_req_cnt": int(m.group("areq")),
        "xtra_timeout_cnt": int(m.group("xto")),
        "lat_e7": int(m.group("lat")),
        "lon_e7": int(m.group("lon")),
        "hor_unc_mm": int(m.group("hunc")),
        "alt_msl_mm": int(m.group("alt")),
        "sv_tracking": int(m.group("sv_trk")),
        "sv_visible": int(m.group("sv_vis")),
        "max_snr_mdb": int(m.group("snr")),
    }
    if m.group("duty_ms") is not None:
        out["duty_interval_ms"] = int(m.group("duty_ms"))
        out["duty_accuracy"] = int(m.group("duty_acc"))
    if m.group("ring_act") is not None:
        out["ring_active_readers"] = int(m.group("ring_act"))
        out["ring_max_readers"] = int(m.group("ring_max"))
        out["ring_drops"] = int(m.group("ring_drop"))
    return out


def parse_gnssd_diag(text: str) -> dict[str, Any] | None:
    m = RE_GNSSD_DIAG.search(text)
    if not m:
        return None
    return {
        "loc_found": int(m.group("loc_found")),
        "stage2": int(m.group("stage2")),
        "lun5_touched": int(m.group("lun5")),
        "fix_cnt": int(m.group("fix_cnt")),
        "duty_active_ms": int(m.group("da_ms")),
        "duty_active_acc": int(m.group("da_acc")),
        "duty_indoor_lp_ms": int(m.group("dlp_ms")),
        "duty_indoor_lp_acc": int(m.group("dlp_acc")),
        "poll_idle_ms": int(m.group("p_idle")),
        "poll_move_ms": int(m.group("p_move")),
        "poll_zupt_ms": int(m.group("p_zupt")),
        "poll_lp_ms": int(m.group("p_lp")),
        "ekf_zupt_ok": int(m.group("zupt_ok")),
        "ekf_cov_floor_ok": int(m.group("cov_ok")),
    }


def extract_sections_from_stream(text: str) -> dict[str, str | None]:
    """Extract probe-qtee, fp-f2-status, gps-probe, fp-probe, gnssd-diag from combined stdin."""
    qtee_lines: list[str] = []
    f2_lines: list[str] = []
    gps_line: str | None = None
    fp_line: str | None = None
    gnssd_line: str | None = None

    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if s.startswith("QTEE_CAPS:"):
            qtee_lines.append(s)
            f2_lines.append(s)
        elif s.startswith("fp_f2_optin:") or s.startswith("ufp_lockout:"):
            f2_lines.append(s)
        elif gps_line is None and s.startswith("state=") and "lun5_touched=" in s:
            gps_line = s
        elif fp_line is None and s.startswith("phase=") and "spi_boundary=" in s:
            fp_line = s
        elif gnssd_line is None and s.startswith("GNSSD_RO_DIAG:"):
            gnssd_line = s

    return {
        "probe_qtee": qtee_lines[0] if qtee_lines else None,
        "fp_f2_status": "\n".join(f2_lines) if f2_lines else None,
        "gps_probe": gps_line,
        "fp_probe": fp_line,
        "gnssd_diag": gnssd_line,
    }


def _finalize_verdict(
    expect_profile: str,
    checks: list[dict[str, Any]],
    parsed: dict[str, Any],
    summary: dict[str, Any],
) -> dict[str, Any]:
    passed = sum(1 for c in checks if c["ok"])
    failed = sum(1 for c in checks if not c["ok"])
    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if (failed == 0 and passed > 0) else "FAIL",
        "readonly": True,
        "profile": expect_profile,
        "checks_passed": passed,
        "checks_failed": failed,
        "summary": summary,
        "parsed": parsed,
        "checks": checks,
    }


def verify_capture(
    probe_qtee_text: str | None,
    fp_f2_text: str | None,
    gps_probe_text: str | None,
    fp_probe_text: str | None = None,
    gnssd_diag_text: str | None = None,
    expect_profile: str = "any",
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    parsed: dict[str, Any] = {}
    summary: dict[str, Any] = {
        "lun5_safe": False,
        "sep_isolated": False,
        "android_goodix_isolated": False,
        "qtee_f2_transport_ready": False,
        "gps_state": "missing",
    }

    def add_check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    # ---- 1. QTEE probe-qtee validation ----
    qtee = parse_qtee_caps(probe_qtee_text) if probe_qtee_text else None
    f2 = parse_fp_f2_status(fp_f2_text) if fp_f2_text else None
    if qtee is None and f2 is not None and "embedded_qtee" in f2:
        qtee = f2["embedded_qtee"]

    add_check("qtee_caps_present", qtee is not None,
              "QTEE_CAPS parsed" if qtee is not None else "missing or malformed QTEE_CAPS line")
    if qtee is not None:
        parsed["qtee_caps"] = qtee
        add_check("qtee_probed_flag", qtee["probed"] == 1, f"probed={qtee['probed']}")
        add_check("qtee_smcinvoke_call_id", qtee["smcinvoke_call_id"] == EXPECTED_SMCINVOKE_ID,
                  f"got=0x{qtee['smcinvoke_call_id']:08x} exp=0x{EXPECTED_SMCINVOKE_ID:08x}")
        add_check("qtee_shm_bridge_create_id", qtee["shm_bridge_create_id"] == EXPECTED_SHM_BRIDGE_ID,
                  f"got=0x{qtee['shm_bridge_create_id']:08x} exp=0x{EXPECTED_SHM_BRIDGE_ID:08x}")
        add_check("qtee_apploader_uid", qtee["apploader_uid"] == EXPECTED_APPLOADER_UID,
                  f"got=0x{qtee['apploader_uid']:x} exp=0x{EXPECTED_APPLOADER_UID:x}")
        add_check("qtee_dma_below_4gib",
                  0 < qtee["dma_max_phys"] <= MAX_QTEE_DMA_PHYS,
                  f"dma_max=0x{qtee['dma_max_phys']:x}")
        add_check("qtee_avail_flags_bool",
                  qtee["smcinvoke_avail"] in (0, 1) and qtee["shm_bridge_avail"] in (0, 1),
                  f"smc={qtee['smcinvoke_avail']} shm={qtee['shm_bridge_avail']}")
        sep_ok = qtee["sep_apple_pay"] == 0
        add_check("qtee_sep_apple_pay_hard_zero", sep_ok, f"sep_apple_pay={qtee['sep_apple_pay']}")
        summary["sep_isolated"] = sep_ok

        clk_consistent = (
            qtee["spi_clk_en"] >= qtee["spi_clk_dis"]
            and qtee["spi_clk_ref"] == (qtee["spi_clk_en"] - qtee["spi_clk_dis"])
        )
        add_check("qtee_spi_clk_refcnt_consistent", clk_consistent,
                  f"ref={qtee['spi_clk_ref']} en={qtee['spi_clk_en']} dis={qtee['spi_clk_dis']}")
        if expect_profile in ("boot-safe", "qtee-ready"):
            add_check("qtee_spi_clk_idle_zero_leak", qtee["spi_clk_ref"] == 0,
                      f"ref={qtee['spi_clk_ref']}")

        f2_ready = (qtee["smcinvoke_avail"] == 1 and qtee["shm_bridge_avail"] == 1)
        summary["qtee_f2_transport_ready"] = f2_ready
        if expect_profile == "qtee-ready":
            add_check("qtee_f2_transport_confirmed", f2_ready,
                      f"smcinvoke={qtee['smcinvoke_avail']} shm_bridge={qtee['shm_bridge_avail']}")

    # ---- 2. fp-f2-status & UFP 5-strike lockout validation ----
    add_check("fp_f2_status_present", f2 is not None,
              "fp-f2-status parsed" if f2 is not None else "missing fp-f2-status output")
    if f2 is not None:
        parsed["fp_f2_status"] = f2
        store = f2.get("store", "")
        store_ok = (
            store == EXPECTED_IOS_GOODIX_STORE
            and not store.startswith("/data/")
            and ".." not in store
        )
        add_check("fp_f2_ios_store_isolated", store_ok, f"store={store!r}")
        summary["android_goodix_isolated"] = store_ok

        optin = f2.get("optin")
        add_check("fp_f2_optin_valid", optin in ("on", "off"), f"optin={optin!r}")
        if expect_profile == "boot-safe":
            add_check("fp_f2_boot_default_off", optin == "off", f"optin={optin!r}")

        has_lck = all(k in f2 for k in ("strikes", "max_strikes", "locked", "verifies", "hbm_timeouts"))
        add_check("ufp_lockout_fields_present", has_lck,
                  f"strikes={f2.get('strikes')}/{f2.get('max_strikes')} locked={f2.get('locked')}")
        if has_lck:
            add_check("ufp_max_strikes_is_5", f2["max_strikes"] == EXPECTED_UFP_MAX_STRIKES,
                      f"max_strikes={f2['max_strikes']}")
            strikes_ok = (
                0 <= f2["strikes"] <= f2["max_strikes"]
                and f2["locked"] in (0, 1)
                and (f2["strikes"] < f2["max_strikes"] or f2["locked"] == 1)
            )
            add_check("ufp_lockout_state_consistent", strikes_ok,
                      f"strikes={f2['strikes']}/{f2['max_strikes']} locked={f2['locked']}")
            if expect_profile == "boot-safe":
                add_check("ufp_boot_clean_zero_strikes", f2["strikes"] == 0 and f2["locked"] == 0,
                          f"strikes={f2['strikes']} locked={f2['locked']}")

        if qtee is not None and "embedded_qtee" in f2:
            eq = f2["embedded_qtee"]
            parity_keys = (
                "probed",
                "smcinvoke_call_id",
                "smcinvoke_avail",
                "shm_bridge_create_id",
                "shm_bridge_avail",
                "apploader_uid",
                "dma_max_phys",
                "sep_apple_pay",
            )
            diffs = [k for k in parity_keys if qtee[k] != eq[k]]
            add_check("qtee_probe_vs_f2_status_parity", len(diffs) == 0,
                      "100% match" if not diffs else f"mismatch on {diffs}")

    # ---- 3. Optional hw.nx789j_fp_probe validation & cross-check ----
    if fp_probe_text and fp_probe_text.strip():
        fp = parse_fp_probe(fp_probe_text)
        add_check("fp_probe_parse", fp is not None,
                  "hw.nx789j_fp_probe parsed" if fp is not None else "malformed hw.nx789j_fp_probe")
        if fp is not None:
            parsed["fp_probe"] = fp
            add_check("fp_probe_tz_spi_boundary",
                      fp["spi_boundary"] == "tz_exclusive" and fp["qup_id"] == 3 and fp["spi_max_hz"] == 4800000,
                      f"boundary={fp['spi_boundary']} qup={fp['qup_id']} hz={fp['spi_max_hz']}")
            add_check("fp_probe_sep_zero", fp["sep_apple_pay"] == 0, f"sep_apple_pay={fp['sep_apple_pay']}")
            add_check("fp_probe_ufp_geometry",
                      fp["ufp_x"] == 608 and fp["ufp_y"] == 2024 and fp["ufp_r"] == 120,
                      f"ufp=({fp['ufp_x']},{fp['ufp_y']},r={fp['ufp_r']})")
            add_check("fp_probe_hbm_safety_cap",
                      100 <= fp["hbm_max_ms"] <= 1500,
                      f"hbm_max_ms={fp['hbm_max_ms']}")
            if expect_profile == "boot-safe":
                add_check("fp_probe_boot_pwr_off", fp["pwr"] == "off" and fp["hbm_act"] == 0,
                          f"pwr={fp['pwr']} hbm_act={fp['hbm_act']}")
            if qtee is not None and "qtee_probed" in fp:
                q_par = (
                    fp["qtee_probed"] == qtee["probed"]
                    and fp["qtee_smc"] == qtee["smcinvoke_avail"]
                    and fp["qtee_shm"] == qtee["shm_bridge_avail"]
                )
                add_check("fp_probe_vs_qtee_caps_parity", q_par,
                          f"fp=({fp['qtee_probed']},{fp['qtee_smc']},{fp['qtee_shm']}) "
                          f"qtee=({qtee['probed']},{qtee['smcinvoke_avail']},{qtee['shm_bridge_avail']})")

    # ---- 4. GNSS hw.nx789j_gps_probe validation ----
    gps = parse_gps_probe(gps_probe_text) if gps_probe_text else None
    add_check("gps_probe_present", gps is not None,
              "hw.nx789j_gps_probe parsed" if gps is not None else "missing or malformed hw.nx789j_gps_probe")
    if gps is not None:
        parsed["gps_probe"] = gps
        summary["gps_state"] = gps["state"]

        add_check("gps_state_valid_enum", gps["state"] in VALID_GPS_STATES, f"state={gps['state']!r}")
        lun5_ok = (gps["lun5_touched"] == 0 and gps["efs"] == "ram_shadow_ro")
        add_check("gps_lun5_zero_write_invariant", lun5_ok,
                  f"lun5_touched={gps['lun5_touched']} efs={gps['efs']!r}")
        summary["lun5_safe"] = lun5_ok

        add_check("gps_counters_consistent",
                  gps["fix_valid"] <= gps["fix_ind"]
                  and gps["sv_tracking"] <= gps["sv_visible"]
                  and gps["xtra_parts_acked"] <= gps["xtra_total_parts"],
                  f"fix={gps['fix_valid']}/{gps['fix_ind']} sv={gps['sv_tracking']}/{gps['sv_visible']} "
                  f"xtra={gps['xtra_parts_acked']}/{gps['xtra_total_parts']}")
        add_check("gps_rx_zero_corrupt", gps["rx_bad"] == 0,
                  f"rx={gps['rx_ok']}/{gps['rx_bad']} tx={gps['tx_ok']}/{gps['tx_err']}")

        if gps["fix_valid"] > 0:
            coord_ok = (
                -900000000 <= gps["lat_e7"] <= 900000000
                and -1800000000 <= gps["lon_e7"] <= 1800000000
                and gps["hor_unc_mm"] > 0
                and gps["ttff_ms"] <= 600000
            )
            add_check("gps_fix_coords_and_ttff_bounds", coord_ok,
                      f"lat_e7={gps['lat_e7']} lon_e7={gps['lon_e7']} u={gps['hor_unc_mm']}mm ttff={gps['ttff_ms']}ms")

        if "ring_active_readers" in gps:
            ring_ok = (
                gps["ring_max_readers"] == EXPECTED_GPS_MAX_READERS
                and 0 <= gps["ring_active_readers"] <= gps["ring_max_readers"]
                and gps["ring_drops"] >= 0
            )
            add_check("gps_per_pid_ring_invariants", ring_ok,
                      f"readers={gps['ring_active_readers']}/{gps['ring_max_readers']} drops={gps['ring_drops']}")

        if "duty_interval_ms" in gps:
            duty_ok = (
                200 <= gps["duty_interval_ms"] <= 60000
                and 1 <= gps["duty_accuracy"] <= 3
            )
            add_check("gps_adaptive_duty_bounds", duty_ok,
                      f"interval={gps['duty_interval_ms']}ms acc={gps['duty_accuracy']}")

        # Profile-specific GNSS invariants
        if expect_profile == "gps-fix":
            add_check("profile_gps_fix_acquired",
                      gps["state"] == "fix_acquired"
                      and gps["fix_valid"] >= 1
                      and gps["ttff_ms"] > 0
                      and gps["stage2_active"] == 1,
                      f"state={gps['state']} fix={gps['fix_valid']} ttff={gps['ttff_ms']}ms s2={gps['stage2_active']}")
            if "duty_interval_ms" in gps:
                add_check("profile_gps_fix_high_accuracy",
                          gps["duty_interval_ms"] <= 1000 and gps["duty_accuracy"] == 3,
                          f"duty=({gps['duty_interval_ms']}ms,acc={gps['duty_accuracy']})")
        elif expect_profile == "gps-indoor-lp":
            add_check("profile_gps_indoor_lp_duty",
                      gps.get("duty_interval_ms", 0) >= 5000 and gps.get("duty_accuracy", 0) == 1,
                      f"duty=({gps.get('duty_interval_ms')}ms,acc={gps.get('duty_accuracy')})")
            add_check("profile_gps_indoor_stage2_active",
                      gps["state"] == "streaming_no_fix" and gps["stage2_active"] == 1,
                      f"state={gps['state']} s2={gps['stage2_active']}")
        elif expect_profile == "degraded-offline":
            add_check("profile_gps_degraded_offline",
                      gps["state"] in ("idle", "waiting_loc", "ro_blocked_offline", "ro_ok_offline"),
                      f"state={gps['state']} dms_op={gps['dms_op']}")

    # ---- 5. Optional redwood_gnssd --diag-ro validation (EKF ZUPT + adaptive duty cycle) ----
    if gnssd_diag_text and gnssd_diag_text.strip():
        gd = parse_gnssd_diag(gnssd_diag_text)
        add_check("gnssd_ro_diag_parse", gd is not None,
                  "GNSSD_RO_DIAG parsed" if gd is not None else "malformed GNSSD_RO_DIAG line")
        if gd is not None:
            parsed["gnssd_diag"] = gd
            add_check("gnssd_lun5_zero", gd["lun5_touched"] == 0, f"lun5_touched={gd['lun5_touched']}")
            add_check("gnssd_ekf_zupt_and_cov_floor",
                      gd["ekf_zupt_ok"] == 1 and gd["ekf_cov_floor_ok"] == 1,
                      f"zupt_ok={gd['ekf_zupt_ok']} cov_floor_ok={gd['ekf_cov_floor_ok']}")
            add_check("gnssd_adaptive_poll_schedule",
                      gd["poll_idle_ms"] == 1000
                      and gd["poll_move_ms"] == 200
                      and gd["poll_zupt_ms"] == 500
                      and gd["poll_lp_ms"] == 1000,
                      f"poll=({gd['poll_idle_ms']},{gd['poll_move_ms']},{gd['poll_zupt_ms']},{gd['poll_lp_ms']})")
            add_check("gnssd_adaptive_mpss_duty_policy",
                      gd["duty_active_ms"] == 1000
                      and gd["duty_active_acc"] == 3
                      and gd["duty_indoor_lp_ms"] == 5000
                      and gd["duty_indoor_lp_acc"] == 1,
                      f"active=({gd['duty_active_ms']}ms,acc={gd['duty_active_acc']}) "
                      f"lp=({gd['duty_indoor_lp_ms']}ms,acc={gd['duty_indoor_lp_acc']})")
            if gps is not None:
                add_check("gnssd_vs_gps_probe_loc_parity",
                          gd["loc_found"] == gps["loc_found"] and gd["lun5_touched"] == gps["lun5_touched"],
                          f"gnssd=(loc={gd['loc_found']},lun5={gd['lun5_touched']}) "
                          f"gps=(loc={gps['loc_found']},lun5={gps['lun5_touched']})")

    return _finalize_verdict(expect_profile, checks, parsed, summary)


def _make_fixture(profile: str) -> dict[str, str]:
    qtee_base = (
        "QTEE_CAPS: probed=1 smcinvoke(0x32000600)={smc} shm_bridge(0x02000c1e)={shm} "
        "apploader_uid=0x7a dma_max=0xffffffff spi_clk(ref=0,en={en},dis={dis}) sep_apple_pay=0"
    )
    f2_base = (
        "fp_f2_optin: {optin} (boot-default OFF; store=/private/var/hakios/goodix/ isolated; "
        "/data/vendor/goodix/ FORBIDDEN)\n"
        "ufp_lockout: strikes={strikes}/5 locked={locked} verifies={ver} hbm_timeouts=0\n"
    )
    fp_probe_base = (
        "phase=F1 model=goodix_optical spi_boundary=tz_exclusive(qup=3,hz=4800000) "
        "qsee_ta=goodixfp.mdt(14629056B) sep_apple_pay=0 gpios(pwr=214,rst=78,irq=99) "
        "ufp=(608,2024,r=120) pwr={pwr} finger=absent "
        "hbm(en=0,act=0,dbv=0x3ff,max=800ms,on=0,to=0) irq(low=0,cnt=0) "
        "rst=0 down=0 hold=0 tz_denied=0 qtee(probed=1,smc={smc},shm={shm}) spi_clk={en}/{dis}"
    )
    gnssd_base = (
        "GNSSD_RO_DIAG: loc_found={loc} stage2={s2} lun5_touched=0 fix_cnt={fix} "
        "duty_active=(1000ms,acc=3) duty_indoor_lp=(5000ms,acc=1) "
        "poll_ms=(idle=1000,move=200,zupt=500,lp=1000) ekf_zupt_ok=1 ekf_cov_floor_ok=1"
    )

    if profile == "boot-safe":
        q = qtee_base.format(smc=0, shm=0, en=0, dis=0)
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=0, shm=0, en=0, dis=0),
            "gps_probe": (
                "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:33,v2.0) cdfw=1 slim=1 dms_op=0 ro(tx=0x1f,resp=0x1f,ind=0x1f,off=0x0) "
                "supp=16B(ss=1) lock=none(1) opmode=standalone(4) nmea=0x1f "
                "orbits=262144/1024(valid=72h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=off s2=0 rx=10/0 tx=10/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0),
        }
    if profile == "qtee-ready":
        q = qtee_base.format(smc=1, shm=1, en=2, dis=2)
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=1, locked=0, ver=4) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=1, shm=1, en=2, dis=2),
            "gps_probe": (
                "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:33,v2.0) cdfw=1 slim=1 dms_op=0 ro(tx=0x1f,resp=0x1f,ind=0x1f,off=0x0) "
                "supp=16B(ss=1) lock=none(1) opmode=standalone(4) nmea=0x1f "
                "orbits=262144/1024(valid=48h,xtra=0/0) assist(utc=1,pos=0) "
                "eng=off s2=0 rx=12/0 tx=12/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=1/4,drop=0)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0),
        }
    if profile == "gps-fix":
        q = qtee_base.format(smc=1, shm=1, en=0, dis=0)
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=1, shm=1, en=0, dis=0),
            "gps_probe": (
                "state=fix_acquired subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:33,v2.0) cdfw=1 slim=1 dms_op=0 ro(tx=0x1f,resp=0x1f,ind=0x1f,off=0x0) "
                "supp=16B(ss=1) lock=none(1) opmode=standalone(4) nmea=0x800005f "
                "orbits=262144/1024(valid=72h,xtra=32/32) assist(utc=2,pos=1) "
                "eng=on s2=1 rx=120/0 tx=48/0 fix=25/27 ttff=4200ms areq=2 xto=0 "
                "pos=(312304160,1214737010,u=3200mm,alt=12400mm) sv=(14/22,snr=41500mdb) "
                "duty=(1000ms,acc=3) ring(r=2/4,drop=0)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=1, fix=25),
        }
    if profile == "gps-indoor-lp":
        q = qtee_base.format(smc=1, shm=0, en=0, dis=0)
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=1, shm=0, en=0, dis=0),
            "gps_probe": (
                "state=streaming_no_fix subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:33,v2.0) cdfw=1 slim=1 dms_op=0 ro(tx=0x1f,resp=0x1f,ind=0x1f,off=0x0) "
                "supp=16B(ss=1) lock=none(1) opmode=standalone(4) nmea=0x800005f "
                "orbits=262144/1024(valid=72h,xtra=0/0) assist(utc=1,pos=0) "
                "eng=on s2=1 rx=22/0 tx=18/0 fix=0/4 ttff=0ms areq=1 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/3,snr=19000mdb) "
                "duty=(5000ms,acc=1) ring(r=1/4,drop=0)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=1, fix=0),
        }
    if profile == "degraded-offline":
        q = qtee_base.format(smc=0, shm=0, en=0, dis=0)
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=5, locked=1, ver=5) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=0, shm=0, en=0, dis=0),
            "gps_probe": (
                "state=ro_blocked_offline subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:33,v2.0) cdfw=0 slim=0 dms_op=5 ro(tx=0x1f,resp=0x1f,ind=0x1,off=0x1e) "
                "supp=16B(ss=1) lock=unk(0) opmode=unk(0) nmea=0x0 "
                "orbits=0/0(valid=0h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=unk s2=0 rx=6/0 tx=6/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0),
        }
    raise ValueError(f"Unknown fixture profile: {profile}")


def run_offline_suite(fixture: str) -> dict[str, Any]:
    if fixture != "all":
        fx = _make_fixture(fixture)
        return verify_capture(
            fx["probe_qtee"], fx["fp_f2_status"], fx["gps_probe"],
            fx["fp_probe"], fx["gnssd_diag"], expect_profile=fixture,
        )

    profiles = ("boot-safe", "qtee-ready", "gps-fix", "gps-indoor-lp", "degraded-offline")
    results: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0

    for prof in profiles:
        fx = _make_fixture(prof)
        res = verify_capture(
            fx["probe_qtee"], fx["fp_f2_status"], fx["gps_probe"],
            fx["fp_probe"], fx["gnssd_diag"], expect_profile=prof,
        )
        results[prof] = {
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
            "qtee_f2_transport_ready": res["summary"]["qtee_f2_transport_ready"],
            "gps_state": res["summary"]["gps_state"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False

    # Also test Wave-6 backward compatibility (gps_probe without duty/ring suffix)
    fx_w6 = _make_fixture("gps-fix")
    gps_w6 = fx_w6["gps_probe"].split(" duty=(")[0]
    res_w6 = verify_capture(fx_w6["probe_qtee"], fx_w6["fp_f2_status"], gps_w6, expect_profile="gps-fix")
    results["wave6-backcompat"] = {
        "verdict": res_w6["verdict"],
        "checks_passed": res_w6["checks_passed"],
        "checks_failed": res_w6["checks_failed"],
    }
    total_passed += res_w6["checks_passed"]
    total_failed += res_w6["checks_failed"]
    if res_w6["verdict"] != "PASS":
        all_ok = False

    # Negative tamper guards: every single redline breach MUST FAIL cleanly!
    tamper_cases: list[tuple[str, dict[str, str], str]] = []

    t1 = _make_fixture("gps-fix")
    t1["gps_probe"] = t1["gps_probe"].replace("lun5_touched=0", "lun5_touched=1")
    tamper_cases.append(("tamper_lun5_touched", t1, "gps-fix"))

    t2 = _make_fixture("qtee-ready")
    t2["probe_qtee"] = t2["probe_qtee"].replace("sep_apple_pay=0", "sep_apple_pay=1")
    t2["fp_f2_status"] = t2["fp_f2_status"].replace("sep_apple_pay=0", "sep_apple_pay=1")
    tamper_cases.append(("tamper_sep_apple_pay_spoof", t2, "qtee-ready"))

    t3 = _make_fixture("boot-safe")
    t3["fp_f2_status"] = t3["fp_f2_status"].replace(
        "store=/private/var/hakios/goodix/", "store=/data/vendor/goodix/"
    )
    tamper_cases.append(("tamper_android_goodix_store", t3, "boot-safe"))

    t4 = _make_fixture("qtee-ready")
    t4["probe_qtee"] = t4["probe_qtee"].replace("dma_max=0xffffffff", "dma_max=0x1ffffffff")
    t4["fp_f2_status"] = t4["fp_f2_status"].replace("dma_max=0xffffffff", "dma_max=0x1ffffffff")
    tamper_cases.append(("tamper_dma_above_4gib", t4, "qtee-ready"))

    t5 = _make_fixture("boot-safe")
    t5["probe_qtee"] = t5["probe_qtee"].replace("spi_clk(ref=0,en=0,dis=0)", "spi_clk(ref=1,en=3,dis=2)")
    t5["fp_f2_status"] = t5["fp_f2_status"].replace("spi_clk(ref=0,en=0,dis=0)", "spi_clk(ref=1,en=3,dis=2)")
    tamper_cases.append(("tamper_spi_clk_leak", t5, "boot-safe"))

    t6 = _make_fixture("gps-fix")
    t6["gps_probe"] = t6["gps_probe"].replace("ring(r=2/4,drop=0)", "ring(r=5/4,drop=0)")
    tamper_cases.append(("tamper_ring_reader_overflow", t6, "gps-fix"))

    t7 = _make_fixture("gps-fix")
    t7["gnssd_diag"] = t7["gnssd_diag"].replace("ekf_zupt_ok=1", "ekf_zupt_ok=0")
    tamper_cases.append(("tamper_ekf_zupt_failed", t7, "gps-fix"))

    neg_results: dict[str, str] = {}
    for name, fx, prof in tamper_cases:
        r = verify_capture(
            fx["probe_qtee"], fx["fp_f2_status"], fx["gps_probe"],
            fx["fp_probe"], fx["gnssd_diag"], expect_profile=prof,
        )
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
        "mode": "offline-fixture-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "profiles": results,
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


def _assert_readonly_cmd(cmd: str) -> None:
    low = cmd.lower()
    for bad in FORBIDDEN_CMD_TOKENS:
        if bad in low:
            raise RuntimeError(f"Refusing non-readonly command containing {bad!r}: {cmd}")


def _run_readonly_com7_cmd(hot_py: Path, port: str, cmd: str, timeout_s: int, optional: bool = False) -> str:
    """Execute a strictly read-only command via hot.py over COM7 (zero writes ever)."""
    _assert_readonly_cmd(cmd)
    proc = subprocess.run(
        [sys.executable, str(hot_py), "--port", port, "exec", cmd],
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    if proc.returncode != 0 and not proc.stdout.strip():
        if optional:
            return ""
        raise RuntimeError(f"COM7 read-only command failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def run_com7_live(port: str, hot_py_arg: str | None, expect_profile: str, timeout_s: int) -> dict[str, Any]:
    """Read-only live capture over COM7 for Coordinator's overnight post-flash harness."""
    hot_py = _find_hot_py(hot_py_arg)
    qtee_out = _run_readonly_com7_cmd(hot_py, port, READONLY_PROBE_QTEE_CMD, timeout_s)
    f2_out = _run_readonly_com7_cmd(hot_py, port, READONLY_FP_F2_STATUS_CMD, timeout_s)
    gps_out = _run_readonly_com7_cmd(hot_py, port, READONLY_GPS_PROBE_CMD, timeout_s)
    fp_out = _run_readonly_com7_cmd(hot_py, port, READONLY_FP_PROBE_CMD, timeout_s, optional=True)
    gnssd_out = _run_readonly_com7_cmd(hot_py, port, READONLY_GNSSD_DIAG_CMD, timeout_s, optional=True)
    # Only pass gnssd_out if Wave 7 --diag-ro marker is present (Wave 6 binary ignores unknown arg).
    if "GNSSD_RO_DIAG:" not in gnssd_out:
        gnssd_out = ""
    return verify_capture(
        qtee_out, f2_out, gps_out,
        fp_probe_text=fp_out or None,
        gnssd_diag_text=gnssd_out or None,
        expect_profile=expect_profile,
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Zero-write NX789J Bio (QTEE/Goodix F1+F2) & GNSS live acceptance verifier (Wave 6-7)."
    )
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--offline-fixture",
        choices=("all", "boot-safe", "qtee-ready", "gps-fix", "gps-indoor-lp", "degraded-offline"),
        help="Run deterministic offline fixture & negative tamper guard suite (host CI).",
    )
    src.add_argument(
        "--stdin",
        action="store_true",
        help="Read combined probe-qtee / fp-f2-status / hw.nx789j_gps_probe (+ optional fp/gnssd) from stdin.",
    )
    src.add_argument(
        "--files",
        action="store_true",
        help="Read individual captured text files (--probe-qtee-file, --fp-f2-file, --gps-probe-file).",
    )
    src.add_argument(
        "--com7",
        help="Serial port (e.g. COM7) for Coordinator's strictly read-only live verification.",
    )

    ap.add_argument("--probe-qtee-file", help="Captured `redwood_bio_ctl probe-qtee` output.")
    ap.add_argument("--fp-f2-file", help="Captured `redwood_bio_ctl fp-f2-status` output.")
    ap.add_argument("--gps-probe-file", help="Captured `sysctl -n hw.nx789j_gps_probe` output.")
    ap.add_argument("--fp-probe-file", help="Optional captured `sysctl -n hw.nx789j_fp_probe` output.")
    ap.add_argument("--gnssd-diag-file", help="Optional captured `redwood_gnssd --diag-ro` output.")
    ap.add_argument("--hot-py", help="Explicit path to hot.py (for --com7 mode).")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout in seconds for --com7 mode.")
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
        elif args.stdin:
            sec = extract_sections_from_stream(sys.stdin.read())
            qtee_txt = Path(args.probe_qtee_file).read_text(encoding="utf-8") if args.probe_qtee_file else sec["probe_qtee"]
            f2_txt = Path(args.fp_f2_file).read_text(encoding="utf-8") if args.fp_f2_file else sec["fp_f2_status"]
            gps_txt = Path(args.gps_probe_file).read_text(encoding="utf-8") if args.gps_probe_file else sec["gps_probe"]
            fp_txt = Path(args.fp_probe_file).read_text(encoding="utf-8") if args.fp_probe_file else sec["fp_probe"]
            gn_txt = Path(args.gnssd_diag_file).read_text(encoding="utf-8") if args.gnssd_diag_file else sec["gnssd_diag"]
            verdict = verify_capture(qtee_txt, f2_txt, gps_txt, fp_txt, gn_txt, expect_profile=args.expect_profile)
        elif args.files:
            qtee_txt = Path(args.probe_qtee_file).read_text(encoding="utf-8") if args.probe_qtee_file else None
            f2_txt = Path(args.fp_f2_file).read_text(encoding="utf-8") if args.fp_f2_file else None
            gps_txt = Path(args.gps_probe_file).read_text(encoding="utf-8") if args.gps_probe_file else None
            fp_txt = Path(args.fp_probe_file).read_text(encoding="utf-8") if args.fp_probe_file else None
            gn_txt = Path(args.gnssd_diag_file).read_text(encoding="utf-8") if args.gnssd_diag_file else None
            verdict = verify_capture(qtee_txt, f2_txt, gps_txt, fp_txt, gn_txt, expect_profile=args.expect_profile)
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
