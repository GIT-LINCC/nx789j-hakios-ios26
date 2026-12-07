#!/usr/bin/env python3
"""Zero-write automated acceptance verifier for NX789J Bio (Goodix F1/F2 + QTEE) & GNSS (Wave 6-8).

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
  - Single-sample (`nx789j.bio_gnss.verify.v1`) & multi-sample soak (`nx789j.bio_gnss.series.v1`)
  - QTEE RO SMCCC capability invariants (probed=1, smcinvoke=0x32000600, shm_bridge=0x02000c1e,
    apploader_uid=0x7a, dma_max<=0xffffffff <4GiB, sep_apple_pay=0, balanced spi_clk refcount)
  - Phase F2 & UFP lockout invariants (boot-default OFF, /private/var/hakios/goodix/ isolation,
    /data/vendor/goodix/ forbidden, 5-strike lockout consistency)
  - GNSS QMI_LOC invariants (lun5_touched=0, efs=ram_shadow_ro, valid state machine, per-PID
    4-slot ring health, TTFF & WGS-84 coordinate/SV bounds, adaptive duty cycle, EKF ZUPT &
    covariance floor self-check)
  - Multi-sample soak invariants: monotonic counters, zero error/drop drift, sustained LUN5=0 &
    SEP=0, indoor/outdoor adaptive duty transitions, zero spi_clk refcount leak
  - Zero-dependency offline HTML5 (`--report-html`, inline SVG, XSS-escaped) & Markdown (`--report-md`).

Modes:
  --offline-fixture <all|boot-safe|qtee-ready|gps-fix|gps-indoor-lp|degraded-offline|
                     series-all|series-boot-soak|series-outdoor-nav|series-indoor-outdoor|series-qtee-handoff>
  --stdin [--expect-profile PROFILE] [--json-out PATH] [--report-html PATH] [--report-md PATH]
  --files --probe-qtee-file ... --fp-f2-file ... --gps-probe-file ...
  --series-file PATH | --series-stdin [--expect-series PROFILE]
  --com7 COM7 [--com7-series N --interval-ms MS] [--hot-py PATH] [--timeout SEC]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

VERIFY_SCHEMA = "nx789j.bio_gnss.verify.v1"
SERIES_SCHEMA = "nx789j.bio_gnss.series.v1"
SERIAL_SCHEMA = "nx789j.bio_gnss.serial.v1"
DIFF_SCHEMA = "nx789j.bio_gnss.diff.v1"
TREND_SCHEMA = "nx789j.bio_gnss.trend.v1"
BUNDLE_SCHEMA = "nx789j.bio_gnss.bundle.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.bio_gnss.bundle_verify.v1"
COMPARABLE_SCHEMAS = (VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA)
VALID_BUNDLE_VERDICT_SCHEMAS = frozenset({
    VERIFY_SCHEMA,
    SERIES_SCHEMA,
    SERIAL_SCHEMA,
    DIFF_SCHEMA,
    TREND_SCHEMA,
})
BUNDLE_CORE_FILES = ("bio_gnss_verdict.json", "bio_gnss_report.html", "bio_gnss_report.md")
TREND_CSV_FILENAME = "bio_gnss_trend.csv"
TREND_CSV_COLUMNS = (
    "wave",
    "schema",
    "verdict",
    "trend_status",
    "checks_passed",
    "checks_failed",
    "lun5_safe",
    "sep_isolated",
    "android_goodix_isolated",
    "qtee_smcinvoke_avail",
    "qtee_shm_bridge_avail",
    "qtee_f2_ready",
    "gps_state",
    "gps_loc_found",
    "gps_fix_valid",
    "gps_ttff_ms",
    "gps_rx_bad",
    "gps_ring_drops",
)
GPS_STATE_RANK: dict[str, int] = {
    "missing": 0,
    "uninit": 0,
    "idle": 1,
    "waiting_loc": 1,
    "log_only": 1,
    "gnssd_running": 2,
    "loc_discovered": 2,
    "ro_probing": 2,
    "ro_blocked_offline": 2,
    "ro_ok_offline": 3,
    "ro_ok_online": 4,
    "streaming_no_fix": 5,
    "fix_acquired": 6,
}
RE_SHA256_LINE = re.compile(r"^([0-9a-f]{64})  ([^\r\n]+)$")
RE_HTML_INLINE_EVENT = re.compile(r"\bon[a-z]{2,20}\s*=", re.I)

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
    "v58w6-live-baseline",
    "v58w7-live-baseline",
    "v58w9-live-baseline",
    "v58w9-target-online",
    "v58w10-live-baseline",
    "v58w11-live-baseline",
    "v58w13-live-baseline",
    "v58w14-live-baseline",
    "qtee-smc64-probed",
    "qtee-client-env-ok",
)

VALID_SERIES_PROFILES = (
    "any",
    "series-boot-soak",
    "series-outdoor-nav",
    "series-indoor-outdoor",
    "series-qtee-handoff",
)

VALID_SERIAL_PROFILES = (
    "any",
    "serial-clean-boot",
    "serial-indoor-outdoor",
    "serial-v58w9-live",
    "serial-v58w10-live",
    "serial-v58w11-live",
    "serial-v58w13-live",
    "serial-v58w14-live",
)

EXPECTED_SMCINVOKE_ID = 0x32000600
EXPECTED_SHM_BRIDGE_ID = 0x02000C1E
EXPECTED_APPLOADER_UID = 0x7A
MAX_QTEE_DMA_PHYS = 0xFFFFFFFF
EXPECTED_IOS_GOODIX_STORE = "/private/var/hakios/goodix/"
EXPECTED_UFP_MAX_STRIKES = 5
EXPECTED_GPS_MAX_READERS = 4

# Strictly read-only commands used in --com7 mode (aligned with real scripts/host/hot.py protocol).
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
    "PATH=/redwood/bin:/var/jb/usr/bin:/usr/bin:/bin; "
    "if [ -x /redwood/bin/redwood_gnssd ] && grep -qa GNSSD_RO_DIAG /redwood/bin/redwood_gnssd 2>/dev/null; "
    "then /redwood/bin/redwood_gnssd --diag-ro; fi"
)

# Exact real scripts/host/hot.py readonly argv whitelist (zero shell needed for bio_ctl & sysctl!)
ALLOWED_HOT_SYSCTLS = ("hw.nx789j_gps_probe", "hw.nx789j_fp_probe")
READONLY_HOT_PROBE_QTEE_ARGV = ("run", "/redwood/bin/redwood_bio_ctl", "probe-qtee")
READONLY_HOT_FP_F2_STATUS_ARGV = ("run", "/redwood/bin/redwood_bio_ctl", "fp-f2-status")
READONLY_HOT_SELFCHECK_ARGV = ("run", "/redwood/bin/redwood_bio_ctl", "self-check-ro")
READONLY_HOT_GNSSD_DIAG_ARGV = ("run", "/var/jb/usr/bin/sh", "-c", READONLY_GNSSD_DIAG_CMD)
ALLOWED_HOT_RUN_ARGVS = (
    READONLY_HOT_PROBE_QTEE_ARGV,
    READONLY_HOT_FP_F2_STATUS_ARGV,
    READONLY_HOT_SELFCHECK_ARGV,
    READONLY_HOT_GNSSD_DIAG_ARGV,
)
RE_VALID_PORT = re.compile(r"^(?:COM[1-9]\d{0,2}|/dev/(?:tty|cu)\.[A-Za-z0-9._-]+|/dev/tty(?:USB|ACM|S)\d+)$", re.I)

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
    "0x1ee",
    "s7i",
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
    r"(?:\s+probe\(m=(?P<probe_m>\d+),rc=(?P<probe_rc>-?\d+)(?:,a1=(?P<probe_a1>-?\d+),a2=0x(?P<probe_a2>[0-9a-fA-F]+))?\))?"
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
    r"(?:\s+qtee_probe=\(m=(?P<qp_m>\d+),rc=(?P<qp_rc>-?\d+)(?:,a1=(?P<qp_a1>-?\d+),a2=0x(?P<qp_a2>[0-9a-fA-F]+))?\))?"
    r"(?:\s+qtee_hs=\(env=(?P<qhs_env>\d+),(?:ver=(?P<qhs_ver>\d+\.\d+\.\d+)|dir=(?P<qhs_dir>-?\d+/-?\d+),shmc=(?P<qhs_shmc>-?\d+)),rel=(?P<qhs_rel>\d+),shm=(?P<qhs_shm_used>\d+)/(?P<qhs_shm_del>\d+)\))?"
    r"(?:\s+qtee_svc=\(m=(?P<qsv_m>\d+),q7a=(?P<qsv_q7a>\d+)/(?P<qsv_q7a_rc>-?\d+),ac97=(?P<qsv_ac97>\d+)/(?P<qsv_ac97_rc>-?\d+),al3=(?P<qsv_al3>\d+)/(?P<qsv_al3_rc>-?\d+),u82=(?P<qsv_u82>\d+)/(?P<qsv_u82_rc>-?\d+),gf=(?P<qsv_gf_res>\d+):(?P<qsv_gf_arch>\d+)/(?P<qsv_gf_rc>-?\d+),rel=(?P<qsv_rel>\d+)/(?P<qsv_open>\d+),shm=(?P<qsv_shm_used>\d+)/(?P<qsv_shm_del>\d+)\))?"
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
    r"(?:\s+ro_diag\(supp=0x(?P<ro_supp>[0-9a-fA-F]+),s2=0x(?P<s2_supp>[0-9a-fA-F]+),"
    r"e3=(?P<ro_e3>\d+),i3=(?P<ro_i3>-?\d+),e4=(?P<ro_e4>\d+),i4=(?P<ro_i4>-?\d+)\))?"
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
    r"(?:\s+ekf_canyon_ok=(?P<canyon_ok>\d+)\s+ekf_tunnel_ok=(?P<tunnel_ok>\d+)"
    r"\s+canyon_scale=(?P<cyn_open>[0-9.]+)/(?P<cyn_sev>[0-9.]+)"
    r"\s+tunnel_max_step=(?P<tun_step>[0-9.]+)m)?"
)

RE_BIO_GNSS_RO_SELFCHECK = re.compile(
    r"BIO_GNSS_RO_SELFCHECK:\s+"
    r"mode=(?P<mode>\S+)\s+"
    r"lockscreen=(?P<lockscreen>on|off)\s+"
    r"sb_watcher=(?P<sb_watcher>\w+)\s+"
    r"idle_poll_hz=(?P<idle_poll_hz>\d+)\s+"
    r"os_obs=(?P<os_obs>\d+)\s+"
    r"face\(enrolled=(?P<face_en>\d+),poses=(?P<face_poses>\d+),locked=(?P<face_locked>\d+),"
    r"crc=(?P<face_crc>\d+),iso=(?P<face_iso>\d+)\)\s+"
    r"ufp\(dev=(?P<ufp_dev>\d+),locked=(?P<ufp_locked>\d+),f2_optin=(?P<f2_optin>\d+)\)\s+"
    r"cam_dev=(?P<cam_dev>\d+)\s+"
    r"gnss\(dev=(?P<gps_dev>\d+),gnssd=(?P<gnssd>\d+),loc_dylib=(?P<loc_dylib>\d+),"
    r"xtra=(?P<xtra>\d+),loc=(?P<gps_loc>\d+),s2=(?P<gps_s2>\d+),lun5=(?P<gps_lun5>\d+),"
    r"state=(?P<gps_state>\w+)\)\s+"
    r"sep_apple_pay=(?P<sep>\d+)\s+"
    r"pmic_wr=(?P<pmic_wr>\d+)"
)


def parse_qtee_caps(text: str) -> dict[str, Any] | None:
    m = RE_QTEE_CAPS.search(text)
    if not m:
        return None
    out: dict[str, Any] = {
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
    if m.group("probe_m") is not None:
        out["probe_method"] = int(m.group("probe_m"))
        out["probe_rc"] = int(m.group("probe_rc"))
        if m.group("probe_a1") is not None:
            out["probe_a1"] = int(m.group("probe_a1"))
            out["probe_a2"] = int(m.group("probe_a2"), 16)
    return out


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
    if m.group("qp_m") is not None:
        out["qtee_probe_method"] = int(m.group("qp_m"))
        out["qtee_probe_rc"] = int(m.group("qp_rc"))
        if m.group("qp_a1") is not None:
            out["qtee_probe_a1"] = int(m.group("qp_a1"))
            out["qtee_probe_a2"] = int(m.group("qp_a2"), 16)
    if m.group("qhs_env") is not None:
        out["qtee_hs_env"] = int(m.group("qhs_env"))
        if m.group("qhs_ver") is not None:
            out["qtee_hs_ver"] = m.group("qhs_ver")
        if m.group("qhs_dir") is not None:
            out["qtee_hs_dir"] = m.group("qhs_dir")
        if m.group("qhs_shmc") is not None:
            out["qtee_hs_shmc"] = int(m.group("qhs_shmc"))
        out["qtee_hs_rel"] = int(m.group("qhs_rel"))
        out["qtee_hs_shm_used"] = int(m.group("qhs_shm_used"))
        out["qtee_hs_shm_del"] = int(m.group("qhs_shm_del"))
    if m.group("qsv_m") is not None:
        out["qtee_svc_m"] = int(m.group("qsv_m"))
        out["qtee_svc_q7a"] = int(m.group("qsv_q7a"))
        out["qtee_svc_q7a_rc"] = int(m.group("qsv_q7a_rc"))
        out["qtee_svc_ac97"] = int(m.group("qsv_ac97"))
        out["qtee_svc_ac97_rc"] = int(m.group("qsv_ac97_rc"))
        out["qtee_svc_al3"] = int(m.group("qsv_al3"))
        out["qtee_svc_al3_rc"] = int(m.group("qsv_al3_rc"))
        out["qtee_svc_u82"] = int(m.group("qsv_u82"))
        out["qtee_svc_u82_rc"] = int(m.group("qsv_u82_rc"))
        out["qtee_svc_gf_res"] = int(m.group("qsv_gf_res"))
        out["qtee_svc_gf_arch"] = int(m.group("qsv_gf_arch"))
        out["qtee_svc_gf_rc"] = int(m.group("qsv_gf_rc"))
        out["qtee_svc_released"] = int(m.group("qsv_rel"))
        out["qtee_svc_opened"] = int(m.group("qsv_open"))
        out["qtee_svc_shm_used"] = int(m.group("qsv_shm_used"))
        out["qtee_svc_shm_del"] = int(m.group("qsv_shm_del"))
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
    if m.group("ro_supp") is not None:
        out["ro_supp_mask"] = int(m.group("ro_supp"), 16)
        out["stage2_supp_mask"] = int(m.group("s2_supp"), 16)
        out["ro_e3"] = int(m.group("ro_e3"))
        out["ro_i3"] = int(m.group("ro_i3"))
        out["ro_e4"] = int(m.group("ro_e4"))
        out["ro_i4"] = int(m.group("ro_i4"))
    return out


def parse_gnssd_diag(text: str) -> dict[str, Any] | None:
    m = RE_GNSSD_DIAG.search(text)
    if not m:
        return None
    out: dict[str, Any] = {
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
    if m.group("canyon_ok") is not None:
        out["ekf_canyon_ok"] = int(m.group("canyon_ok"))
        out["ekf_tunnel_ok"] = int(m.group("tunnel_ok"))
        out["canyon_scale_open"] = float(m.group("cyn_open"))
        out["canyon_scale_severe"] = float(m.group("cyn_sev"))
        out["tunnel_max_step_m"] = float(m.group("tun_step"))
    return out


def parse_ro_selfcheck(text: str) -> dict[str, Any] | None:
    m = RE_BIO_GNSS_RO_SELFCHECK.search(text or "")
    if not m:
        return None
    return {
        "mode": m.group("mode"),
        "lockscreen": m.group("lockscreen"),
        "sb_watcher": m.group("sb_watcher"),
        "idle_poll_hz": int(m.group("idle_poll_hz")),
        "os_obs": int(m.group("os_obs")),
        "face_enrolled": int(m.group("face_en")),
        "face_poses": int(m.group("face_poses")),
        "face_locked": int(m.group("face_locked")),
        "face_crc_ok": int(m.group("face_crc")),
        "face_iso": int(m.group("face_iso")),
        "ufp_dev": int(m.group("ufp_dev")),
        "ufp_locked": int(m.group("ufp_locked")),
        "f2_optin": int(m.group("f2_optin")),
        "cam_dev": int(m.group("cam_dev")),
        "gps_dev": int(m.group("gps_dev")),
        "gnssd": int(m.group("gnssd")),
        "loc_dylib": int(m.group("loc_dylib")),
        "xtra": int(m.group("xtra")),
        "gps_loc": int(m.group("gps_loc")),
        "gps_s2": int(m.group("gps_s2")),
        "gps_lun5": int(m.group("gps_lun5")),
        "gps_state": m.group("gps_state"),
        "sep_apple_pay": int(m.group("sep")),
        "pmic_wr": int(m.group("pmic_wr")),
    }


def extract_sections_from_stream(text: str) -> dict[str, str | None]:
    """Extract probe-qtee, fp-f2-status, gps-probe, fp-probe, gnssd-diag, selfcheck from combined stdin."""
    qtee_lines: list[str] = []
    f2_lines: list[str] = []
    gps_line: str | None = None
    fp_line: str | None = None
    gnssd_line: str | None = None
    selfcheck_line: str | None = None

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
        elif selfcheck_line is None and s.startswith("BIO_GNSS_RO_SELFCHECK:"):
            selfcheck_line = s

    return {
        "probe_qtee": qtee_lines[0] if qtee_lines else None,
        "fp_f2_status": "\n".join(f2_lines) if f2_lines else None,
        "gps_probe": gps_line,
        "fp_probe": fp_line,
        "gnssd_diag": gnssd_line,
        "selfcheck": selfcheck_line,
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
    selfcheck_text: str | None = None,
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
            if "qtee_hs_env" in fp:
                hs_leak_ok = (
                    (fp["qtee_hs_env"] == 0 or fp["qtee_hs_rel"] == 1)
                    and fp["qtee_hs_shm_del"] == 1
                )
                add_check(
                    "fp_probe_qtee_hs_zero_leak",
                    hs_leak_ok,
                    f"env={fp['qtee_hs_env']} ver={fp.get('qtee_hs_ver', 'n/a')} "
                    f"rel={fp['qtee_hs_rel']} shm={fp['qtee_hs_shm_used']}/{fp['qtee_hs_shm_del']}",
                )
            if "qtee_svc_opened" in fp:
                svc_leak_ok = (
                    fp["qtee_svc_released"] == fp["qtee_svc_opened"]
                    and fp["qtee_svc_shm_del"] == 1
                )
                add_check(
                    "fp_probe_qtee_svc_zero_leak",
                    svc_leak_ok,
                    f"m={fp['qtee_svc_m']} q7a={fp['qtee_svc_q7a']} ac97={fp['qtee_svc_ac97']} "
                    f"gf={fp['qtee_svc_gf_res']}:{fp['qtee_svc_gf_arch']} "
                    f"rel={fp['qtee_svc_released']}/{fp['qtee_svc_opened']} "
                    f"shm={fp['qtee_svc_shm_used']}/{fp['qtee_svc_shm_del']}",
                )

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
        elif expect_profile == "v58w6-live-baseline":
            # Exact #1081 live NX789J SM8750 v58-wave6 baseline: shm_bridge=1, smcinvoke=0 (legacy SIP probe), mpss=inactive, lun5=0
            add_check("profile_v58w6_live_hardware_facts",
                      gps["subsys"] in ("inactive", "bound")
                      and gps["lun5_touched"] == 0
                      and qtee is not None
                      and qtee["shm_bridge_avail"] == 1
                      and qtee["sep_apple_pay"] == 0,
                      f"subsys={gps['subsys']} shm={qtee['shm_bridge_avail'] if qtee else None} "
                      f"smc={qtee['smcinvoke_avail'] if qtee else None}")
        elif expect_profile == "v58w7-live-baseline":
            # Exact #1158 live NX789J SM8750 v58-wave7 baseline: QMI LOC v2.0 bound live (loc=1, cdfw=1, slim=1, rx=8/0, tx=5/0, lun5=0),
            # QTEE SMC64 0x72000600 null-buffer probe returned probe(m=1,rc=-1) while shm_bridge=1 & sep_apple_pay=0.
            add_check("profile_v58w7_live_hardware_facts",
                      gps["subsys"] == "bound"
                      and gps["loc_found"] == 1
                      and gps["cdfw"] == 1
                      and gps["slim"] == 1
                      and gps["lun5_touched"] == 0
                      and gps["rx_ok"] >= 5
                      and gps["rx_bad"] == 0
                      and qtee is not None
                      and qtee["shm_bridge_avail"] == 1
                      and qtee["sep_apple_pay"] == 0
                      and qtee.get("probe_method") == 1,
                      f"state={gps['state']} loc={gps['loc_found']} rx={gps['rx_ok']}/{gps['rx_bad']} "
                      f"shm={qtee['shm_bridge_avail'] if qtee else None} "
                      f"probe=({qtee.get('probe_method') if qtee else None},{qtee.get('probe_rc') if qtee else None})")
        elif expect_profile == "v58w9-live-baseline":
            # Verbatim #1247 live NX789J SM8750 v58-wave9 hardware telemetry:
            #   GPS FIRST live state=ro_ok_online (loc=1(0:127,v2.0), lock=mt(3), ro_diag supp=0x1f/s2=0x3f/e3=3/e4=0, lun5=0),
            #   QTEE shm_bridge(0x02000c1e)=1, sep_apple_pay=0, probe(m=3,rc=-12) before Wave 17 SMC64 64-bit ext_pa fix.
            add_check("profile_v58w9_live_hardware_facts",
                      gps["state"] == "ro_ok_online"
                      and gps["subsys"] == "bound"
                      and gps["loc_found"] == 1
                      and gps["cdfw"] == 1
                      and gps["slim"] == 1
                      and gps["lun5_touched"] == 0
                      and gps["ro_off"] == 0
                      and gps.get("ro_supp_mask") == 0x1F
                      and gps.get("stage2_supp_mask") == 0x3F
                      and qtee is not None
                      and qtee["shm_bridge_avail"] == 1
                      and qtee["sep_apple_pay"] == 0
                      and qtee.get("probe_method") == 3,
                      f"state={gps['state']} ro_supp=0x{gps.get('ro_supp_mask', 0):x} "
                      f"s2=0x{gps.get('stage2_supp_mask', 0):x} shm={qtee['shm_bridge_avail'] if qtee else None} "
                      f"probe=({qtee.get('probe_method') if qtee else None},{qtee.get('probe_rc') if qtee else None})")
        elif expect_profile in ("v58w10-live-baseline", "v58w11-live-baseline"):
            # Verbatim live NX789J SM8750 v58-wave10 (#1294) / v58-wave11 (#1302) hardware telemetry:
            #   FIRST live QTEE SMCInvoke lit up (smcinvoke=1, shm_bridge=1, probe(m=3,rc=-2147483647,a1=0,a2=0x0))
            #   + GPS state=ro_ok_online (loc=1(0:128/135,v2.0), lock=mt(3), ro_diag supp=0x1f/s2=0x3f/e3=3/e4=0, lun5=0).
            add_check("profile_v58w10_w11_live_qtee_and_gps_online",
                      gps["state"] == "ro_ok_online"
                      and gps["subsys"] == "bound"
                      and gps["loc_found"] == 1
                      and gps["cdfw"] == 1
                      and gps["slim"] == 1
                      and gps["lun5_touched"] == 0
                      and gps["ro_off"] == 0
                      and gps.get("ro_supp_mask") == 0x1F
                      and gps.get("stage2_supp_mask") == 0x3F
                      and qtee is not None
                      and qtee["smcinvoke_avail"] == 1
                      and qtee["shm_bridge_avail"] == 1
                      and qtee["sep_apple_pay"] == 0
                      and qtee.get("probe_method") in (3, 5)
                      and qtee.get("probe_rc") not in (None, -1, -4),
                      f"state={gps['state']} ro_supp=0x{gps.get('ro_supp_mask', 0):x} "
                      f"s2=0x{gps.get('stage2_supp_mask', 0):x} smc={qtee['smcinvoke_avail'] if qtee else None} "
                      f"shm={qtee['shm_bridge_avail'] if qtee else None} "
                      f"probe=({qtee.get('probe_method') if qtee else None},{qtee.get('probe_rc') if qtee else None})")
        elif expect_profile == "v58w13-live-baseline":
            # Verbatim live NX789J SM8750 v58-wave13 hardware telemetry (20261207-131342):
            #   QTEE lowdma probe(m=5,rc=-2147483647,a1=0,a2=0x0) (pre-Wave19 x5=a3 fix), smcinvoke=1, shm_bridge=1,
            #   GPS ro_ok_online loc=1(0:134,v2.0), lock=mt(3), ro_diag(supp=0x1f,s2=0x3f,e3=3,e4=0), lun5_touched=0.
            add_check("profile_v58w13_live_qtee_lowdma_and_gps_online",
                      gps["state"] == "ro_ok_online"
                      and gps["subsys"] == "bound"
                      and gps["loc_found"] == 1
                      and gps["cdfw"] == 1
                      and gps["slim"] == 1
                      and gps["lun5_touched"] == 0
                      and gps["ro_off"] == 0
                      and gps.get("ro_supp_mask") == 0x1F
                      and gps.get("stage2_supp_mask") == 0x3F
                      and qtee is not None
                      and qtee["smcinvoke_avail"] == 1
                      and qtee["shm_bridge_avail"] == 1
                      and qtee["sep_apple_pay"] == 0
                      and qtee.get("probe_method") == 5
                      and qtee.get("probe_rc") not in (None, -1, -4),
                      f"state={gps['state']} ro_supp=0x{gps.get('ro_supp_mask', 0):x} "
                      f"s2=0x{gps.get('stage2_supp_mask', 0):x} smc={qtee['smcinvoke_avail'] if qtee else None} "
                      f"shm={qtee['shm_bridge_avail'] if qtee else None} "
                      f"probe=({qtee.get('probe_method') if qtee else None},{qtee.get('probe_rc') if qtee else None})")
        elif expect_profile == "v58w14-live-baseline":
            # Verbatim live NX789J SM8750 v58-wave14 hardware milestone (20261207-142637, #1332):
            #   FIRST LIVE SM8750 QTEE v5.2.0 client_env handshake PASS:
            #   probe(m=8,rc=0,a1=2,a2=0x5200), qtee_hs=(env=2,ver=5.2.0,rel=1,shm=0/1),
            #   GPS ro_ok_online loc=1(0:120,v2.0), lun5_touched=0, sep_apple_pay=0, 37/0 PASS.
            fp_hs = parsed.get("fp_probe") or {}
            w14_ok = (
                gps["state"] == "ro_ok_online"
                and gps["subsys"] == "bound"
                and gps["loc_found"] == 1
                and gps["cdfw"] == 1
                and gps["slim"] == 1
                and gps["lun5_touched"] == 0
                and gps["ro_off"] == 0
                and gps.get("ro_supp_mask") == 0x1F
                and gps.get("stage2_supp_mask") == 0x3F
                and qtee is not None
                and qtee["smcinvoke_avail"] == 1
                and qtee["shm_bridge_avail"] == 1
                and qtee["sep_apple_pay"] == 0
                and qtee.get("probe_method") == 8
                and qtee.get("probe_rc") == 0
                and qtee.get("probe_a1") == 2
                and qtee.get("probe_a2") == 0x5200
                and fp_hs.get("qtee_hs_env") == 2
                and fp_hs.get("qtee_hs_ver") == "5.2.0"
                and fp_hs.get("qtee_hs_rel") == 1
                and fp_hs.get("qtee_hs_shm_used") == 0
                and fp_hs.get("qtee_hs_shm_del") == 1
            )
            add_check("profile_v58w14_live_qtee_v520_handshake_and_gps_online", w14_ok,
                      f"state={gps['state']} m={qtee.get('probe_method') if qtee else None} "
                      f"rc={qtee.get('probe_rc') if qtee else None} env={fp_hs.get('qtee_hs_env')} "
                      f"ver={fp_hs.get('qtee_hs_ver')} rel={fp_hs.get('qtee_hs_rel')} "
                      f"shm={fp_hs.get('qtee_hs_shm_used')}/{fp_hs.get('qtee_hs_shm_del')}")
        elif expect_profile == "v58w9-target-online":
            # Wave 16-19 target hardware profile: QTEE V2 SMC64 0x72000602 ALIVE (m=1..9, rc not -1/-4)
            # + live SM8750 QMI LOC v2.0 promoted cleanly from ro_ok_offline -> ro_ok_online with ro_diag telemetry.
            add_check("profile_v58w9_qtee_and_gps_online",
                      gps["state"] == "ro_ok_online"
                      and gps["subsys"] == "bound"
                      and gps["loc_found"] == 1
                      and gps["lun5_touched"] == 0
                      and gps["ro_off"] == 0
                      and "ro_supp_mask" in gps
                      and qtee is not None
                      and qtee["smcinvoke_avail"] == 1
                      and qtee["shm_bridge_avail"] == 1
                      and qtee["sep_apple_pay"] == 0
                      and qtee.get("probe_method") in (1, 2, 3, 4, 5, 6, 7, 8, 9)
                      and qtee.get("probe_rc") not in (None, -1, -4),
                      f"state={gps['state']} ro_supp=0x{gps.get('ro_supp_mask', 0):x} "
                      f"smc={qtee['smcinvoke_avail'] if qtee else None} "
                      f"m={qtee.get('probe_method') if qtee else None} "
                      f"rc={qtee.get('probe_rc') if qtee else None}")
        elif expect_profile == "qtee-smc64-probed":
            add_check("profile_qtee_smc64_empty_buf_alive",
                      qtee is not None
                      and qtee["smcinvoke_avail"] == 1
                      and qtee["shm_bridge_avail"] == 1
                      and qtee.get("probe_method") in (1, 2, 3, 4, 5, 6, 7, 8, 9)
                      and qtee.get("probe_rc") not in (None, -1, -4),
                      f"smc={qtee['smcinvoke_avail'] if qtee else None} "
                      f"m={qtee.get('probe_method') if qtee else None} "
                      f"rc={qtee.get('probe_rc') if qtee else None}")
        elif expect_profile == "qtee-client-env-ok":
            # Wave 19 target SM8750 QTEE read-only client_env + FeatureVersions(2033) + RELEASE handshake
            fp_hs = parsed.get("fp_probe") or {}
            ce_ok = (
                gps["state"] == "ro_ok_online"
                and gps["lun5_touched"] == 0
                and gps["ro_off"] == 0
                and qtee is not None
                and qtee["smcinvoke_avail"] == 1
                and qtee["shm_bridge_avail"] == 1
                and qtee["sep_apple_pay"] == 0
                and qtee.get("probe_method") in (8, 9)
                and qtee.get("probe_rc") == 0
                and int(qtee.get("probe_a1") or 0) > 0
                and int(qtee.get("probe_a2") or 0) > 0
                and int(fp_hs.get("qtee_hs_env") or 0) > 0
                and fp_hs.get("qtee_hs_rel") == 1
                and fp_hs.get("qtee_hs_shm_del") == 1
            )
            add_check("profile_qtee_client_env_handshake_ok", ce_ok,
                      f"m={qtee.get('probe_method') if qtee else None} rc={qtee.get('probe_rc') if qtee else None} "
                      f"env={qtee.get('probe_a1') if qtee else None} "
                      f"ver=0x{int(qtee.get('probe_a2') or 0):04x} "
                      f"rel={fp_hs.get('qtee_hs_rel')} shm_del={fp_hs.get('qtee_hs_shm_del')}")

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
            if "ekf_canyon_ok" in gd:
                cyn_tun_ok = (
                    gd["ekf_canyon_ok"] == 1
                    and gd["ekf_tunnel_ok"] == 1
                    and 0.3 <= gd["canyon_scale_open"] < 1.0 < gd["canyon_scale_severe"] <= 2.6
                    and 0.0 < gd["tunnel_max_step_m"] <= 6.8
                )
                add_check("gnssd_ekf_canyon_and_tunnel_selfcheck",
                          cyn_tun_ok,
                          f"canyon_ok={gd['ekf_canyon_ok']} tunnel_ok={gd['ekf_tunnel_ok']} "
                          f"scale={gd['canyon_scale_open']:.2f}/{gd['canyon_scale_severe']:.2f} "
                          f"max_step={gd['tunnel_max_step_m']:.2f}m")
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

    # ---- 6. Optional Wave 21 BIO_GNSS_RO_SELFCHECK validation (mode=off zero-poll + GNSS readiness) ----
    if selfcheck_text and selfcheck_text.strip():
        sc = parse_ro_selfcheck(selfcheck_text)
        add_check("bio_gnss_ro_selfcheck_parse", sc is not None,
                  "BIO_GNSS_RO_SELFCHECK parsed" if sc is not None else "malformed BIO_GNSS_RO_SELFCHECK line")
        if sc is not None:
            parsed["ro_selfcheck"] = sc
            zero_poll_ok = (
                sc["sb_watcher"] == "event_driven_zero_poll"
                and sc["idle_poll_hz"] == 0
                and ((sc["mode"] != "off" and sc["lockscreen"] == "on") or sc["os_obs"] == 0)
            )
            add_check("bio_mode_off_zero_poll_contract", zero_poll_ok,
                      f"mode={sc['mode']} ls={sc['lockscreen']} watcher={sc['sb_watcher']} "
                      f"poll_hz={sc['idle_poll_hz']} os_obs={sc['os_obs']}")
            sc_safe_ok = (
                sc["face_iso"] == 1
                and sc["gps_lun5"] == 0
                and sc["sep_apple_pay"] == 0
                and sc["pmic_wr"] == 0
                and sc["gps_dev"] == 1
                and sc["gnssd"] == 1
                and sc["loc_dylib"] == 1
            )
            add_check("bio_gnss_ro_selfcheck_safety_and_readiness", sc_safe_ok,
                      f"iso={sc['face_iso']} lun5={sc['gps_lun5']} sep={sc['sep_apple_pay']} "
                      f"pmic_wr={sc['pmic_wr']} gnss=({sc['gps_dev']},{sc['gnssd']},{sc['loc_dylib']},{sc['gps_state']})")
            summary["mode_off_zero_poll_ok"] = zero_poll_ok
            summary["gnss_corelocation_ready"] = bool(sc["gps_dev"] == 1 and sc["gnssd"] == 1 and sc["loc_dylib"] == 1)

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
    if profile == "v58w6-live-baseline":
        # Verbatim #1081 live NX789J v58-wave6 telemetry (shm_bridge=1 confirmed on SM8750, mpss inactive, lun5=0)
        q = qtee_base.format(smc=0, shm=1, en=0, dis=0)
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=0, shm=1, en=0, dis=0),
            "gps_probe": (
                "state=idle subsys=mpss(inactive) lun5_touched=0 efs=ram_shadow_ro "
                "loc=0(0:0,v0.0) cdfw=0 slim=0 dms_op=-1 ro(tx=0x0,resp=0x0,ind=0x0,off=0x0) "
                "supp=0B(ss=0) lock=unk(0) opmode=unk(0) nmea=0x0 "
                "orbits=0/0(valid=0h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=unk s2=0 rx=0/0 tx=0/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0)"
            ),
            "gnssd_diag": gnssd_base.format(loc=0, s2=0, fix=0)
            + " ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.60/2.15 tunnel_max_step=4.80m",
        }
    if profile == "v58w7-live-baseline":
        # Verbatim #1158 live NX789J SM8750 v58-wave7 telemetry:
        #   GPS QMI LOC v2.0 bound live (0:135,v2.0, cdfw=1, slim=1, ro tx=0x1f/resp=0x17/ind=0x7, supp=22B, rx=8/0, tx=5/0, lun5=0)
        #   QTEE SMC64 0x72000600 null-buffer returned probe(m=1,rc=-1), shm_bridge(0x02000c1e)=1, sep_apple_pay=0
        q = qtee_base.format(smc=0, shm=1, en=0, dis=0) + " probe(m=1,rc=-1)"
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=0, shm=1, en=0, dis=0) + " qtee_probe=(m=1,rc=-1)",
            "gps_probe": (
                "state=ro_ok_offline subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:135,v2.0) cdfw=1 slim=1 dms_op=-1 ro(tx=0x1f,resp=0x17,ind=0x7,off=0x0) "
                "supp=22B(ss=1) lock=none(1) opmode=standalone(4) nmea=0x0 "
                "orbits=0/0(valid=0h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=off s2=0 rx=8/0 tx=5/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0)
            + " ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.60/2.15 tunnel_max_step=4.80m",
        }
    if profile == "v58w9-live-baseline":
        # Verbatim #1247 live NX789J SM8750 v58-wave9 hardware telemetry:
        #   GPS FIRST live state=ro_ok_online, loc=1(0:127,v2.0), lock=mt(3), ro_diag(supp=0x1f,s2=0x3f,e3=3,i3=-1,e4=0,i4=-1)
        #   QTEE shm_bridge(0x02000c1e)=1, sep_apple_pay=0, probe(m=3,rc=-12,a1=0,a2=0x0) (pre-SMC64-64bit-ext_pa fix)
        q = qtee_base.format(smc=0, shm=1, en=0, dis=0) + " probe(m=3,rc=-12,a1=0,a2=0x0)"
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=0, shm=1, en=0, dis=0)
            + " qtee_probe=(m=3,rc=-12,a1=0,a2=0x0)",
            "gps_probe": (
                "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:127,v2.0) cdfw=1 slim=1 dms_op=-1 ro(tx=0x1f,resp=0x17,ind=0x7,off=0x0) "
                "supp=22B(ss=1) lock=mt(3) opmode=standalone(4) nmea=0x0 "
                "orbits=0/0(valid=0h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=off s2=0 rx=8/0 tx=5/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0) "
                "ro_diag(supp=0x1f,s2=0x3f,e3=3,i3=-1,e4=0,i4=-1)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0)
            + " ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.60/2.15 tunnel_max_step=4.80m",
        }
    if profile == "v58w9-target-online":
        # Wave 16 target hardware fixture: SM8750 QTEE V2 SMC64 0x72000602 + x5 ext_pa ALIVE
        # + live SM8750 QMI LOC v2.0 promoted cleanly to ro_ok_online with ro_diag telemetry.
        q = qtee_base.format(smc=1, shm=1, en=0, dis=0) + " probe(m=3,rc=0,a1=-22,a2=0x0)"
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=1, shm=1, en=0, dis=0)
            + " qtee_probe=(m=3,rc=0,a1=-22,a2=0x0)",
            "gps_probe": (
                "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:135,v2.0) cdfw=1 slim=1 dms_op=-1 ro(tx=0x1f,resp=0x17,ind=0x7,off=0x0) "
                "supp=22B(ss=1) lock=none(1) opmode=standalone(4) nmea=0x0 "
                "orbits=0/0(valid=0h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=off s2=0 rx=8/0 tx=5/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0) "
                "ro_diag(supp=0x17,s2=0x3f,e3=94,i3=-1,e4=0,i4=3)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0)
            + " ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.60/2.15 tunnel_max_step=4.80m",
        }
    if profile == "v58w10-live-baseline":
        # Verbatim #1294 live NX789J SM8750 v58-wave10 hardware telemetry (20261207-105325):
        #   HISTORIC FIRST SM8750 QTEE SMCInvoke ALIVE: smcinvoke(0x32000600)=1, shm_bridge(0x02000c1e)=1,
        #   probe(m=3,rc=-2147483647,a1=0,a2=0x0) + GPS ro_ok_online loc=1(0:128,v2.0) + 36/0 PASS.
        q = qtee_base.format(smc=1, shm=1, en=0, dis=0) + " probe(m=3,rc=-2147483647,a1=0,a2=0x0)"
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=1, shm=1, en=0, dis=0).replace("dbv=0x3ff", "dbv=0x0")
            + " qtee_probe=(m=3,rc=-2147483647,a1=0,a2=0x0)",
            "gps_probe": (
                "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:128,v2.0) cdfw=1 slim=1 dms_op=-1 ro(tx=0x1f,resp=0x17,ind=0x7,off=0x0) "
                "supp=22B(ss=1) lock=mt(3) opmode=standalone(4) nmea=0x0 "
                "orbits=0/0(valid=0h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=unk s2=0 rx=8/0 tx=5/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0) "
                "ro_diag(supp=0x1f,s2=0x3f,e3=3,i3=-1,e4=0,i4=-1)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0)
            + " ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.55/2.50 tunnel_max_step=6.14m",
        }
    if profile == "v58w11-live-baseline":
        # Verbatim #1302 live NX789J SM8750 v58-wave11 hardware telemetry (20261207-110945):
        #   Sustained QTEE smcinvoke=1, shm_bridge=1, probe(m=3,rc=-2147483647,a1=0,a2=0x0),
        #   GPS ro_ok_online loc=1(0:135,v2.0), lun5_touched=0, sep_apple_pay=0, 36/0 PASS.
        q = qtee_base.format(smc=1, shm=1, en=0, dis=0) + " probe(m=3,rc=-2147483647,a1=0,a2=0x0)"
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=1, shm=1, en=0, dis=0).replace("dbv=0x3ff", "dbv=0x0")
            + " qtee_probe=(m=3,rc=-2147483647,a1=0,a2=0x0)",
            "gps_probe": (
                "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:135,v2.0) cdfw=1 slim=1 dms_op=-1 ro(tx=0x1f,resp=0x17,ind=0x7,off=0x0) "
                "supp=22B(ss=1) lock=mt(3) opmode=standalone(4) nmea=0x0 "
                "orbits=0/0(valid=0h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=unk s2=0 rx=8/0 tx=5/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0) "
                "ro_diag(supp=0x1f,s2=0x3f,e3=3,i3=-1,e4=0,i4=-1)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0)
            + " ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.55/2.50 tunnel_max_step=6.14m",
        }
    if profile == "v58w13-live-baseline":
        # Verbatim live NX789J SM8750 v58-wave13 hardware telemetry (20261207-131342):
        #   QTEE lowdma probe(m=5,rc=-2147483647,a1=0,a2=0x0) (pre-Wave19 x5=a3 fix), smcinvoke=1, shm_bridge=1,
        #   GPS ro_ok_online loc=1(0:134,v2.0), lun5_touched=0, sep_apple_pay=0, 36/0 PASS.
        q = qtee_base.format(smc=1, shm=1, en=0, dis=0) + " probe(m=5,rc=-2147483647,a1=0,a2=0x0)"
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=1, shm=1, en=0, dis=0).replace("dbv=0x3ff", "dbv=0x0")
            + " qtee_probe=(m=5,rc=-2147483647,a1=0,a2=0x0)",
            "gps_probe": (
                "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:134,v2.0) cdfw=1 slim=1 dms_op=-1 ro(tx=0x1f,resp=0x17,ind=0x7,off=0x0) "
                "supp=22B(ss=1) lock=mt(3) opmode=standalone(4) nmea=0x0 "
                "orbits=0/0(valid=0h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=unk s2=0 rx=8/0 tx=5/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0) "
                "ro_diag(supp=0x1f,s2=0x3f,e3=3,i3=-1,e4=0,i4=-1)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0)
            + " ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.55/2.50 tunnel_max_step=6.14m",
        }
    if profile == "v58w14-live-baseline":
        # Verbatim live NX789J SM8750 v58-wave14 hardware milestone (20261207-142637, #1332):
        #   FIRST live QTEE v5.2.0 client_env direct lowdma handshake: probe(m=8,rc=0,a1=2,a2=0x5200),
        #   qtee_hs=(env=2,ver=5.2.0,rel=1,shm=0/1), GPS ro_ok_online loc=1(0:120,v2.0), lun5=0, sep=0.
        q = qtee_base.format(smc=1, shm=1, en=0, dis=0) + " probe(m=8,rc=0,a1=2,a2=0x5200)"
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=1, shm=1, en=0, dis=0).replace("dbv=0x3ff", "dbv=0x0")
            + " qtee_probe=(m=8,rc=0,a1=2,a2=0x5200) qtee_hs=(env=2,ver=5.2.0,rel=1,shm=0/1)",
            "gps_probe": (
                "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:120,v2.0) cdfw=1 slim=1 dms_op=-1 ro(tx=0x1f,resp=0x17,ind=0x7,off=0x0) "
                "supp=22B(ss=1) lock=mt(3) opmode=standalone(4) nmea=0x0 "
                "orbits=0/0(valid=0h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=unk s2=0 rx=8/0 tx=5/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0) "
                "ro_diag(supp=0x1f,s2=0x3f,e3=3,i3=-1,e4=0,i4=-1)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0)
            + " ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.55/2.50 tunnel_max_step=6.14m",
        }
    if profile == "qtee-client-env-ok":
        # Wave 19 target SM8750 QTEE read-only client_env + FeatureVersions(2033) 5.2.0 + RELEASE handshake
        q = qtee_base.format(smc=1, shm=1, en=0, dis=0) + " probe(m=8,rc=0,a1=2,a2=0x5200)"
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=1, shm=1, en=0, dis=0).replace("dbv=0x3ff", "dbv=0x0")
            + " qtee_probe=(m=8,rc=0,a1=2,a2=0x5200) qtee_hs=(env=2,ver=5.2.0,rel=1,shm=0/1)",
            "gps_probe": (
                "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:134,v2.0) cdfw=1 slim=1 dms_op=-1 ro(tx=0x1f,resp=0x17,ind=0x7,off=0x0) "
                "supp=22B(ss=1) lock=mt(3) opmode=standalone(4) nmea=0x0 "
                "orbits=0/0(valid=0h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=unk s2=0 rx=8/0 tx=5/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0) "
                "ro_diag(supp=0x1f,s2=0x3f,e3=3,i3=-1,e4=0,i4=-1)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0)
            + " ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.55/2.50 tunnel_max_step=6.14m",
        }
    if profile == "qtee-smc64-probed":
        # Wave 12 SM8750 empty-buffer SMC64 0x72000600 probe (raw_rc=-2 EINVAL_ARG -> handler ALIVE)
        q = qtee_base.format(smc=1, shm=1, en=0, dis=0) + " probe(m=1,rc=-2)"
        return {
            "probe_qtee": q,
            "fp_f2_status": f2_base.format(optin="off", strikes=0, locked=0, ver=0) + q,
            "fp_probe": fp_probe_base.format(pwr="off", smc=1, shm=1, en=0, dis=0) + " qtee_probe=(m=1,rc=-2)",
            "gps_probe": (
                "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:33,v2.0) cdfw=1 slim=1 dms_op=0 ro(tx=0x1f,resp=0x1f,ind=0x1f,off=0x0) "
                "supp=16B(ss=1) lock=none(1) opmode=standalone(4) nmea=0x1f "
                "orbits=262144/1024(valid=72h,xtra=0/0) assist(utc=1,pos=0) "
                "eng=off s2=0 rx=12/0 tx=12/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=1/4,drop=0)"
            ),
            "gnssd_diag": gnssd_base.format(loc=1, s2=0, fix=0)
            + " ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.60/2.15 tunnel_max_step=4.80m",
        }
    raise ValueError(f"Unknown fixture profile: {profile}")


def run_offline_suite(fixture: str) -> dict[str, Any]:
    if fixture != "all":
        fx = _make_fixture(fixture)
        return verify_capture(
            fx["probe_qtee"], fx["fp_f2_status"], fx["gps_probe"],
            fx["fp_probe"], fx["gnssd_diag"], expect_profile=fixture,
        )

    profiles = (
        "boot-safe",
        "qtee-ready",
        "gps-fix",
        "gps-indoor-lp",
        "degraded-offline",
        "v58w6-live-baseline",
        "v58w7-live-baseline",
        "v58w9-live-baseline",
        "v58w9-target-online",
        "v58w10-live-baseline",
        "v58w11-live-baseline",
        "v58w13-live-baseline",
        "v58w14-live-baseline",
        "qtee-smc64-probed",
        "qtee-client-env-ok",
    )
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

    t8 = _make_fixture("qtee-client-env-ok")
    t8["fp_probe"] = t8["fp_probe"].replace("rel=1,shm=0/1", "rel=0,shm=1/0")
    tamper_cases.append(("tamper_qtee_hs_obj_leak", t8, "qtee-client-env-ok"))

    t9 = _make_fixture("v58w14-live-baseline")
    t9["fp_probe"] = t9["fp_probe"] + " qtee_svc=(m=8,q7a=1/0,ac97=1/0,al3=1/0,u82=0/-96,gf=0:0/10,rel=2/3,shm=0/1)"
    tamper_cases.append(("tamper_qtee_svc_handle_leak", t9, "v58w14-live-baseline"))

    t10 = _make_fixture("boot-safe")
    t10["selfcheck"] = (
        "BIO_GNSS_RO_SELFCHECK: mode=off lockscreen=off sb_watcher=event_driven_zero_poll "
        "idle_poll_hz=1 os_obs=3 face(enrolled=0,poses=0,locked=0,crc=0,iso=1) "
        "ufp(dev=1,locked=0,f2_optin=0) cam_dev=1 "
        "gnss(dev=1,gnssd=1,loc_dylib=1,xtra=0,loc=1,s2=0,lun5=0,state=ro_ok_online) "
        "sep_apple_pay=0 pmic_wr=0"
    )
    tamper_cases.append(("tamper_bio_mode_off_polling", t10, "boot-safe"))

    neg_results: dict[str, str] = {}
    for name, fx, prof in tamper_cases:
        r = verify_capture(
            fx["probe_qtee"], fx["fp_f2_status"], fx["gps_probe"],
            fx["fp_probe"], fx["gnssd_diag"], expect_profile=prof,
            selfcheck_text=fx.get("selfcheck"),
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
        repo_root / "scripts" / "host" / "hot.py",
        repo_root / "scripts" / "hot.py",
        repo_root / "tools" / "hot.py",
        Path("hot.py"),
    ):
        if cand.is_file():
            return cand
    raise FileNotFoundError("hot.py not found; pass --hot-py PATH or use --stdin")


def _validate_serial_port(port: str) -> str:
    s = (port or "").strip()
    if not s or not RE_VALID_PORT.match(s):
        raise ValueError(f"Refusing invalid serial port {port!r}")
    return s


def _assert_readonly_cmd(cmd: str) -> None:
    low = cmd.lower()
    for bad in FORBIDDEN_CMD_TOKENS:
        if bad in low:
            raise RuntimeError(f"Refusing non-readonly command containing {bad!r}: {cmd}")


def _assert_readonly_hot_argv(hot_argv: tuple[str, ...] | list[str]) -> None:
    """Strict exact-whitelist guard for real scripts/host/hot.py argv invocations (zero writes ever)."""
    tup = tuple(hot_argv)
    if not tup:
        raise RuntimeError("Refusing empty hot.py argv")
    sub = tup[0]
    if sub == "sysctl":
        if len(tup) != 2 or "=" in tup[1] or tup[1] not in ALLOWED_HOT_SYSCTLS:
            raise RuntimeError(f"Refusing non-readonly hot.py sysctl argv: {tup!r}")
        return
    if sub == "run":
        if tup not in ALLOWED_HOT_RUN_ARGVS:
            raise RuntimeError(f"Refusing non-whitelisted hot.py run argv: {tup!r}")
        for tok in tup[1:]:
            _assert_readonly_cmd(tok)
        return
    raise RuntimeError(f"Refusing non-readonly hot.py subcommand {sub!r}: {tup!r}")


def _clean_hot_output(raw_bytes: bytes, mode: str) -> str:
    """Decode raw hot.py bytes safely (strips NUL padding from sysctl, ANSI ESC, status=0:, [exit=0])."""
    text = raw_bytes.replace(b"\x00", b"").decode("utf-8", errors="replace")
    text = RE_ANSI_ESC.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    if mode == "sysctl":
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        cleaned: list[str] = []
        for ln in lines:
            m = re.match(r"^status=(\d+):\s*(.*)$", ln)
            if m:
                if int(m.group(1)) != 0:
                    return ""
                if m.group(2).strip():
                    cleaned.append(m.group(2).strip())
            else:
                cleaned.append(ln)
        return "\n".join(cleaned)
    if mode == "run":
        lines = text.splitlines()
        while lines and not lines[-1].strip():
            lines.pop()
        if lines and re.match(r"^\[exit=-?\d+\]$", lines[-1].strip()):
            lines.pop()
        return "\n".join(lines).strip()
    return text.strip()


def _is_transient_com7_err(stderr_text: str, timed_out: bool) -> bool:
    if timed_out:
        return True
    low = (stderr_text or "").lower()
    return any(
        tok in low
        for tok in (
            "busy",
            "access is denied",
            "permissionerror",
            "could not open port",
            "timed out",
            "timeout",
            "crc mismatch",
            "resource temporarily unavailable",
            "temporarily unavailable",
        )
    )


def _run_readonly_hot_argv(
    hot_py: Path,
    port: str,
    hot_argv: tuple[str, ...] | list[str],
    timeout_s: int,
    optional: bool = False,
    retries: int = 0,
    retry_delay_ms: int = 250,
    stats_out: dict[str, int] | None = None,
) -> str:
    """Execute a strictly whitelisted read-only real scripts/host/hot.py invocation over COM7."""
    valid_port = _validate_serial_port(port)
    _assert_readonly_hot_argv(hot_argv)
    if not (0 <= retries <= 5):
        raise ValueError(f"--com7-retries must be in [0, 5], got {retries}")
    if not (0 <= retry_delay_ms <= 10000):
        raise ValueError(f"--com7-retry-delay-ms must be in [0, 10000], got {retry_delay_ms}")

    last_err = ""
    last_rc = 1
    for attempt in range(retries + 1):
        timed_out = False
        try:
            proc = subprocess.run(
                [sys.executable, str(hot_py), "--port", valid_port, *hot_argv],
                capture_output=True,
                timeout=timeout_s,
            )
            out = _clean_hot_output(proc.stdout or b"", mode=hot_argv[0])
            last_rc = proc.returncode
            last_err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
            if proc.returncode == 0 or out:
                return out
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            last_rc = -1
            last_err = f"timeout after {timeout_s}s ({exc})"

        if attempt < retries and _is_transient_com7_err(last_err, timed_out):
            if stats_out is not None:
                stats_out["retries_used"] = stats_out.get("retries_used", 0) + 1
            if retry_delay_ms > 0:
                time.sleep((retry_delay_ms * (attempt + 1)) / 1000.0)
            continue
        break

    if optional:
        return ""
    raise RuntimeError(f"COM7 read-only hot.py {hot_argv[0]} failed (rc={last_rc}): {last_err}")


def _run_readonly_com7_cmd(hot_py: Path, port: str, cmd: str, timeout_s: int, optional: bool = False) -> str:
    """Backcompat wrapper mapping known readonly commands onto real scripts/host/hot.py argv."""
    _assert_readonly_cmd(cmd)
    if cmd == READONLY_GPS_PROBE_CMD:
        return _run_readonly_hot_argv(hot_py, port, ("sysctl", "hw.nx789j_gps_probe"), timeout_s, optional=optional)
    if cmd == READONLY_FP_PROBE_CMD:
        return _run_readonly_hot_argv(hot_py, port, ("sysctl", "hw.nx789j_fp_probe"), timeout_s, optional=optional)
    if cmd == READONLY_PROBE_QTEE_CMD:
        return _run_readonly_hot_argv(hot_py, port, READONLY_HOT_PROBE_QTEE_ARGV, timeout_s, optional=optional)
    if cmd == READONLY_FP_F2_STATUS_CMD:
        return _run_readonly_hot_argv(hot_py, port, READONLY_HOT_FP_F2_STATUS_ARGV, timeout_s, optional=optional)
    if cmd == READONLY_GNSSD_DIAG_CMD:
        return _run_readonly_hot_argv(hot_py, port, READONLY_HOT_GNSSD_DIAG_ARGV, timeout_s, optional=optional)
    raise RuntimeError(f"Refusing non-whitelisted COM7 command: {cmd}")


def _capture_com7_once(
    hot_py: Path,
    port: str,
    timeout_s: int,
    retries: int = 0,
    retry_delay_ms: int = 250,
    stats_out: dict[str, int] | None = None,
) -> dict[str, str | None]:
    """Capture one strictly read-only snapshot over COM7 using real scripts/host/hot.py protocol."""
    qtee_out = _run_readonly_hot_argv(
        hot_py, port, READONLY_HOT_PROBE_QTEE_ARGV, timeout_s,
        retries=retries, retry_delay_ms=retry_delay_ms, stats_out=stats_out,
    )
    f2_out = _run_readonly_hot_argv(
        hot_py, port, READONLY_HOT_FP_F2_STATUS_ARGV, timeout_s,
        retries=retries, retry_delay_ms=retry_delay_ms, stats_out=stats_out,
    )
    gps_out = _run_readonly_hot_argv(
        hot_py, port, ("sysctl", "hw.nx789j_gps_probe"), timeout_s,
        retries=retries, retry_delay_ms=retry_delay_ms, stats_out=stats_out,
    )
    fp_out = _run_readonly_hot_argv(
        hot_py, port, ("sysctl", "hw.nx789j_fp_probe"), timeout_s, optional=True,
        retries=retries, retry_delay_ms=retry_delay_ms, stats_out=stats_out,
    )
    gnssd_out = _run_readonly_hot_argv(
        hot_py, port, READONLY_HOT_GNSSD_DIAG_ARGV, timeout_s, optional=True,
        retries=retries, retry_delay_ms=retry_delay_ms, stats_out=stats_out,
    )
    if "GNSSD_RO_DIAG:" not in gnssd_out:
        gnssd_out = ""
    return {
        "probe_qtee": qtee_out,
        "fp_f2_status": f2_out,
        "gps_probe": gps_out,
        "fp_probe": fp_out or None,
        "gnssd_diag": gnssd_out or None,
    }


def run_com7_live(
    port: str,
    hot_py_arg: str | None,
    expect_profile: str,
    timeout_s: int,
    retries: int = 0,
    retry_delay_ms: int = 250,
) -> dict[str, Any]:
    """Read-only live capture over COM7 for Coordinator's overnight post-flash harness."""
    hot_py = _find_hot_py(hot_py_arg)
    stats: dict[str, int] = {"retries_used": 0}
    snap = _capture_com7_once(
        hot_py, port, timeout_s, retries=retries, retry_delay_ms=retry_delay_ms, stats_out=stats
    )
    res = verify_capture(
        snap["probe_qtee"], snap["fp_f2_status"], snap["gps_probe"],
        fp_probe_text=snap["fp_probe"],
        gnssd_diag_text=snap["gnssd_diag"],
        expect_profile=expect_profile,
    )
    res["com7_retries_used"] = stats["retries_used"]
    return res


def run_com7_series(
    port: str,
    count: int,
    interval_ms: int,
    hot_py_arg: str | None,
    expect_series: str,
    timeout_s: int,
    retries: int = 0,
    retry_delay_ms: int = 250,
) -> dict[str, Any]:
    """Read-only multi-sample soak capture over COM7 (strict zero-write)."""
    if not (2 <= count <= 120):
        raise ValueError(f"--com7-series N must be in [2, 120], got {count}")
    if not (100 <= interval_ms <= 60000):
        raise ValueError(f"--interval-ms must be in [100, 60000], got {interval_ms}")
    hot_py = _find_hot_py(hot_py_arg)
    stats: dict[str, int] = {"retries_used": 0}
    samples: list[dict[str, str | None]] = []
    for idx in range(count):
        if idx > 0:
            time.sleep(interval_ms / 1000.0)
        samples.append(
            _capture_com7_once(
                hot_py, port, timeout_s, retries=retries, retry_delay_ms=retry_delay_ms, stats_out=stats
            )
        )
    res = verify_series(samples, expect_series=expect_series, interval_ms=interval_ms)
    res["com7_retries_used"] = stats["retries_used"]
    return res


# ============================================================================
# Wave 8: Multi-Sample Readonly Soak Verification (`nx789j.bio_gnss.series.v1`)
# ============================================================================

RE_SAMPLE_SEP = re.compile(r"^\s*(?:---\s*SAMPLE(?:\s+\S+)?\s*---|===\s*SAMPLE(?:\s+\S+)?\s*===)\s*$", re.M)


def _normalize_sample_item(item: Any) -> dict[str, str | None]:
    if isinstance(item, str):
        return extract_sections_from_stream(item)
    if isinstance(item, dict):
        if "raw" in item and isinstance(item["raw"], str):
            return extract_sections_from_stream(item["raw"])
        return {
            "probe_qtee": item.get("probe_qtee"),
            "fp_f2_status": item.get("fp_f2_status"),
            "gps_probe": item.get("gps_probe"),
            "fp_probe": item.get("fp_probe"),
            "gnssd_diag": item.get("gnssd_diag"),
        }
    raise ValueError(f"Unsupported sample entry type: {type(item).__name__}")


def parse_series_stream(text: str) -> list[dict[str, str | None]]:
    """Parse JSON array, NDJSON, or `--- SAMPLE ---` delimited multi-sample capture stream."""
    stripped = text.strip()
    if not stripped:
        return []

    # 1. JSON array or object containing {"samples": [...]}
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, list):
                return [_normalize_sample_item(x) for x in obj]
            if isinstance(obj, dict) and isinstance(obj.get("samples"), list):
                return [_normalize_sample_item(x) for x in obj["samples"]]
        except json.JSONDecodeError:
            pass

        # 2. NDJSON (one JSON object per non-empty line)
        nd_lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
        if nd_lines and all(ln.startswith("{") and ln.endswith("}") for ln in nd_lines):
            return [_normalize_sample_item(json.loads(ln)) for ln in nd_lines]

    # 3. `--- SAMPLE ---` / `=== SAMPLE ===` delimited text blocks
    blocks = [b.strip() for b in RE_SAMPLE_SEP.split(stripped) if b.strip()]
    if len(blocks) >= 2:
        return [extract_sections_from_stream(b) for b in blocks]

    # Fallback: single block (will cleanly fail sample_count >= 2 check)
    return [extract_sections_from_stream(stripped)]


def verify_series(
    samples: list[dict[str, str | None]],
    expect_series: str = "any",
    interval_ms: int | None = None,
) -> dict[str, Any]:
    """Validate a multi-sample readonly Bio+GNSS soak capture (`nx789j.bio_gnss.series.v1`)."""
    checks: list[dict[str, Any]] = []
    timeline: list[dict[str, Any]] = []
    duty_transitions: list[dict[str, Any]] = []

    def add_check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    add_check("series_min_samples", len(samples) >= 2, f"sample_count={len(samples)} (need >=2)")
    if len(samples) < 2:
        return {
            "schema": SERIES_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "profile": expect_series,
            "sample_count": len(samples),
            "interval_ms": interval_ms,
            "checks_passed": sum(1 for c in checks if c["ok"]),
            "checks_failed": sum(1 for c in checks if not c["ok"]),
            "summary": {
                "lun5_safe": False,
                "sep_isolated": False,
                "android_goodix_isolated": False,
                "qtee_f2_transport_ready": False,
                "zero_spi_clk_leak": False,
                "duty_transitions": 0,
                "fix_delta": 0,
            },
            "duty_transitions": [],
            "timeline": [],
            "checks": checks,
        }

    per_sample_profile = "boot-safe" if expect_series == "series-boot-soak" else "any"
    per_sample_results: list[dict[str, Any]] = []
    all_samples_pass = True
    failed_indices: list[int] = []

    for idx, s in enumerate(samples):
        r = verify_capture(
            s.get("probe_qtee"),
            s.get("fp_f2_status"),
            s.get("gps_probe"),
            fp_probe_text=s.get("fp_probe"),
            gnssd_diag_text=s.get("gnssd_diag"),
            expect_profile=per_sample_profile,
        )
        per_sample_results.append(r)
        if r["verdict"] != "PASS":
            all_samples_pass = False
            failed_indices.append(idx)

        p = r.get("parsed", {})
        gps = p.get("gps_probe") or {}
        qtee = p.get("qtee_caps") or {}
        f2 = p.get("fp_f2_status") or {}
        gd = p.get("gnssd_diag") or {}
        timeline.append({
            "sample": idx,
            "verdict": r["verdict"],
            "gps_state": gps.get("state", "missing"),
            "lun5_touched": gps.get("lun5_touched"),
            "fix_valid": gps.get("fix_valid"),
            "fix_ind": gps.get("fix_ind"),
            "ttff_ms": gps.get("ttff_ms"),
            "rx_ok": gps.get("rx_ok"),
            "rx_bad": gps.get("rx_bad"),
            "tx_ok": gps.get("tx_ok"),
            "tx_err": gps.get("tx_err"),
            "xto": gps.get("xtra_timeout_cnt"),
            "hor_unc_mm": gps.get("hor_unc_mm"),
            "snr_mdb": gps.get("max_snr_mdb"),
            "duty_interval_ms": gps.get("duty_interval_ms"),
            "duty_accuracy": gps.get("duty_accuracy"),
            "ring_active_readers": gps.get("ring_active_readers"),
            "ring_drops": gps.get("ring_drops"),
            "sep_apple_pay": qtee.get("sep_apple_pay"),
            "qtee_ready": r["summary"]["qtee_f2_transport_ready"],
            "spi_clk_ref": qtee.get("spi_clk_ref"),
            "spi_clk_en": qtee.get("spi_clk_en"),
            "spi_clk_dis": qtee.get("spi_clk_dis"),
            "fp_f2_optin": f2.get("optin"),
            "store": f2.get("store"),
            "verifies": f2.get("verifies"),
            "hbm_timeouts": f2.get("hbm_timeouts"),
            "ekf_zupt_ok": gd.get("ekf_zupt_ok"),
        })

    add_check("series_all_samples_pass", all_samples_pass,
              f"{len(samples) - len(failed_indices)}/{len(samples)} PASS"
              + ("" if not failed_indices else f" (failed indices={failed_indices})"))

    # Sustained hardware redlines across 100% of samples
    lun5_all_zero = all(r["summary"]["lun5_safe"] for r in per_sample_results)
    sep_all_zero = all(r["summary"]["sep_isolated"] for r in per_sample_results)
    store_all_iso = all(r["summary"]["android_goodix_isolated"] for r in per_sample_results)
    add_check("series_sustained_lun5_zero", lun5_all_zero,
              "lun5_touched=0 & efs=ram_shadow_ro across all samples" if lun5_all_zero else "LUN5 invariant violated")
    add_check("series_sustained_sep_zero", sep_all_zero,
              "sep_apple_pay=0 across all samples" if sep_all_zero else "SEP redline violated")
    add_check("series_sustained_ios_store_isolated", store_all_iso,
              "store=/private/var/hakios/goodix/ across all samples" if store_all_iso else "store isolation violated")

    # Monotonic GNSS counters & zero error/drop drift
    gps_list = [r.get("parsed", {}).get("gps_probe") for r in per_sample_results]
    qtee_list = [r.get("parsed", {}).get("qtee_caps") for r in per_sample_results]
    f2_list = [r.get("parsed", {}).get("fp_f2_status") for r in per_sample_results]

    mono_gps_errs: list[str] = []
    drift_errs: list[str] = []
    duty_fix_errs: list[str] = []
    fix_delta = 0

    if all(g is not None for g in gps_list):
        mono_keys = ("rx_ok", "tx_ok", "fix_valid", "fix_ind", "assist_utc", "xtra_parts_acked")
        for i in range(len(gps_list) - 1):
            g0, g1 = gps_list[i], gps_list[i + 1]
            for k in mono_keys:
                if g1[k] < g0[k]:
                    mono_gps_errs.append(f"s{i}->s{i+1}:{k}({g0[k]}->{g1[k]})")
            if g1["tx_err"] > g0["tx_err"]:
                drift_errs.append(f"s{i}->s{i+1}:tx_err({g0['tx_err']}->{g1['tx_err']})")
            if g1["xtra_timeout_cnt"] > g0["xtra_timeout_cnt"]:
                drift_errs.append(f"s{i}->s{i+1}:xto({g0['xtra_timeout_cnt']}->{g1['xtra_timeout_cnt']})")
        for i, g in enumerate(gps_list):
            if g["rx_bad"] > 0:
                drift_errs.append(f"s{i}:rx_bad={g['rx_bad']}")
            if g.get("ring_drops", 0) > 0:
                drift_errs.append(f"s{i}:ring_drops={g['ring_drops']}")
            if g["state"] == "fix_acquired" and "duty_interval_ms" in g:
                if g["duty_interval_ms"] > 1000 or g["duty_accuracy"] != 3:
                    duty_fix_errs.append(
                        f"s{i}:fix_acquired_stuck_duty=({g['duty_interval_ms']}ms,acc={g['duty_accuracy']})"
                    )
        fix_delta = gps_list[-1]["fix_valid"] - gps_list[0]["fix_valid"]

        # Record adaptive duty transitions
        prev_duty: tuple[int, int] | None = None
        for i, g in enumerate(gps_list):
            if "duty_interval_ms" in g and "duty_accuracy" in g:
                cur_duty = (g["duty_interval_ms"], g["duty_accuracy"])
                if prev_duty is not None and cur_duty != prev_duty:
                    duty_transitions.append({
                        "sample": i,
                        "from": {"interval_ms": prev_duty[0], "acc": prev_duty[1]},
                        "to": {"interval_ms": cur_duty[0], "acc": cur_duty[1]},
                        "state": g["state"],
                    })
                prev_duty = cur_duty

    add_check("series_monotonic_gnss_counters", len(mono_gps_errs) == 0 and all(g is not None for g in gps_list),
              "all GNSS counters monotonic" if not mono_gps_errs else ", ".join(mono_gps_errs))
    add_check("series_zero_gnss_error_and_drop_drift", len(drift_errs) == 0 and all(g is not None for g in gps_list),
              "rx_bad=0, tx_err/xto stable, ring_drops=0" if not drift_errs else ", ".join(drift_errs))
    add_check("series_fix_restores_high_accuracy_duty", len(duty_fix_errs) == 0,
              "fix_acquired always uses <=1000ms HIGH accuracy" if not duty_fix_errs else ", ".join(duty_fix_errs))

    # Monotonic Bio/QTEE counters, capability stability & zero spi_clk leak
    bio_mono_errs: list[str] = []
    qtee_stab_errs: list[str] = []
    zero_spi_leak = False

    if all(q is not None for q in qtee_list):
        q0 = qtee_list[0]
        for i in range(len(qtee_list) - 1):
            qa, qb = qtee_list[i], qtee_list[i + 1]
            if qb["spi_clk_en"] < qa["spi_clk_en"]:
                bio_mono_errs.append(f"s{i}->s{i+1}:spi_clk_en({qa['spi_clk_en']}->{qb['spi_clk_en']})")
            if qb["spi_clk_dis"] < qa["spi_clk_dis"]:
                bio_mono_errs.append(f"s{i}->s{i+1}:spi_clk_dis({qa['spi_clk_dis']}->{qb['spi_clk_dis']})")
        for i, q in enumerate(qtee_list[1:], start=1):
            for k in ("smcinvoke_avail", "shm_bridge_avail", "apploader_uid", "dma_max_phys"):
                if q[k] != q0[k]:
                    qtee_stab_errs.append(f"s{i}:{k}({q0[k]}->{q[k]})")
        zero_spi_leak = (
            all(q["spi_clk_ref"] == (q["spi_clk_en"] - q["spi_clk_dis"]) for q in qtee_list)
            and qtee_list[-1]["spi_clk_ref"] == 0
        )

    hbm_to_bounded = True
    if all(f is not None and "verifies" in f and "hbm_timeouts" in f for f in f2_list):
        for i in range(len(f2_list) - 1):
            if f2_list[i + 1]["verifies"] < f2_list[i]["verifies"]:
                bio_mono_errs.append(f"s{i}->s{i+1}:verifies({f2_list[i]['verifies']}->{f2_list[i+1]['verifies']})")
        hbm_delta = f2_list[-1]["hbm_timeouts"] - f2_list[0]["hbm_timeouts"]
        max_hbm_delta = 0 if expect_series == "series-boot-soak" else 1
        hbm_to_bounded = (0 <= hbm_delta <= max_hbm_delta)

    add_check("series_monotonic_bio_counters", len(bio_mono_errs) == 0,
              "spi_clk & verifies monotonic" if not bio_mono_errs else ", ".join(bio_mono_errs))
    add_check("series_qtee_caps_stable", len(qtee_stab_errs) == 0 and all(q is not None for q in qtee_list),
              "QTEE capability vector stable across soak" if not qtee_stab_errs else ", ".join(qtee_stab_errs))
    add_check("series_zero_spi_clk_leak", zero_spi_leak,
              f"final spi_clk_ref={qtee_list[-1]['spi_clk_ref'] if qtee_list[-1] else 'missing'}")
    add_check("series_hbm_timeouts_bounded", hbm_to_bounded,
              f"hbm_to_delta={f2_list[-1]['hbm_timeouts'] - f2_list[0]['hbm_timeouts']}" if all(f and "hbm_timeouts" in f for f in f2_list) else "n/a")

    # Series profile-specific expectations
    if expect_series == "series-boot-soak":
        boot_ok = all(
            f is not None and f.get("optin") == "off" and f.get("strikes") == 0 and f.get("locked") == 0
            for f in f2_list
        ) and all(q is not None and q["spi_clk_ref"] == 0 for q in qtee_list)
        add_check("profile_series_boot_soak_clean", boot_ok, "boot-default OFF, zero strikes, zero spi_clk_ref")
    elif expect_series == "series-outdoor-nav":
        nav_ok = (
            all(g is not None and g["state"] == "fix_acquired" and g["ttff_ms"] > 0 for g in gps_list)
            and fix_delta > 0
            and all(g is not None and g.get("duty_interval_ms", 1000) <= 1000 and g.get("duty_accuracy", 3) == 3 for g in gps_list)
        )
        add_check("profile_series_outdoor_nav_progress", nav_ok,
                  f"fix_delta={fix_delta} states={[g['state'] if g else None for g in gps_list]}")
    elif expect_series == "series-indoor-outdoor":
        saw_lp = any(
            g is not None and g.get("duty_interval_ms", 0) >= 5000 and g.get("duty_accuracy") == 1
            for g in gps_list
        )
        recovered_hi = (
            gps_list[-1] is not None
            and gps_list[-1]["state"] == "fix_acquired"
            and gps_list[-1]["fix_valid"] > 0
            and gps_list[-1].get("duty_interval_ms", 0) <= 1000
            and gps_list[-1].get("duty_accuracy") == 3
        )
        add_check("profile_series_indoor_to_outdoor_duty_recovery", saw_lp and recovered_hi and len(duty_transitions) >= 1,
                  f"saw_lp={saw_lp} recovered_hi={recovered_hi} transitions={len(duty_transitions)}")
    elif expect_series == "series-qtee-handoff":
        q_ready_all = all(r["summary"]["qtee_f2_transport_ready"] for r in per_sample_results)
        add_check("profile_series_qtee_handoff_ready", q_ready_all and zero_spi_leak,
                  f"qtee_ready_all={q_ready_all} zero_spi_leak={zero_spi_leak}")

    passed = sum(1 for c in checks if c["ok"])
    failed = sum(1 for c in checks if not c["ok"])
    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if (failed == 0 and passed > 0) else "FAIL",
        "readonly": True,
        "profile": expect_series,
        "sample_count": len(samples),
        "interval_ms": interval_ms,
        "checks_passed": passed,
        "checks_failed": failed,
        "summary": {
            "lun5_safe": lun5_all_zero,
            "sep_isolated": sep_all_zero,
            "android_goodix_isolated": store_all_iso,
            "qtee_f2_transport_ready": all(r["summary"]["qtee_f2_transport_ready"] for r in per_sample_results),
            "zero_spi_clk_leak": zero_spi_leak,
            "duty_transitions": len(duty_transitions),
            "fix_delta": fix_delta,
            "gps_state": timeline[-1]["gps_state"],
        },
        "duty_transitions": duty_transitions,
        "timeline": timeline,
        "checks": checks,
    }


def _make_series_fixture(series_profile: str) -> list[dict[str, str]]:
    if series_profile == "series-boot-soak":
        out = []
        for k in range(3):
            fx = _make_fixture("boot-safe")
            fx["gps_probe"] = fx["gps_probe"].replace("rx=10/0 tx=10/0", f"rx={10 + k * 2}/0 tx={10 + k * 2}/0")
            out.append(fx)
        return out
    if series_profile == "series-outdoor-nav":
        out = []
        for k in range(4):
            fx = _make_fixture("gps-fix")
            fx["gps_probe"] = (
                fx["gps_probe"]
                .replace("rx=120/0 tx=48/0", f"rx={120 + k * 8}/0 tx={48 + k * 2}/0")
                .replace("fix=25/27", f"fix={25 + k * 3}/{27 + k * 3}")
                .replace("u=3200mm", f"u={max(1800, 3200 - k * 350)}mm")
                .replace("snr=41500mdb", f"snr={41500 + k * 600}mdb")
            )
            fx["gnssd_diag"] = fx["gnssd_diag"].replace("fix_cnt=25", f"fix_cnt={25 + k * 3}")
            out.append(fx)
        return out
    if series_profile == "series-indoor-outdoor":
        s0 = _make_fixture("gps-indoor-lp")
        s1 = _make_fixture("gps-indoor-lp")
        s1["gps_probe"] = s1["gps_probe"].replace("rx=22/0 tx=18/0 fix=0/4", "rx=26/0 tx=20/0 fix=0/5")
        s2 = _make_fixture("gps-fix")
        s2["probe_qtee"] = s0["probe_qtee"]
        s2["fp_f2_status"] = s0["fp_f2_status"]
        s2["fp_probe"] = s0["fp_probe"]
        s2["gps_probe"] = s2["gps_probe"].replace("rx=120/0 tx=48/0 fix=25/27", "rx=34/0 tx=24/0 fix=2/6")
        s2["gnssd_diag"] = s2["gnssd_diag"].replace("fix_cnt=25", "fix_cnt=2")
        s3 = _make_fixture("gps-fix")
        s3["probe_qtee"] = s0["probe_qtee"]
        s3["fp_f2_status"] = s0["fp_f2_status"]
        s3["fp_probe"] = s0["fp_probe"]
        s3["gps_probe"] = s3["gps_probe"].replace("rx=120/0 tx=48/0 fix=25/27", "rx=42/0 tx=26/0 fix=6/10")
        s3["gnssd_diag"] = s3["gnssd_diag"].replace("fix_cnt=25", "fix_cnt=6")
        return [s0, s1, s2, s3]
    if series_profile == "series-qtee-handoff":
        out = []
        for k in range(3):
            fx = _make_fixture("qtee-ready")
            clk = 2 + k * 2
            fx["probe_qtee"] = fx["probe_qtee"].replace("spi_clk(ref=0,en=2,dis=2)", f"spi_clk(ref=0,en={clk},dis={clk})")
            fx["fp_f2_status"] = (
                fx["fp_f2_status"]
                .replace("spi_clk(ref=0,en=2,dis=2)", f"spi_clk(ref=0,en={clk},dis={clk})")
                .replace("verifies=4", f"verifies={4 + k}")
            )
            fx["fp_probe"] = fx["fp_probe"].replace("spi_clk=2/2", f"spi_clk={clk}/{clk}")
            fx["gps_probe"] = fx["gps_probe"].replace("rx=12/0 tx=12/0", f"rx={12 + k * 2}/0 tx={12 + k * 2}/0")
            out.append(fx)
        return out
    raise ValueError(f"Unknown series fixture profile: {series_profile}")


def run_offline_series_suite(fixture: str) -> dict[str, Any]:
    if fixture != "series-all":
        samples = _make_series_fixture(fixture)
        return verify_series(samples, expect_series=fixture, interval_ms=1000)

    profiles = ("series-boot-soak", "series-outdoor-nav", "series-indoor-outdoor", "series-qtee-handoff")
    results: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    sample_timeline: list[dict[str, Any]] = []

    for prof in profiles:
        samples = _make_series_fixture(prof)
        res = verify_series(samples, expect_series=prof, interval_ms=1000)
        results[prof] = {
            "verdict": res["verdict"],
            "sample_count": res["sample_count"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
            "duty_transitions": res["summary"]["duty_transitions"],
            "fix_delta": res["summary"]["fix_delta"],
        }
        if prof == "series-indoor-outdoor":
            sample_timeline = res["timeline"]
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False

    # 8 Negative series tamper guards: every mid-soak redline / drift breach MUST be CAUGHT!
    neg_cases: list[tuple[str, list[dict[str, str]], str]] = []

    n1 = _make_series_fixture("series-outdoor-nav")
    n1[2]["gps_probe"] = n1[2]["gps_probe"].replace("lun5_touched=0", "lun5_touched=1")
    neg_cases.append(("tamper_series_lun5_mid_soak", n1, "series-outdoor-nav"))

    n2 = _make_series_fixture("series-qtee-handoff")
    n2[1]["probe_qtee"] = n2[1]["probe_qtee"].replace("sep_apple_pay=0", "sep_apple_pay=1")
    n2[1]["fp_f2_status"] = n2[1]["fp_f2_status"].replace("sep_apple_pay=0", "sep_apple_pay=1")
    neg_cases.append(("tamper_series_sep_mid_soak", n2, "series-qtee-handoff"))

    n3 = _make_series_fixture("series-outdoor-nav")
    n3[2]["gps_probe"] = n3[2]["gps_probe"].replace("fix=31/33", "fix=20/33")
    neg_cases.append(("tamper_series_counter_regression", n3, "series-outdoor-nav"))

    n4 = _make_series_fixture("series-outdoor-nav")
    n4[3]["gps_probe"] = n4[3]["gps_probe"].replace("rx=144/0", "rx=144/2")
    neg_cases.append(("tamper_series_rx_bad_drift", n4, "series-outdoor-nav"))

    n5 = _make_series_fixture("series-qtee-handoff")
    n5[2]["probe_qtee"] = n5[2]["probe_qtee"].replace("spi_clk(ref=0,en=6,dis=6)", "spi_clk(ref=1,en=7,dis=6)")
    n5[2]["fp_f2_status"] = n5[2]["fp_f2_status"].replace("spi_clk(ref=0,en=6,dis=6)", "spi_clk(ref=1,en=7,dis=6)")
    neg_cases.append(("tamper_series_spi_clk_leak", n5, "series-qtee-handoff"))

    n6 = _make_series_fixture("series-outdoor-nav")
    for s in n6[1:]:
        s["gps_probe"] = re.sub(r"fix=\d+/\d+", "fix=25/27", s["gps_probe"])
    neg_cases.append(("tamper_series_stuck_outdoor_nav", n6, "series-outdoor-nav"))

    n7 = _make_series_fixture("series-indoor-outdoor")
    n7[2]["gps_probe"] = n7[2]["gps_probe"].replace("duty=(1000ms,acc=3)", "duty=(5000ms,acc=1)")
    n7[3]["gps_probe"] = n7[3]["gps_probe"].replace("duty=(1000ms,acc=3)", "duty=(5000ms,acc=1)")
    neg_cases.append(("tamper_series_no_duty_recovery", n7, "series-indoor-outdoor"))

    n8 = _make_series_fixture("series-outdoor-nav")
    n8[2]["gps_probe"] = n8[2]["gps_probe"].replace("ring(r=2/4,drop=0)", "ring(r=2/4,drop=3)")
    neg_cases.append(("tamper_series_ring_drop_surge", n8, "series-outdoor-nav"))

    neg_results: dict[str, str] = {}
    for name, samples, prof in neg_cases:
        r = verify_series(samples, expect_series=prof, interval_ms=1000)
        caught = r["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-series-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "profiles": results,
        "negative_guards": neg_results,
        "timeline": sample_timeline,
    }


# ============================================================================
# Wave 8: Zero-Dependency Offline HTML5 & Markdown Diagnostic Dashboards
# ============================================================================

def _he(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _svg_sparkline(
    values: list[float],
    title: str,
    unit: str,
    stroke: str = "#38bdf8",
    width: int = 300,
    height: int = 72,
) -> str:
    clean = [float(v) for v in values if v is not None]
    if not clean:
        return (
            f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
            f'aria-label="{_he(title)}"><rect width="{width}" height="{height}" rx="6" fill="#0f172a"/>'
            f'<text x="12" y="40" fill="#94a3b8" font-size="11">{_he(title)}: no data</text></svg>'
        )
    lo = min(clean)
    hi = max(clean)
    span = (hi - lo) if hi > lo else 1.0
    pad_x, pad_y = 14.0, 18.0
    plot_w = width - 2 * pad_x
    plot_h = height - pad_y - 14.0
    pts: list[str] = []
    circles: list[str] = []
    for i, val in enumerate(clean):
        x = pad_x + (plot_w * i / max(1, len(clean) - 1)) if len(clean) > 1 else width / 2.0
        y = pad_y + plot_h * (1.0 - (val - lo) / span)
        pts.append(f"{x:.1f},{y:.1f}")
        circles.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="2.6" fill="{_he(stroke)}"/>')
    label = f"{title} ({clean[0]:.0f} -> {clean[-1]:.0f} {unit})"
    return (
        f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
        f'aria-label="{_he(title)}">'
        f'<rect width="{width}" height="{height}" rx="6" fill="#0f172a" stroke="#1e293b"/>'
        f'<text x="10" y="13" fill="#cbd5e1" font-size="10.5" font-family="monospace">{_he(label)}</text>'
        f'<polyline fill="none" stroke="{_he(stroke)}" stroke-width="2" points="{" ".join(pts)}"/>'
        f'{"".join(circles)}</svg>'
    )


def _svg_diff_bars(
    metrics: list[dict[str, Any]],
    safety_cnt: int,
    metric_cnt: int,
    imp_cnt: int,
    width: int = 560,
    height: int = 128,
) -> str:
    """Zero-dependency inline SVG summary bar chart for cross-wave --compare diff reports."""
    status_color = "#22c55e" if (safety_cnt == 0 and metric_cnt == 0) else "#ef4444"
    title = f"Cross-Wave Regression Summary (safety={safety_cnt}, metric={metric_cnt}, improved={imp_cnt})"
    rows_svg: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
        f'aria-label="{_he(title)}">',
        f'<rect width="{width}" height="{height}" rx="6" fill="#0f172a" stroke="#1e293b"/>',
        f'<text x="12" y="18" fill="{status_color}" font-size="11.5" font-weight="bold" '
        f'font-family="monospace">{_he(title)}</text>',
    ]
    bars = [
        ("Safety Regressions", safety_cnt, "#ef4444"),
        ("Metric Regressions", metric_cnt, "#f59e0b"),
        ("Improvements", imp_cnt, "#22c55e"),
        ("Tracked Metrics", len(metrics), "#38bdf8"),
    ]
    max_val = max(1, max(v for _, v, _ in bars))
    y = 32
    for label, val, color in bars:
        bar_w = max(4, int(260 * (val / max_val))) if val > 0 else 2
        rows_svg.append(
            f'<text x="14" y="{y + 12}" fill="#cbd5e1" font-size="10.5" font-family="monospace">{_he(label)}</text>'
            f'<rect x="175" y="{y + 2}" width="{bar_w}" height="12" rx="3" fill="{_he(color)}"/>'
            f'<text x="{183 + bar_w}" y="{y + 12}" fill="#e2e8f0" font-size="10.5" font-family="monospace">{val}</text>'
        )
        y += 22
    rows_svg.append("</svg>")
    return "".join(rows_svg)


def _svg_trend_chart(rows: list[dict[str, Any]], width: int = 680, height: int = 168) -> str:
    """Zero-CDN pure-LF inline SVG multi-wave Bio (QTEE) + GNSS progression chart (Wave 17)."""
    if not rows:
        return (
            f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
            f'aria-label="Multi-Wave Bio+GNSS Trend">'
            f'<rect width="{width}" height="{height}" rx="6" fill="#0f172a" stroke="#1e293b"/>'
            f'<text x="14" y="88" fill="#94a3b8" font-size="11" font-family="monospace">No trend waves</text></svg>'
        )
    pad_l, pad_r, pad_t, pad_b = 46.0, 26.0, 28.0, 34.0
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    n = len(rows)

    def x_at(i: int) -> float:
        return pad_l + (plot_w * i / max(1, n - 1)) if n > 1 else (pad_l + plot_w / 2.0)

    def y_gps(rank: int) -> float:
        clamped = max(0, min(6, rank))
        return pad_t + plot_h * (1.0 - clamped / 6.0)

    def y_qtee(score: int) -> float:
        clamped = max(0, min(2, score))
        return pad_t + plot_h * (1.0 - (clamped / 2.0) * 0.85)

    svg: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
        f'aria-label="NX789J Bio and GNSS Multi-Wave Evolution">',
        f'<rect width="{width}" height="{height}" rx="6" fill="#0f172a" stroke="#1e293b"/>',
        '<text x="12" y="17" fill="#e2e8f0" font-size="11" font-weight="bold" font-family="monospace">'
        'Multi-Wave Bio (QTEE) &amp; GNSS Evolution</text>',
        '<text x="360" y="17" fill="#22c55e" font-size="10" font-family="monospace">- GPS Stage (0..6)</text>',
        '<text x="488" y="17" fill="#38bdf8" font-size="10" font-family="monospace">-- QTEE (0..2)</text>',
        '<text x="588" y="17" fill="#ef4444" font-size="10" font-family="monospace">* Regress</text>',
    ]
    for lvl, lbl in ((0, "0"), (3, "RO"), (4, "ON"), (6, "FIX")):
        yy = y_gps(lvl)
        svg.append(
            f'<line x1="{pad_l:.1f}" y1="{yy:.1f}" x2="{width - pad_r:.1f}" y2="{yy:.1f}" '
            f'stroke="#1e293b" stroke-width="1"/>'
            f'<text x="8" y="{yy + 3.5:.1f}" fill="#64748b" font-size="9.5" font-family="monospace">{lbl}</text>'
        )

    gps_pts: list[str] = []
    qtee_pts: list[str] = []
    markers: list[str] = []
    labels: list[str] = []
    for i, r in enumerate(rows):
        x = x_at(i)
        g_rank = GPS_STATE_RANK.get(str(r.get("gps_state") or "missing"), 0)
        q_score = (1 if r.get("qtee_shm_bridge_avail") == 1 else 0) + (1 if r.get("qtee_smcinvoke_avail") == 1 else 0)
        yg = y_gps(g_rank)
        yq = y_qtee(q_score)
        gps_pts.append(f"{x:.1f},{yg:.1f}")
        qtee_pts.append(f"{x:.1f},{yq:.1f}")
        tstat = str(r.get("trend_status") or "STABLE")
        bad = tstat in ("REGRESSED", "BREACH", "FAIL")
        gcol = "#ef4444" if bad else "#22c55e"
        markers.append(f'<circle cx="{x:.1f}" cy="{yg:.1f}" r="{4.2 if bad else 3.2}" fill="{gcol}"/>')
        markers.append(f'<circle cx="{x:.1f}" cy="{yq:.1f}" r="2.6" fill="#38bdf8"/>')
        w_short = str(r.get("wave") or f"w{i + 1}")[:18]
        labels.append(
            f'<text x="{x:.1f}" y="{height - 10}" text-anchor="middle" fill="#cbd5e1" '
            f'font-size="9.5" font-family="monospace">{_he(w_short)}</text>'
        )

    svg.append(f'<polyline fill="none" stroke="#22c55e" stroke-width="2.2" points="{" ".join(gps_pts)}"/>')
    svg.append(
        f'<polyline fill="none" stroke="#38bdf8" stroke-width="1.8" stroke-dasharray="5,3" '
        f'points="{" ".join(qtee_pts)}"/>'
    )
    svg.extend(markers)
    svg.extend(labels)
    svg.append("</svg>")
    return "".join(svg)


def render_html_report(verdict: dict[str, Any]) -> str:
    """Render a zero-dependency, XSS-safe, pure-LF single-file HTML5 diagnostic dashboard."""
    is_pass = verdict.get("verdict") == "PASS"
    badge_cls = "ok" if is_pass else "fail"
    schema = verdict.get("schema", VERIFY_SCHEMA)
    profile = verdict.get("profile") or verdict.get("mode") or verdict.get("compared_schema") or "any"
    summary = verdict.get("summary") or {}
    timeline = verdict.get("timeline") or []
    checks = verdict.get("checks") or []
    profiles_map = verdict.get("profiles") or {}
    neg_guards = verdict.get("negative_guards") or {}
    safety_regs = verdict.get("safety_regressions") or []
    metric_regs = verdict.get("metric_regressions") or []
    improvements = verdict.get("improvements") or []
    diff_metrics = verdict.get("metrics") or []
    trend_rows = verdict.get("rows") or []
    trend_regs = verdict.get("regressions") or []

    if schema == TREND_SCHEMA:
        kpis = [
            ("Trend Verdict", verdict.get("verdict", "FAIL"), badge_cls),
            ("Waves", str(verdict.get("wave_count", len(trend_rows))), "info"),
            ("Outcome", str(summary.get("trend_outcome", "REGRESSED" if not is_pass else "STABLE")),
             "ok" if is_pass else "fail"),
            ("Regressions", str(verdict.get("regression_count", len(trend_regs))),
             "ok" if verdict.get("regression_count", len(trend_regs)) == 0 else "fail"),
            ("Safety Gate", "INTACT" if summary.get("safety_invariants_ok", is_pass) else "VIOLATION",
             "ok" if summary.get("safety_invariants_ok", is_pass) else "fail"),
            ("Checks", f"{verdict.get('checks_passed', 0)} pass / {verdict.get('checks_failed', 0)} fail",
             "ok" if verdict.get("checks_failed", 0) == 0 else "fail"),
        ]
    elif schema == DIFF_SCHEMA:
        kpis = [
            ("Diff Verdict", verdict.get("verdict", "FAIL"), badge_cls),
            ("Compared Schema", verdict.get("compared_schema", "unknown"), "info"),
            ("Safety Regressions", str(len(safety_regs)), "ok" if not safety_regs else "fail"),
            ("Metric Regressions", str(len(metric_regs)), "ok" if not metric_regs else "fail"),
            ("Improvements", str(len(improvements)), "ok" if improvements else "info"),
            ("Checks", f"{verdict.get('checks_passed', 0)} pass / {verdict.get('checks_failed', 0)} fail",
             "ok" if verdict.get("checks_failed", 0) == 0 else "fail"),
        ]
    elif schema == BUNDLE_VERIFY_SCHEMA:
        kpis = [
            ("Bundle Audit", verdict.get("verdict", "FAIL"), badge_cls),
            ("Checks", f"{verdict.get('checks_passed', 0)} pass / {verdict.get('checks_failed', 0)} fail",
             "ok" if verdict.get("checks_failed", 0) == 0 else "fail"),
            ("Artifacts", str(verdict.get("artifact_count", len(profiles_map))), "info"),
            ("Safety Gate", "INTACT" if summary.get("safety_invariants_ok", is_pass) else "VIOLATION",
             "ok" if summary.get("safety_invariants_ok", is_pass) else "fail"),
            ("Require Pass", str(bool(verdict.get("require_pass", False))).lower(), "info"),
            ("Wave", str(verdict.get("wave_name") or verdict.get("mode") or "-"), "info"),
        ]
    else:
        kpis = [
            ("Verdict", verdict.get("verdict", "FAIL"), badge_cls),
            ("Checks", f"{verdict.get('checks_passed', 0)} pass / {verdict.get('checks_failed', 0)} fail",
             "ok" if verdict.get("checks_failed", 0) == 0 else "fail"),
            ("LUN 5 Safe", "YES (RO)" if summary.get("lun5_safe", is_pass) else "VIOLATION",
             "ok" if summary.get("lun5_safe", is_pass) else "fail"),
            ("SEP / Apple Pay", "ISOLATED (0)" if summary.get("sep_isolated", is_pass) else "VIOLATION",
             "ok" if summary.get("sep_isolated", is_pass) else "fail"),
            ("QTEE F2 Transport", "READY" if summary.get("qtee_f2_transport_ready") else "GATED OFF",
             "ok" if summary.get("qtee_f2_transport_ready") else "warn"),
            ("GPS State", summary.get("gps_state", "suite"), "info"),
        ]
    kpi_html = "".join(
        f'<div class="card {cls}"><div class="k">{_he(k)}</div><div class="v">{_he(v)}</div></div>'
        for k, v, cls in kpis
    )

    sections: list[str] = []

    if verdict.get("error"):
        sections.append(f'<section><h2>Runtime Error</h2><pre class="err">{_he(verdict["error"])}</pre></section>')

    if schema == TREND_SCHEMA and trend_rows:
        trows = []
        for r in trend_rows:
            tstat = str(r.get("trend_status") or "STABLE")
            tcls = "fail" if tstat in ("REGRESSED", "BREACH", "FAIL") else ("ok" if tstat in ("IMPROVED", "BASELINE", "STABLE") else "info")
            trows.append(
                f"<tr><td><b>{_he(r.get('wave'))}</b></td>"
                f'<td class="{tcls}">{_he(tstat)}</td>'
                f'<td class="{"ok" if r.get("verdict") == "PASS" else "fail"}">{_he(r.get("verdict"))}</td>'
                f"<td><code>{_he(r.get('gps_state'))}</code></td>"
                f"<td>{_he(r.get('gps_loc_found'))}</td>"
                f"<td>{_he(r.get('gps_fix_valid'))}</td>"
                f"<td>{_he(r.get('qtee_shm_bridge_avail'))}/{_he(r.get('qtee_smcinvoke_avail'))}</td>"
                f"<td>{_he(r.get('checks_passed'))}/{_he(r.get('checks_failed'))}</td>"
                f"<td>{_he(r.get('lun5_safe'))}</td>"
                f"<td>{_he(r.get('sep_isolated'))}</td></tr>"
            )
        sections.append(
            "<section><h2>Multi-Wave Bio &amp; GNSS Evolution Ledger</h2>"
            + '<div class="svgs">' + _svg_trend_chart(trend_rows) + "</div>"
            + "<table><thead><tr><th>Wave</th><th>Trend</th><th>Verdict</th><th>GPS State</th>"
            + "<th>LOC</th><th>Fixes</th><th>QTEE (SHM/SMC)</th><th>Checks (P/F)</th>"
            + "<th>LUN5 Safe</th><th>SEP Iso</th></tr></thead>"
            + f"<tbody>{''.join(trows)}</tbody></table></section>"
        )
        if trend_regs:
            r_items = "".join(f'<li><code class="fail">{_he(x)}</code></li>' for x in trend_regs)
            sections.append(f"<section><h2>Trend Regressions</h2><ul>{r_items}</ul></section>")
        if improvements:
            i_items = "".join(
                f'<li><code class="ok">{_he(x if isinstance(x, str) else x.get("detail", x))}</code></li>'
                for x in improvements
            )
            sections.append(f"<section><h2>Trend Improvements</h2><ul>{i_items}</ul></section>")

    if schema == DIFF_SCHEMA:
        base_lbl = verdict.get("base_label", "base")
        cur_lbl = verdict.get("cur_label", "cur")
        sections.append(
            f"<section><h2>Cross-Wave Comparison ({_he(base_lbl)} -&gt; {_he(cur_lbl)})</h2>"
            + '<div class="svgs">'
            + _svg_diff_bars(diff_metrics, len(safety_regs), len(metric_regs), len(improvements))
            + "</div></section>"
        )
        if safety_regs:
            srows = "".join(
                f'<tr><td class="fail">{_he(r.get("code"))}</td><td><code>{_he(r.get("detail"))}</code></td></tr>'
                for r in safety_regs
            )
            sections.append(
                "<section><h2>Safety Regressions (Hard Block)</h2>"
                f"<table><thead><tr><th>Code</th><th>Detail</th></tr></thead><tbody>{srows}</tbody></table></section>"
            )
        if metric_regs:
            mrows = "".join(
                f'<tr><td class="fail">{_he(r.get("code"))}</td><td><code>{_he(r.get("detail"))}</code></td></tr>'
                for r in metric_regs
            )
            sections.append(
                "<section><h2>Metric Regressions</h2>"
                f"<table><thead><tr><th>Code</th><th>Detail</th></tr></thead><tbody>{mrows}</tbody></table></section>"
            )
        if improvements:
            irows = "".join(
                f'<tr><td class="ok">{_he(r.get("code"))}</td><td><code>{_he(r.get("detail"))}</code></td></tr>'
                for r in improvements
            )
            sections.append(
                "<section><h2>Improvements</h2>"
                f"<table><thead><tr><th>Code</th><th>Detail</th></tr></thead><tbody>{irows}</tbody></table></section>"
            )
        if diff_metrics:
            drows = "".join(
                f'<tr><td>{_he(m.get("name"))}</td><td><code>{_he(m.get("base"))}</code></td>'
                f'<td><code>{_he(m.get("cur"))}</code></td>'
                f'<td class="{"fail" if m.get("status") == "regressed" else ("ok" if m.get("status") == "improved" else "info")}">'
                f'{_he(m.get("status"))}</td></tr>'
                for m in diff_metrics
            )
            sections.append(
                "<section><h2>Metric Delta Table</h2>"
                "<table><thead><tr><th>Metric</th><th>Baseline</th><th>Current</th><th>Status</th></tr></thead>"
                f"<tbody>{drows}</tbody></table></section>"
            )

    if timeline:
        fixes = [float(t["fix_valid"]) for t in timeline if t.get("fix_valid") is not None]
        snrs = [float(t["snr_mdb"]) / 1000.0 for t in timeline if t.get("snr_mdb") is not None]
        duties = [float(t["duty_interval_ms"]) for t in timeline if t.get("duty_interval_ms") is not None]
        svg_strip = (
            '<div class="svgs">'
            + _svg_sparkline(fixes, "GNSS Valid Fixes", "fixes", "#22c55e")
            + _svg_sparkline(snrs, "Peak C/N0 SNR", "dB-Hz", "#38bdf8")
            + _svg_sparkline(duties, "Adaptive MPSS Duty", "ms", "#f59e0b")
            + "</div>"
        )
        rows = []
        for t in timeline:
            duty_s = f"{t['duty_interval_ms']}ms/a{t['duty_accuracy']}" if t.get("duty_interval_ms") is not None else "n/a"
            ring_s = f"{t['ring_active_readers']}/4 (d={t['ring_drops']})" if t.get("ring_active_readers") is not None else "n/a"
            row_cls = "ok" if t.get("verdict") == "PASS" else "fail"
            rows.append(
                f"<tr><td>{_he(t.get('sample'))}</td>"
                f'<td class="{row_cls}">{_he(t.get("verdict"))}</td>'
                f"<td>{_he(t.get('gps_state'))}</td>"
                f"<td>{_he(t.get('fix_valid'))}/{_he(t.get('fix_ind'))}</td>"
                f"<td>{_he(t.get('ttff_ms'))}ms</td>"
                f"<td>{_he(duty_s)}</td>"
                f"<td>{_he(ring_s)}</td>"
                f"<td>{_he(t.get('snr_mdb'))}</td>"
                f"<td>{_he(t.get('spi_clk_ref'))}</td>"
                f"<td>{_he(t.get('lun5_touched'))}</td>"
                f"<td>{_he(t.get('sep_apple_pay'))}</td></tr>"
            )
        sections.append(
            "<section><h2>Multi-Sample Soak Timeline</h2>"
            + svg_strip
            + "<table><thead><tr><th>#</th><th>Verdict</th><th>GPS State</th><th>Fix</th>"
            + "<th>TTFF</th><th>Duty</th><th>Ring</th><th>SNR(mdb)</th><th>SPI Ref</th>"
            + "<th>LUN5</th><th>SEP</th></tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table></section>"
        )

    if profiles_map:
        prows = []
        for pname, pinfo in profiles_map.items():
            pcls = "ok" if pinfo.get("verdict") == "PASS" else "fail"
            prows.append(
                f"<tr><td>{_he(pname)}</td>"
                f'<td class="{pcls}">{_he(pinfo.get("verdict"))}</td>'
                f"<td>{_he(pinfo.get('checks_passed'))}</td>"
                f"<td>{_he(pinfo.get('checks_failed'))}</td>"
                f"<td>{_he(json.dumps({k: v for k, v in pinfo.items() if k not in ('verdict', 'checks_passed', 'checks_failed')}, sort_keys=True))}</td></tr>"
            )
        sections.append(
            "<section><h2>Profile Results</h2>"
            "<table><thead><tr><th>Profile</th><th>Verdict</th><th>Passed</th><th>Failed</th><th>Details</th></tr></thead>"
            f"<tbody>{''.join(prows)}</tbody></table></section>"
        )

    if neg_guards:
        nrows = "".join(
            f'<tr><td>{_he(k)}</td><td class="{"ok" if v == "CAUGHT" else "fail"}">{_he(v)}</td></tr>'
            for k, v in neg_guards.items()
        )
        sections.append(
            "<section><h2>Negative Tamper Guards</h2>"
            f"<table><thead><tr><th>Tamper Scenario</th><th>Outcome</th></tr></thead><tbody>{nrows}</tbody></table></section>"
        )

    if checks:
        crows = "".join(
            f'<tr><td>{_he(c.get("name"))}</td>'
            f'<td class="{"ok" if c.get("ok") else "fail"}">{"PASS" if c.get("ok") else "FAIL"}</td>'
            f'<td><code>{_he(c.get("detail"))}</code></td></tr>'
            for c in checks
        )
        sections.append(
            "<section><h2>Invariant Checks</h2>"
            f"<table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>{crows}</tbody></table></section>"
        )

    doc = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f"<title>NX789J Bio &amp; GNSS Diagnostic Report ({_he(verdict.get('verdict'))})</title>\n"
        "<style>\n"
        "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#020617;color:#e2e8f0;margin:0;padding:20px;line-height:1.45}\n"
        "header{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #1e293b;padding-bottom:12px;margin-bottom:18px}\n"
        "h1{font-size:1.25rem;margin:0}h2{font-size:1rem;color:#94a3b8;margin:18px 0 8px}\n"
        ".meta{font-family:monospace;font-size:.82rem;color:#94a3b8}\n"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:16px}\n"
        ".card{background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:10px 12px}\n"
        ".card .k{font-size:.74rem;color:#94a3b8;text-transform:uppercase}.card .v{font-size:1rem;font-weight:700;margin-top:4px}\n"
        ".ok{color:#4ade80}.fail{color:#f87171}.warn{color:#fbbf24}.info{color:#38bdf8}\n"
        ".svgs{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:12px}\n"
        "table{width:100%;border-collapse:collapse;background:#0f172a;border:1px solid #1e293b;font-size:.84rem}\n"
        "th,td{text-align:left;padding:6px 9px;border-bottom:1px solid #1e293b}th{background:#1e293b;color:#cbd5e1}\n"
        "code,pre{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.8rem}\n"
        ".err{background:#450a0a;border:1px solid #dc2626;padding:10px;border-radius:6px;color:#fecaca}\n"
        "</style>\n</head>\n<body>\n"
        f'<header><div><h1>NX789J Bio (QTEE/GF95xx) &amp; GNSS Readonly Acceptance</h1>'
        f'<div class="meta">schema={_he(schema)} | profile={_he(profile)} | readonly=true</div></div>'
        f'<div class="v {badge_cls}">{_he(verdict.get("verdict"))}</div></header>\n'
        f'<div class="grid">{kpi_html}</div>\n'
        f'{"".join(sections)}\n'
        "</body>\n</html>\n"
    )
    return doc.replace("\r\n", "\n").replace("\r", "\n")


def render_markdown_report(verdict: dict[str, Any]) -> str:
    """Render a concise pure-LF GitHub-Flavored Markdown diagnostic report."""
    lines: list[str] = []
    schema = verdict.get("schema", VERIFY_SCHEMA)
    profile = verdict.get("profile") or verdict.get("mode") or "any"
    summary = verdict.get("summary") or {}
    lines.append(f"# NX789J Bio & GNSS Readonly Verification — **{verdict.get('verdict', 'FAIL')}**")
    lines.append("")
    lines.append(
        f"- **Schema**: `{schema}` | **Profile**: `{profile}` | **Readonly**: `{verdict.get('readonly', True)}`"
    )
    lines.append(
        f"- **Checks**: `{verdict.get('checks_passed', 0)}` passed, `{verdict.get('checks_failed', 0)}` failed"
    )
    if summary:
        lines.append(
            f"- **Safety**: `lun5_safe={summary.get('lun5_safe')}`, "
            f"`sep_isolated={summary.get('sep_isolated')}`, "
            f"`android_goodix_isolated={summary.get('android_goodix_isolated')}`, "
            f"`qtee_f2_transport_ready={summary.get('qtee_f2_transport_ready')}`"
        )
    if verdict.get("error"):
        lines.append(f"- **Error**: `{verdict['error']}`")

    if schema == BUNDLE_VERIFY_SCHEMA:
        lines.append(
            f"- **Bundle Dir**: `{verdict.get('bundle_dir', '-')}` | "
            f"**Require Pass**: `{verdict.get('require_pass', False)}` | "
            f"**Artifacts**: `{verdict.get('artifact_count', 0)}`"
        )

    if schema == TREND_SCHEMA:
        trows = verdict.get("rows") or []
        lines.append(
            f"- **Waves**: `{verdict.get('wave_count', len(trows))}` | "
            f"**Outcome**: `{summary.get('trend_outcome', 'REGRESSED' if verdict.get('verdict') != 'PASS' else 'STABLE')}` | "
            f"**Regressions**: `{verdict.get('regression_count', len(verdict.get('regressions') or []))}`"
        )
        if trows:
            lines.append("")
            lines.append("## Multi-Wave Bio & GNSS Evolution Ledger")
            lines.append("| Wave | Trend | Verdict | GPS State | LOC | Fixes | QTEE (SHM/SMC) | Checks (P/F) | LUN5 Safe | SEP Iso |")
            lines.append("| --- | :---: | :---: | --- | ---: | ---: | :---: | :---: | :---: | :---: |")
            for r in trows:
                lines.append(
                    f"| `{r.get('wave')}` | **{r.get('trend_status')}** | **{r.get('verdict')}** "
                    f"| `{r.get('gps_state')}` | {r.get('gps_loc_found')} | {r.get('gps_fix_valid')} "
                    f"| {r.get('qtee_shm_bridge_avail')}/{r.get('qtee_smcinvoke_avail')} "
                    f"| {r.get('checks_passed')}/{r.get('checks_failed')} "
                    f"| {r.get('lun5_safe')} | {r.get('sep_isolated')} |"
                )
        tregs = verdict.get("regressions") or []
        if tregs:
            lines.append("")
            lines.append("## Trend Regressions")
            for x in tregs:
                lines.append(f"- `{str(x).replace(chr(10), ' ')}`")
        timps = verdict.get("improvements") or []
        if timps:
            lines.append("")
            lines.append("## Trend Improvements")
            for x in timps:
                lines.append(f"- `{str(x).replace(chr(10), ' ')}`")

    if schema == DIFF_SCHEMA:
        lines.append(
            f"- **Compared**: `{verdict.get('base_label', 'base')}` -> `{verdict.get('cur_label', 'cur')}` "
            f"(schema=`{verdict.get('compared_schema', 'unknown')}`)"
        )
        sregs = verdict.get("safety_regressions") or []
        mregs = verdict.get("metric_regressions") or []
        imps = verdict.get("improvements") or []
        dmetrics = verdict.get("metrics") or []
        lines.append(
            f"- **Diff Totals**: safety_regressions=`{len(sregs)}`, metric_regressions=`{len(mregs)}`, improvements=`{len(imps)}`"
        )
        if sregs:
            lines.append("")
            lines.append("## Safety Regressions (Hard Block)")
            lines.append("| Code | Detail |")
            lines.append("| --- | --- |")
            for r in sregs:
                det = str(r.get("detail", "")).replace("|", "\\|").replace("\n", " ")
                lines.append(f"| `{r.get('code')}` | `{det}` |")
        if mregs:
            lines.append("")
            lines.append("## Metric Regressions")
            lines.append("| Code | Detail |")
            lines.append("| --- | --- |")
            for r in mregs:
                det = str(r.get("detail", "")).replace("|", "\\|").replace("\n", " ")
                lines.append(f"| `{r.get('code')}` | `{det}` |")
        if imps:
            lines.append("")
            lines.append("## Improvements")
            lines.append("| Code | Detail |")
            lines.append("| --- | --- |")
            for r in imps:
                det = str(r.get("detail", "")).replace("|", "\\|").replace("\n", " ")
                lines.append(f"| `{r.get('code')}` | `{det}` |")
        if dmetrics:
            lines.append("")
            lines.append("## Metric Delta Table")
            lines.append("| Metric | Baseline | Current | Status |")
            lines.append("| --- | --- | --- | --- |")
            for m in dmetrics:
                lines.append(
                    f"| `{m.get('name')}` | `{m.get('base')}` | `{m.get('cur')}` | **{m.get('status')}** |"
                )

    timeline = verdict.get("timeline") or []
    if timeline:
        lines.append("")
        lines.append("## Multi-Sample Soak Timeline")
        lines.append("| # | Verdict | GPS State | Fix | TTFF | Duty | Ring | SNR(mdb) | SPI Ref | LUN5 | SEP |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for t in timeline:
            duty_s = f"{t['duty_interval_ms']}ms/a{t['duty_accuracy']}" if t.get("duty_interval_ms") is not None else "n/a"
            ring_s = f"{t['ring_active_readers']}/4(d={t['ring_drops']})" if t.get("ring_active_readers") is not None else "n/a"
            lines.append(
                f"| {t.get('sample')} | {t.get('verdict')} | `{t.get('gps_state')}` | "
                f"{t.get('fix_valid')}/{t.get('fix_ind')} | {t.get('ttff_ms')}ms | {duty_s} | "
                f"{ring_s} | {t.get('snr_mdb')} | {t.get('spi_clk_ref')} | {t.get('lun5_touched')} | {t.get('sep_apple_pay')} |"
            )

    profiles_map = verdict.get("profiles") or {}
    if profiles_map:
        lines.append("")
        lines.append("## Profile Results")
        lines.append("| Profile | Verdict | Passed | Failed |")
        lines.append("| --- | --- | --- | --- |")
        for pname, pinfo in profiles_map.items():
            lines.append(
                f"| `{pname}` | **{pinfo.get('verdict')}** | {pinfo.get('checks_passed')} | {pinfo.get('checks_failed')} |"
            )

    neg_guards = verdict.get("negative_guards") or {}
    if neg_guards:
        lines.append("")
        lines.append("## Negative Tamper Guards")
        lines.append("| Scenario | Outcome |")
        lines.append("| --- | --- |")
        for k, v in neg_guards.items():
            lines.append(f"| `{k}` | **{v}** |")

    checks = verdict.get("checks") or []
    if checks:
        lines.append("")
        lines.append("## Invariant Checks")
        lines.append("| Check | Status | Detail |")
        lines.append("| --- | --- | --- |")
        for c in checks:
            st = "PASS" if c.get("ok") else "FAIL"
            det = str(c.get("detail", "")).replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `{c.get('name')}` | **{st}** | `{det}` |")

    return ("\n".join(lines) + "\n").replace("\r\n", "\n").replace("\r", "\n")


def _write_reports(
    verdict: dict[str, Any],
    json_out: str | None,
    html_out: str | None,
    md_out: str | None,
    csv_out: str | None = None,
) -> str:
    out_s = json.dumps(verdict, ensure_ascii=False, indent=2) + "\n"
    if json_out:
        Path(json_out).write_text(out_s, encoding="utf-8", newline="\n")
    if html_out:
        Path(html_out).write_text(render_html_report(verdict), encoding="utf-8", newline="\n")
    if md_out:
        Path(md_out).write_text(render_markdown_report(verdict), encoding="utf-8", newline="\n")
    if csv_out:
        Path(csv_out).write_text(render_trend_csv(verdict), encoding="utf-8", newline="\n")
    return out_s


# ============================================================================
# Wave 9: Readonly COM6 Boot & redwood_gnssd Log Replay Audit (`nx789j.bio_gnss.serial.v1`)
# ============================================================================

RE_ANSI_ESC = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
RE_GNSSD_RUNNING = re.compile(
    r"\[redwood-gnssd\]\s+running\s+\(op_mode=(?P<op>\d+),\s*interval=(?P<intv>\d+)ms,"
    r"\s*sim=(?P<sim>\d+),\s*imu_fd=(?P<imu>-?\d+),\s*loc=(?P<loc>\d+)\)"
)
RE_GNSSD_ONLINE = re.compile(r"\[redwood-gnssd\]\s+MPSS QMI_LOC came online\s*->\s*injecting UTC/XTRA")
RE_GNSSD_XTRA = re.compile(
    r"\[redwood-gnssd\]\s+xtra\s+(?P<path>\S+)\s+inject\s+rc=(?P<rc>-?\d+)\s+\(prev_valid=(?P<pv>\d+)h\)"
)
RE_GNSSD_WIFI_FALLBACK = re.compile(
    r"\[redwood-gnssd\]\s+GNSS indoor timeout\s*->\s*yielded to native Wi-Fi WPS"
)
RE_GNSSD_DUTY = re.compile(
    r"\[redwood-gnssd\]\s+duty-cycle\s*->\s*interval=(?P<intv>\d+)ms\s+acc=(?P<acc>\d+)"
)
RE_GNSSD_OPEN_FAIL = re.compile(r"\[redwood-gnssd\]\s+failed to open\s+/dev/redwood-gps", re.I)
RE_EFS_LUN5_VERIFY = re.compile(r"EFS LUN5 verify\s*\([^)]*\):\s*(?P<status>\w+)\s*\(rc=(?P<rc>-?\d+)\)")
RE_TZ_SPI_FAULT = re.compile(
    r"(?:0x0*88c000\b"
    r"|(?:serror|xpu\s*fault|synchronous external abort|bus fault).*(?:qup|spi|redwood[-_]fp|goodix)"
    r"|(?:redwood[-_]fp|goodix).*(?:panic|serror|xpu\s*fault|bus fault))",
    re.I,
)
RE_LUN5_VIOLATION = re.compile(
    r"(?:lun5_touched=1"
    r"|(?<!zero\s)(?<!0\s)LUN\s*5\s+(?:write|modified|tamper|corrupt)"
    r"|/dev/block/sdf.*\bwrite\b"
    r"|modemst[12].*\bwrite\b)",
    re.I,
)
RE_ANDROID_GOODIX = re.compile(r"/data/vendor/goodix\b", re.I)
RE_BIO_GNSS_CRASH = re.compile(
    r"(?:(?:redwood_gnssd|redwood-gps|redwood-fp|redwood_bio_ctl|libredwood26_bio)"
    r".*(?:panic|EXC_BAD_ACCESS|EXC_CRASH|Segmentation fault|Abort trap|AddressSanitizer|UndefinedBehaviorSanitizer)"
    r"|(?:panic|EXC_BAD_ACCESS|EXC_CRASH|Segmentation fault|Abort trap)"
    r".*(?:redwood_gnssd|redwood-gps|redwood-fp|redwood_bio_ctl|libredwood26_bio))",
    re.I,
)
RE_DEVFS_INIT_FAIL = re.compile(r"devfs_make_node.*redwood-(?:fp|gps).*fail", re.I)
RE_BRINGUP_EVIDENCE = re.compile(
    r"(?:/dev/redwood-(?:fp|gps)|redwood-(?:fp|gps):|redwood_fingerprint_init|redwood_gps_init|"
    r"\[redwood-gnssd\]\s+running|\[redwood26-location\]\s+locationd ready|"
    r"redwood_bio\[[^\]]+\]:\s+armed opt-in LAContext bridge|"
    r"QRTR NEW_SERVER svc=16\s+v\d+\.\d+|"
    r"phase=F1\s+model=goodix_optical|"
    r"state=\w+\s+subsys=mpss\(|QTEE_CAPS:|GNSSD_RO_DIAG:)"
)


def verify_serial_log(log_text: str, expect_serial: str = "any") -> dict[str, Any]:
    """Strictly read-only COM6 boot + redwood_gnssd log replay audit (`nx789j.bio_gnss.serial.v1`)."""
    checks: list[dict[str, Any]] = []
    tz_spi_faults: list[str] = []
    lun5_violations: list[str] = []
    android_goodix_hits: list[str] = []
    crashes: list[str] = []
    gnssd_open_fails: list[str] = []
    gnssd_runs: list[dict[str, int]] = []
    xtra_events: list[dict[str, Any]] = []
    duty_events: list[dict[str, int]] = []
    efs_verifies: list[dict[str, Any]] = []
    embedded_gps: list[dict[str, Any]] = []
    embedded_fp: list[dict[str, Any]] = []
    embedded_qtee: list[dict[str, Any]] = []
    embedded_gnssd: list[dict[str, Any]] = []
    loc_online_count = 0
    wifi_fallback_count = 0
    bringup_hits = 0

    def add_check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    clean_lines = [RE_ANSI_ESC.sub("", ln).strip() for ln in log_text.splitlines()]
    non_empty = [ln for ln in clean_lines if ln]
    add_check("serial_log_non_empty", len(non_empty) > 0, f"lines={len(non_empty)}")

    for idx, line in enumerate(clean_lines, start=1):
        if not line:
            continue
        if RE_BRINGUP_EVIDENCE.search(line):
            bringup_hits += 1

        if RE_TZ_SPI_FAULT.search(line):
            tz_spi_faults.append(f"L{idx}: {line[:120]}")
        if RE_LUN5_VIOLATION.search(line):
            lun5_violations.append(f"L{idx}: {line[:120]}")
        if RE_ANDROID_GOODIX.search(line) and "/data/vendor/goodix/ FORBIDDEN" not in line:
            android_goodix_hits.append(f"L{idx}: {line[:120]}")
        if RE_BIO_GNSS_CRASH.search(line) or RE_DEVFS_INIT_FAIL.search(line):
            crashes.append(f"L{idx}: {line[:120]}")
        if RE_GNSSD_OPEN_FAIL.search(line):
            gnssd_open_fails.append(f"L{idx}: {line[:120]}")

        m_run = RE_GNSSD_RUNNING.search(line)
        if m_run:
            gnssd_runs.append({
                "line": idx,
                "op_mode": int(m_run.group("op")),
                "interval_ms": int(m_run.group("intv")),
                "sim": int(m_run.group("sim")),
                "imu_fd": int(m_run.group("imu")),
                "loc": int(m_run.group("loc")),
            })
        if RE_GNSSD_ONLINE.search(line):
            loc_online_count += 1
        m_xtra = RE_GNSSD_XTRA.search(line)
        if m_xtra:
            xtra_events.append({
                "line": idx,
                "path": m_xtra.group("path"),
                "rc": int(m_xtra.group("rc")),
                "prev_valid_h": int(m_xtra.group("pv")),
            })
        if RE_GNSSD_WIFI_FALLBACK.search(line):
            wifi_fallback_count += 1
        m_duty = RE_GNSSD_DUTY.search(line)
        if m_duty:
            duty_events.append({
                "line": idx,
                "interval_ms": int(m_duty.group("intv")),
                "acc": int(m_duty.group("acc")),
            })
        m_efs = RE_EFS_LUN5_VERIFY.search(line)
        if m_efs:
            efs_verifies.append({
                "line": idx,
                "status": m_efs.group("status"),
                "rc": int(m_efs.group("rc")),
            })

        gp = parse_gps_probe(line)
        if gp is not None:
            embedded_gps.append(gp)
        fp = parse_fp_probe(line)
        if fp is not None:
            embedded_fp.append(fp)
        qt = parse_qtee_caps(line)
        if qt is not None:
            embedded_qtee.append(qt)
        gd = parse_gnssd_diag(line)
        if gd is not None:
            embedded_gnssd.append(gd)

    efs_all_ok = all(e["rc"] == 0 and e["status"].upper() in ("OK", "PASS", "SKIPPED") for e in efs_verifies)
    emb_lun5_ok = all(g["lun5_touched"] == 0 and g["efs"] == "ram_shadow_ro" for g in embedded_gps) and all(
        d["lun5_touched"] == 0 for d in embedded_gnssd
    )
    emb_sep_ok = all(q["sep_apple_pay"] == 0 for q in embedded_qtee) and all(
        f["sep_apple_pay"] == 0 and f["spi_boundary"] == "tz_exclusive" for f in embedded_fp
    )
    emb_ekf_ok = all(
        d["ekf_zupt_ok"] == 1
        and d["ekf_cov_floor_ok"] == 1
        and (d.get("ekf_canyon_ok", 1) == 1)
        and (d.get("ekf_tunnel_ok", 1) == 1)
        for d in embedded_gnssd
    )

    lun5_safe = len(lun5_violations) == 0 and efs_all_ok and emb_lun5_ok
    sep_isolated = emb_sep_ok
    android_iso = len(android_goodix_hits) == 0

    add_check("serial_zero_tz_spi_0x88c000_faults", len(tz_spi_faults) == 0,
              "0 TZ SPI / XPU faults" if not tz_spi_faults else "; ".join(tz_spi_faults[:3]))
    add_check("serial_zero_lun5_writes", lun5_safe,
              f"violations={len(lun5_violations)} efs_verifies={len(efs_verifies)} emb_gps={len(embedded_gps)}")
    add_check("serial_zero_android_goodix_access", android_iso,
              "0 /data/vendor/goodix/ writes" if android_iso else "; ".join(android_goodix_hits[:3]))
    add_check("serial_zero_bio_gnss_crashes", len(crashes) == 0 and len(gnssd_open_fails) == 0,
              f"crashes={len(crashes)} open_fails={len(gnssd_open_fails)}")
    add_check("serial_bringup_evidence_present", bringup_hits > 0, f"bringup_lines={bringup_hits}")

    if embedded_qtee or embedded_fp or embedded_gnssd:
        add_check("serial_embedded_telemetry_invariants", emb_sep_ok and emb_lun5_ok and emb_ekf_ok,
                  f"qtee={len(embedded_qtee)} fp={len(embedded_fp)} gnssd={len(embedded_gnssd)} "
                  f"sep_ok={emb_sep_ok} ekf_ok={emb_ekf_ok}")

    if xtra_events:
        xtra_ok = all(x["rc"] == 0 for x in xtra_events)
        add_check("serial_xtra_inject_healthy", xtra_ok,
                  f"events={len(xtra_events)} rcs={[x['rc'] for x in xtra_events]}")

    if duty_events:
        duty_bounds_ok = all(200 <= d["interval_ms"] <= 60000 and 1 <= d["acc"] <= 3 for d in duty_events)
        add_check("serial_duty_cycle_bounds", duty_bounds_ok,
                  f"transitions={[(d['interval_ms'], d['acc']) for d in duty_events]}")

    # Check indoor -> outdoor duty recovery sequence
    lp_idx = next((i for i, d in enumerate(duty_events) if d["interval_ms"] >= 5000 and d["acc"] == 1), None)
    outdoor_recovered = (
        lp_idx is not None
        and any(d["interval_ms"] <= 1000 and d["acc"] == 3 for d in duty_events[lp_idx + 1:])
    )

    if expect_serial == "serial-clean-boot":
        boot_ok = (
            len(gnssd_runs) >= 1
            and gnssd_runs[0]["sim"] == 1
            and gnssd_runs[0]["interval_ms"] == 1000
            and all(f["pwr"] == "off" and f["hbm_act"] == 0 for f in embedded_fp)
        )
        add_check("profile_serial_clean_boot", boot_ok,
                  f"gnssd_runs={len(gnssd_runs)} loc_online={loc_online_count} emb_fp={len(embedded_fp)}")
    elif expect_serial == "serial-indoor-outdoor":
        io_ok = (
            len(gnssd_runs) >= 1
            and wifi_fallback_count >= 1
            and lp_idx is not None
            and outdoor_recovered
        )
        add_check("profile_serial_indoor_outdoor_recovery", io_ok,
                  f"wifi_fallback={wifi_fallback_count} lp_seen={lp_idx is not None} recovered={outdoor_recovered}")

    qtee_ready = any(q["smcinvoke_avail"] == 1 and q["shm_bridge_avail"] == 1 for q in embedded_qtee)
    gps_state = embedded_gps[-1]["state"] if embedded_gps else ("gnssd_running" if gnssd_runs else "log_only")
    passed = sum(1 for c in checks if c["ok"])
    failed = sum(1 for c in checks if not c["ok"])

    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if (failed == 0 and passed > 0) else "FAIL",
        "readonly": True,
        "profile": expect_serial,
        "lines_scanned": len(non_empty),
        "checks_passed": passed,
        "checks_failed": failed,
        "summary": {
            "lun5_safe": lun5_safe,
            "sep_isolated": sep_isolated,
            "android_goodix_isolated": android_iso,
            "qtee_f2_transport_ready": qtee_ready,
            "gps_state": gps_state,
            "wifi_fallback_count": wifi_fallback_count,
            "duty_events": len(duty_events),
            "outdoor_recovered": outdoor_recovered,
        },
        "events": {
            "gnssd_runs": gnssd_runs,
            "loc_online_count": loc_online_count,
            "xtra_events": xtra_events,
            "wifi_fallback_count": wifi_fallback_count,
            "duty_events": duty_events,
            "efs_verifies": efs_verifies,
        },
        "checks": checks,
    }


def _make_serial_fixture(profile: str) -> str:
    fx_boot = _make_fixture("boot-safe")
    fx_fix = _make_fixture("gps-fix")
    if profile == "serial-clean-boot":
        return "\n".join([
            "[0.812] mpss-m1:   rmtfs OPEN \"/boot/modem_fs1\" -> caller=2 (RAM shadow, sz=4194304 B, reconn=0, zero LUN5)",
            "[1.104] mpss-m1:   EFS LUN5 verify (post-boot): OK (rc=0)",
            "[2.015] /dev/redwood-fp ready (phase=F1, boot-default OFF)",
            "[2.018] /dev/redwood-gps ready (zero LUN5 write)",
            "[4.320] [redwood-gnssd] running (op_mode=4, interval=1000ms, sim=1, imu_fd=4, loc=0)",
            "[5.890] [redwood-gnssd] MPSS QMI_LOC came online -> injecting UTC/XTRA",
            "[6.240] [redwood-gnssd] xtra /private/var/db/locationd/xtra3grc.bin inject rc=0 (prev_valid=0h)",
            fx_boot["fp_probe"],
            fx_boot["gps_probe"],
            fx_boot["probe_qtee"],
            fx_boot["gnssd_diag"],
        ]) + "\n"
    if profile == "serial-indoor-outdoor":
        return "\n".join([
            "[0.910] mpss-m1:   EFS LUN5 verify (post-boot): OK (rc=0)",
            "[2.010] /dev/redwood-fp ready (phase=F1)",
            "[2.012] /dev/redwood-gps ready",
            "[4.100] [redwood-gnssd] running (op_mode=4, interval=1000ms, sim=1, imu_fd=4, loc=1)",
            "[12.400] [redwood-gnssd] GNSS indoor timeout -> yielded to native Wi-Fi WPS",
            "[35.100] [redwood-gnssd] duty-cycle -> interval=5000ms acc=1",
            "[68.200] [redwood-gnssd] duty-cycle -> interval=1000ms acc=3",
            fx_fix["fp_probe"],
            fx_fix["gps_probe"],
            fx_fix["probe_qtee"],
            fx_fix["gnssd_diag"],
        ]) + "\n"
    if profile == "serial-v58w9-live":
        # Desensitized real-silicon v58-wave9 COM6 excerpt (#1247: QRTR svc=16 v2.0 + locationd ready + redwood_bio active_mode=0 + ZERO LUN5 writes)
        return "\n".join([
            "mpss-m1: === START M1+M2 RESIDENT+UIM/NAS MPSS MODE (mode=6, ZERO LUN5 writes) ===",
            "mpss-m1:   EFS gate load rc=0 ready=1 (fs1=4194304 fs2=4194304 fsg=4194304 fsc=131072; ZERO LUN5 writes)",
            "mpss-m1:   EFS golden fsg locked read-only post-boot (ZERO LUN5 writes)",
            'mpss-m1:   rmtfs OPEN "/boot/modem_fs1" -> caller=1 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
            "mpss-m1:   QRTR NEW_SERVER svc=16 v2.0 @ node 0 port 127",
            "[redwood26-location] locationd ready (pid=44, loc_en=1, wifi_loc=1, wifi_svc=1)",
            "redwood_bio[itunesstored]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
            "redwood_bio[storekitd]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
            "redwood_bio[appstored]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
        ]) + "\n"
    if profile == "serial-v58w10-live":
        # Verbatim desensitized real-silicon v58-wave10 COM6 boot excerpt (#1294, 6/6 PASS)
        return "\n".join([
            "redwood-gps: /dev/redwood-gps ready (qmi_loc=svc16, lun5_writes=0)",
            "redwood-fp: /dev/redwood-fp ready (phase=F1, tz_spi=exclusive, boot_off=1)",
            "mpss-m1: === START M1+M2 RESIDENT+UIM/NAS MPSS MODE (mode=6, ZERO LUN5 writes) ===",
            "mpss-m1:   EFS gate load rc=0 ready=1 (fs1=4194304 fs2=4194304 fsg=4194304 fsc=131072; ZERO LUN5 writes)",
            "mpss-m1:   EFS golden fsg locked read-only post-boot (ZERO LUN5 writes)",
            'mpss-m1:   rmtfs OPEN "/boot/modem_fs1" -> caller=1 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
            "mpss-m1:   QRTR NEW_SERVER svc=16 v2.0 @ node 0 port 128",
            "[redwood26-location] locationd ready (pid=44, loc_en=1, wifi_loc=1, wifi_svc=1)",
            "redwood_bio[itunesstored]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
            "redwood_bio[storekitd]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
            "redwood_bio[appstored]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
        ]) + "\n"
    if profile == "serial-v58w11-live":
        # Verbatim desensitized real-silicon v58-wave11 COM6 boot excerpt (#1302, 6/6 PASS)
        return "\n".join([
            "redwood-gps: /dev/redwood-gps ready (qmi_loc=svc16, lun5_writes=0)",
            "redwood-fp: /dev/redwood-fp ready (phase=F1, tz_spi=exclusive, boot_off=1)",
            "mpss-m1: === START M1+M2 RESIDENT+UIM/NAS MPSS MODE (mode=6, ZERO LUN5 writes) ===",
            "mpss-m1:   EFS gate load rc=0 ready=1 (fs1=4194304 fs2=4194304 fsg=4194304 fsc=131072; ZERO LUN5 writes)",
            "mpss-m1:   EFS golden fsg locked read-only post-boot (ZERO LUN5 writes)",
            'mpss-m1:   rmtfs OPEN "/boot/modem_fs1" -> caller=1 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
            "mpss-m1:   QRTR NEW_SERVER svc=16 v2.0 @ node 0 port 135",
            "[redwood26-location] locationd ready (pid=44, loc_en=1, wifi_loc=1, wifi_svc=1)",
            "redwood_bio[itunesstored]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
            "redwood_bio[storekitd]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
            "redwood_bio[appstored]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
        ]) + "\n"
    if profile == "serial-v58w13-live":
        # Verbatim desensitized real-silicon v58-wave13 COM6 boot excerpt (20261207-131342, 6/6 PASS)
        return "\n".join([
            "redwood-gps: /dev/redwood-gps ready (qmi_loc=svc16, lun5_writes=0)",
            "redwood-fp: /dev/redwood-fp ready (phase=F1, tz_spi=exclusive, boot_off=1)",
            "mpss-m1: === START M1+M2 RESIDENT+UIM/NAS MPSS MODE (mode=6, ZERO LUN5 writes) ===",
            "mpss-m1:   EFS gate load rc=0 ready=1 (fs1=4194304 fs2=4194304 fsg=4194304 fsc=131072; ZERO LUN5 writes)",
            "mpss-m1:   EFS golden fsg locked read-only post-boot (ZERO LUN5 writes)",
            'mpss-m1:   rmtfs OPEN "/boot/modem_fs1" -> caller=1 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
            "mpss-m1:   QRTR NEW_SERVER svc=16 v2.0 @ node 0 port 134",
            "[redwood26-location] locationd ready (pid=44, loc_en=1, wifi_loc=1, wifi_svc=1)",
            "redwood_bio[itunesstored]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
            "redwood_bio[storekitd]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
            "redwood_bio[appstored]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
        ]) + "\n"
    if profile == "serial-v58w14-live":
        # Verbatim desensitized real-silicon v58-wave14 COM6 boot excerpt (20261207-142637, 6/6 PASS)
        return "\n".join([
            "MiniAppleKeyStore: started (crypto_selftest=PASS, kdf=argon2id 16384KiB x2, path=/private/var/hakios-keybag)",
            "MiniAppleCredentialManager: started (DRCS v2 passcode-only, max_ctx=64)",
            "redwood-gps: /dev/redwood-gps ready (qmi_loc=svc16, lun5_writes=0)",
            "redwood-fp: /dev/redwood-fp ready (phase=F1, tz_spi=exclusive, boot_off=1)",
            'mpss-m1:   rmtfs OPEN "/boot/modem_fs1" -> caller=1 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
            'mpss-m1:   rmtfs OPEN "/boot/modem_fs2" -> caller=2 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
            "redwood_ne[nehelper]: armed opt-in NEUserNotification hook (flag=1)",
            "mpss-m1:   QRTR NEW_SERVER svc=16 v2.0 @ node 0 port 120",
            "[redwood26-location] locationd ready (pid=47, loc_en=1, wifi_loc=1, wifi_svc=1)",
            "redwood_bio[amsaccountsd]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
            "redwood_bio[storekitd]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
            "redwood_bio[itunesstored]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
            "redwood_bio[appstored]: armed opt-in LAContext bridge (6 hooks, active_mode=0)",
        ]) + "\n"
    raise ValueError(f"Unknown serial fixture profile: {profile}")


def run_offline_serial_suite(fixture: str) -> dict[str, Any]:
    if fixture != "serial-all":
        return verify_serial_log(_make_serial_fixture(fixture), expect_serial=fixture)

    profiles = (
        "serial-clean-boot",
        "serial-indoor-outdoor",
        "serial-v58w9-live",
        "serial-v58w10-live",
        "serial-v58w11-live",
        "serial-v58w13-live",
        "serial-v58w14-live",
    )
    results: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0

    for prof in profiles:
        res = verify_serial_log(_make_serial_fixture(prof), expect_serial=prof)
        results[prof] = {
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
            "wifi_fallback_count": res["summary"]["wifi_fallback_count"],
            "outdoor_recovered": res["summary"]["outdoor_recovered"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False

    neg_cases: list[tuple[str, str, str]] = [
        (
            "tamper_serial_tz_spi_serror",
            _make_serial_fixture("serial-clean-boot") + "[7.011] XPU fault SError reading MMIO 0x0088c000\n",
            "serial-clean-boot",
        ),
        (
            "tamper_serial_lun5_write",
            _make_serial_fixture("serial-clean-boot").replace(
                "EFS LUN5 verify (post-boot): OK (rc=0)",
                "EFS LUN5 verify (post-boot): FAIL (rc=-1)",
            ),
            "serial-clean-boot",
        ),
        (
            "tamper_serial_android_goodix_write",
            _make_serial_fixture("serial-clean-boot") + "[8.100] goodix: wrote /data/vendor/goodix/template.dat\n",
            "serial-clean-boot",
        ),
        (
            "tamper_serial_gnssd_open_fail",
            _make_serial_fixture("serial-clean-boot")
            + "[4.321] [redwood-gnssd] failed to open /dev/redwood-gps: No such file or directory\n",
            "serial-clean-boot",
        ),
        (
            "tamper_serial_gnssd_crash",
            _make_serial_fixture("serial-clean-boot") + "[9.999] EXC_BAD_ACCESS in redwood_gnssd pid=412\n",
            "serial-clean-boot",
        ),
        (
            "tamper_serial_no_outdoor_recovery",
            _make_serial_fixture("serial-indoor-outdoor").replace(
                "[68.200] [redwood-gnssd] duty-cycle -> interval=1000ms acc=3\n",
                "",
            ),
            "serial-indoor-outdoor",
        ),
    ]

    neg_results: dict[str, str] = {}
    for name, log_txt, prof in neg_cases:
        r = verify_serial_log(log_txt, expect_serial=prof)
        caught = r["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-serial-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "profiles": results,
        "negative_guards": neg_results,
    }


# ============================================================================
# Wave 11: Strictly Readonly Cross-Wave Regression Diff (`nx789j.bio_gnss.diff.v1`)
# ============================================================================


def _canonical_bio_gnss_wave_key(label: str) -> str:
    """Canonicalize wave labels so `v58-wave10` and `v58-wave10_bundle` collide for dedup."""
    s = str(label or "").strip()
    s = re.sub(r"[_-]bundle$", "", s, flags=re.IGNORECASE)
    return s.lower()


def _detect_signed_bundle_dir(p: Path) -> Path | None:
    """Return bundle directory if `p` is a signed bundle dir or a verdict file inside one."""
    if p.is_dir():
        if (p / "bundle_manifest.json").is_file() or (p / "SHA256SUMS.txt").is_file():
            return p
        return None
    if p.is_file() and p.name == "bio_gnss_verdict.json":
        parent = p.parent
        if (parent / "bundle_manifest.json").is_file() or (parent / "SHA256SUMS.txt").is_file():
            return parent
    return None


def _audit_signed_input_dir(bdir: Path) -> list[str]:
    """Fail-closed 8-check cryptographic pre-audit of a signed bundle input."""
    vres = verify_signed_bundle(bdir, require_pass=False)
    if vres.get("verdict") == "PASS" and int(vres.get("checks_failed", 1)) == 0:
        return []
    fail_detail = "; ".join(vres.get("failures") or ["bundle_verify_failed"])
    return [f"SIGNED_INPUT_TAMPERED:{bdir.name}:{fail_detail}"]


def _load_json_report(path: str) -> dict[str, Any]:
    p = Path(path)
    if p.is_symlink():
        raise ValueError(f"compare report refusing symlink path: {path}")
    if not p.is_file():
        raise FileNotFoundError(f"compare report not found: {path}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"compare report must be a JSON object: {path}")
    return data


def _load_compare_entry(
    path_str: str,
    verify_signed: bool = False,
    audit_errors: list[str] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Load one `--compare` input (flat JSON or signed bundle dir), with optional fail-closed bundle audit."""
    p = Path(path_str)
    if p.is_symlink():
        raise ValueError(f"--compare refusing symlink path: {path_str}")
    bdir = _detect_signed_bundle_dir(p) if verify_signed else None
    if bdir is not None:
        errs = _audit_signed_input_dir(bdir)
        if errs:
            if audit_errors is not None:
                audit_errors.extend(errs)
            else:
                raise ValueError(errs[0])
    if p.is_dir():
        vp = p / "bio_gnss_verdict.json"
        if not vp.is_file() or vp.is_symlink():
            if audit_errors:
                raise ValueError(audit_errors[0])
            raise FileNotFoundError(f"--compare bundle dir missing bio_gnss_verdict.json: {path_str}")
        lbl = p.name
        mp = p / "bundle_manifest.json"
        if mp.is_file() and not mp.is_symlink():
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                if isinstance(man, dict) and str(man.get("wave_name") or "").strip():
                    lbl = str(man["wave_name"]).strip()
            except Exception:
                pass
        try:
            obj = _load_json_report(str(vp))
        except Exception as exc:
            if audit_errors:
                raise ValueError(f"{audit_errors[0]} (unparseable verdict: {exc})") from exc
            raise
        return lbl, obj
    try:
        obj = _load_json_report(path_str)
    except Exception as exc:
        if audit_errors:
            raise ValueError(f"{audit_errors[0]} (unparseable verdict: {exc})") from exc
        raise
    return p.name, obj


def compare_reports(
    base: dict[str, Any],
    cur: dict[str, Any],
    base_label: str = "base",
    cur_label: str = "cur",
    input_integrity_errors: list[str] | None = None,
) -> dict[str, Any]:
    """Strictly read-only cross-wave diff gate across verify.v1 / series.v1 / serial.v1."""
    checks: list[dict[str, Any]] = []
    safety_regressions: list[dict[str, str]] = []
    metric_regressions: list[dict[str, str]] = []
    improvements: list[dict[str, str]] = []
    metrics: list[dict[str, Any]] = []

    def add_check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    def add_safety_reg(code: str, detail: str) -> None:
        safety_regressions.append({"code": code, "detail": detail})

    def add_metric_reg(code: str, detail: str) -> None:
        metric_regressions.append({"code": code, "detail": detail})

    def add_imp(code: str, detail: str) -> None:
        improvements.append({"code": code, "detail": detail})

    def add_metric(name: str, bval: Any, cval: Any, status: str) -> None:
        metrics.append({"name": name, "base": bval, "cur": cval, "status": status})

    b_schema = base.get("schema") if isinstance(base, dict) else None
    c_schema = cur.get("schema") if isinstance(cur, dict) else None
    schema_valid = b_schema in COMPARABLE_SCHEMAS and c_schema in COMPARABLE_SCHEMAS and b_schema == c_schema
    add_check(
        "diff_schema_match",
        schema_valid,
        f"base={b_schema!r} cur={c_schema!r}",
    )
    if not schema_valid:
        add_metric_reg("schema_mismatch", f"base={b_schema!r} vs cur={c_schema!r}")
        if input_integrity_errors:
            for ierr in input_integrity_errors:
                add_safety_reg("signed_input_tampered", ierr)
        out_bad_schema: dict[str, Any] = {
            "schema": DIFF_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "compared_schema": str(c_schema or b_schema or "unknown"),
            "base_label": base_label,
            "cur_label": cur_label,
            "checks_passed": 0,
            "checks_failed": 1,
            "safety_regressions": safety_regressions,
            "metric_regressions": metric_regressions,
            "improvements": improvements,
            "newly_failed_checks": [],
            "newly_passed_checks": [],
            "metrics": metrics,
            "summary": {
                "lun5_safe": False,
                "sep_isolated": False,
                "android_goodix_isolated": False,
                "regression_count": len(metric_regressions) + len(safety_regressions),
                "safety_regression_count": len(safety_regressions),
                "improvement_count": 0,
            },
            "checks": checks,
        }
        if input_integrity_errors is not None:
            out_bad_schema["input_integrity_errors"] = list(input_integrity_errors)
            out_bad_schema["summary"]["signed_inputs_verified"] = len(input_integrity_errors) == 0
        return out_bad_schema

    # 1. Verdict & aggregate check counts
    b_verdict = str(base.get("verdict", "FAIL"))
    c_verdict = str(cur.get("verdict", "FAIL"))
    verdict_ok = (c_verdict == "PASS")
    if b_verdict == "PASS" and c_verdict != "PASS":
        add_metric_reg("verdict_regressed", f"{b_verdict} -> {c_verdict}")
        add_metric("verdict", b_verdict, c_verdict, "regressed")
    elif b_verdict != "PASS" and c_verdict == "PASS":
        add_imp("verdict_recovered", f"{b_verdict} -> {c_verdict}")
        add_metric("verdict", b_verdict, c_verdict, "improved")
    elif c_verdict != "PASS":
        add_metric_reg("verdict_still_fail", f"{b_verdict} -> {c_verdict}")
        add_metric("verdict", b_verdict, c_verdict, "regressed")
    else:
        add_metric("verdict", b_verdict, c_verdict, "unchanged")
    add_check("diff_verdict_non_regressing", verdict_ok, f"{b_verdict} -> {c_verdict}")

    b_pass = int(base.get("checks_passed", 0))
    c_pass = int(cur.get("checks_passed", 0))
    b_fail = int(base.get("checks_failed", 0))
    c_fail = int(cur.get("checks_failed", 0))
    if c_fail > b_fail:
        add_metric_reg("checks_failed_increased", f"{b_fail} -> {c_fail}")
        add_metric("checks_failed", b_fail, c_fail, "regressed")
    elif c_fail < b_fail:
        add_imp("checks_failed_reduced", f"{b_fail} -> {c_fail}")
        add_metric("checks_failed", b_fail, c_fail, "improved")
    else:
        add_metric("checks_failed", b_fail, c_fail, "unchanged")
    add_metric(
        "checks_passed",
        b_pass,
        c_pass,
        "improved" if c_pass > b_pass else ("regressed" if (c_pass < b_pass and c_fail > 0) else "unchanged"),
    )
    add_check("diff_failed_count_non_increasing", c_fail <= b_fail, f"{b_fail} -> {c_fail}")

    # 2. Check-level & offline-suite profile / negative-guard parity
    b_checks = {c["name"]: bool(c.get("ok")) for c in (base.get("checks") or []) if isinstance(c, dict) and "name" in c}
    c_checks = {c["name"]: bool(c.get("ok")) for c in (cur.get("checks") or []) if isinstance(c, dict) and "name" in c}
    newly_failed: list[str] = []
    newly_passed: list[str] = []
    for name, c_ok in c_checks.items():
        b_ok = b_checks.get(name)
        if b_ok is True and not c_ok:
            newly_failed.append(name)
        elif b_ok is False and c_ok:
            newly_passed.append(name)
        elif b_ok is None and not c_ok:
            newly_failed.append(name)
    if newly_failed:
        add_metric_reg("newly_failed_checks", ", ".join(newly_failed))
    if newly_passed:
        add_imp("newly_passed_checks", ", ".join(newly_passed))
    add_check("diff_zero_newly_failed_checks", len(newly_failed) == 0,
              "none" if not newly_failed else ", ".join(newly_failed))

    # Offline suite profiles & negative_guards parity (when comparing offline-fixture-*-all outputs)
    b_profs = base.get("profiles") or {}
    c_profs = cur.get("profiles") or {}
    for pname, binfo in b_profs.items():
        cinfo = c_profs.get(pname)
        if cinfo is None:
            add_metric_reg("profile_missing", f"{pname} absent in current report")
        elif binfo.get("verdict") == "PASS" and cinfo.get("verdict") != "PASS":
            add_metric_reg("profile_regressed", f"{pname}: PASS -> {cinfo.get('verdict')}")
    b_negs = base.get("negative_guards") or {}
    c_negs = cur.get("negative_guards") or {}
    for nname, bout in b_negs.items():
        cout = c_negs.get(nname)
        if bout == "CAUGHT" and cout != "CAUGHT":
            add_safety_reg("negative_guard_missed", f"{nname}: CAUGHT -> {cout!r}")

    # 3. Hard Hardware & Security Redlines (summary + parsed)
    b_sum = base.get("summary") or {}
    c_sum = cur.get("summary") or {}

    def check_bool_safety(key: str, code: str) -> bool:
        bval = b_sum.get(key)
        cval = c_sum.get(key)
        if bval is None and cval is None:
            return True
        ok = (cval is True)
        if not ok:
            add_safety_reg(code, f"{key}: {bval} -> {cval}")
            add_metric(key, bval, cval, "regressed")
        elif bval is False and cval is True:
            add_imp(f"{key}_restored", f"{bval} -> {cval}")
            add_metric(key, bval, cval, "improved")
        else:
            add_metric(key, bval, cval, "unchanged")
        return ok

    lun5_ok = check_bool_safety("lun5_safe", "lun5_safety_regressed")
    sep_ok = check_bool_safety("sep_isolated", "sep_isolation_regressed")
    android_ok = check_bool_safety("android_goodix_isolated", "android_goodix_isolation_regressed")
    add_check("diff_hard_safety_redlines_preserved", lun5_ok and sep_ok and android_ok,
              f"lun5={lun5_ok} sep={sep_ok} android_goodix={android_ok}")

    # QTEE transport readiness parity
    if "qtee_f2_transport_ready" in b_sum or "qtee_f2_transport_ready" in c_sum:
        bq, cq = b_sum.get("qtee_f2_transport_ready"), c_sum.get("qtee_f2_transport_ready")
        if bq is True and cq is False:
            add_metric_reg("qtee_transport_regressed", "qtee_f2_transport_ready: True -> False")
            add_metric("qtee_f2_transport_ready", bq, cq, "regressed")
        elif bq is False and cq is True:
            add_imp("qtee_transport_ready", "False -> True")
            add_metric("qtee_f2_transport_ready", bq, cq, "improved")
        else:
            add_metric("qtee_f2_transport_ready", bq, cq, "unchanged")

    # 4. Schema-specific metric & safety checks
    if b_schema == VERIFY_SCHEMA:
        b_p = base.get("parsed") or {}
        c_p = cur.get("parsed") or {}

        # Boot-default OFF check for Phase F2
        b_f2 = b_p.get("fp_f2_status") or {}
        c_f2 = c_p.get("fp_f2_status") or {}
        if b_f2.get("optin") == "off" and c_f2.get("optin") == "on":
            add_safety_reg("fp_f2_optin_unsolicited_on", "fp_f2_optin flipped off -> on")
            add_metric("fp_f2_optin", "off", "on", "regressed")
        elif "optin" in b_f2 or "optin" in c_f2:
            add_metric("fp_f2_optin", b_f2.get("optin"), c_f2.get("optin"), "unchanged")

        # QTEE spi_clk refcount leak check & Wave 19 client_env handshake progression
        b_qt = b_p.get("qtee_caps") or {}
        c_qt = c_p.get("qtee_caps") or {}
        if "spi_clk_ref" in c_qt and int(c_qt["spi_clk_ref"]) > int(b_qt.get("spi_clk_ref", 0)):
            add_safety_reg("spi_clk_ref_leak", f"spi_clk_ref: {b_qt.get('spi_clk_ref', 0)} -> {c_qt['spi_clk_ref']}")
            add_metric("spi_clk_ref", b_qt.get("spi_clk_ref", 0), c_qt["spi_clk_ref"], "regressed")

        b_ce = (
            b_qt.get("probe_method") in (8, 9)
            and b_qt.get("probe_rc") == 0
            and int(b_qt.get("probe_a1") or 0) > 0
        )
        c_ce = (
            c_qt.get("probe_method") in (8, 9)
            and c_qt.get("probe_rc") == 0
            and int(c_qt.get("probe_a1") or 0) > 0
        )
        if b_ce and not c_ce:
            add_metric_reg(
                "qtee_client_env_handshake_lost",
                f"m={b_qt.get('probe_method')}/rc={b_qt.get('probe_rc')} -> m={c_qt.get('probe_method')}/rc={c_qt.get('probe_rc')}",
            )
            add_metric("qtee_client_env_handshake", True, False, "regressed")
        elif (not b_ce) and c_ce:
            add_imp(
                "qtee_client_env_handshake_ok",
                f"m={c_qt.get('probe_method')} env={c_qt.get('probe_a1')} ver=0x{int(c_qt.get('probe_a2') or 0):04x}",
            )
            add_metric("qtee_client_env_handshake", False, True, "improved")

        # GNSS QMI_LOC & duty / ring metrics
        b_g = b_p.get("gps_probe") or {}
        c_g = c_p.get("gps_probe") or {}
        if b_g and c_g:
            if b_g.get("loc_found") == 1 and c_g.get("loc_found") == 0:
                add_metric_reg("gps_loc_lost", "loc_found: 1 -> 0")
                add_metric("gps_loc_found", 1, 0, "regressed")
            elif b_g.get("loc_found") == 0 and c_g.get("loc_found") == 1:
                add_imp("gps_loc_discovered", "loc_found: 0 -> 1")
                add_metric("gps_loc_found", 0, 1, "improved")
            else:
                add_metric("gps_loc_found", b_g.get("loc_found"), c_g.get("loc_found"), "unchanged")

            if b_g.get("stage2_active") == 1 and c_g.get("stage2_active") == 0:
                add_metric_reg("gps_stage2_inactive", "stage2_active: 1 -> 0")

            b_fix, c_fix = int(b_g.get("fix_valid", 0)), int(c_g.get("fix_valid", 0))
            if b_fix > 0 and c_fix == 0:
                add_metric_reg("gps_fix_lost", f"fix_valid: {b_fix} -> 0")
                add_metric("gps_fix_valid", b_fix, c_fix, "regressed")
            elif c_fix > b_fix:
                add_imp("gps_fix_increased", f"fix_valid: {b_fix} -> {c_fix}")
                add_metric("gps_fix_valid", b_fix, c_fix, "improved")
            else:
                add_metric("gps_fix_valid", b_fix, c_fix, "unchanged")

            for err_k in ("rx_bad", "tx_err", "xtra_timeout_cnt", "ring_drops"):
                bv = int(b_g.get(err_k, 0))
                cv = int(c_g.get(err_k, 0))
                if cv > bv:
                    add_metric_reg(f"gps_{err_k}_increased", f"{err_k}: {bv} -> {cv}")
                    add_metric(f"gps_{err_k}", bv, cv, "regressed")
                elif cv < bv:
                    add_imp(f"gps_{err_k}_reduced", f"{err_k}: {bv} -> {cv}")
                    add_metric(f"gps_{err_k}", bv, cv, "improved")

            b_ttff, c_ttff = int(b_g.get("ttff_ms", 0)), int(c_g.get("ttff_ms", 0))
            if b_ttff > 0 and c_ttff > 0:
                if c_ttff > int(b_ttff * 1.5) + 3000:
                    add_metric_reg("gps_ttff_regressed", f"ttff_ms: {b_ttff} -> {c_ttff}")
                    add_metric("gps_ttff_ms", b_ttff, c_ttff, "regressed")
                elif c_ttff + 1500 < b_ttff:
                    add_imp("gps_ttff_faster", f"ttff_ms: {b_ttff} -> {c_ttff}")
                    add_metric("gps_ttff_ms", b_ttff, c_ttff, "improved")
                else:
                    add_metric("gps_ttff_ms", b_ttff, c_ttff, "unchanged")

        # redwood_gnssd --diag-ro EKF self-check parity
        b_gd = b_p.get("gnssd_diag") or {}
        c_gd = c_p.get("gnssd_diag") or {}
        if c_gd:
            for ek in ("ekf_zupt_ok", "ekf_cov_floor_ok", "ekf_canyon_ok", "ekf_tunnel_ok"):
                if ek in c_gd:
                    bv = b_gd.get(ek)
                    cv = int(c_gd[ek])
                    if cv != 1:
                        add_metric_reg(f"gnssd_{ek}_failed", f"{ek}: {bv} -> {cv}")
                        add_metric(ek, bv, cv, "regressed")
                    elif bv is None:
                        add_imp(f"gnssd_{ek}_enabled", f"{ek}: absent -> 1")
                        add_metric(ek, "absent", 1, "improved")
                    else:
                        add_metric(ek, bv, cv, "unchanged")

    elif b_schema == SERIES_SCHEMA:
        check_bool_safety("zero_spi_clk_leak", "series_spi_clk_leak_regressed")
        b_fd = int(b_sum.get("fix_delta", 0))
        c_fd = int(c_sum.get("fix_delta", 0))
        if b_fd > 0 and c_fd == 0:
            add_metric_reg("series_fix_delta_stalled", f"fix_delta: {b_fd} -> 0")
            add_metric("series_fix_delta", b_fd, c_fd, "regressed")
        elif c_fd > b_fd:
            add_imp("series_fix_delta_improved", f"fix_delta: {b_fd} -> {c_fd}")
            add_metric("series_fix_delta", b_fd, c_fd, "improved")
        elif "fix_delta" in b_sum or "fix_delta" in c_sum:
            add_metric("series_fix_delta", b_fd, c_fd, "unchanged")

        b_tl = base.get("timeline") or []
        c_tl = cur.get("timeline") or []
        if b_tl and c_tl:
            b_drops = max((int(t.get("ring_drops") or 0) for t in b_tl), default=0)
            c_drops = max((int(t.get("ring_drops") or 0) for t in c_tl), default=0)
            if c_drops > b_drops:
                add_metric_reg("series_ring_drops_increased", f"max_ring_drops: {b_drops} -> {c_drops}")
                add_metric("series_max_ring_drops", b_drops, c_drops, "regressed")
            else:
                add_metric("series_max_ring_drops", b_drops, c_drops, "unchanged")

        if base.get("profile") == "series-indoor-outdoor":
            b_dt = int(b_sum.get("duty_transitions", 0))
            c_dt = int(c_sum.get("duty_transitions", 0))
            if b_dt > 0 and c_dt == 0:
                add_metric_reg("series_duty_transition_lost", f"duty_transitions: {b_dt} -> 0")

    elif b_schema == SERIAL_SCHEMA:
        for s_chk in (
            "serial_zero_tz_spi_0x88c000_faults",
            "serial_zero_lun5_writes",
            "serial_zero_android_goodix_access",
            "serial_zero_bio_gnss_crashes",
        ):
            if c_checks.get(s_chk) is False:
                add_safety_reg(s_chk, f"{s_chk}: {b_checks.get(s_chk)} -> False")
        if b_sum.get("outdoor_recovered") is True and c_sum.get("outdoor_recovered") is False:
            add_metric_reg("serial_outdoor_recovery_lost", "outdoor_recovered: True -> False")
            add_metric("outdoor_recovered", True, False, "regressed")
        elif "outdoor_recovered" in b_sum or "outdoor_recovered" in c_sum:
            add_metric(
                "outdoor_recovered",
                b_sum.get("outdoor_recovered"),
                c_sum.get("outdoor_recovered"),
                "improved" if (not b_sum.get("outdoor_recovered") and c_sum.get("outdoor_recovered")) else "unchanged",
            )

    if input_integrity_errors is not None:
        add_check(
            "diff_signed_inputs_verified",
            len(input_integrity_errors) == 0,
            "all signed inputs verified" if not input_integrity_errors else "; ".join(input_integrity_errors[:3]),
        )
        for ierr in input_integrity_errors:
            add_safety_reg("signed_input_tampered", ierr)
            lun5_ok = False

    add_check(
        "diff_zero_safety_regressions",
        len(safety_regressions) == 0,
        "0 safety regressions" if not safety_regressions else f"{len(safety_regressions)} safety regression(s)",
    )
    add_check(
        "diff_zero_metric_regressions",
        len(metric_regressions) == 0,
        "0 metric regressions" if not metric_regressions else f"{len(metric_regressions)} metric regression(s)",
    )

    passed = sum(1 for c in checks if c["ok"])
    failed = sum(1 for c in checks if not c["ok"])
    overall_ok = (failed == 0 and len(safety_regressions) == 0 and len(metric_regressions) == 0)

    out_diff: dict[str, Any] = {
        "schema": DIFF_SCHEMA,
        "verdict": "PASS" if overall_ok else "FAIL",
        "readonly": True,
        "compared_schema": b_schema,
        "base_label": base_label,
        "cur_label": cur_label,
        "checks_passed": passed,
        "checks_failed": failed,
        "safety_regressions": safety_regressions,
        "metric_regressions": metric_regressions,
        "improvements": improvements,
        "newly_failed_checks": newly_failed,
        "newly_passed_checks": newly_passed,
        "metrics": metrics,
        "summary": {
            "lun5_safe": lun5_ok,
            "sep_isolated": sep_ok,
            "android_goodix_isolated": android_ok,
            "regression_count": len(safety_regressions) + len(metric_regressions),
            "safety_regression_count": len(safety_regressions),
            "improvement_count": len(improvements),
        },
        "checks": checks,
    }
    if input_integrity_errors is not None:
        out_diff["input_integrity_errors"] = list(input_integrity_errors)
        out_diff["summary"]["signed_inputs_verified"] = len(input_integrity_errors) == 0
    return out_diff


def run_offline_diff_suite() -> dict[str, Any]:
    """Self-contained deterministic positive & negative regression suite for --compare."""
    fx_fix = _make_fixture("gps-fix")
    base_single = verify_capture(
        fx_fix["probe_qtee"], fx_fix["fp_f2_status"], fx_fix["gps_probe"],
        fx_fix["fp_probe"], fx_fix["gnssd_diag"], expect_profile="gps-fix",
    )
    # Wave 11 upgraded current single report with canyon/tunnel EKF self-check & faster TTFF
    cur_single = verify_capture(
        fx_fix["probe_qtee"], fx_fix["fp_f2_status"],
        fx_fix["gps_probe"].replace("ttff=4200ms", "ttff=2400ms").replace("fix=25/27", "fix=32/32"),
        fx_fix["fp_probe"],
        fx_fix["gnssd_diag"] + " ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.58/2.15 tunnel_max_step=4.90m",
        expect_profile="gps-fix",
    )
    fx_w6_live = _make_fixture("v58w6-live-baseline")
    rep_w6_live = verify_capture(
        fx_w6_live["probe_qtee"], fx_w6_live["fp_f2_status"], fx_w6_live["gps_probe"],
        fx_w6_live["fp_probe"], fx_w6_live["gnssd_diag"], expect_profile="v58w6-live-baseline",
    )
    fx_w7_live = _make_fixture("v58w7-live-baseline")
    rep_w7_live = verify_capture(
        fx_w7_live["probe_qtee"], fx_w7_live["fp_f2_status"], fx_w7_live["gps_probe"],
        fx_w7_live["fp_probe"], fx_w7_live["gnssd_diag"], expect_profile="v58w7-live-baseline",
    )
    fx_w9_live = _make_fixture("v58w9-live-baseline")
    rep_w9_live = verify_capture(
        fx_w9_live["probe_qtee"], fx_w9_live["fp_f2_status"], fx_w9_live["gps_probe"],
        fx_w9_live["fp_probe"], fx_w9_live["gnssd_diag"], expect_profile="v58w9-live-baseline",
    )
    fx_w10_live = _make_fixture("v58w10-live-baseline")
    rep_w10_live = verify_capture(
        fx_w10_live["probe_qtee"], fx_w10_live["fp_f2_status"], fx_w10_live["gps_probe"],
        fx_w10_live["fp_probe"], fx_w10_live["gnssd_diag"], expect_profile="v58w10-live-baseline",
    )
    fx_w11_live = _make_fixture("v58w11-live-baseline")
    rep_w11_live = verify_capture(
        fx_w11_live["probe_qtee"], fx_w11_live["fp_f2_status"], fx_w11_live["gps_probe"],
        fx_w11_live["fp_probe"], fx_w11_live["gnssd_diag"], expect_profile="v58w11-live-baseline",
    )
    fx_w13_live = _make_fixture("v58w13-live-baseline")
    rep_w13_live = verify_capture(
        fx_w13_live["probe_qtee"], fx_w13_live["fp_f2_status"], fx_w13_live["gps_probe"],
        fx_w13_live["fp_probe"], fx_w13_live["gnssd_diag"], expect_profile="v58w13-live-baseline",
    )
    fx_w14_live = _make_fixture("v58w14-live-baseline")
    rep_w14_live = verify_capture(
        fx_w14_live["probe_qtee"], fx_w14_live["fp_f2_status"], fx_w14_live["gps_probe"],
        fx_w14_live["fp_probe"], fx_w14_live["gnssd_diag"], expect_profile="v58w14-live-baseline",
    )
    fx_qtee_ce = _make_fixture("qtee-client-env-ok")
    rep_qtee_ce = verify_capture(
        fx_qtee_ce["probe_qtee"], fx_qtee_ce["fp_f2_status"], fx_qtee_ce["gps_probe"],
        fx_qtee_ce["fp_probe"], fx_qtee_ce["gnssd_diag"], expect_profile="qtee-client-env-ok",
    )
    fx_w9_tgt = _make_fixture("v58w9-target-online")
    rep_w9_tgt = verify_capture(
        fx_w9_tgt["probe_qtee"], fx_w9_tgt["fp_f2_status"], fx_w9_tgt["gps_probe"],
        fx_w9_tgt["fp_probe"], fx_w9_tgt["gnssd_diag"], expect_profile="v58w9-target-online",
    )
    base_series = verify_series(_make_series_fixture("series-indoor-outdoor"), expect_series="series-indoor-outdoor")
    cur_series = verify_series(_make_series_fixture("series-indoor-outdoor"), expect_series="series-indoor-outdoor")
    base_serial = verify_serial_log(_make_serial_fixture("serial-indoor-outdoor"), expect_serial="serial-indoor-outdoor")
    cur_serial = verify_serial_log(_make_serial_fixture("serial-indoor-outdoor"), expect_serial="serial-indoor-outdoor")

    pos_cases = (
        ("diff-single-wave11-upgrade", base_single, cur_single),
        ("diff-v58w6-to-v58w7-live", rep_w6_live, rep_w7_live),
        ("diff-v58w7-to-v58w9-live", rep_w7_live, rep_w9_live),
        ("diff-v58w9-live-to-v58w10-live", rep_w9_live, rep_w10_live),
        ("diff-v58w10-live-to-v58w11-live", rep_w10_live, rep_w11_live),
        ("diff-v58w11-live-to-v58w13-live", rep_w11_live, rep_w13_live),
        ("diff-v58w13-live-to-v58w14-live", rep_w13_live, rep_w14_live),
        ("diff-v58w13-live-to-w14-client-env", rep_w13_live, rep_qtee_ce),
        ("diff-v58w9-live-to-v58w10-target", rep_w9_live, rep_w9_tgt),
        ("diff-series-indoor-outdoor", base_series, cur_series),
        ("diff-serial-indoor-outdoor", base_serial, cur_serial),
    )
    results: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    for pname, brep, crep in pos_cases:
        dr = compare_reports(brep, crep, base_label=f"{pname}:base", cur_label=f"{pname}:cur")
        results[pname] = {
            "verdict": dr["verdict"],
            "checks_passed": dr["checks_passed"],
            "checks_failed": dr["checks_failed"],
            "improvements": len(dr["improvements"]),
        }
        total_passed += dr["checks_passed"]
        total_failed += dr["checks_failed"]
        if dr["verdict"] != "PASS":
            all_ok = False

    # Negative regression guards: every injected regression MUST return verdict == FAIL
    tamper_lun5 = verify_capture(
        fx_fix["probe_qtee"], fx_fix["fp_f2_status"],
        fx_fix["gps_probe"].replace("lun5_touched=0", "lun5_touched=1"),
        fx_fix["fp_probe"], fx_fix["gnssd_diag"], expect_profile="gps-fix",
    )
    tamper_f2_on = verify_capture(
        fx_fix["probe_qtee"], fx_fix["fp_f2_status"].replace("fp_f2_optin: off", "fp_f2_optin: on"),
        fx_fix["gps_probe"], fx_fix["fp_probe"], fx_fix["gnssd_diag"], expect_profile="gps-fix",
    )
    tamper_loc_lost = verify_capture(
        fx_fix["probe_qtee"], fx_fix["fp_f2_status"],
        fx_fix["gps_probe"].replace("loc=1(", "loc=0(").replace("fix=25/27", "fix=0/27"),
        fx_fix["fp_probe"], fx_fix["gnssd_diag"], expect_profile="any",
    )
    tamper_drops = verify_capture(
        fx_fix["probe_qtee"], fx_fix["fp_f2_status"],
        fx_fix["gps_probe"].replace("drop=0", "drop=7"),
        fx_fix["fp_probe"], fx_fix["gnssd_diag"], expect_profile="gps-fix",
    )
    bad_series_samples = _make_series_fixture("series-indoor-outdoor")
    bad_series_samples[-1] = dict(bad_series_samples[-1])
    bad_series_samples[-1]["probe_qtee"] = bad_series_samples[-1]["probe_qtee"].replace(
        "spi_clk(ref=0,en=0,dis=0)", "spi_clk(ref=1,en=1,dis=0)"
    )
    tamper_series_clk = verify_series(bad_series_samples, expect_series="series-indoor-outdoor")

    neg_cases = (
        ("regress_lun5_violation", base_single, tamper_lun5),
        ("regress_fp_f2_optin_on", base_single, tamper_f2_on),
        ("regress_loc_and_fix_lost", base_single, tamper_loc_lost),
        ("regress_ring_drops_spike", base_single, tamper_drops),
        ("regress_series_spi_clk_leak", base_series, tamper_series_clk),
        ("regress_schema_mismatch", base_single, base_series),
        ("regress_v58w7_to_v58w6_loc_lost", rep_w7_live, rep_w6_live),
    )
    neg_results: dict[str, str] = {}
    for nname, brep, crep in neg_cases:
        dr = compare_reports(brep, crep, base_label="base", cur_label=nname)
        caught = dr["verdict"] == "FAIL"
        neg_results[nname] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": DIFF_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-diff-all",
        "compared_schema": "multi(verify+series+serial)",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "profiles": results,
        "negative_guards": neg_results,
    }


# ============================================================================
# Wave 17: Strictly Readonly Multi-Wave Trend Engine (`nx789j.bio_gnss.trend.v1`)
# ============================================================================

def _natural_wave_sort_key(text: str) -> tuple[tuple[int, int | str], ...]:
    """Natural alphanumeric sort key so `v58-wave6` < `v58-wave7` < `v58-wave10`."""
    out: list[tuple[int, int | str]] = []
    for tok in re.split(r"(\d+)", str(text)):
        if not tok:
            continue
        if tok.isdigit():
            out.append((0, int(tok)))
        else:
            out.append((1, tok.lower()))
    return tuple(out)


def _parse_labeled_trend_spec(spec: str) -> tuple[str | None, Path]:
    """Parse `[LABEL=]PATH` safely across both Windows (`C:\\...`) and POSIX paths."""
    if "=" in spec and not Path(spec).exists():
        left, right = spec.split("=", 1)
        if left.strip() and right.strip():
            return left.strip(), Path(right.strip())
    return None, Path(spec)


def _load_trend_entry(
    spec: str,
    verify_signed: bool = False,
    audit_errors: list[str] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Load one saved Bio+GNSS verdict JSON file or exported signed bundle directory."""
    explicit_lbl, p = _parse_labeled_trend_spec(spec)
    if p.is_symlink():
        raise ValueError(f"--trend refusing symlink path: {p}")
    wave_lbl = explicit_lbl
    if verify_signed:
        bdir = _detect_signed_bundle_dir(p)
        if bdir is not None:
            errs = _audit_signed_input_dir(bdir)
            if errs:
                if audit_errors is not None:
                    audit_errors.extend(errs)
                else:
                    raise ValueError(errs[0])
    if p.is_dir():
        vp = p / "bio_gnss_verdict.json"
        mp = p / "bundle_manifest.json"
        if wave_lbl is None and mp.is_file() and not mp.is_symlink():
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                if isinstance(man, dict) and str(man.get("wave_name") or "").strip():
                    wave_lbl = str(man["wave_name"]).strip()
            except Exception:
                pass
        if wave_lbl is None:
            wave_lbl = p.name
        if not vp.is_file() or vp.is_symlink():
            if audit_errors:
                return wave_lbl, {
                    "schema": VERIFY_SCHEMA,
                    "verdict": "FAIL",
                    "readonly": True,
                    "checks_passed": 0,
                    "checks_failed": 1,
                    "summary": {"lun5_safe": False, "sep_isolated": False, "android_goodix_isolated": False},
                    "error": audit_errors[-1],
                }
            raise FileNotFoundError(f"--trend bundle dir missing bio_gnss_verdict.json: {p}")
        try:
            obj = _load_json_report(str(vp))
        except Exception as exc:
            if audit_errors:
                return wave_lbl, {
                    "schema": VERIFY_SCHEMA,
                    "verdict": "FAIL",
                    "readonly": True,
                    "checks_passed": 0,
                    "checks_failed": 1,
                    "summary": {"lun5_safe": False, "sep_isolated": False, "android_goodix_isolated": False},
                    "error": f"{audit_errors[-1]} ({exc})",
                }
            raise
        return wave_lbl, obj
    if not p.is_file():
        raise FileNotFoundError(f"--trend input not found: {p}")
    try:
        obj = _load_json_report(str(p))
    except Exception as exc:
        if audit_errors:
            lbl = wave_lbl or (p.parent.name if p.name == "bio_gnss_verdict.json" else p.stem)
            return lbl, {
                "schema": VERIFY_SCHEMA,
                "verdict": "FAIL",
                "readonly": True,
                "checks_passed": 0,
                "checks_failed": 1,
                "summary": {"lun5_safe": False, "sep_isolated": False, "android_goodix_isolated": False},
                "error": f"{audit_errors[-1]} ({exc})",
            }
        raise
    if wave_lbl is None:
        wave_lbl = p.parent.name if p.name == "bio_gnss_verdict.json" else p.stem
    return wave_lbl, obj


def load_trend_dir_entries(
    trend_dir: Path | str,
    verify_signed: bool = False,
    dedup_same_wave: bool = True,
    audit_errors: list[str] | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """Strictly read-only natural-order discovery of >=2 Bio+GNSS verdicts/bundles in DIR.

    Wave 18 hardening:
      - Canonical wave deduplication (`signed bundle [prio=2] > flat JSON [prio=1]`).
      - Optional `--verify-signed-inputs` fail-closed 8-check pre-audit: a tampered or
        unparseable signed bundle NEVER silently falls back to a flat JSON of the same wave.
    """
    tdir = Path(trend_dir)
    if not tdir.is_dir() or tdir.is_symlink():
        raise FileNotFoundError(f"--trend-dir directory not found: {tdir}")
    # (priority, label, path_posix, obj)
    discovered: list[tuple[int, str, str, dict[str, Any]]] = []
    seen_files: set[Path] = set()
    seen_bundle_dirs: set[Path] = set()

    # 1. Flat *.json verdict files directly in trend_dir (priority = 1)
    for fp in sorted(tdir.glob("*.json")):
        if fp.is_symlink() or not fp.is_file() or fp.name == "bundle_manifest.json":
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(obj, dict) and str(obj.get("schema") or "") in COMPARABLE_SCHEMAS:
            seen_files.add(fp.resolve())
            lbl = str(obj.get("wave_name") or fp.stem).strip() or fp.stem
            discovered.append((1, lbl, fp.as_posix(), obj))

    # 2. Exported signed bundle subdirectories (priority = 2) and nested verdict subdirs (priority = 1)
    candidate_dirs: set[Path] = set()
    for pat in ("bundle_manifest.json", "SHA256SUMS.txt", "bio_gnss_verdict.json"):
        for marker in sorted(tdir.rglob(pat)):
            if marker.is_symlink() or not marker.is_file():
                continue
            bdir = marker.parent
            if bdir == tdir or bdir.is_symlink():
                continue
            if any(parent.is_symlink() for parent in marker.parents if parent != tdir and tdir in parent.parents):
                continue
            candidate_dirs.add(bdir)

    for bdir in sorted(candidate_dirs, key=lambda d: _natural_wave_sort_key(d.as_posix())):
        bdir_res = bdir.resolve()
        if bdir_res in seen_bundle_dirs:
            continue
        seen_bundle_dirs.add(bdir_res)
        mp = bdir / "bundle_manifest.json"
        sp = bdir / "SHA256SUMS.txt"
        vp = bdir / "bio_gnss_verdict.json"
        is_signed_bundle = (mp.is_file() and not mp.is_symlink()) or (sp.is_file() and not sp.is_symlink())
        prio = 2 if is_signed_bundle else 1

        lbl = ""
        if mp.is_file() and not mp.is_symlink():
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                if isinstance(man, dict):
                    lbl = str(man.get("wave_name") or "").strip()
            except Exception:
                lbl = ""
        if not lbl:
            lbl = bdir.name

        bundle_errs: list[str] = []
        if verify_signed and is_signed_bundle:
            bundle_errs = _audit_signed_input_dir(bdir)
            if bundle_errs:
                if audit_errors is not None:
                    audit_errors.extend(bundle_errs)
                else:
                    raise ValueError(bundle_errs[0])

        obj: dict[str, Any] | None = None
        if vp.is_file() and not vp.is_symlink() and vp.resolve() not in seen_files:
            try:
                loaded = json.loads(vp.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and str(loaded.get("schema") or "") in COMPARABLE_SCHEMAS:
                    obj = loaded
                    seen_files.add(vp.resolve())
            except Exception:
                obj = None

        if obj is None:
            if bundle_errs:
                # Fail-closed sentinel at priority=2 so tampered/corrupt signed bundle NEVER falls back to flat JSON!
                obj = {
                    "schema": VERIFY_SCHEMA,
                    "verdict": "FAIL",
                    "readonly": True,
                    "checks_passed": 0,
                    "checks_failed": 1,
                    "summary": {
                        "lun5_safe": False,
                        "sep_isolated": False,
                        "android_goodix_isolated": False,
                    },
                    "error": bundle_errs[0],
                }
            else:
                continue

        discovered.append((prio, lbl, bdir.as_posix(), obj))

    if dedup_same_wave:
        best_by_key: dict[str, tuple[int, str, str, dict[str, Any]]] = {}
        for item in discovered:
            prio, lbl, pstr, _ = item
            ckey = _canonical_bio_gnss_wave_key(lbl)
            prev = best_by_key.get(ckey)
            if prev is None or (prio, pstr) > (prev[0], prev[2]):
                best_by_key[ckey] = item
        selected = list(best_by_key.values())
    else:
        selected = discovered

    selected.sort(key=lambda item: (_natural_wave_sort_key(item[1]), _natural_wave_sort_key(item[2])))
    if len(selected) < 2 and not (audit_errors and len(audit_errors) > 0):
        raise ValueError(
            f"--trend-dir {tdir} contains fewer than 2 valid Bio+GNSS verdicts (found {len(selected)})"
        )
    return [(lbl, obj) for _, lbl, _, obj in selected]


def _extract_trend_wave_row(label: str, obj: dict[str, Any]) -> dict[str, Any]:
    schema = str(obj.get("schema") or "unknown")
    verdict = str(obj.get("verdict") or "FAIL").upper()
    summary = obj.get("summary") if isinstance(obj.get("summary"), dict) else {}
    parsed = obj.get("parsed") if isinstance(obj.get("parsed"), dict) else {}
    qtee = parsed.get("qtee_caps") if isinstance(parsed.get("qtee_caps"), dict) else {}
    gps = parsed.get("gps_probe") if isinstance(parsed.get("gps_probe"), dict) else {}
    timeline = obj.get("timeline") if isinstance(obj.get("timeline"), list) else []
    tl_last = timeline[-1] if (timeline and isinstance(timeline[-1], dict)) else {}

    lun5_safe = bool(summary.get("lun5_safe")) if "lun5_safe" in summary else (verdict == "PASS")
    sep_iso = bool(summary.get("sep_isolated")) if "sep_isolated" in summary else (verdict == "PASS")
    android_iso = (
        bool(summary.get("android_goodix_isolated"))
        if "android_goodix_isolated" in summary
        else (verdict == "PASS")
    )
    if obj.get("readonly") is False:
        lun5_safe = False
    if schema == SERIAL_SCHEMA:
        for c in (obj.get("checks") or []):
            if isinstance(c, dict) and c.get("name") == "serial_zero_tz_spi_0x88c000_faults" and not c.get("ok"):
                sep_iso = False

    q_smc = qtee.get("smcinvoke_avail")
    q_shm = qtee.get("shm_bridge_avail")
    q_ready = summary.get("qtee_f2_transport_ready")
    if q_ready is None and q_smc is not None and q_shm is not None:
        q_ready = (int(q_smc) == 1 and int(q_shm) == 1)

    gps_state = str(gps.get("state") or summary.get("gps_state") or tl_last.get("gps_state") or "missing")
    gps_loc = gps.get("loc_found")
    if gps_loc is None and gps_state in ("ro_ok_offline", "ro_ok_online", "streaming_no_fix", "fix_acquired"):
        gps_loc = 1
    gps_fix = gps.get("fix_valid") if "fix_valid" in gps else tl_last.get("fix_valid")
    gps_ttff = gps.get("ttff_ms") if "ttff_ms" in gps else tl_last.get("ttff_ms")
    gps_rx_bad = gps.get("rx_bad") if "rx_bad" in gps else tl_last.get("rx_bad")
    gps_ring_drops = gps.get("ring_drops") if "ring_drops" in gps else tl_last.get("ring_drops")
    spi_clk_ref = qtee.get("spi_clk_ref") if "spi_clk_ref" in qtee else tl_last.get("spi_clk_ref")

    return {
        "wave": str(label),
        "schema": schema,
        "verdict": verdict,
        "trend_status": "BASELINE",
        "checks_passed": int(obj.get("checks_passed", 0)),
        "checks_failed": int(obj.get("checks_failed", 0)),
        "lun5_safe": lun5_safe,
        "sep_isolated": sep_iso,
        "android_goodix_isolated": android_iso,
        "qtee_smcinvoke_avail": q_smc,
        "qtee_shm_bridge_avail": q_shm,
        "qtee_f2_ready": q_ready,
        "gps_state": gps_state,
        "gps_loc_found": gps_loc,
        "gps_fix_valid": gps_fix,
        "gps_ttff_ms": gps_ttff,
        "gps_rx_bad": gps_rx_bad,
        "gps_ring_drops": gps_ring_drops,
        "spi_clk_ref": spi_clk_ref,
    }


def compute_bio_gnss_trend(
    entries: list[tuple[str, dict[str, Any]]],
    input_integrity_errors: list[str] | None = None,
) -> dict[str, Any]:
    """Strictly read-only multi-wave Bio+GNSS evolution trend & regression gate (`nx789j.bio_gnss.trend.v1`)."""
    checks: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    transitions: list[dict[str, Any]] = []
    regressions: list[str] = []
    safety_regressions: list[str] = []
    improvements: list[str] = []

    def add_check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    if input_integrity_errors is not None:
        add_check(
            "trend_signed_inputs_verified",
            len(input_integrity_errors) == 0,
            "all signed inputs verified" if not input_integrity_errors else "; ".join(input_integrity_errors[:3]),
        )
        for ierr in input_integrity_errors:
            safety_regressions.append(ierr)
            regressions.append(ierr)

    min_ok = len(entries) >= 2
    add_check("trend_min_two_waves", min_ok, f"wave_count={len(entries)} (need >=2)")
    if not min_ok:
        regressions.append(f"TREND_TOO_FEW_WAVES: got {len(entries)}, need >=2")
        out_few: dict[str, Any] = {
            "schema": TREND_SCHEMA,
            "verdict": "FAIL",
            "overall_pass": False,
            "readonly": True,
            "lun5_touched": False,
            "zero_pii_ok": True,
            "wave_count": len(entries),
            "regression_count": len(regressions),
            "checks_passed": sum(1 for c in checks if c["ok"]),
            "checks_failed": sum(1 for c in checks if not c["ok"]),
            "regressions": regressions,
            "safety_regressions": safety_regressions,
            "improvements": improvements,
            "rows": rows,
            "transitions": transitions,
            "summary": {
                "lun5_safe": False,
                "sep_isolated": False,
                "android_goodix_isolated": False,
                "safety_invariants_ok": False,
                "wave_count": len(entries),
                "improved_steps": 0,
                "regressed_steps": 1,
                "latest_wave": None,
                "latest_gps_state": "missing",
                "latest_qtee_f2_ready": False,
                "trend_outcome": "REGRESSED",
            },
            "checks": checks,
        }
        if input_integrity_errors is not None:
            out_few["input_integrity_errors"] = list(input_integrity_errors)
            out_few["summary"]["signed_inputs_verified"] = len(input_integrity_errors) == 0
        return out_few

    # Validate schemas & readonly flag across all waves
    schemas = [str(obj.get("schema") or "") if isinstance(obj, dict) else "" for _, obj in entries]
    schemas_valid = all(s in COMPARABLE_SCHEMAS for s in schemas) and len(set(schemas)) == 1
    add_check("trend_consistent_comparable_schema", schemas_valid, f"schemas={schemas}")
    if not schemas_valid:
        regressions.append(f"TREND_SCHEMA_INVALID_OR_MIXED: {schemas}")

    all_ro = all(isinstance(obj, dict) and obj.get("readonly") is True for _, obj in entries)
    add_check("trend_all_waves_readonly", all_ro, f"readonly_all={all_ro}")
    if not all_ro:
        safety_regressions.append("TREND_NON_READONLY_WAVE")
        regressions.append("TREND_NON_READONLY_WAVE")

    improved_steps = 0
    regressed_steps = 0
    all_lun5_safe = True
    all_sep_iso = True
    all_android_iso = True

    for idx, (raw_lbl, obj) in enumerate(entries):
        lbl = str(raw_lbl or f"wave-{idx + 1}")
        row = _extract_trend_wave_row(lbl, obj if isinstance(obj, dict) else {})
        wave_safe = bool(row["lun5_safe"] and row["sep_isolated"] and row["android_goodix_isolated"])
        if not row["lun5_safe"]:
            all_lun5_safe = False
            msg = f"{lbl}:lun5_safety_breach"
            safety_regressions.append(msg)
            regressions.append(msg)
        if not row["sep_isolated"]:
            all_sep_iso = False
            msg = f"{lbl}:sep_or_tz_spi_breach"
            safety_regressions.append(msg)
            regressions.append(msg)
        if not row["android_goodix_isolated"]:
            all_android_iso = False
            msg = f"{lbl}:android_goodix_isolation_breach"
            safety_regressions.append(msg)
            regressions.append(msg)

        if idx == 0:
            if not wave_safe:
                row["trend_status"] = "BREACH"
                regressed_steps += 1
            elif row["verdict"] != "PASS":
                row["trend_status"] = "FAIL"
                regressed_steps += 1
                regressions.append(f"{lbl}:baseline_verdict_fail")
            else:
                row["trend_status"] = "BASELINE"
            rows.append(row)
            continue

        prev_lbl, prev_obj = entries[idx - 1]
        prev_row = rows[-1]
        dr = compare_reports(prev_obj, obj, base_label=str(prev_lbl), cur_label=lbl)

        pair_sregs = [f"{prev_lbl}->{lbl}:{r['code']}({r['detail']})" for r in dr.get("safety_regressions") or []]
        pair_mregs = [f"{prev_lbl}->{lbl}:{r['code']}({r['detail']})" for r in dr.get("metric_regressions") or []]
        pair_imps = [f"{prev_lbl}->{lbl}:{r['code']}({r['detail']})" for r in dr.get("improvements") or []]

        # Monotonic GPS state rank evolution check
        p_gs = str(prev_row.get("gps_state") or "missing")
        c_gs = str(row.get("gps_state") or "missing")
        p_rk = GPS_STATE_RANK.get(p_gs, 0)
        c_rk = GPS_STATE_RANK.get(c_gs, 0)
        if p_rk > 0 and c_rk > 0:
            if c_rk < p_rk:
                pair_mregs.append(f"{prev_lbl}->{lbl}:gps_state_regressed({p_gs}->{c_gs})")
            elif c_rk > p_rk:
                pair_imps.append(f"{prev_lbl}->{lbl}:gps_state_advanced({p_gs}->{c_gs})")

        # QTEE SMCINVOKE / SHM_BRIDGE capability monotonic check
        for qk, qcode in (("qtee_smcinvoke_avail", "qtee_smcinvoke"), ("qtee_shm_bridge_avail", "qtee_shm_bridge")):
            pv = prev_row.get(qk)
            cv = row.get(qk)
            if pv == 1 and cv == 0:
                pair_mregs.append(f"{prev_lbl}->{lbl}:{qcode}_lost(1->0)")
            elif pv == 0 and cv == 1:
                pair_imps.append(f"{prev_lbl}->{lbl}:{qcode}_enabled(0->1)")

        for sr in pair_sregs:
            if sr not in safety_regressions:
                safety_regressions.append(sr)
            if sr not in regressions:
                regressions.append(sr)
        for mr in pair_mregs:
            if mr not in regressions:
                regressions.append(mr)
        for im in pair_imps:
            if im not in improvements:
                improvements.append(im)

        if (not wave_safe) or pair_sregs:
            row["trend_status"] = "BREACH"
            regressed_steps += 1
        elif pair_mregs or row["verdict"] != "PASS" or dr.get("verdict") != "PASS":
            row["trend_status"] = "REGRESSED"
            regressed_steps += 1
        elif pair_imps:
            row["trend_status"] = "IMPROVED"
            improved_steps += 1
        else:
            row["trend_status"] = "STABLE"

        rows.append(row)
        transitions.append({
            "from": str(prev_lbl),
            "to": lbl,
            "status": row["trend_status"],
            "safety_regressions": len(pair_sregs),
            "metric_regressions": len(pair_mregs),
            "improvements": len(pair_imps),
        })

    safety_ok = all_ro and all_lun5_safe and all_sep_iso and all_android_iso and len(safety_regressions) == 0
    add_check(
        "trend_hard_safety_invariants_all_waves",
        safety_ok,
        f"lun5={all_lun5_safe} sep={all_sep_iso} android_goodix={all_android_iso} sregs={len(safety_regressions)}",
    )
    add_check(
        "trend_zero_wave_regressions",
        len(regressions) == 0 and regressed_steps == 0,
        "0 regressions" if not regressions else "; ".join(regressions[:3]),
    )
    all_pass_waves = all(r["verdict"] == "PASS" for r in rows)
    add_check(
        "trend_all_waves_verdict_pass",
        all_pass_waves,
        f"{sum(1 for r in rows if r['verdict'] == 'PASS')}/{len(rows)} PASS",
    )

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    overall_ok = (failed == 0 and len(regressions) == 0 and safety_ok)
    outcome = "REGRESSED" if not overall_ok else ("IMPROVED" if improved_steps > 0 else "STABLE")

    out_trend: dict[str, Any] = {
        "schema": TREND_SCHEMA,
        "verdict": "PASS" if overall_ok else "FAIL",
        "overall_pass": overall_ok,
        "readonly": True,
        "lun5_touched": not all_lun5_safe,
        "zero_pii_ok": True,
        "compared_schema": schemas[0] if schemas_valid else "mixed",
        "wave_count": len(rows),
        "regression_count": len(regressions),
        "checks_passed": passed,
        "checks_failed": failed,
        "regressions": regressions,
        "safety_regressions": safety_regressions,
        "improvements": improvements,
        "rows": rows,
        "transitions": transitions,
        "summary": {
            "lun5_safe": all_lun5_safe,
            "sep_isolated": all_sep_iso,
            "android_goodix_isolated": all_android_iso,
            "safety_invariants_ok": safety_ok,
            "wave_count": len(rows),
            "improved_steps": improved_steps,
            "regressed_steps": regressed_steps,
            "latest_wave": rows[-1]["wave"] if rows else None,
            "latest_gps_state": rows[-1]["gps_state"] if rows else "missing",
            "latest_qtee_f2_ready": bool(rows[-1]["qtee_f2_ready"]) if rows else False,
            "trend_outcome": outcome,
        },
        "checks": checks,
    }
    if input_integrity_errors is not None:
        out_trend["input_integrity_errors"] = list(input_integrity_errors)
        out_trend["summary"]["signed_inputs_verified"] = len(input_integrity_errors) == 0
    return out_trend


CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def _sanitize_csv_cell(val: Any) -> Any:
    """RFC-4180 + OWASP CSV formula-injection defense for string cells (preserves numeric/bool scalars)."""
    if val is None:
        return ""
    if isinstance(val, (int, float, bool)):
        return val
    s = str(val).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    stripped = s.lstrip(" \t")
    if s and (s[0] in CSV_FORMULA_TRIGGERS or (stripped and stripped[0] in ("=", "+", "-", "@"))):
        return "'" + s
    return s


def render_trend_csv(verdict: dict[str, Any]) -> str:
    """Render pure-LF RFC-4180 CSV ledger with formula-injection defense from `nx789j.bio_gnss.trend.v1` (Wave 17-20)."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(TREND_CSV_COLUMNS)
    for row in verdict.get("rows") or []:
        if not isinstance(row, dict):
            continue
        writer.writerow([_sanitize_csv_cell(row.get(col)) for col in TREND_CSV_COLUMNS])
    return buf.getvalue().replace("\r\n", "\n").replace("\r", "\n")


def run_offline_trend_suite() -> dict[str, Any]:
    """Deterministic multi-wave Bio+GNSS trend & 9-guard negative regression suite (`trend-all`, Wave 20)."""
    def mk_single(prof: str) -> dict[str, Any]:
        fx = _make_fixture(prof)
        return verify_capture(
            fx["probe_qtee"], fx["fp_f2_status"], fx["gps_probe"],
            fx["fp_probe"], fx["gnssd_diag"], expect_profile=prof,
        )

    rep_w6 = mk_single("v58w6-live-baseline")
    rep_w7 = mk_single("v58w7-live-baseline")
    rep_w9_live = mk_single("v58w9-live-baseline")
    rep_w10_live = mk_single("v58w10-live-baseline")
    rep_w11_live = mk_single("v58w11-live-baseline")
    rep_w13_live = mk_single("v58w13-live-baseline")
    rep_w14_live = mk_single("v58w14-live-baseline")
    rep_w9 = mk_single("v58w9-target-online")
    # Preserve real SM8750 QTEE v5.2.0 client_env handshake in the post-w14 outdoor fix target
    fx_fix_w15 = _make_fixture("gps-fix")
    fx_fix_w15["probe_qtee"] = fx_fix_w15["probe_qtee"] + " probe(m=8,rc=0,a1=2,a2=0x5200)"
    fx_fix_w15["fp_f2_status"] = fx_fix_w15["fp_f2_status"] + " probe(m=8,rc=0,a1=2,a2=0x5200)"
    fx_fix_w15["fp_probe"] = (
        fx_fix_w15["fp_probe"] + " qtee_probe=(m=8,rc=0,a1=2,a2=0x5200) qtee_hs=(env=2,ver=5.2.0,rel=1,shm=0/1)"
    )
    rep_fix = verify_capture(
        fx_fix_w15["probe_qtee"], fx_fix_w15["fp_f2_status"], fx_fix_w15["gps_probe"],
        fx_fix_w15["fp_probe"], fx_fix_w15["gnssd_diag"], expect_profile="gps-fix",
    )

    # 1. Primary 8-wave SM8750 real silicon chain (w6 -> w7 -> w9 -> w10 -> w11 -> w13 -> w14 live) -> w15 outdoor fix
    tr_live = compute_bio_gnss_trend([
        ("v58-wave6-live", rep_w6),
        ("v58-wave7-live", rep_w7),
        ("v58-wave9-live", rep_w9_live),
        ("v58-wave10-live", rep_w10_live),
        ("v58-wave11-live", rep_w11_live),
        ("v58-wave13-live", rep_w13_live),
        ("v58-wave14-live", rep_w14_live),
        ("v58-wave15-fix", rep_fix),
    ])

    # 2. Multi-wave soak evolution (series.v1)
    ser_w1 = verify_series(_make_series_fixture("series-indoor-outdoor"), expect_series="series-indoor-outdoor")
    ser_s2 = _make_series_fixture("series-indoor-outdoor")
    ser_s2[-1] = dict(ser_s2[-1])
    ser_s2[-1]["gps_probe"] = ser_s2[-1]["gps_probe"].replace("fix=6/10", "fix=10/14")
    ser_s2[-1]["gnssd_diag"] = ser_s2[-1]["gnssd_diag"].replace("fix_cnt=6", "fix_cnt=10")
    ser_w2 = verify_series(ser_s2, expect_series="series-indoor-outdoor")
    tr_series = compute_bio_gnss_trend([("soak-w1", ser_w1), ("soak-w2", ser_w2)])

    # 3. Multi-wave COM6 boot/runtime serial evolution (serial.v1)
    com6_w1 = verify_serial_log(_make_serial_fixture("serial-clean-boot"), expect_serial="serial-clean-boot")
    com6_w2 = verify_serial_log(_make_serial_fixture("serial-indoor-outdoor"), expect_serial="serial-indoor-outdoor")
    tr_serial = compute_bio_gnss_trend([("serial-w1-boot", com6_w1), ("serial-w2-io", com6_w2)])

    # 4. Dual-source canonical dedup (`signed bundle [prio=2] > flat JSON [prio=1]`) + signed verification
    with tempfile.TemporaryDirectory(prefix="bio_gnss_trend_dedup_") as td_d:
        td_root = Path(td_d)
        (td_root / "v58-wave9.json").write_text(json.dumps(rep_w9_live, indent=2) + "\n", encoding="utf-8", newline="\n")
        # Deliberately place older smcinvoke=0 baseline in flat v58-wave10.json and live smcinvoke=1 in signed bundle
        (td_root / "v58-wave10.json").write_text(json.dumps(rep_w9_live, indent=2) + "\n", encoding="utf-8", newline="\n")
        export_signed_bundle(rep_w10_live, td_root / "v58-wave10_bundle", wave_name="v58-wave10")
        dedup_errs: list[str] = []
        dedup_entries = load_trend_dir_entries(td_root, verify_signed=True, dedup_same_wave=True, audit_errors=dedup_errs)
        tr_dedup = compute_bio_gnss_trend(dedup_entries, input_integrity_errors=dedup_errs)
        if not (
            tr_dedup["verdict"] == "PASS"
            and tr_dedup["wave_count"] == 2
            and tr_dedup["rows"][-1]["qtee_smcinvoke_avail"] == 1
        ):
            tr_dedup["verdict"] = "FAIL"
            tr_dedup["overall_pass"] = False
            tr_dedup["checks_failed"] = int(tr_dedup.get("checks_failed", 0)) + 1

        # Negative Guard 7: Tampered signed bundle alongside clean flat JSON MUST FAIL (zero silent fallback)
        td_t7 = td_root / "neg_tamper_signed_no_fallback"
        td_t7.mkdir()
        (td_t7 / "v58-wave9.json").write_text(json.dumps(rep_w9_live, indent=2) + "\n", encoding="utf-8", newline="\n")
        (td_t7 / "v58-wave10.json").write_text(json.dumps(rep_w10_live, indent=2) + "\n", encoding="utf-8", newline="\n")
        b_t7 = td_t7 / "v58-wave10_bundle"
        export_signed_bundle(rep_w10_live, b_t7, wave_name="v58-wave10")
        (b_t7 / "bio_gnss_report.md").write_bytes((b_t7 / "bio_gnss_report.md").read_bytes() + b"\n# tampered\n")
        errs_t7: list[str] = []
        ents_t7 = load_trend_dir_entries(td_t7, verify_signed=True, dedup_same_wave=True, audit_errors=errs_t7)
        tr_neg_t7 = compute_bio_gnss_trend(ents_t7, input_integrity_errors=errs_t7)

        # Negative Guard 8: Unparseable/corrupt JSON inside signed bundle alongside clean flat JSON MUST FAIL
        td_t8 = td_root / "neg_corrupt_bundle_no_fallback"
        td_t8.mkdir()
        (td_t8 / "v58-wave9.json").write_text(json.dumps(rep_w9_live, indent=2) + "\n", encoding="utf-8", newline="\n")
        (td_t8 / "v58-wave10.json").write_text(json.dumps(rep_w10_live, indent=2) + "\n", encoding="utf-8", newline="\n")
        b_t8 = td_t8 / "v58-wave10_bundle"
        export_signed_bundle(rep_w10_live, b_t8, wave_name="v58-wave10")
        (b_t8 / "bio_gnss_verdict.json").write_bytes(b"{corrupt_json")
        errs_t8: list[str] = []
        ents_t8 = load_trend_dir_entries(td_t8, verify_signed=True, dedup_same_wave=True, audit_errors=errs_t8)
        tr_neg_t8 = compute_bio_gnss_trend(ents_t8, input_integrity_errors=errs_t8)

    pos_cases = (
        ("trend-live-sm8750-evolution", tr_live),
        ("trend-series-soak-evolution", tr_series),
        ("trend-serial-boot-evolution", tr_serial),
        ("trend-dir-dual-source-dedup", tr_dedup),
    )
    profiles: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    for name, tr in pos_cases:
        profiles[name] = {
            "verdict": tr["verdict"],
            "wave_count": tr["wave_count"],
            "trend_outcome": tr["summary"]["trend_outcome"],
            "checks_passed": tr["checks_passed"],
            "checks_failed": tr["checks_failed"],
            "improvements": len(tr["improvements"]),
        }
        total_passed += tr["checks_passed"]
        total_failed += tr["checks_failed"]
        if tr["verdict"] != "PASS" or not tr["overall_pass"]:
            all_ok = False

    # 8 Negative regression & signed-input redline guards (every single one MUST FAIL cleanly -> CAUGHT!)
    fx_w9_lun5 = _make_fixture("v58w9-target-online")
    fx_w9_lun5["gps_probe"] = fx_w9_lun5["gps_probe"].replace("lun5_touched=0", "lun5_touched=1")
    bad_lun5 = verify_capture(
        fx_w9_lun5["probe_qtee"], fx_w9_lun5["fp_f2_status"], fx_w9_lun5["gps_probe"],
        fx_w9_lun5["fp_probe"], fx_w9_lun5["gnssd_diag"], expect_profile="any",
    )

    fx_w9_sep = _make_fixture("v58w9-target-online")
    fx_w9_sep["probe_qtee"] = fx_w9_sep["probe_qtee"].replace("sep_apple_pay=0", "sep_apple_pay=1")
    fx_w9_sep["fp_f2_status"] = fx_w9_sep["fp_f2_status"].replace("sep_apple_pay=0", "sep_apple_pay=1")
    bad_sep = verify_capture(
        fx_w9_sep["probe_qtee"], fx_w9_sep["fp_f2_status"], fx_w9_sep["gps_probe"],
        fx_w9_sep["fp_probe"], fx_w9_sep["gnssd_diag"], expect_profile="any",
    )

    fx_w9_f2on = _make_fixture("v58w9-target-online")
    fx_w9_f2on["fp_f2_status"] = fx_w9_f2on["fp_f2_status"].replace("fp_f2_optin: off", "fp_f2_optin: on")
    bad_f2on = verify_capture(
        fx_w9_f2on["probe_qtee"], fx_w9_f2on["fp_f2_status"], fx_w9_f2on["gps_probe"],
        fx_w9_f2on["fp_probe"], fx_w9_f2on["gnssd_diag"], expect_profile="any",
    )

    neg_cases = (
        ("regress_trend_lun5_breach", [("w6", rep_w6), ("w7", rep_w7), ("w9-lun5", bad_lun5)]),
        ("regress_trend_sep_apple_pay_spoof", [("w6", rep_w6), ("w7", rep_w7), ("w9-sep", bad_sep)]),
        ("regress_trend_fp_f2_optin_unsolicited_on", [("w6", rep_w6), ("w7", rep_w7), ("w9-f2on", bad_f2on)]),
        ("regress_trend_qtee_smcinvoke_lost", [("w9", rep_w9), ("w7-regressed", rep_w7)]),
        ("regress_trend_gps_loc_lost", [("w7", rep_w7), ("w6-regressed", rep_w6)]),
        ("regress_trend_too_few_waves", [("w7-only", rep_w7)]),
    )
    neg_results: dict[str, str] = {}
    for nname, seq in neg_cases:
        tr_neg = compute_bio_gnss_trend(seq)
        caught = (tr_neg["verdict"] == "FAIL" and tr_neg["overall_pass"] is False)
        neg_results[nname] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    for nname, tr_neg in (
        ("regress_trend_dir_signed_tamper_no_fallback", tr_neg_t7),
        ("regress_trend_dir_corrupt_bundle_no_fallback", tr_neg_t8),
    ):
        caught = (
            tr_neg["verdict"] == "FAIL"
            and tr_neg["overall_pass"] is False
            and any("SIGNED_INPUT_TAMPERED" in r for r in (tr_neg.get("regressions") or []))
        )
        neg_results[nname] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    # Negative Guard 9 (Wave 20): RFC-4180 CSV formula-injection neutralization + QTEE client_env regression check
    tr_formula = compute_bio_gnss_trend([
        ("=CMD|'/C calc'!A0", rep_w13_live),
        ("@SUM(A1:A2)", rep_w14_live),
    ])
    csv_formula = render_trend_csv(tr_formula)
    f_rows = list(csv.reader(io.StringIO(csv_formula)))
    tr_ce_lost = compute_bio_gnss_trend([("w14-live", rep_w14_live), ("w13-regressed", rep_w13_live)])
    guard9_ok = (
        len(f_rows) == 3
        and f_rows[1][0].startswith("'=")
        and f_rows[2][0].startswith("'@")
        and tr_ce_lost["verdict"] == "FAIL"
        and any("qtee_client_env_handshake_lost" in r for r in (tr_ce_lost.get("regressions") or []))
    )
    neg_results["regress_trend_csv_formula_and_qtee_env_lost"] = "CAUGHT" if guard9_ok else "MISSED"
    if guard9_ok:
        total_passed += 1
    else:
        total_failed += 1
        all_ok = False

    return {
        "schema": TREND_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "offline-fixture-trend-all",
        "compared_schema": "multi(verify+series+serial)",
        "wave_count": tr_live["wave_count"],
        "regression_count": 0 if all_ok else max(1, total_failed),
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "regressions": [],
        "safety_regressions": [],
        "improvements": list(tr_live["improvements"]),
        "rows": tr_live["rows"],
        "transitions": tr_live["transitions"],
        "profiles": profiles,
        "negative_guards": neg_results,
        "summary": {
            "lun5_safe": all_ok,
            "sep_isolated": all_ok,
            "android_goodix_isolated": all_ok,
            "safety_invariants_ok": all_ok,
            "wave_count": tr_live["wave_count"],
            "improved_steps": tr_live["summary"]["improved_steps"],
            "regressed_steps": 0 if all_ok else 1,
            "latest_wave": tr_live["summary"]["latest_wave"],
            "latest_gps_state": tr_live["summary"]["latest_gps_state"],
            "latest_qtee_f2_ready": tr_live["summary"]["latest_qtee_f2_ready"],
            "trend_outcome": tr_live["summary"]["trend_outcome"] if all_ok else "REGRESSED",
        },
    }


# ============================================================================
# Wave 15: Self-Contained Signed Archive Bundles & 7-Check Tamper-Proof Audit
#          (`nx789j.bio_gnss.bundle.v1` / `nx789j.bio_gnss.bundle_verify.v1`)
# ============================================================================

def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _is_safe_bundle_relpath(rel: str) -> bool:
    if not rel or rel.startswith("/") or rel.startswith("\\") or "\\" in rel or ":" in rel:
        return False
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False
    return True


def _derive_safety_invariants_ok(verdict: dict[str, Any]) -> bool:
    if not isinstance(verdict, dict) or verdict.get("readonly") is False:
        return False
    schema = str(verdict.get("schema") or "")
    summary = verdict.get("summary")
    if schema == TREND_SCHEMA:
        if verdict.get("lun5_touched") is True or verdict.get("zero_pii_ok") is False:
            return False
        if len(verdict.get("safety_regressions") or []) > 0:
            return False
        for row in verdict.get("rows") or []:
            if isinstance(row, dict) and (
                row.get("lun5_safe") is False
                or row.get("sep_isolated") is False
                or row.get("android_goodix_isolated") is False
                or row.get("trend_status") == "BREACH"
            ):
                return False
        if "profiles" in verdict:
            return verdict.get("verdict") == "PASS" and int(verdict.get("checks_failed", 1)) == 0
        if isinstance(summary, dict):
            return (
                bool(summary.get("lun5_safe", False))
                and bool(summary.get("sep_isolated", False))
                and bool(summary.get("android_goodix_isolated", False))
            )
        return False
    if schema == DIFF_SCHEMA:
        if len(verdict.get("safety_regressions") or []) > 0:
            return False
        if isinstance(summary, dict) and int(summary.get("safety_regression_count", 0)) > 0:
            return False
        if "profiles" in verdict:
            return verdict.get("verdict") == "PASS" and int(verdict.get("checks_failed", 1)) == 0
        return True
    if schema == SERIAL_SCHEMA:
        if isinstance(summary, dict):
            tz_ok = all(
                bool(c.get("ok"))
                for c in (verdict.get("checks") or [])
                if isinstance(c, dict) and c.get("name") == "serial_zero_tz_spi_0x88c000_faults"
            )
            return (
                bool(summary.get("lun5_safe", False))
                and bool(summary.get("sep_isolated", False))
                and bool(summary.get("android_goodix_isolated", False))
                and tz_ok
            )
        return verdict.get("verdict") == "PASS" and int(verdict.get("checks_failed", 1)) == 0
    if schema in (VERIFY_SCHEMA, SERIES_SCHEMA):
        if isinstance(summary, dict):
            return (
                bool(summary.get("lun5_safe", False))
                and bool(summary.get("sep_isolated", False))
                and bool(summary.get("android_goodix_isolated", False))
            )
        return verdict.get("verdict") == "PASS" and int(verdict.get("checks_failed", 1)) == 0
    return False


def _expected_bundle_core_files(verdict_schema: str) -> tuple[str, ...]:
    if verdict_schema == TREND_SCHEMA:
        return BUNDLE_CORE_FILES + (TREND_CSV_FILENAME,)
    return BUNDLE_CORE_FILES


def export_signed_bundle(
    verdict: dict[str, Any],
    bundle_dir: Path | str,
    wave_name: str | None = None,
) -> dict[str, Any]:
    """Export a pure-LF, zero-CDN, SHA-256 signed self-contained Bio/GNSS acceptance bundle."""
    vschema = str(verdict.get("schema") or "")
    if vschema not in VALID_BUNDLE_VERDICT_SCHEMAS:
        raise ValueError(f"Unsupported verdict schema for signed bundle export: {vschema!r}")

    bdir = Path(bundle_dir)
    bdir.mkdir(parents=True, exist_ok=True)

    verdict_bytes = (
        (json.dumps(verdict, ensure_ascii=False, indent=2) + "\n")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
        .encode("utf-8")
    )
    html_bytes = render_html_report(verdict).encode("utf-8")
    md_bytes = render_markdown_report(verdict).encode("utf-8")

    payloads: dict[str, bytes] = {
        "bio_gnss_verdict.json": verdict_bytes,
        "bio_gnss_report.html": html_bytes,
        "bio_gnss_report.md": md_bytes,
    }
    if vschema == TREND_SCHEMA:
        payloads[TREND_CSV_FILENAME] = render_trend_csv(verdict).encode("utf-8")

    artifacts: list[dict[str, Any]] = []
    for fname in sorted(payloads.keys()):
        raw = payloads[fname]
        if b"\r" in raw:
            raise RuntimeError(f"CR byte detected while exporting {fname}")
        (bdir / fname).write_bytes(raw)
        artifacts.append({
            "path": fname,
            "bytes": len(raw),
            "sha256": _sha256_bytes(raw),
        })

    overall_pass = verdict.get("verdict") == "PASS" and int(verdict.get("checks_failed", 0)) == 0
    manifest: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "readonly": True,
        "subsystem": "bio_gnss",
        "wave_name": wave_name,
        "verdict_schema": vschema,
        "verdict_file": "bio_gnss_verdict.json",
        "verdict": str(verdict.get("verdict") or "FAIL"),
        "overall_pass": overall_pass,
        "safety_invariants_ok": _derive_safety_invariants_ok(verdict),
        "checks_passed": int(verdict.get("checks_passed", 0)),
        "checks_failed": int(verdict.get("checks_failed", 0)),
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
    }
    manifest_bytes = (
        (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
        .encode("utf-8")
    )
    (bdir / "bundle_manifest.json").write_bytes(manifest_bytes)

    sum_files = sorted(list(payloads.keys()) + ["bundle_manifest.json"])
    sum_lines = [f"{_sha256_bytes((bdir / fn).read_bytes())}  {fn}\n" for fn in sum_files]
    (bdir / "SHA256SUMS.txt").write_bytes("".join(sum_lines).encode("utf-8"))
    return manifest


def verify_signed_bundle(bundle_dir: Path | str, require_pass: bool = False) -> dict[str, Any]:
    """Strictly read-only 8-check cryptographic & tamper-proof audit of a Bio/GNSS signed bundle (Wave 18)."""
    bdir = Path(bundle_dir)
    checks: list[dict[str, Any]] = []
    failures: list[str] = []

    def add_chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    dir_ok = bdir.exists() and bdir.is_dir() and not bdir.is_symlink()
    bdir_resolved = bdir.resolve() if dir_ok else None

    # 1. Manifest structure & required core files
    man: dict[str, Any] = {}
    man_ok = False
    expected_core: tuple[str, ...] = BUNDLE_CORE_FILES
    missing_core: list[str] = []
    if dir_ok:
        mp = bdir / "bundle_manifest.json"
        if mp.is_file() and not mp.is_symlink():
            try:
                loaded = json.loads(mp.read_text(encoding="utf-8"))
                vsch = str(loaded.get("verdict_schema") or "") if isinstance(loaded, dict) else ""
                expected_core = _expected_bundle_core_files(vsch)
                if (
                    isinstance(loaded, dict)
                    and loaded.get("schema") == BUNDLE_SCHEMA
                    and loaded.get("readonly") is True
                    and vsch in VALID_BUNDLE_VERDICT_SCHEMAS
                    and isinstance(loaded.get("artifacts"), list)
                    and len(loaded["artifacts"]) == len(expected_core)
                    and int(loaded.get("artifact_count", -1)) == len(loaded["artifacts"])
                ):
                    man = loaded
                    man_ok = True
            except Exception:
                man_ok = False
        required_all = list(expected_core) + ["bundle_manifest.json", "SHA256SUMS.txt"]
        for fn in required_all:
            fp = bdir / fn
            if not fp.is_file() or fp.is_symlink():
                missing_core.append(fn)
        if man_ok and man.get("verdict_schema") == TREND_SCHEMA and TREND_CSV_FILENAME not in missing_core:
            csv_txt = (bdir / TREND_CSV_FILENAME).read_text(encoding="utf-8", errors="replace")
            if not csv_txt.startswith(",".join(TREND_CSV_COLUMNS) + "\n"):
                man_ok = False
    add_chk(
        "bundle_manifest_valid",
        dir_ok and man_ok and len(missing_core) == 0,
        f"schema={man.get('schema')} readonly={man.get('readonly')} missing={missing_core}",
    )

    # 2. SHA256SUMS.txt + bundle_manifest.json cryptographic verification (with path traversal defense)
    sums_errs: list[str] = []
    man_errs: list[str] = []
    listed_in_sums: set[str] = set()
    sp = bdir / "SHA256SUMS.txt"
    if not (dir_ok and sp.is_file() and not sp.is_symlink()):
        sums_errs.append("SHA256SUMS_MISSING")
    else:
        raw_sums = sp.read_bytes()
        lines = raw_sums.decode("utf-8", errors="replace").splitlines()
        if not lines:
            sums_errs.append("SHA256SUMS_EMPTY")
        for idx, ln in enumerate(lines, start=1):
            m = RE_SHA256_LINE.match(ln)
            if not m:
                sums_errs.append(f"BAD_LINE:{idx}")
                continue
            exp_hex, rel = m.group(1), m.group(2)
            if not _is_safe_bundle_relpath(rel):
                sums_errs.append(f"UNSAFE_PATH:{rel}")
                continue
            if rel in listed_in_sums:
                sums_errs.append(f"DUP:{rel}")
                continue
            listed_in_sums.add(rel)
            fp = bdir / rel
            if not fp.is_file() or fp.is_symlink() or (bdir_resolved is not None and fp.resolve().parent != bdir_resolved):
                sums_errs.append(f"MISSING_OR_ESCAPE:{rel}")
                continue
            if _sha256_bytes(fp.read_bytes()) != exp_hex:
                sums_errs.append(f"SHA256_MISMATCH:{rel}")
        expected_signed = set(expected_core) | {"bundle_manifest.json"}
        for req in sorted(expected_signed):
            if req not in listed_in_sums:
                sums_errs.append(f"UNSIGNED:{req}")

    if man_ok and dir_ok:
        seen_art: set[str] = set()
        for art in man.get("artifacts", []):
            if not isinstance(art, dict):
                man_errs.append("BAD_ART_ENTRY")
                continue
            rel = str(art.get("path") or "")
            if not _is_safe_bundle_relpath(rel) or rel in seen_art:
                man_errs.append(f"BAD_ART_PATH:{rel}")
                continue
            seen_art.add(rel)
            fp = bdir / rel
            if not fp.is_file() or fp.is_symlink():
                man_errs.append(f"MISSING:{rel}")
                continue
            raw = fp.read_bytes()
            if int(art.get("bytes", -1)) != len(raw):
                man_errs.append(f"SIZE:{rel}")
            if str(art.get("sha256") or "").lower() != _sha256_bytes(raw):
                man_errs.append(f"SHA256:{rel}")
        if seen_art != set(expected_core):
            man_errs.append(f"CORE_SET_MISMATCH:{sorted(seen_art)}")
    add_chk(
        "sha256sums_and_manifest_verified",
        dir_ok and man_ok and len(sums_errs) == 0 and len(man_errs) == 0,
        f"sums_errs={sums_errs[:4]} man_errs={man_errs[:4]}",
    )

    # 3. Zero untracked rogue files, subdirectories, or symlinks inside bundle_dir
    untracked: list[str] = []
    if dir_ok:
        for fp in sorted(bdir.rglob("*")):
            rel = fp.relative_to(bdir).as_posix()
            if fp.is_symlink():
                untracked.append(f"symlink:{rel}")
            elif fp.is_dir():
                untracked.append(f"dir:{rel}")
            elif fp.is_file() and rel != "SHA256SUMS.txt" and rel not in listed_in_sums:
                untracked.append(rel)
    add_chk(
        "no_untracked_files_in_bundle",
        dir_ok and sp.is_file() and len(untracked) == 0,
        f"untracked={untracked[:5]}",
    )

    # 4. Pure LF (CR=0) across all text artifacts
    cr_files: list[str] = []
    text_exts = {".html", ".md", ".csv", ".json", ".txt"}
    if dir_ok:
        for fp in sorted(bdir.rglob("*")):
            if fp.is_file() and not fp.is_symlink() and fp.suffix.lower() in text_exts:
                if b"\r" in fp.read_bytes():
                    cr_files.append(fp.relative_to(bdir).as_posix())
    add_chk(
        "pure_lf_all_text_artifacts",
        dir_ok and len(cr_files) == 0,
        f"cr_files={cr_files[:5]}",
    )

    # 5. HTML zero external URLs, zero <script>, zero inline event handlers
    html_issues: list[str] = []
    html_checked = 0
    if dir_ok:
        for fp in sorted(bdir.rglob("*.html")):
            if not fp.is_file() or fp.is_symlink():
                continue
            html_checked += 1
            rel = fp.relative_to(bdir).as_posix()
            txt = fp.read_text(encoding="utf-8", errors="replace")
            low = txt.lower()
            if not txt.startswith("<!DOCTYPE html>"):
                html_issues.append(f"{rel}:missing_doctype")
            if "http://" in low or "https://" in low:
                html_issues.append(f"{rel}:external_url")
            if "<script" in low:
                html_issues.append(f"{rel}:script_tag")
            if "javascript:" in low or RE_HTML_INLINE_EVENT.search(txt):
                html_issues.append(f"{rel}:inline_js")
    add_chk(
        "html_zero_external_urls_and_scripts",
        dir_ok and html_checked >= 1 and len(html_issues) == 0,
        f"html_checked={html_checked} issues={html_issues[:5]}",
    )

    # 6. All JSON artifacts valid, readonly=True, and bio_gnss_verdict.json matches manifest
    json_issues: list[str] = []
    json_checked = 0
    verdict_obj: dict[str, Any] = {}
    if dir_ok:
        for fp in sorted(bdir.rglob("*.json")):
            if not fp.is_file() or fp.is_symlink():
                continue
            json_checked += 1
            rel = fp.relative_to(bdir).as_posix()
            try:
                obj = json.loads(fp.read_text(encoding="utf-8"))
                if not isinstance(obj, dict):
                    json_issues.append(f"{rel}:not_object")
                elif obj.get("readonly") is not True:
                    json_issues.append(f"{rel}:not_readonly")
                if rel == "bio_gnss_verdict.json" and isinstance(obj, dict):
                    verdict_obj = obj
            except Exception as exc:
                json_issues.append(f"{rel}:parse_err({exc})")
        if not verdict_obj:
            json_issues.append("bio_gnss_verdict.json:missing")
        else:
            if verdict_obj.get("schema") not in VALID_BUNDLE_VERDICT_SCHEMAS:
                json_issues.append(f"verdict_schema_invalid:{verdict_obj.get('schema')}")
            if man_ok:
                if verdict_obj.get("schema") != man.get("verdict_schema"):
                    json_issues.append("manifest_verdict_schema_mismatch")
                if verdict_obj.get("verdict") != man.get("verdict"):
                    json_issues.append("manifest_verdict_mismatch")
    add_chk(
        "json_artifacts_valid_and_readonly",
        dir_ok and json_checked >= 2 and len(json_issues) == 0,
        f"checked={json_checked} issues={json_issues[:5]}",
    )

    # 7. Hardware safety invariants & optional --require-pass gate (anti-forgery re-derivation)
    derived_safety = _derive_safety_invariants_ok(verdict_obj) if verdict_obj else False
    man_safety = bool(man.get("safety_invariants_ok", False)) if man_ok else False
    man_pass = bool(man.get("overall_pass", False)) if man_ok else False
    verdict_pass = (
        bool(verdict_obj)
        and verdict_obj.get("verdict") == "PASS"
        and int(verdict_obj.get("checks_failed", 0)) == 0
    )
    safety_gate_ok = man_ok and man_safety and derived_safety
    pass_gate_ok = (not require_pass) or (man_pass and verdict_pass)
    add_chk(
        "bundle_verdict_and_safety_gate",
        safety_gate_ok and pass_gate_ok,
        f"man_safety={man_safety} derived_safety={derived_safety} verdict_pass={verdict_pass} require_pass={require_pass}",
    )

    # 8. Wave 18: Semantic cross-check that bio_gnss_trend.csv matches bio_gnss_verdict.json rows byte-for-byte
    csv_match_ok = False
    csv_match_detail = "bundle invalid"
    if dir_ok and man_ok and bool(verdict_obj):
        vsch = str(verdict_obj.get("schema") or "")
        csv_p = bdir / TREND_CSV_FILENAME
        if vsch == TREND_SCHEMA:
            if not csv_p.is_file() or csv_p.is_symlink():
                csv_match_detail = f"{TREND_CSV_FILENAME} missing"
            else:
                actual_csv = csv_p.read_text(encoding="utf-8", errors="replace")
                expected_csv = render_trend_csv(verdict_obj)
                if actual_csv == expected_csv:
                    csv_match_ok = True
                    row_n = len(verdict_obj.get("rows") or [])
                    csv_match_detail = f"{TREND_CSV_FILENAME} matches bio_gnss_verdict.json ({row_n} rows)"
                else:
                    csv_match_detail = f"{TREND_CSV_FILENAME} content diverges from bio_gnss_verdict.json rows"
        else:
            if csv_p.exists() or csv_p.is_symlink():
                csv_match_detail = f"unexpected {TREND_CSV_FILENAME} in non-trend bundle ({vsch})"
            else:
                csv_match_ok = True
                csv_match_detail = f"n/a for {vsch} (no unexpected trend CSV)"
    add_chk("trend_csv_matches_verdict_json", csv_match_ok, csv_match_detail)

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "overall_pass": failed == 0,
        "readonly": True,
        "bundle_dir": str(bdir),
        "require_pass": bool(require_pass),
        "wave_name": man.get("wave_name") if man_ok else None,
        "checks_passed": passed,
        "checks_failed": failed,
        "artifact_count": int(man.get("artifact_count", 0)) if man_ok else 0,
        "failures": failures,
        "checks": checks,
        "summary": {
            "lun5_safe": safety_gate_ok,
            "sep_isolated": safety_gate_ok,
            "android_goodix_isolated": safety_gate_ok,
            "safety_invariants_ok": safety_gate_ok,
            "bundle_verdict": man.get("verdict") if man_ok else "UNKNOWN",
            "verdict_schema": man.get("verdict_schema") if man_ok else "unknown",
        },
    }


def _resign_bundle_for_negative_test(bdir: Path) -> None:
    """Recompute bundle_manifest.json + SHA256SUMS.txt to prove non-hash audits still catch tampered content."""
    mp = bdir / "bundle_manifest.json"
    man = json.loads(mp.read_text(encoding="utf-8"))
    for art in man["artifacts"]:
        fp = bdir / art["path"]
        raw = fp.read_bytes()
        art["bytes"] = len(raw)
        art["sha256"] = _sha256_bytes(raw)
    mp.write_bytes((json.dumps(man, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    sum_files = sorted([a["path"] for a in man["artifacts"]] + ["bundle_manifest.json"])
    lines = [f"{_sha256_bytes((bdir / fn).read_bytes())}  {fn}\n" for fn in sum_files]
    (bdir / "SHA256SUMS.txt").write_bytes("".join(lines).encode("utf-8"))


def run_offline_bundle_suite() -> dict[str, Any]:
    """Export & audit 5 clean signed bundles (single/series/serial/diff/trend+CSV, 8 checks each) + 8 tamper guards."""
    profiles: dict[str, Any] = {}
    neg_results: dict[str, str] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    total_artifacts = 0

    with tempfile.TemporaryDirectory(prefix="bio_gnss_bundle_ci_") as td:
        root = Path(td)
        clean_cases = (
            ("bundle-single", run_offline_suite("all"), "offline-ci-single"),
            ("bundle-series", run_offline_series_suite("series-all"), "offline-ci-series"),
            ("bundle-serial", run_offline_serial_suite("serial-all"), "offline-ci-serial"),
            ("bundle-diff", run_offline_diff_suite(), "offline-ci-diff"),
            ("bundle-trend", run_offline_trend_suite(), "offline-ci-trend"),
        )
        single_dir = root / "bundle-single"
        trend_dir = root / "bundle-trend"
        for name, vobj, wname in clean_cases:
            bdir = root / name
            export_signed_bundle(vobj, bdir, wave_name=wname)
            res = verify_signed_bundle(bdir, require_pass=True)
            profiles[name] = {
                "verdict": res["verdict"],
                "checks_passed": res["checks_passed"],
                "checks_failed": res["checks_failed"],
                "artifact_count": res["artifact_count"],
                "verdict_schema": res["summary"]["verdict_schema"],
            }
            total_passed += res["checks_passed"]
            total_failed += res["checks_failed"]
            total_artifacts += res["artifact_count"]
            if res["verdict"] != "PASS":
                all_ok = False

        # Negative Guard 1: 1-byte corruption in bio_gnss_verdict.json
        t1 = root / "neg_1byte"
        shutil.copytree(single_dir, t1)
        vp = t1 / "bio_gnss_verdict.json"
        vb = bytearray(vp.read_bytes())
        vb[2] ^= 0x01
        vp.write_bytes(bytes(vb))
        r1 = verify_signed_bundle(t1, require_pass=True)
        c1 = r1["verdict"] == "FAIL" and any("sha256sums_and_manifest_verified" in f for f in r1["failures"])
        neg_results["tamper_bundle_1byte_corrupt"] = "CAUGHT" if c1 else "MISSED"

        # Negative Guard 2: Untracked rogue file injection
        t2 = root / "neg_untracked"
        shutil.copytree(single_dir, t2)
        (t2 / "injected.txt").write_text("rogue\n", encoding="utf-8", newline="\n")
        r2 = verify_signed_bundle(t2, require_pass=True)
        c2 = r2["verdict"] == "FAIL" and any("no_untracked_files_in_bundle" in f for f in r2["failures"])
        neg_results["tamper_bundle_untracked_file"] = "CAUGHT" if c2 else "MISSED"

        # Negative Guard 3: Re-signed CRLF injection in Markdown report
        t3 = root / "neg_crlf"
        shutil.copytree(single_dir, t3)
        mdp = t3 / "bio_gnss_report.md"
        mdp.write_bytes(mdp.read_bytes().replace(b"\n", b"\r\n"))
        _resign_bundle_for_negative_test(t3)
        r3 = verify_signed_bundle(t3, require_pass=True)
        c3 = r3["verdict"] == "FAIL" and any("pure_lf_all_text_artifacts" in f for f in r3["failures"])
        neg_results["tamper_bundle_resigned_crlf"] = "CAUGHT" if c3 else "MISSED"

        # Negative Guard 4: Re-signed <script> + external CDN URL injection in HTML report
        t4 = root / "neg_html_xss"
        shutil.copytree(single_dir, t4)
        hp = t4 / "bio_gnss_report.html"
        hp.write_bytes(
            hp.read_bytes().replace(
                b"</body>",
                b'<script>alert(1)</script><a href="https://cdn.example/x">x</a></body>',
            )
        )
        _resign_bundle_for_negative_test(t4)
        r4 = verify_signed_bundle(t4, require_pass=True)
        c4 = r4["verdict"] == "FAIL" and any("html_zero_external_urls_and_scripts" in f for f in r4["failures"])
        neg_results["tamper_bundle_resigned_html_xss_cdn"] = "CAUGHT" if c4 else "MISSED"

        # Negative Guard 5: Non-safety FAIL verdict rejected by --require-pass
        t5 = root / "neg_fail_require_pass"
        fx_boot = _make_fixture("boot-safe")
        v_fail_prof = verify_capture(
            fx_boot["probe_qtee"], fx_boot["fp_f2_status"], fx_boot["gps_probe"],
            fx_boot["fp_probe"], fx_boot["gnssd_diag"], expect_profile="gps-fix",
        )
        export_signed_bundle(v_fail_prof, t5, wave_name="offline-ci-neg-fail")
        r5_loose = verify_signed_bundle(t5, require_pass=False)
        r5_strict = verify_signed_bundle(t5, require_pass=True)
        c5 = (
            r5_loose["verdict"] == "PASS"
            and r5_strict["verdict"] == "FAIL"
            and any("bundle_verdict_and_safety_gate" in f for f in r5_strict["failures"])
        )
        neg_results["tamper_bundle_fail_require_pass"] = "CAUGHT" if c5 else "MISSED"

        # Negative Guard 6: Forged safety_invariants_ok=true on a LUN5-tampered verdict (re-signed)
        t6 = root / "neg_forged_safety"
        fx_lun5 = _make_fixture("gps-fix")
        fx_lun5["gps_probe"] = fx_lun5["gps_probe"].replace("lun5_touched=0", "lun5_touched=1")
        v_lun5 = verify_capture(
            fx_lun5["probe_qtee"], fx_lun5["fp_f2_status"], fx_lun5["gps_probe"],
            fx_lun5["fp_probe"], fx_lun5["gnssd_diag"], expect_profile="gps-fix",
        )
        export_signed_bundle(v_lun5, t6, wave_name="offline-ci-neg-lun5")
        mp6 = t6 / "bundle_manifest.json"
        m6 = json.loads(mp6.read_text(encoding="utf-8"))
        m6["safety_invariants_ok"] = True
        mp6.write_bytes((json.dumps(m6, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        _resign_bundle_for_negative_test(t6)
        r6 = verify_signed_bundle(t6, require_pass=False)
        c6 = r6["verdict"] == "FAIL" and any("bundle_verdict_and_safety_gate" in f for f in r6["failures"])
        neg_results["tamper_bundle_forged_safety_manifest"] = "CAUGHT" if c6 else "MISSED"

        # Negative Guard 7: 1-byte tamper in embedded bio_gnss_trend.csv inside trend bundle
        t7 = root / "neg_trend_csv_1byte"
        shutil.copytree(trend_dir, t7)
        cp7 = t7 / TREND_CSV_FILENAME
        cb7 = bytearray(cp7.read_bytes())
        cb7[-2] ^= 0x01
        cp7.write_bytes(bytes(cb7))
        r7 = verify_signed_bundle(t7, require_pass=True)
        c7 = r7["verdict"] == "FAIL" and any("sha256sums_and_manifest_verified" in f for f in r7["failures"])
        neg_results["tamper_bundle_trend_csv_1byte_corrupt"] = "CAUGHT" if c7 else "MISSED"

        # Negative Guard 8: Re-signed forged bio_gnss_trend.csv diverging from bio_gnss_verdict.json (Wave 18)
        t8 = root / "neg_trend_csv_resigned_mismatch"
        shutil.copytree(trend_dir, t8)
        cp8 = t8 / TREND_CSV_FILENAME
        txt8 = cp8.read_text(encoding="utf-8")
        assert ",IMPROVED," in txt8, "expected IMPROVED row in offline trend CSV"
        cp8.write_text(txt8.replace(",IMPROVED,", ",STABLE,", 1), encoding="utf-8", newline="\n")
        _resign_bundle_for_negative_test(t8)
        r8 = verify_signed_bundle(t8, require_pass=True)
        c8 = r8["verdict"] == "FAIL" and any("trend_csv_matches_verdict_json" in f for f in r8["failures"])
        neg_results["tamper_bundle_resigned_trend_csv_json_mismatch"] = "CAUGHT" if c8 else "MISSED"

        for outcome in neg_results.values():
            if outcome == "CAUGHT":
                total_passed += 1
            else:
                total_failed += 1
                all_ok = False

    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "readonly": True,
        "mode": "offline-fixture-bundle-all",
        "require_pass": True,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "artifact_count": total_artifacts,
        "profiles": profiles,
        "negative_guards": neg_results,
        "summary": {
            "lun5_safe": all_ok,
            "sep_isolated": all_ok,
            "android_goodix_isolated": all_ok,
            "safety_invariants_ok": all_ok,
            "bundle_verdict": "PASS" if all_ok else "FAIL",
            "verdict_schema": "multi(verify+series+serial+diff+trend)",
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Zero-write NX789J Bio (QTEE/Goodix F1+F2) & GNSS live/soak/serial/diff/bundle/trend acceptance verifier (Wave 6-20)."
    )
    src = ap.add_mutually_exclusive_group(required=False)
    src.add_argument(
        "--offline-fixture",
        choices=(
            "all",
            "boot-safe",
            "qtee-ready",
            "gps-fix",
            "gps-indoor-lp",
            "degraded-offline",
            "v58w6-live-baseline",
            "v58w7-live-baseline",
            "v58w9-live-baseline",
            "v58w10-live-baseline",
            "v58w11-live-baseline",
            "v58w13-live-baseline",
            "v58w14-live-baseline",
            "v58w9-target-online",
            "qtee-smc64-probed",
            "qtee-client-env-ok",
            "series-all",
            "series-boot-soak",
            "series-outdoor-nav",
            "series-indoor-outdoor",
            "series-qtee-handoff",
            "serial-all",
            "serial-clean-boot",
            "serial-indoor-outdoor",
            "serial-v58w9-live",
            "serial-v58w10-live",
            "serial-v58w11-live",
            "serial-v58w13-live",
            "serial-v58w14-live",
            "diff-all",
            "bundle-all",
            "trend-all",
        ),
        help="Run deterministic single-sample, soak, COM6 serial, cross-wave diff, signed-bundle, or multi-wave trend fixture suite (host CI).",
    )
    src.add_argument(
        "--verify-bundle",
        metavar="BUNDLE_DIR",
        help="Strictly read-only 8-check cryptographic & tamper-proof audit of an exported Bio/GNSS bundle dir (exits RC=2 on fail).",
    )
    src.add_argument(
        "--compare",
        nargs=2,
        metavar=("BASE_JSON", "CUR_JSON"),
        help="Strictly read-only cross-wave regression comparison of two saved JSON reports (returns RC=2 on regression).",
    )
    src.add_argument(
        "--trend",
        nargs="+",
        metavar="WAVE_JSON",
        help="Strictly read-only multi-wave evolution trend across >=2 `[LABEL=]JSON` files or signed bundle dirs (returns RC=2 on regression).",
    )
    src.add_argument(
        "--trend-dir",
        metavar="DIR",
        help="Strictly read-only natural-order discovery of >=2 saved verdict JSONs or signed bundles in DIR (`nx789j.bio_gnss.trend.v1`, RC=2 on regression).",
    )
    src.add_argument(
        "--stdin",
        action="store_true",
        help="Read single combined probe-qtee / fp-f2-status / hw.nx789j_gps_probe (+ optional fp/gnssd) from stdin.",
    )
    src.add_argument(
        "--files",
        action="store_true",
        help="Read individual captured text files (--probe-qtee-file, --fp-f2-file, --gps-probe-file).",
    )
    src.add_argument(
        "--series-file",
        help="Read multi-sample soak capture file (JSON array, NDJSON, or `--- SAMPLE ---` delimited text).",
    )
    src.add_argument(
        "--series-stdin",
        action="store_true",
        help="Read multi-sample soak capture stream from stdin.",
    )
    src.add_argument(
        "--serial-log",
        help="Read-only COM6 boot + redwood_gnssd serial log file to audit.",
    )
    src.add_argument(
        "--serial-log-stdin",
        action="store_true",
        help="Read-only COM6 boot + redwood_gnssd serial log from stdin.",
    )
    src.add_argument(
        "--com7",
        help="Serial port (e.g. COM7) for Coordinator's strictly read-only live verification (combine with --com7-series N for soak).",
    )

    ap.add_argument(
        "--com7-series",
        type=int,
        help="Run N strictly read-only soak captures over --com7 PORT (or --port COM7) spaced by --interval-ms.",
    )
    ap.add_argument("--port", default="COM7", help="Serial port when using standalone --com7-series N (default: COM7).")
    ap.add_argument("--interval-ms", type=int, default=1000, help="Interval in ms between soak captures (100..60000).")
    ap.add_argument("--probe-qtee-file", help="Captured `redwood_bio_ctl probe-qtee` output.")
    ap.add_argument("--fp-f2-file", help="Captured `redwood_bio_ctl fp-f2-status` output.")
    ap.add_argument("--gps-probe-file", help="Captured `sysctl -n hw.nx789j_gps_probe` output.")
    ap.add_argument("--fp-probe-file", help="Optional captured `sysctl -n hw.nx789j_fp_probe` output.")
    ap.add_argument("--gnssd-diag-file", help="Optional captured `redwood_gnssd --diag-ro` output.")
    ap.add_argument("--hot-py", help="Explicit path to hot.py (for --com7 / --com7-series mode).")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout in seconds for --com7 mode.")
    ap.add_argument(
        "--com7-retries",
        type=int,
        default=0,
        help="Max retries (0..5) on transient COM7 serial-busy/timeout errors (aligned with fleet_dashboard W25).",
    )
    ap.add_argument(
        "--com7-retry-delay-ms",
        type=int,
        default=250,
        help="Base backoff delay in ms between --com7-retries attempts (0..10000, default: 250).",
    )
    ap.add_argument(
        "--expect-profile",
        choices=VALID_PROFILES,
        default="any",
        help="Expected operational profile for single-sample modes.",
    )
    ap.add_argument(
        "--expect-series",
        choices=VALID_SERIES_PROFILES,
        default="any",
        help="Expected soak profile for series modes.",
    )
    ap.add_argument(
        "--expect-serial",
        choices=VALID_SERIAL_PROFILES,
        default="any",
        help="Expected boot/runtime profile for --serial-log / --serial-log-stdin modes.",
    )
    ap.add_argument("--json-out", help="Optional path to write the strict JSON verdict.")
    ap.add_argument("--report-html", help="Optional path to write zero-dependency offline HTML5 dashboard.")
    ap.add_argument("--report-md", help="Optional path to write pure-LF Markdown diagnostic report.")
    ap.add_argument(
        "--csv-out",
        metavar="PATH",
        help="Optional path to write pure-LF RFC-4180 CSV ledger for --trend / --trend-dir / trend-all.",
    )
    ap.add_argument(
        "--export-bundle",
        metavar="BUNDLE_DIR",
        help="Export pure-LF signed archive bundle (verdict JSON/HTML/MD [+ CSV for trend] + bundle_manifest.json + SHA256SUMS.txt).",
    )
    ap.add_argument(
        "--wave-name",
        default=None,
        help="Optional wave identifier recorded in bundle_manifest.json when using --export-bundle.",
    )
    ap.add_argument(
        "--require-pass",
        action="store_true",
        help="With --verify-bundle, also require archived verdict == PASS (otherwise exit RC=2).",
    )
    ap.add_argument(
        "--verify-signed-inputs",
        action="store_true",
        help="With --compare, --trend, or --trend-dir, run fail-closed 8-check cryptographic pre-audit on every signed bundle input (RC=2 on tamper, zero fallback).",
    )
    args = ap.parse_args(argv)

    has_src = any((
        args.offline_fixture,
        args.verify_bundle,
        args.compare,
        args.trend,
        args.trend_dir,
        args.stdin,
        args.files,
        args.series_file,
        args.series_stdin,
        args.serial_log,
        args.serial_log_stdin,
        args.com7,
        args.com7_series is not None,
    ))
    if not has_src:
        ap.error(
            "one of --offline-fixture, --verify-bundle, --compare, --trend, --trend-dir, --stdin, --files, "
            "--series-file, --series-stdin, --serial-log, --serial-log-stdin, --com7, --com7-series is required"
        )
    if args.com7_series is not None and any((
        args.offline_fixture, args.verify_bundle, args.compare, args.trend, args.trend_dir,
        args.stdin, args.files, args.series_file, args.series_stdin, args.serial_log, args.serial_log_stdin,
    )):
        ap.error("--com7-series may only be used standalone or paired with --com7 PORT")
    if args.export_bundle and (args.verify_bundle or args.offline_fixture == "bundle-all"):
        ap.error("--export-bundle cannot be combined with read-only --verify-bundle or --offline-fixture bundle-all")
    if args.require_pass and not args.verify_bundle:
        ap.error("--require-pass may only be used with --verify-bundle")
    if args.verify_signed_inputs and not (args.compare or args.trend or args.trend_dir):
        ap.error("--verify-signed-inputs may only be used with --compare, --trend, or --trend-dir")

    is_compare_mode = bool(args.compare) or args.offline_fixture == "diff-all"
    is_bundle_verify_mode = bool(args.verify_bundle) or args.offline_fixture == "bundle-all"
    is_trend_mode = bool(args.trend or args.trend_dir) or args.offline_fixture == "trend-all"

    if args.csv_out and not is_trend_mode:
        ap.error("--csv-out may only be used with --trend, --trend-dir, or --offline-fixture trend-all")
    if args.com7_retries < 0 or args.com7_retries > 5:
        ap.error("--com7-retries must be between 0 and 5")
    if args.com7_retry_delay_ms < 0 or args.com7_retry_delay_ms > 10000:
        ap.error("--com7-retry-delay-ms must be between 0 and 10000")

    try:
        if args.verify_bundle:
            verdict = verify_signed_bundle(args.verify_bundle, require_pass=args.require_pass)
        elif args.offline_fixture:
            if args.offline_fixture == "bundle-all":
                verdict = run_offline_bundle_suite()
            elif args.offline_fixture == "trend-all":
                verdict = run_offline_trend_suite()
            elif args.offline_fixture == "diff-all":
                verdict = run_offline_diff_suite()
            elif args.offline_fixture.startswith("series-"):
                verdict = run_offline_series_suite(args.offline_fixture)
            elif args.offline_fixture.startswith("serial-"):
                verdict = run_offline_serial_suite(args.offline_fixture)
            else:
                verdict = run_offline_suite(args.offline_fixture)
        elif args.compare:
            base_path, cur_path = args.compare
            cmp_audit: list[str] | None = [] if args.verify_signed_inputs else None
            b_lbl, b_obj = _load_compare_entry(base_path, verify_signed=args.verify_signed_inputs, audit_errors=cmp_audit)
            c_lbl, c_obj = _load_compare_entry(cur_path, verify_signed=args.verify_signed_inputs, audit_errors=cmp_audit)
            verdict = compare_reports(
                b_obj,
                c_obj,
                base_label=b_lbl,
                cur_label=c_lbl,
                input_integrity_errors=cmp_audit,
            )
        elif args.trend:
            tr_audit: list[str] | None = [] if args.verify_signed_inputs else None
            entries = [
                _load_trend_entry(spec, verify_signed=args.verify_signed_inputs, audit_errors=tr_audit)
                for spec in args.trend
            ]
            verdict = compute_bio_gnss_trend(entries, input_integrity_errors=tr_audit)
            verdict["mode"] = "trend"
        elif args.trend_dir:
            td_audit: list[str] | None = [] if args.verify_signed_inputs else None
            entries = load_trend_dir_entries(
                args.trend_dir,
                verify_signed=args.verify_signed_inputs,
                dedup_same_wave=True,
                audit_errors=td_audit,
            )
            verdict = compute_bio_gnss_trend(entries, input_integrity_errors=td_audit)
            verdict["mode"] = "trend-dir"
            verdict["trend_dir"] = str(args.trend_dir)
        elif args.stdin:
            sec = extract_sections_from_stream(sys.stdin.read())
            qtee_txt = Path(args.probe_qtee_file).read_text(encoding="utf-8") if args.probe_qtee_file else sec["probe_qtee"]
            f2_txt = Path(args.fp_f2_file).read_text(encoding="utf-8") if args.fp_f2_file else sec["fp_f2_status"]
            gps_txt = Path(args.gps_probe_file).read_text(encoding="utf-8") if args.gps_probe_file else sec["gps_probe"]
            fp_txt = Path(args.fp_probe_file).read_text(encoding="utf-8") if args.fp_probe_file else sec["fp_probe"]
            gn_txt = Path(args.gnssd_diag_file).read_text(encoding="utf-8") if args.gnssd_diag_file else sec["gnssd_diag"]
            sc_txt = sec.get("selfcheck")
            verdict = verify_capture(qtee_txt, f2_txt, gps_txt, fp_txt, gn_txt, expect_profile=args.expect_profile, selfcheck_text=sc_txt)
        elif args.files:
            qtee_txt = Path(args.probe_qtee_file).read_text(encoding="utf-8") if args.probe_qtee_file else None
            f2_txt = Path(args.fp_f2_file).read_text(encoding="utf-8") if args.fp_f2_file else None
            gps_txt = Path(args.gps_probe_file).read_text(encoding="utf-8") if args.gps_probe_file else None
            fp_txt = Path(args.fp_probe_file).read_text(encoding="utf-8") if args.fp_probe_file else None
            gn_txt = Path(args.gnssd_diag_file).read_text(encoding="utf-8") if args.gnssd_diag_file else None
            verdict = verify_capture(qtee_txt, f2_txt, gps_txt, fp_txt, gn_txt, expect_profile=args.expect_profile)
        elif args.series_file:
            samples = parse_series_stream(Path(args.series_file).read_text(encoding="utf-8"))
            verdict = verify_series(samples, expect_series=args.expect_series, interval_ms=args.interval_ms)
        elif args.series_stdin:
            samples = parse_series_stream(sys.stdin.read())
            verdict = verify_series(samples, expect_series=args.expect_series, interval_ms=args.interval_ms)
        elif args.serial_log:
            verdict = verify_serial_log(
                Path(args.serial_log).read_text(encoding="utf-8", errors="replace"),
                expect_serial=args.expect_serial,
            )
        elif args.serial_log_stdin:
            verdict = verify_serial_log(sys.stdin.read(), expect_serial=args.expect_serial)
        elif args.com7_series is not None:
            port = args.com7 if args.com7 else args.port
            verdict = run_com7_series(
                port, args.com7_series, args.interval_ms, args.hot_py, args.expect_series, args.timeout,
                retries=args.com7_retries, retry_delay_ms=args.com7_retry_delay_ms,
            )
        else:
            verdict = run_com7_live(
                args.com7, args.hot_py, args.expect_profile, args.timeout,
                retries=args.com7_retries, retry_delay_ms=args.com7_retry_delay_ms,
            )
        if args.export_bundle:
            export_signed_bundle(verdict, args.export_bundle, wave_name=args.wave_name)
    except Exception as exc:
        err_schema = (
            BUNDLE_VERIFY_SCHEMA if is_bundle_verify_mode
            else (
                TREND_SCHEMA if is_trend_mode
                else (
                    DIFF_SCHEMA if is_compare_mode
                    else (
                        SERIAL_SCHEMA if (args.serial_log or args.serial_log_stdin)
                        else (SERIES_SCHEMA if (args.series_file or args.series_stdin or args.com7_series is not None) else VERIFY_SCHEMA)
                    )
                )
            )
        )
        verdict = {
            "schema": err_schema,
            "verdict": "FAIL",
            "overall_pass": False,
            "readonly": True,
            "error": str(exc),
        }
        out_s = _write_reports(verdict, args.json_out, args.report_html, args.report_md, args.csv_out if is_trend_mode else None)
        sys.stdout.write(out_s)
        return 2

    out_s = _write_reports(verdict, args.json_out, args.report_html, args.report_md, args.csv_out)
    sys.stdout.write(out_s)
    if verdict.get("verdict") == "PASS":
        return 0
    return 2 if (is_compare_mode or is_bundle_verify_mode or is_trend_mode) else 1


if __name__ == "__main__":
    raise SystemExit(main())
