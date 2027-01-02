#!/usr/bin/env python3
"""Zero-write automated acceptance verifier for NX789J SM8750 MPSS (Wave 6-12).

Strictly READ-ONLY: NEVER writes any sysctl, NEVER touches hw.nx789j_mpss_stop or
hw.nx789j_ipa_smoke, and NEVER writes LUN 5 (sdf) or any UFS/PMIC register.

Parses:
  - hw.nx789j_mpss_m1 (resident state, SSR bounded recovery, EFS verify rc, proxy drop,
    CE0 brackets, DMS/TFTP/DHMS/RMTFS/SSREQ/SERVREG, SUB 0 & SUB 1 IMS quiesce,
    Wave 12 read-only guard(...) EFS/GLINK protection telemetry)
  - hw.nx789j_mpss_m2 (UIM/NAS zero-PII diagnostics + Wave 7 machine-parseable chk(...)
    self-check snapshot + Wave 12 guard(...) EFS/GLINK telemetry)
  - hw.nx789j_mpss_verify_efs (0 = CLEAN LUN 5 SHA-256 unchanged)
  - COM6 boot/resident/SSR/IMS/EFS/GLINK serial replay logs (--serial-log / --serial-stdin)

Emits strict RFC 8259 JSON verdicts (`nx789j.mpss.verify.v1` / `nx789j.mpss.series.v1` /
`nx789j.mpss.serial.v1` / `nx789j.mpss.diff.v1` / `nx789j.mpss.bundle.v1`), optional
zero-CDN single-file offline HTML (inline SVG, strict html.escape XSS protection, pure LF)
& GFM Markdown reports (`--report-html` / `--report-md`), and tamper-evident archive
bundles (`--export-bundle DIR` / `--verify-bundle DIR`).

Modes:
  --offline-fixture <all|series-all|serial-all|diff-all|compare-all|healthy-resident|dark-soak|ssr-recovered|dsds-active|single-sim-skip|handover-fallback>
  --stdin [--expect-profile PROFILE] [--m1-file PATH] [--m2-file PATH] [--efs-rc INT]
  --m2-file PATH [--m1-file PATH] [--efs-rc INT] [--expect-profile PROFILE]
  --series-file PATH [--series-profile PROFILE] [--max-ssr-delta N]
  --series-stdin [--series-profile PROFILE] [--max-ssr-delta N]
  --serial-log PATH [--serial-profile PROFILE] [--max-ssr-events N]
  --serial-stdin [--serial-profile PROFILE] [--max-ssr-events N]
  --compare BASE CUR [--max-ready-ms-reg MS]
  --verify-bundle DIR
  --com7 COM7 [--com7-series N --interval-ms MS] [--hot-py PATH] [--expect-profile PROFILE] [--timeout SEC]
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

VERIFY_SCHEMA = "nx789j.mpss.verify.v1"
SERIES_SCHEMA = "nx789j.mpss.series.v1"
SERIAL_SCHEMA = "nx789j.mpss.serial.v1"
DIFF_SCHEMA = "nx789j.mpss.diff.v1"
COMPARE_SCHEMA = "nx789j.mpss.compare.v1"
BUNDLE_SCHEMA = "nx789j.mpss.bundle.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.mpss.bundle_verify.v1"
TREND_SCHEMA = "nx789j.mpss.trend.v1"
SSR_TOTAL_CAP = 16

VALID_PROFILES = (
    "any",
    "healthy-resident",
    "dark-soak",
    "ssr-recovered",
    "dsds-active",
    "single-sim-skip",
    "handover-fallback",
    "v58-wave7-live",
    "v58-wave8-live",
    "v58-wave9-live",
)

VALID_SERIES_PROFILES = (
    "any",
    "dark-wake-cycle",
    "long-soak-dark",
    "ssr-recovery-transition",
    "long-soak-guard-evolution",
)

VALID_SERIAL_PROFILES = (
    "any",
    "clean-boot",
    "ssr-recovered",
    "dsds-active",
    "single-sim-skip",
    "v58-wave9-live",
)

# Strictly whitelisted read-only sysctl names for --com7 mode (never pass a value argument!).
READONLY_ALLOWED_SYSCTLS = frozenset({
    "hw.nx789j_mpss_m1",
    "hw.nx789j_mpss_m2",
    "hw.nx789j_mpss_verify_efs",
})

SUB1_LONG_TO_SHORT = {
    "imss_bind": "bind",
    "imss_pre_get": "pre",
    "imsa_bind": "imsa_b",
    "imsa_pre_reg": "imsa_r",
    "imsa_pre_svc": "imsa_s",
    "imss_set": "set",
    "post_settle": "settle",
    "imss_post_get": "post",
    "imsa_post_reg": "imsa_pr",
    "imsa_post_svc": "imsa_ps",
    "done": "done",
    "failed": "fail",
}

VALID_SUB1_SHORT = frozenset(SUB1_LONG_TO_SHORT.values()) | {"na", "unk"}

# Regex patterns matching exact hakios_nx789j_modem.c format strings verbatim
RE_M1_HEAD = re.compile(
    r"state=(?P<state>\S+)\s+keep=(?P<keep>\d+)\s+up_s=(?P<up_s>\d+)\s+"
    r"ssr\(c=(?P<ssr_c>\d+),r=(?P<ssr_r>\d+)/(?P<ssr_max>\d+),tot=(?P<ssr_tot>\d+),hr=(?P<ssr_hr>\d+)\)\s+"
    r"efs\(rdy=(?P<efs_rdy>\d+),vrc=(?P<efs_vrc>-?\d+)(?:,vok=(?P<efs_vok>\d+))?\)\s+"
    r"proxy\(held=0x(?P<proxy_held>[0-9a-fA-F]+),ho=(?P<proxy_ho>\d+),fb=(?P<proxy_fb>\d+),"
    r"dr=(?P<proxy_dr>\d+),ce0b=(?P<proxy_ce0b>\d+)\)"
)
RE_M1_DMS = re.compile(
    r"dms\(op=(?P<op>-?\d+)/(?P<op_name>[^,]+),tr=(?P<tr>\d+),p=(?P<polls>\d+),"
    r"off=0x(?P<off>[0-9a-fA-F]+),hwr=(?P<hwr>\d+)\)"
)
RE_M1_TFTP = re.compile(
    r"tftp\(rrq=(?P<rrq>\d+)/(?P<rrq_done>\d+),wrq=(?P<wrq>\d+)/(?P<wrq_done>\d+),"
    r"err=(?P<err>\d+),rej=(?P<rej>\d+),req=(?P<req>\d+),tx=(?P<tx_b>\d+)B,rx=(?P<rx_b>\d+)B(?:,nf=(?P<nf>\d+))?\)"
)
RE_M1_DHMS = re.compile(
    r"dhms\(u=(?P<used_k>\d+)/(?P<arena_k>\d+)K,s=(?P<slabs>\d+),q=(?P<q>\d+),a=(?P<a>\d+),f=(?P<f>\d+)\)"
)
RE_M1_RMTFS = re.compile(
    r"rmtfs\(o=(?P<o>\d+),a=(?P<a>\d+),r=(?P<r_ops>\d+)/(?P<r_b>\d+)B,"
    r"w=(?P<w_ops>\d+)/(?P<w_b>\d+)B,e=(?P<errs>\d+)\)"
)
RE_M1_SERVREG = re.compile(
    r"servreg\(reg=(?P<reg>\d+)(?:,i=(?P<ind>\d+),a=(?P<ack>\d+))?,st=0x(?P<st>[0-9a-fA-F]+)\)"
)
RE_M1_IMS = re.compile(
    r"ims\(st=(?P<st>[^,]+),en=(?P<en_b>-?\d+)->(?P<en_a>-?\d+),"
    r"v=(?P<v_b>-?\d+)->(?P<v_a>-?\d+),reg=(?P<r_b>-?\d+)->(?P<r_a>-?\d+),r=(?P<ret>\d+)\)"
)
RE_M1_SUB1 = re.compile(
    r"sub1\(st=(?P<st>[^,]+),en=(?P<en_b>-?\d+)->(?P<en_a>-?\d+),sk=(?P<sk>\d+)\)"
)
RE_M1_CRASH = re.compile(r"\bcrash=(?P<crash>.*)$")

RE_M2_HEAD = re.compile(
    r"active=(?P<active>\d+)\s+prov_en=(?P<prov_en>\d+)\s+"
    r"dms_on=(?P<dms_en>\d+)/(?P<dms_att>\d+)/(?P<dms_rc>-?\d+)\s+bb=(?P<bb>\d+)"
)
RE_M2_UIM = re.compile(
    r"uim\(ok=(?P<ok>\d+),fmt=(?P<fmt>[^,]+),cards=(?P<cards>\d+),st=(?P<st>\d+),err=(?P<err>\d+),"
    r"val=(?P<val>-?\d+),busy=(?P<busy>-?\d+),gw=0x(?P<gw_pri>[0-9a-fA-F]+)/0x(?P<gw_sec>[0-9a-fA-F]+),"
    r"usim=(?P<usim>\d+),app_st=(?P<app_st>\d+),pin=(?P<pin>[^,]+),prov=(?P<prov>[^,]+),"
    r"att=(?P<att>\d+),rc=(?P<rc_res>-?\d+)/(?P<rc_err>-?\d+),ind=(?P<ind>\d+)\)"
)
RE_M2_NAS = re.compile(
    r"nas\(ok=(?P<ok>\d+),reg=(?P<reg>\d+)/(?P<reg_name>[^,]+),cs=(?P<cs>\d+),ps=(?P<ps>\d+),"
    r"rat=(?P<rat>[^,]+),plmn=(?P<plmn>[^,]+),oper=(?P<oper>[^,]+),"
    r"srv=g(?P<sg>\d+)/w(?P<sw>\d+)/l(?P<sl>\d+)/n(?P<sn>\d+),dom=(?P<dom>\d+),"
    r"endc=(?P<endc_av>\d+)/(?P<dcnr>\d+),lte=(?P<lte>[^,]+),nr=(?P<nr>[^,]+),"
    r"rx=(?P<rx_s>\d+)/(?P<rx_i>\d+)/(?P<rx_g>\d+)\)"
)
RE_M2_CHK = re.compile(
    r"chk\(ok=(?P<ok>\d+),"
    r"proxy=0x(?P<proxy_held>[0-9a-fA-F]+)/ho(?P<ho>\d+)/fb(?P<fb>\d+)/r(?P<dr>\d+)/ce0=(?P<ce0>\d+),"
    r"sub1=(?P<sub1_st>[a-z0-9_]+)/(?P<sub1_b>-?\d+)->(?P<sub1_a>-?\d+)/sk(?P<sub1_sk>\d+),"
    r"ssr=(?P<ssr_c>\d+)/(?P<ssr_tot>\d+)/hr(?P<ssr_hr>\d+),"
    r"dark=(?P<dark>\d+)/ipm(?P<ipm>\d+),"
    r"leak=(?P<leak>\d+)/glq(?P<glq>\d+)/glf(?P<glf>\d+)/glt(?P<glt>\d+)/glr(?P<glr>\d+)/"
    r"rmt(?P<rmt_open>\d+)/(?P<rmt_reaps>\d+)/"
    r"tftp(?P<tftp_act>\d+)/(?P<tftp_perr>\d+)/(?P<tftp_rst>\d+)\)"
)
# Wave 12 backward-compatible read-only EFS/GLINK guard tail (optional on pre-Wave-12 firmware)
RE_GUARD_TAIL = re.compile(
    r"guard\(efs_fsg_ro=(?P<efs_fsg_ro>\d+),efs_rollbacks=(?P<efs_rollbacks>\d+),"
    r"efs_rb_err=(?P<efs_rb_err>\d+),efs_fsg_ro_rejects=(?P<efs_fsg_ro_rejects>\d+),"
    r"gl_starve_recov=(?P<gl_starve_recov>\d+),gl_stale_evict=(?P<gl_stale_evict>\d+)\)"
)

# Zero-PII detector: reject USIM AID hex, explicit IMSI/ICCID/IMEI/MSISDN labels, or 15+ digit subscriber IDs
RE_PII_PATTERNS = (
    ("usim_aid_hex", re.compile(r"a0000000(?:87|09|03|04|01|00)", re.IGNORECASE)),
    ("subscriber_label", re.compile(r"\b(?:imsi|iccid|imei|msisdn|aid)\s*[:=]", re.IGNORECASE)),
    ("long_digit_id", re.compile(r"(?<![0-9a-zA-Z_-])\d{15,20}(?![0-9a-zA-Z_-])")),
)

# COM6 serial replay patterns matching exact hakios_nx789j_modem.c say(...) templates verbatim
RE_SER_ABORT = re.compile(r"mpss-m1:\s+ABORT:\s*(?P<msg>.+)$")
RE_SER_EFS_GATE = re.compile(
    r"mpss-m1:\s+EFS gate load rc=(?P<rc>-?\d+)\s+ready=(?P<ready>\d+)"
)
RE_SER_EFS_VERIFY = re.compile(
    r"mpss-m1:\s+EFS LUN5 verify \((?P<tag>[^)]+)\):\s*(?P<status>[^(\r\n]+?)\s*\(rc=(?P<rc>-?\d+)\)"
)
RE_SER_PAS_AUTH = re.compile(
    r"mpss-l2:\s+(?P<name>modem_dtb|modem|ipa_fws)\s+\(PAS 0x(?P<pas>[0-9a-fA-F]+)\):\s+"
    r"PAS_AUTH_AND_RESET rc=(?P<rc>-?\d+)\s+ans=0x(?P<ans>[0-9a-fA-F]+)"
)
RE_SER_PAS_LOAD_FAIL = re.compile(
    r"mpss-m1:\s+boot #(?P<boot>\d+)\s+PAS load/auth failed\s+\(dtb=(?P<dtb_ok>\d+)/(?P<dtb_rc>-?\d+)\s+"
    r"modem=(?P<mod_ok>\d+)/(?P<mod_rc>-?\d+)\)"
)
RE_SER_DSM_FAIL = re.compile(
    r"mpss-m1:\s+boot #(?P<boot>\d+)\s+DSM1/DSM2 assign->mss failed"
)
RE_SER_PAS_SHUT_HELD = re.compile(
    r"mpss-l2:\s+(?P<name>\S+)\s+\(PAS 0x(?P<pas>[0-9a-fA-F]+)\):.*active_bit HELD"
)
RE_SER_PAS_SHUT = re.compile(
    r"mpss-l2:\s+(?P<name>\S+)\s+\(PAS 0x(?P<pas>[0-9a-fA-F]+)\):\s+PAS_SHUTDOWN(?:\s+final)?\s+"
    r"rc=(?P<rc>-?\d+)\s+ans=0x(?P<ans>[0-9a-fA-F]+)"
)
RE_SER_BOOT_READY = re.compile(
    r"mpss-m1:\s+boot #(?P<boot>\d+)\s+MPSS READY in (?P<ready_ms>-?\d+)\s+ms\s+\(hakios_mpss_state=1\)"
)
RE_SER_BOOT_TIMEOUT = re.compile(
    r"mpss-m1:\s+boot #(?P<boot>\d+)\s+MPSS READY timeout\s+\(crash=\"(?P<crash>[^\"]*)\"\)"
)
RE_SER_GLINK_ZERO = re.compile(
    r"mpss-m1:\s+boot #(?P<boot>\d+)\s+pre-boot GLINK desc zeroed\s+\(off=0x(?P<off>[0-9a-fA-F]+)\)"
)
RE_SER_QRTR_ANNOUNCED = re.compile(
    r"mpss-m1:\s+QRTR NEW_SERVER -> node (?P<node>\d+):\s+core=(?P<core>\d+)/4\b.*tftp4096=(?P<tftp>\d+)/16"
)
RE_SER_BRIDGE_READY = re.compile(
    r"mpss-m1:\s+M3 baseband bridge -> modem_ready=1\s+\(\+(?P<ms>\d+)\s+ms,"
)
RE_SER_PROXY_VOTE = re.compile(
    r"mpss-m1:\s+per-client RPMh proxy voted \(MODEM slot\):\s+held=0x(?P<held>[0-9a-fA-F]+)"
)
RE_SER_PROXY_DROP = re.compile(
    r"mpss-m1:\s+per-client RPMh proxy drop \((?P<reason>[^,]+),\s+"
    r"prev=0x(?P<prev>[0-9a-fA-F]+)\s+dropped=0x(?P<dropped>[0-9a-fA-F]+)\s+"
    r"rem=0x(?P<rem>[0-9a-fA-F]+)(?P<tail>[^)]*)\)"
)
RE_SER_IMS_SUB0_DONE = re.compile(
    r"mpss-ims:\s+done \((?P<reason>[^:]+):\s+ims_en (?P<en_b>-?\d+)->(?P<en_a>-?\d+)\s+"
    r"volte (?P<v_b>-?\d+)->(?P<v_a>-?\d+)\s+reg (?P<r_b>-?\d+)->(?P<r_a>-?\d+)\s+retries=(?P<ret>\d+)\)"
)
RE_SER_IMS_SUB1_DONE = re.compile(
    r"mpss-ims\[sub(?P<sub>\d+)\]:\s+done \((?P<reason>[^:]+):\s+ims_en (?P<en_b>-?\d+)->(?P<en_a>-?\d+)\s+"
    r"volte (?P<v_b>-?\d+)->(?P<v_a>-?\d+)\s+skipped=(?P<sk>\d+)\s+retries=(?P<ret>\d+)\)"
)
RE_SER_IMS_GIVE_UP = re.compile(
    r"mpss-ims(?P<subtag>\[sub\d+\])?:\s+give_up at step=(?P<step>\S+)\s+after (?P<ret>\d+) retries"
)
RE_SER_FATAL = re.compile(
    r"mpss-m1:\s+MPSS FATAL during (?P<phase>boot #\d+|resident run \(\+\d+\s+ms\)):\s+\"(?P<reason>[^\"]*)\""
)
RE_SER_SSREQ_RESTART = re.compile(
    r"mpss-m1:\s+honoring SSREQ PERIPHERAL_RESTART -> graceful SSCTL \+ SSR teardown"
)
RE_SER_GLINK_BROKEN = re.compile(
    r"mpss-m1:\s+GLINK broken -> triggering SSR teardown\s+\(crash=\"(?P<crash>[^\"]*)\"\)"
)
RE_SER_SSR_HANDLED = re.compile(
    r"mpss-m1:\s+SSR (?P<kind>crash|ssreq) #(?P<num>\d+) handled\s+"
    r"\(ready_ms=(?P<ready_ms>-?\d+)\s+up_s=(?P<up_s>\d+)\s+ssctl=(?P<ssctl>\d+)\s+"
    r"shut=(?P<shut_core>-?\d+)/(?P<shut_dtb>-?\d+)\s+win=(?P<win>\d+)/(?P<win_max>\d+)\s+"
    r"tot=(?P<tot>\d+)\s+hr=(?P<hr>\d+)\s+backoff=(?P<backoff>\d+)ms -> (?P<outcome>[^)]+)\)"
)
RE_SER_TFTP_FLUSH = re.compile(
    r"mpss-m1:\s+tftp guard flushed stuck pending sessions\s+\(stalled=(?P<stalled>\d+)\)"
)
RE_SER_RMTFS_ERR = re.compile(
    r"(?:mpss-m1:\s+(?:rmtfs (?:OPEN rejected|ALLOC_BUFF refused|iovec OOB|EFS write OOB)"
    r"|QRTR DEL_CLIENT \d+:\d+ -> reclaimed \d+ rmtfs handle\(s\))"
    r"|rmts_read_iovec failed).*$"
)
RE_SER_EFS_FSG_RO = re.compile(
    r"mpss-m1:\s+EFS golden fsg locked read-only post-boot \(ZERO LUN5 writes\)"
)
RE_SER_EFS_ROLLBACK = re.compile(
    r"mpss-m1:\s+rmtfs SSR EFS shadow rollback rc=(?P<rc>-?\d+)\s+"
    r"\(rb=(?P<rb>\d+)\s+err=(?P<err>\d+),\s+ZERO LUN5 writes\)"
)
RE_SER_FSG_RO_REFUSED = re.compile(
    r"mpss-m1:\s+rmtfs EFS write refused \(fsg read-only\):\s+\"(?P<path>[^\"]+)\"\s+"
    r"ents=(?P<ents>\d+)\s+bytes=(?P<bytes>\d+)"
)
RE_SER_GL_STARVE_RECOV = re.compile(
    r"mpss-m1:\s+GLINK TX intent starvation recovered \(recov=(?P<recov>\d+)\s+len=(?P<len>\d+)\)"
)
RE_SER_GL_STALE_EVICT = re.compile(
    r"mpss-m1:\s+GLINK stale remote TX intent evicted \(evict=(?P<evict>\d+)\)"
)
RE_SER_HEARTBEAT = re.compile(
    r"mpss-m1:\s+heartbeat \+(?P<up_s>\d+)s:\s+op_mode=(?P<op>-?\d+)\((?P<op_name>[^)]+)\)"
)
RE_SER_END_MODE = re.compile(
    r"mpss-m1:\s+=== END M1 RESIDENT MPSS MODE \(state=(?P<state>[^,]+),\s+efs_verify_rc=(?P<efs_rc>-?\d+),"
)


def _strip_sysctl_prefix(line: str, name: str | None = None) -> str:
    s = line.strip(" \t\r\n\x00")
    m = re.match(r"^status=(-?\d+):\s*(.*)$", s, flags=re.S)
    if m:
        st = int(m.group(1))
        if st != 0:
            raise ValueError(f"hot.py sysctl returned non-zero status={st}: {m.group(2).strip()}")
        s = m.group(2).strip(" \t\r\n\x00")
    if name and s.startswith(name + ":"):
        s = s[len(name) + 1:].strip(" \t\r\n\x00")
    elif name and s.startswith(name + "="):
        s = s[len(name) + 1:].strip(" \t\r\n\x00")
    else:
        m2 = re.match(r"^hw\.nx789j_mpss_(?:m1|m2|verify_efs)\s*[:=]\s*(.*)$", s)
        if m2:
            s = m2.group(1).strip(" \t\r\n\x00")
    return s


RE_COM6_TS_PREFIX = re.compile(
    r"^(?:\[\s*\d+(?:\.\d+)?\s*\]\s*|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\s+|\d{14,20}\s+)+"
)
RE_MPSS_PII_SCOPE = re.compile(
    r"(?:mpss-|rmtfs|modem|qmi|uim|nas|imsi|iccid|imei|msisdn|a0000000)",
    re.IGNORECASE,
)


def _extract_serial_pii_scope(text: str) -> list[str]:
    """Scope COM6 PII scan to MPSS/baseband/PII lines and strip leading boot timestamps (zero false positives)."""
    scoped: list[str] = []
    for raw in text.splitlines():
        if not raw or not RE_MPSS_PII_SCOPE.search(raw):
            continue
        cleaned = RE_COM6_TS_PREFIX.sub("", raw.lstrip())
        scoped.append(cleaned)
    return scoped


def check_zero_pii(texts: list[str]) -> list[str]:
    hits: list[str] = []
    for txt in texts:
        if not txt:
            continue
        for label, pat in RE_PII_PATTERNS:
            if pat.search(txt):
                hits.append(label)
    return sorted(set(hits))


def _parse_guard_tail(s: str) -> dict[str, int] | None:
    gm = RE_GUARD_TAIL.search(s)
    if not gm:
        return None
    return {
        "efs_fsg_ro": int(gm.group("efs_fsg_ro")),
        "efs_rollbacks": int(gm.group("efs_rollbacks")),
        "efs_rb_err": int(gm.group("efs_rb_err")),
        "efs_fsg_ro_rejects": int(gm.group("efs_fsg_ro_rejects")),
        "gl_starve_recov": int(gm.group("gl_starve_recov")),
        "gl_stale_evict": int(gm.group("gl_stale_evict")),
    }


def parse_mpss_m1(raw_line: str) -> dict[str, Any]:
    s = _strip_sysctl_prefix(raw_line, "hw.nx789j_mpss_m1")
    hm = RE_M1_HEAD.search(s)
    if not hm:
        raise ValueError(f"Unable to parse hw.nx789j_mpss_m1 header: {s[:140]!r}")

    out: dict[str, Any] = {
        "state": hm.group("state"),
        "keep": int(hm.group("keep")),
        "up_s": int(hm.group("up_s")),
        "ssr": {
            "crashes": int(hm.group("ssr_c")),
            "window_restarts": int(hm.group("ssr_r")),
            "max": int(hm.group("ssr_max")),
            "total_restarts": int(hm.group("ssr_tot")),
            "healthy_resets": int(hm.group("ssr_hr")),
        },
        "efs": {
            "ready": int(hm.group("efs_rdy")),
            "verify_rc": int(hm.group("efs_vrc")),
            "verify_ok": int(hm.group("efs_vok")) if hm.group("efs_vok") is not None else None,
        },
        "proxy": {
            "held_mask": int(hm.group("proxy_held"), 16),
            "handover_seen": int(hm.group("proxy_ho")),
            "fallback_dropped": int(hm.group("proxy_fb")),
            "drop_retries": int(hm.group("proxy_dr")),
            "ce0_brackets": int(hm.group("proxy_ce0b")),
        },
    }

    dm = RE_M1_DMS.search(s)
    if dm:
        out["dms"] = {
            "op_mode": int(dm.group("op")),
            "op_name": dm.group("op_name"),
            "transitions": int(dm.group("tr")),
            "polls": int(dm.group("polls")),
            "offline_reason": int(dm.group("off"), 16),
            "hw_restricted": int(dm.group("hwr")),
        }

    tm = RE_M1_TFTP.search(s)
    if tm:
        tftp_err = int(tm.group("err"))
        tftp_nf = int(tm.group("nf")) if tm.group("nf") is not None else None
        out["tftp"] = {
            "rrq": int(tm.group("rrq")),
            "rrq_done": int(tm.group("rrq_done")),
            "wrq": int(tm.group("wrq")),
            "wrq_done": int(tm.group("wrq_done")),
            "err_tx": tftp_err,
            "not_found": tftp_nf,
            "real_err": max(0, tftp_err - tftp_nf) if tftp_nf is not None else None,
            "rejected": int(tm.group("rej")),
            "requeue": int(tm.group("req")),
            "tx_bytes": int(tm.group("tx_b")),
            "rx_bytes": int(tm.group("rx_b")),
        }

    dhm = RE_M1_DHMS.search(s)
    if dhm:
        out["dhms"] = {
            "used_kb": int(dhm.group("used_k")),
            "arena_kb": int(dhm.group("arena_k")),
            "slabs": int(dhm.group("slabs")),
        }

    rm = RE_M1_RMTFS.search(s)
    if rm:
        out["rmtfs"] = {
            "opens": int(rm.group("o")),
            "allocs": int(rm.group("a")),
            "rd_ops": int(rm.group("r_ops")),
            "rd_bytes": int(rm.group("r_b")),
            "wr_ops": int(rm.group("w_ops")),
            "wr_bytes": int(rm.group("w_b")),
            "errs": int(rm.group("errs")),
        }

    srm = RE_M1_SERVREG.search(s)
    if srm:
        out["servreg"] = {
            "reg": int(srm.group("reg")),
            "ind": int(srm.group("ind")) if srm.group("ind") is not None else 0,
            "ack": int(srm.group("ack")) if srm.group("ack") is not None else 0,
            "state": int(srm.group("st"), 16),
        }

    im = RE_M1_IMS.search(s)
    if im:
        out["ims"] = {
            "phase": im.group("st"),
            "en_before": int(im.group("en_b")),
            "en_after": int(im.group("en_a")),
            "volte_before": int(im.group("v_b")),
            "volte_after": int(im.group("v_a")),
            "reg_before": int(im.group("r_b")),
            "reg_after": int(im.group("r_a")),
            "retries": int(im.group("ret")),
        }

    s1 = RE_M1_SUB1.search(s)
    if not s1:
        raise ValueError("Missing Wave 6 sub1(...) section in hw.nx789j_mpss_m1")
    out["sub1"] = {
        "phase": s1.group("st"),
        "phase_short": SUB1_LONG_TO_SHORT.get(s1.group("st"), s1.group("st")),
        "en_before": int(s1.group("en_b")),
        "en_after": int(s1.group("en_a")),
        "skipped": int(s1.group("sk")),
    }

    out["guard"] = _parse_guard_tail(s)

    cm = RE_M1_CRASH.search(s)
    out["crash"] = cm.group("crash").strip() if cm else "clean"
    return out


def parse_mpss_m2(raw_line: str) -> dict[str, Any]:
    s = _strip_sysctl_prefix(raw_line, "hw.nx789j_mpss_m2")
    hm = RE_M2_HEAD.search(s)
    um = RE_M2_UIM.search(s)
    nm = RE_M2_NAS.search(s)
    cm = RE_M2_CHK.search(s)
    if not hm or not um or not nm:
        raise ValueError(f"Unable to parse hw.nx789j_mpss_m2 core fields: {s[:140]!r}")
    if not cm:
        raise ValueError(f"Missing Wave 7 chk(...) self-check section in hw.nx789j_mpss_m2: {s[:140]!r}")

    return {
        "active": int(hm.group("active")),
        "prov_en": int(hm.group("prov_en")),
        "dms_online": {
            "enabled": int(hm.group("dms_en")),
            "attempted": int(hm.group("dms_att")),
            "rc": int(hm.group("dms_rc")),
        },
        "bb_bridge": int(hm.group("bb")),
        "uim": {
            "ok": int(um.group("ok")),
            "fmt": um.group("fmt"),
            "cards": int(um.group("cards")),
            "card_state": int(um.group("st")),
            "err": int(um.group("err")),
            "validity": int(um.group("val")),
            "busy": int(um.group("busy")),
            "gw_pri": int(um.group("gw_pri"), 16),
            "gw_sec": int(um.group("gw_sec"), 16),
            "usim": int(um.group("usim")),
            "app_state": int(um.group("app_st")),
            "pin": um.group("pin"),
            "prov": um.group("prov"),
            "attempted": int(um.group("att")),
            "ind": int(um.group("ind")),
        },
        "nas": {
            "ok": int(nm.group("ok")),
            "reg": int(nm.group("reg")),
            "reg_name": nm.group("reg_name"),
            "cs": int(nm.group("cs")),
            "ps": int(nm.group("ps")),
            "rat": nm.group("rat"),
            "plmn": nm.group("plmn"),
            "oper": nm.group("oper"),
            "endc_avail": int(nm.group("endc_av")),
            "dcnr_restricted": int(nm.group("dcnr")),
            "lte": nm.group("lte"),
            "nr": nm.group("nr"),
        },
        "chk": {
            "ok": int(cm.group("ok")),
            "proxy_held": int(cm.group("proxy_held"), 16),
            "handover_seen": int(cm.group("ho")),
            "proxy_fallback": int(cm.group("fb")),
            "proxy_drop_retries": int(cm.group("dr")),
            "ce0_brackets": int(cm.group("ce0")),
            "sub1_phase": cm.group("sub1_st"),
            "sub1_en_before": int(cm.group("sub1_b")),
            "sub1_en_after": int(cm.group("sub1_a")),
            "sub1_skipped": int(cm.group("sub1_sk")),
            "ssr_crashes": int(cm.group("ssr_c")),
            "ssr_total_restarts": int(cm.group("ssr_tot")),
            "ssr_healthy_resets": int(cm.group("ssr_hr")),
            "dark_backoff": int(cm.group("dark")),
            "ipa_dark_idle": int(cm.group("ipm")),
            "leak": int(cm.group("leak")),
            "gl_rx_qlen": int(cm.group("glq")),
            "gl_partial_cnt": int(cm.group("glf")),
            "gl_stale_tx_cnt": int(cm.group("glt")),
            "gl_reaps_reconn": int(cm.group("glr")),
            "rmtfs_open": int(cm.group("rmt_open")),
            "rmtfs_reaps": int(cm.group("rmt_reaps")),
            "tftp_active": int(cm.group("tftp_act")),
            "tftp_pend_err": int(cm.group("tftp_perr")),
            "tftp_stall_resets": int(cm.group("tftp_rst")),
        },
        "guard": _parse_guard_tail(s),
    }


def parse_verify_efs(raw_line: str) -> int:
    """Parse hw.nx789j_mpss_verify_efs from ASCII decimal OR raw hot.py sysctl 4/8-byte LE int."""
    raw = raw_line.rstrip("\r\n")
    m_st = re.match(r"^status=(-?\d+): (.*)$", raw, flags=re.S)
    if m_st:
        st = int(m_st.group(1))
        payload = m_st.group(2)
        if st != 0:
            raise ValueError(f"hot.py sysctl returned non-zero status={st}: {payload.strip()}")
        # Raw XNU CTLTYPE_INT payload passed verbatim by scripts/host/hot.py cmd_sysctl()
        if ("\x00" in payload or "\ufffd" in payload) and len(payload) in (4, 8):
            if all(ch == "\x00" for ch in payload):
                return 0
            if "\ufffd" in payload:
                return -1
            if all(ord(ch) < 0x80 for ch in payload):
                return int.from_bytes(payload.encode("latin-1"), "little", signed=True)
    s = _strip_sysctl_prefix(raw_line, "hw.nx789j_mpss_verify_efs")
    m = re.match(r"^(-?\d+)$", s)
    if not m:
        raise ValueError(f"Unable to parse hw.nx789j_mpss_verify_efs integer: {s!r}")
    return int(m.group(1))


def extract_mpss_stream(text: str) -> tuple[str | None, str | None, int | None]:
    """Extract optional (m1_line, m2_line, efs_rc) from combined stdin or sysctl dump."""
    m1_line: str | None = None
    m2_line: str | None = None
    efs_rc: int | None = None

    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if m1_line is None and (
            s.startswith("hw.nx789j_mpss_m1")
            or ("state=" in s and "ssr(" in s and "proxy(" in s and "sub1(" in s)
        ):
            m1_line = s
            continue
        if m2_line is None and (
            s.startswith("hw.nx789j_mpss_m2")
            or ("active=" in s and "uim(" in s and "nas(" in s and "chk(" in s)
        ):
            m2_line = s
            continue
        if efs_rc is None and (
            s.startswith("hw.nx789j_mpss_verify_efs")
            or re.match(r"^(?:status=0:\s*)?-?\d+$", s)
        ):
            efs_rc = parse_verify_efs(s)
            continue
    return m1_line, m2_line, efs_rc


def _finalize_verdict(
    profile: str,
    checks: list[dict[str, Any]],
    m1: dict[str, Any] | None,
    m2: dict[str, Any] | None,
    efs_rc: int | None,
) -> dict[str, Any]:
    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    zero_pii_ok = not any(c["name"] == "zero_pii_hygiene" and not c["ok"] for c in checks)
    guard_eff = (
        m2["guard"] if (m2 is not None and m2.get("guard") is not None)
        else (m1["guard"] if (m1 is not None and m1.get("guard") is not None) else None)
    )
    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if (failed == 0 and passed > 0) else "FAIL",
        "readonly": True,
        "zero_pii_ok": zero_pii_ok,
        "lun5_touched": False,
        "profile": profile,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "summary": {
            "m1_present": m1 is not None,
            "m2_present": m2 is not None,
            "efs_verify_rc": efs_rc if efs_rc is not None else (m1["efs"]["verify_rc"] if m1 else None),
            "efs_verify_ok": m1["efs"].get("verify_ok") if m1 else None,
            "chk": m2["chk"] if m2 else None,
            "guard": guard_eff,
            "state": m1["state"] if m1 else None,
            "up_s": m1["up_s"] if m1 else None,
            "crash": m1["crash"] if m1 else None,
            "proxy": m1["proxy"] if m1 else None,
            "sub1": m1["sub1"] if m1 else None,
            "ssr": m1["ssr"] if m1 else None,
            "rmtfs": m1.get("rmtfs") if m1 else None,
            "tftp": m1.get("tftp") if m1 else None,
            "servreg": m1.get("servreg") if m1 else None,
            "nas_rat": m2["nas"]["rat"] if m2 else None,
            "nas_reg": m2["nas"]["reg_name"] if m2 else None,
            "uim_cards": m2["uim"]["cards"] if m2 else None,
        },
    }


def verify_mpss_snapshot(
    m1_text: str | None = None,
    m2_text: str | None = None,
    efs_rc: int | None = None,
    expect_profile: str = "any",
) -> dict[str, Any]:
    """Validate MPSS M1/M2/EFS readonly telemetry and return a strict JSON verdict."""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    if m1_text is None and m2_text is None:
        add("input_present", False, "Neither hw.nx789j_mpss_m1 nor hw.nx789j_mpss_m2 provided")
        return _finalize_verdict(expect_profile, checks, None, None, efs_rc)

    # 1. Zero-PII check across raw inputs before parsing
    pii_hits = check_zero_pii([m1_text or "", m2_text or ""])
    add("zero_pii_hygiene", len(pii_hits) == 0,
        "0 PII patterns found" if not pii_hits else f"PII leak detected: {pii_hits}")

    m1: dict[str, Any] | None = None
    m2: dict[str, Any] | None = None

    if m1_text is not None:
        try:
            m1 = parse_mpss_m1(m1_text)
            add("parse_mpss_m1", True, f"state={m1['state']} up_s={m1['up_s']}")
        except Exception as exc:
            add("parse_mpss_m1", False, str(exc))

    if m2_text is not None:
        try:
            m2 = parse_mpss_m2(m2_text)
            add("parse_mpss_m2", True, f"active={m2['active']} bb={m2['bb_bridge']} chk.ok={m2['chk']['ok']}")
        except Exception as exc:
            add("parse_mpss_m2", False, str(exc))

    if (m1_text is not None and m1 is None) or (m2_text is not None and m2 is None):
        return _finalize_verdict(expect_profile, checks, m1, m2, efs_rc)

    # 2. Zero LUN 5 writes / EFS integrity gate
    if efs_rc is not None:
        add("efs_lun5_verify_clean", efs_rc == 0, f"hw.nx789j_mpss_verify_efs={efs_rc}")
    if m1 is not None:
        m1_rdy = m1["efs"]["ready"]
        m1_vrc = m1["efs"]["verify_rc"]
        m1_vok = m1["efs"].get("verify_ok")
        # Cold-boot first-read guard (#1196): if m1 was captured before verify_efs ran (vrc=-1 sentinel),
        # accept ONLY when rdy==1 AND explicit live verify_efs==0 (never allow real negative error codes like -5).
        cold_first_read_ok = (m1_rdy == 1 and m1_vrc == -1 and efs_rc == 0)
        vok_consistent = (m1_vok is None) or (m1_vrc != 0) or (m1_vok >= 1)
        efs_ok = (m1_rdy == 1 and (m1_vrc == 0 or cold_first_read_ok) and vok_consistent)
        add("m1_efs_shadow_clean", efs_ok,
            f"rdy={m1_rdy} vrc={m1_vrc}"
            + (f" vok={m1_vok}" if m1_vok is not None else "")
            + (" (cold-boot sentinel accepted via live verify_efs=0)" if cold_first_read_ok else ""))
        if efs_rc is not None:
            parity_ok = (efs_rc == m1_vrc) or cold_first_read_ok
            add("efs_rc_parity", parity_ok,
                f"verify_efs={efs_rc} m1.vrc={m1_vrc}" + (" (cold-boot sentinel)" if cold_first_read_ok else ""))

    # 3. Resident health & bounded SSR checks (M1)
    if m1 is not None:
        add("m1_state_running", m1["state"] == "running", f"state={m1['state']}")
        ssr = m1["ssr"]
        ssr_bounds_ok = (
            ssr["window_restarts"] <= ssr["max"]
            and ssr["total_restarts"] <= SSR_TOTAL_CAP
            and ssr["total_restarts"] >= ssr["window_restarts"]
        )
        add("ssr_bounded_limits", ssr_bounds_ok,
            f"c={ssr['crashes']} r={ssr['window_restarts']}/{ssr['max']} tot={ssr['total_restarts']}/{SSR_TOTAL_CAP} hr={ssr['healthy_resets']}")
        p = m1["proxy"]
        add("m1_proxy_votes_released",
            p["held_mask"] == 0 and (p["handover_seen"] == 1 or p["fallback_dropped"] == 1),
            f"held=0x{p['held_mask']:x} ho={p['handover_seen']} fb={p['fallback_dropped']} dr={p['drop_retries']} ce0b={p['ce0_brackets']}")

    # 4. Wave 7 chk(...) machine-parseable self-check invariants (M2)
    if m2 is not None:
        chk = m2["chk"]
        add("chk_sub1_phase_valid", chk["sub1_phase"] in VALID_SUB1_SHORT,
            f"sub1_phase={chk['sub1_phase']}")

        # Leak arithmetic consistency: leak MUST equal glq + glf + glt + tftp_pend_err
        calc_leak = chk["gl_rx_qlen"] + chk["gl_partial_cnt"] + chk["gl_stale_tx_cnt"] + chk["tftp_pend_err"]
        add("chk_leak_math_exact", chk["leak"] == calc_leak,
            f"reported={chk['leak']} sum={calc_leak}")
        add("chk_zero_leaked_buffers", chk["leak"] == 0 and calc_leak == 0,
            f"glq={chk['gl_rx_qlen']} glf={chk['gl_partial_cnt']} glt={chk['gl_stale_tx_cnt']} tftp_perr={chk['tftp_pend_err']}")

        add("chk_proxy_votes_released",
            chk["proxy_held"] == 0 and (chk["handover_seen"] == 1 or chk["proxy_fallback"] == 1),
            f"held=0x{chk['proxy_held']:x} ho={chk['handover_seen']} fb={chk['proxy_fallback']} dr={chk['proxy_drop_retries']} ce0={chk['ce0_brackets']}")

        sub1_done_ok = (
            chk["sub1_phase"] == "done"
            and (chk["sub1_en_after"] == 0 or chk["sub1_skipped"] == 1)
        )
        add("chk_sub1_quiesce_complete", sub1_done_ok,
            f"sub1={chk['sub1_phase']}/{chk['sub1_en_before']}->{chk['sub1_en_after']}/sk{chk['sub1_skipped']}")

        add("chk_ssr_total_cap", chk["ssr_total_restarts"] <= SSR_TOTAL_CAP,
            f"ssr_c={chk['ssr_crashes']} tot={chk['ssr_total_restarts']}/{SSR_TOTAL_CAP} hr={chk['ssr_healthy_resets']}")

        add("chk_selfcheck_ok_flag", chk["ok"] == 1,
            f"chk.ok={chk['ok']}")

    # 5. Cross-source M1 <-> M2 parity when both are provided
    if m1 is not None and m2 is not None:
        chk = m2["chk"]
        mismatches: list[str] = []
        if m1["proxy"]["held_mask"] != chk["proxy_held"]:
            mismatches.append(f"proxy_held(m1=0x{m1['proxy']['held_mask']:x},m2=0x{chk['proxy_held']:x})")
        if m1["proxy"]["handover_seen"] != chk["handover_seen"]:
            mismatches.append(f"ho(m1={m1['proxy']['handover_seen']},m2={chk['handover_seen']})")
        if m1["proxy"]["fallback_dropped"] != chk["proxy_fallback"]:
            mismatches.append(f"fb(m1={m1['proxy']['fallback_dropped']},m2={chk['proxy_fallback']})")
        if m1["proxy"]["drop_retries"] != chk["proxy_drop_retries"]:
            mismatches.append(f"dr(m1={m1['proxy']['drop_retries']},m2={chk['proxy_drop_retries']})")
        if m1["proxy"]["ce0_brackets"] != chk["ce0_brackets"]:
            mismatches.append(f"ce0(m1={m1['proxy']['ce0_brackets']},m2={chk['ce0_brackets']})")
        if m1["ssr"]["crashes"] != chk["ssr_crashes"]:
            mismatches.append(f"ssr_c(m1={m1['ssr']['crashes']},m2={chk['ssr_crashes']})")
        if m1["ssr"]["total_restarts"] != chk["ssr_total_restarts"]:
            mismatches.append(f"ssr_tot(m1={m1['ssr']['total_restarts']},m2={chk['ssr_total_restarts']})")
        if m1["ssr"]["healthy_resets"] != chk["ssr_healthy_resets"]:
            mismatches.append(f"ssr_hr(m1={m1['ssr']['healthy_resets']},m2={chk['ssr_healthy_resets']})")
        if m1["sub1"]["phase_short"] != chk["sub1_phase"]:
            mismatches.append(f"sub1_st(m1={m1['sub1']['phase_short']},m2={chk['sub1_phase']})")
        if m1["sub1"]["en_before"] != chk["sub1_en_before"] or m1["sub1"]["en_after"] != chk["sub1_en_after"]:
            mismatches.append("sub1_en_mismatch")
        if m1["sub1"]["skipped"] != chk["sub1_skipped"]:
            mismatches.append(f"sub1_sk(m1={m1['sub1']['skipped']},m2={chk['sub1_skipped']})")
        g1 = m1.get("guard")
        g2 = m2.get("guard")
        if g1 is not None and g2 is not None:
            for gk in ("efs_fsg_ro", "efs_rollbacks", "efs_rb_err", "efs_fsg_ro_rejects", "gl_starve_recov", "gl_stale_evict"):
                if g1[gk] != g2[gk]:
                    mismatches.append(f"guard.{gk}(m1={g1[gk]},m2={g2[gk]})")
        add("m1_m2_cross_source_parity", len(mismatches) == 0,
            "100% M1/M2 field parity" if not mismatches else ", ".join(mismatches))

    # 5b. Wave 12 optional EFS/GLINK guard(...) read-only telemetry invariants (backward-compatible)
    guard = (
        m2["guard"] if (m2 is not None and m2.get("guard") is not None)
        else (m1["guard"] if (m1 is not None and m1.get("guard") is not None) else None)
    )
    if guard is not None:
        running_efs = (
            (m1 is not None and m1["efs"]["ready"] == 1 and m1["state"] == "running")
            or (m1 is None and m2 is not None and m2["active"] == 1)
        )
        if running_efs:
            add("guard_efs_fsg_ro_locked", guard["efs_fsg_ro"] == 1,
                f"efs_fsg_ro={guard['efs_fsg_ro']} fsg_rej={guard['efs_fsg_ro_rejects']}")
        add("guard_efs_rollback_clean", guard["efs_rb_err"] == 0,
            f"efs_rollbacks={guard['efs_rollbacks']} efs_rb_err={guard['efs_rb_err']} "
            f"gl_starve_recov={guard['gl_starve_recov']} gl_stale_evict={guard['gl_stale_evict']}")

    # 6. Profile-specific assertions
    if expect_profile == "dark-soak" and m2 is not None:
        chk = m2["chk"]
        add("profile_dark_soak_idle",
            chk["dark_backoff"] == 1 and chk["ipa_dark_idle"] == 1 and chk["leak"] == 0,
            f"dark={chk['dark_backoff']} ipm={chk['ipa_dark_idle']} leak={chk['leak']}")
    elif expect_profile == "ssr-recovered" and m2 is not None:
        chk = m2["chk"]
        g_ssr_ok = (guard is None) or (guard["efs_fsg_ro"] == 1 and guard["efs_rollbacks"] >= 1 and guard["efs_rb_err"] == 0)
        add("profile_ssr_recovered",
            chk["ssr_total_restarts"] >= 1 and chk["ce0_brackets"] >= 1 and chk["proxy_held"] == 0 and chk["ok"] == 1 and g_ssr_ok,
            f"tot={chk['ssr_total_restarts']} ce0={chk['ce0_brackets']} hr={chk['ssr_healthy_resets']}"
            + (f" efs_rb={guard['efs_rollbacks']}/{guard['efs_rb_err']}" if guard is not None else ""))
    elif expect_profile == "dsds-active" and m2 is not None:
        chk = m2["chk"]
        add("profile_dsds_sub1_quiesced",
            chk["sub1_phase"] == "done" and chk["sub1_en_before"] == 1 and chk["sub1_en_after"] == 0 and chk["sub1_skipped"] == 0,
            f"sub1={chk['sub1_phase']}/{chk['sub1_en_before']}->{chk['sub1_en_after']}/sk{chk['sub1_skipped']}")
    elif expect_profile == "single-sim-skip" and m2 is not None:
        chk = m2["chk"]
        add("profile_single_sim_sub1_skip",
            chk["sub1_phase"] == "done" and chk["sub1_skipped"] == 1,
            f"sub1={chk['sub1_phase']}/sk{chk['sub1_skipped']}")
    elif expect_profile == "handover-fallback" and m2 is not None:
        chk = m2["chk"]
        add("profile_handover_fallback",
            chk["proxy_held"] == 0 and chk["handover_seen"] == 0 and chk["proxy_fallback"] == 1,
            f"held=0x{chk['proxy_held']:x} ho={chk['handover_seen']} fb={chk['proxy_fallback']}")
    elif expect_profile == "v58-wave7-live":
        rmt = m1.get("rmtfs") if m1 is not None else None
        srvr = m1.get("servreg") if m1 is not None else None
        w7_ok = (
            m1 is not None
            and m1["state"] == "running"
            and m1["ssr"]["crashes"] == 0
            and rmt is not None
            and rmt["opens"] >= 2
            and rmt["rd_bytes"] >= 4194304
            and rmt["errs"] == 0
            and srvr is not None
            and srvr["reg"] == 1
            and guard is not None
            and guard["efs_fsg_ro"] == 1
            and guard["efs_rb_err"] == 0
            and (efs_rc in (None, 0))
        )
        add("profile_v58_wave7_live", w7_ok,
            f"state={m1['state'] if m1 else None} ssr_c={m1['ssr']['crashes'] if m1 else None} "
            f"rmtfs_o={rmt['opens'] if rmt else None} rmtfs_rd={rmt['rd_bytes'] if rmt else None}B "
            f"rmtfs_e={rmt['errs'] if rmt else None} servreg={srvr['reg'] if srvr else None} "
            f"fsg_ro={guard['efs_fsg_ro'] if guard else None}")
    elif expect_profile == "v58-wave8-live":
        rmt = m1.get("rmtfs") if m1 is not None else None
        srvr = m1.get("servreg") if m1 is not None else None
        w8_ok = (
            m1 is not None
            and m1["state"] == "running"
            and m1["ssr"]["crashes"] == 0
            and m1["ssr"]["total_restarts"] == 0
            and m1["efs"]["ready"] == 1
            and m1["efs"]["verify_rc"] == 0
            and rmt is not None
            and rmt["opens"] >= 2
            and rmt["rd_bytes"] >= 4194304
            and rmt["errs"] == 0
            and srvr is not None
            and srvr["reg"] == 1
            and guard is not None
            and guard["efs_fsg_ro"] == 1
            and guard["efs_rb_err"] == 0
            and (efs_rc in (None, 0))
        )
        add("profile_v58_wave8_live", w8_ok,
            f"state={m1['state'] if m1 else None} ssr_tot={m1['ssr']['total_restarts'] if m1 else None} "
            f"vrc={m1['efs']['verify_rc'] if m1 else None} rmtfs_rd={rmt['rd_bytes'] if rmt else None}B "
            f"rmtfs_e={rmt['errs'] if rmt else None} servreg={srvr['reg'] if srvr else None} "
            f"fsg_ro={guard['efs_fsg_ro'] if guard else None}")
    elif expect_profile == "v58-wave9-live":
        rmt = m1.get("rmtfs") if m1 is not None else None
        srvr = m1.get("servreg") if m1 is not None else None
        w9_ok = (
            m1 is not None
            and m1["state"] == "running"
            and m1["ssr"]["crashes"] == 0
            and m1["ssr"]["total_restarts"] == 0
            and m1["efs"]["ready"] == 1
            and m1["efs"]["verify_rc"] == 0
            and rmt is not None
            and rmt["opens"] >= 2
            and rmt["rd_bytes"] >= 4194304
            and rmt["errs"] == 0
            and srvr is not None
            and srvr["reg"] == 1
            and guard is not None
            and guard["efs_fsg_ro"] == 1
            and guard["efs_rb_err"] == 0
            and (efs_rc in (None, 0))
        )
        add("profile_v58_wave9_live", w9_ok,
            f"state={m1['state'] if m1 else None} ssr_tot={m1['ssr']['total_restarts'] if m1 else None} "
            f"vrc={m1['efs']['verify_rc'] if m1 else None} rmtfs_rd={rmt['rd_bytes'] if rmt else None}B "
            f"rmtfs_e={rmt['errs'] if rmt else None} servreg={srvr['reg'] if srvr else None} "
            f"fsg_ro={guard['efs_fsg_ro'] if guard else None}")

    return _finalize_verdict(expect_profile, checks, m1, m2, efs_rc)


def _make_fixture(profile: str) -> tuple[str, str, int]:
    """Build deterministic realistic (m1_line, m2_line, efs_rc) fixtures matching modem.c verbatim."""
    cfg = {
        "state": "running", "up_s": 420,
        "ssr_c": 0, "ssr_r": 0, "ssr_max": 3, "ssr_tot": 0, "ssr_hr": 0,
        "efs_rdy": 1, "efs_vrc": 0,
        "proxy_held": 0, "ho": 1, "fb": 0, "dr": 0, "ce0": 0,
        "sub1_long": "done", "sub1_short": "done", "sub1_b": 1, "sub1_a": 0, "sub1_sk": 0,
        "dark": 0, "ipm": 0,
        "glq": 0, "glf": 0, "glt": 0, "glr": 0,
        "rmt_open": 0, "rmt_reaps": 0,
        "tftp_act": 0, "tftp_perr": 0, "tftp_rst": 0,
        "efs_fsg_ro": 1, "efs_rb": 0, "efs_rb_err": 0,
        "efs_fsg_rej": 0, "gl_starve": 0, "gl_evict": 0,
        "tftp_str": "tftp(rrq=18/18,wrq=2/2,err=0,rej=0,req=0,tx=131072B,rx=4096B)",
        "rmtfs_str": "rmtfs(o=4,a=4,r=64/262144B,w=8/32768B,e=0)",
        "servreg_str": "servreg(reg=1,i=1,a=1,st=0x7fffffff)",
        "plmn": "460-00", "oper": "CMCC",
        "crash": "clean",
    }
    if profile == "healthy-resident":
        pass
    elif profile == "dark-soak":
        cfg.update(up_s=14400, dark=1, ipm=1, glr=1, rmt_reaps=2, tftp_rst=1, gl_starve=1, gl_evict=1)
    elif profile == "ssr-recovered":
        cfg.update(
            up_s=920, ssr_c=2, ssr_r=1, ssr_tot=2, ssr_hr=1, dr=1, ce0=2,
            efs_rb=2, efs_fsg_rej=1, gl_starve=1, gl_evict=1,
            crash="recovered_prior_fatal",
        )
    elif profile == "dsds-active":
        cfg.update(up_s=610, sub1_b=1, sub1_a=0, sub1_sk=0)
    elif profile == "single-sim-skip":
        cfg.update(up_s=310, sub1_b=-1, sub1_a=-1, sub1_sk=1)
    elif profile == "handover-fallback":
        cfg.update(up_s=500, ho=0, fb=1, dr=1)
    elif profile == "v58-wave7-live":
        # Sanitized live NX789J SM8750 v58-wave7 silicon baseline (#1158: 0 SSR, active 4 MiB EFS-RAM rmtfs, fsg_ro=1, 5G online)
        cfg.update(
            up_s=48, ssr_c=0, ssr_r=0, ssr_tot=0, ssr_hr=0,
            rmt_open=2, rmt_reaps=0,
            tftp_str="tftp(rrq=51/38,wrq=4/4,err=3,rej=0,req=57,tx=482768B,rx=6B)",
            rmtfs_str="rmtfs(o=2,a=1,r=3/4194304B,w=0/0B,e=0)",
            servreg_str="servreg(reg=1,i=1,a=1,st=0x1fffffff)",
            plmn="460-01", oper="CUCC",
            crash="clean",
        )
    elif profile == "v58-wave8-live":
        # Sanitized live NX789J SM8750 v58-wave8 silicon baseline (#1196: 75.5s boot, verify_efs-first vrc=0, 0 SSR, 4 MiB rmtfs, fsg_ro=1)
        cfg.update(
            up_s=76, ssr_c=0, ssr_r=0, ssr_tot=0, ssr_hr=0,
            efs_rdy=1, efs_vrc=0,
            rmt_open=2, rmt_reaps=0,
            tftp_str="tftp(rrq=51/38,wrq=4/4,err=3,rej=0,req=57,tx=482768B,rx=6B)",
            rmtfs_str="rmtfs(o=2,a=1,r=3/4194304B,w=0/0B,e=0)",
            servreg_str="servreg(reg=1,i=1,a=1,st=0x1fffffff)",
            plmn="460-01", oper="CUCC",
            crash="clean",
        )
    elif profile == "v58-wave9-live":
        # Sanitized live NX789J SM8750 v58-wave9 silicon baseline (#1267: 72.3s boot, verify_mpss_live:com7 PASS, 0 SSR, 4 MiB rmtfs, fsg_ro=1)
        cfg.update(
            up_s=91, ssr_c=0, ssr_r=0, ssr_tot=0, ssr_hr=0,
            efs_rdy=1, efs_vrc=0,
            rmt_open=2, rmt_reaps=0,
            tftp_str="tftp(rrq=51/38,wrq=4/4,err=3,rej=0,req=57,tx=482768B,rx=6B)",
            rmtfs_str="rmtfs(o=2,a=1,r=3/4194304B,w=1/4194304B,e=0)",
            servreg_str="servreg(reg=1,i=1,a=1,st=0x1fffffff)",
            plmn="460-01", oper="CUCC",
            crash="clean",
        )
    else:
        raise ValueError(f"Unknown offline fixture profile: {profile}")

    leak = cfg["glq"] + cfg["glf"] + cfg["glt"] + cfg["tftp_perr"]
    chk_ok = 1 if (cfg["proxy_held"] == 0 and cfg["sub1_short"] == "done" and leak == 0 and cfg["efs_rb_err"] == 0) else 0
    guard_s = (
        f"guard(efs_fsg_ro={cfg['efs_fsg_ro']},efs_rollbacks={cfg['efs_rb']},"
        f"efs_rb_err={cfg['efs_rb_err']},efs_fsg_ro_rejects={cfg['efs_fsg_rej']},"
        f"gl_starve_recov={cfg['gl_starve']},gl_stale_evict={cfg['gl_evict']})"
    )

    m1 = (
        f"hw.nx789j_mpss_m1: state={cfg['state']} keep=1 up_s={cfg['up_s']} "
        f"ssr(c={cfg['ssr_c']},r={cfg['ssr_r']}/{cfg['ssr_max']},tot={cfg['ssr_tot']},hr={cfg['ssr_hr']}) "
        f"efs(rdy={cfg['efs_rdy']},vrc={cfg['efs_vrc']}) "
        f"proxy(held=0x{cfg['proxy_held']:x},ho={cfg['ho']},fb={cfg['fb']},dr={cfg['dr']},ce0b={cfg['ce0']}) "
        "dms(op=0/ONLINE,tr=1,p=4,off=0x0,hwr=0) "
        f"{cfg['tftp_str']} "
        "dhms(u=23552/28576K,s=4,q=7,a=4,f=0) "
        f"{cfg['rmtfs_str']} "
        f"ssreq(rx=0,pr=0) {cfg['servreg_str']} "
        "ims(st=done,en=1->0,v=1->1,reg=2->0,r=0) "
        f"sub1(st={cfg['sub1_long']},en={cfg['sub1_b']}->{cfg['sub1_a']},sk={cfg['sub1_sk']}) "
        f"{guard_s} "
        f"crash={cfg['crash']}"
    )
    m2 = (
        "hw.nx789j_mpss_m2: active=1 prov_en=0 dms_on=0/0/-1 bb=1 "
        "uim(ok=1,fmt=ext,cards=2,st=1,err=0,val=1,busy=0,gw=0x0000/0x0100,usim=1,app_st=4,pin=disabled,prov=deny_disabled,att=0,rc=-1/-1,ind=2) "
        f"nas(ok=1,reg=1/registered,cs=1,ps=1,rat=NR5G-NSA,plmn={cfg['plmn']},oper={cfg['oper']},srv=g0/w0/l2/n2,dom=3,endc=1/0,lte=-93/-9/-0.5,nr=-88/-11/18.4,rx=4/4/4) "
        f"chk(ok={chk_ok},proxy=0x{cfg['proxy_held']:x}/ho{cfg['ho']}/fb{cfg['fb']}/r{cfg['dr']}/ce0={cfg['ce0']},"
        f"sub1={cfg['sub1_short']}/{cfg['sub1_b']}->{cfg['sub1_a']}/sk{cfg['sub1_sk']},"
        f"ssr={cfg['ssr_c']}/{cfg['ssr_tot']}/hr{cfg['ssr_hr']},"
        f"dark={cfg['dark']}/ipm{cfg['ipm']},"
        f"leak={leak}/glq{cfg['glq']}/glf{cfg['glf']}/glt{cfg['glt']}/glr{cfg['glr']}/"
        f"rmt{cfg['rmt_open']}/{cfg['rmt_reaps']}/"
        f"tftp{cfg['tftp_act']}/{cfg['tftp_perr']}/{cfg['tftp_rst']}) "
        f"{guard_s}"
    )
    return m1, m2, int(cfg["efs_vrc"])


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


RE_VALID_COM7_PORT = re.compile(
    r"^(?:COM\d{1,3}|/dev/(?:tty|cu)\.[A-Za-z0-9._-]+|/dev/tty(?:USB|ACM|S)\d+)$",
    re.IGNORECASE,
)


def _validate_com7_port(port: str) -> str:
    """Strictly validate serial port identifier (blocks shell/flag injection)."""
    p = port.strip()
    if not p or not RE_VALID_COM7_PORT.match(p):
        raise ValueError(f"Refusing invalid serial port identifier: {port!r}")
    return p


def _validate_readonly_sysctl_name(sysctl_name: str) -> str:
    """Strictly enforce readonly sysctl allowlist (zero write / injection / stop / smoke risk)."""
    name = sysctl_name.strip()
    if "=" in name or " " in name or ";" in name or name not in READONLY_ALLOWED_SYSCTLS:
        raise ValueError(f"Refusing non-readonly sysctl query: {sysctl_name!r}")
    return name


def _is_transient_com7_error(msg: str) -> bool:
    low = msg.lower()
    return any(
        k in low
        for k in (
            "timeout",
            "timed out",
            "access is denied",
            "permissionerror",
            "serialexception",
            "busy",
            "hotr",
            "crc",
            "empty response",
            "resource temporarily unavailable",
        )
    )


class Com7TransportError(RuntimeError):
    """Structured read-only COM7 transport error carrying retry telemetry (zero bare tracebacks)."""

    def __init__(self, message: str, error_code: str, transport: dict[str, Any]) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.transport = transport


def _run_readonly_com7_sysctl(
    hot_py: Path,
    port: str,
    sysctl_name: str,
    timeout_s: int,
    runner=subprocess.run,
    retries: int = 1,
    sleeper=time.sleep,
    stats: dict[str, int] | None = None,
) -> str:
    """Invoke `hot.py --port PORT sysctl NAME` with strictly NO value argument (100% read-only, UTF-8 safe)."""
    safe_port = _validate_com7_port(port)
    safe_name = _validate_readonly_sysctl_name(sysctl_name)
    if not (0 <= int(retries) <= 3):
        raise Com7TransportError(
            f"--com7-retries must be in 0..3 (got {retries})",
            error_code="COM7_INVALID_RETRIES",
            transport={
                "port": safe_port,
                "retries_configured": int(retries),
                "retries_used": 0,
                "attempts": 0,
                "transient_errors": 0,
            },
        )
    max_attempts = int(retries) + 1
    argv = [sys.executable, str(hot_py), "--port", safe_port, "sysctl", safe_name]
    last_err = ""
    last_transient = False
    for attempt in range(max_attempts):
        if stats is not None:
            stats["attempts"] = stats.get("attempts", 0) + 1
        try:
            proc = runner(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            out = (proc.stdout or "").rstrip("\r\n")
            if proc.returncode == 0 or out.strip(" \t\x00"):
                return out
            err_s = (proc.stderr or "").strip() or "empty response"
            last_err = f"COM7 readonly sysctl {safe_name} failed (rc={proc.returncode}): {err_s}"
        except subprocess.TimeoutExpired as exc:
            last_err = f"COM7 readonly sysctl {safe_name} timed out after {timeout_s}s: {exc}"
        except OSError as exc:
            last_err = f"COM7 readonly sysctl {safe_name} OS error: {exc}"
        last_transient = _is_transient_com7_error(last_err)
        if last_transient and stats is not None:
            stats["transient_errors"] = stats.get("transient_errors", 0) + 1
        if attempt + 1 < max_attempts and last_transient:
            if stats is not None:
                stats["retries_used"] = stats.get("retries_used", 0) + 1
            sleeper(0.25)
            continue
        break
    transport = {
        "port": safe_port,
        "retries_configured": int(retries),
        "retries_used": stats.get("retries_used", 0) if stats is not None else 0,
        "attempts": stats.get("attempts", 1) if stats is not None else 1,
        "transient_errors": stats.get("transient_errors", 1 if last_transient else 0) if stats is not None else (1 if last_transient else 0),
    }
    raise Com7TransportError(
        last_err,
        error_code="COM7_TRANSIENT_EXHAUSTED" if last_transient else "COM7_NON_TRANSIENT_ERROR",
        transport=transport,
    )


def run_com7_live(
    port: str,
    hot_py_arg: str | None,
    expect_profile: str,
    timeout_s: int,
    runner=subprocess.run,
    retries: int = 1,
    sleeper=time.sleep,
) -> dict[str, Any]:
    """Read-only live capture over COM7 via hot.py `sysctl` (zero writes ever)."""
    safe_port = _validate_com7_port(port)
    if not (0 <= int(retries) <= 3):
        raise Com7TransportError(
            f"--com7-retries must be in 0..3 (got {retries})",
            error_code="COM7_INVALID_RETRIES",
            transport={
                "port": safe_port,
                "retries_configured": int(retries),
                "retries_used": 0,
                "attempts": 0,
                "transient_errors": 0,
            },
        )
    hot_py = _find_hot_py(hot_py_arg)
    stats: dict[str, int] = {"attempts": 0, "retries_used": 0, "transient_errors": 0}
    # Query hw.nx789j_mpss_verify_efs FIRST so kernel refreshes m1 efs(rdy=1,vrc=0) before reading m1/m2 (#1196)
    efs_out = _run_readonly_com7_sysctl(hot_py, safe_port, "hw.nx789j_mpss_verify_efs", timeout_s, runner=runner, retries=retries, sleeper=sleeper, stats=stats)
    m1_out = _run_readonly_com7_sysctl(hot_py, safe_port, "hw.nx789j_mpss_m1", timeout_s, runner=runner, retries=retries, sleeper=sleeper, stats=stats)
    m2_out = _run_readonly_com7_sysctl(hot_py, safe_port, "hw.nx789j_mpss_m2", timeout_s, runner=runner, retries=retries, sleeper=sleeper, stats=stats)
    efs_rc = parse_verify_efs(efs_out)
    res = verify_mpss_snapshot(m1_out, m2_out, efs_rc, expect_profile=expect_profile)
    res["com7_retries_used"] = stats["retries_used"]
    res["com7_transport"] = {
        "port": safe_port,
        "retries_configured": int(retries),
        "retries_used": stats["retries_used"],
        "attempts": stats["attempts"],
        "transient_errors": stats["transient_errors"],
    }
    return res


def run_com7_series(
    port: str,
    count: int,
    interval_ms: int,
    hot_py_arg: str | None,
    series_profile: str,
    timeout_s: int,
    max_ssr_delta: int = 1,
    runner=subprocess.run,
    sleeper=time.sleep,
    retries: int = 1,
) -> dict[str, Any]:
    """Read-only multi-sample soak capture over COM7 via whitelisted hot.py `sysctl`."""
    safe_port = _validate_com7_port(port)
    if not (0 <= int(retries) <= 3):
        raise Com7TransportError(
            f"--com7-retries must be in 0..3 (got {retries})",
            error_code="COM7_INVALID_RETRIES",
            transport={
                "port": safe_port,
                "retries_configured": int(retries),
                "retries_used": 0,
                "attempts": 0,
                "transient_errors": 0,
            },
        )
    if not (2 <= count <= 120):
        raise ValueError(f"--com7-series count must be in 2..120 (got {count})")
    if not (50 <= interval_ms <= 60000):
        raise ValueError(f"--interval-ms must be in 50..60000 (got {interval_ms})")
    hot_py = _find_hot_py(hot_py_arg)
    stats: dict[str, int] = {"attempts": 0, "retries_used": 0, "transient_errors": 0}
    samples: list[dict[str, Any]] = []
    for idx in range(count):
        # Query hw.nx789j_mpss_verify_efs FIRST per frame so m1 reports freshly verified efs(rdy=1,vrc=0) (#1196)
        efs_out = _run_readonly_com7_sysctl(hot_py, safe_port, "hw.nx789j_mpss_verify_efs", timeout_s, runner=runner, retries=retries, sleeper=sleeper, stats=stats)
        m1_out = _run_readonly_com7_sysctl(hot_py, safe_port, "hw.nx789j_mpss_m1", timeout_s, runner=runner, retries=retries, sleeper=sleeper, stats=stats)
        m2_out = _run_readonly_com7_sysctl(hot_py, safe_port, "hw.nx789j_mpss_m2", timeout_s, runner=runner, retries=retries, sleeper=sleeper, stats=stats)
        samples.append({
            "m1": m1_out,
            "m2": m2_out,
            "efs_rc": parse_verify_efs(efs_out),
            "ts_ms": idx * interval_ms,
        })
        if idx + 1 < count:
            sleeper(interval_ms / 1000.0)
    res = verify_mpss_series(samples, series_profile=series_profile, max_ssr_delta=max_ssr_delta)
    res["com7_retries_used"] = stats["retries_used"]
    res["com7_transport"] = {
        "port": safe_port,
        "retries_configured": int(retries),
        "retries_used": stats["retries_used"],
        "attempts": stats["attempts"],
        "transient_errors": stats["transient_errors"],
    }
    return res


def parse_mpss_series_stream(text: str) -> list[dict[str, Any]]:
    """Parse multi-sample MPSS capture from JSON array, NDJSON, or `--- SAMPLE ---` delimited text."""
    stripped = text.strip()
    if not stripped:
        raise ValueError("Empty series input stream")

    def normalize_obj(obj: Any, idx: int) -> dict[str, Any]:
        if not isinstance(obj, dict):
            raise ValueError(f"Series item #{idx} must be a JSON object")
        m1 = obj.get("m1")
        m2 = obj.get("m2")
        efs_rc = obj.get("efs_rc")
        if isinstance(efs_rc, str):
            efs_rc = parse_verify_efs(efs_rc)
        elif efs_rc is not None and (not isinstance(efs_rc, int) or isinstance(efs_rc, bool)):
            raise ValueError(f"Series item #{idx} has invalid efs_rc={efs_rc!r}")
        ts_ms = obj.get("ts_ms")
        if ts_ms is not None and (not isinstance(ts_ms, int) or isinstance(ts_ms, bool)):
            raise ValueError(f"Series item #{idx} has invalid ts_ms={ts_ms!r}")
        return {"m1": m1, "m2": m2, "efs_rc": efs_rc, "ts_ms": ts_ms}

    # Format 1: JSON array
    if stripped.startswith("["):
        arr = json.loads(stripped)
        if not isinstance(arr, list):
            raise ValueError("Expected JSON array for series input")
        return [normalize_obj(item, i) for i, item in enumerate(arr)]

    # Format 2: NDJSON (every non-empty line is a JSON object)
    non_empty = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    if non_empty and all(ln.startswith("{") and ln.endswith("}") for ln in non_empty):
        return [normalize_obj(json.loads(ln), i) for i, ln in enumerate(non_empty)]

    # Format 3: Delimited text blocks (`--- SAMPLE ---` or `=== SAMPLE ===`)
    blocks = re.split(r"(?m)^\s*(?:---+|===+)\s*SAMPLE[^\n]*?(?:---+|===+)?\s*$", stripped)
    samples: list[dict[str, Any]] = []
    for blk in blocks:
        b = blk.strip()
        if not b:
            continue
        em1, em2, eefs = extract_mpss_stream(b)
        if em1 is not None or em2 is not None:
            samples.append({"m1": em1, "m2": em2, "efs_rc": eefs, "ts_ms": None})
    if not samples:
        raise ValueError("No valid MPSS samples found in series stream")
    return samples


def verify_mpss_series(
    samples: list[dict[str, Any]],
    series_profile: str = "any",
    max_ssr_delta: int = 1,
) -> dict[str, Any]:
    """Validate multi-sample MPSS soak series invariants and return `nx789j.mpss.series.v1` JSON."""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    add("series_min_samples", len(samples) >= 2, f"samples={len(samples)} (need >=2)")
    if len(samples) < 2:
        passed = sum(1 for c in checks if c["ok"])
        return {
            "schema": SERIES_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "profile": series_profile,
            "sample_count": len(samples),
            "checks_passed": passed,
            "checks_failed": len(checks) - passed,
            "checks": checks,
        }

    frame_verdicts: list[dict[str, Any]] = []
    parsed_m1: list[dict[str, Any] | None] = []
    parsed_m2: list[dict[str, Any] | None] = []
    efs_rcs: list[int | None] = []
    ts_list: list[int | None] = []

    for i, item in enumerate(samples):
        m1_txt = item.get("m1")
        m2_txt = item.get("m2")
        efs_rc = item.get("efs_rc")
        ts_list.append(item.get("ts_ms"))
        fv = verify_mpss_snapshot(m1_txt, m2_txt, efs_rc, expect_profile="any")
        m1_d = None
        m2_d = None
        if m1_txt is not None:
            try:
                m1_d = parse_mpss_m1(m1_txt)
            except Exception:
                m1_d = None
        if m2_txt is not None:
            try:
                m2_d = parse_mpss_m2(m2_txt)
            except Exception:
                m2_d = None
        parsed_m1.append(m1_d)
        parsed_m2.append(m2_d)
        eff_efs = efs_rc if efs_rc is not None else (m1_d["efs"]["verify_rc"] if m1_d else None)
        efs_rcs.append(eff_efs)

        chk_d = m2_d["chk"] if m2_d is not None else None
        g_d = (
            m2_d["guard"] if (m2_d is not None and m2_d.get("guard") is not None)
            else (m1_d["guard"] if (m1_d is not None and m1_d.get("guard") is not None) else None)
        )
        frame_metrics: dict[str, Any] = {
            "index": i,
            "ts_ms": item.get("ts_ms"),
            "state": m1_d["state"] if m1_d else None,
            "up_s": m1_d["up_s"] if m1_d else None,
            "efs_rc": eff_efs,
            "dark_backoff": chk_d["dark_backoff"] if chk_d else None,
            "ipa_dark_idle": chk_d["ipa_dark_idle"] if chk_d else None,
            "proxy_held": chk_d["proxy_held"] if chk_d else (m1_d["proxy"]["held_mask"] if m1_d else None),
            "ce0_brackets": chk_d["ce0_brackets"] if chk_d else (m1_d["proxy"]["ce0_brackets"] if m1_d else None),
            "sub1_phase": chk_d["sub1_phase"] if chk_d else (m1_d["sub1"]["phase_short"] if m1_d else None),
            "sub1_en_after": chk_d["sub1_en_after"] if chk_d else (m1_d["sub1"]["en_after"] if m1_d else None),
            "sub1_skipped": chk_d["sub1_skipped"] if chk_d else (m1_d["sub1"]["skipped"] if m1_d else None),
            "ssr_crashes": chk_d["ssr_crashes"] if chk_d else (m1_d["ssr"]["crashes"] if m1_d else None),
            "ssr_total_restarts": chk_d["ssr_total_restarts"] if chk_d else (m1_d["ssr"]["total_restarts"] if m1_d else None),
            "ssr_healthy_resets": chk_d["ssr_healthy_resets"] if chk_d else (m1_d["ssr"]["healthy_resets"] if m1_d else None),
            "leak": chk_d["leak"] if chk_d else None,
            "gl_reaps_reconn": chk_d["gl_reaps_reconn"] if chk_d else None,
            "rmtfs_reaps": chk_d["rmtfs_reaps"] if chk_d else None,
            "tftp_stall_resets": chk_d["tftp_stall_resets"] if chk_d else None,
            "efs_fsg_ro": g_d["efs_fsg_ro"] if g_d else None,
            "efs_rollbacks": g_d["efs_rollbacks"] if g_d else None,
            "efs_rb_err": g_d["efs_rb_err"] if g_d else None,
            "efs_fsg_ro_rejects": g_d["efs_fsg_ro_rejects"] if g_d else None,
            "gl_starve_recov": g_d["gl_starve_recov"] if g_d else None,
            "gl_stale_evict": g_d["gl_stale_evict"] if g_d else None,
            "chk_ok": chk_d["ok"] if chk_d else None,
        }
        frame_verdicts.append({
            "index": i,
            "verdict": fv["verdict"],
            "checks_passed": fv["checks_passed"],
            "checks_failed": fv["checks_failed"],
            "metrics": frame_metrics,
        })

    bad_frames = [f["index"] for f in frame_verdicts if f["verdict"] != "PASS"]
    add("all_frames_valid", len(bad_frames) == 0,
        f"all {len(samples)} frames PASS" if not bad_frames else f"failed frame indices: {bad_frames}")

    # 1. Monotonic timestamps (if supplied) & M1 up_s
    ts_errs: list[str] = []
    prev_ts: int | None = None
    for i, ts in enumerate(ts_list):
        if ts is not None:
            if prev_ts is not None and ts < prev_ts:
                ts_errs.append(f"f{i}:{ts}<{prev_ts}")
            prev_ts = ts
    up_errs: list[str] = []
    prev_up: int | None = None
    for i, m1_d in enumerate(parsed_m1):
        if m1_d is not None:
            u = m1_d["up_s"]
            if prev_up is not None and u < prev_up:
                up_errs.append(f"f{i}:{u}<{prev_up}")
            prev_up = u
    add("monotonic_uptime_s", len(ts_errs) == 0 and len(up_errs) == 0,
        "up_s/ts strictly non-decreasing" if not (ts_errs or up_errs) else f"ts={ts_errs} up_s={up_errs}")

    # 2. Monotonic lifetime counters across frames
    cnt_errs: list[str] = []
    m1_keys = (
        ("ssr", "crashes"), ("ssr", "total_restarts"), ("ssr", "healthy_resets"),
        ("proxy", "drop_retries"), ("proxy", "ce0_brackets"),
        ("tftp", "rrq"), ("tftp", "rrq_done"), ("tftp", "wrq"), ("tftp", "wrq_done"),
        ("rmtfs", "opens"), ("rmtfs", "rd_ops"), ("rmtfs", "wr_ops"),
    )
    prev_m1: dict[str, Any] | None = None
    for i, m1_d in enumerate(parsed_m1):
        if m1_d is not None and prev_m1 is not None:
            for sec, k in m1_keys:
                if sec in m1_d and sec in prev_m1 and m1_d[sec][k] < prev_m1[sec][k]:
                    cnt_errs.append(f"f{i}:m1.{sec}.{k}({m1_d[sec][k]}<{prev_m1[sec][k]})")
        if m1_d is not None:
            prev_m1 = m1_d

    chk_mono_keys = (
        "ssr_crashes", "ssr_total_restarts", "ssr_healthy_resets",
        "proxy_drop_retries", "ce0_brackets",
        "gl_reaps_reconn", "rmtfs_reaps", "tftp_stall_resets",
    )
    prev_chk: dict[str, Any] | None = None
    for i, m2_d in enumerate(parsed_m2):
        chk = m2_d["chk"] if m2_d is not None else None
        if chk is not None and prev_chk is not None:
            for k in chk_mono_keys:
                if chk[k] < prev_chk[k]:
                    cnt_errs.append(f"f{i}:chk.{k}({chk[k]}<{prev_chk[k]})")
        if chk is not None:
            prev_chk = chk

    guard_mono_keys = ("efs_rollbacks", "efs_fsg_ro_rejects", "gl_starve_recov", "gl_stale_evict")
    prev_guard: dict[str, Any] | None = None
    guard_relapse: list[str] = []
    saw_guard = False
    for i in range(len(samples)):
        g_cur = (
            parsed_m2[i]["guard"] if (parsed_m2[i] is not None and parsed_m2[i].get("guard") is not None)
            else (parsed_m1[i]["guard"] if (parsed_m1[i] is not None and parsed_m1[i].get("guard") is not None) else None)
        )
        if g_cur is None:
            continue
        saw_guard = True
        if g_cur["efs_rb_err"] != 0:
            guard_relapse.append(f"f{i}:efs_rb_err={g_cur['efs_rb_err']}")
        if prev_guard is not None:
            if prev_guard["efs_fsg_ro"] == 1 and g_cur["efs_fsg_ro"] != 1:
                guard_relapse.append(f"f{i}:efs_fsg_ro_unlocked(1->0)")
            for k in guard_mono_keys:
                if g_cur[k] < prev_guard[k]:
                    cnt_errs.append(f"f{i}:guard.{k}({g_cur[k]}<{prev_guard[k]})")
        prev_guard = g_cur

    add("monotonic_lifecycle_counters", len(cnt_errs) == 0,
        "all lifetime counters non-decreasing" if not cnt_errs else ", ".join(cnt_errs[:8]))
    if saw_guard:
        add("sustained_guard_efs_integrity", len(guard_relapse) == 0,
            "fsg RO sticky & 0 rollback errors across all frames" if not guard_relapse else ", ".join(guard_relapse[:6]))

    # 3. Sustained proxy_held == 0x0 across all frames
    proxy_bad: list[str] = []
    for i in range(len(samples)):
        if parsed_m1[i] is not None and parsed_m1[i]["proxy"]["held_mask"] != 0:
            proxy_bad.append(f"f{i}:m1=0x{parsed_m1[i]['proxy']['held_mask']:x}")
        if parsed_m2[i] is not None and parsed_m2[i]["chk"]["proxy_held"] != 0:
            proxy_bad.append(f"f{i}:m2=0x{parsed_m2[i]['chk']['proxy_held']:x}")
    add("sustained_proxy_released", len(proxy_bad) == 0,
        "proxy_held==0x0 across all frames" if not proxy_bad else ", ".join(proxy_bad))

    # 4. Sustained SUB 1 quiesce stability (stays done, never reverts ims_en 0 -> 1)
    sub1_bad: list[str] = []
    prev_en_after: int | None = None
    for i, m2_d in enumerate(parsed_m2):
        if m2_d is None:
            continue
        chk = m2_d["chk"]
        if chk["sub1_phase"] != "done" or (chk["sub1_en_after"] != 0 and chk["sub1_skipped"] != 1):
            sub1_bad.append(f"f{i}:{chk['sub1_phase']}/{chk['sub1_en_after']}/sk{chk['sub1_skipped']}")
        if prev_en_after == 0 and chk["sub1_en_after"] == 1:
            sub1_bad.append(f"f{i}:ims_en_reverted_0->1")
        prev_en_after = chk["sub1_en_after"]
    add("sustained_sub1_stable", len(sub1_bad) == 0,
        "SUB 1 quiesce stable across all frames" if not sub1_bad else ", ".join(sub1_bad))

    # 5. Sustained EFS LUN 5 zero-write cleanliness
    efs_bad = [f"f{i}:{rc}" for i, rc in enumerate(efs_rcs) if rc is not None and rc != 0]
    add("sustained_efs_lun5_clean", len(efs_bad) == 0,
        "efs_verify_rc==0 across all frames" if not efs_bad else ", ".join(efs_bad))

    # 6. Zero leaked-buffer growth across all frames
    leak_bad: list[str] = []
    for i, m2_d in enumerate(parsed_m2):
        if m2_d is None:
            continue
        chk = m2_d["chk"]
        if chk["leak"] != 0 or chk["gl_rx_qlen"] != 0 or chk["gl_partial_cnt"] != 0 or chk["gl_stale_tx_cnt"] != 0 or chk["tftp_pend_err"] != 0:
            leak_bad.append(f"f{i}:leak={chk['leak']}")
    add("zero_leaked_buffer_growth", len(leak_bad) == 0,
        "0 leaked buffers across all frames" if not leak_bad else ", ".join(leak_bad))

    # 7. Zero SSR storm (bounded delta crashes & restarts, ce0 bracket parity on SSR)
    valid_chks = [m["chk"] for m in parsed_m2 if m is not None]
    valid_m1s = [m for m in parsed_m1 if m is not None]
    if valid_chks:
        ssr_c_delta = valid_chks[-1]["ssr_crashes"] - valid_chks[0]["ssr_crashes"]
        ssr_tot_delta = valid_chks[-1]["ssr_total_restarts"] - valid_chks[0]["ssr_total_restarts"]
        ce0_delta = valid_chks[-1]["ce0_brackets"] - valid_chks[0]["ce0_brackets"]
        max_tot = valid_chks[-1]["ssr_total_restarts"]
    elif valid_m1s:
        ssr_c_delta = valid_m1s[-1]["ssr"]["crashes"] - valid_m1s[0]["ssr"]["crashes"]
        ssr_tot_delta = valid_m1s[-1]["ssr"]["total_restarts"] - valid_m1s[0]["ssr"]["total_restarts"]
        ce0_delta = valid_m1s[-1]["proxy"]["ce0_brackets"] - valid_m1s[0]["proxy"]["ce0_brackets"]
        max_tot = valid_m1s[-1]["ssr"]["total_restarts"]
    else:
        ssr_c_delta = 0
        ssr_tot_delta = 0
        ce0_delta = 0
        max_tot = 0

    ssr_storm_ok = (
        0 <= ssr_c_delta <= max_ssr_delta
        and 0 <= ssr_tot_delta <= max_ssr_delta
        and max_tot <= SSR_TOTAL_CAP
        and (ssr_tot_delta == 0 or ce0_delta >= ssr_tot_delta)
    )
    add("zero_ssr_storm", ssr_storm_ok,
        f"delta_c={ssr_c_delta} delta_tot={ssr_tot_delta} max_delta={max_ssr_delta} delta_ce0={ce0_delta} tot={max_tot}/{SSR_TOTAL_CAP}")

    # 8. Optional series-profile assertions
    if series_profile == "dark-wake-cycle" and valid_chks:
        saw_dark = any(c["dark_backoff"] == 1 and c["ipa_dark_idle"] == 1 for c in valid_chks)
        saw_wake = any(c["dark_backoff"] == 0 and c["ipa_dark_idle"] == 0 for c in valid_chks)
        add("profile_dark_wake_cycle", saw_dark and saw_wake and ssr_c_delta == 0,
            f"saw_dark={saw_dark} saw_wake={saw_wake} ssr_c_delta={ssr_c_delta}")
    elif series_profile == "long-soak-dark" and valid_chks:
        all_dark = all(c["dark_backoff"] == 1 and c["ipa_dark_idle"] == 1 for c in valid_chks)
        up_adv = (len(valid_m1s) < 2) or (valid_m1s[-1]["up_s"] > valid_m1s[0]["up_s"])
        add("profile_long_soak_dark", all_dark and up_adv and ssr_c_delta == 0,
            f"all_dark={all_dark} up_adv={up_adv} ssr_c_delta={ssr_c_delta}")
    elif series_profile == "ssr-recovery-transition" and valid_chks:
        add("profile_ssr_recovery_transition",
            ssr_tot_delta == 1 and ce0_delta >= 1 and valid_chks[-1]["ok"] == 1,
            f"delta_tot={ssr_tot_delta} delta_ce0={ce0_delta} final_ok={valid_chks[-1]['ok']}")
    elif series_profile == "long-soak-guard-evolution" and valid_chks:
        g_list = [
            (m2["guard"] if (m2 is not None and m2.get("guard") is not None) else None)
            for m2 in parsed_m2
        ]
        g_valid = [g for g in g_list if g is not None]
        saw_dark = any(c["dark_backoff"] == 1 and c["ipa_dark_idle"] == 1 for c in valid_chks)
        saw_wake = any(c["dark_backoff"] == 0 and c["ipa_dark_idle"] == 0 for c in valid_chks)
        g_ok = (
            len(g_valid) >= 4
            and all(g["efs_fsg_ro"] == 1 and g["efs_rb_err"] == 0 for g in g_valid)
            and g_valid[-1]["efs_rollbacks"] > g_valid[0]["efs_rollbacks"]
            and g_valid[-1]["gl_starve_recov"] > g_valid[0]["gl_starve_recov"]
            and g_valid[-1]["gl_stale_evict"] > g_valid[0]["gl_stale_evict"]
            and valid_chks[-1]["ok"] == 1
        )
        add("profile_long_soak_guard_evolution",
            saw_dark and saw_wake and g_ok and ssr_tot_delta >= 1,
            f"frames={len(g_valid)} rb={g_valid[0]['efs_rollbacks'] if g_valid else 0}->{g_valid[-1]['efs_rollbacks'] if g_valid else 0} "
            f"gl_rec={g_valid[0]['gl_starve_recov'] if g_valid else 0}->{g_valid[-1]['gl_starve_recov'] if g_valid else 0} "
            f"gl_ev={g_valid[0]['gl_stale_evict'] if g_valid else 0}->{g_valid[-1]['gl_stale_evict'] if g_valid else 0}")

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if (failed == 0 and passed > 0) else "FAIL",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "profile": series_profile,
        "sample_count": len(samples),
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "frames": frame_verdicts,
        "deltas": {
            "ssr_crashes": ssr_c_delta,
            "ssr_total_restarts": ssr_tot_delta,
            "ce0_brackets": ce0_delta,
            "up_s": (valid_m1s[-1]["up_s"] - valid_m1s[0]["up_s"]) if len(valid_m1s) >= 2 else None,
        },
    }


def _make_custom_frame(**overrides: Any) -> dict[str, Any]:
    """Generate a single consistent (m1, m2, efs_rc, ts_ms) dict for series fixtures."""
    cfg = {
        "state": "running", "up_s": 100, "ts_ms": 0,
        "ssr_c": 0, "ssr_r": 0, "ssr_max": 3, "ssr_tot": 0, "ssr_hr": 0,
        "efs_rdy": 1, "efs_vrc": 0,
        "proxy_held": 0, "ho": 1, "fb": 0, "dr": 0, "ce0": 0,
        "sub1_long": "done", "sub1_short": "done", "sub1_b": 1, "sub1_a": 0, "sub1_sk": 0,
        "dark": 0, "ipm": 0,
        "glq": 0, "glf": 0, "glt": 0, "glr": 0,
        "rmt_open": 0, "rmt_reaps": 0,
        "tftp_act": 0, "tftp_perr": 0, "tftp_rst": 0,
        "efs_fsg_ro": 1, "efs_rb": 0, "efs_rb_err": 0,
        "efs_fsg_rej": 0, "gl_starve": 0, "gl_evict": 0,
        "crash": "clean",
    }
    cfg.update(overrides)
    leak = cfg["glq"] + cfg["glf"] + cfg["glt"] + cfg["tftp_perr"]
    chk_ok = 1 if (cfg["proxy_held"] == 0 and cfg["sub1_short"] == "done" and leak == 0 and cfg["efs_rb_err"] == 0) else 0
    guard_s = (
        f"guard(efs_fsg_ro={cfg['efs_fsg_ro']},efs_rollbacks={cfg['efs_rb']},"
        f"efs_rb_err={cfg['efs_rb_err']},efs_fsg_ro_rejects={cfg['efs_fsg_rej']},"
        f"gl_starve_recov={cfg['gl_starve']},gl_stale_evict={cfg['gl_evict']})"
    )
    m1 = (
        f"hw.nx789j_mpss_m1: state={cfg['state']} keep=1 up_s={cfg['up_s']} "
        f"ssr(c={cfg['ssr_c']},r={cfg['ssr_r']}/{cfg['ssr_max']},tot={cfg['ssr_tot']},hr={cfg['ssr_hr']}) "
        f"efs(rdy={cfg['efs_rdy']},vrc={cfg['efs_vrc']}) "
        f"proxy(held=0x{cfg['proxy_held']:x},ho={cfg['ho']},fb={cfg['fb']},dr={cfg['dr']},ce0b={cfg['ce0']}) "
        "dms(op=0/ONLINE,tr=1,p=4,off=0x0,hwr=0) "
        "tftp(rrq=18/18,wrq=2/2,err=0,rej=0,req=0,tx=131072B,rx=4096B) "
        "dhms(u=23552/28576K,s=4,q=7,a=4,f=0) "
        "rmtfs(o=4,a=4,r=64/262144B,w=8/32768B,e=0) "
        "ssreq(rx=0,pr=0) servreg(reg=1,i=1,a=1,st=0x7fffffff) "
        "ims(st=done,en=1->0,v=1->1,reg=2->0,r=0) "
        f"sub1(st={cfg['sub1_long']},en={cfg['sub1_b']}->{cfg['sub1_a']},sk={cfg['sub1_sk']}) "
        f"{guard_s} "
        f"crash={cfg['crash']}"
    )
    m2 = (
        "hw.nx789j_mpss_m2: active=1 prov_en=0 dms_on=0/0/-1 bb=1 "
        "uim(ok=1,fmt=ext,cards=2,st=1,err=0,val=1,busy=0,gw=0x0000/0x0100,usim=1,app_st=4,pin=disabled,prov=deny_disabled,att=0,rc=-1/-1,ind=2) "
        "nas(ok=1,reg=1/registered,cs=1,ps=1,rat=NR5G-NSA,plmn=460-00,oper=CMCC,srv=g0/w0/l2/n2,dom=3,endc=1/0,lte=-93/-9/-0.5,nr=-88/-11/18.4,rx=4/4/4) "
        f"chk(ok={chk_ok},proxy=0x{cfg['proxy_held']:x}/ho{cfg['ho']}/fb{cfg['fb']}/r{cfg['dr']}/ce0={cfg['ce0']},"
        f"sub1={cfg['sub1_short']}/{cfg['sub1_b']}->{cfg['sub1_a']}/sk{cfg['sub1_sk']},"
        f"ssr={cfg['ssr_c']}/{cfg['ssr_tot']}/hr{cfg['ssr_hr']},"
        f"dark={cfg['dark']}/ipm{cfg['ipm']},"
        f"leak={leak}/glq{cfg['glq']}/glf{cfg['glf']}/glt{cfg['glt']}/glr{cfg['glr']}/"
        f"rmt{cfg['rmt_open']}/{cfg['rmt_reaps']}/"
        f"tftp{cfg['tftp_act']}/{cfg['tftp_perr']}/{cfg['tftp_rst']}) "
        f"{guard_s}"
    )
    return {"m1": m1, "m2": m2, "efs_rc": int(cfg["efs_vrc"]), "ts_ms": int(cfg["ts_ms"])}


def _make_series_fixture(profile: str) -> list[dict[str, Any]]:
    if profile == "dark-wake-cycle":
        return [
            _make_custom_frame(up_s=120, ts_ms=0, dark=0, ipm=0),
            _make_custom_frame(up_s=420, ts_ms=300000, dark=1, ipm=1),
            _make_custom_frame(up_s=1020, ts_ms=900000, dark=1, ipm=1, glr=1, rmt_reaps=1, tftp_rst=1, gl_evict=1),
            _make_custom_frame(up_s=1080, ts_ms=960000, dark=0, ipm=0, glr=1, rmt_reaps=1, tftp_rst=1, gl_starve=1, gl_evict=1),
            _make_custom_frame(up_s=1680, ts_ms=1560000, dark=1, ipm=1, glr=1, rmt_reaps=2, tftp_rst=1, gl_starve=1, gl_evict=1),
        ]
    if profile == "long-soak-dark":
        return [
            _make_custom_frame(up_s=600, ts_ms=0, dark=1, ipm=1),
            _make_custom_frame(up_s=1800, ts_ms=1200000, dark=1, ipm=1, rmt_reaps=1),
            _make_custom_frame(up_s=3000, ts_ms=2400000, dark=1, ipm=1, glr=1, rmt_reaps=2, gl_evict=1),
            _make_custom_frame(up_s=4200, ts_ms=3600000, dark=1, ipm=1, glr=1, rmt_reaps=2, tftp_rst=1, gl_evict=1),
        ]
    if profile == "ssr-recovery-transition":
        return [
            _make_custom_frame(up_s=200, ts_ms=0, dark=0, ipm=0, ssr_c=0, ssr_r=0, ssr_tot=0, ssr_hr=0, ce0=0),
            _make_custom_frame(up_s=500, ts_ms=300000, dark=1, ipm=1, ssr_c=0, ssr_r=0, ssr_tot=0, ssr_hr=0, ce0=0),
            _make_custom_frame(up_s=520, ts_ms=320000, dark=0, ipm=0, ssr_c=1, ssr_r=1, ssr_tot=1, ssr_hr=0, dr=1, ce0=1, efs_rb=1, gl_starve=1, crash="recovered_fatal"),
            _make_custom_frame(up_s=900, ts_ms=700000, dark=1, ipm=1, ssr_c=1, ssr_r=0, ssr_tot=1, ssr_hr=1, dr=1, ce0=1, efs_rb=1, efs_fsg_rej=1, gl_starve=1, crash="recovered_fatal"),
        ]
    if profile == "long-soak-guard-evolution":
        # 24h long-soak multi-SSR + dark/wake burst evolution verifying sticky fsg_ro=1 & monotonic guard counters
        return [
            _make_custom_frame(up_s=120, ts_ms=0, dark=0, ipm=0, efs_fsg_ro=1, efs_rb=0, efs_fsg_rej=0, gl_starve=0, gl_evict=0),
            _make_custom_frame(up_s=3600, ts_ms=3480000, dark=1, ipm=1, glr=1, rmt_reaps=1, efs_fsg_ro=1, efs_rb=0, efs_fsg_rej=0, gl_starve=0, gl_evict=1),
            _make_custom_frame(up_s=7200, ts_ms=7080000, dark=0, ipm=0, glr=1, rmt_reaps=1, efs_fsg_ro=1, efs_rb=0, efs_fsg_rej=1, gl_starve=1, gl_evict=1),
            _make_custom_frame(up_s=14400, ts_ms=14280000, dark=1, ipm=1, ssr_c=1, ssr_r=1, ssr_tot=1, ssr_hr=0, dr=1, ce0=1, glr=2, rmt_reaps=2, efs_fsg_ro=1, efs_rb=1, efs_fsg_rej=1, gl_starve=1, gl_evict=1, crash="recovered_ssr_1"),
            _make_custom_frame(up_s=28800, ts_ms=28680000, dark=0, ipm=0, ssr_c=1, ssr_r=0, ssr_tot=1, ssr_hr=1, dr=1, ce0=1, glr=2, rmt_reaps=2, tftp_rst=1, efs_fsg_ro=1, efs_rb=1, efs_fsg_rej=2, gl_starve=2, gl_evict=2, crash="recovered_ssr_1"),
            _make_custom_frame(up_s=57600, ts_ms=57480000, dark=1, ipm=1, ssr_c=2, ssr_r=1, ssr_tot=2, ssr_hr=1, dr=2, ce0=2, glr=3, rmt_reaps=3, tftp_rst=1, efs_fsg_ro=1, efs_rb=2, efs_fsg_rej=2, gl_starve=2, gl_evict=2, crash="recovered_ssr_2"),
            _make_custom_frame(up_s=72000, ts_ms=71880000, dark=0, ipm=0, ssr_c=2, ssr_r=0, ssr_tot=2, ssr_hr=2, dr=2, ce0=2, glr=3, rmt_reaps=3, tftp_rst=2, efs_fsg_ro=1, efs_rb=2, efs_fsg_rej=3, gl_starve=3, gl_evict=2, crash="recovered_ssr_2"),
            _make_custom_frame(up_s=86400, ts_ms=86280000, dark=1, ipm=1, ssr_c=2, ssr_r=0, ssr_tot=2, ssr_hr=2, dr=2, ce0=2, glr=3, rmt_reaps=4, tftp_rst=2, efs_fsg_ro=1, efs_rb=2, efs_fsg_rej=3, gl_starve=3, gl_evict=2, crash="recovered_ssr_2"),
        ]
    raise ValueError(f"Unknown series fixture profile: {profile}")


def run_offline_series_suite() -> dict[str, Any]:
    series_results: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0

    for prof, max_sd in (
        ("dark-wake-cycle", 1),
        ("long-soak-dark", 1),
        ("ssr-recovery-transition", 1),
        ("long-soak-guard-evolution", 2),
    ):
        frames = _make_series_fixture(prof)
        # Round-trip through delimited text AND NDJSON parsers to validate both wire encodings
        ndjson = "\n".join(json.dumps(f, separators=(",", ":")) for f in frames) + "\n"
        parsed = parse_mpss_series_stream(ndjson)
        res = verify_mpss_series(parsed, series_profile=prof, max_ssr_delta=max_sd)
        series_results[prof] = {
            "verdict": res["verdict"],
            "sample_count": res["sample_count"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False

    # Delimited `--- SAMPLE ---` parser + mock `--com7-series 3 --interval-ms 200` readonly capture
    mock_frames = _make_series_fixture("dark-wake-cycle")[:3]
    delim_txt = "\n--- SAMPLE ---\n".join(
        f"{f['m1']}\n{f['m2']}\nhw.nx789j_mpss_verify_efs: {f['efs_rc']}" for f in mock_frames
    )
    delim_res = verify_mpss_series(parse_mpss_series_stream(delim_txt), series_profile="dark-wake-cycle")
    series_results["delimited-text-roundtrip"] = {
        "verdict": delim_res["verdict"],
        "sample_count": delim_res["sample_count"],
        "checks_passed": delim_res["checks_passed"],
        "checks_failed": delim_res["checks_failed"],
    }
    total_passed += delim_res["checks_passed"]
    total_failed += delim_res["checks_failed"]
    if delim_res["verdict"] != "PASS":
        all_ok = False

    call_idx = 0
    mock_cmds: list[list[str]] = []
    sleeps: list[float] = []

    def series_mock_runner(argv: list[str], **_kwargs: Any) -> Any:
        nonlocal call_idx
        mock_cmds.append(argv)
        frame = mock_frames[call_idx // 3]
        call_idx += 1
        name = argv[-1]
        if name == "hw.nx789j_mpss_m1":
            out = "status=0: " + _strip_sysctl_prefix(frame["m1"], name)
        elif name == "hw.nx789j_mpss_m2":
            out = "status=0: " + _strip_sysctl_prefix(frame["m2"], name)
        elif name == "hw.nx789j_mpss_verify_efs":
            out = f"status=0: {frame['efs_rc']}"
        else:
            raise AssertionError(f"Unexpected sysctl: {name}")
        return subprocess.CompletedProcess(argv, 0, stdout=out + "\n", stderr="")

    com7_s_res = run_com7_series(
        "COM7", 3, 200, str(Path(__file__).resolve()), "dark-wake-cycle", 5,
        runner=series_mock_runner, sleeper=lambda sec: sleeps.append(sec),
    )
    com7_s_ok = (
        com7_s_res["verdict"] == "PASS"
        and len(mock_cmds) == 9
        and len(sleeps) == 2
        and all(abs(s - 0.2) < 1e-6 for s in sleeps)
        and all(len(c) == 6 and c[4] == "sysctl" and c[5] in READONLY_ALLOWED_SYSCTLS for c in mock_cmds)
        and all(mock_cmds[i][5] == "hw.nx789j_mpss_verify_efs" for i in (0, 3, 6))
    )
    series_results["com7-series-mock-readonly"] = {
        "verdict": "PASS" if com7_s_ok else "FAIL",
        "sample_count": com7_s_res["sample_count"],
        "checks_passed": com7_s_res["checks_passed"] + (1 if com7_s_ok else 0),
        "checks_failed": com7_s_res["checks_failed"] + (0 if com7_s_ok else 1),
    }
    total_passed += series_results["com7-series-mock-readonly"]["checks_passed"]
    total_failed += series_results["com7-series-mock-readonly"]["checks_failed"]
    if not com7_s_ok:
        all_ok = False

    # 7 Negative series tamper cases (EVERY one MUST FAIL cleanly -> CAUGHT)
    neg_cases: list[tuple[str, list[dict[str, Any]], str]] = [
        (
            "tamper_series_uptime_regression",
            [_make_custom_frame(up_s=420, ts_ms=0), _make_custom_frame(up_s=300, ts_ms=1000)],
            "any",
        ),
        (
            "tamper_series_counter_regression",
            [_make_custom_frame(up_s=100, glr=2, tftp_rst=2), _make_custom_frame(up_s=200, glr=1, tftp_rst=1)],
            "any",
        ),
        (
            "tamper_series_proxy_relapse",
            [_make_custom_frame(up_s=100, dark=1, ipm=1), _make_custom_frame(up_s=200, dark=0, ipm=0, proxy_held=3)],
            "dark-wake-cycle",
        ),
        (
            "tamper_series_sub1_regression",
            [
                _make_custom_frame(up_s=100, sub1_long="done", sub1_short="done", sub1_b=1, sub1_a=0),
                _make_custom_frame(up_s=200, sub1_long="imss_bind", sub1_short="bind", sub1_b=-1, sub1_a=-1),
            ],
            "any",
        ),
        (
            "tamper_series_leak_growth",
            [_make_custom_frame(up_s=100, glf=0, tftp_perr=0), _make_custom_frame(up_s=200, glf=1, tftp_perr=1)],
            "any",
        ),
        (
            "tamper_series_ssr_storm",
            [
                _make_custom_frame(up_s=100, ssr_c=0, ssr_r=0, ssr_tot=0, ce0=0),
                _make_custom_frame(up_s=120, ssr_c=1, ssr_r=1, ssr_tot=1, ce0=1),
                _make_custom_frame(up_s=140, ssr_c=3, ssr_r=3, ssr_tot=3, ce0=3),
            ],
            "any",
        ),
        (
            "tamper_series_efs_corrupted_midrun",
            [_make_custom_frame(up_s=100, efs_vrc=0), _make_custom_frame(up_s=200, efs_vrc=-5)],
            "any",
        ),
        (
            "tamper_series_fsg_ro_relapse",
            [_make_custom_frame(up_s=100, efs_fsg_ro=1), _make_custom_frame(up_s=200, efs_fsg_ro=0)],
            "any",
        ),
        (
            "tamper_series_guard_counter_regression",
            [_make_custom_frame(up_s=100, gl_starve=2, gl_evict=2), _make_custom_frame(up_s=200, gl_starve=1, gl_evict=1)],
            "any",
        ),
        (
            "tamper_series_efs_rb_err_midrun",
            [_make_custom_frame(up_s=100, efs_rb=1, efs_rb_err=0), _make_custom_frame(up_s=200, efs_rb=1, efs_rb_err=1)],
            "any",
        ),
    ]
    neg_results: dict[str, str] = {}
    for name, frames, prof in neg_cases:
        r = verify_mpss_series(frames, series_profile=prof)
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
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-series-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "series": series_results,
        "negative_guards": neg_results,
    }


def parse_mpss_serial_log(text: str) -> dict[str, Any]:
    """Parse read-only COM6 MPSS boot/resident/SSR/IMS kernel log into structured milestones."""
    aborts: list[str] = []
    efs_gates: list[dict[str, int]] = []
    efs_verifies: list[dict[str, Any]] = []
    pas_auths: list[dict[str, Any]] = []
    pas_load_fails: list[dict[str, Any]] = []
    dsm_fails: list[int] = []
    pas_shuts: list[dict[str, Any]] = []
    pas_shut_held: list[str] = []
    boots_ready: list[dict[str, int]] = []
    boot_timeouts: list[dict[str, Any]] = []
    glink_zeroed: list[dict[str, Any]] = []
    qrtr_announced: list[dict[str, int]] = []
    bridge_ready_ms: list[int] = []
    proxy_votes: list[dict[str, int]] = []
    proxy_drops: list[dict[str, Any]] = []
    sub0_done: list[dict[str, Any]] = []
    sub1_done: list[dict[str, Any]] = []
    ims_give_ups: list[dict[str, Any]] = []
    fatals: list[dict[str, str]] = []
    ssreq_restarts: int = 0
    glink_broken: list[str] = []
    ssr_handled: list[dict[str, Any]] = []
    tftp_flushes: list[int] = []
    rmtfs_errors: list[str] = []
    efs_fsg_ro_locks: list[int] = []
    efs_rollbacks: list[dict[str, int]] = []
    fsg_ro_refused: list[dict[str, Any]] = []
    gl_starve_recovs: list[dict[str, int]] = []
    gl_stale_evicts: list[dict[str, int]] = []
    heartbeats: list[dict[str, Any]] = []
    end_modes: list[dict[str, Any]] = []
    timeline: list[dict[str, Any]] = []

    current_boot = -1
    proxy_held_cur: int | None = None
    mpss_lines = 0

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        if "mpss-" in line:
            mpss_lines += 1

        m = RE_SER_ABORT.search(line)
        if m:
            msg = m.group("msg").strip()
            aborts.append(msg)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "ssr", "kind": "abort", "ok": False, "label": "ABORT", "detail": msg})
            continue

        m = RE_SER_EFS_GATE.search(line)
        if m:
            rec = {"rc": int(m.group("rc")), "ready": int(m.group("ready")), "line": lineno}
            efs_gates.append(rec)
            ok = rec["rc"] == 0 and rec["ready"] == 1
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "efs", "kind": "efs_gate", "ok": ok, "label": "EFS-GATE", "detail": f"rc={rec['rc']} rdy={rec['ready']}"})
            continue

        m = RE_SER_EFS_VERIFY.search(line)
        if m:
            rec = {"tag": m.group("tag"), "status": m.group("status").strip(), "rc": int(m.group("rc")), "line": lineno}
            efs_verifies.append(rec)
            ok = rec["rc"] == 0
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "efs", "kind": "efs_verify", "ok": ok, "label": f"EFS({rec['tag']})", "detail": f"{rec['status']} rc={rec['rc']}"})
            continue

        m = RE_SER_PAS_AUTH.search(line)
        if m:
            rec = {"name": m.group("name"), "pas": int(m.group("pas"), 16), "rc": int(m.group("rc")), "ans": int(m.group("ans"), 16), "line": lineno}
            pas_auths.append(rec)
            ok = rec["rc"] == 0 and rec["ans"] == 0
            if not ok:
                timeline.append({"seq": len(timeline), "line": lineno, "lane": "boot", "kind": "pas_auth_fail", "ok": False, "label": f"PAS-ERR({rec['name']})", "detail": f"rc={rec['rc']} ans=0x{rec['ans']:x}"})
            continue

        m = RE_SER_PAS_LOAD_FAIL.search(line)
        if m:
            rec = {"boot": int(m.group("boot")), "dtb_ok": int(m.group("dtb_ok")), "dtb_rc": int(m.group("dtb_rc")), "mod_ok": int(m.group("mod_ok")), "mod_rc": int(m.group("mod_rc")), "line": lineno}
            pas_load_fails.append(rec)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "boot", "kind": "pas_load_fail", "ok": False, "label": f"PAS-FAIL#{rec['boot']}", "detail": f"dtb={rec['dtb_ok']}/{rec['dtb_rc']} mod={rec['mod_ok']}/{rec['mod_rc']}"})
            continue

        m = RE_SER_DSM_FAIL.search(line)
        if m:
            b = int(m.group("boot"))
            dsm_fails.append(b)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "boot", "kind": "dsm_fail", "ok": False, "label": f"DSM-FAIL#{b}", "detail": f"boot #{b} DSM assign failed"})
            continue

        m = RE_SER_PAS_SHUT_HELD.search(line)
        if m:
            pas_shut_held.append(f"{m.group('name')}(0x{m.group('pas')})")
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "ssr", "kind": "pas_shut_held", "ok": False, "label": "PAS-HELD", "detail": line})
            continue

        m = RE_SER_PAS_SHUT.search(line)
        if m:
            rec = {"name": m.group("name"), "pas": int(m.group("pas"), 16), "rc": int(m.group("rc")), "ans": int(m.group("ans"), 16), "line": lineno}
            pas_shuts.append(rec)
            continue

        m = RE_SER_BOOT_READY.search(line)
        if m:
            b = int(m.group("boot"))
            rms = int(m.group("ready_ms"))
            current_boot = b
            boots_ready.append({"boot": b, "ready_ms": rms, "line": lineno})
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "boot", "kind": "boot_ready", "ok": rms >= 0, "label": f"READY#{b}", "detail": f"boot #{b} MPSS READY in {rms} ms"})
            continue

        m = RE_SER_BOOT_TIMEOUT.search(line)
        if m:
            rec = {"boot": int(m.group("boot")), "crash": m.group("crash"), "line": lineno}
            boot_timeouts.append(rec)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "boot", "kind": "boot_timeout", "ok": False, "label": f"TMO#{rec['boot']}", "detail": f"crash={rec['crash']}"})
            continue

        m = RE_SER_GLINK_ZERO.search(line)
        if m:
            rec = {"boot": int(m.group("boot")), "off": int(m.group("off"), 16), "line": lineno}
            glink_zeroed.append(rec)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "boot", "kind": "glink_zero", "ok": True, "label": f"GL-ZERO#{rec['boot']}", "detail": f"off=0x{rec['off']:x}"})
            continue

        m = RE_SER_QRTR_ANNOUNCED.search(line)
        if m:
            qrtr_announced.append({"node": int(m.group("node")), "core": int(m.group("core")), "tftp": int(m.group("tftp")), "line": lineno})
            continue

        m = RE_SER_BRIDGE_READY.search(line)
        if m:
            bridge_ready_ms.append(int(m.group("ms")))
            continue

        m = RE_SER_PROXY_VOTE.search(line)
        if m:
            held = int(m.group("held"), 16)
            proxy_held_cur = held
            proxy_votes.append({"held": held, "line": lineno})
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "proxy", "kind": "proxy_vote", "ok": True, "label": f"VOTE 0x{held:x}", "detail": f"held=0x{held:x}"})
            continue

        m = RE_SER_PROXY_DROP.search(line)
        if m:
            reason = m.group("reason").strip()
            rem = int(m.group("rem"), 16)
            retry_pend = "retry-pending" in m.group("tail")
            proxy_held_cur = rem
            rec = {
                "reason": reason,
                "prev": int(m.group("prev"), 16),
                "dropped": int(m.group("dropped"), 16),
                "rem": rem,
                "retry_pending": retry_pend,
                "line": lineno,
                "boot": current_boot,
            }
            proxy_drops.append(rec)
            kind = "ce0_bracket" if reason == "post-pas-shutdown" else "proxy_drop"
            lbl = "CE0-DROP" if reason == "post-pas-shutdown" else ("DROP=0" if rem == 0 else f"REM 0x{rem:x}")
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "proxy", "kind": kind, "ok": (not retry_pend) or rem == 0, "label": lbl, "detail": f"{reason} rem=0x{rem:x}"})
            continue

        m = RE_SER_IMS_SUB0_DONE.search(line)
        if m:
            rec = {
                "reason": m.group("reason").strip(),
                "en_before": int(m.group("en_b")),
                "en_after": int(m.group("en_a")),
                "volte_before": int(m.group("v_b")),
                "volte_after": int(m.group("v_a")),
                "reg_before": int(m.group("r_b")),
                "reg_after": int(m.group("r_a")),
                "retries": int(m.group("ret")),
                "boot": current_boot,
                "line": lineno,
            }
            sub0_done.append(rec)
            ok = rec["en_after"] == 0 or rec["reason"] == "already_disabled"
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "ims", "kind": "sub0_ims_done", "ok": ok, "label": "SUB0-DONE", "detail": f"{rec['reason']} en={rec['en_before']}->{rec['en_after']}"})
            continue

        m = RE_SER_IMS_SUB1_DONE.search(line)
        if m:
            rec = {
                "sub": int(m.group("sub")),
                "reason": m.group("reason").strip(),
                "en_before": int(m.group("en_b")),
                "en_after": int(m.group("en_a")),
                "volte_before": int(m.group("v_b")),
                "volte_after": int(m.group("v_a")),
                "skipped": int(m.group("sk")),
                "retries": int(m.group("ret")),
                "boot": current_boot,
                "line": lineno,
            }
            sub1_done.append(rec)
            ok = rec["en_after"] == 0 or rec["skipped"] == 1 or rec["reason"] in ("already_disabled", "sub_unavail")
            lbl = "SUB1-SKIP" if rec["skipped"] == 1 else "SUB1-DONE"
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "ims", "kind": "sub1_ims_done", "ok": ok, "label": lbl, "detail": f"{rec['reason']} en={rec['en_before']}->{rec['en_after']} sk={rec['skipped']}"})
            continue

        m = RE_SER_IMS_GIVE_UP.search(line)
        if m:
            subtag = m.group("subtag") or "sub0"
            rec = {"sub": subtag.strip("[]"), "step": m.group("step"), "retries": int(m.group("ret")), "boot": current_boot, "line": lineno}
            ims_give_ups.append(rec)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "ims", "kind": "ims_give_up", "ok": False, "label": f"{rec['sub'].upper()}-FAIL", "detail": f"give_up step={rec['step']} ret={rec['retries']}"})
            continue

        m = RE_SER_FATAL.search(line)
        if m:
            rec = {"phase": m.group("phase"), "reason": m.group("reason"), "line": lineno}
            fatals.append(rec)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "ssr", "kind": "fatal", "ok": False, "label": "FATAL", "detail": f"{rec['phase']}: {rec['reason']}"})
            continue

        if RE_SER_SSREQ_RESTART.search(line):
            ssreq_restarts += 1
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "ssr", "kind": "ssreq_restart", "ok": True, "label": "SSREQ", "detail": "SSREQ PERIPHERAL_RESTART"})
            continue

        m = RE_SER_GLINK_BROKEN.search(line)
        if m:
            glink_broken.append(m.group("crash"))
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "ssr", "kind": "glink_broken", "ok": False, "label": "GL-BRK", "detail": m.group("crash")})
            continue

        m = RE_SER_SSR_HANDLED.search(line)
        if m:
            rec = {
                "kind": m.group("kind"),
                "num": int(m.group("num")),
                "ready_ms": int(m.group("ready_ms")),
                "up_s": int(m.group("up_s")),
                "ssctl": int(m.group("ssctl")),
                "shut_core": int(m.group("shut_core")),
                "shut_dtb": int(m.group("shut_dtb")),
                "win": int(m.group("win")),
                "win_max": int(m.group("win_max")),
                "tot": int(m.group("tot")),
                "hr": int(m.group("hr")),
                "backoff_ms": int(m.group("backoff")),
                "outcome": m.group("outcome").strip(),
                "line": lineno,
            }
            ssr_handled.append(rec)
            ok = rec["outcome"] == "restarting" and rec["shut_core"] == 0 and rec["shut_dtb"] == 0 and rec["tot"] <= SSR_TOTAL_CAP
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "ssr", "kind": "ssr_handled", "ok": ok, "label": f"SSR#{rec['num']}", "detail": f"{rec['kind']} shut={rec['shut_core']}/{rec['shut_dtb']} tot={rec['tot']} -> {rec['outcome']}"})
            continue

        m = RE_SER_TFTP_FLUSH.search(line)
        if m:
            st = int(m.group("stalled"))
            tftp_flushes.append(st)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "efs", "kind": "tftp_flush", "ok": True, "label": f"TFTP-RST({st})", "detail": f"flushed stalled={st}"})
            continue

        if RE_SER_EFS_FSG_RO.search(line):
            efs_fsg_ro_locks.append(lineno)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "efs", "kind": "efs_fsg_ro", "ok": True, "label": "FSG-RO", "detail": "golden fsg locked read-only post-boot"})
            continue

        m = RE_SER_EFS_ROLLBACK.search(line)
        if m:
            rec = {"rc": int(m.group("rc")), "rb": int(m.group("rb")), "err": int(m.group("err")), "line": lineno}
            efs_rollbacks.append(rec)
            ok = rec["rc"] == 0 and rec["err"] == 0
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "efs", "kind": "efs_rollback", "ok": ok, "label": f"EFS-RB#{rec['rb']}", "detail": f"rc={rec['rc']} rb={rec['rb']} err={rec['err']}"})
            continue

        m = RE_SER_FSG_RO_REFUSED.search(line)
        if m:
            rec = {"path": m.group("path"), "ents": int(m.group("ents")), "bytes": int(m.group("bytes")), "line": lineno}
            fsg_ro_refused.append(rec)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "efs", "kind": "fsg_ro_refused", "ok": True, "label": "FSG-RO-BLK", "detail": f"{rec['path']} ents={rec['ents']} bytes={rec['bytes']}"})
            continue

        m = RE_SER_GL_STARVE_RECOV.search(line)
        if m:
            rec = {"recov": int(m.group("recov")), "len": int(m.group("len")), "line": lineno}
            gl_starve_recovs.append(rec)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "boot", "kind": "gl_starve_recov", "ok": True, "label": f"GL-REC#{rec['recov']}", "detail": f"recov={rec['recov']} len={rec['len']}"})
            continue

        m = RE_SER_GL_STALE_EVICT.search(line)
        if m:
            rec = {"evict": int(m.group("evict")), "line": lineno}
            gl_stale_evicts.append(rec)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "boot", "kind": "gl_stale_evict", "ok": True, "label": f"GL-EV#{rec['evict']}", "detail": f"evict={rec['evict']}"})
            continue

        if RE_SER_RMTFS_ERR.search(line):
            rmtfs_errors.append(line)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "efs", "kind": "rmtfs_err", "ok": False, "label": "RMTFS-ERR", "detail": line})
            continue

        m = RE_SER_HEARTBEAT.search(line)
        if m:
            rec = {"up_s": int(m.group("up_s")), "op_mode": int(m.group("op")), "op_name": m.group("op_name"), "line": lineno}
            heartbeats.append(rec)
            timeline.append({"seq": len(timeline), "line": lineno, "lane": "boot", "kind": "heartbeat", "ok": True, "label": f"HB+{rec['up_s']}s", "detail": f"op={rec['op_mode']}({rec['op_name']})"})
            continue

        m = RE_SER_END_MODE.search(line)
        if m:
            end_modes.append({"state": m.group("state").strip(), "efs_rc": int(m.group("efs_rc")), "line": lineno})
            continue

    return {
        "mpss_lines": mpss_lines,
        "aborts": aborts,
        "efs_gates": efs_gates,
        "efs_verifies": efs_verifies,
        "pas_auths": pas_auths,
        "pas_load_fails": pas_load_fails,
        "dsm_fails": dsm_fails,
        "pas_shuts": pas_shuts,
        "pas_shut_held": pas_shut_held,
        "boots_ready": boots_ready,
        "boot_timeouts": boot_timeouts,
        "glink_zeroed": glink_zeroed,
        "qrtr_announced": qrtr_announced,
        "bridge_ready_ms": bridge_ready_ms,
        "proxy_votes": proxy_votes,
        "proxy_drops": proxy_drops,
        "final_proxy_rem": proxy_held_cur,
        "sub0_done": sub0_done,
        "sub1_done": sub1_done,
        "ims_give_ups": ims_give_ups,
        "fatals": fatals,
        "ssreq_restarts": ssreq_restarts,
        "glink_broken": glink_broken,
        "ssr_handled": ssr_handled,
        "tftp_flushes": tftp_flushes,
        "rmtfs_errors": rmtfs_errors,
        "efs_fsg_ro_locks": efs_fsg_ro_locks,
        "efs_rollbacks": efs_rollbacks,
        "fsg_ro_refused": fsg_ro_refused,
        "gl_starve_recovs": gl_starve_recovs,
        "gl_stale_evicts": gl_stale_evicts,
        "heartbeats": heartbeats,
        "end_modes": end_modes,
        "timeline": timeline,
    }


def verify_mpss_serial_log(
    text: str,
    serial_profile: str = "any",
    max_ssr_events: int = 2,
) -> dict[str, Any]:
    """Read-only audit of a COM6 MPSS boot/SSR/IMS replay log (`nx789j.mpss.serial.v1`)."""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    pii_hits = check_zero_pii(_extract_serial_pii_scope(text or ""))
    add("serial_zero_pii_hygiene", len(pii_hits) == 0,
        "0 PII patterns found" if not pii_hits else f"PII leak detected: {pii_hits}")

    parsed = parse_mpss_serial_log(text or "")
    add("serial_mpss_lines_present", parsed["mpss_lines"] > 0, f"mpss_lines={parsed['mpss_lines']}")
    add("serial_zero_aborts", len(parsed["aborts"]) == 0,
        "0 ABORT lines" if not parsed["aborts"] else "; ".join(parsed["aborts"][:3]))

    # PAS load/auth & fail-closed shutdown invariants
    pas_auth_bad = [p for p in parsed["pas_auths"] if p["rc"] != 0 or p["ans"] != 0]
    add("serial_pas_auth_clean",
        len(parsed["pas_load_fails"]) == 0 and len(parsed["dsm_fails"]) == 0 and len(pas_auth_bad) == 0,
        f"auths={len(parsed['pas_auths'])} load_fails={len(parsed['pas_load_fails'])} dsm_fails={len(parsed['dsm_fails'])}")
    add("serial_pas_shutdown_no_active_bit_held", len(parsed["pas_shut_held"]) == 0,
        "0 fail-closed active_bit HELD" if not parsed["pas_shut_held"] else ", ".join(parsed["pas_shut_held"]))

    # Boot READY invariant
    boots = parsed["boots_ready"]
    add("serial_mpss_boot_ready", len(boots) >= 1 and len(parsed["boot_timeouts"]) == 0,
        f"ready_boots={len(boots)} timeouts={len(parsed['boot_timeouts'])}" + (f" last_boot=#{boots[-1]['boot']}({boots[-1]['ready_ms']}ms)" if boots else ""))

    # EFS LUN 5 zero-write cleanliness & Wave 11-12 EFS fsg RO / SSR shadow rollback guards
    gate_bad = [g for g in parsed["efs_gates"] if g["rc"] != 0 or g["ready"] != 1]
    efs_bad = [e for e in parsed["efs_verifies"] if e["rc"] != 0]
    end_efs_bad = [e for e in parsed["end_modes"] if e["efs_rc"] != 0]
    add("serial_efs_lun5_clean",
        len(gate_bad) == 0 and len(efs_bad) == 0 and len(end_efs_bad) == 0 and len(parsed["rmtfs_errors"]) == 0
        and (len(parsed["efs_gates"]) > 0 or len(parsed["efs_verifies"]) > 0),
        f"gates={len(parsed['efs_gates'])} verifies={len(parsed['efs_verifies'])} bad_rc={len(efs_bad) + len(end_efs_bad)} rmtfs_err={len(parsed['rmtfs_errors'])}")

    rb_bad = [r for r in parsed["efs_rollbacks"] if r["rc"] != 0 or r["err"] != 0]
    if parsed["efs_rollbacks"] or parsed["efs_fsg_ro_locks"] or parsed["fsg_ro_refused"]:
        add("serial_efs_fsg_ro_locked", len(parsed["efs_fsg_ro_locks"]) >= 1,
            f"fsg_ro_locks={len(parsed['efs_fsg_ro_locks'])} fsg_ro_refused={len(parsed['fsg_ro_refused'])}")
        ssr_cnt_now = len(parsed["ssr_handled"])
        rb_parity_ok = (len(rb_bad) == 0) and (
            ssr_cnt_now == 0 or len(parsed["efs_fsg_ro_locks"]) == 0 or len(parsed["efs_rollbacks"]) >= ssr_cnt_now
        )
        add("serial_efs_rollback_clean", rb_parity_ok,
            f"rollbacks={len(parsed['efs_rollbacks'])} bad={len(rb_bad)} ssrs={ssr_cnt_now}")

    # QRTR service announcement completeness (if present)
    if parsed["qrtr_announced"]:
        qrtr_bad = [q for q in parsed["qrtr_announced"] if q["core"] != 4 or q["tftp"] != 16]
        add("serial_qrtr_servers_complete", len(qrtr_bad) == 0,
            f"announcements={len(parsed['qrtr_announced'])} bad={len(qrtr_bad)}")

    # RPMh proxy drop & CE0 shutdown bracket invariants
    final_rem = parsed["final_proxy_rem"]
    has_full_drop = any(d["rem"] == 0 for d in parsed["proxy_drops"])
    proxy_ok = (len(parsed["proxy_votes"]) > 0) and has_full_drop and (final_rem == 0)
    ce0_drops = [d for d in parsed["proxy_drops"] if d["reason"] == "post-pas-shutdown"]
    ho_drops = [d for d in parsed["proxy_drops"] if d["reason"] in ("handover", "handover-timeout-fallback")]
    add("serial_proxy_votes_released", proxy_ok,
        f"votes={len(parsed['proxy_votes'])} drops={len(parsed['proxy_drops'])} ho={len(ho_drops)} ce0_shut={len(ce0_drops)} final_rem={hex(final_rem) if final_rem is not None else 'none'}")

    # SUB 0 & DSDS SUB 1 IMS quiesce on the latest active boot
    last_boot_id = boots[-1]["boot"] if boots else -1
    sub0_latest = [s for s in parsed["sub0_done"] if s["boot"] == last_boot_id]
    sub1_latest = [s for s in parsed["sub1_done"] if s["boot"] == last_boot_id]
    giveup_latest = [g for g in parsed["ims_give_ups"] if g["boot"] == last_boot_id]
    sub0_ok = bool(sub0_latest) and all(
        s["en_after"] == 0 or s["reason"] in ("already_disabled", "disabled_by_cfg")
        for s in sub0_latest
    )
    sub1_ok = bool(sub1_latest) and all(
        s["en_after"] == 0 or s["skipped"] == 1 or s["reason"] in ("already_disabled", "sub_unavail", "disabled_by_cfg")
        for s in sub1_latest
    )
    add("serial_sub0_ims_quiesced", sub0_ok and not any(g["sub"] == "sub0" for g in giveup_latest),
        f"last_boot=#{last_boot_id} sub0_done={len(sub0_latest)} give_ups={len([g for g in giveup_latest if g['sub'] == 'sub0'])}")
    add("serial_sub1_dsds_quiesced", sub1_ok and not any(g["sub"] != "sub0" for g in giveup_latest),
        f"last_boot=#{last_boot_id} sub1_done={len(sub1_latest)} give_ups={len([g for g in giveup_latest if g['sub'] != 'sub0'])}")

    # Bounded SSR & CE0 shutdown bracket / GLINK desc zero parity
    ssrs = parsed["ssr_handled"]
    halted_ssrs = [s for s in ssrs if s["outcome"] != "restarting"]
    ssr_shut_bad = [s for s in ssrs if s["shut_core"] != 0 or s["shut_dtb"] != 0]
    ssr_cap_bad = [s for s in ssrs if s["win"] > s["win_max"] or s["tot"] > SSR_TOTAL_CAP]
    end_exhausted = [e for e in parsed["end_modes"] if e["state"] == "ssr_exhausted"]
    recovered_after_ssr = True
    if ssrs:
        last_ssr_line = ssrs[-1]["line"]
        recovered_after_ssr = any(b["line"] > last_ssr_line for b in boots)
    ssr_ce0_ok = (len(ssrs) == 0) or (len(ce0_drops) >= len(ssrs) and len(parsed["glink_zeroed"]) >= len(ssrs))
    ssr_bounded_ok = (
        len(ssrs) <= max_ssr_events
        and len(halted_ssrs) == 0
        and len(ssr_shut_bad) == 0
        and len(ssr_cap_bad) == 0
        and len(end_exhausted) == 0
        and recovered_after_ssr
        and ssr_ce0_ok
    )
    add("serial_ssr_bounded_recovery", ssr_bounded_ok,
        f"ssrs={len(ssrs)}/{max_ssr_events} halted={len(halted_ssrs)} shut_bad={len(ssr_shut_bad)} ce0_shut={len(ce0_drops)} gl_zero={len(parsed['glink_zeroed'])} recovered={recovered_after_ssr}")

    # Optional serial profile checks
    if serial_profile == "clean-boot":
        add("serial_profile_clean_boot",
            len(ssrs) == 0 and len(parsed["fatals"]) == 0 and len(boots) == 1,
            f"boots={len(boots)} ssrs={len(ssrs)} fatals={len(parsed['fatals'])}")
    elif serial_profile == "ssr-recovered":
        add("serial_profile_ssr_recovered",
            len(ssrs) >= 1 and len(boots) >= 2 and len(ce0_drops) >= 1 and len(parsed["glink_zeroed"]) >= 1 and recovered_after_ssr,
            f"boots={len(boots)} ssrs={len(ssrs)} ce0_shut={len(ce0_drops)} gl_zero={len(parsed['glink_zeroed'])}")
    elif serial_profile == "dsds-active":
        dsds_ok = bool(sub1_latest) and sub1_latest[-1]["en_before"] == 1 and sub1_latest[-1]["en_after"] == 0 and sub1_latest[-1]["skipped"] == 0
        add("serial_profile_dsds_active", dsds_ok,
            f"sub1_latest={sub1_latest[-1] if sub1_latest else None}")
    elif serial_profile == "single-sim-skip":
        ssim_ok = bool(sub1_latest) and sub1_latest[-1]["skipped"] == 1
        add("serial_profile_single_sim_skip", ssim_ok,
            f"sub1_latest={sub1_latest[-1] if sub1_latest else None}")
    elif serial_profile == "v58-wave9-live":
        w9s_ok = (
            len(boots) == 1
            and len(ssrs) == 0
            and len(parsed["fatals"]) == 0
            and len(parsed["efs_fsg_ro_locks"]) >= 1
            and bool(sub0_latest) and sub0_latest[-1]["reason"] == "quiesced"
            and bool(sub1_latest) and sub1_latest[-1]["reason"] == "quiesced" and sub1_latest[-1]["skipped"] == 0
            and len(parsed["heartbeats"]) >= 3
            and len(parsed["rmtfs_errors"]) == 0
            and (len(efs_bad) + len(end_efs_bad)) == 0
        )
        add("serial_profile_v58_wave9_live", w9s_ok,
            f"boots={len(boots)} last_ms={boots[-1]['ready_ms'] if boots else None} ssrs={len(ssrs)} "
            f"fsg_ro={len(parsed['efs_fsg_ro_locks'])} hbs={len(parsed['heartbeats'])}")

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if (failed == 0 and passed > 0) else "FAIL",
        "readonly": True,
        "zero_pii_ok": len(pii_hits) == 0,
        "lun5_touched": False,
        "mode": "serial-replay",
        "profile": serial_profile,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "summary": {
            "mpss_lines": parsed["mpss_lines"],
            "ready_boots": len(boots),
            "last_ready_ms": boots[-1]["ready_ms"] if boots else None,
            "ssr_events": len(ssrs),
            "fatals": len(parsed["fatals"]),
            "ce0_shutdown_brackets": len(ce0_drops),
            "glink_desc_zeroed": len(parsed["glink_zeroed"]),
            "final_proxy_rem": final_rem,
            "efs_verifies": len(parsed["efs_verifies"]),
            "efs_bad_rc": len(efs_bad) + len(end_efs_bad),
            "efs_fsg_ro_locks": len(parsed["efs_fsg_ro_locks"]),
            "efs_rollbacks": len(parsed["efs_rollbacks"]),
            "efs_rollback_errs": len(rb_bad),
            "fsg_ro_refused": len(parsed["fsg_ro_refused"]),
            "gl_starve_recovs": len(parsed["gl_starve_recovs"]),
            "gl_stale_evicts": len(parsed["gl_stale_evicts"]),
            "sub0_latest": sub0_latest[-1] if sub0_latest else None,
            "sub1_latest": sub1_latest[-1] if sub1_latest else None,
            "heartbeats": len(parsed["heartbeats"]),
            "tftp_flushes": len(parsed["tftp_flushes"]),
            "rmtfs_errors": len(parsed["rmtfs_errors"]),
        },
        "timeline": parsed["timeline"],
    }


def _make_serial_fixture(profile: str) -> str:
    """Build deterministic realistic COM6 MPSS replay logs matching hakios_nx789j_modem.c verbatim."""
    boot0_head = [
        "mpss-m1:   EFS gate load rc=0 ready=1 (fs1=8388608 fs2=8388608 fsg=8388608 fsc=4096; ZERO LUN5 writes)",
        "mpss-m1:   prechecks OK: lowdma=0x88000000(96M,wifi=1) stage=0x88000000 memshare=0x89000000(28M) rmtfs=0x8c000000(4M) fw=/dev/rufs_modem_b(ro)",
        "mpss-m1:   M3 virtual baseband bridge bound (bb=1, bb_ipa=1; yielding DMS/NAS/WDS to CommCenter)",
        "mpss-m1:   per-client RPMh proxy voted (MODEM slot): held=0x1f (cx=1 mss=1 MC0=1(333) SH0=1(333) CE0=1(333) ACV=1)",
        "mpss-m1:   boot #0: AOP load_state=on=OK",
        "mpss-l2:   modem_dtb (PAS 0x26): PAS_AUTH_AND_RESET rc=0 ans=0x0",
        "mpss-l2:   modem (PAS 0x4): PAS_AUTH_AND_RESET rc=0 ans=0x0",
        "mpss-m1:   +412 ms SMP2P slave-kernel=0x1 READY",
        "mpss-m1:   boot #0 MPSS READY in 412 ms (hakios_mpss_state=1)",
        "mpss-m1:   EFS golden fsg locked read-only post-boot (ZERO LUN5 writes)",
        "mpss-m1:   per-client RPMh proxy drop (post-auth-ce0, prev=0x1f dropped=0x10 rem=0xf; shared Wi-Fi/ADSP/GPU rails preserved)",
        "mpss-m1:   QRTR NEW_SERVER -> node 0: core=4/4 (pd64/rmtfs14/dhms52/ssreq53), tftp4096=16/16, ipa49=1/1",
        "mpss-m1:   +920 ms SMP2P slave-kernel=0x9 READY HANDOVER",
        "mpss-m1:   per-client RPMh proxy drop (handover, prev=0xf dropped=0xf rem=0x0; shared Wi-Fi/ADSP/GPU rails preserved)",
        "mpss-m1:   M3 baseband bridge -> modem_ready=1 (+1380 ms, dms=1 nas=1 uim=1 wds=1 wda=1 dpm=1 ipa_rdy=1)",
        "mpss-ims:  done (quiesced: ims_en 1->0 volte 1->1 reg 2->0 retries=0)",
    ]
    sub1_dsds = "mpss-ims[sub1]: done (quiesced: ims_en 1->0 volte 1->1 skipped=0 retries=0)"
    sub1_skip = "mpss-ims[sub1]: done (sub_unavail: ims_en -1->-1 volte -1->-1 skipped=1 retries=0)"
    tail_ok = [
        "mpss-m1:   EFS LUN5 verify (post-online): CLEAN (rc=0)",
        "mpss-m1:   heartbeat +60s: op_mode=0(ONLINE) tftp(rrq=18/18 wrq=2/2 req=0) dhms(slabs=4 used=23552K) rmtfs(r=64 w=8) servreg(st=0x7fffffff ack=1)",
    ]
    if profile in ("clean-boot", "dsds-active"):
        return "\n".join(boot0_head + [sub1_dsds] + tail_ok) + "\n"
    if profile == "single-sim-skip":
        return "\n".join(boot0_head + [sub1_skip] + tail_ok) + "\n"
    if profile == "v58-wave9-live":
        # Sanitized live NX789J SM8750 v58-wave9 COM6 boot replay (#1267: 577ms MPSS READY, 4 MiB EFS-RAM R/W, SUB0+SUB1 quiesced, 3 heartbeats)
        return "\n".join([
            "mpss-m1: === START M1+M2 RESIDENT+UIM/NAS MPSS MODE (mode=6, keep=1, timeout=0s, ssr_max=3, dms_poll=5s, bb_uim_prov=0, bb_dms_online=0, bb=1, bb_ipa=1, bb_ims_q=1, ZERO LUN5 writes) ===",
            "mpss-m1:   EFS gate load rc=0 ready=1 (fs1=4194304 fs2=4194304 fsg=4194304 fsc=131072; ZERO LUN5 writes)",
            "mpss-m1:   per-client RPMh proxy voted (MODEM slot): held=0x1f (cx=1 mss=1 MC0=1(333) SH0=1(333) CE0=1(16383) ACV=1)",
            "mpss-l2:   ipa_fws (PAS 0xf): PAS_AUTH_AND_RESET rc=0 ans=0x0",
            "mpss-l2:   modem_dtb (PAS 0x26): PAS_AUTH_AND_RESET rc=0 ans=0x0",
            "mpss-l2:   modem (PAS 0x4): PAS_AUTH_AND_RESET rc=0 ans=0x0",
            "mpss-m1:   +577 ms SMP2P slave-kernel=0x6 READY HANDOVER",
            "mpss-m1:   boot #0 MPSS READY in 577 ms (hakios_mpss_state=1)",
            "mpss-m1:   EFS golden fsg locked read-only post-boot (ZERO LUN5 writes)",
            "mpss-m1:   per-client RPMh proxy drop (handover, prev=0x1f dropped=0x1f rem=0x0; shared Wi-Fi/ADSP/GPU rails preserved)",
            "mpss-m1:   QRTR NEW_SERVER -> node 0: core=4/4 (pd64/rmtfs14/dhms52/ssreq53), tftp4096=16/16, ipa49=1/1",
            "mpss-m1:   servreg_notif registered (pd_state=0x1fffffff)",
            "mpss-m1:   rmtfs OPEN \"/boot/modem_fs1\" -> caller=1 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)",
            "mpss-m1:   rmtfs OPEN \"/boot/modem_fs2\" -> caller=2 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)",
            "mpss-m1:   rmtfs ALLOC_BUFF caller=1 sz=4194304 -> pa=0xc1274000",
            "mpss-m1:   rmtfs[EFS-RAM]: READ \"/boot/modem_fs1\" (ents=1 sec=1 phys=0xc1274200 bytes=512 rc=0)",
            "mpss-m1:   rmtfs[EFS-RAM]: READ \"/boot/modem_fs2\" (ents=1 sec=1 phys=0xc1274200 bytes=512 rc=0)",
            "mpss-m1:   rmtfs[EFS-RAM]: READ \"/boot/modem_fs2\" (ents=2 sec=8190 phys=0xc1274400 bytes=4193280 rc=0)",
            "mpss-m1:   M3 baseband bridge -> modem_ready=1 (+1838 ms, dms=1 nas=1 uim=1 wds=1 wda=1 dpm=1 ipa_rdy=1)",
            "mpss-ims:  done (quiesced: ims_en 1->0 volte 1->1 reg 0->0 retries=0)",
            "mpss-ims[sub1]: done (quiesced: ims_en 1->0 volte 1->1 skipped=0 retries=0)",
            "mpss-m1:   heartbeat +31s: op_mode=-1(UNKNOWN) tftp(rrq=51/38 wrq=4/4 req=57) dhms(slabs=0 used=0K) rmtfs(r=3 w=0) servreg(st=0x1fffffff ack=0)",
            "mpss-m1:   heartbeat +61s: op_mode=-1(UNKNOWN) tftp(rrq=51/38 wrq=4/4 req=57) dhms(slabs=0 used=0K) rmtfs(r=3 w=0) servreg(st=0x1fffffff ack=0)",
            "mpss-m1:   rmtfs[EFS-RAM]: WRITE(RAM-only) \"/boot/modem_fs1\" (ents=1 sec=0 phys=0xc1274000 bytes=4194304 rc=0)",
            "mpss-m1:   heartbeat +91s: op_mode=-1(UNKNOWN) tftp(rrq=51/38 wrq=4/4 req=57) dhms(slabs=0 used=0K) rmtfs(r=3 w=1) servreg(st=0x1fffffff ack=0)",
        ]) + "\n"
    if profile == "ssr-recovered":
        ssr_seq = [
            "mpss-m1:   MPSS FATAL during resident run (+480000 ms): \"dog_hb_expired\"",
            "mpss-m1:   rmtfs SSR EFS shadow rollback rc=0 (rb=1 err=0, ZERO LUN5 writes)",
            "mpss-l2:   modem (PAS 0x4): PAS_SHUTDOWN final rc=0 ans=0x0 (first=-3145800, retries=2, 200 ms)",
            "mpss-l2:   modem_dtb (PAS 0x26): PAS_SHUTDOWN rc=0 ans=0x0",
            "mpss-m1:   per-client RPMh proxy drop (post-pas-shutdown, prev=0x10 dropped=0x10 rem=0x0; shared Wi-Fi/ADSP/GPU rails preserved)",
            "mpss-ipa:  IPA v5.5 SSR AFTER_SHUTDOWN rc=0",
            "mpss-m1:   DSM1/DSM2 unassign->hlos rc=0/0 zeroed=2/2",
            "mpss-m1:   dhms returned 4 slab(s) to HLOS",
            "mpss-m1:   SSR crash #1 handled (ready_ms=412 up_s=480 ssctl=0 shut=0/0 win=1/3 tot=1 hr=1 backoff=500ms -> restarting)",
            "mpss-m1:   per-client RPMh proxy voted (MODEM slot): held=0x1f (cx=1 mss=1 MC0=1(333) SH0=1(333) CE0=1(333) ACV=1)",
            "mpss-m1:   boot #1: AOP load_state=on=OK",
            "mpss-m1:   boot #1 pre-boot GLINK desc zeroed (off=0x14200)",
            "mpss-l2:   modem_dtb (PAS 0x26): PAS_AUTH_AND_RESET rc=0 ans=0x0",
            "mpss-l2:   modem (PAS 0x4): PAS_AUTH_AND_RESET rc=0 ans=0x0",
            "mpss-m1:   +390 ms SMP2P RESTART_DONE flipped (0 -> 1; slave=0x1 ipa=0x1)",
            "mpss-m1:   boot #1 MPSS READY in 390 ms (hakios_mpss_state=1)",
            "mpss-m1:   per-client RPMh proxy drop (post-auth-ce0, prev=0x1f dropped=0x10 rem=0xf; shared Wi-Fi/ADSP/GPU rails preserved)",
            "mpss-m1:   QRTR NEW_SERVER -> node 0: core=4/4 (pd64/rmtfs14/dhms52/ssreq53), tftp4096=16/16, ipa49=1/1",
            "mpss-m1:   per-client RPMh proxy drop (handover, prev=0xf dropped=0xf rem=0x0; shared Wi-Fi/ADSP/GPU rails preserved)",
            "mpss-m1:   M3 baseband bridge -> modem_ready=1 (+1210 ms, dms=1 nas=1 uim=1 wds=1 wda=1 dpm=1 ipa_rdy=1)",
            "mpss-ims:  done (quiesced: ims_en 1->0 volte 1->1 reg 2->0 retries=0)",
            sub1_dsds,
            "mpss-m1:   rmtfs EFS write refused (fsg read-only): \"/boot/modem_fsg\" ents=1 bytes=4096",
            "mpss-m1:   GLINK TX intent starvation recovered (recov=1 len=128)",
            "mpss-m1:   GLINK stale remote TX intent evicted (evict=1)",
            "mpss-m1:   tftp guard flushed stuck pending sessions (stalled=1)",
            "mpss-m1:   EFS LUN5 verify (sysctl): CLEAN (rc=0)",
            "mpss-m1:   heartbeat +840s: op_mode=0(ONLINE) tftp(rrq=36/36 wrq=4/4 req=0) dhms(slabs=4 used=23552K) rmtfs(r=128 w=16) servreg(st=0x7fffffff ack=2)",
        ]
        return "\n".join(boot0_head + [sub1_dsds] + tail_ok + ssr_seq) + "\n"
    raise ValueError(f"Unknown serial fixture profile: {profile}")


def run_offline_serial_suite() -> dict[str, Any]:
    """Deterministic offline COM6 serial replay audit suite (4 positive + 7 negative guards)."""
    serial_results: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0

    for prof in ("clean-boot", "ssr-recovered", "dsds-active", "single-sim-skip", "v58-wave9-live"):
        log_txt = _make_serial_fixture(prof)
        res = verify_mpss_serial_log(log_txt, serial_profile=prof)
        serial_results[prof] = {
            "verdict": res["verdict"],
            "ready_boots": res["summary"]["ready_boots"],
            "ssr_events": res["summary"]["ssr_events"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False

    base_clean = _make_serial_fixture("clean-boot")
    base_ssr = _make_serial_fixture("ssr-recovered")
    # Positive check: Wave-105c bb_ims_quiesce=0 (disabled_by_cfg) clean boot passes
    cfg_off_log = (
        base_clean
        .replace(
            "mpss-ims:  done (quiesced: ims_en 1->0 volte 1->1 reg 2->0 retries=0)",
            "mpss-ims:  done (disabled_by_cfg: ims_en -1->-1 volte -1->-1 reg -1->-1 retries=0)",
        )
        .replace(
            "mpss-ims[sub1]: done (quiesced: ims_en 1->0 volte 1->1 skipped=0 retries=0)",
            "mpss-ims[sub1]: done (disabled_by_cfg: ims_en -1->-1 volte -1->-1 skipped=1 retries=0)",
        )
    )
    cfg_off_res = verify_mpss_serial_log(cfg_off_log, serial_profile="clean-boot")
    serial_results["ims_quiesce_disabled_by_cfg"] = {
        "verdict": cfg_off_res["verdict"],
        "ready_boots": cfg_off_res["summary"]["ready_boots"],
        "ssr_events": cfg_off_res["summary"]["ssr_events"],
        "checks_passed": cfg_off_res["checks_passed"],
        "checks_failed": cfg_off_res["checks_failed"],
    }
    total_passed += cfg_off_res["checks_passed"]
    total_failed += cfg_off_res["checks_failed"]
    if cfg_off_res["verdict"] != "PASS":
        all_ok = False

    neg_cases: list[tuple[str, str, str]] = [
        (
            "tamper_serial_abort_line",
            "mpss-m1: ABORT: memory layout conflicts (1)\n" + base_clean,
            "clean-boot",
        ),
        (
            "tamper_serial_efs_nonzero_rc",
            base_clean.replace("CLEAN (rc=0)", "MISMATCH (rc=-5)"),
            "clean-boot",
        ),
        (
            "tamper_serial_proxy_never_dropped",
            "\n".join(ln for ln in base_clean.splitlines() if "RPMh proxy drop" not in ln) + "\n",
            "clean-boot",
        ),
        (
            "tamper_serial_pas_active_bit_held",
            base_ssr.replace(
                "PAS_SHUTDOWN final rc=0 ans=0x0 (first=-3145800, retries=2, 200 ms)",
                "PAS_SHUTDOWN final rc=-22 ans=0xffffffff (first=-3145800, retries=50, 5000 ms, active_bit HELD to protect carveout/DSM)",
            ),
            "ssr-recovered",
        ),
        (
            "tamper_serial_ssr_exhausted",
            base_clean
            + "mpss-m1:   MPSS FATAL during resident run (+90000 ms): \"crash_loop\"\n"
            + "mpss-m1:   SSR crash #4 handled (ready_ms=412 up_s=90 ssctl=0 shut=0/0 win=3/3 tot=4 hr=0 backoff=0ms -> halted(win_exhausted))\n"
            + "mpss-m1: === END M1 RESIDENT MPSS MODE (state=ssr_exhausted, efs_verify_rc=0, shared rails untouched) ===\n",
            "any",
        ),
        (
            "tamper_serial_sub1_give_up",
            base_clean.replace(
                "mpss-ims[sub1]: done (quiesced: ims_en 1->0 volte 1->1 skipped=0 retries=0)",
                "mpss-ims[sub1]:  give_up at step=imss_set after 1 retries (non-fatal)",
            ),
            "dsds-active",
        ),
        (
            "tamper_serial_pii_leak",
            base_clean + "mpss-m2:   DEBUG IMSI=460001234567890 leaked\n",
            "any",
        ),
        (
            "tamper_serial_del_client_rmtfs_reclaim",
            base_clean + "mpss-m1:   QRTR DEL_CLIENT 0:8 -> reclaimed 1 rmtfs handle(s)\n",
            "clean-boot",
        ),
        (
            "tamper_serial_efs_rollback_failed",
            base_ssr.replace(
                "rmtfs SSR EFS shadow rollback rc=0 (rb=1 err=0, ZERO LUN5 writes)",
                "rmtfs SSR EFS shadow rollback rc=-1 (rb=0 err=1, ZERO LUN5 writes)",
            ),
            "ssr-recovered",
        ),
        (
            "tamper_serial_ssr_missing_efs_rollback",
            "\n".join(ln for ln in base_ssr.splitlines() if "rmtfs SSR EFS shadow rollback" not in ln) + "\n",
            "ssr-recovered",
        ),
    ]
    neg_results: dict[str, str] = {}
    for name, log_txt, prof in neg_cases:
        r = verify_mpss_serial_log(log_txt, serial_profile=prof)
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
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-serial-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "serial_profiles": serial_results,
        "negative_guards": neg_results,
    }


# ==========================================================================
# Wave 11: Read-Only Cross-Wave MPSS Regression Comparison (--compare)
# ==========================================================================

COMPARABLE_SCHEMAS = frozenset({VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA})


def compare_mpss_verdicts(
    base: dict[str, Any],
    cur: dict[str, Any],
    max_ready_ms_reg: int = 150,
    base_label: str = "base",
    cur_label: str = "cur",
) -> dict[str, Any]:
    """Compare two read-only MPSS verdicts (verify/series/serial) and flag any regression."""
    checks: list[dict[str, Any]] = []
    metrics: list[dict[str, Any]] = []
    regressions: list[str] = []
    improvements: list[str] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            regressions.append(f"{name}: {detail}")

    def add_metric(name: str, bval: Any, cval: Any, ok: bool, note: str = "") -> None:
        delta: Any = None
        if isinstance(bval, int) and not isinstance(bval, bool) and isinstance(cval, int) and not isinstance(cval, bool):
            delta = cval - bval
        metrics.append({"name": name, "base": bval, "cur": cval, "delta": delta, "ok": bool(ok), "note": note})

    b_schema = str(base.get("schema") or "")
    c_schema = str(cur.get("schema") or "")
    schema_ok = (b_schema in COMPARABLE_SCHEMAS) and (b_schema == c_schema)
    add("compare_schema_match", schema_ok, f"base={b_schema!r} cur={c_schema!r}")

    ro_ok = (base.get("readonly") is True) and (cur.get("readonly") is True)
    add("compare_both_readonly", ro_ok, f"base={base.get('readonly')} cur={cur.get('readonly')}")

    b_verd = str(base.get("verdict") or "FAIL")
    c_verd = str(cur.get("verdict") or "FAIL")
    verd_ok = (c_verd == "PASS")
    add("compare_no_verdict_regression", verd_ok, f"base={b_verd} -> cur={c_verd}")
    add_metric("verdict", b_verd, c_verd, verd_ok)
    if b_verd != "PASS" and c_verd == "PASS":
        improvements.append(f"VERDICT_RECOVERED({b_verd}->PASS)")

    b_fail = int(base.get("checks_failed", 0) or 0)
    c_fail = int(cur.get("checks_failed", 0) or 0)
    b_pass = int(base.get("checks_passed", 0) or 0)
    c_pass = int(cur.get("checks_passed", 0) or 0)
    fail_ok = (c_fail == 0 and c_fail <= b_fail)
    add("compare_checks_failed_zero", fail_ok, f"failed: {b_fail} -> {c_fail}; passed: {b_pass} -> {c_pass}")
    add_metric("checks_passed", b_pass, c_pass, c_pass >= b_pass or c_fail == 0)
    add_metric("checks_failed", b_fail, c_fail, fail_ok)

    # Negative guard parity (if present on either side)
    b_ng = base.get("negative_guards") if isinstance(base.get("negative_guards"), dict) else {}
    c_ng = cur.get("negative_guards") if isinstance(cur.get("negative_guards"), dict) else {}
    if b_ng or c_ng:
        ng_bad = [k for k, v in c_ng.items() if v != "CAUGHT"]
        ng_lost = [k for k, v in b_ng.items() if v == "CAUGHT" and c_ng.get(k) != "CAUGHT"]
        ng_ok = (len(ng_bad) == 0 and len(ng_lost) == 0)
        add("compare_negative_guards_intact", ng_ok,
            f"base={len(b_ng)} cur={len(c_ng)} bad={ng_bad[:4]} lost={ng_lost[:4]}")
        add_metric("negative_guards_caught",
            sum(1 for v in b_ng.values() if v == "CAUGHT"),
            sum(1 for v in c_ng.values() if v == "CAUGHT"),
            ng_ok)

    if schema_ok and b_schema == VERIFY_SCHEMA:
        bs = base.get("summary") if isinstance(base.get("summary"), dict) else {}
        cs = cur.get("summary") if isinstance(cur.get("summary"), dict) else {}
        bc = bs.get("chk") if isinstance(bs.get("chk"), dict) else {}
        cc = cs.get("chk") if isinstance(cs.get("chk"), dict) else {}

        if bs or cs:
            b_efs = bs.get("efs_verify_rc")
            c_efs = cs.get("efs_verify_rc")
            efs_ok = (c_efs in (None, 0))
            add("compare_efs_lun5_clean", efs_ok, f"efs_rc: {b_efs} -> {c_efs}")
            add_metric("efs_verify_rc", b_efs, c_efs, efs_ok)

        if bc and cc:
            bp = bc.get("proxy_held", 0)
            cp = cc.get("proxy_held", 0)
            p_ok = (cp == 0)
            add("compare_proxy_released", p_ok, f"proxy_held: 0x{bp:x} -> 0x{cp:x}")
            add_metric("proxy_held", bp, cp, p_ok)

            bl = bc.get("leak", 0)
            cl = cc.get("leak", 0)
            l_ok = (cl == 0 and cl <= bl)
            add("compare_zero_leak_regression", l_ok, f"leak: {bl} -> {cl}")
            add_metric("leaked_buffers", bl, cl, l_ok)

            b_s1_ok = (bc.get("sub1_phase") == "done" and (bc.get("sub1_en_after") == 0 or bc.get("sub1_skipped") == 1))
            c_s1_ok = (cc.get("sub1_phase") == "done" and (cc.get("sub1_en_after") == 0 or cc.get("sub1_skipped") == 1))
            s1_ok = c_s1_ok or (not b_s1_ok and c_s1_ok)
            add("compare_sub1_no_regression", s1_ok,
                f"sub1: {bc.get('sub1_phase')}/{bc.get('sub1_en_after')} -> {cc.get('sub1_phase')}/{cc.get('sub1_en_after')}")
            add_metric("sub1_phase", bc.get("sub1_phase"), cc.get("sub1_phase"), s1_ok)

            b_ssr_c = int(bc.get("ssr_crashes", 0) or 0)
            c_ssr_c = int(cc.get("ssr_crashes", 0) or 0)
            b_ssr_t = int(bc.get("ssr_total_restarts", 0) or 0)
            c_ssr_t = int(cc.get("ssr_total_restarts", 0) or 0)
            ssr_ok = (c_ssr_c <= b_ssr_c and c_ssr_t <= b_ssr_t and c_ssr_t <= SSR_TOTAL_CAP)
            add("compare_no_ssr_regression", ssr_ok, f"ssr_c: {b_ssr_c}->{c_ssr_c}, ssr_tot: {b_ssr_t}->{c_ssr_t}")
            add_metric("ssr_total_restarts", b_ssr_t, c_ssr_t, ssr_ok)

        bg = bs.get("guard") if isinstance(bs.get("guard"), dict) else None
        cg = cs.get("guard") if isinstance(cs.get("guard"), dict) else None
        if bg is not None or cg is not None:
            b_ro = bg.get("efs_fsg_ro") if bg else None
            c_ro = cg.get("efs_fsg_ro") if cg else None
            ro_intact = (c_ro is None) or (c_ro == 1) or (b_ro == 0 and c_ro == 0)
            add("compare_guard_efs_fsg_ro_intact", ro_intact, f"efs_fsg_ro: {b_ro} -> {c_ro}")
            add_metric("guard_efs_fsg_ro", b_ro, c_ro, ro_intact)

            b_rbe = int(bg.get("efs_rb_err", 0) or 0) if bg else 0
            c_rbe = int(cg.get("efs_rb_err", 0) or 0) if cg else 0
            rbe_ok = (c_rbe == 0 and c_rbe <= b_rbe)
            add("compare_guard_efs_rollback_clean", rbe_ok, f"efs_rb_err: {b_rbe} -> {c_rbe}")
            add_metric("guard_efs_rb_err", b_rbe, c_rbe, rbe_ok)

            if bg is not None and cg is not None:
                add_metric("guard_efs_rollbacks", bg.get("efs_rollbacks", 0), cg.get("efs_rollbacks", 0), True)
                add_metric("guard_efs_fsg_ro_rejects", bg.get("efs_fsg_ro_rejects", 0), cg.get("efs_fsg_ro_rejects", 0), True)
                add_metric("guard_gl_starve_recov", bg.get("gl_starve_recov", 0), cg.get("gl_starve_recov", 0), True)
                add_metric("guard_gl_stale_evict", bg.get("gl_stale_evict", 0), cg.get("gl_stale_evict", 0), True)

        br = bs.get("rmtfs") if isinstance(bs.get("rmtfs"), dict) else None
        cr = cs.get("rmtfs") if isinstance(cs.get("rmtfs"), dict) else None
        if br is not None or cr is not None:
            b_re = int(br.get("errs", 0) or 0) if br else 0
            c_re = int(cr.get("errs", 0) or 0) if cr else 0
            rmt_e_ok = (c_re == 0 and c_re <= b_re)
            add("compare_rmtfs_zero_errors", rmt_e_ok, f"rmtfs_errs: {b_re} -> {c_re}")
            add_metric("rmtfs_errs", b_re, c_re, rmt_e_ok)
            if b_re > 0 and c_re == 0:
                improvements.append(f"RMTFS_ERRORS_CLEARED({b_re}->0)")
            b_rdb = int(br.get("rd_bytes", 0) or 0) if br else 0
            c_rdb = int(cr.get("rd_bytes", 0) or 0) if cr else 0
            add_metric("rmtfs_rd_bytes", b_rdb, c_rdb, True)
            if b_rdb == 0 and c_rdb >= 4194304:
                improvements.append(f"RMTFS_ACTIVE_READ_RECOVERED(0->{c_rdb}B)")

    elif schema_ok and b_schema == SERIES_SCHEMA:
        bd = base.get("deltas") if isinstance(base.get("deltas"), dict) else {}
        cd = cur.get("deltas") if isinstance(cur.get("deltas"), dict) else {}
        if bd or cd:
            b_sc = int(bd.get("ssr_crashes", 0) or 0)
            c_sc = int(cd.get("ssr_crashes", 0) or 0)
            b_st = int(bd.get("ssr_total_restarts", 0) or 0)
            c_st = int(cd.get("ssr_total_restarts", 0) or 0)
            ssr_ok = (c_sc <= b_sc and c_st <= b_st)
            add("compare_series_no_ssr_regression", ssr_ok, f"delta_c: {b_sc}->{c_sc}, delta_tot: {b_st}->{c_st}")
            add_metric("series_ssr_delta", b_st, c_st, ssr_ok)
        b_rows = _extract_series_rows(base)
        c_rows = _extract_series_rows(cur)
        if b_rows and c_rows:
            bl_max = max((r.get("leak") or 0) for r in b_rows)
            cl_max = max((r.get("leak") or 0) for r in c_rows)
            l_ok = (cl_max == 0 and cl_max <= bl_max)
            add("compare_series_zero_leak", l_ok, f"max_leak: {bl_max} -> {cl_max}")
            add_metric("series_max_leak", bl_max, cl_max, l_ok)

            cp_bad = [r.get("proxy_held") for r in c_rows if r.get("proxy_held") not in (None, 0)]
            p_ok = len(cp_bad) == 0
            add("compare_series_proxy_clean", p_ok, f"cur_nonzero_proxy_frames={len(cp_bad)}")
            add_metric("series_nonzero_proxy_frames", 0, len(cp_bad), p_ok)

    elif schema_ok and b_schema == SERIAL_SCHEMA:
        bs = base.get("summary") if isinstance(base.get("summary"), dict) else {}
        cs = cur.get("summary") if isinstance(cur.get("summary"), dict) else {}
        if bs or cs:
            b_efs_b = int(bs.get("efs_bad_rc", 0) or 0)
            c_efs_b = int(cs.get("efs_bad_rc", 0) or 0)
            add("compare_serial_efs_clean", c_efs_b == 0, f"efs_bad_rc: {b_efs_b} -> {c_efs_b}")
            add_metric("serial_efs_bad_rc", b_efs_b, c_efs_b, c_efs_b == 0)

            b_rem = bs.get("final_proxy_rem")
            c_rem = cs.get("final_proxy_rem")
            p_ok = (c_rem == 0)
            add("compare_serial_proxy_clean", p_ok, f"final_proxy_rem: {b_rem} -> {c_rem}")
            add_metric("serial_final_proxy_rem", b_rem, c_rem, p_ok)

            b_ssr = int(bs.get("ssr_events", 0) or 0)
            c_ssr = int(cs.get("ssr_events", 0) or 0)
            b_fat = int(bs.get("fatals", 0) or 0)
            c_fat = int(cs.get("fatals", 0) or 0)
            ssr_ok = (c_ssr <= b_ssr and c_fat <= b_fat)
            add("compare_serial_no_ssr_regression", ssr_ok, f"ssr: {b_ssr}->{c_ssr}, fatals: {b_fat}->{c_fat}")
            add_metric("serial_ssr_events", b_ssr, c_ssr, ssr_ok)

            b_rms = bs.get("last_ready_ms")
            c_rms = cs.get("last_ready_ms")
            if isinstance(b_rms, int) and isinstance(c_rms, int):
                reg_ms = c_rms - b_rms
                rms_ok = (reg_ms <= max_ready_ms_reg)
                add("compare_boot_ready_ms_budget", rms_ok,
                    f"ready_ms: {b_rms} -> {c_rms} (delta={reg_ms:+d} ms, max_reg=+{max_ready_ms_reg} ms)")
                add_metric("boot_ready_ms", b_rms, c_rms, rms_ok, f"budget=+{max_ready_ms_reg}ms")
                if reg_ms < 0:
                    improvements.append(f"BOOT_READY_MS_FASTER({b_rms}->{c_rms}ms)")

            b_rmte = int(bs.get("rmtfs_errors", 0) or 0)
            c_rmte = int(cs.get("rmtfs_errors", 0) or 0)
            rmte_ok = (c_rmte == 0 and c_rmte <= b_rmte)
            add("compare_serial_rmtfs_clean", rmte_ok, f"rmtfs_errors: {b_rmte} -> {c_rmte}")
            add_metric("serial_rmtfs_errors", b_rmte, c_rmte, rmte_ok)
            if b_rmte > 0 and c_rmte == 0:
                improvements.append(f"SERIAL_RMTFS_ERRORS_FIXED({b_rmte}->0)")

            b_rbe = int(bs.get("efs_rollback_errs", 0) or 0)
            c_rbe = int(cs.get("efs_rollback_errs", 0) or 0)
            rbe_ok = (c_rbe == 0 and c_rbe <= b_rbe)
            add("compare_serial_efs_rollback_clean", rbe_ok, f"efs_rollback_errs: {b_rbe} -> {c_rbe}")
            add_metric("serial_efs_rollback_errs", b_rbe, c_rbe, rbe_ok)

            b_fro = int(bs.get("efs_fsg_ro_locks", 0) or 0)
            c_fro = int(cs.get("efs_fsg_ro_locks", 0) or 0)
            if b_fro > 0 or c_fro > 0:
                fro_ok = (c_fro >= 1)
                add("compare_serial_fsg_ro_intact", fro_ok, f"efs_fsg_ro_locks: {b_fro} -> {c_fro}")
                add_metric("serial_efs_fsg_ro_locks", b_fro, c_fro, fro_ok)
                if b_fro == 0 and c_fro >= 1:
                    improvements.append(f"SERIAL_FSG_RO_LOCK_ENABLED(0->{c_fro})")

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    overall_pass = (failed == 0 and passed > 0)
    return {
        "schema": DIFF_SCHEMA,
        "compat_schema": COMPARE_SCHEMA,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "cross-wave-compare",
        "compared_schema": b_schema if schema_ok else f"{b_schema} vs {c_schema}",
        "base_label": base_label,
        "cur_label": cur_label,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "metrics": metrics,
        "regressions": regressions,
        "improvements": improvements,
        "blocking_reasons": list(regressions),
    }


def run_offline_compare_suite() -> dict[str, Any]:
    """Deterministic cross-wave MPSS comparison suite (4 positive incl. v58w6->v58w7 recovery + 8 negative regression guards)."""
    cmp_results: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0

    # 4 positive comparison fixtures (incl. v58-wave6 DEL_CLIENT rmtfs fault -> v58-wave7 clean recovery)
    v_base = verify_mpss_snapshot(*_make_fixture("dark-soak"), expect_profile="dark-soak")
    v_cur = verify_mpss_snapshot(*_make_fixture("dark-soak"), expect_profile="dark-soak")
    r_v = compare_mpss_verdicts(v_base, v_cur, base_label="wave13-dark", cur_label="wave14-dark")

    s_base = verify_mpss_series(_make_series_fixture("dark-wake-cycle"), series_profile="dark-wake-cycle")
    s_cur = verify_mpss_series(_make_series_fixture("dark-wake-cycle"), series_profile="dark-wake-cycle")
    r_s = compare_mpss_verdicts(s_base, s_cur, base_label="wave13-series", cur_label="wave14-series")

    c6_base = verify_mpss_serial_log(_make_serial_fixture("clean-boot"), serial_profile="clean-boot")
    c6_fast = verify_mpss_serial_log(
        _make_serial_fixture("clean-boot").replace("MPSS READY in 412 ms", "MPSS READY in 365 ms"),
        serial_profile="clean-boot",
    )
    r_c6 = compare_mpss_verdicts(c6_base, c6_fast, max_ready_ms_reg=150, base_label="wave13-com6", cur_label="wave14-com6")

    c6_v58w6_bug = verify_mpss_serial_log(
        _make_serial_fixture("clean-boot")
        + "mpss-m1:   QRTR DEL_CLIENT 0:8 -> reclaimed 1 rmtfs handle(s)\n"
        + "mpss-m1:   MPSS FATAL during resident run (+9000 ms): \"fs_rmts_pm.c:1014:[5, 6] rmts_read_iovec failed\"\n",
        serial_profile="any",
    )
    r_w6_to_w7 = compare_mpss_verdicts(
        c6_v58w6_bug, c6_fast, max_ready_ms_reg=150,
        base_label="v58-wave6-delclient-bug", cur_label="v58-wave7-fixed",
    )
    w6_to_w7_imp_ok = (
        r_w6_to_w7["verdict"] == "PASS"
        and any("VERDICT_RECOVERED" in x for x in r_w6_to_w7["improvements"])
        and any("SERIAL_RMTFS_ERRORS_FIXED" in x for x in r_w6_to_w7["improvements"])
    )
    if not w6_to_w7_imp_ok:
        all_ok = False
        total_failed += 1
    else:
        total_passed += 1

    # Wave 15: Live silicon v58-wave6 DEL_CLIENT snapshot fault -> #1158 v58-wave7-live 4 MiB active rmtfs recovery
    m1_w7, m2_w7, efs_w7 = _make_fixture("v58-wave7-live")
    v_w7_live = verify_mpss_snapshot(m1_w7, m2_w7, efs_w7, expect_profile="v58-wave7-live")
    m1_w6_snap = (
        m1_w7.replace("state=running", "state=ssr_exhausted")
        .replace("ssr(c=0,r=0/3,tot=0,hr=0)", "ssr(c=4,r=3/3,tot=4,hr=0)")
        .replace("rmtfs(o=2,a=1,r=3/4194304B,w=0/0B,e=0)", "rmtfs(o=8,a=4,r=0/0B,w=0/0B,e=4)")
        .replace("crash=clean", "crash=fs_rmts_pm.c:1014:[5, 6] rmts_read_iovec failed")
    )
    m2_w6_snap = m2_w7.replace("ssr=0/0/hr0", "ssr=4/4/hr0").replace("chk(ok=1", "chk(ok=0")
    v_w6_snap = verify_mpss_snapshot(m1_w6_snap, m2_w6_snap, 0, expect_profile="any")
    r_snap_w6_w7 = compare_mpss_verdicts(
        v_w6_snap, v_w7_live,
        base_label="v58-wave6-live-fault", cur_label="v58-wave7-live-fixed",
    )
    snap_w6_w7_imp_ok = (
        r_snap_w6_w7["verdict"] == "PASS"
        and any("VERDICT_RECOVERED" in x for x in r_snap_w6_w7["improvements"])
        and any("RMTFS_ERRORS_CLEARED" in x for x in r_snap_w6_w7["improvements"])
        and any("RMTFS_ACTIVE_READ_RECOVERED" in x for x in r_snap_w6_w7["improvements"])
    )
    if not snap_w6_w7_imp_ok:
        all_ok = False
        total_failed += 1
    else:
        total_passed += 1

    # Wave 16-17: Live silicon v58-wave7 -> v58-wave8 -> v58-wave9 zero-regression steady checks
    v_w8_live = verify_mpss_snapshot(*_make_fixture("v58-wave8-live"), expect_profile="v58-wave8-live")
    r_snap_w7_w8 = compare_mpss_verdicts(
        v_w7_live, v_w8_live,
        base_label="v58-wave7-live", cur_label="v58-wave8-live",
    )
    v_w9_live = verify_mpss_snapshot(*_make_fixture("v58-wave9-live"), expect_profile="v58-wave9-live")
    r_snap_w8_w9 = compare_mpss_verdicts(
        v_w8_live, v_w9_live,
        base_label="v58-wave8-live", cur_label="v58-wave9-live",
    )

    for tag, res in (
        ("verify-no-regression", r_v),
        ("series-no-regression", r_s),
        ("serial-improved-ready-ms", r_c6),
        ("v58w6-to-v58w7-rmtfs-recovered", r_w6_to_w7),
        ("v58w6-to-v58w7-live-snapshot-recovered", r_snap_w6_w7),
        ("v58w7-to-v58w8-live-steady", r_snap_w7_w8),
        ("v58w8-to-v58w9-live-steady", r_snap_w8_w9),
    ):
        cmp_results[tag] = {
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
            "regressions": len(res["regressions"]),
            "improvements": len(res.get("improvements", [])),
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False

    # 9 negative regression tamper cases (EVERY one MUST FAIL cleanly -> CAUGHT)
    m1_b, m2_b, _ = _make_fixture("healthy-resident")
    v_fail = verify_mpss_snapshot(m1_b.replace("vrc=0", "vrc=-5"), m2_b, -5, expect_profile="healthy-resident")
    v_ssr_up = verify_mpss_snapshot(*_make_fixture("ssr-recovered"), expect_profile="any")
    v_proxy_bad = verify_mpss_snapshot(
        m1_b.replace("held=0x0", "held=0x3"),
        m2_b.replace("proxy=0x0", "proxy=0x3").replace("chk(ok=1", "chk(ok=0"),
        0,
        expect_profile="any",
    )
    v_leak_bad = verify_mpss_snapshot(
        m1_b,
        m2_b.replace("leak=0/glq0/glf0/", "leak=2/glq0/glf2/").replace("chk(ok=1", "chk(ok=0"),
        0,
        expect_profile="any",
    )
    v_fsg_unlocked = verify_mpss_snapshot(
        m1_b.replace("efs_fsg_ro=1", "efs_fsg_ro=0"),
        m2_b.replace("efs_fsg_ro=1", "efs_fsg_ro=0"),
        0,
        expect_profile="any",
    )
    v_rb_err = verify_mpss_snapshot(
        m1_b.replace("efs_rb_err=0", "efs_rb_err=1"),
        m2_b.replace("efs_rb_err=0", "efs_rb_err=1").replace("chk(ok=1", "chk(ok=0"),
        0,
        expect_profile="any",
    )
    v_rmtfs_err = verify_mpss_snapshot(
        m1_w7.replace("rmtfs(o=2,a=1,r=3/4194304B,w=0/0B,e=0)", "rmtfs(o=2,a=1,r=3/4194304B,w=0/0B,e=2)"),
        m2_w7,
        0,
        expect_profile="any",
    )
    c6_slow = verify_mpss_serial_log(
        _make_serial_fixture("clean-boot").replace("MPSS READY in 412 ms", "MPSS READY in 890 ms"),
        serial_profile="clean-boot",
    )

    neg_cases: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
        ("tamper_compare_verdict_drop", v_base, v_fail),
        ("tamper_compare_ssr_regression", v_base, v_ssr_up),
        ("tamper_compare_proxy_leak_regression", v_base, v_proxy_bad),
        ("tamper_compare_leak_regression", v_base, v_leak_bad),
        ("tamper_compare_fsg_ro_unlocked", v_base, v_fsg_unlocked),
        ("tamper_compare_efs_rollback_err", v_base, v_rb_err),
        ("tamper_compare_ready_ms_regression", c6_base, c6_slow),
        ("tamper_compare_serial_rmtfs_err", c6_base, c6_v58w6_bug),
        ("tamper_compare_rmtfs_err_regression", v_w7_live, v_rmtfs_err),
    ]
    neg_results: dict[str, str] = {}
    for name, b_doc, c_doc in neg_cases:
        res = compare_mpss_verdicts(b_doc, c_doc, max_ready_ms_reg=150)
        caught = res["verdict"] == "FAIL" and len(res["regressions"]) >= 1
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": DIFF_SCHEMA,
        "compat_schema": COMPARE_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-diff-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "compare_cases": cmp_results,
        "negative_guards": neg_results,
        "blocking_reasons": [] if all_ok else ["offline_compare_suite_failed"],
    }


# ==========================================================================
# Wave 10-11: Zero-CDN Offline HTML (Inline SVG) & GFM Markdown Report Exporters
# ==========================================================================

def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _extract_series_rows(verdict: dict[str, Any], explicit_rows: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    if explicit_rows:
        return [r for r in explicit_rows if isinstance(r, dict)]
    frames = verdict.get("frames")
    if isinstance(frames, list):
        rows = [f["metrics"] for f in frames if isinstance(f, dict) and isinstance(f.get("metrics"), dict)]
        if rows:
            return rows
    return []


def _render_series_timeline_svg(rows: list[dict[str, Any]]) -> str:
    """Render 5-lane dark inline SVG timeline (Dark/Wake, Proxy+CE0, SUB1, SSR, Zero-Leak/EFS)."""
    w, h = 760, 290
    pl, pr, pt, pb = 112, 24, 38, 34
    cw = w - pl - pr
    n = len(rows)
    if n == 0:
        return (
            f'<svg viewBox="0 0 {w} 110" width="100%" role="img" aria-label="No MPSS series samples">'
            f'<rect x="0" y="0" width="{w}" height="110" rx="10" fill="#0f172a"/>'
            '<text x="380" y="60" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="13">'
            'No multi-sample MPSS telemetry available for timeline SVG</text></svg>'
        )

    def px(i: int) -> float:
        return pl + (cw * i) / max(1, n - 1) if n > 1 else pl + cw * 0.5

    lanes = [
        ("Dark / Wake", 62),
        ("Proxy & CE0", 106),
        ("DSDS SUB 1", 150),
        ("SSR Recovery", 194),
        ("Leak & EFS", 238),
    ]
    parts: list[str] = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="MPSS Multi-Sample Diagnostic Timeline">',
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="10" fill="#0f172a"/>',
        '<text x="18" y="22" fill="#e2e8f0" font-family="sans-serif" font-size="12" font-weight="600">'
        'MPSS Soak Timeline: Dark/Wake, Proxy-Drop &amp; CE0, DSDS SUB 1, SSR Recovery &amp; Zero-Leak</text>',
        '<circle cx="535" cy="18" r="4" fill="#22c55e"/><text x="543" y="22" fill="#94a3b8" font-family="monospace" font-size="10">OK</text>',
        '<circle cx="576" cy="18" r="4" fill="#818cf8"/><text x="584" y="22" fill="#94a3b8" font-family="monospace" font-size="10">Dark</text>',
        '<circle cx="628" cy="18" r="4" fill="#fbbf24"/><text x="636" y="22" fill="#94a3b8" font-family="monospace" font-size="10">CE0/SSR</text>',
        '<circle cx="698" cy="18" r="4" fill="#f87171"/><text x="706" y="22" fill="#94a3b8" font-family="monospace" font-size="10">Fault</text>',
    ]

    for lbl, y in lanes:
        parts.append(f'<line x1="{pl}" y1="{y}" x2="{w - pr}" y2="{y}" stroke="#1e293b" stroke-width="1"/>')
        parts.append(
            f'<text x="{pl - 10}" y="{y + 4}" text-anchor="end" fill="#cbd5e1" font-family="monospace" font-size="11">{_esc(lbl)}</text>'
        )

    # Dark/Wake band segments
    seg_w = (cw / max(1, n - 1)) if n > 1 else cw
    for i, r in enumerate(rows):
        x = px(i)
        is_dark = (r.get("dark_backoff") == 1) or (r.get("ipa_dark_idle") == 1)
        x0 = pl if i == 0 else max(pl, x - seg_w * 0.5)
        x1 = (w - pr) if i == n - 1 else min(w - pr, x + seg_w * 0.5)
        band_col = "#4338ca" if is_dark else "#0284c7"
        tip = _esc(f"f{i} up={r.get('up_s','?')}s dark={r.get('dark_backoff')} ipm={r.get('ipa_dark_idle')}")
        parts.append(
            f'<rect x="{x0:.1f}" y="52" width="{max(4.0, x1 - x0):.1f}" height="20" rx="3" fill="{band_col}" opacity="0.72">'
            f'<title>{tip}</title></rect>'
        )
        parts.append(
            f'<text x="{(x0 + x1) * 0.5:.1f}" y="66" text-anchor="middle" fill="#f8fafc" font-family="monospace" font-size="9">'
            f'{"DARK" if is_dark else "WAKE"}</text>'
        )

    # Proxy & CE0 lane + DSDS SUB 1 lane + SSR lane + Leak/EFS lane
    ssr_pts: list[str] = []
    node_parts: list[str] = []
    prev_ce0 = rows[0].get("ce0_brackets") or 0
    prev_ssr = rows[0].get("ssr_total_restarts") or 0
    prev_hr = rows[0].get("ssr_healthy_resets") or 0

    for i, r in enumerate(rows):
        x = px(i)
        up_lbl = f"+{r['up_s']}s" if r.get("up_s") is not None else f"f{i}"
        if n <= 12 or i in (0, n // 2, n - 1):
            node_parts.append(
                f'<text x="{x:.1f}" y="{h - 12}" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="10">{_esc(up_lbl)}</text>'
            )

        # Lane 2: Proxy & CE0
        p_held = r.get("proxy_held")
        ce0 = r.get("ce0_brackets") or 0
        p_col = "#22c55e" if p_held == 0 else "#ef4444"
        p_tip = _esc(f"f{i}: proxy_held={hex(p_held) if isinstance(p_held, int) else p_held}, ce0_brackets={ce0}")
        if ce0 > prev_ce0:
            node_parts.append(
                f'<polygon points="{x:.1f},97 {x + 8:.1f},106 {x:.1f},115 {x - 8:.1f},106" fill="#fbbf24" stroke="#0f172a" stroke-width="1">'
                f'<title>{p_tip} (CE0 bracket +{ce0 - prev_ce0})</title></polygon>'
            )
        else:
            node_parts.append(f'<circle cx="{x:.1f}" cy="106" r="5" fill="{p_col}"><title>{p_tip}</title></circle>')
        prev_ce0 = ce0

        # Lane 3: DSDS SUB 1
        s_ph = r.get("sub1_phase") or "?"
        s_sk = r.get("sub1_skipped")
        s_en = r.get("sub1_en_after")
        if s_ph == "done" and s_en == 0:
            s_col = "#22c55e"
        elif s_ph == "done" and s_sk == 1:
            s_col = "#38bdf8"
        else:
            s_col = "#ef4444"
        s_tip = _esc(f"f{i}: sub1={s_ph} en_after={s_en} skipped={s_sk}")
        node_parts.append(f'<circle cx="{x:.1f}" cy="150" r="5" fill="{s_col}"><title>{s_tip}</title></circle>')

        # Lane 4: SSR recovery curve
        ssr_tot = r.get("ssr_total_restarts") or 0
        ssr_hr = r.get("ssr_healthy_resets") or 0
        y_ssr = 204.0 - min(18.0, float(ssr_tot) * 6.0)
        ssr_pts.append(f"{x:.1f},{y_ssr:.1f}")
        ssr_col = "#ef4444" if ssr_tot > prev_ssr else ("#22c55e" if ssr_hr > prev_hr else "#94a3b8")
        ssr_tip = _esc(f"f{i}: ssr_c={r.get('ssr_crashes', 0)} tot={ssr_tot}/{SSR_TOTAL_CAP} hr={ssr_hr}")
        node_parts.append(f'<circle cx="{x:.1f}" cy="{y_ssr:.1f}" r="4.8" fill="{ssr_col}"><title>{ssr_tip}</title></circle>')
        prev_ssr = ssr_tot
        prev_hr = ssr_hr

        # Lane 5: Zero-Leak & EFS
        leak = r.get("leak")
        efs_rc = r.get("efs_rc")
        l_ok = (leak in (None, 0)) and (efs_rc in (None, 0))
        l_col = "#22c55e" if l_ok else "#ef4444"
        reaps = (r.get("gl_reaps_reconn") or 0) + (r.get("rmtfs_reaps") or 0) + (r.get("tftp_stall_resets") or 0)
        l_tip = _esc(f"f{i}: leak={leak} efs_rc={efs_rc} self_heal_reaps={reaps}")
        node_parts.append(f'<circle cx="{x:.1f}" cy="238" r="5" fill="{l_col}"><title>{l_tip}</title></circle>')
        if reaps > 0 and l_ok:
            node_parts.append(f'<circle cx="{x:.1f}" cy="238" r="8.5" fill="none" stroke="#38bdf8" stroke-width="1.2"/>')

    if len(ssr_pts) >= 2:
        parts.append(f'<polyline fill="none" stroke="#fbbf24" stroke-width="1.8" points="{" ".join(ssr_pts)}"/>')
    parts.extend(node_parts)

    parts.append("</svg>")
    return "".join(parts)


def _render_serial_timeline_svg(timeline: list[dict[str, Any]]) -> str:
    """Render 5-lane dark inline SVG milestone timeline for COM6 serial replay audits."""
    w, h = 760, 265
    pl, pr, pb = 112, 24, 30
    cw = w - pl - pr
    if not timeline:
        return (
            f'<svg viewBox="0 0 {w} 110" width="100%" role="img" aria-label="No serial milestones">'
            f'<rect x="0" y="0" width="{w}" height="110" rx="10" fill="#0f172a"/>'
            '<text x="380" y="60" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="13">'
            'No MPSS COM6 serial milestones parsed</text></svg>'
        )

    lane_y = {"boot": 60, "proxy": 102, "ims": 144, "ssr": 186, "efs": 228}
    lane_labels = [
        ("Boot / PAS", 60),
        ("Proxy & CE0", 102),
        ("IMS SUB0/1", 144),
        ("SSR / Fatal", 186),
        ("EFS / TFTP", 228),
    ]
    n = len(timeline)

    def px(i: int) -> float:
        return pl + (cw * i) / max(1, n - 1) if n > 1 else pl + cw * 0.5

    parts: list[str] = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="COM6 MPSS Serial Replay Timeline">',
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="10" fill="#0f172a"/>',
        '<text x="18" y="22" fill="#e2e8f0" font-family="sans-serif" font-size="12" font-weight="600">'
        'COM6 Serial Replay Timeline: Boot, Proxy/CE0, IMS SUB0/SUB1, SSR Recovery &amp; EFS Audit</text>',
    ]
    for lbl, y in lane_labels:
        parts.append(f'<line x1="{pl}" y1="{y}" x2="{w - pr}" y2="{y}" stroke="#1e293b" stroke-width="1"/>')
        parts.append(
            f'<text x="{pl - 10}" y="{y + 4}" text-anchor="end" fill="#cbd5e1" font-family="monospace" font-size="11">{_esc(lbl)}</text>'
        )

    pts: list[str] = []
    for i, ev in enumerate(timeline):
        x = px(i)
        y = lane_y.get(str(ev.get("lane", "boot")), 60)
        pts.append(f"{x:.1f},{y}")
    if len(pts) >= 2:
        parts.append(f'<polyline fill="none" stroke="#334155" stroke-width="1.4" stroke-dasharray="3,3" points="{" ".join(pts)}"/>')

    for i, ev in enumerate(timeline):
        x = px(i)
        y = lane_y.get(str(ev.get("lane", "boot")), 60)
        ok = bool(ev.get("ok", True))
        kind = str(ev.get("kind", ""))
        col = "#ef4444" if not ok else ("#fbbf24" if kind in ("ce0_bracket", "ssr_handled", "ssreq_restart") else "#22c55e")
        tip = _esc(f"L{ev.get('line','?')}: {ev.get('label','')} — {ev.get('detail','')}")
        if kind in ("ce0_bracket", "ssr_handled"):
            parts.append(
                f'<polygon points="{x:.1f},{y - 7} {x + 7:.1f},{y} {x:.1f},{y + 7} {x - 7:.1f},{y}" fill="{col}" stroke="#0f172a" stroke-width="1">'
                f'<title>{tip}</title></polygon>'
            )
        else:
            parts.append(f'<circle cx="{x:.1f}" cy="{y}" r="5" fill="{col}" stroke="#0f172a" stroke-width="1"><title>{tip}</title></circle>')
        if n <= 18 or i in (0, n - 1) or not ok or kind in ("boot_ready", "ssr_handled", "ce0_bracket"):
            parts.append(
                f'<text x="{x:.1f}" y="{y - 9}" text-anchor="middle" fill="#cbd5e1" font-family="monospace" font-size="8.5">'
                f'{_esc(str(ev.get("label", ""))[:10])}</text>'
            )
        if i in (0, n // 2, n - 1):
            parts.append(
                f'<text x="{x:.1f}" y="{h - 10}" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="9.5">'
                f'L{_esc(ev.get("line", i))}</text>'
            )

    parts.append("</svg>")
    return "".join(parts)


def _render_snapshot_gauge_svg(verdict: dict[str, Any]) -> str:
    """Render compact 5-bar dark inline SVG health gauge for single-snapshot MPSS verdicts."""
    w, h = 760, 196
    summ = verdict.get("summary") if isinstance(verdict.get("summary"), dict) else {}
    chk = summ.get("chk") if isinstance(summ.get("chk"), dict) else {}
    efs_rc = summ.get("efs_verify_rc")

    proxy_held = chk.get("proxy_held")
    if proxy_held is None and isinstance(summ.get("proxy"), dict):
        proxy_held = summ["proxy"].get("held_mask")
    proxy_ok = (proxy_held == 0)
    ce0 = chk.get("ce0_brackets", (summ.get("proxy") or {}).get("ce0_brackets", 0))

    sub1_ph = chk.get("sub1_phase") or (summ.get("sub1") or {}).get("phase_short") or "n/a"
    sub1_sk = chk.get("sub1_skipped", (summ.get("sub1") or {}).get("skipped", 0))
    sub1_en = chk.get("sub1_en_after", (summ.get("sub1") or {}).get("en_after", -1))
    sub1_ok = (sub1_ph == "done" and (sub1_en == 0 or sub1_sk == 1))

    ssr_tot = chk.get("ssr_total_restarts", (summ.get("ssr") or {}).get("total_restarts", 0))
    ssr_hr = chk.get("ssr_healthy_resets", (summ.get("ssr") or {}).get("healthy_resets", 0))
    ssr_ok = isinstance(ssr_tot, int) and ssr_tot <= SSR_TOTAL_CAP

    leak = chk.get("leak", 0)
    dark = chk.get("dark_backoff", 0)
    ipm = chk.get("ipa_dark_idle", 0)
    leak_ok = (leak == 0)

    efs_ok = (efs_rc == 0) if efs_rc is not None else (verdict.get("verdict") == "PASS")

    bars = [
        ("Proxy & CE0", 100 if proxy_ok else 25, "#22c55e" if proxy_ok else "#ef4444", f"held={hex(proxy_held) if isinstance(proxy_held, int) else '?'} ce0={ce0}"),
        ("DSDS SUB 1", 100 if sub1_ok else 30, "#22c55e" if sub1_ok else "#ef4444", f"st={sub1_ph} en={sub1_en} sk={sub1_sk}"),
        ("SSR Budget", max(8, 100 - int((min(SSR_TOTAL_CAP, ssr_tot or 0) * 100) / SSR_TOTAL_CAP)), "#38bdf8" if ssr_ok else "#ef4444", f"tot={ssr_tot}/{SSR_TOTAL_CAP} hr={ssr_hr}"),
        ("Dark & Leak", 100 if leak_ok else 20, "#818cf8" if (leak_ok and dark == 1) else ("#22c55e" if leak_ok else "#ef4444"), f"dark={dark}/ipm{ipm} leak={leak}"),
        ("EFS LUN 5", 100 if efs_ok else 15, "#22c55e" if efs_ok else "#ef4444", f"verify_rc={efs_rc if efs_rc is not None else 'n/a'} (0 writes)"),
    ]

    parts = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="MPSS Snapshot Health Gauges">',
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="10" fill="#0f172a"/>',
        '<text x="18" y="24" fill="#e2e8f0" font-family="sans-serif" font-size="12" font-weight="600">'
        'Single-Snapshot MPSS Health Gauges (Read-Only, Zero-PII, Zero LUN 5 Writes)</text>',
    ]
    for idx, (lbl, pct, col, val_txt) in enumerate(bars):
        y = 42 + idx * 29
        bw = int(round((max(0, min(100, pct)) * 410) / 100.0))
        parts.append(f'<text x="18" y="{y + 13}" fill="#cbd5e1" font-family="monospace" font-size="11">{_esc(lbl)}</text>')
        parts.append(f'<rect x="130" y="{y}" width="410" height="17" rx="4" fill="#1e293b"/>')
        parts.append(f'<rect x="130" y="{y}" width="{bw}" height="17" rx="4" fill="{col}"/>')
        parts.append(f'<text x="552" y="{y + 13}" fill="#e2e8f0" font-family="monospace" font-size="11">{_esc(val_txt)}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _render_compare_svg(verdict: dict[str, Any]) -> str:
    """Render compact dark inline SVG regression bar chart for cross-wave --compare verdicts."""
    metrics = verdict.get("metrics") if isinstance(verdict.get("metrics"), list) else []
    w = 760
    h = max(120, 48 + len(metrics) * 28)
    parts = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Cross-Wave MPSS Regression Comparison">',
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="10" fill="#0f172a"/>',
        f'<text x="18" y="24" fill="#e2e8f0" font-family="sans-serif" font-size="12" font-weight="600">'
        f'Cross-Wave MPSS Diff ({_esc(verdict.get("base_label", "base"))} vs {_esc(verdict.get("cur_label", "cur"))})</text>',
    ]
    if not metrics:
        parts.append(
            '<text x="380" y="72" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="12">'
            'No comparable numeric metrics</text>'
        )
    for idx, m in enumerate(metrics):
        y = 42 + idx * 28
        ok = bool(m.get("ok", True))
        col = "#22c55e" if ok else "#ef4444"
        d_txt = "" if m.get("delta") is None else f" (delta={m['delta']:+d})"
        val_txt = f"{m.get('base')} -> {m.get('cur')}{d_txt}"
        parts.append(f'<text x="18" y="{y + 13}" fill="#cbd5e1" font-family="monospace" font-size="11">{_esc(str(m.get("name", "?"))[:22])}</text>')
        parts.append(f'<rect x="200" y="{y}" width="260" height="16" rx="4" fill="#1e293b"/>')
        parts.append(f'<rect x="200" y="{y}" width="{260 if ok else 90}" height="16" rx="4" fill="{col}"/>')
        parts.append(f'<text x="472" y="{y + 13}" fill="#e2e8f0" font-family="monospace" font-size="11">{_esc(val_txt)}</text>')
    parts.append("</svg>")
    return "".join(parts)


# ==========================================================================
# Wave 15-17: Multi-Wave MPSS Evolution Trend Ledger (--trend, --trend-dir, --verify-signed-inputs & trend-all)
# ==========================================================================

def _natural_wave_sort_key(name: str) -> list[Any]:
    """Natural sort key for chronological wave discovery (e.g. w6 < w7 < w8 < w10)."""
    parts = re.split(r"(\d+)", name.lower())
    return [int(p) if p.isdigit() else p for p in parts]


def _canonical_trend_wave_key(name: str) -> str:
    """Normalize flat JSON stem or signed bundle dir name into a deduplication key (e.g. 02_v58w7_bundle -> 02_v58w7)."""
    k = name.strip().lower()
    if k.endswith(".json"):
        k = k[:-5]
    for suf in ("_signed_bundle", "-signed-bundle", "_bundle", "-bundle", "_signed", "-signed", "_verdict", "-verdict", "_mpss", "-mpss"):
        if k.endswith(suf) and len(k) > len(suf):
            k = k[: -len(suf)]
            break
    return k


def discover_trend_snapshots(
    trend_dir: Path,
    verify_signed_inputs: bool = False,
) -> list[tuple[str, dict[str, Any]]]:
    """Read-only chronological discovery of MPSS verdicts (flat JSON + signed bundle subdirs) with signed-first deduplication.

    When `verify_signed_inputs=True`, EVERY signed bundle subdir is verified with `verify_mpss_bundle()` BEFORE ingestion;
    any tampered signed bundle raises `ValueError` immediately (fail-closed rc=2, never falling back to a sibling flat JSON).
    """
    if not trend_dir.is_dir() or trend_dir.is_symlink():
        raise FileNotFoundError(f"Trend directory not found or symlink refused: {trend_dir}")

    # key -> (sort_name, label, is_signed, doc)
    chosen: dict[str, tuple[str, str, bool, dict[str, Any]]] = {}

    # Phase 1: Signed bundle subdirectories (authoritative — always take precedence over sibling flat JSON)
    for child in sorted(trend_dir.iterdir(), key=lambda p: _natural_wave_sort_key(p.name)):
        if not child.is_dir() or child.is_symlink():
            continue
        man_p = child / "bundle_manifest.json"
        sums_p = child / "SHA256SUMS.txt"
        if not (man_p.is_file() and sums_p.is_file()):
            continue
        if verify_signed_inputs:
            bv = verify_mpss_bundle(child, require_pass=False)
            if bv.get("verdict") != "PASS":
                bad_names = [c["name"] for c in bv.get("checks", []) if not c.get("ok")]
                raise ValueError(f"Tampered signed bundle refused in --trend-dir ({child.name}): {', '.join(bad_names[:4]) or 'integrity_failed'}")
        try:
            man = json.loads(man_p.read_text(encoding="utf-8"))
        except Exception as exc:
            if verify_signed_inputs:
                raise ValueError(f"Corrupt bundle_manifest.json in {child.name}: {exc}") from exc
            continue
        prim_name = str(man.get("primary_artifact") or "")
        cand_names = ([prim_name] if prim_name else []) + ["mpss_verdict.json", "mpss_series.json", "mpss_serial.json"]
        doc: dict[str, Any] | None = None
        for cname in cand_names:
            cp = child / cname
            if cp.is_file() and not cp.is_symlink():
                try:
                    loaded = json.loads(cp.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if isinstance(loaded, dict) and str(loaded.get("schema") or "") in (VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA):
                    doc = loaded
                    break
        if doc is None:
            continue
        wkey = _canonical_trend_wave_key(child.name)
        lbl = str(doc.get("wave_label") or wkey)
        chosen[wkey] = (wkey, lbl, True, doc)

    # Phase 2: Flat *.json verdict files (skipped when same canonical wave key already provided by signed bundle)
    for fp in sorted(trend_dir.glob("*.json"), key=lambda p: _natural_wave_sort_key(p.name)):
        if not fp.is_file() or fp.is_symlink() or fp.name == "bundle_manifest.json":
            continue
        try:
            doc = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        sch = str(doc.get("schema") or "")
        if sch not in (VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA):
            continue
        wkey = _canonical_trend_wave_key(fp.stem)
        if wkey in chosen and chosen[wkey][2]:
            continue  # Signed bundle takes strict precedence for the same wave
        lbl = str(doc.get("wave_label") or fp.stem)
        chosen[wkey] = (wkey, lbl, False, doc)

    ordered = sorted(chosen.values(), key=lambda item: _natural_wave_sort_key(item[0]))
    entries = [(item[1], item[3]) for item in ordered]
    if len(entries) < 2:
        raise ValueError(f"Need >=2 MPSS verdict JSON/bundle entries in {trend_dir} (found {len(entries)})")
    return entries


def build_mpss_trend_ledger(entries: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    """Aggregate chronological MPSS snapshots into a strict read-only `nx789j.mpss.trend.v1` ledger (W32 Fleet compatible)."""
    checks: list[dict[str, Any]] = []
    regressions: list[str] = []
    improvements: list[str] = []
    warnings: list[str] = []
    alerts: list[dict[str, str]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            regressions.append(f"{name}: {detail}")

    def add_alert(severity: str, code: str, wave_lbl: str, detail: str) -> None:
        alerts.append({"severity": severity, "code": code, "wave": wave_lbl, "detail": detail})

    add("trend_min_waves", len(entries) >= 2, f"waves={len(entries)} (need >=2)")
    waves: list[dict[str, Any]] = []
    safety_breaches: list[str] = []
    late_regressions: list[str] = []
    fsg_unlocks: list[str] = []
    rmtfs_regressions: list[str] = []
    ssr_relapses: list[str] = []
    saw_pass = False
    saw_zero_ssr_pass = False
    saw_rmtfs_read = False
    prev_fsg_ro: int | None = None

    for idx, (label, doc) in enumerate(entries):
        lbl = str(label)
        if not isinstance(doc, dict):
            safety_breaches.append(f"{lbl}:non_dict")
            add_alert("P0_CRITICAL", "SAFETY_BREACH", lbl, "non-dict wave payload")
            continue
        ro = doc.get("readonly") is True
        pii_ok = doc.get("zero_pii_ok", True) is not False
        lun5_clean = doc.get("lun5_touched", False) is not True
        summ = doc.get("summary") if isinstance(doc.get("summary"), dict) else {}
        chk = summ.get("chk") if isinstance(summ.get("chk"), dict) else {}
        grd = summ.get("guard") if isinstance(summ.get("guard"), dict) else {}
        rmt = summ.get("rmtfs") if isinstance(summ.get("rmtfs"), dict) else {}
        efs_rc = summ.get("efs_verify_rc")
        if not ro or not pii_ok or not lun5_clean or (efs_rc not in (None, 0)):
            b_msg = f"{lbl}:ro={ro},pii={pii_ok},lun5_clean={lun5_clean},efs_rc={efs_rc}"
            safety_breaches.append(b_msg)
            add_alert("P0_CRITICAL", "SAFETY_BREACH", lbl, b_msg)

        verdict = str(doc.get("verdict") or "FAIL").upper()
        c_pass = int(doc.get("checks_passed", 0) or 0)
        c_fail = int(doc.get("checks_failed", 0) or 0)
        ssr_tot = chk.get("ssr_total_restarts") if chk else (summ.get("ssr", {}).get("total_restarts") if isinstance(summ.get("ssr"), dict) else None)
        leak = chk.get("leak") if chk else None
        fsg_ro = grd.get("efs_fsg_ro") if grd else None
        rb_err = grd.get("efs_rb_err") if grd else None
        rmt_rd = rmt.get("rd_bytes") if rmt else None
        rmt_err = rmt.get("errs") if rmt else None

        if saw_pass and verdict != "PASS":
            r_msg = f"{lbl}:PASS->{verdict}"
            late_regressions.append(r_msg)
            add_alert("P1_HIGH", "VERDICT_REGRESSION", lbl, r_msg)
        if saw_pass and isinstance(rmt_err, int) and rmt_err > 0:
            rm_msg = f"{lbl}:rmtfs_errs={rmt_err}"
            rmtfs_regressions.append(rm_msg)
            add_alert("P1_HIGH", "RMTFS_ERR_REGRESSION", lbl, rm_msg)
        if saw_pass and saw_rmtfs_read and isinstance(rmt_rd, int) and rmt_rd == 0:
            rd_msg = f"{lbl}:rmtfs_rd_bytes_dropped_to_0"
            rmtfs_regressions.append(rd_msg)
            add_alert("P1_HIGH", "RMTFS_THROUGHPUT_DROP", lbl, rd_msg)
        if saw_zero_ssr_pass and isinstance(ssr_tot, int) and ssr_tot >= 2:
            sr_msg = f"{lbl}:ssr_relapse(0->{ssr_tot})"
            ssr_relapses.append(sr_msg)
            add_alert("P1_HIGH", "SSR_RELAPSE", lbl, sr_msg)

        if verdict == "PASS":
            if idx > 0 and not saw_pass:
                improvements.append(f"WAVE_RECOVERED_AT_{lbl}")
            saw_pass = True
            if ssr_tot == 0:
                saw_zero_ssr_pass = True
            if isinstance(rmt_rd, int) and rmt_rd > 0:
                if idx > 0 and not saw_rmtfs_read:
                    improvements.append(f"RMTFS_READ_ACTIVE_AT_{lbl}({rmt_rd}B)")
                saw_rmtfs_read = True
        if prev_fsg_ro == 1 and fsg_ro == 0:
            u_msg = f"{lbl}:efs_fsg_ro(1->0)"
            fsg_unlocks.append(u_msg)
            add_alert("P0_CRITICAL", "FSG_RO_UNLOCK", lbl, u_msg)
        if fsg_ro is not None:
            prev_fsg_ro = fsg_ro
        if isinstance(rb_err, int) and rb_err > 0 and saw_pass:
            rb_msg = f"{lbl}:efs_rb_err={rb_err}"
            late_regressions.append(rb_msg)
            add_alert("P1_HIGH", "EFS_RB_ERR_REGRESSION", lbl, rb_msg)
        if isinstance(leak, int) and leak > 0 and saw_pass:
            lk_msg = f"{lbl}:leak={leak}"
            late_regressions.append(lk_msg)
            add_alert("P1_HIGH", "LEAK_REGRESSION", lbl, lk_msg)

        waves.append({
            "index": idx,
            "label": lbl,
            "wave": lbl,
            "schema": str(doc.get("schema") or ""),
            "verdict": verdict,
            "checks_passed": c_pass,
            "checks_failed": c_fail,
            "efs_verify_rc": efs_rc,
            "ssr_total_restarts": ssr_tot,
            "rmtfs_rd_bytes": rmt_rd,
            "rmtfs_errs": rmt_err,
            "efs_fsg_ro": fsg_ro,
            "efs_rb_err": rb_err,
            "leak": leak,
        })

    add("trend_safety_invariants_clean", len(safety_breaches) == 0,
        "0 LUN5/PII/RO breaches across all waves" if not safety_breaches else "; ".join(safety_breaches[:4]))
    add("trend_no_late_regression", len(late_regressions) == 0,
        "0 regressions after recovery" if not late_regressions else "; ".join(late_regressions[:4]))
    add("trend_fsg_ro_sticky", len(fsg_unlocks) == 0,
        "efs_fsg_ro never unlocked" if not fsg_unlocks else "; ".join(fsg_unlocks[:4]))
    add("trend_rmtfs_throughput_healthy", len(rmtfs_regressions) == 0,
        "0 RMTFS throughput/error regressions" if not rmtfs_regressions else "; ".join(rmtfs_regressions[:4]))
    add("trend_no_ssr_relapse", len(ssr_relapses) == 0,
        "0 multi-SSR relapses after 0-SSR baseline" if not ssr_relapses else "; ".join(ssr_relapses[:4]))
    latest_pass = bool(waves) and waves[-1]["verdict"] == "PASS" and waves[-1]["checks_failed"] == 0
    add("trend_latest_wave_pass", latest_pass,
        f"latest={waves[-1]['label'] if waves else 'none'}:{waves[-1]['verdict'] if waves else 'NONE'}")

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    overall_pass = (failed == 0 and passed > 0)
    trend_status = "REGRESSED" if not overall_pass else ("IMPROVED" if improvements else "STEADY")
    return {
        "schema": TREND_SCHEMA,
        "verdict": "PASS" if overall_pass else "FAIL",
        "trend_status": trend_status,
        "overall_pass": overall_pass,
        "readonly": True,
        "zero_pii_ok": len([b for b in safety_breaches if "pii=False" in b]) == 0,
        "lun5_touched": len([b for b in safety_breaches if "lun5_clean=False" in b]) > 0,
        "mode": "multi-wave-trend",
        "wave_count": len(waves),
        "total_waves": len(waves),
        "latest_wave": waves[-1]["label"] if waves else None,
        "latest_checks_passed": waves[-1]["checks_passed"] if waves else 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "assertions_total": len(checks),
        "checks": checks,
        "waves": waves,
        "alerts": alerts,
        "regressions": regressions,
        "failures": list(regressions),
        "improvements": improvements,
        "warnings": warnings,
        "blocking_reasons": list(regressions),
    }


def render_trend_csv(ledger: dict[str, Any]) -> str:
    """Render RFC-4180 pure-LF CSV ledger from a `nx789j.mpss.trend.v1` object."""
    cols = (
        "index", "label", "verdict", "checks_passed", "checks_failed",
        "efs_verify_rc", "ssr_total_restarts", "rmtfs_rd_bytes",
        "rmtfs_errs", "efs_fsg_ro", "efs_rb_err", "leak",
    )

    def csv_cell(v: Any) -> str:
        s = "" if v is None else str(v)
        if any(ch in s for ch in (",", '"', "\n", "\r")):
            s = '"' + s.replace('"', '""') + '"'
        return s.replace("\r", "")

    lines = [",".join(cols)]
    for w in ledger.get("waves", []):
        if isinstance(w, dict):
            lines.append(",".join(csv_cell(w.get(c)) for c in cols))
    return "\n".join(lines) + "\n"


def _render_trend_svg(ledger: dict[str, Any]) -> str:
    """Render compact zero-CDN dark dual-series inline SVG wave-evolution chart for `nx789j.mpss.trend.v1`."""
    waves = ledger.get("waves") if isinstance(ledger.get("waves"), list) else []
    t_st = str(ledger.get("trend_status") or ("PASS" if ledger.get("verdict") == "PASS" else "REGRESSED"))
    w, h = 760, 210
    parts = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Multi-Wave MPSS Evolution Trend">',
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="10" fill="#0f172a"/>',
        f'<text x="18" y="24" fill="#e2e8f0" font-family="sans-serif" font-size="12" font-weight="600">'
        f'Multi-Wave MPSS Evolution Trend [{_esc(t_st)}] (Read-Only, Zero-PII, Zero LUN 5 Writes)</text>',
        '<text x="545" y="24" fill="#38bdf8" font-family="monospace" font-size="10">- Checks</text>',
        '<text x="615" y="24" fill="#a78bfa" font-family="monospace" font-size="10">-- RMTFS MiB</text>',
    ]
    n = len(waves)
    if n == 0:
        parts.append('<text x="380" y="108" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="12">No waves</text></svg>')
        return "".join(parts)
    max_cp = max(1, max(int(item.get("checks_passed") or 0) for item in waves))
    max_rd = max(1, max(int(item.get("rmtfs_rd_bytes") or 0) for item in waves))
    pts: list[str] = []
    rd_pts: list[str] = []
    for i, item in enumerate(waves):
        cx = 76 + (608 * i) / max(1, n - 1) if n > 1 else 380
        cp = int(item.get("checks_passed") or 0)
        cy = 148 - (90 * cp) / max_cp
        pts.append(f"{cx:.1f},{cy:.1f}")
        rd_val = item.get("rmtfs_rd_bytes")
        if isinstance(rd_val, int):
            ry = 148 - (82 * rd_val) / max_rd
            rd_pts.append(f"{cx:.1f},{ry:.1f}")
            parts.append(f'<rect x="{cx - 3.5:.1f}" y="{ry - 3.5:.1f}" width="7" height="7" fill="#a78bfa"/>')
        col = "#22c55e" if item.get("verdict") == "PASS" else "#ef4444"
        parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="6" fill="{col}"/>')
        parts.append(f'<text x="{cx:.1f}" y="{cy - 10:.1f}" text-anchor="middle" fill="#e2e8f0" font-family="monospace" font-size="10">{cp}</text>')
        rd_tag = f"{rd_val / 1048576.0:.1f}M" if isinstance(rd_val, int) and rd_val >= 1048576 else (f"{rd_val // 1024}K" if isinstance(rd_val, int) and rd_val > 0 else ("0B" if isinstance(rd_val, int) else "-"))
        parts.append(f'<text x="{cx:.1f}" y="172" text-anchor="middle" fill="#cbd5e1" font-family="monospace" font-size="10">{_esc(str(item.get("label", f"w{i}"))[:18])}</text>')
        parts.append(f'<text x="{cx:.1f}" y="190" text-anchor="middle" fill="#a78bfa" font-family="monospace" font-size="9">rmt:{_esc(rd_tag)}</text>')
    if len(rd_pts) >= 2:
        parts.insert(5, f'<polyline fill="none" stroke="#a78bfa" stroke-width="1.8" stroke-dasharray="5,3" points="{" ".join(rd_pts)}"/>')
    if len(pts) >= 2:
        parts.insert(5, f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.2" points="{" ".join(pts)}"/>')
    parts.append("</svg>")
    return "".join(parts)


def run_offline_trend_suite() -> dict[str, Any]:
    """Deterministic 5-wave MPSS evolution trend suite (v58-w6 fault -> w7 -> w8 -> w9 live -> w9 dark + signed-dedup --trend-dir + 6 tamper guards)."""
    m1_w7, m2_w7, efs_w7 = _make_fixture("v58-wave7-live")
    v_w7_live = verify_mpss_snapshot(m1_w7, m2_w7, efs_w7, expect_profile="v58-wave7-live")
    m1_w8, m2_w8, efs_w8 = _make_fixture("v58-wave8-live")
    v_w8_live = verify_mpss_snapshot(m1_w8, m2_w8, efs_w8, expect_profile="v58-wave8-live")
    m1_w9, m2_w9, efs_w9 = _make_fixture("v58-wave9-live")
    v_w9_live = verify_mpss_snapshot(m1_w9, m2_w9, efs_w9, expect_profile="v58-wave9-live")
    m1_w6 = (
        m1_w7.replace("state=running", "state=ssr_exhausted")
        .replace("ssr(c=0,r=0/3,tot=0,hr=0)", "ssr(c=4,r=3/3,tot=4,hr=0)")
        .replace("rmtfs(o=2,a=1,r=3/4194304B,w=0/0B,e=0)", "rmtfs(o=8,a=4,r=0/0B,w=0/0B,e=4)")
        .replace("crash=clean", "crash=fs_rmts_pm.c:1014:[5, 6] rmts_read_iovec failed")
    )
    m2_w6 = m2_w7.replace("ssr=0/0/hr0", "ssr=4/4/hr0").replace("chk(ok=1", "chk(ok=0")
    v_w6_fail = verify_mpss_snapshot(m1_w6, m2_w6, 0, expect_profile="any")
    v_w9_dark = verify_mpss_snapshot(*_make_fixture("dark-soak"), expect_profile="dark-soak")

    good_ledger = build_mpss_trend_ledger([
        ("v58-wave6-fault", v_w6_fail),
        ("v58-wave7-live", v_w7_live),
        ("v58-wave8-live", v_w8_live),
        ("v58-wave9-live", v_w9_live),
        ("v58-wave9-dark", v_w9_dark),
    ])
    csv_txt = render_trend_csv(good_ledger)
    html_txt = render_report_html(good_ledger)
    md_txt = render_report_markdown(good_ledger)
    exports_ok = (
        good_ledger["verdict"] == "PASS"
        and good_ledger["trend_status"] == "IMPROVED"
        and good_ledger["wave_count"] == 5
        and "\r" not in csv_txt and "v58-wave7-live" in csv_txt and "v58-wave8-live" in csv_txt and "v58-wave9-live" in csv_txt
        and "<svg " in html_txt and "\r" not in html_txt and "http://" not in html_txt.lower() and "<script" not in html_txt.lower()
        and "\r" not in md_txt and "Multi-Wave MPSS Evolution" in md_txt
    )

    # Verify --trend-dir natural-order auto-discovery + dual-source signed-bundle deduplication + --verify-signed-inputs tamper rejection
    tamper_signed_caught = False
    with tempfile.TemporaryDirectory(prefix="mpss_w17_tdir_") as t_td:
        tdir = Path(t_td)
        (tdir / "01_v58_wave6_fault.json").write_text(json.dumps(v_w6_fail), encoding="utf-8", newline="\n")
        (tdir / "02_v58_wave7_live.json").write_text(json.dumps(v_w7_live), encoding="utf-8", newline="\n")
        # Dual-source for wave 7 & wave 9: signed bundle subdir MUST win and deduplicate against flat JSON
        export_mpss_bundle(v_w7_live, tdir / "02_v58_wave7_live_bundle")
        (tdir / "03_v58_wave8_live.json").write_text(json.dumps(v_w8_live), encoding="utf-8", newline="\n")
        (tdir / "04_v58_wave9_live.json").write_text(json.dumps(v_w9_live), encoding="utf-8", newline="\n")
        w9_bnd = tdir / "04_v58_wave9_live_bundle"
        export_mpss_bundle(v_w9_live, w9_bnd)
        (tdir / "10_v58_wave9_dark.json").write_text(json.dumps(v_w9_dark), encoding="utf-8", newline="\n")
        (tdir / "ignore_unrelated.json").write_text('{"hello":1}\n', encoding="utf-8", newline="\n")
        disc = discover_trend_snapshots(tdir, verify_signed_inputs=True)
        disc_ledger = build_mpss_trend_ledger(disc)
        trend_dir_ok = (
            len(disc) == 5
            and [lbl for lbl, _ in disc] == [
                "01_v58_wave6_fault", "02_v58_wave7_live", "03_v58_wave8_live", "04_v58_wave9_live", "10_v58_wave9_dark"
            ]
            and disc_ledger["verdict"] == "PASS"
            and disc_ledger["trend_status"] == "IMPROVED"
        )
        # Tamper 1 byte inside signed wave 9 bundle -> --verify-signed-inputs MUST raise (never fall back to flat JSON!)
        vp = w9_bnd / "mpss_verdict.json"
        vp.write_bytes(vp.read_bytes() + b" ")
        try:
            discover_trend_snapshots(tdir, verify_signed_inputs=True)
            tamper_signed_caught = False
        except ValueError:
            tamper_signed_caught = True

    total_passed = good_ledger["checks_passed"] + (1 if exports_ok else 0) + (1 if trend_dir_ok else 0)
    total_failed = good_ledger["checks_failed"] + (0 if exports_ok else 1) + (0 if trend_dir_ok else 1)
    all_ok = (good_ledger["verdict"] == "PASS" and exports_ok and trend_dir_ok)

    # 6 negative trend guards (severity-classified: P0_CRITICAL, P1_HIGH & signed-bundle tamper refusal)
    v_efs_breach = verify_mpss_snapshot(m1_w9.replace("vrc=0", "vrc=-5"), m2_w9, -5, expect_profile="any")
    v_fsg_unlock = verify_mpss_snapshot(m1_w9.replace("efs_fsg_ro=1", "efs_fsg_ro=0"), m2_w9.replace("efs_fsg_ro=1", "efs_fsg_ro=0"), 0, expect_profile="any")
    v_rmtfs_drop = verify_mpss_snapshot(
        m1_w9.replace("rmtfs(o=2,a=1,r=3/4194304B,w=1/4194304B,e=0)", "rmtfs(o=2,a=1,r=0/0B,w=0/0B,e=2)"),
        m2_w9, 0, expect_profile="any",
    )
    v_ssr_relapse = verify_mpss_snapshot(*_make_fixture("ssr-recovered"), expect_profile="ssr-recovered")
    neg_cases = [
        ("tamper_trend_late_regression", [("w9-live", v_w9_live), ("w10-reg", v_w6_fail)], "VERDICT_REGRESSION"),
        ("tamper_trend_safety_breach", [("w9-live", v_w9_live), ("w10-efs-bad", v_efs_breach)], "SAFETY_BREACH"),
        ("tamper_trend_fsg_ro_unlock", [("w9-live", v_w9_live), ("w10-fsg-unlock", v_fsg_unlock)], "FSG_RO_UNLOCK"),
        ("tamper_trend_rmtfs_throughput_drop", [("w9-live", v_w9_live), ("w10-rmt-drop", v_rmtfs_drop)], "RMTFS_THROUGHPUT_DROP"),
        ("tamper_trend_ssr_relapse", [("w9-live", v_w9_live), ("w10-ssr-relapse", v_ssr_relapse)], "SSR_RELAPSE"),
    ]
    neg_results: dict[str, str] = {}
    for name, entries, want_code in neg_cases:
        tr = build_mpss_trend_ledger(entries)
        alert_codes = {a["code"] for a in tr.get("alerts", [])}
        caught = (tr["verdict"] == "FAIL" and tr["trend_status"] == "REGRESSED" and want_code in alert_codes)
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
    neg_results["tamper_trend_dir_signed_bundle_tampered"] = "CAUGHT" if tamper_signed_caught else "MISSED"
    if tamper_signed_caught:
        total_passed += 1
    else:
        total_failed += 1
        all_ok = False

    fixtures_total = 2 + len(neg_results)
    fixtures_passed = (1 if (good_ledger["verdict"] == "PASS" and exports_ok) else 0) + (1 if trend_dir_ok else 0) + sum(1 for v in neg_results.values() if v == "CAUGHT")

    return {
        "schema": TREND_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "trend_status": good_ledger["trend_status"] if all_ok else "REGRESSED",
        "overall_pass": all_ok,
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-trend-all",
        "wave_count": good_ledger["wave_count"],
        "total_waves": good_ledger["total_waves"],
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "assertions_total": total_passed + total_failed,
        "fixtures_passed": fixtures_passed,
        "fixtures_total": fixtures_total,
        "waves": good_ledger["waves"],
        "alerts": good_ledger["alerts"],
        "improvements": good_ledger["improvements"],
        "regressions": [] if all_ok else ["offline_trend_suite_failed"],
        "failures": [] if all_ok else ["offline_trend_suite_failed"],
        "warnings": [],
        "negative_guards": neg_results,
        "blocking_reasons": [] if all_ok else ["offline_trend_suite_failed"],
    }


def render_report_html(
    verdict: dict[str, Any],
    series_rows: list[dict[str, Any]] | None = None,
    serial_timeline: list[dict[str, Any]] | None = None,
) -> str:
    """Render standalone zero-CDN XSS-safe dark HTML morning MPSS diagnostic dashboard (pure LF)."""
    v_str = str(verdict.get("verdict", "FAIL"))
    badge_bg = "#16a34a" if v_str == "PASS" else "#dc2626"
    schema = str(verdict.get("schema", VERIFY_SCHEMA))
    mode = verdict.get("mode") or verdict.get("profile") or "single"
    passed = verdict.get("checks_passed", 0)
    failed = verdict.get("checks_failed", 0)

    rows = _extract_series_rows(verdict, series_rows)
    tl = serial_timeline if serial_timeline is not None else (
        verdict.get("timeline") if isinstance(verdict.get("timeline"), list) else []
    )

    svg_blocks: list[str] = []
    if schema == TREND_SCHEMA and isinstance(verdict.get("waves"), list):
        svg_blocks.append(f'<div class="chart">{_render_trend_svg(verdict)}</div>')
    if schema in (DIFF_SCHEMA, COMPARE_SCHEMA) and isinstance(verdict.get("metrics"), list):
        svg_blocks.append(f'<div class="chart">{_render_compare_svg(verdict)}</div>')
    if rows:
        svg_blocks.append(f'<div class="chart">{_render_series_timeline_svg(rows)}</div>')
    if tl:
        svg_blocks.append(f'<div class="chart">{_render_serial_timeline_svg(tl)}</div>')
    if not svg_blocks:
        svg_blocks.append(f'<div class="chart">{_render_snapshot_gauge_svg(verdict)}</div>')

    cards: list[tuple[str, str]] = [
        ("Verdict", v_str),
        ("Mode / Profile", str(mode)),
        ("Read-Only & LUN 5", "ENFORCED (0 writes)" if verdict.get("readonly") else "UNKNOWN"),
        ("Checks", f"{passed} PASS / {failed} FAIL"),
    ]
    summ = verdict.get("summary")
    deltas = verdict.get("deltas")
    if isinstance(deltas, dict):
        cards.extend([
            ("Samples", str(verdict.get("sample_count", len(rows)))),
            ("Uptime Delta", f"+{deltas.get('up_s')}s" if deltas.get("up_s") is not None else "n/a"),
            ("SSR Delta", f"c=+{deltas.get('ssr_crashes', 0)} tot=+{deltas.get('ssr_total_restarts', 0)}"),
            ("CE0 Brackets Delta", f"+{deltas.get('ce0_brackets', 0)}"),
        ])
    elif schema == SERIAL_SCHEMA and isinstance(summ, dict):
        cards.extend([
            ("MPSS Boots Ready", f"{summ.get('ready_boots', 0)} (last {summ.get('last_ready_ms', '?')} ms)"),
            ("SSR / Fatals", f"ssr={summ.get('ssr_events', 0)} / fatal={summ.get('fatals', 0)}"),
            ("CE0 / GLINK Zero", f"ce0={summ.get('ce0_shutdown_brackets', 0)} / gl0={summ.get('glink_desc_zeroed', 0)}"),
            ("EFS / Proxy Rem", f"bad={summ.get('efs_bad_rc', 0)} / rem={hex(summ['final_proxy_rem']) if isinstance(summ.get('final_proxy_rem'), int) else 'n/a'}"),
        ])
    elif isinstance(summ, dict):
        chk = summ.get("chk") if isinstance(summ.get("chk"), dict) else {}
        cards.extend([
            ("State / Uptime", f"{summ.get('state', '?')} / {summ.get('up_s', '?')}s"),
            ("Proxy / CE0", f"held=0x{chk.get('proxy_held', 0):x} ce0={chk.get('ce0_brackets', 0)}"),
            ("DSDS SUB 1", f"{chk.get('sub1_phase', '?')} ({chk.get('sub1_en_before', '?')}->{chk.get('sub1_en_after', '?')}, sk={chk.get('sub1_skipped', '?')})"),
            ("Dark / Leak / EFS", f"dark={chk.get('dark_backoff', '?')} leak={chk.get('leak', '?')} efs={summ.get('efs_verify_rc', '?')}"),
        ])

    card_html = "".join(
        f'<div class="card"><div class="lbl">{_esc(k)}</div><div class="val">{_esc(v)}</div></div>'
        for k, v in cards
    )

    err_html = ""
    if verdict.get("error"):
        err_html = f'<div class="err"><strong>Error:</strong> {_esc(verdict["error"])}</div>'

    tables_html: list[str] = []
    if isinstance(verdict.get("metrics"), list) and verdict["metrics"]:
        trows = "".join(
            f'<tr><td>{_esc(m.get("name"))}</td>'
            f'<td>{_esc(m.get("base"))}</td>'
            f'<td>{_esc(m.get("cur"))}</td>'
            f'<td>{_esc(m.get("delta") if m.get("delta") is not None else "-")}</td>'
            f'<td class="{"ok" if m.get("ok") else "bad"}">{"OK" if m.get("ok") else "REGRESSION"}</td></tr>'
            for m in verdict["metrics"]
        )
        tables_html.append(
            '<h2>Cross-Wave Metric Diff</h2>'
            '<table><thead><tr><th>Metric</th><th>Base</th><th>Current</th><th>Delta</th><th>Status</th></tr></thead>'
            f'<tbody>{trows}</tbody></table>'
        )
    if isinstance(verdict.get("waves"), list) and verdict["waves"]:
        trows = "".join(
            f'<tr><td>{_esc(wv.get("label", "?"))}</td>'
            f'<td class="{"ok" if wv.get("verdict") == "PASS" else "bad"}">{_esc(wv.get("verdict", "?"))}</td>'
            f'<td>{_esc(wv.get("checks_passed", 0))}/{_esc(wv.get("checks_failed", 0))}</td>'
            f'<td>{_esc(wv.get("ssr_total_restarts") if wv.get("ssr_total_restarts") is not None else "-")}</td>'
            f'<td>{_esc(wv.get("rmtfs_rd_bytes") if wv.get("rmtfs_rd_bytes") is not None else "-")}</td>'
            f'<td>{_esc(wv.get("rmtfs_errs") if wv.get("rmtfs_errs") is not None else "-")}</td>'
            f'<td>{_esc(wv.get("efs_fsg_ro") if wv.get("efs_fsg_ro") is not None else "-")}</td>'
            f'<td>{_esc(wv.get("leak") if wv.get("leak") is not None else "-")}</td></tr>'
            for wv in verdict["waves"]
        )
        tables_html.append(
            '<h2>Multi-Wave MPSS Evolution</h2>'
            '<table><thead><tr><th>Wave</th><th>Verdict</th><th>Checks</th><th>SSR</th><th>RMTFS Read (B)</th><th>RMTFS Errs</th><th>FSG RO</th><th>Leak</th></tr></thead>'
            f'<tbody>{trows}</tbody></table>'
        )
    if isinstance(verdict.get("alerts"), list) and verdict["alerts"]:
        arows = "".join(
            f'<tr><td class="bad">{_esc(a.get("severity", "?"))}</td>'
            f'<td>{_esc(a.get("code", "?"))}</td>'
            f'<td>{_esc(a.get("wave", "?"))}</td>'
            f'<td>{_esc(a.get("detail", ""))}</td></tr>'
            for a in verdict["alerts"]
        )
        tables_html.append(
            '<h2>Severity-Classified Trend Alerts</h2>'
            '<table><thead><tr><th>Severity</th><th>Code</th><th>Wave</th><th>Detail</th></tr></thead>'
            f'<tbody>{arows}</tbody></table>'
        )
    if isinstance(verdict.get("checks"), list) and verdict["checks"]:
        trows = "".join(
            f'<tr><td>{_esc(c.get("name"))}</td>'
            f'<td class="{"ok" if c.get("ok") else "bad"}">{"PASS" if c.get("ok") else "FAIL"}</td>'
            f'<td>{_esc(c.get("detail", ""))}</td></tr>'
            for c in verdict["checks"]
        )
        tables_html.append(
            '<h2>Verification Checks</h2>'
            '<table><thead><tr><th>Check</th><th>Result</th><th>Detail</th></tr></thead>'
            f'<tbody>{trows}</tbody></table>'
        )
    if rows:
        trows = "".join(
            f'<tr><td>f{_esc(r.get("index", i))}</td>'
            f'<td>{_esc(r.get("up_s", "-"))}s</td>'
            f'<td>{"DARK" if r.get("dark_backoff") == 1 else "WAKE"}</td>'
            f'<td>{_esc(hex(r["proxy_held"]) if isinstance(r.get("proxy_held"), int) else "-")}</td>'
            f'<td>{_esc(r.get("ce0_brackets", "-"))}</td>'
            f'<td>{_esc(r.get("sub1_phase", "-"))}/{_esc(r.get("sub1_en_after", "-"))}/sk{_esc(r.get("sub1_skipped", "-"))}</td>'
            f'<td>{_esc(r.get("ssr_total_restarts", "-"))}/hr{_esc(r.get("ssr_healthy_resets", "-"))}</td>'
            f'<td>{_esc(r.get("leak", "-"))}</td>'
            f'<td>{_esc(r.get("efs_rc", "-"))}</td></tr>'
            for i, r in enumerate(rows)
        )
        tables_html.append(
            '<h2>Time-Series Samples</h2>'
            '<table><thead><tr><th>Frame</th><th>Up</th><th>Mode</th><th>Proxy</th><th>CE0</th><th>SUB 1</th><th>SSR</th><th>Leak</th><th>EFS</th></tr></thead>'
            f'<tbody>{trows}</tbody></table>'
        )
    if tl:
        trows = "".join(
            f'<tr><td>L{_esc(ev.get("line", "-"))}</td>'
            f'<td>{_esc(ev.get("lane", "-"))}</td>'
            f'<td class="{"ok" if ev.get("ok") else "bad"}">{_esc(ev.get("label", "-"))}</td>'
            f'<td>{_esc(ev.get("detail", ""))}</td></tr>'
            for ev in tl
        )
        tables_html.append(
            '<h2>COM6 Serial Replay Milestones</h2>'
            '<table><thead><tr><th>Line</th><th>Lane</th><th>Event</th><th>Detail</th></tr></thead>'
            f'<tbody>{trows}</tbody></table>'
        )
    if isinstance(verdict.get("profiles"), dict):
        trows = "".join(
            f'<tr><td>{_esc(k)}</td>'
            f'<td class="{"ok" if v.get("verdict") == "PASS" else "bad"}">{_esc(v.get("verdict"))}</td>'
            f'<td>{_esc(v.get("checks_passed", 0))} pass / {_esc(v.get("checks_failed", 0))} fail</td></tr>'
            for k, v in verdict["profiles"].items()
        )
        tables_html.append(
            '<h2>Offline Single-Snapshot Profiles</h2>'
            '<table><thead><tr><th>Profile</th><th>Verdict</th><th>Counts</th></tr></thead>'
            f'<tbody>{trows}</tbody></table>'
        )
    if isinstance(verdict.get("series"), dict):
        trows = "".join(
            f'<tr><td>{_esc(k)}</td>'
            f'<td class="{"ok" if v.get("verdict") == "PASS" else "bad"}">{_esc(v.get("verdict"))}</td>'
            f'<td>{_esc(v.get("sample_count", 0))} samples ({_esc(v.get("checks_passed", 0))} pass)</td></tr>'
            for k, v in verdict["series"].items()
        )
        tables_html.append(
            '<h2>Offline Time-Series Suites</h2>'
            '<table><thead><tr><th>Suite</th><th>Verdict</th><th>Samples</th></tr></thead>'
            f'<tbody>{trows}</tbody></table>'
        )
    if isinstance(verdict.get("serial_profiles"), dict):
        trows = "".join(
            f'<tr><td>{_esc(k)}</td>'
            f'<td class="{"ok" if v.get("verdict") == "PASS" else "bad"}">{_esc(v.get("verdict"))}</td>'
            f'<td>boots={_esc(v.get("ready_boots", 0))} ssr={_esc(v.get("ssr_events", 0))} ({_esc(v.get("checks_passed", 0))} pass)</td></tr>'
            for k, v in verdict["serial_profiles"].items()
        )
        tables_html.append(
            '<h2>Offline COM6 Serial Replay Suites</h2>'
            '<table><thead><tr><th>Serial Profile</th><th>Verdict</th><th>Summary</th></tr></thead>'
            f'<tbody>{trows}</tbody></table>'
        )
    if isinstance(verdict.get("negative_guards"), dict):
        trows = "".join(
            f'<tr><td>{_esc(k)}</td>'
            f'<td class="{"ok" if v == "CAUGHT" else "bad"}">{_esc(v)}</td></tr>'
            for k, v in verdict["negative_guards"].items()
        )
        tables_html.append(
            '<h2>Negative Tamper &amp; XSS Guards</h2>'
            '<table><thead><tr><th>Tamper Case</th><th>Guard</th></tr></thead>'
            f'<tbody>{trows}</tbody></table>'
        )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        "<title>NX789J SM8750 MPSS Diagnostic Dashboard</title>\n"
        "<style>\n"
        "body{margin:0;padding:24px;background:#020617;color:#e2e8f0;font-family:-apple-system,Segoe UI,sans-serif;}\n"
        ".wrap{max-width:960px;margin:0 auto;}\n"
        ".hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:18px;}\n"
        ".badge{padding:6px 14px;border-radius:999px;font-weight:700;color:#fff;font-size:13px;}\n"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:16px 0;}\n"
        ".card{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:12px 14px;}\n"
        ".lbl{color:#94a3b8;font-size:11px;text-transform:uppercase;letter-spacing:.04em;}\n"
        ".val{margin-top:6px;font-size:14px;font-weight:600;font-family:monospace;}\n"
        ".chart{margin:14px 0;}\n"
        ".err{background:#450a0a;border:1px solid #dc2626;border-radius:8px;padding:12px;margin:12px 0;font-family:monospace;}\n"
        "h1{margin:0;font-size:20px;} h2{margin:22px 0 10px;font-size:15px;color:#cbd5e1;}\n"
        "table{width:100%;border-collapse:collapse;background:#0f172a;border-radius:10px;overflow:hidden;font-size:12.5px;}\n"
        "th,td{padding:8px 10px;border-bottom:1px solid #1e293b;text-align:left;font-family:monospace;}\n"
        "th{background:#1e293b;color:#cbd5e1;} .ok{color:#4ade80;font-weight:700;} .bad{color:#f87171;font-weight:700;}\n"
        ".foot{margin-top:20px;color:#64748b;font-size:11px;font-family:monospace;}\n"
        "</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        f'<div class="hdr"><h1>NX789J SM8750 MPSS Diagnostic Dashboard</h1>'
        f'<span class="badge" style="background:{badge_bg}">{_esc(v_str)}</span></div>\n'
        f"{err_html}\n"
        f'<div class="grid">{card_html}</div>\n'
        f'{"".join(svg_blocks)}\n'
        f'{"".join(tables_html)}\n'
        f'<div class="foot">schema={_esc(schema)} | readonly={_esc(verdict.get("readonly", True))} | zero_pii=enforced | lun5_writes=0</div>\n'
        "</div>\n</body>\n</html>\n"
    )


def render_report_markdown(
    verdict: dict[str, Any],
    series_rows: list[dict[str, Any]] | None = None,
    serial_timeline: list[dict[str, Any]] | None = None,
) -> str:
    """Render self-contained GitHub-Flavored Markdown MPSS morning report (pure LF)."""
    v_str = str(verdict.get("verdict", "FAIL"))
    schema = str(verdict.get("schema", VERIFY_SCHEMA))
    mode = verdict.get("mode") or verdict.get("profile") or "single"

    def md_cell(val: Any) -> str:
        return str(val).replace("|", "\\|").replace("\r", "").replace("\n", " ")

    lines = [
        f"# NX789J SM8750 MPSS Diagnostic Report ({v_str})",
        "",
        f"- **Schema**: `{md_cell(schema)}`",
        f"- **Verdict**: **{md_cell(v_str)}** (`readonly={verdict.get('readonly', True)}`, `zero_pii=enforced`, `lun5_writes=0`)",
        f"- **Mode / Profile**: `{md_cell(mode)}`",
        f"- **Checks**: `{verdict.get('checks_passed', 0)} PASS` / `{verdict.get('checks_failed', 0)} FAIL`",
    ]
    if verdict.get("error"):
        lines.append(f"- **Error**: `{md_cell(verdict['error'])}`")

    deltas = verdict.get("deltas")
    if isinstance(deltas, dict):
        lines.extend([
            "",
            "## Soak Series Deltas",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Samples | `{verdict.get('sample_count', 0)}` |",
            f"| Uptime Delta | `+{deltas.get('up_s')}s` |",
            f"| SSR Crashes / Restarts Delta | `+{deltas.get('ssr_crashes', 0)}` / `+{deltas.get('ssr_total_restarts', 0)}` |",
            f"| CE0 Brackets Delta | `+{deltas.get('ce0_brackets', 0)}` |",
        ])

    rows = _extract_series_rows(verdict, series_rows)
    if rows:
        lines.extend([
            "",
            "## Time-Series Telemetry",
            "",
            "| Frame | Up(s) | Dark/Wake | Proxy | CE0 | SUB 1 | SSR | Leak | EFS |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ])
        for i, r in enumerate(rows):
            ph = hex(r["proxy_held"]) if isinstance(r.get("proxy_held"), int) else "-"
            lines.append(
                f"| f{r.get('index', i)} | `{r.get('up_s', '-')}` | `{'DARK' if r.get('dark_backoff') == 1 else 'WAKE'}` | "
                f"`{ph}` | `{r.get('ce0_brackets', '-')}` | `{r.get('sub1_phase', '-')}/{r.get('sub1_en_after', '-')}/sk{r.get('sub1_skipped', '-')}` | "
                f"`{r.get('ssr_total_restarts', '-')}/hr{r.get('ssr_healthy_resets', '-')}` | `{r.get('leak', '-')}` | `{r.get('efs_rc', '-')}` |"
            )

    tl = serial_timeline if serial_timeline is not None else (
        verdict.get("timeline") if isinstance(verdict.get("timeline"), list) else []
    )
    if tl:
        lines.extend([
            "",
            "## COM6 Serial Replay Milestones",
            "",
            "| Line | Lane | Event | Status | Detail |",
            "| --- | --- | --- | --- | --- |",
        ])
        for ev in tl:
            st = "OK" if ev.get("ok") else "FAULT"
            lines.append(
                f"| L{ev.get('line', '-')} | `{md_cell(ev.get('lane', '-'))}` | `{md_cell(ev.get('label', '-'))}` | **{st}** | {md_cell(ev.get('detail', ''))} |"
            )

    if isinstance(verdict.get("metrics"), list) and verdict["metrics"]:
        lines.extend(["", "## Cross-Wave Metric Diff", "", "| Metric | Base | Current | Delta | Status |", "| --- | --- | --- | --- | --- |"])
        for m in verdict["metrics"]:
            st = "OK" if m.get("ok") else "REGRESSION"
            d_s = "-" if m.get("delta") is None else f"{m['delta']:+d}"
            lines.append(
                f"| `{md_cell(m.get('name', '?'))}` | `{md_cell(m.get('base'))}` | `{md_cell(m.get('cur'))}` | `{d_s}` | **{st}** |"
            )

    if isinstance(verdict.get("waves"), list) and verdict["waves"]:
        lines.extend(["", "## Multi-Wave MPSS Evolution", "", "| Wave | Verdict | Checks | SSR | RMTFS Read (B) | RMTFS Errs | FSG RO | Leak |", "| --- | --- | --- | --- | --- | --- | --- | --- |"])
        for wv in verdict["waves"]:
            lines.append(
                f"| `{md_cell(wv.get('label', '?'))}` | **{md_cell(wv.get('verdict', '?'))}** | `{wv.get('checks_passed', 0)}/{wv.get('checks_failed', 0)}` "
                f"| `{md_cell(wv.get('ssr_total_restarts', '-'))}` | `{md_cell(wv.get('rmtfs_rd_bytes', '-'))}` | `{md_cell(wv.get('rmtfs_errs', '-'))}` "
                f"| `{md_cell(wv.get('efs_fsg_ro', '-'))}` | `{md_cell(wv.get('leak', '-'))}` |"
            )
    if isinstance(verdict.get("alerts"), list) and verdict["alerts"]:
        lines.extend(["", "## Severity-Classified Trend Alerts", "", "| Severity | Code | Wave | Detail |", "| --- | --- | --- | --- |"])
        for a in verdict["alerts"]:
            lines.append(f"| **{md_cell(a.get('severity', '?'))}** | `{md_cell(a.get('code', '?'))}` | `{md_cell(a.get('wave', '?'))}` | {md_cell(a.get('detail', ''))} |")

    if isinstance(verdict.get("checks"), list) and verdict["checks"]:
        lines.extend(["", "## Verification Checks", "", "| Check | Result | Detail |", "| --- | --- | --- |"])
        for c in verdict["checks"]:
            res = "PASS" if c.get("ok") else "FAIL"
            lines.append(f"| `{md_cell(c.get('name', '?'))}` | **{res}** | {md_cell(c.get('detail', ''))} |")

    if isinstance(verdict.get("profiles"), dict):
        lines.extend(["", "## Offline Profiles", "", "| Profile | Verdict | Checks |", "| --- | --- | --- |"])
        for k, v in verdict["profiles"].items():
            lines.append(f"| `{md_cell(k)}` | **{md_cell(v.get('verdict'))}** | `{v.get('checks_passed', 0)}/{v.get('checks_failed', 0)}` |")

    if isinstance(verdict.get("series"), dict):
        lines.extend(["", "## Offline Time-Series Suites", "", "| Suite | Verdict | Samples |", "| --- | --- | --- |"])
        for k, v in verdict["series"].items():
            lines.append(f"| `{md_cell(k)}` | **{md_cell(v.get('verdict'))}** | `{v.get('sample_count', 0)}` ({v.get('checks_passed', 0)} pass) |")

    if isinstance(verdict.get("serial_profiles"), dict):
        lines.extend(["", "## Offline COM6 Serial Replay Suites", "", "| Serial Profile | Verdict | Boots / SSR |", "| --- | --- | --- |"])
        for k, v in verdict["serial_profiles"].items():
            lines.append(f"| `{md_cell(k)}` | **{md_cell(v.get('verdict'))}** | boots={v.get('ready_boots', 0)}, ssr={v.get('ssr_events', 0)} |")

    if isinstance(verdict.get("negative_guards"), dict):
        lines.extend(["", "## Negative Tamper & XSS Guards", "", "| Tamper Case | Guard |", "| --- | --- |"])
        for k, v in verdict["negative_guards"].items():
            lines.append(f"| `{md_cell(k)}` | **{md_cell(v)}** |")

    return "\n".join(lines) + "\n"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def export_mpss_bundle(
    verdict: dict[str, Any],
    bundle_dir: Path,
    series_rows: list[dict[str, Any]] | None = None,
    serial_timeline: list[dict[str, Any]] | None = None,
    extra_jsons: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Export tamper-evident pure-LF zero-CDN MPSS archive bundle (`bundle_manifest.json` + `SHA256SUMS.txt`)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    schema = str(verdict.get("schema") or VERIFY_SCHEMA)
    primary_name = (
        "mpss_diff.json" if schema in (DIFF_SCHEMA, COMPARE_SCHEMA)
        else (
            "mpss_trend.json" if schema == TREND_SCHEMA
            else (
                "mpss_serial.json" if schema == SERIAL_SCHEMA
                else ("mpss_series.json" if schema == SERIES_SCHEMA else "mpss_verdict.json")
            )
        )
    )
    (bundle_dir / primary_name).write_text(
        json.dumps(verdict, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    if schema == TREND_SCHEMA and isinstance(verdict.get("waves"), list):
        (bundle_dir / "mpss_trend.csv").write_text(render_trend_csv(verdict), encoding="utf-8", newline="\n")
    if extra_jsons:
        for fname, doc in sorted(extra_jsons.items()):
            safe_fn = Path(fname).name
            if not safe_fn.endswith(".json") or safe_fn in ("bundle_manifest.json",):
                continue
            (bundle_dir / safe_fn).write_text(
                json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
            )
    (bundle_dir / "mpss_report.html").write_text(
        render_report_html(verdict, series_rows=series_rows, serial_timeline=serial_timeline),
        encoding="utf-8",
        newline="\n",
    )
    (bundle_dir / "mpss_report.md").write_text(
        render_report_markdown(verdict, series_rows=series_rows, serial_timeline=serial_timeline),
        encoding="utf-8",
        newline="\n",
    )

    artifacts: list[dict[str, Any]] = []
    for fp in sorted(bundle_dir.rglob("*")):
        if not fp.is_file() or fp.name in ("bundle_manifest.json", "SHA256SUMS.txt"):
            continue
        raw = fp.read_bytes()
        rel = fp.relative_to(bundle_dir).as_posix()
        artifacts.append({"path": rel, "bytes": len(raw), "sha256": _sha256_bytes(raw)})

    overall_pass = verdict.get("verdict") == "PASS"
    manifest: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "readonly": True,
        "zero_pii_ok": bool(verdict.get("zero_pii_ok", True)),
        "lun5_touched": False,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "primary_schema": schema,
        "primary_artifact": primary_name,
        "diff_schema": DIFF_SCHEMA,
        "artifact_count": len(artifacts) + 1,
        "artifacts": artifacts,
    }
    man_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    (bundle_dir / "bundle_manifest.json").write_bytes(man_bytes)
    sum_entries = sorted(
        [(a["path"], a["sha256"]) for a in artifacts] + [("bundle_manifest.json", _sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    sums_text = "".join(f"{h}  {p}\n" for p, h in sum_entries)
    (bundle_dir / "SHA256SUMS.txt").write_text(sums_text, encoding="utf-8", newline="\n")
    return manifest


def verify_mpss_bundle(bundle_dir: Path, require_pass: bool = False) -> dict[str, Any]:
    """Strictly read-only integrity, path-traversal, symlink, pure-LF, zero-CDN, zero-PII & *.diff.v1 archive verifier."""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    man_path = bundle_dir / "bundle_manifest.json"
    sums_path = bundle_dir / "SHA256SUMS.txt"
    exists_ok = bundle_dir.is_dir() and not bundle_dir.is_symlink() and man_path.is_file() and sums_path.is_file()
    add("bundle_files_present", exists_ok, f"dir={bundle_dir.is_dir()} manifest={man_path.is_file()} sums={sums_path.is_file()}")
    if not exists_ok:
        return {
            "schema": BUNDLE_VERIFY_SCHEMA,
            "compat_schema": BUNDLE_SCHEMA,
            "verdict": "FAIL",
            "overall_pass": False,
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "mode": "verify-bundle",
            "checks_passed": 0,
            "checks_failed": len(checks),
            "checks": checks,
        }

    # 0. Symlink escape defense across the entire bundle tree
    symlinks = sorted(
        fp.relative_to(bundle_dir).as_posix()
        for fp in bundle_dir.rglob("*")
        if fp.is_symlink()
    )
    add("bundle_zero_symlinks", len(symlinks) == 0,
        "0 symlinks in bundle" if not symlinks else f"SYMLINKS:{symlinks[:5]}")

    # 1. Manifest schema & structure
    man_obj: dict[str, Any] | None = None
    try:
        man_obj = json.loads(man_path.read_text(encoding="utf-8"))
        man_ok = (
            isinstance(man_obj, dict)
            and man_obj.get("readonly") is True
            and man_obj.get("lun5_touched") is False
            and isinstance(man_obj.get("artifacts"), list)
        )
    except Exception as exc:
        man_ok = False
        man_obj = {"error": str(exc)}
    add("bundle_manifest_valid", man_ok, f"schema={man_obj.get('schema') if isinstance(man_obj, dict) else 'err'}")

    # 2. GNU SHA256SUMS.txt exact verification (with strict path-traversal rejection)
    sum_errs: list[str] = []
    tracked_paths: set[str] = set()
    bundle_root_res = bundle_dir.resolve()
    sum_lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not sum_lines:
        sum_errs.append("EMPTY_SHA256SUMS")
    for ln in sum_lines:
        parts = ln.split("  ", 1)
        if len(parts) != 2:
            sum_errs.append(f"MALFORMED:{ln[:40]}")
            continue
        exp_hex, rel_p = parts[0].strip().lower(), parts[1].strip()
        if (
            not rel_p
            or rel_p.startswith("/")
            or rel_p.startswith("\\")
            or "\\" in rel_p
            or ":" in rel_p
            or ".." in Path(rel_p).parts
        ):
            sum_errs.append(f"PATH_TRAVERSAL:{rel_p}")
            continue
        tracked_paths.add(rel_p)
        fp = bundle_dir / rel_p
        try:
            fp_res = fp.resolve()
            fp_res.relative_to(bundle_root_res)
        except Exception:
            sum_errs.append(f"PATH_ESCAPE:{rel_p}")
            continue
        if fp.is_symlink():
            sum_errs.append(f"SYMLINK:{rel_p}")
            continue
        if not fp.is_file():
            sum_errs.append(f"MISSING:{rel_p}")
            continue
        act_hex = _sha256_bytes(fp.read_bytes())
        if act_hex != exp_hex:
            sum_errs.append(f"SHA256_MISMATCH:{rel_p}")
    add("bundle_sha256sums_verified", len(sum_errs) == 0,
        f"verified={len(tracked_paths)}" if not sum_errs else ", ".join(sum_errs[:6]))

    # 3. Zero untracked / injected files
    disk_files = {
        fp.relative_to(bundle_dir).as_posix()
        for fp in bundle_dir.rglob("*")
        if fp.is_file() and not fp.is_symlink() and fp.name != "SHA256SUMS.txt"
    }
    untracked = sorted(disk_files - tracked_paths)
    add("bundle_zero_untracked_files", len(untracked) == 0,
        f"files={len(disk_files)}" if not untracked else f"untracked={untracked[:5]}")

    # 4. Pure LF (CR=0) across all text artifacts
    cr_hits: list[str] = []
    for fp in sorted(bundle_dir.rglob("*")):
        if fp.is_file() and not fp.is_symlink() and fp.suffix.lower() in (".json", ".html", ".md", ".txt", ".csv", ".log"):
            if b"\r" in fp.read_bytes():
                cr_hits.append(fp.relative_to(bundle_dir).as_posix())
    add("bundle_pure_lf_clean", len(cr_hits) == 0,
        "0 CR bytes across all text artifacts" if not cr_hits else f"CR_FOUND:{cr_hits[:5]}")

    # 5. Zero-CDN & zero-script HTML offline audit
    html_errs: list[str] = []
    html_cnt = 0
    for fp in sorted(bundle_dir.rglob("*.html")):
        if fp.is_symlink():
            continue
        html_cnt += 1
        ht = fp.read_text(encoding="utf-8", errors="replace")
        low = ht.lower()
        rel = fp.relative_to(bundle_dir).as_posix()
        if "http://" in low or "https://" in low:
            html_errs.append(f"EXTERNAL_URL:{rel}")
        if "<script" in low:
            html_errs.append(f"SCRIPT_TAG:{rel}")
        if "<svg " not in ht:
            html_errs.append(f"MISSING_SVG:{rel}")
    add("bundle_html_zero_cdn_xss_safe", len(html_errs) == 0,
        f"html_files={html_cnt}" if not html_errs else ", ".join(html_errs[:5]))

    # 6. JSON readonly, zero-PII, *.diff.v1 contract & optional --require-pass audit
    json_errs: list[str] = []
    pii_hits: list[str] = []
    non_pass_docs: list[str] = []
    diff_cnt = 0
    for fp in sorted(bundle_dir.rglob("*.json")):
        if fp.is_symlink():
            continue
        rel = fp.relative_to(bundle_dir).as_posix()
        raw_txt = fp.read_text(encoding="utf-8", errors="replace")
        hits = check_zero_pii([raw_txt])
        if hits:
            pii_hits.append(f"{rel}:{hits}")
        try:
            doc = json.loads(raw_txt)
        except Exception as exc:
            json_errs.append(f"INVALID_JSON:{rel}:{exc}")
            continue
        if not isinstance(doc, dict) or doc.get("readonly") is not True:
            json_errs.append(f"NOT_READONLY:{rel}")
            continue
        if doc.get("verdict") != "PASS":
            non_pass_docs.append(f"{rel}:{doc.get('verdict')}")
        sch = str(doc.get("schema") or "")
        if sch.endswith(".diff.v1") or sch == COMPARE_SCHEMA:
            diff_cnt += 1
            if "verdict" not in doc or "checks_failed" not in doc:
                json_errs.append(f"BAD_DIFF_CONTRACT:{rel}")
    add("bundle_json_readonly_and_diff_v1", len(json_errs) == 0,
        f"diff_docs={diff_cnt}" if not json_errs else ", ".join(json_errs[:5]))
    add("bundle_zero_pii_hygiene", len(pii_hits) == 0,
        "0 PII hits" if not pii_hits else ", ".join(pii_hits[:5]))
    if require_pass:
        man_pass = isinstance(man_obj, dict) and man_obj.get("overall_pass") is True and man_obj.get("verdict") == "PASS"
        add("bundle_require_pass", man_pass and len(non_pass_docs) == 0,
            "manifest & all JSON verdicts PASS" if (man_pass and not non_pass_docs) else f"non_pass={non_pass_docs[:5]}")

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    overall_pass = (failed == 0 and passed > 0)
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "compat_schema": BUNDLE_SCHEMA,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "readonly": True,
        "zero_pii_ok": len(pii_hits) == 0,
        "lun5_touched": False,
        "mode": "verify-bundle",
        "require_pass": bool(require_pass),
        "bundle_dir": str(bundle_dir),
        "artifacts_verified": len(tracked_paths),
        "diff_artifacts": diff_cnt,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
    }


def run_offline_bundle_suite() -> dict[str, Any]:
    """Deterministic offline bundle export + integrity/security audit + 6 tamper guards (`nx789j.mpss.bundle_verify.v1`)."""
    snap_v = verify_mpss_snapshot(*_make_fixture("ssr-recovered"), expect_profile="ssr-recovered")
    ser_v = verify_mpss_series(_make_series_fixture("ssr-recovery-transition"), series_profile="ssr-recovery-transition")
    com6_v = verify_mpss_serial_log(_make_serial_fixture("ssr-recovered"), serial_profile="ssr-recovered")
    cmp_v = compare_mpss_verdicts(snap_v, snap_v, base_label="w13", cur_label="w14")

    all_ok = True
    total_passed = 0
    total_failed = 0
    neg_results: dict[str, str] = {}

    with tempfile.TemporaryDirectory(prefix="mpss_w14_bnd_") as b_td:
        b_dir = Path(b_td) / "bundle_pass"
        export_mpss_bundle(
            cmp_v,
            b_dir,
            series_rows=_extract_series_rows(ser_v),
            serial_timeline=com6_v.get("timeline"),
            extra_jsons={"mpss_verify.json": snap_v, "mpss_series.json": ser_v, "mpss_serial.json": com6_v},
        )
        bv = verify_mpss_bundle(b_dir, require_pass=True)
        total_passed += bv["checks_passed"]
        total_failed += bv["checks_failed"]
        if bv["verdict"] != "PASS":
            all_ok = False

        # Guard 1: 1-byte SHA-256 tamper on mpss_diff.json
        diff_p = b_dir / "mpss_diff.json"
        orig_diff = diff_p.read_bytes()
        diff_p.write_bytes(orig_diff + b" ")
        c1 = verify_mpss_bundle(b_dir)["verdict"] == "FAIL"
        neg_results["tamper_bundle_sha256_mismatch"] = "CAUGHT" if c1 else "MISSED"
        diff_p.write_bytes(orig_diff)

        # Guard 2: Untracked file injected into bundle
        inj_p = b_dir / "injected.txt"
        inj_p.write_text("rogue\n", encoding="utf-8", newline="\n")
        c2 = verify_mpss_bundle(b_dir)["verdict"] == "FAIL"
        neg_results["tamper_bundle_untracked_file"] = "CAUGHT" if c2 else "MISSED"
        inj_p.unlink()

        # Guard 3: Path traversal entry in SHA256SUMS.txt
        sums_p = b_dir / "SHA256SUMS.txt"
        orig_sums = sums_p.read_bytes()
        sums_p.write_bytes(orig_sums + b"0" * 64 + b"  ../escape.txt\n")
        c3 = verify_mpss_bundle(b_dir)["verdict"] == "FAIL"
        neg_results["tamper_bundle_path_traversal"] = "CAUGHT" if c3 else "MISSED"
        sums_p.write_bytes(orig_sums)

        # Guard 4: CRLF injection into Markdown report
        md_p = b_dir / "mpss_report.md"
        orig_md = md_p.read_bytes()
        md_p.write_bytes(orig_md.replace(b"\n", b"\r\n", 1))
        c4 = verify_mpss_bundle(b_dir)["verdict"] == "FAIL"
        neg_results["tamper_bundle_crlf_injected"] = "CAUGHT" if c4 else "MISSED"
        md_p.write_bytes(orig_md)

        # Guard 5: External CDN URL injection into HTML report
        html_p = b_dir / "mpss_report.html"
        orig_html = html_p.read_bytes()
        html_p.write_bytes(orig_html.replace(b"</body>", b'<link href="https://cdn.example/x.css"></body>'))
        c5 = verify_mpss_bundle(b_dir)["verdict"] == "FAIL"
        neg_results["tamper_bundle_external_url_injected"] = "CAUGHT" if c5 else "MISSED"
        html_p.write_bytes(orig_html)

        # Guard 6: Validly signed FAIL verdict bundle passes integrity check without --require-pass, FAILS with --require-pass
        b_fail_dir = Path(b_td) / "bundle_fail"
        m1_b, m2_b, _ = _make_fixture("healthy-resident")
        v_fail = verify_mpss_snapshot(m1_b.replace("vrc=0", "vrc=-5"), m2_b, -5, expect_profile="healthy-resident")
        export_mpss_bundle(v_fail, b_fail_dir)
        c6 = (
            verify_mpss_bundle(b_fail_dir, require_pass=False)["verdict"] == "PASS"
            and verify_mpss_bundle(b_fail_dir, require_pass=True)["verdict"] == "FAIL"
        )
        neg_results["tamper_bundle_fail_verdict_require_pass"] = "CAUGHT" if c6 else "MISSED"

        for ok_b in (c1, c2, c3, c4, c5, c6):
            if ok_b:
                total_passed += 1
            else:
                total_failed += 1
                all_ok = False

    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "compat_schema": BUNDLE_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-bundle-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "base_bundle_checks": bv["checks_passed"],
        "negative_guards": neg_results,
    }


def _write_optional_outputs(
    verdict: dict[str, Any],
    json_out: str | None,
    report_html: str | None,
    report_md: str | None,
    series_rows: list[dict[str, Any]] | None = None,
    serial_timeline: list[dict[str, Any]] | None = None,
    export_bundle_dir: str | None = None,
    bundle_extra_jsons: dict[str, dict[str, Any]] | None = None,
    csv_out: str | None = None,
) -> str:
    out_s = json.dumps(verdict, ensure_ascii=False, indent=2) + "\n"
    if json_out:
        p = Path(json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(out_s, encoding="utf-8", newline="\n")
    if csv_out and isinstance(verdict.get("waves"), list):
        p = Path(csv_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_trend_csv(verdict), encoding="utf-8", newline="\n")
    if report_html:
        p = Path(report_html)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            render_report_html(verdict, series_rows=series_rows, serial_timeline=serial_timeline),
            encoding="utf-8",
            newline="\n",
        )
    if report_md:
        p = Path(report_md)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            render_report_markdown(verdict, series_rows=series_rows, serial_timeline=serial_timeline),
            encoding="utf-8",
            newline="\n",
        )
    if export_bundle_dir:
        export_mpss_bundle(
            verdict,
            Path(export_bundle_dir),
            series_rows=series_rows,
            serial_timeline=serial_timeline,
            extra_jsons=bundle_extra_jsons,
        )
    return out_s


def run_offline_suite(fixture: str) -> dict[str, Any]:
    if fixture == "series-all":
        return run_offline_series_suite()
    if fixture == "serial-all":
        return run_offline_serial_suite()
    if fixture in ("diff-all", "compare-all"):
        return run_offline_compare_suite()
    if fixture == "bundle-all":
        return run_offline_bundle_suite()
    if fixture == "trend-all":
        return run_offline_trend_suite()
    if fixture != "all":
        m1, m2, efs_rc = _make_fixture(fixture)
        return verify_mpss_snapshot(m1, m2, efs_rc, expect_profile=fixture)

    profiles = (
        "healthy-resident",
        "dark-soak",
        "ssr-recovered",
        "dsds-active",
        "single-sim-skip",
        "handover-fallback",
        "v58-wave7-live",
        "v58-wave8-live",
        "v58-wave9-live",
    )
    results: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0

    for prof in profiles:
        m1, m2, efs_rc = _make_fixture(prof)
        # Also exercise extract_mpss_stream() combined stdin parsing round-trip
        em1, em2, eefs = extract_mpss_stream(f"{m1}\n{m2}\nhw.nx789j_mpss_verify_efs: {efs_rc}\n")
        res = verify_mpss_snapshot(em1, em2, eefs, expect_profile=prof)
        results[prof] = {
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False

    # Mock --com7 readonly transport round-trip (verifies `status=0: ...` parsing & zero-write argv)
    m1_ok, m2_ok, efs_ok = _make_fixture("dark-soak")
    mock_cmds: list[list[str]] = []

    def mock_runner(argv: list[str], **_kwargs: Any) -> Any:
        mock_cmds.append(argv)
        name = argv[-1]
        if name == "hw.nx789j_mpss_m1":
            # Match real scripts/host/hot.py cmd_sysctl() verbatim (trailing NUL from XNU sysctl_io_string)
            out = "status=0: " + _strip_sysctl_prefix(m1_ok, name) + "\x00"
        elif name == "hw.nx789j_mpss_m2":
            out = "status=0: " + _strip_sysctl_prefix(m2_ok, name) + "\x00"
        elif name == "hw.nx789j_mpss_verify_efs":
            # Match real scripts/host/hot.py cmd_sysctl() raw 4-byte LE int32 for CTLTYPE_INT (0 -> \x00\x00\x00\x00)
            out = "status=0: " + int(efs_ok).to_bytes(4, "little", signed=True).decode("latin-1")
        else:
            raise AssertionError(f"Unexpected sysctl queried: {name}")
        return subprocess.CompletedProcess(argv, 0, stdout=out + "\n", stderr="")

    mock_hot = Path(__file__).resolve()  # dummy existing file for mock runner
    com7_res = run_com7_live("COM7", str(mock_hot), "dark-soak", 5, runner=mock_runner)
    # Also verify non-zero raw 4-byte LE int32 & UTF-8 replacement negative rc decoding + COM6 timestamp non-false-positive
    raw_efs_ok = (
        parse_verify_efs("status=0: \x00\x00\x00\x00") == 0
        and parse_verify_efs("status=0: \x05\x00\x00\x00") == 5
        and parse_verify_efs("status=0: \ufffd\ufffd\ufffd\ufffd") == -1
    )
    ts_com6_res = verify_mpss_serial_log(
        "[1765061713123456] kernel: boot_seed_ts=1765061713987654321 unrelated_line\n"
        + "\n".join(f"[1765061713123456] {ln}" for ln in _make_serial_fixture("clean-boot").splitlines()) + "\n",
        serial_profile="clean-boot",
    )
    com7_ok = (
        com7_res["verdict"] == "PASS"
        and raw_efs_ok
        and ts_com6_res["verdict"] == "PASS"
        and len(mock_cmds) == 3
        and [c[5] for c in mock_cmds] == ["hw.nx789j_mpss_verify_efs", "hw.nx789j_mpss_m1", "hw.nx789j_mpss_m2"]
        and all(len(c) == 6 and c[4] == "sysctl" and c[5] in READONLY_ALLOWED_SYSCTLS for c in mock_cmds)
    )
    results["com7-mock-readonly"] = {
        "verdict": "PASS" if com7_ok else "FAIL",
        "checks_passed": com7_res["checks_passed"] + (1 if com7_ok else 0),
        "checks_failed": com7_res["checks_failed"] + (0 if com7_ok else 1),
    }
    total_passed += results["com7-mock-readonly"]["checks_passed"]
    total_failed += results["com7-mock-readonly"]["checks_failed"]
    if not com7_ok:
        all_ok = False

    # Negative tamper checks (EVERY one MUST FAIL / be caught cleanly!)
    m1_base, m2_base, _ = _make_fixture("healthy-resident")
    tamper_cases: list[tuple[str, str | None, str | None, int | None, str]] = [
        (
            "tamper_proxy_held_leak",
            m1_base.replace("held=0x0", "held=0x3"),
            m2_base.replace("proxy=0x0", "proxy=0x3").replace("chk(ok=1", "chk(ok=0"),
            0,
            "healthy-resident",
        ),
        (
            "tamper_efs_lun5_mismatch",
            m1_base.replace("vrc=0", "vrc=-5"),
            m2_base,
            -5,
            "healthy-resident",
        ),
        (
            "tamper_sub1_stuck_bind",
            m1_base.replace("sub1(st=done,en=1->0,sk=0)", "sub1(st=imss_bind,en=-1->-1,sk=0)"),
            m2_base.replace("sub1=done/1->0/sk0", "sub1=bind/-1->-1/sk0").replace("chk(ok=1", "chk(ok=0"),
            0,
            "dsds-active",
        ),
        (
            "tamper_glink_partial_leak",
            m1_base,
            m2_base.replace("leak=0/glq0/glf0/", "leak=1/glq0/glf1/").replace("chk(ok=1", "chk(ok=0"),
            0,
            "healthy-resident",
        ),
        (
            "tamper_tftp_pending_err_leak",
            m1_base,
            m2_base.replace("leak=0/glq0/glf0/glt0/glr0/rmt0/0/tftp0/0/0", "leak=2/glq0/glf0/glt0/glr0/rmt0/0/tftp0/2/0"),
            0,
            "healthy-resident",
        ),
        (
            "tamper_ssr_exhausted",
            m1_base.replace("state=running", "state=ssr_exhausted").replace("tot=0", "tot=17"),
            m2_base.replace("ssr=0/0/hr0", "ssr=17/17/hr0"),
            0,
            "healthy-resident",
        ),
        (
            "tamper_m1_m2_cross_mismatch",
            m1_base.replace("ce0b=0", "ce0b=4"),
            m2_base,
            0,
            "healthy-resident",
        ),
        (
            "tamper_pii_aid_leak",
            m1_base,
            m2_base.replace("oper=CMCC", "oper=a0000000871002"),
            0,
            "healthy-resident",
        ),
        (
            "tamper_guard_fsg_ro_unlocked",
            m1_base.replace("efs_fsg_ro=1", "efs_fsg_ro=0"),
            m2_base.replace("efs_fsg_ro=1", "efs_fsg_ro=0"),
            0,
            "healthy-resident",
        ),
        (
            "tamper_guard_efs_rollback_err",
            m1_base.replace("efs_rb_err=0", "efs_rb_err=1"),
            m2_base.replace("efs_rb_err=0", "efs_rb_err=1").replace("chk(ok=1", "chk(ok=0"),
            0,
            "healthy-resident",
        ),
        (
            "tamper_guard_m1_m2_mismatch",
            m1_base.replace("gl_starve_recov=0", "gl_starve_recov=3"),
            m2_base,
            0,
            "healthy-resident",
        ),
        (
            "tamper_v58w6_del_client_rmtfs_fatal",
            m1_base.replace("state=running", "state=ssr_exhausted")
            .replace("ssr(c=0,r=0/3,tot=0,hr=0)", "ssr(c=4,r=3/3,tot=4,hr=0)")
            .replace("rmtfs(o=4,a=4,r=64/262144B,w=8/32768B,e=0)", "rmtfs(o=8,a=4,r=0/0B,w=0/0B,e=4)")
            .replace("crash=clean", "crash=fs_rmts_pm.c:1014:[5, 6] rmts_read_iovec failed"),
            m2_base.replace("ssr=0/0/hr0", "ssr=4/4/hr0").replace("chk(ok=1", "chk(ok=0"),
            0,
            "any",
        ),
        (
            "tamper_vrc_minus1_without_verify_efs",
            m1_base.replace("efs(rdy=1,vrc=0)", "efs(rdy=1,vrc=-1)"),
            m2_base,
            None,
            "healthy-resident",
        ),
        (
            "tamper_vrc_eio_with_verify_efs_zero",
            m1_base.replace("efs(rdy=1,vrc=0)", "efs(rdy=1,vrc=-5)"),
            m2_base,
            0,
            "healthy-resident",
        ),
    ]

    # Wave 15 (#1196): Cold-boot first-read compat (m1 captured before verify_efs -> efs(rdy=1,vrc=-1) + live verify_efs=0 MUST PASS)
    m1_w7_cold, m2_w7_cold, _ = _make_fixture("v58-wave7-live")
    cold_res = verify_mpss_snapshot(
        m1_w7_cold.replace("efs(rdy=1,vrc=0)", "efs(rdy=1,vrc=-1)"),
        m2_w7_cold,
        0,
        expect_profile="v58-wave7-live",
    )
    results["v58-wave8-cold-first-read"] = {
        "verdict": cold_res["verdict"],
        "checks_passed": cold_res["checks_passed"],
        "checks_failed": cold_res["checks_failed"],
    }
    total_passed += cold_res["checks_passed"]
    total_failed += cold_res["checks_failed"]
    if cold_res["verdict"] != "PASS":
        all_ok = False

    # Wave 12 backward-compatibility check: pre-Wave-12 firmware without guard(...) tail MUST still PASS
    m1_legacy = re.sub(r"\s+guard\([^)]*\)", "", m1_base)
    m2_legacy = re.sub(r"\s+guard\([^)]*\)", "", m2_base)
    leg_res = verify_mpss_snapshot(m1_legacy, m2_legacy, 0, expect_profile="healthy-resident")
    results["legacy-pre-wave12-compat"] = {
        "verdict": leg_res["verdict"],
        "checks_passed": leg_res["checks_passed"],
        "checks_failed": leg_res["checks_failed"],
    }
    total_passed += leg_res["checks_passed"]
    total_failed += leg_res["checks_failed"]
    if leg_res["verdict"] != "PASS":
        all_ok = False

    neg_results: dict[str, str] = {}
    for name, tm1, tm2, tefs, prof in tamper_cases:
        r = verify_mpss_snapshot(tm1, tm2, tefs, expect_profile=prof)
        caught = r["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    # Negative readonly guard check: non-whitelisted / write sysctls & invalid ports MUST raise ValueError
    write_refused = True
    for bad_q in ("hw.nx789j_mpss_stop", "hw.nx789j_ipa_smoke", "hw.nx789j_mpss_m1=1", "hw.nx789j_mpss_m2;id"):
        try:
            _validate_readonly_sysctl_name(bad_q)
            write_refused = False
        except ValueError:
            pass
    neg_results["tamper_com7_write_refused"] = "CAUGHT" if write_refused else "MISSED"
    if write_refused:
        total_passed += 1
    else:
        total_failed += 1
        all_ok = False

    bad_port_refused = True
    for bad_p in ("COM7;rm -rf /", "--port=COM7", "COM9999", "/etc/passwd"):
        try:
            _validate_com7_port(bad_p)
            bad_port_refused = False
        except ValueError:
            pass
    neg_results["tamper_com7_bad_port_refused"] = "CAUGHT" if bad_port_refused else "MISSED"
    if bad_port_refused:
        total_passed += 1
    else:
        total_failed += 1
        all_ok = False

    # Wave 13: COM7 transient serial busy retry recovery check (fails once with SerialException busy -> recovers on retry)
    retry_attempts = {"n": 0}
    retry_sleeps: list[float] = []

    def flaky_mock_runner(argv: list[str], **kwargs: Any) -> Any:
        retry_attempts["n"] += 1
        if retry_attempts["n"] == 1:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="SerialException: Access is denied (port busy)")
        return mock_runner(argv, **kwargs)

    retry_res = run_com7_live(
        "COM7", str(mock_hot), "dark-soak", 5,
        runner=flaky_mock_runner, retries=1, sleeper=lambda sec: retry_sleeps.append(sec),
    )
    retry_ok = (retry_res["verdict"] == "PASS" and retry_attempts["n"] == 4 and len(retry_sleeps) == 1)
    results["com7-transient-retry-recovery"] = {
        "verdict": "PASS" if retry_ok else "FAIL",
        "checks_passed": 1 if retry_ok else 0,
        "checks_failed": 0 if retry_ok else 1,
    }
    if retry_ok:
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

    serial_suite = run_offline_serial_suite()
    total_passed += serial_suite["checks_passed"]
    total_failed += serial_suite["checks_failed"]
    if serial_suite["verdict"] != "PASS":
        all_ok = False
    neg_results.update(serial_suite["negative_guards"])

    compare_suite = run_offline_compare_suite()
    total_passed += compare_suite["checks_passed"]
    total_failed += compare_suite["checks_failed"]
    if compare_suite["verdict"] != "PASS":
        all_ok = False
    neg_results.update(compare_suite["negative_guards"])

    # Wave 10-11: Zero-CDN offline HTML/SVG & Markdown exporter + strict XSS escaping self-check
    rep_checks_ok = True
    snap_v = verify_mpss_snapshot(*_make_fixture("ssr-recovered"), expect_profile="ssr-recovered")
    ser_v = verify_mpss_series(_make_series_fixture("ssr-recovery-transition"), series_profile="ssr-recovery-transition")
    com6_v = verify_mpss_serial_log(_make_serial_fixture("ssr-recovered"), serial_profile="ssr-recovered")
    cmp_v = compare_mpss_verdicts(snap_v, snap_v, base_label="w10", cur_label="w11")
    for rep_v in (snap_v, ser_v, com6_v, cmp_v):
        h_out = render_report_html(rep_v)
        m_out = render_report_markdown(rep_v)
        ok_one = (
            h_out.startswith("<!DOCTYPE html>\n")
            and "<svg " in h_out
            and "\r" not in h_out
            and "\r" not in m_out
            and "http://" not in h_out.lower()
            and "https://" not in h_out.lower()
            and "<script" not in h_out.lower()
            and "# NX789J SM8750 MPSS Diagnostic Report" in m_out
        )
        if ok_one:
            total_passed += 1
        else:
            total_failed += 1
            rep_checks_ok = False
            all_ok = False
    results["offline-report-exporters"] = {
        "verdict": "PASS" if rep_checks_ok else "FAIL",
        "checks_passed": 4 if rep_checks_ok else 0,
        "checks_failed": 0 if rep_checks_ok else 4,
    }

    xss_payload = '<script>alert("xss")</script><img src=x onerror=alert(1)>'
    xss_verdict = {
        "schema": VERIFY_SCHEMA,
        "verdict": "FAIL",
        "readonly": True,
        "profile": xss_payload,
        "error": xss_payload,
        "checks_passed": 0,
        "checks_failed": 1,
        "checks": [{"name": "xss_probe", "ok": False, "detail": xss_payload}],
    }
    xss_html = render_report_html(xss_verdict)
    xss_caught = (
        "<script" not in xss_html.lower()
        and "<img " not in xss_html.lower()
        and "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in xss_html
        and "\r" not in xss_html
        and "http://" not in xss_html.lower()
        and "https://" not in xss_html.lower()
    )
    neg_results["tamper_report_xss_escaped"] = "CAUGHT" if xss_caught else "MISSED"
    if xss_caught:
        total_passed += 1
    else:
        total_failed += 1
        all_ok = False

    # Wave 12-15: Tamper-evident *.diff.v1 archive bundle export & 9-gate read-only verification + 6 tamper guards
    bundle_suite = run_offline_bundle_suite()
    results["offline-archive-bundle"] = {
        "verdict": bundle_suite["verdict"],
        "checks_passed": bundle_suite["checks_passed"],
        "checks_failed": bundle_suite["checks_failed"],
    }
    total_passed += bundle_suite["checks_passed"]
    total_failed += bundle_suite["checks_failed"]
    if bundle_suite["verdict"] != "PASS":
        all_ok = False
    neg_results.update(bundle_suite["negative_guards"])

    trend_suite = run_offline_trend_suite()
    results["offline-evolution-trend"] = {
        "verdict": trend_suite["verdict"],
        "checks_passed": trend_suite["checks_passed"],
        "checks_failed": trend_suite["checks_failed"],
    }
    total_passed += trend_suite["checks_passed"]
    total_failed += trend_suite["checks_failed"]
    if trend_suite["verdict"] != "PASS":
        all_ok = False
    neg_results.update(trend_suite["negative_guards"])

    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "profiles": results,
        "series": series_suite["series"],
        "serial_profiles": serial_suite["serial_profiles"],
        "compare_cases": compare_suite["compare_cases"],
        "negative_guards": neg_results,
    }


def _parse_trend_spec(spec: str) -> tuple[str, Path]:
    if "=" in spec:
        lbl, p_str = spec.split("=", 1)
        lbl = lbl.strip()
        p = Path(p_str.strip())
        return (lbl or p.stem), p
    p = Path(spec.strip())
    return p.stem, p


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-write NX789J MPSS acceptance verifier (Wave 6-17).")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--offline-fixture",
        choices=(
            "all",
            "series-all",
            "serial-all",
            "diff-all",
            "compare-all",
            "bundle-all",
            "trend-all",
            "healthy-resident",
            "dark-soak",
            "ssr-recovered",
            "dsds-active",
            "single-sim-skip",
            "handover-fallback",
            "v58-wave7-live",
            "v58-wave8-live",
            "v58-wave9-live",
        ),
        help="Run deterministic offline fixture verification (host CI).",
    )
    src.add_argument("--stdin", action="store_true", help="Read hw.nx789j_mpss_{m1,m2,verify_efs} capture from stdin.")
    src.add_argument("--m2-file", help="Path to captured hw.nx789j_mpss_m2 output file.")
    src.add_argument("--series-file", metavar="PATH", help="Path to multi-sample JSON/NDJSON/delimited MPSS capture.")
    src.add_argument("--series-stdin", action="store_true", help="Read multi-sample MPSS soak series from stdin.")
    src.add_argument("--serial-log", metavar="PATH", help="Path to read-only COM6 MPSS boot/SSR/IMS serial replay log.")
    src.add_argument("--serial-stdin", action="store_true", help="Read COM6 MPSS boot/SSR/IMS serial replay log from stdin.")
    src.add_argument("--compare", nargs=2, metavar=("BASE", "CUR"), help="Read-only cross-wave regression comparison of two MPSS JSON verdicts (`nx789j.mpss.diff.v1`, regression rc=2).")
    src.add_argument("--trend", nargs="+", metavar="[LABEL=]JSON", help="Read-only chronological multi-wave MPSS evolution trend ledger (`nx789j.mpss.trend.v1`, regression rc=2).")
    src.add_argument("--trend-dir", metavar="DIR", help="Read-only directory of chronological MPSS JSON verdicts auto-discovered in natural wave order (`nx789j.mpss.trend.v1`, regression rc=2).")
    src.add_argument("--verify-bundle", metavar="DIR", help="Read-only integrity/path-traversal/symlink/pure-LF/zero-CDN/zero-PII verifier for an exported MPSS archive bundle (fail rc=2).")
    src.add_argument("--com7", help="Serial port (e.g. COM7) for Coordinator's strictly read-only live verification.")

    ap.add_argument("--m1-file", help="Optional path to captured hw.nx789j_mpss_m1 output file.")
    ap.add_argument("--efs-rc", type=int, help="Optional integer output of hw.nx789j_mpss_verify_efs (0=CLEAN).")
    ap.add_argument("--com7-series", type=int, metavar="N", help="When used with --com7, collect N readonly soak samples (2..120).")
    ap.add_argument("--interval-ms", type=int, default=1000, help="Delay between --com7-series samples in ms (50..60000).")
    ap.add_argument("--hot-py", help="Explicit path to scripts/host/hot.py (for --com7 mode).")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout in seconds for --com7 mode.")
    ap.add_argument("--com7-retries", type=int, default=1, help="Retries (0..3) on transient COM7 busy/timeout errors.")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, also require bundle manifest and all embedded JSON verdicts to be PASS.")
    ap.add_argument("--verify-signed-inputs", action="store_true", help="With --trend-dir, verify every signed bundle subdir via verify_mpss_bundle() before ingestion (fail-closed rc=2 on tamper).")
    ap.add_argument(
        "--expect-profile",
        choices=VALID_PROFILES,
        default="any",
        help="Expected single-sample operational profile to enforce.",
    )
    ap.add_argument(
        "--series-profile",
        choices=VALID_SERIES_PROFILES,
        default="any",
        help="Expected multi-sample soak profile to enforce.",
    )
    ap.add_argument(
        "--serial-profile",
        choices=VALID_SERIAL_PROFILES,
        default="any",
        help="Expected COM6 serial replay profile to enforce.",
    )
    ap.add_argument("--max-ssr-delta", type=int, default=1, help="Max allowed new SSR crashes/restarts across a soak series.")
    ap.add_argument("--max-ssr-events", type=int, default=2, help="Max allowed bounded SSR recovery events in a serial log.")
    ap.add_argument("--max-ready-ms-reg", type=int, default=150, help="Max allowed MPSS boot ready_ms regression (ms) for --compare.")
    ap.add_argument("--json-out", help="Optional path to write the strict JSON verdict.")
    ap.add_argument("--csv-out", help="Optional path to write pure-LF RFC-4180 CSV ledger (for --trend / trend-all).")
    ap.add_argument("--report-html", help="Optional path to write standalone offline HTML diagnostic dashboard (inline SVG, pure LF).")
    ap.add_argument("--report-md", help="Optional path to write standalone GitHub-Flavored Markdown diagnostic report (pure LF).")
    ap.add_argument("--export-bundle", metavar="DIR", help="Optional directory to export tamper-evident *.diff.v1-compatible archive bundle (bundle_manifest.json + SHA256SUMS.txt).")
    args = ap.parse_args(argv)

    rep_series_rows: list[dict[str, Any]] | None = None
    rep_serial_tl: list[dict[str, Any]] | None = None
    bundle_extras: dict[str, dict[str, Any]] | None = None
    try:
        if args.offline_fixture:
            verdict = run_offline_suite(args.offline_fixture)
            if args.report_html or args.report_md or args.export_bundle:
                if args.offline_fixture in ("all", "series-all"):
                    demo_ser = verify_mpss_series(_make_series_fixture("ssr-recovery-transition"), series_profile="ssr-recovery-transition")
                    rep_series_rows = _extract_series_rows(demo_ser)
                if args.offline_fixture in ("all", "serial-all"):
                    demo_com6 = verify_mpss_serial_log(_make_serial_fixture("ssr-recovered"), serial_profile="ssr-recovered")
                    rep_serial_tl = demo_com6.get("timeline")
                if args.export_bundle and args.offline_fixture == "all":
                    bundle_extras = {
                        "mpss_series.json": run_offline_series_suite(),
                        "mpss_serial.json": run_offline_serial_suite(),
                        "mpss_diff.json": run_offline_compare_suite(),
                        "mpss_trend.json": run_offline_trend_suite(),
                    }
        elif args.verify_bundle:
            verdict = verify_mpss_bundle(Path(args.verify_bundle), require_pass=args.require_pass)
        elif args.trend:
            trend_entries: list[tuple[str, dict[str, Any]]] = []
            for spec in args.trend:
                lbl, jp = _parse_trend_spec(spec)
                trend_entries.append((lbl, json.loads(jp.read_text(encoding="utf-8"))))
            verdict = build_mpss_trend_ledger(trend_entries)
        elif args.trend_dir:
            verdict = build_mpss_trend_ledger(discover_trend_snapshots(Path(args.trend_dir), verify_signed_inputs=args.verify_signed_inputs))
        elif args.compare:
            b_path, c_path = Path(args.compare[0]), Path(args.compare[1])
            b_doc = json.loads(b_path.read_text(encoding="utf-8"))
            c_doc = json.loads(c_path.read_text(encoding="utf-8"))
            verdict = compare_mpss_verdicts(
                b_doc, c_doc, max_ready_ms_reg=args.max_ready_ms_reg,
                base_label=b_path.stem, cur_label=c_path.stem,
            )
        elif args.series_file:
            samples = parse_mpss_series_stream(Path(args.series_file).read_text(encoding="utf-8"))
            verdict = verify_mpss_series(samples, series_profile=args.series_profile, max_ssr_delta=args.max_ssr_delta)
        elif args.series_stdin:
            samples = parse_mpss_series_stream(sys.stdin.read())
            verdict = verify_mpss_series(samples, series_profile=args.series_profile, max_ssr_delta=args.max_ssr_delta)
        elif args.serial_log:
            raw_log = Path(args.serial_log).read_text(encoding="utf-8", errors="replace")
            verdict = verify_mpss_serial_log(raw_log, serial_profile=args.serial_profile, max_ssr_events=args.max_ssr_events)
        elif args.serial_stdin:
            verdict = verify_mpss_serial_log(sys.stdin.read(), serial_profile=args.serial_profile, max_ssr_events=args.max_ssr_events)
        elif args.stdin:
            em1, em2, eefs = extract_mpss_stream(sys.stdin.read())
            m1_txt = Path(args.m1_file).read_text(encoding="utf-8").strip() if args.m1_file else em1
            efs_rc = args.efs_rc if args.efs_rc is not None else eefs
            verdict = verify_mpss_snapshot(m1_txt, em2, efs_rc, expect_profile=args.expect_profile)
        elif args.m2_file:
            m2_txt = Path(args.m2_file).read_text(encoding="utf-8").strip()
            m1_txt = Path(args.m1_file).read_text(encoding="utf-8").strip() if args.m1_file else None
            verdict = verify_mpss_snapshot(m1_txt, m2_txt, args.efs_rc, expect_profile=args.expect_profile)
        elif args.com7_series is not None:
            verdict = run_com7_series(
                args.com7, args.com7_series, args.interval_ms, args.hot_py,
                args.series_profile, args.timeout, max_ssr_delta=args.max_ssr_delta,
                retries=args.com7_retries,
            )
        else:
            verdict = run_com7_live(
                args.com7, args.hot_py, args.expect_profile, args.timeout,
                retries=args.com7_retries,
            )
    except Exception as exc:
        err_schema = (
            BUNDLE_VERIFY_SCHEMA if args.verify_bundle
            else (
                TREND_SCHEMA if (args.trend or args.trend_dir)
                else (
                    DIFF_SCHEMA if args.compare
                    else (
                        SERIAL_SCHEMA if (args.serial_log or args.serial_stdin)
                        else (SERIES_SCHEMA if (args.series_file or args.series_stdin or args.com7_series is not None) else VERIFY_SCHEMA)
                    )
                )
            )
        )
        err_code = exc.error_code if isinstance(exc, Com7TransportError) else (
            "COM7_INVALID_INPUT" if args.com7 else "MPSS_VERIFIER_ERROR"
        )
        verdict = {
            "schema": err_schema,
            "verdict": "FAIL",
            "overall_pass": False,
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "error_code": err_code,
            "error": str(exc),
        }
        if isinstance(exc, Com7TransportError):
            verdict["com7_retries_used"] = exc.transport.get("retries_used", 0)
            verdict["com7_transport"] = exc.transport
        elif args.com7:
            verdict["com7_retries_used"] = 0
            verdict["com7_transport"] = {
                "port": str(args.com7),
                "retries_configured": int(args.com7_retries),
                "retries_used": 0,
                "attempts": 0,
                "transient_errors": 0,
            }
        out_s = _write_optional_outputs(
            verdict, args.json_out, args.report_html, args.report_md,
            series_rows=rep_series_rows, serial_timeline=rep_serial_tl,
            export_bundle_dir=args.export_bundle, bundle_extra_jsons=bundle_extras,
            csv_out=args.csv_out,
        )
        sys.stdout.write(out_s)
        return 2

    out_s = _write_optional_outputs(
        verdict, args.json_out, args.report_html, args.report_md,
        series_rows=rep_series_rows, serial_timeline=rep_serial_tl,
        export_bundle_dir=args.export_bundle, bundle_extra_jsons=bundle_extras,
        csv_out=args.csv_out,
    )
    sys.stdout.write(out_s)
    if verdict.get("verdict") == "PASS":
        return 0
    return 2 if (args.compare or args.verify_bundle or args.trend or args.trend_dir) else 1


if __name__ == "__main__":
    raise SystemExit(main())
