#!/usr/bin/env python3
"""Zero-write automated acceptance verifier for NX789J SM8750 MPSS (Wave 6-8).

Strictly READ-ONLY: NEVER writes any sysctl, NEVER touches hw.nx789j_mpss_stop or
hw.nx789j_ipa_smoke, and NEVER writes LUN 5 (sdf) or any UFS/PMIC register.

Parses:
  - hw.nx789j_mpss_m1 (resident state, SSR bounded recovery, EFS verify rc, proxy drop,
    CE0 brackets, DMS/TFTP/DHMS/RMTFS/SSREQ/SERVREG, SUB 0 & SUB 1 IMS quiesce)
  - hw.nx789j_mpss_m2 (UIM/NAS zero-PII diagnostics + Wave 7 machine-parseable chk(...)
    self-check snapshot covering proxy-drop, sub1 quiesce, SSR, dark-idle & leak counts)
  - hw.nx789j_mpss_verify_efs (0 = CLEAN LUN 5 SHA-256 unchanged)

Emits a strict RFC 8259 JSON verdict (`schema="nx789j.mpss.verify.v1"`).

Modes:
  --offline-fixture <all|series-all|healthy-resident|dark-soak|ssr-recovered|dsds-active|single-sim-skip|handover-fallback>
  --stdin [--expect-profile PROFILE] [--m1-file PATH] [--m2-file PATH] [--efs-rc INT]
  --m2-file PATH [--m1-file PATH] [--efs-rc INT] [--expect-profile PROFILE]
  --series-file PATH [--series-profile PROFILE] [--max-ssr-delta N]
  --series-stdin [--series-profile PROFILE] [--max-ssr-delta N]
  --com7 COM7 [--com7-series N --interval-ms MS] [--hot-py PATH] [--expect-profile PROFILE] [--timeout SEC]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

VERIFY_SCHEMA = "nx789j.mpss.verify.v1"
SERIES_SCHEMA = "nx789j.mpss.series.v1"
SSR_TOTAL_CAP = 16

VALID_PROFILES = (
    "any",
    "healthy-resident",
    "dark-soak",
    "ssr-recovered",
    "dsds-active",
    "single-sim-skip",
    "handover-fallback",
)

VALID_SERIES_PROFILES = (
    "any",
    "dark-wake-cycle",
    "long-soak-dark",
    "ssr-recovery-transition",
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
    r"efs\(rdy=(?P<efs_rdy>\d+),vrc=(?P<efs_vrc>-?\d+)\)\s+"
    r"proxy\(held=0x(?P<proxy_held>[0-9a-fA-F]+),ho=(?P<proxy_ho>\d+),fb=(?P<proxy_fb>\d+),"
    r"dr=(?P<proxy_dr>\d+),ce0b=(?P<proxy_ce0b>\d+)\)"
)
RE_M1_DMS = re.compile(
    r"dms\(op=(?P<op>-?\d+)/(?P<op_name>[^,]+),tr=(?P<tr>\d+),p=(?P<polls>\d+),"
    r"off=0x(?P<off>[0-9a-fA-F]+),hwr=(?P<hwr>\d+)\)"
)
RE_M1_TFTP = re.compile(
    r"tftp\(rrq=(?P<rrq>\d+)/(?P<rrq_done>\d+),wrq=(?P<wrq>\d+)/(?P<wrq_done>\d+),"
    r"err=(?P<err>\d+),rej=(?P<rej>\d+),req=(?P<req>\d+),tx=(?P<tx_b>\d+)B,rx=(?P<rx_b>\d+)B\)"
)
RE_M1_DHMS = re.compile(
    r"dhms\(u=(?P<used_k>\d+)/(?P<arena_k>\d+)K,s=(?P<slabs>\d+),q=(?P<q>\d+),a=(?P<a>\d+),f=(?P<f>\d+)\)"
)
RE_M1_RMTFS = re.compile(
    r"rmtfs\(o=(?P<o>\d+),a=(?P<a>\d+),r=(?P<r_ops>\d+)/(?P<r_b>\d+)B,"
    r"w=(?P<w_ops>\d+)/(?P<w_b>\d+)B,e=(?P<errs>\d+)\)"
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

# Zero-PII detector: reject USIM AID hex, explicit IMSI/ICCID/IMEI/MSISDN labels, or 15+ digit subscriber IDs
RE_PII_PATTERNS = (
    ("usim_aid_hex", re.compile(r"a0000000(?:87|09|03|04|01|00)", re.IGNORECASE)),
    ("subscriber_label", re.compile(r"\b(?:imsi|iccid|imei|msisdn|aid)\s*[:=]", re.IGNORECASE)),
    ("long_digit_id", re.compile(r"(?<![0-9a-zA-Z_-])\d{15,20}(?![0-9a-zA-Z_-])")),
)


def _strip_sysctl_prefix(line: str, name: str | None = None) -> str:
    s = line.strip()
    m = re.match(r"^status=(-?\d+):\s*(.*)$", s)
    if m:
        st = int(m.group(1))
        if st != 0:
            raise ValueError(f"hot.py sysctl returned non-zero status={st}: {m.group(2)}")
        s = m.group(2).strip()
    if name and s.startswith(name + ":"):
        s = s[len(name) + 1:].strip()
    elif name and s.startswith(name + "="):
        s = s[len(name) + 1:].strip()
    else:
        m2 = re.match(r"^hw\.nx789j_mpss_(?:m1|m2|verify_efs)\s*[:=]\s*(.*)$", s)
        if m2:
            s = m2.group(1).strip()
    return s


def check_zero_pii(texts: list[str]) -> list[str]:
    hits: list[str] = []
    for txt in texts:
        if not txt:
            continue
        for label, pat in RE_PII_PATTERNS:
            if pat.search(txt):
                hits.append(label)
    return sorted(set(hits))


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
        out["tftp"] = {
            "rrq": int(tm.group("rrq")),
            "rrq_done": int(tm.group("rrq_done")),
            "wrq": int(tm.group("wrq")),
            "wrq_done": int(tm.group("wrq_done")),
            "err_tx": int(tm.group("err")),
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
    }


def parse_verify_efs(raw_line: str) -> int:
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
    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if (failed == 0 and passed > 0) else "FAIL",
        "readonly": True,
        "profile": profile,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "summary": {
            "m1_present": m1 is not None,
            "m2_present": m2 is not None,
            "efs_verify_rc": efs_rc if efs_rc is not None else (m1["efs"]["verify_rc"] if m1 else None),
            "chk": m2["chk"] if m2 else None,
            "state": m1["state"] if m1 else None,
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
        efs_ok = (m1["efs"]["ready"] == 1 and m1["efs"]["verify_rc"] == 0)
        add("m1_efs_shadow_clean", efs_ok,
            f"rdy={m1['efs']['ready']} vrc={m1['efs']['verify_rc']}")
        if efs_rc is not None:
            add("efs_rc_parity", efs_rc == m1["efs"]["verify_rc"],
                f"verify_efs={efs_rc} m1.vrc={m1['efs']['verify_rc']}")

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
        add("m1_m2_cross_source_parity", len(mismatches) == 0,
            "100% M1/M2 field parity" if not mismatches else ", ".join(mismatches))

    # 6. Profile-specific assertions
    if expect_profile == "dark-soak" and m2 is not None:
        chk = m2["chk"]
        add("profile_dark_soak_idle",
            chk["dark_backoff"] == 1 and chk["ipa_dark_idle"] == 1 and chk["leak"] == 0,
            f"dark={chk['dark_backoff']} ipm={chk['ipa_dark_idle']} leak={chk['leak']}")
    elif expect_profile == "ssr-recovered" and m2 is not None:
        chk = m2["chk"]
        add("profile_ssr_recovered",
            chk["ssr_total_restarts"] >= 1 and chk["ce0_brackets"] >= 1 and chk["proxy_held"] == 0 and chk["ok"] == 1,
            f"tot={chk['ssr_total_restarts']} ce0={chk['ce0_brackets']} hr={chk['ssr_healthy_resets']}")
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
        "crash": "clean",
    }
    if profile == "healthy-resident":
        pass
    elif profile == "dark-soak":
        cfg.update(up_s=14400, dark=1, ipm=1, glr=1, rmt_reaps=2, tftp_rst=1)
    elif profile == "ssr-recovered":
        cfg.update(up_s=920, ssr_c=2, ssr_r=1, ssr_tot=2, ssr_hr=1, dr=1, ce0=2, crash="recovered_prior_fatal")
    elif profile == "dsds-active":
        cfg.update(up_s=610, sub1_b=1, sub1_a=0, sub1_sk=0)
    elif profile == "single-sim-skip":
        cfg.update(up_s=310, sub1_b=-1, sub1_a=-1, sub1_sk=1)
    elif profile == "handover-fallback":
        cfg.update(up_s=500, ho=0, fb=1, dr=1)
    else:
        raise ValueError(f"Unknown offline fixture profile: {profile}")

    leak = cfg["glq"] + cfg["glf"] + cfg["glt"] + cfg["tftp_perr"]
    chk_ok = 1 if (cfg["proxy_held"] == 0 and cfg["sub1_short"] == "done" and leak == 0) else 0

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
        f"tftp{cfg['tftp_act']}/{cfg['tftp_perr']}/{cfg['tftp_rst']})"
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


def _validate_readonly_sysctl_name(sysctl_name: str) -> str:
    """Strictly enforce readonly sysctl allowlist (zero write / injection / stop / smoke risk)."""
    name = sysctl_name.strip()
    if "=" in name or " " in name or ";" in name or name not in READONLY_ALLOWED_SYSCTLS:
        raise ValueError(f"Refusing non-readonly sysctl query: {sysctl_name!r}")
    return name


def _run_readonly_com7_sysctl(
    hot_py: Path,
    port: str,
    sysctl_name: str,
    timeout_s: int,
    runner=subprocess.run,
) -> str:
    """Invoke `hot.py --port PORT sysctl NAME` with strictly NO value argument (100% read-only)."""
    safe_name = _validate_readonly_sysctl_name(sysctl_name)
    argv = [sys.executable, str(hot_py), "--port", port, "sysctl", safe_name]
    proc = runner(argv, capture_output=True, text=True, timeout=timeout_s)
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"COM7 readonly sysctl {safe_name} failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout.strip()


def run_com7_live(
    port: str,
    hot_py_arg: str | None,
    expect_profile: str,
    timeout_s: int,
    runner=subprocess.run,
) -> dict[str, Any]:
    """Read-only live capture over COM7 via hot.py `sysctl` (zero writes ever)."""
    hot_py = _find_hot_py(hot_py_arg)
    m1_out = _run_readonly_com7_sysctl(hot_py, port, "hw.nx789j_mpss_m1", timeout_s, runner=runner)
    m2_out = _run_readonly_com7_sysctl(hot_py, port, "hw.nx789j_mpss_m2", timeout_s, runner=runner)
    efs_out = _run_readonly_com7_sysctl(hot_py, port, "hw.nx789j_mpss_verify_efs", timeout_s, runner=runner)
    efs_rc = parse_verify_efs(efs_out)
    return verify_mpss_snapshot(m1_out, m2_out, efs_rc, expect_profile=expect_profile)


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
) -> dict[str, Any]:
    """Read-only multi-sample soak capture over COM7 via whitelisted hot.py `sysctl`."""
    if not (2 <= count <= 120):
        raise ValueError(f"--com7-series count must be in 2..120 (got {count})")
    if not (50 <= interval_ms <= 60000):
        raise ValueError(f"--interval-ms must be in 50..60000 (got {interval_ms})")
    hot_py = _find_hot_py(hot_py_arg)
    samples: list[dict[str, Any]] = []
    for idx in range(count):
        m1_out = _run_readonly_com7_sysctl(hot_py, port, "hw.nx789j_mpss_m1", timeout_s, runner=runner)
        m2_out = _run_readonly_com7_sysctl(hot_py, port, "hw.nx789j_mpss_m2", timeout_s, runner=runner)
        efs_out = _run_readonly_com7_sysctl(hot_py, port, "hw.nx789j_mpss_verify_efs", timeout_s, runner=runner)
        samples.append({
            "m1": m1_out,
            "m2": m2_out,
            "efs_rc": parse_verify_efs(efs_out),
            "ts_ms": idx * interval_ms,
        })
        if idx + 1 < count:
            sleeper(interval_ms / 1000.0)
    return verify_mpss_series(samples, series_profile=series_profile, max_ssr_delta=max_ssr_delta)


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
        frame_verdicts.append({
            "index": i,
            "verdict": fv["verdict"],
            "checks_passed": fv["checks_passed"],
            "checks_failed": fv["checks_failed"],
        })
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
    add("monotonic_lifecycle_counters", len(cnt_errs) == 0,
        "all lifetime counters non-decreasing" if not cnt_errs else ", ".join(cnt_errs[:8]))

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

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if (failed == 0 and passed > 0) else "FAIL",
        "readonly": True,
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
        "crash": "clean",
    }
    cfg.update(overrides)
    leak = cfg["glq"] + cfg["glf"] + cfg["glt"] + cfg["tftp_perr"]
    chk_ok = 1 if (cfg["proxy_held"] == 0 and cfg["sub1_short"] == "done" and leak == 0) else 0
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
        f"tftp{cfg['tftp_act']}/{cfg['tftp_perr']}/{cfg['tftp_rst']})"
    )
    return {"m1": m1, "m2": m2, "efs_rc": int(cfg["efs_vrc"]), "ts_ms": int(cfg["ts_ms"])}


def _make_series_fixture(profile: str) -> list[dict[str, Any]]:
    if profile == "dark-wake-cycle":
        return [
            _make_custom_frame(up_s=120, ts_ms=0, dark=0, ipm=0),
            _make_custom_frame(up_s=420, ts_ms=300000, dark=1, ipm=1),
            _make_custom_frame(up_s=1020, ts_ms=900000, dark=1, ipm=1, glr=1, rmt_reaps=1, tftp_rst=1),
            _make_custom_frame(up_s=1080, ts_ms=960000, dark=0, ipm=0, glr=1, rmt_reaps=1, tftp_rst=1),
            _make_custom_frame(up_s=1680, ts_ms=1560000, dark=1, ipm=1, glr=1, rmt_reaps=2, tftp_rst=1),
        ]
    if profile == "long-soak-dark":
        return [
            _make_custom_frame(up_s=600, ts_ms=0, dark=1, ipm=1),
            _make_custom_frame(up_s=1800, ts_ms=1200000, dark=1, ipm=1, rmt_reaps=1),
            _make_custom_frame(up_s=3000, ts_ms=2400000, dark=1, ipm=1, glr=1, rmt_reaps=2),
            _make_custom_frame(up_s=4200, ts_ms=3600000, dark=1, ipm=1, glr=1, rmt_reaps=2, tftp_rst=1),
        ]
    if profile == "ssr-recovery-transition":
        return [
            _make_custom_frame(up_s=200, ts_ms=0, dark=0, ipm=0, ssr_c=0, ssr_r=0, ssr_tot=0, ssr_hr=0, ce0=0),
            _make_custom_frame(up_s=500, ts_ms=300000, dark=1, ipm=1, ssr_c=0, ssr_r=0, ssr_tot=0, ssr_hr=0, ce0=0),
            _make_custom_frame(up_s=520, ts_ms=320000, dark=0, ipm=0, ssr_c=1, ssr_r=1, ssr_tot=1, ssr_hr=0, dr=1, ce0=1, crash="recovered_fatal"),
            _make_custom_frame(up_s=900, ts_ms=700000, dark=1, ipm=1, ssr_c=1, ssr_r=0, ssr_tot=1, ssr_hr=1, dr=1, ce0=1, crash="recovered_fatal"),
        ]
    raise ValueError(f"Unknown series fixture profile: {profile}")


def run_offline_series_suite() -> dict[str, Any]:
    series_results: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0

    for prof in ("dark-wake-cycle", "long-soak-dark", "ssr-recovery-transition"):
        frames = _make_series_fixture(prof)
        # Round-trip through delimited text AND NDJSON parsers to validate both wire encodings
        ndjson = "\n".join(json.dumps(f, separators=(",", ":")) for f in frames) + "\n"
        parsed = parse_mpss_series_stream(ndjson)
        res = verify_mpss_series(parsed, series_profile=prof)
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
        "mode": "offline-fixture-series-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "series": series_results,
        "negative_guards": neg_results,
    }


def run_offline_suite(fixture: str) -> dict[str, Any]:
    if fixture == "series-all":
        return run_offline_series_suite()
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
            out = "status=0: " + _strip_sysctl_prefix(m1_ok, name)
        elif name == "hw.nx789j_mpss_m2":
            out = "status=0: " + _strip_sysctl_prefix(m2_ok, name)
        elif name == "hw.nx789j_mpss_verify_efs":
            out = f"status=0: {efs_ok}"
        else:
            raise AssertionError(f"Unexpected sysctl queried: {name}")
        return subprocess.CompletedProcess(argv, 0, stdout=out + "\n", stderr="")

    mock_hot = Path(__file__).resolve()  # dummy existing file for mock runner
    com7_res = run_com7_live("COM7", str(mock_hot), "dark-soak", 5, runner=mock_runner)
    com7_ok = (
        com7_res["verdict"] == "PASS"
        and len(mock_cmds) == 3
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
    ]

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

    # Negative readonly guard check: non-whitelisted / write sysctls MUST raise ValueError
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-write NX789J MPSS acceptance verifier (Wave 6-9).")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--offline-fixture",
        choices=("all", "series-all", "healthy-resident", "dark-soak", "ssr-recovered", "dsds-active", "single-sim-skip", "handover-fallback"),
        help="Run deterministic offline fixture verification (host CI).",
    )
    src.add_argument("--stdin", action="store_true", help="Read hw.nx789j_mpss_{m1,m2,verify_efs} capture from stdin.")
    src.add_argument("--m2-file", help="Path to captured hw.nx789j_mpss_m2 output file.")
    src.add_argument("--series-file", metavar="PATH", help="Path to multi-sample JSON/NDJSON/delimited MPSS capture.")
    src.add_argument("--series-stdin", action="store_true", help="Read multi-sample MPSS soak series from stdin.")
    src.add_argument("--com7", help="Serial port (e.g. COM7) for Coordinator's strictly read-only live verification.")

    ap.add_argument("--m1-file", help="Optional path to captured hw.nx789j_mpss_m1 output file.")
    ap.add_argument("--efs-rc", type=int, help="Optional integer output of hw.nx789j_mpss_verify_efs (0=CLEAN).")
    ap.add_argument("--com7-series", type=int, metavar="N", help="When used with --com7, collect N readonly soak samples (2..120).")
    ap.add_argument("--interval-ms", type=int, default=1000, help="Delay between --com7-series samples in ms (50..60000).")
    ap.add_argument("--hot-py", help="Explicit path to scripts/host/hot.py (for --com7 mode).")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout in seconds for --com7 mode.")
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
    ap.add_argument("--max-ssr-delta", type=int, default=1, help="Max allowed new SSR crashes/restarts across a soak series.")
    ap.add_argument("--json-out", help="Optional path to write the strict JSON verdict.")
    args = ap.parse_args(argv)

    try:
        if args.offline_fixture:
            verdict = run_offline_suite(args.offline_fixture)
        elif args.series_file:
            samples = parse_mpss_series_stream(Path(args.series_file).read_text(encoding="utf-8"))
            verdict = verify_mpss_series(samples, series_profile=args.series_profile, max_ssr_delta=args.max_ssr_delta)
        elif args.series_stdin:
            samples = parse_mpss_series_stream(sys.stdin.read())
            verdict = verify_mpss_series(samples, series_profile=args.series_profile, max_ssr_delta=args.max_ssr_delta)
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
            )
        else:
            verdict = run_com7_live(args.com7, args.hot_py, args.expect_profile, args.timeout)
    except Exception as exc:
        verdict = {
            "schema": SERIES_SCHEMA if (args.series_file or args.series_stdin or args.com7_series is not None) else VERIFY_SCHEMA,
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
