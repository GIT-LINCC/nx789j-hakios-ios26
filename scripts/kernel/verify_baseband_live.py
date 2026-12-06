#!/usr/bin/env python3
"""Zero-write readonly live & offline acceptance verifier for NX789J Cellular Baseband (Wave 6-8).

Strictly READ-ONLY: NEVER writes any sysctl, NEVER touches LUN 5 (/dev/block/sdf),
boot_b/vendor_boot_b, or flashes/reboots the device. Zero PII (enforces strict
fail-closed rejection if any IMEI/ICCID/IMSI/phone-number token appears).

Validates:
  - hw.nx789j_bb_qmi_stats: svc(...), ms(...), ims(...), a1pt(...), dsds(...), wk(...)
  - hw.nx789j_ipa_stats: en/st/ver/qmap/smmu/qmi/tx/rx/pdp/pdp1/gsi_irq/pdp1_gap/w6/w7/w8
  - Optional hw.nx789j_bb_stats & runtime policy sysctls (dsds_policy, irq_coalesce, ul_batch)

Modes:
  --offline-fixture <all|healthy-single-sim|healthy-dual-sim|volte-active|bulk-5g-upload|
                     qmap-fc-backpressure|dark-wake-volte|fail-storm-degraded|
                     fail-pii-leak|fail-missing-w8>
  --stdin [--expect-profile PROFILE] [--ipa-only] [--json]
  --qmi-stats-file PATH --ipa-stats-file PATH [--bb-stats-file PATH] [--expect-profile PROFILE]
  --com7 COM7 [--hot-py PATH] [--expect-profile PROFILE] [--json]

Exit codes:
  0 = PASS (all invariants & requested profile satisfied)
  2 = FAIL (schema, safety, zero-PII, or profile invariant violation)
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

VERIFY_SCHEMA = "nx789j.baseband.verify.v1"

READONLY_SYSCTL_CMD = (
    "sysctl hw.nx789j_bb_stats hw.nx789j_bb_qmi_stats hw.nx789j_ipa_stats "
    "hw.nx789j_bb_dsds_policy hw.nx789j_ipa_irq_coalesce hw.nx789j_ipa_ul_batch"
)

VALID_PROFILES = (
    "any",
    "healthy-single-sim",
    "healthy-dual-sim",
    "volte-active",
    "bulk-5g-upload",
    "qmap-fc-backpressure",
    "dark-wake-volte",
)

PII_KEY_RE = re.compile(r"\b(?:imei|iccid|imsi|msisdn|subscriber_id)\s*=", re.IGNORECASE)
PII_DIGITS_RE = re.compile(r"(?<![0-9A-Fa-fxX])(?:\d{15}|\d{19,20})(?![0-9A-Fa-f])")


def check_zero_pii(raw_text: str) -> list[str]:
    errs: list[str] = []
    if PII_KEY_RE.search(raw_text):
        errs.append("pii_leak_forbidden_key_token")
    if PII_DIGITS_RE.search(raw_text):
        errs.append("pii_leak_suspected_imei_imsi_or_iccid_digits")
    return errs


def parse_bb_stats(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for m in re.finditer(r"\b([a-z0-9_]+)=(-?\d+)\b", text):
        out[m.group(1)] = int(m.group(2))
    return out


def parse_qmi_stats(text: str) -> tuple[dict[str, Any], list[str]]:
    errs: list[str] = []
    parsed: dict[str, Any] = {}

    m_dsds = re.search(
        r"dsds\(p=(\d+),sim=0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+),srv=(\d+)/(\d+),"
        r"tgt=0x([0-9a-fA-F]+),t=(\d+),d=(\d+),em=(\d+)\)",
        text,
    )
    if not m_dsds:
        errs.append("qmi_missing_dsds_block")
    else:
        parsed["dsds"] = {
            "policy": int(m_dsds.group(1)),
            "sim_present_mask": int(m_dsds.group(2), 16),
            "sim_absent_mask": int(m_dsds.group(3), 16),
            "sub0_srv": int(m_dsds.group(4)),
            "sub1_srv": int(m_dsds.group(5)),
            "applied_mask": int(m_dsds.group(6), 16),
            "auto_4b_triggers": int(m_dsds.group(7)),
            "call_defer_cnt": int(m_dsds.group(8)),
            "sub1_emerg_obs": int(m_dsds.group(9)),
        }

    m_wk = re.search(r"wk\(v=(\d+),s=(\d+),dv=(\d+),g=(\d+)\)", text)
    if not m_wk:
        errs.append("qmi_missing_wk_block")
    else:
        parsed["wk"] = {
            "voice_ind_cnt": int(m_wk.group(1)),
            "wms_ind_cnt": int(m_wk.group(2)),
            "dark_voice_wakes": int(m_wk.group(3)),
            "dark_voice_gap_max_ms": int(m_wk.group(4)),
        }

    m_a1 = re.search(
        r"a1pt\(tx=(\d+),ok=(\d+),er=(\d+),e4n=(\d+),e4s=(\d+),e6=(\d+),4b=(\d+)\)",
        text,
    )
    if not m_a1:
        errs.append("qmi_missing_a1pt_block")
    else:
        parsed["a1pt"] = {
            "tx": int(m_a1.group(1)),
            "ok": int(m_a1.group(2)),
            "err": int(m_a1.group(3)),
            "e4_native": int(m_a1.group(4)),
            "e4_synth": int(m_a1.group(5)),
            "e6_tx": int(m_a1.group(6)),
            "nas_004b_tx": int(m_a1.group(7)),
        }

    m_ms = re.search(r"ms\(act=(\d+) id=0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+)", text)
    if not m_ms:
        errs.append("qmi_missing_ms_block")
    else:
        parsed["ms"] = {
            "act_registered": int(m_ms.group(1)),
            "iccid_valid_mask": int(m_ms.group(2), 16),
            "imsi_valid_mask": int(m_ms.group(3), 16),
        }

    return parsed, errs


def parse_ipa_stats(text: str) -> tuple[dict[str, Any], list[str]]:
    errs: list[str] = []
    parsed: dict[str, Any] = {}

    m_hdr = re.search(
        r"en=(\d+) st=(\d+) ver=0x([0-9a-fA-F]+) qmap=v(\d+) "
        r"smmu=(\d+)\(cb=(\d+),pg=(\d+)\) uc=(\d+) smp2p=(\d+)",
        text,
    )
    if not m_hdr:
        errs.append("ipa_missing_header_block")
    else:
        parsed["core"] = {
            "enabled": int(m_hdr.group(1)),
            "state": int(m_hdr.group(2)),
            "hw_ver": int(m_hdr.group(3), 16),
            "qmap_mode": int(m_hdr.group(4)),
            "smmu_ready": int(m_hdr.group(5)),
            "smmu_cb": int(m_hdr.group(6)),
            "smmu_mapped_pages": int(m_hdr.group(7)),
            "uc_ready": int(m_hdr.group(8)),
            "smp2p_ready": int(m_hdr.group(9)),
        }

    m_irq = re.search(r"irq\(g=(\d+),i=(\d+),err=0x([0-9a-fA-F]+)\)", text)
    if not m_irq:
        errs.append("ipa_missing_irq_block")
    else:
        parsed["irq"] = {
            "gsi_irqs": int(m_irq.group(1)),
            "ipa_irqs": int(m_irq.group(2)),
            "gsi_err_log": int(m_irq.group(3), 16),
        }

    m_txrx = re.search(
        r"tx\((\d+)/(\d+)B,d=(\d+)\) rx\((\d+)/(\d+)B,d=(\d+)\) ctrl\((\d+)/(\d+)\)",
        text,
    )
    if not m_txrx:
        errs.append("ipa_missing_tx_rx_block")
    else:
        parsed["traffic"] = {
            "tx_pkts": int(m_txrx.group(1)),
            "tx_bytes": int(m_txrx.group(2)),
            "tx_drops": int(m_txrx.group(3)),
            "rx_pkts": int(m_txrx.group(4)),
            "rx_bytes": int(m_txrx.group(5)),
            "rx_drops": int(m_txrx.group(6)),
            "qmap_ctrl_rx": int(m_txrx.group(7)),
            "qmap_ctrl_ack_tx": int(m_txrx.group(8)),
        }

    m_pdp1 = re.search(r"pdp1\(tx=(\d+)/(\d+)B,rx=(\d+)/(\d+)B\)", text)
    if not m_pdp1:
        errs.append("ipa_missing_pdp1_block")
    else:
        parsed["pdp1"] = {
            "tx_pkts": int(m_pdp1.group(1)),
            "tx_bytes": int(m_pdp1.group(2)),
            "rx_pkts": int(m_pdp1.group(3)),
            "rx_bytes": int(m_pdp1.group(4)),
        }

    m_girq = re.search(
        r"gsi_irq\(h=(\d+),a=(\d+),s=(\d+),sp=(\d+),un=(\d+),rec=(\d+)\) "
        r"rx_mb=(\d+) pdp1_gap\(max=(\d+),g60=(\d+)\)",
        text,
    )
    if not m_girq:
        errs.append("ipa_missing_gsi_irq_block")
    else:
        parsed["gsi_irq"] = {
            "hard_cnt": int(m_girq.group(1)),
            "attached": int(m_girq.group(2)),
            "storm": int(m_girq.group(3)),
            "spurious": int(m_girq.group(4)),
            "unarmed": int(m_girq.group(5)),
            "recoveries": int(m_girq.group(6)),
            "rx_ev_max_batch": int(m_girq.group(7)),
            "pdp1_gap_max_ms": int(m_girq.group(8)),
            "pdp1_gaps_gt60ms": int(m_girq.group(9)),
        }

    m_w6 = re.search(r"w6\(db=(\d+),mc=(\d+)/(\d+),csk=(\d+),ew=(\d+)\)", text)
    if not m_w6:
        errs.append("ipa_missing_w6_block")
    else:
        parsed["w6"] = {
            "db_batched_saved": int(m_w6.group(1)),
            "rx_mbuf_hits": int(m_w6.group(2)),
            "rx_mbuf_misses": int(m_w6.group(3)),
            "coalesce_skips": int(m_w6.group(4)),
            "enobufs_wakes": int(m_w6.group(5)),
        }

    m_w7 = re.search(
        r"w7\(b=(\d+)/(\d+)/(\d+),fc=(\d+)/(\d+)/(\d+),wm=(\d+),p1w=(\d+)/(\d+)/(\d+)\)",
        text,
    )
    if not m_w7:
        errs.append("ipa_missing_w7_block")
    else:
        parsed["w7"] = {
            "rx_batch_submits": int(m_w7.group(1)),
            "rx_batch_multi": int(m_w7.group(2)),
            "rx_batch_max_pkts": int(m_w7.group(3)),
            "fc_disable_rx": int(m_w7.group(4)),
            "fc_enable_rx": int(m_w7.group(5)),
            "fc_drops": int(m_w7.group(6)),
            "wm_throttles": int(m_w7.group(7)),
            "pdp1_wakes": int(m_w7.group(8)),
            "pdp1_wake_sig": int(m_w7.group(9)),
            "pdp1_wake_lat_max_ms": int(m_w7.group(10)),
        }

    m_w8 = re.search(r"w8\(ub=(\d+)/(\d+)/(\d+),vi=(\d+)\)", text)
    if not m_w8:
        errs.append("ipa_missing_w8_block")
    else:
        parsed["w8"] = {
            "ul_batches": int(m_w8.group(1)),
            "ul_db_saved": int(m_w8.group(2)),
            "ul_max_batch": int(m_w8.group(3)),
            "volte_imm": int(m_w8.group(4)),
        }

    return parsed, errs


def evaluate_snapshot(
    qmi_text: str | None,
    ipa_text: str | None,
    bb_text: str | None = None,
    expect_profile: str = "any",
    ipa_only: bool = False,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []

    raw_all = "\n".join(x for x in (bb_text, qmi_text, ipa_text) if x)
    errors.extend(check_zero_pii(raw_all))

    qmi_parsed: dict[str, Any] = {}
    ipa_parsed: dict[str, Any] = {}
    bb_parsed: dict[str, int] = {}

    if bb_text:
        bb_parsed = parse_bb_stats(bb_text)
        if bb_parsed.get("in_reset", 0) != 0:
            warnings.append("baseband_currently_in_reset")

    if not ipa_only:
        if not qmi_text:
            errors.append("missing_hw_nx789j_bb_qmi_stats")
        else:
            qmi_parsed, qerrs = parse_qmi_stats(qmi_text)
            errors.extend(qerrs)

    if not ipa_text:
        errors.append("missing_hw_nx789j_ipa_stats")
    else:
        ipa_parsed, ierrs = parse_ipa_stats(ipa_text)
        errors.extend(ierrs)

    # Core IPA invariants (apply whenever IPA block parsed)
    core = ipa_parsed.get("core", {})
    irq = ipa_parsed.get("irq", {})
    girq = ipa_parsed.get("gsi_irq", {})
    w7 = ipa_parsed.get("w7", {})
    w8 = ipa_parsed.get("w8", {})
    pdp1 = ipa_parsed.get("pdp1", {})

    if core:
        if core["enabled"] != 1:
            errors.append(f"ipa_not_enabled(en={core['enabled']})")
        if core["state"] != 4:
            errors.append(f"ipa_not_data_ready(st={core['state']})")
        if core["smmu_ready"] != 1:
            errors.append("ipa_smmu_not_ready")
        if core["hw_ver"] not in (0x18, 0x505):
            warnings.append(f"unexpected_ipa_hw_ver(0x{core['hw_ver']:x})")
    if irq and irq["gsi_err_log"] != 0:
        errors.append(f"ipa_gsi_err_log_nonzero(0x{irq['gsi_err_log']:x})")
    if girq:
        if girq["storm"] != 0:
            errors.append("gsi_irq_storm_guard_tripped")
        if girq["attached"] != 1:
            errors.append("gsi_irq_detached")
        if girq["pdp1_gaps_gt60ms"] > 0:
            warnings.append(f"volte_pdp1_rx_gaps_gt60ms={girq['pdp1_gaps_gt60ms']}")
    if w7:
        if w7["pdp1_wake_lat_max_ms"] > 500:
            errors.append(f"dark_volte_wake_latency_too_high({w7['pdp1_wake_lat_max_ms']}ms)")
        if w7["rx_batch_multi"] > w7["rx_batch_submits"]:
            errors.append("inconsistent_rx_batch_counters")
    if w8:
        if w8["ul_batches"] > 0 and w8["ul_db_saved"] < w8["ul_batches"]:
            errors.append("inconsistent_ul_batch_db_saved")

    # Core DSDS invariants
    dsds = qmi_parsed.get("dsds", {})
    wk = qmi_parsed.get("wk", {})
    if dsds:
        if dsds["policy"] > 4:
            errors.append(f"invalid_dsds_policy({dsds['policy']})")
        if dsds["sim_present_mask"] & dsds["sim_absent_mask"]:
            errors.append("corrupt_dsds_sim_masks_overlap")
        if dsds["policy"] == 1 and dsds["sim_present_mask"] == 1 and dsds["sim_absent_mask"] == 2:
            if dsds["applied_mask"] != 1 and dsds["call_defer_cnt"] == 0:
                errors.append(f"single_sim_dsds_not_armed(tgt=0x{dsds['applied_mask']:x})")

    # Profile-specific assertions
    if expect_profile == "healthy-single-sim":
        if dsds.get("sim_present_mask") != 1 or dsds.get("sim_absent_mask") != 2:
            errors.append("profile_single_sim_mask_mismatch")
        if dsds.get("applied_mask") != 1:
            errors.append("profile_single_sim_applied_mask_not_1")
    elif expect_profile == "healthy-dual-sim":
        if dsds.get("sim_present_mask") != 3:
            errors.append("profile_dual_sim_mask_mismatch")
        if dsds.get("applied_mask") not in (0, 3):
            errors.append("profile_dual_sim_unexpected_suppression")
    elif expect_profile == "volte-active":
        if pdp1.get("tx_pkts", 0) < 1 or pdp1.get("rx_pkts", 0) < 1:
            errors.append("profile_volte_no_pdp1_traffic")
        if w8.get("volte_imm", 0) < 1:
            errors.append("profile_volte_imm_zero")
        if girq.get("pdp1_gaps_gt60ms", 1) != 0:
            errors.append("profile_volte_rx_gap_gt60ms_present")
    elif expect_profile == "bulk-5g-upload":
        if w8.get("ul_batches", 0) < 1 or w8.get("ul_db_saved", 0) < 1:
            errors.append("profile_bulk_ul_batching_inactive")
        if w7.get("rx_batch_multi", 0) < 1:
            errors.append("profile_bulk_rx_batching_inactive")
    elif expect_profile == "qmap-fc-backpressure":
        if w7.get("fc_disable_rx", 0) < 1 or w7.get("fc_enable_rx", 0) < 1:
            errors.append("profile_qmap_fc_not_exercised")
        if w7.get("wm_throttles", 0) < 1:
            errors.append("profile_volte_wm_not_exercised")
    elif expect_profile == "dark-wake-volte":
        if wk.get("dark_voice_wakes", 0) < 1:
            errors.append("profile_dark_voice_wake_not_observed")
        if w7.get("pdp1_wake_sig", 0) < 1 or w7.get("pdp1_wake_lat_max_ms", 9999) > 100:
            errors.append("profile_dark_pdp1_sig_wake_failed")

    status = "PASS" if not errors else "FAIL"
    return {
        "schema": VERIFY_SCHEMA,
        "status": status,
        "profile": expect_profile,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": not any(e.startswith("pii_leak") for e in errors),
        "errors": errors,
        "warnings": warnings,
        "bb": bb_parsed,
        "qmi": qmi_parsed,
        "ipa": ipa_parsed,
    }


def split_combined_sysctl_text(raw: str) -> tuple[str | None, str | None, str | None]:
    bb_line: str | None = None
    qmi_line: str | None = None
    ipa_line: str | None = None
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("hw.nx789j_bb_qmi_stats:"):
            qmi_line = s.split(":", 1)[1].strip()
        elif s.startswith("hw.nx789j_ipa_stats:"):
            ipa_line = s.split(":", 1)[1].strip()
        elif s.startswith("hw.nx789j_bb_stats:"):
            bb_line = s.split(":", 1)[1].strip()
        elif "dsds(" in s and "svc(" in s and qmi_line is None:
            qmi_line = s
        elif "w6(" in s and "gsi_irq(" in s and ipa_line is None:
            ipa_line = s
        elif "bootstage=" in s and "qmux1_tx=" in s and bb_line is None:
            bb_line = s
    return bb_line, qmi_line, ipa_line


def _base_qmi(dsds: str, wk: str = "wk(v=0,s=0,dv=0,g=0)") -> str:
    return (
        "svc(wds=12/12/0 dms=8/8/0 nas=40/40/0 qos=0/0/0 wms=4/4/0 voi=6/6/0 "
        "uim=24/24/0 wda=2/2/0 pdc=4/4/0 dsd=2/2/0 bsp=6/6/0 vin=2/2/0 oth=0/0/0) "
        "ms(act=1 id=0x1/0x1 b001=1 b00c=1 a000=4 u20=2/0 u6e=1 "
        "wda20=1/0 wdsa2=2/0 wds20=2/0 wds2d=2/0 nas24=8 nas4d=12 dms2d=2 app=1/4 dad5561=1) "
        "ims(1007=1,a1=2,e4=2) wms20=1 nasmux(bind=2,e03=1,v=1) "
        f"a1pt(tx=2,ok=2,er=0,e4n=2,e4s=0,e6=1,4b=1) {dsds} {wk}"
    )


def _base_ipa(
    *,
    pdp1: str = "pdp1(tx=40/3200B,rx=40/3200B)",
    girq: str = "gsi_irq(h=128,a=1,s=0,sp=0,un=0,rec=0) rx_mb=24 pdp1_gap(max=22,g60=0)",
    irq: str = "irq(g=128,i=2,err=0x0)",
    w6: str = "w6(db=960,mc=2400/0,csk=14,ew=0)",
    w7: str = "w7(b=120/80/24,fc=0/0/0,wm=0,p1w=1/1/3)",
    w8: str = "w8(ub=32/224/8,vi=40)",
) -> str:
    return (
        "en=1 st=4 ver=0x18 qmap=v5 smmu=1(cb=28,pg=64) uc=1 smp2p=1 "
        f"qmi(reg=1,req=1,rsp=1,done=1,ind=1,fltr=2) flt(2/2) cmd(5/0) {irq} "
        "tx(2400/3200000B,d=0) rx(2400/3200000B,d=0) ctrl(2/2) "
        f"pdp(v4=0x1,v6=0x3,mtu=1500/1428/1500/1500) {pdp1} dad=1 "
        f"{girq} {w6} {w7} {w8}"
    )


OFFLINE_FIXTURES: dict[str, dict[str, Any]] = {
    "healthy-single-sim": {
        "expect_pass": True,
        "profile": "healthy-single-sim",
        "bb": "ready=1 in_reset=0 bootstage=2 servers=14 clients=18 ctl_reqs=32 local_handled=10 dropped=0 qmux1_tx=100 qmux1_rx=100 qmux2_tx=12 qmux2_rx=12",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        "ipa": _base_ipa(),
    },
    "healthy-dual-sim": {
        "expect_pass": True,
        "profile": "healthy-dual-sim",
        "bb": "ready=1 in_reset=0 bootstage=2 servers=14 clients=22 ctl_reqs=36 local_handled=12 dropped=0 qmux1_tx=140 qmux1_rx=140 qmux2_tx=16 qmux2_rx=16",
        "qmi": _base_qmi("dsds(p=1,sim=0x3/0x0,srv=2/2,tgt=0x3,t=1,d=0,em=0)"),
        "ipa": _base_ipa(),
    },
    "volte-active": {
        "expect_pass": True,
        "profile": "volte-active",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=1,em=0)", "wk(v=4,s=0,dv=1,g=12000)"),
        "ipa": _base_ipa(
            pdp1="pdp1(tx=180/14400B,rx=180/14400B)",
            girq="gsi_irq(h=240,a=1,s=0,sp=0,un=0,rec=0) rx_mb=16 pdp1_gap(max=24,g60=0)",
            w7="w7(b=200/110/16,fc=0/0/0,wm=3,p1w=1/1/4)",
            w8="w8(ub=18/90/8,vi=180)",
        ),
    },
    "bulk-5g-upload": {
        "expect_pass": True,
        "profile": "bulk-5g-upload",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        "ipa": _base_ipa(
            w6="w6(db=1800,mc=4096/0,csk=85,ew=0)",
            w7="w7(b=256/210/32,fc=0/0/0,wm=0,p1w=0/0/0)",
            w8="w8(ub=128/896/8,vi=0)",
        ),
    },
    "qmap-fc-backpressure": {
        "expect_pass": True,
        "profile": "qmap-fc-backpressure",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        "ipa": _base_ipa(
            w6="w6(db=640,mc=1200/0,csk=8,ew=12)",
            w7="w7(b=90/60/16,fc=3/3/12,wm=4,p1w=1/1/3)",
            w8="w8(ub=24/144/8,vi=64)",
        ),
    },
    "dark-wake-volte": {
        "expect_pass": True,
        "profile": "dark-wake-volte",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)", "wk(v=3,s=1,dv=2,g=45000)"),
        "ipa": _base_ipa(
            w7="w7(b=64/32/8,fc=0/0/0,wm=0,p1w=2/2/4)",
            w8="w8(ub=4/12/4,vi=20)",
        ),
    },
    "fail-storm-degraded": {
        "expect_pass": False,
        "profile": "any",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        "ipa": _base_ipa(
            irq="irq(g=500,i=2,err=0xdead)",
            girq="gsi_irq(h=500,a=0,s=1,sp=96,un=0,rec=3) rx_mb=8 pdp1_gap(max=180,g60=5)",
        ),
    },
    "fail-pii-leak": {
        "expect_pass": False,
        "profile": "any",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)") + " imei=351234567890123",
        "ipa": _base_ipa(),
    },
    "fail-missing-w8": {
        "expect_pass": False,
        "profile": "any",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        "ipa": _base_ipa(w8=""),
    },
}


def run_offline_fixtures(name: str, as_json: bool) -> int:
    targets = list(OFFLINE_FIXTURES.keys()) if name == "all" else [name]
    results: list[dict[str, Any]] = []
    all_ok = True
    for k in targets:
        fx = OFFLINE_FIXTURES[k]
        res = evaluate_snapshot(fx.get("qmi"), fx.get("ipa"), fx.get("bb"), expect_profile=fx["profile"])
        matched = (res["status"] == "PASS") == bool(fx["expect_pass"])
        res["fixture"] = k
        res["expect_pass"] = fx["expect_pass"]
        res["fixture_matched"] = matched
        if not matched:
            all_ok = False
        results.append(res)

    summary = {
        "schema": VERIFY_SCHEMA,
        "mode": "offline-fixture",
        "status": "PASS" if all_ok else "FAIL",
        "total": len(results),
        "matched": sum(1 for r in results if r["fixture_matched"]),
        "results": results,
    }
    if as_json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        for r in results:
            tag = "PASS" if r["fixture_matched"] else "FAIL"
            print(
                f"  [{tag}] fixture={r['fixture']:22s} verdict={r['status']:4s} "
                f"expect={'PASS' if r['expect_pass'] else 'FAIL':4s} errs={len(r['errors'])}"
            )
        print(f"BASEBAND_LIVE_VERIFY_FIXTURES_{summary['status']} ({summary['matched']}/{summary['total']})")
    return 0 if all_ok else 2


def run_com7_readonly(port: str, hot_py: str, profile: str, as_json: bool) -> int:
    cmd = [sys.executable, hot_py, "--port", port, "run", READONLY_SYSCTL_CMD]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        err_obj = {
            "schema": VERIFY_SCHEMA,
            "mode": "com7-readonly",
            "status": "FAIL",
            "errors": [f"com7_readonly_cmd_failed(rc={proc.returncode})"],
            "stderr": proc.stderr.strip()[:400],
        }
        print(json.dumps(err_obj, indent=2) if as_json else f"FAIL: {err_obj['errors'][0]}")
        return 2
    bb, qmi, ipa = split_combined_sysctl_text(proc.stdout)
    res = evaluate_snapshot(qmi, ipa, bb, expect_profile=profile)
    res["mode"] = "com7-readonly"
    print(json.dumps(res, indent=2, sort_keys=True) if as_json else f"VERDICT={res['status']} errors={res['errors']}")
    return 0 if res["status"] == "PASS" else 2


def main() -> int:
    ap = argparse.ArgumentParser(description="Zero-write readonly NX789J baseband telemetry verifier")
    ap.add_argument("--offline-fixture", choices=["all", *OFFLINE_FIXTURES.keys()])
    ap.add_argument("--stdin", action="store_true", help="Read combined sysctl lines from stdin")
    ap.add_argument("--qmi-stats-file", type=Path)
    ap.add_argument("--ipa-stats-file", type=Path)
    ap.add_argument("--bb-stats-file", type=Path)
    ap.add_argument("--com7", type=str, help="Read-only COM7 port (e.g. COM7)")
    ap.add_argument("--hot-py", type=str, default="tools/hot.py")
    ap.add_argument("--expect-profile", choices=VALID_PROFILES, default="any")
    ap.add_argument("--ipa-only", action="store_true", help="Validate hw.nx789j_ipa_stats only")
    ap.add_argument("--json", action="store_true", help="Emit machine-parseable JSON verdict")
    args = ap.parse_args()

    if args.offline_fixture:
        return run_offline_fixtures(args.offline_fixture, args.json)
    if args.com7:
        return run_com7_readonly(args.com7, args.hot_py, args.expect_profile, args.json)

    bb_t: str | None = None
    qmi_t: str | None = None
    ipa_t: str | None = None
    if args.stdin:
        bb_t, qmi_t, ipa_t = split_combined_sysctl_text(sys.stdin.read())
    if args.bb_stats_file:
        bb_t = args.bb_stats_file.read_text(encoding="utf-8").strip()
    if args.qmi_stats_file:
        qmi_t = args.qmi_stats_file.read_text(encoding="utf-8").strip()
    if args.ipa_stats_file:
        ipa_t = args.ipa_stats_file.read_text(encoding="utf-8").strip()

    if bb_t is None and qmi_t is None and ipa_t is None:
        ap.error("Specify one of --offline-fixture, --stdin, --com7, or --ipa-stats-file/--qmi-stats-file")

    res = evaluate_snapshot(qmi_t, ipa_t, bb_t, expect_profile=args.expect_profile, ipa_only=args.ipa_only)
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(f"BASEBAND_LIVE_VERIFY_{res['status']} profile={res['profile']} errors={res['errors']} warnings={res['warnings']}")
    return 0 if res["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
