#!/usr/bin/env python3
"""Automated Slot A retry=1 flash & cold-boot silicon acceptance for NX789J Baseband M3 (bb-m3).

Workflow (mirrors auto_flash_bb_m2.py; NEVER touches Slot B or LUN 5 writes):
  0. Pre-flight verification of L:\\hakios-artifacts\\nx789j\\baseband\\bb-m3\\vendor_boot.img
     + vendor_boot.img.sha256 + boot.img + payload.json + manifest.json + embedded XNUP entries.
     (--dry-run / --self-test stops cleanly here without touching COM6/COM7/ADB/fastboot!)
  1. Trigger reboot from iOS -> Android Slot B via COM7 hotd (or proceed directly if already on ADB).
  2. Wait for Android Slot B ADB online (sys.boot_completed=1).
  3. Deploy ONLY onto Slot A via run_stage1_trial.py (single-trial retry=1 + --boot-b-sha guard).
  4. Start background COM6 (QUD) kernel logger immediately and wait for cold-booted iOS 26.6.2 COM7.
  5. Run full M3 native CommCenter + M2/M1 baseline + non-regression acceptance (saving logs to
     L:\\hakios-artifacts\\nx789j\\baseband\\bb-m3\\run-<timestamp>\\):
       a. Boot sanity (`nxlog-id=bbm3`, `bb_efs=1`, `mpss_probe=6`, `bb=1`, `bb_fake_boot`, `bb_ipa`)
          + `/var` write/read/fsync/delete regression check + EFS gate `denied == 0`.
       b. M3-1 Early-boot kernel publication:
            - `HakiosBaseband: published N/M services` before PID 1 (`IODeviceTree:/baseband` present)
            - `pdp_ip0..3` attached & `hw.nx789j_ipa_stats` (`en=1`) when `bb_ipa=1`
       c. M3-2 CommCenter stability & libredwood26_bb.dylib injection:
            - Dual-sample `ps` over observation window confirms `/redwood/bin/CommCenter` alive
              under `_wireless` with stable PID (no crash-loop) and zero new CommCenter crash logs
            - `/tmp/hakios_bb26.log` / COM6 confirms `Fake Boot` (`shouldBoot 1 -> 0`) and
              `UseAPMediaStack=true` (`ap_media=1`)
       d. M3-3 Virtual bridge & QMUX health:
            - `AppleBaseband` / `AppleBasebandPCIControl (bootstage=2)` / `qmux1`/`qmux2` opened
            - QMUX clients > 0 & BSP `0xb001`/`0xb00c` without fatal errors, zero `AudioSession_ResetModem`
       e. M3-4 Cellular interface & privacy-safe telemetry:
            - `ifconfig pdp_ip0` present when `bb_ipa=1`
            - All saved logs & summaries scrubbed/asserted ZERO plaintext IMEI/ICCID/IMSI/raw-AID
       f. M1/M2 baseline + ordered shutdown (`EFS LUN5 verify (shutdown): CLEAN`, `verify_efs == 0`)
          + non-regression smoke (ADSP playback, Wi-Fi `en0`, Camera `cam3ad` + `spectra_test`)
          + cleanup `/private/var/tmp/bbm3*`.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
HOST_SCRIPTS = REPO / "scripts/host"
RUN_STAGE1_TRIAL = HOST_SCRIPTS / "run_stage1_trial.py"
UNIXNU_SCRIPTS = Path(r"H:\UniXNU\scripts")

DEFAULT_TRIAL_DIR = Path(r"L:\hakios-artifacts\nx789j\baseband\bb-m3")
DEFAULT_BOOT_B_SHA = "eb3f58e1cef43ced6b940b7d205f6d05a2d80eb0338c4317ac15af1f5a768639"
VENDOR_BOOT_BYTES = 100_663_296
LOADER_CMDLINE_PREFIX_SM8750 = 75
BOOT_LINE_LENGTH = 1024

TERMINAL_M1_STATES = {
    "m1_online_stopped",
    "m1_stopped",
    "ssr_exhausted",
    "dadampss_conflict",
    "mem_conflict",
    "no_lowdma",
    "lowdma_small",
    "rmtfs_mem_oob",
    "memshare_oob",
    "oom",
    "no_fat16",
    "already_ran",
}

PRIVACY_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("imei_label", re.compile(r"\bimei\s*[:=]\s*\d{14,16}\b", re.IGNORECASE)),
    ("imsi_label", re.compile(r"\bimsi\s*[:=]\s*\d{14,16}\b", re.IGNORECASE)),
    ("iccid_label", re.compile(r"\biccid\s*[:=]\s*\d{18,22}\b", re.IGNORECASE)),
    ("aid_hex_label", re.compile(r"\baid\s*[:=]\s*[0-9a-fA-F]{8,}\b", re.IGNORECASE)),
    ("imsi_15digit", re.compile(r"\b(?:460|204|310|311|234|262|440|450)\d{12}\b")),
    ("imei_15digit", re.compile(r"\b(?:35|86)\d{13}\b")),
    ("iccid_18_20digit", re.compile(r"\b89\d{16,18}\b")),
    ("usim_aid_hex", re.compile(r"\ba000000087[0-9a-fA-F]{8,}\b", re.IGNORECASE)),
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def parse_xnup(blob: bytes) -> dict[str, tuple[int, str, bytes]]:
    magic, size = struct.unpack_from("<II", blob, 0)
    if magic != 0x50554E58:
        raise ValueError(f"Bad XNUP magic: {magic:#x}")
    pos = 8
    entries: dict[str, tuple[int, str, bytes]] = {}
    while pos + 24 <= 8 + size:
        raw_name, esz, _ = struct.unpack_from("<16sII", blob, pos)
        name = raw_name.split(b"\x00", 1)[0].decode("latin1")
        pos += 24
        if not name:
            break
        data = blob[pos : pos + esz]
        entries[name] = (esz, hashlib.sha256(data).hexdigest().lower(), data)
        pos += (esz + 15) & ~15
    return entries


def parse_bootarg_int(bootargs: str, key: str, default: int) -> int:
    m = re.search(rf"(?:^|\s){re.escape(key)}=(\d+)(?:\s|$)", bootargs)
    return int(m.group(1)) if m else default


def redact_cellular_pii(text: str) -> str:
    """Scrub any accidental plaintext IMEI/ICCID/IMSI/USIM-AID before persisting diagnostic logs."""
    out = text
    out = re.sub(r"(\b(?:imei|imsi|iccid)\s*[:=]\s*)[0-9A-Fa-f]{8,22}\b", r"\1<REDACTED>", out, flags=re.IGNORECASE)
    out = re.sub(r"(\baid\s*[:=]\s*)[0-9A-Fa-f]{8,}\b", r"\1<REDACTED>", out, flags=re.IGNORECASE)
    out = re.sub(r"\b89\d{16,18}\b", "<REDACTED_ICCID>", out)
    out = re.sub(r"\b(?:460|204|310|311|234|262|440|450)\d{12}\b", "<REDACTED_IMSI>", out)
    out = re.sub(r"\b(?:35|86)\d{13}\b", "<REDACTED_IMEI>", out)
    out = re.sub(r"\ba000000087[0-9a-fA-F]{8,}\b", "<REDACTED_AID>", out, flags=re.IGNORECASE)
    return out


def flush_text(path: Path, text: str, *, redact: bool = False) -> str:
    """Immediately persist text (optionally PII-redacted) to disk with flush + fsync."""
    safe = redact_cellular_pii(text) if redact else text
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(safe)
        fh.flush()
        os.fsync(fh.fileno())
    return safe


def flush_json(path: Path, obj: Any) -> None:
    """Immediately persist JSON object to disk with flush + fsync."""
    flush_text(path, json.dumps(obj, indent=2) + "\n", redact=False)


def append_line_flushed(path: Path, line: str, *, redact: bool = False) -> None:
    """Immediately append one line (optionally PII-redacted) to disk with flush + fsync."""
    safe = redact_cellular_pii(line) if redact else line
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(safe + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def check_m3_privacy_clean(texts: list[str]) -> tuple[bool, list[str]]:
    """Verify saved M3 status telemetry contains ZERO plaintext IMEI/ICCID/IMSI/raw-AID."""
    violations: list[str] = []
    for text in texts:
        if not text:
            continue
        for label, pat in PRIVACY_FORBIDDEN_PATTERNS:
            if pat.search(text):
                violations.append(label)
    return (len(violations) == 0), sorted(set(violations))


def parse_commcenter_ps(ps_out: str) -> dict[str, Any]:
    """Extract CommCenter user, PID, and command from `ps aux` or `ps -Ao user,pid,comm,args`."""
    for ln in ps_out.splitlines():
        s = ln.strip()
        if not s or "grep" in s or "CommCenterHelper" in s:
            continue
        if re.search(r"(?:^|/|\s)CommCenter(?:\s|$)", s):
            parts = s.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return {
                    "found": True,
                    "user": parts[0],
                    "pid": int(parts[1]),
                    "line": s,
                }
    return {"found": False, "user": None, "pid": None, "line": ""}


def parse_d4_1_observability(
    bb26_log: str,
    overlay_plist_out: str,
    cc_oslog_out: str,
) -> dict[str, Any]:
    """Parse non-invasive D4-1 AP Media Stack runtime observability anchors (non-blocking if SIM-less)."""
    ims_patch_counts = [int(m.group(1)) for m in re.finditer(r"patched IMSConfig plist\b[^\n]*\bcount=(\d+)", bb26_log)]
    ims_patch_lines = len(re.findall(r"patched IMSConfig plist\b", bb26_log))
    ims_patched_count = max(ims_patch_counts) if ims_patch_counts else ims_patch_lines
    should_ap_hits = len(re.findall(r"hakios-bb:\s+shouldUseAPMediaStack\(", bb26_log))

    overlay_files = len(re.findall(r"^===\s+.*\.plist\s+===$", overlay_plist_out, re.MULTILINE))
    overlay_enable_ap_true = len(
        re.findall(r'"?EnableAPOnlyMode"?\s*(?:=>|=)\s*(?:1|true|YES)\b|<key>EnableAPOnlyMode</key>\s*<true\s*/>', overlay_plist_out, re.IGNORECASE)
    )
    overlay_enable_ap_false = len(
        re.findall(r'"?EnableAPOnlyMode"?\s*(?:=>|=)\s*(?:0|false|NO)\b|<key>EnableAPOnlyMode</key>\s*<false\s*/>', overlay_plist_out, re.IGNORECASE)
    )
    overlay_use_ap_true = len(
        re.findall(r'"?UseAPMediaStack"?\s*(?:=>|=)\s*(?:1|true|YES)\b|<key>UseAPMediaStack</key>\s*<true\s*/>', overlay_plist_out, re.IGNORECASE)
    )

    using_bb_0 = len(re.findall(r"Updating usingBaseband to\s+(?:0|false|NO)\b", cc_oslog_out, re.IGNORECASE))
    using_bb_1 = len(re.findall(r"Updating usingBaseband to\s+(?:1|true|YES)\b", cc_oslog_out, re.IGNORECASE))
    rtp_avc = len(re.findall(r"\bkRTPStackTypeAVC\b", cc_oslog_out))
    rtp_baseband = len(re.findall(r"\bkRTPStackTypeBaseband\b", cc_oslog_out))
    cb_sig_fail = len(re.findall(r"VerifyCarrierBundleSignature[^\n]*(?:fail|error|invalid)", cc_oslog_out, re.IGNORECASE))

    return {
        "ims_config_patched_count": ims_patched_count,
        "should_use_ap_media_hits": should_ap_hits,
        "overlay_plist_files_sampled": overlay_files,
        "overlay_enable_ap_only_true": overlay_enable_ap_true,
        "overlay_enable_ap_only_false": overlay_enable_ap_false,
        "overlay_use_ap_media_true": overlay_use_ap_true,
        "commcenter_using_baseband_0": using_bb_0,
        "commcenter_using_baseband_1": using_bb_1,
        "iptelephony_rtp_avc": rtp_avc,
        "iptelephony_rtp_baseband": rtp_baseband,
        "carrier_bundle_sig_failures": cb_sig_fail,
    }


def evaluate_m3_acceptance(
    *,
    bootargs: str,
    combined_log: str,
    bb26_log: str,
    ps_sample1: str,
    ps_sample2: str,
    ioreg_dt_out: str,
    ioreg_bb_out: str,
    ipa_stats_str: str,
    ifconfig_pdp0_out: str,
    cc_crash_files: list[str],
    m2_poll_history: list[str],
    bb_bridge_stats_str: str = "",
    overlay_plist_out: str = "",
    cc_oslog_out: str = "",
) -> dict[str, Any]:
    """Pure offline-testable evaluator for all 4 M3 native CommCenter acceptance suites."""
    bb_ipa = parse_bootarg_int(bootargs, "bb_ipa", 0)
    bb_fake_boot = parse_bootarg_int(bootargs, "bb_fake_boot", 1)
    bb_ap_media = parse_bootarg_int(bootargs, "bb_ap_media", 1)

    # Suite 1: Early-boot HakiosBaseband + IODeviceTree:/baseband + pdp_ip0..3
    m_pub = re.search(
        r"HakiosBaseband:\s+published\s+(\d+)/(\d+)\s+services\s+\(fake_boot=(\d+)\s+bootstage=(\d+)",
        combined_log,
    )
    pub_ok = False
    pub_count = (0, 0)
    pub_bootstage = -1
    if m_pub:
        got_n, exp_n, fb_v, bs_v = int(m_pub.group(1)), int(m_pub.group(2)), int(m_pub.group(3)), int(m_pub.group(4))
        pub_count = (got_n, exp_n)
        pub_bootstage = bs_v
        pub_ok = (got_n == exp_n and exp_n >= 22 and fb_v == bb_fake_boot and (bb_fake_boot == 0 or bs_v == 2))

    # Check early-boot order if PID 1 banner is also present in COM6
    pub_pos = m_pub.start() if m_pub else -1
    m_pid1 = re.search(r"bsd_init:.*init|the iOS root volume on /dev/|redwood_switch_root", combined_log)
    before_pid1_ok = True if (pub_pos >= 0 and (m_pid1 is None or pub_pos < m_pid1.start())) else False

    dt_baseband_ok = (
        ("HakiosBaseband: / not found in IODeviceTree" not in combined_log)
        and (
            bool(re.search(r"\bbaseband\b", ioreg_dt_out))
            or (pub_ok and ioreg_dt_out.strip() == "")
        )
    )

    ipa_boot_ok = True
    if bb_ipa == 1:
        ipa_boot_ok = (
            bool(re.search(r"ipa-v55:\s+boot_init enabled", combined_log))
            or ("en=1 " in ipa_stats_str and "pdp(" in ipa_stats_str)
        )

    # Suite 2: CommCenter process stability (_wireless, stable PID, zero crashes) & inject_bb26 hooks
    ps1 = parse_commcenter_ps(ps_sample1)
    ps2 = parse_commcenter_ps(ps_sample2)
    cc_user_ok = ps1["user"] in ("_wireless", "263") and ps2["user"] in ("_wireless", "263")
    cc_pid_stable = ps1["found"] and ps2["found"] and (ps1["pid"] == ps2["pid"])
    cc_no_crash = len(cc_crash_files) == 0
    cc_proc_ok = cc_user_ok and cc_pid_stable and cc_no_crash

    inj_all = bb26_log + "\n" + combined_log
    inj_init_ok = bool(re.search(r"hakios-bb:\s+init proc=CommCenter\b", inj_all))
    inj_fake_boot_ok = (
        True if bb_fake_boot == 0 else bool(re.search(r"hakios-bb:\s+capabilities::abs::shouldBoot\s+[01]\s*->\s*0\b", inj_all))
    )
    inj_ap_media_ok = (
        True if bb_ap_media == 0 else (
            bool(re.search(r"hakios-bb:\s+init proc=CommCenter[^\n]*\bap_media=1\b", inj_all))
            or ("patched IMSConfig plist" in inj_all)
            or ("hakios-bb: shouldUseAPMediaStack(" in inj_all)
            or ("forced UseAPMediaStack=true" in inj_all)
        )
    )
    inj_ok = inj_init_ok and inj_fake_boot_ok and inj_ap_media_ok
    d4_1_obs = parse_d4_1_observability(bb26_log, overlay_plist_out, cc_oslog_out)

    # Suite 3: Virtual bridge & QMUX health
    bridge_all = ioreg_bb_out + "\n" + bb_bridge_stats_str + "\n" + combined_log
    has_bb_svcs = (
        ("AppleBaseband" in bridge_all and "AppleBasebandPCIControl" in bridge_all)
        or pub_ok
    )
    has_bootstage2 = (
        bool(re.search(r"bootstage\s*=\s*2\b", bridge_all))
        or ('"bootstage" = 2' in ioreg_bb_out)
        or pub_bootstage == 2
    )
    has_qmux_activity = (
        bool(re.search(r"\bqmux[12]\b", bridge_all))
        or bool(re.search(r"\bclients=[1-9]\d*\b", bridge_all))
        or bool(re.search(r"BSP\s+0xb00[1c]|CTL\s+ALLOC_CID|qrtr.*0x41[0-5][0-9a-f]", bridge_all, re.IGNORECASE))
    )
    fatal_match = re.search(
        r"QMUX FATAL|BSP[^\n]*FATAL|AudioSession_ResetModem|BVCanPublishBasebandVoice:\s*YES",
        bridge_all,
    )
    bridge_ok = has_bb_svcs and has_bootstage2 and has_qmux_activity and (fatal_match is None)

    # Suite 4: Cellular interface pdp_ip0 & zero-privacy-leak guard
    pdp0_ok = True if bb_ipa == 0 else (
        bool(re.search(r"^pdp_ip0:", ifconfig_pdp0_out, re.MULTILINE))
        and ("POINTOPOINT" in ifconfig_pdp0_out or "mtu " in ifconfig_pdp0_out)
    )
    privacy_clean, privacy_violations = check_m3_privacy_clean(
        m2_poll_history + [ipa_stats_str, bb_bridge_stats_str, redact_cellular_pii(bb26_log)]
    )

    return {
        "bb_ipa": bb_ipa,
        "bb_fake_boot": bb_fake_boot,
        "bb_ap_media": bb_ap_media,
        "m3_early_boot_services": pub_ok and before_pid1_ok and dt_baseband_ok,
        "m3_ipa_boot_ok": ipa_boot_ok,
        "m3_commcenter_stable": cc_proc_ok,
        "m3_inject_bb26_ok": inj_ok,
        "m3_bridge_qmux_ok": bridge_ok,
        "m3_pdp_ip0_ok": pdp0_ok,
        "m3_privacy_clean": privacy_clean,
        "d4_1_observability": d4_1_obs,
        "details": {
            "published_services": f"{pub_count[0]}/{pub_count[1]}",
            "published_before_pid1": before_pid1_ok,
            "published_bootstage": pub_bootstage,
            "dt_baseband_ok": dt_baseband_ok,
            "cc_ps1": ps1,
            "cc_ps2": ps2,
            "cc_crash_files": cc_crash_files,
            "inj_init_ok": inj_init_ok,
            "inj_fake_boot_ok": inj_fake_boot_ok,
            "inj_ap_media_ok": inj_ap_media_ok,
            "bridge_fatal": fatal_match.group(0) if fatal_match else None,
            "privacy_violations": privacy_violations,
        },
    }


def run_offline_self_test() -> None:
    """Comprehensive offline self-test for all 4 M3 acceptance suites + PII redaction."""
    ba = "rd=md0 nxlog-id=bbm3 bb_efs=1 mpss_probe=6 bb=1 bb_ipa=1 bb_fake_boot=1 bb_ap_media=1 mpss_keep=0 mpss_probe_timeout=240"
    com6_ok = (
        "HakiosBaseband: published 23/23 services (fake_boot=1 bootstage=2 ipa_ep=2/1)\n"
        "ipa-v55: boot_init enabled (bb_ipa=1, pdp_ip0..3 attached)\n"
        "-- the iOS root volume on /dev/disk0s1 as the root --\n"
        "mpss-m1: QRTR NEW_SERVER svc=0x02 inst=0x0 node=0 port=15\n"
    )
    bb26_ok = (
        "hakios-bb: init proc=CommCenter pid=42 fake_boot=1 ap_media=1 block_resets=0 no_reset_panic=1\n"
        "hakios-bb: capabilities::abs::shouldBoot 1 -> 0 (flag=0x1ed0aa4ca guard=0x1ed0aa560)\n"
        "hakios-bb: patched IMSConfig plist (src=dictAfterMergingPlistsAtPath count=1 EnableAPOnlyMode=true UseAPMediaStack=true)\n"
        "hakios-bb: patched IMSConfig plist (src=CFPropertyListCreateWithData count=2 EnableAPOnlyMode=true UseAPMediaStack=true)\n"
        "hakios-bb: shouldUseAPMediaStack(wifi=0 apOnly=0 cs=0) -> 1 (count=1)\n"
    )
    overlay_ok = (
        "=== /private/var/wireless/Library/Carrier Bundles/Overlay/Unicom_cn+65.0.plist ===\n"
        '  "EnableAPOnlyMode" => 1\n'
        '  "UseAPMediaStack" => 1\n'
    )
    cc_oslog_ok = (
        "CommCenter: #I Updating usingBaseband to 0\n"
        "CommCenter: starting RTPManager with stack: kRTPStackTypeAVC\n"
    )
    ps_ok = (
        "USER   PID  %CPU %MEM COMMAND\n"
        "_wireless 42 0.2 1.1 /redwood/bin/CommCenter\n"
        "_wireless 55 0.0 0.2 /System/Library/PrivateFrameworks/ABMHelper.framework/Support/abm-helper\n"
    )
    ioreg_dt = "+-o baseband  <class IOPlatformDevice, registered, matched, active>\n"
    ioreg_bb = (
        "+-o AppleBaseband\n"
        "+-o AppleBasebandPCIControl  \"bootstage\" = 2\n"
        "+-o AppleBasebandPCIInterface  \"ABPInterfaceProtocol\" = \"qmux1\"\n"
    )
    ipa_s = "en=1 st=1 ver=0x55 qmap=v5 smmu=1(cb=0,pg=4) uc=0 smp2p=0 qmi(reg=0,req=0,rsp=0,done=0,ind=0) cmd(0/0) irq(g=0,i=0,err=0x0) tx(0/0B,d=0) rx(0/0B,d=0) ctrl(0/0) pdp(v4=0x0,v6=0x0,mtu=1500/1500/1500/1500)"
    pdp0_s = "pdp_ip0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n"

    ev = evaluate_m3_acceptance(
        bootargs=ba,
        combined_log=com6_ok,
        bb26_log=bb26_ok,
        ps_sample1=ps_ok,
        ps_sample2=ps_ok,
        ioreg_dt_out=ioreg_dt,
        ioreg_bb_out=ioreg_bb,
        ipa_stats_str=ipa_s,
        ifconfig_pdp0_out=pdp0_s,
        cc_crash_files=[],
        m2_poll_history=["active=1 prov_en=0 uim(ok=1) nas(ok=1,reg=1/HOME,rat=NR5G-SA,plmn=460-00)"],
        bb_bridge_stats_str="clients=5 bsp_0xb001=1 bsp_0xb00c=1",
        overlay_plist_out=overlay_ok,
        cc_oslog_out=cc_oslog_ok,
    )
    assert ev["m3_early_boot_services"] is True
    assert ev["m3_ipa_boot_ok"] is True
    assert ev["m3_commcenter_stable"] is True
    assert ev["m3_inject_bb26_ok"] is True
    assert ev["m3_bridge_qmux_ok"] is True
    assert ev["m3_pdp_ip0_ok"] is True
    assert ev["m3_privacy_clean"] is True
    d4 = ev["d4_1_observability"]
    assert d4["ims_config_patched_count"] == 2
    assert d4["should_use_ap_media_hits"] == 1
    assert d4["overlay_plist_files_sampled"] == 1
    assert d4["overlay_enable_ap_only_true"] == 1
    assert d4["overlay_use_ap_media_true"] == 1
    assert d4["commcenter_using_baseband_0"] == 1
    assert d4["commcenter_using_baseband_1"] == 0
    assert d4["iptelephony_rtp_avc"] == 1
    assert d4["iptelephony_rtp_baseband"] == 0

    # Non-blocking SIM-less check: empty overlay & oslog must NOT fail m3_inject_bb26_ok
    ev_simless = evaluate_m3_acceptance(
        bootargs=ba, combined_log=com6_ok,
        bb26_log=(
            "hakios-bb: init proc=CommCenter pid=42 fake_boot=1 ap_media=1 block_resets=0 no_reset_panic=1\n"
            "hakios-bb: capabilities::abs::shouldBoot 1 -> 0 (flag=0x1ed0aa4ca guard=0x1ed0aa560)\n"
        ),
        ps_sample1=ps_ok, ps_sample2=ps_ok,
        ioreg_dt_out=ioreg_dt, ioreg_bb_out=ioreg_bb,
        ipa_stats_str=ipa_s, ifconfig_pdp0_out=pdp0_s,
        cc_crash_files=[], m2_poll_history=[],
        bb_bridge_stats_str="clients=5 bsp_0xb001=1 bsp_0xb00c=1",
        overlay_plist_out="", cc_oslog_out="",
    )
    assert ev_simless["m3_inject_bb26_ok"] is True
    assert ev_simless["d4_1_observability"]["ims_config_patched_count"] == 0

    # Negative 1: CommCenter respawn (PID 42 -> 99) MUST fail stability check
    ps_respawn = "_wireless 99 0.2 1.1 /redwood/bin/CommCenter\n"
    ev_crash = evaluate_m3_acceptance(
        bootargs=ba, combined_log=com6_ok, bb26_log=bb26_ok,
        ps_sample1=ps_ok, ps_sample2=ps_respawn,
        ioreg_dt_out=ioreg_dt, ioreg_bb_out=ioreg_bb,
        ipa_stats_str=ipa_s, ifconfig_pdp0_out=pdp0_s,
        cc_crash_files=[], m2_poll_history=[],
    )
    assert ev_crash["m3_commcenter_stable"] is False

    # Negative 2: AudioSession_ResetModem MUST fail bridge check
    ev_rst = evaluate_m3_acceptance(
        bootargs=ba, combined_log=com6_ok + "AudioSession_ResetModem\n", bb26_log=bb26_ok,
        ps_sample1=ps_ok, ps_sample2=ps_ok,
        ioreg_dt_out=ioreg_dt, ioreg_bb_out=ioreg_bb,
        ipa_stats_str=ipa_s, ifconfig_pdp0_out=pdp0_s,
        cc_crash_files=[], m2_poll_history=[],
    )
    assert ev_rst["m3_bridge_qmux_ok"] is False

    # Negative 3: PII leak detector & redactor MUST catch IMEI/ICCID/IMSI/AID
    dirty = "IMEI=861234567890123 ICCID=89860012345678901234 IMSI=460001234567890 AID=a0000000871002ff86"
    clean_ok, viol = check_m3_privacy_clean([dirty])
    assert not clean_ok and len(viol) >= 4
    scrubbed = redact_cellular_pii(dirty)
    clean_after, viol_after = check_m3_privacy_clean([scrubbed])
    assert clean_after and viol_after == [], f"Redaction incomplete: {scrubbed} -> {viol_after}"

    # Immediate-flush + redaction persistence test (survives abrupt COM7 disconnect)
    with tempfile.TemporaryDirectory(prefix="bbm3_flush_") as td:
        p_txt = Path(td) / "hakios_bb26.log"
        saved = flush_text(p_txt, dirty + "\nhakios-bb: patched IMSConfig plist (count=1)\n", redact=True)
        disk_txt = p_txt.read_text(encoding="utf-8")
        assert disk_txt == saved
        ok_disk, viol_disk = check_m3_privacy_clean([disk_txt])
        assert ok_disk and viol_disk == [], f"Flushed file leaked PII: {viol_disk}"
        p_poll = Path(td) / "mpss_m1_poll.log"
        append_line_flushed(p_poll, "[+  0s] M1: state=running")
        append_line_flushed(p_poll, "[+  5s] M1: state=m1_online_stopped")
        assert len(p_poll.read_text(encoding="utf-8").splitlines()) == 2

    print("[PASS] auto_flash_bb_m3 offline logic self-test (all 4 M3 suites + D4-1 + crash-loop + ResetModem + PII flush)")


def verify_trial_artifacts(trial_dir: Path) -> dict[str, Any]:
    vboot = trial_dir / "vendor_boot.img"
    vboot_sha_f = trial_dir / "vendor_boot.img.sha256"
    boot_img = trial_dir / "boot.img"
    payload_json = trial_dir / "payload.json"
    manifest_json = trial_dir / "manifest.json"

    for req in (
        vboot, vboot_sha_f, boot_img, payload_json, manifest_json,
        RUN_STAGE1_TRIAL, HOST_SCRIPTS / "hot.py", HOST_SCRIPTS / "usb_cdc_terminal_v2.py",
    ):
        if not req.is_file():
            raise FileNotFoundError(f"Missing required artifact/script: {req}")

    if vboot.stat().st_size != VENDOR_BOOT_BYTES:
        raise ValueError(f"Unexpected vendor_boot.img size: {vboot.stat().st_size} != {VENDOR_BOOT_BYTES}")

    exp_vsha = vboot_sha_f.read_text(encoding="utf-8").strip().split()[0].lower()
    got_vsha = sha256_file(vboot)
    if got_vsha != exp_vsha:
        raise ValueError(f"vendor_boot.img SHA-256 mismatch: got={got_vsha} exp={exp_vsha}")

    pmeta = json.loads(payload_json.read_text(encoding="utf-8"))
    kargs = pmeta["kernel_args"].strip()
    if len(kargs) > BOOT_LINE_LENGTH or len(kargs) + LOADER_CMDLINE_PREFIX_SM8750 > BOOT_LINE_LENGTH - 1:
        raise ValueError(f"cmdline length out of bounds: {len(kargs)} B (+{LOADER_CMDLINE_PREFIX_SM8750} B)")

    for tok in ("nxlog-id=bbm3", "bb_efs=1", "mpss_probe=6", "bb=1", "bb_fake_boot=", "mpss_probe_timeout="):
        if tok not in kargs:
            raise ValueError(f"Missing required token {tok!r} in payload.json kernel_args")

    sys.path.insert(0, str(UNIXNU_SCRIPTS))
    from unixnu import vendor_boot  # noqa: E402

    vparts = vendor_boot.parse(vboot.read_bytes())
    entries = parse_xnup(vparts["ramdisk"])
    for key in ("loader.efi", "kernel", "ramdisk", "cmdline"):
        if key not in entries:
            raise ValueError(f"Missing XNUP entry {key!r} in {vboot}")
    if entries["cmdline"][2] != kargs.encode("utf-8") + b"\x00":
        raise ValueError("XNUP cmdline bytes do not match payload.json kernel_args")
    if b"bb_efs: loader DENY[" not in entries["loader.efi"][2]:
        raise ValueError("Embedded loader.efi does not contain bb_efs LUN5 hardware safety gate!")

    manifest = json.loads(manifest_json.read_text(encoding="utf-8"))
    if "kernel_sha" in manifest and entries["kernel"][1] != manifest["kernel_sha"]:
        raise ValueError("XNUP kernel SHA mismatch vs manifest.json")
    if "loader_sha" in manifest and entries["loader.efi"][1] != manifest["loader_sha"]:
        raise ValueError("XNUP loader.efi SHA mismatch vs manifest.json")
    if "ramdisk_sha" in manifest and entries["ramdisk"][1] != manifest["ramdisk_sha"]:
        raise ValueError("XNUP ramdisk SHA mismatch vs manifest.json")

    return {
        "vboot_sha": got_vsha,
        "vboot_bytes": vboot.stat().st_size,
        "boot_sha": sha256_file(boot_img),
        "kernel_sha": entries["kernel"][1],
        "kernel_bytes": entries["kernel"][0],
        "loader_sha": entries["loader.efi"][1],
        "loader_bytes": entries["loader.efi"][0],
        "ramdisk_sha": entries["ramdisk"][1],
        "ramdisk_bytes": entries["ramdisk"][0],
        "cmdline": kargs,
        "cmdline_len": len(kargs),
        "effective_cmdline_len": len(kargs) + LOADER_CMDLINE_PREFIX_SM8750,
    }


def wait_adb(timeout_s: float = 120.0) -> bool:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_s:
        p = subprocess.run(["adb", "devices"], capture_output=True, text=True)
        for ln in p.stdout.splitlines()[1:]:
            parts = ln.split()
            if len(parts) >= 2 and parts[1] == "device":
                p2 = subprocess.run(["adb", "shell", "getprop", "sys.boot_completed"], capture_output=True, text=True)
                if p2.stdout.strip() == "1":
                    print(f"[ADB] Online & boot_completed=1: {parts[0]} ({time.monotonic() - t0:.1f}s)", flush=True)
                    return True
        time.sleep(2.0)
    return False


class Com6ContinuousLogger:
    """Continuously attaches to COM6 (QUD) as soon as USB CDC enumerates and streams to disk."""

    def __init__(self, out_path: Path, list_serial_ports_fn, open_port_fn):
        self.out_path = out_path
        self._list_ports = list_serial_ports_fn
        self._open_port = open_port_fn
        self.stop_evt = threading.Event()
        self.chunks: list[bytes] = []
        self.lock = threading.Lock()
        self.thread: threading.Thread | None = None
        self.port_name: str | None = None

    def start(self) -> None:
        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        with self.out_path.open("wb") as fh:
            while not self.stop_evt.is_set():
                port = None
                try:
                    for p in self._list_ports():
                        if p.get("match_qud"):
                            port = p["port"]
                            break
                except Exception:
                    port = None
                if not port:
                    time.sleep(0.5)
                    continue
                self.port_name = port
                try:
                    ser = self._open_port(port, timeout_ms=50, buf_bytes=262144)
                except Exception:
                    time.sleep(0.5)
                    continue
                try:
                    while not self.stop_evt.is_set():
                        data = ser.read(65536)
                        if data:
                            fh.write(data)
                            fh.flush()
                            with self.lock:
                                self.chunks.append(data)
                except Exception:
                    time.sleep(0.5)
                finally:
                    try:
                        ser.close()
                    except Exception:
                        pass

    def get_text(self) -> str:
        with self.lock:
            raw = b"".join(self.chunks)
        return raw.decode("utf-8", errors="replace")

    def stop_and_get_text(self) -> str:
        self.stop_evt.set()
        if self.thread is not None:
            self.thread.join(timeout=3.0)
        return self.get_text()


def decode_sysctl_int(raw: bytes) -> int | None:
    if len(raw) == 8:
        return struct.unpack("<q", raw)[0]
    if len(raw) == 4:
        return struct.unpack("<i", raw)[0]
    txt = raw.decode("utf-8", errors="replace").strip("\x00\r\n ")
    try:
        return int(txt, 0)
    except ValueError:
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Auto-flash bb-m3 onto Slot A (retry=1) and run full M3 native CommCenter acceptance.")
    ap.add_argument("--trial-dir", type=Path, default=DEFAULT_TRIAL_DIR, help="Directory holding bb-m3 vendor_boot.img + sha256")
    ap.add_argument("--boot-b-sha", default=DEFAULT_BOOT_B_SHA, help="Expected boot_b SHA-256 guard for Slot B safety")
    ap.add_argument("--run-dir", type=Path, default=None, help="Output directory for logs (default: <trial-dir>/run-<timestamp>)")
    ap.add_argument("--boot-timeout-s", type=float, default=120.0, help="Seconds to wait for booted COM7 hotd (default: 120)")
    ap.add_argument("--cc-window-s", type=float, default=20.0, help="Seconds between CommCenter PID stability samples (default: 20)")
    ap.add_argument("--mpss-wait-s", type=float, default=360.0, help="Max seconds to wait for M3 bounded run & LUN5 verify (default: 360)")
    ap.add_argument("--dry-run", action="store_true",
                    help="Verify artifacts (or run offline logic self-test if image not yet built); NEVER touch COM6/COM7/ADB/device")
    ap.add_argument("--self-test", action="store_true",
                    help="Run offline M3 acceptance evaluator & PII redaction unit tests")
    args = ap.parse_args()

    if args.self_test:
        run_offline_self_test()
        if not args.dry_run:
            return 0

    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = args.run_dir.resolve() if args.run_dir else (args.trial_dir / f"run-{ts}")

    flash_cmd = [
        sys.executable,
        str(RUN_STAGE1_TRIAL),
        "--trial-dir", str(args.trial_dir),
        "--run-dir", str(run_dir),
        "--boot-b-sha", args.boot_b_sha,
        "--allow-any-prior-a",
    ]

    if args.dry_run:
        run_offline_self_test()
        for req_script in (RUN_STAGE1_TRIAL, HOST_SCRIPTS / "hot.py", HOST_SCRIPTS / "usb_cdc_terminal_v2.py"):
            if not req_script.is_file():
                raise FileNotFoundError(f"Missing required host helper script: {req_script}")

        vboot = args.trial_dir / "vendor_boot.img"
        if vboot.is_file():
            info = verify_trial_artifacts(args.trial_dir)
            print("=== [auto_flash_bb_m3] Artifact verification PASS ===")
            print(f"  Trial dir  : {args.trial_dir}")
            print(f"  vendor_boot: {info['vboot_bytes']} B  sha256={info['vboot_sha']}")
            print(f"  kernel     : {info['kernel_bytes']} B  sha256={info['kernel_sha']}")
            print(f"  loader.efi : {info['loader_bytes']} B  sha256={info['loader_sha']} (bb_efs LUN5 gate embedded)")
            print(f"  ramdisk    : {info['ramdisk_bytes']} B  sha256={info['ramdisk_sha']} (root-bbm3.apfs)")
            print(f"  cmdline    : {info['cmdline_len']} B (effective SM8750={info['effective_cmdline_len']}/1023 B)")
        else:
            print(f"=== [auto_flash_bb_m3] Pre-build DRY-RUN ({vboot} not yet packed; awaiting M3/M4 kernel integration) ===")

        print(f"  boot_b guard: {args.boot_b_sha}")
        print(f"  Run dir    : {run_dir}")
        print("=== [auto_flash_bb_m3] DRY-RUN PLAN (ZERO COM6/COM7/ADB/device touches) ===")
        print("  [1/5] COM7 hotd reboot iOS -> Android Slot B (if COM7 present)")
        print("  [2/5] Wait for Android Slot B ADB (sys.boot_completed=1)")
        print("  [3/5] Slot A single-trial retry=1 flash command:")
        print("        " + " ".join(flash_cmd))
        print("  [4/5] Continuous COM6 QUD logger + COM7 hotd boot check (nxlog-id=bbm3 bb=1 bb_ipa=1 bb_fake_boot=1)")
        print(f"  [5/5] Run M3 native CommCenter + M2/M1 baseline acceptance (window={int(args.cc_window_s)}s, wait<={int(args.mpss_wait_s)}s):")
        print("        - M3-1: HakiosBaseband published services + IODeviceTree:/baseband before PID 1 + pdp_ip0..3 (bb_ipa=1)")
        print("        - M3-2: /redwood/bin/CommCenter alive as _wireless with stable PID (no crash-loop) + libredwood26_bb.dylib (Fake Boot + D4-1 IMSConfig/APMediaStack)")
        print("        - M3-2b (non-blocking D4-1 observability): /tmp/hakios_bb26.log IMSConfig patched count, /private/var/wireless/Library/Carrier Bundles/Overlay/*.plist, CommCenter Updating usingBaseband & kRTPStackTypeAVC")
        print("        - M3-3: AppleBaseband / AppleBasebandPCIControl (bootstage=2) / qmux1..2 opened, QMUX clients > 0, BSP 0xb001/0xb00c OK, zero ResetModem")
        print("        - M3-4: ifconfig pdp_ip0 present + privacy-scrubbed telemetry (ZERO plaintext IMEI/ICCID/IMSI/AID)")
        print("        - Baseline: /var RW, denied==0, EFS-RAM, TFTP 4096, EFS LUN5 verify (shutdown): CLEAN, ADSP/Wi-Fi/Camera OK, cleanup /private/var/tmp/bbm3*")
        print("AUTO_FLASH_BB_M3_DRY_RUN_OK")
        return 0

    info = verify_trial_artifacts(args.trial_dir)

    sys.path.insert(0, str(HOST_SCRIPTS))
    from hot import HotClient, OP_RUN, OP_SYSCTL, find_hotd_port  # noqa: E402
    from usb_cdc_terminal_v2 import list_serial_ports, open_port  # noqa: E402

    def hot_run(client: HotClient, cmd_str: str, timeout_s: float = 45.0) -> tuple[int, str]:
        full = "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:/usr/sbin:/sbin:/usr/bin:/bin; " + cmd_str
        st, data = client.call(OP_RUN, b"/var/jb/usr/bin/sh\x00-c\x00" + full.encode() + b"\x00", timeout_s=timeout_s)
        if st != 0:
            return st, data.decode("utf-8", errors="replace")
        rc = struct.unpack_from("<i", data, 0)[0]
        return rc, data[4:].decode("utf-8", errors="replace")

    def hot_sysctl_str(client: HotClient, name: str, timeout_s: float = 10.0) -> tuple[int, str]:
        st, raw = client.call(OP_SYSCTL, name.encode("ascii") + b"\x00", timeout_s=timeout_s)
        if st != 0:
            return st, ""
        return 0, raw.decode("utf-8", errors="replace").rstrip("\x00")

    def hot_sysctl_int(client: HotClient, name: str, timeout_s: float = 10.0) -> tuple[int, int | None]:
        st, raw = client.call(OP_SYSCTL, name.encode("ascii") + b"\x00", timeout_s=timeout_s)
        if st != 0:
            return st, None
        return 0, decode_sysctl_int(raw)

    run_dir.mkdir(parents=True, exist_ok=True)

    # [1/5] Reboot iOS -> Android Slot B via COM7 if present
    port = None
    for _ in range(3):
        try:
            port = find_hotd_port()
            if port:
                break
        except Exception:
            time.sleep(1.0)
    if port:
        print(f"[1/5] Triggering reboot to Android Slot B via {port}...", flush=True)
        with HotClient(port) as c:
            try:
                c.call(
                    OP_RUN,
                    b"/var/jb/usr/bin/sh\x00-c\x00export PATH=/var/jb/usr/sbin:/var/jb/sbin:/var/jb/usr/bin:/sbin:/usr/sbin:/bin:/usr/bin; sync; launchctl reboot || reboot\x00",
                    timeout_s=8.0,
                )
            except Exception as exc:
                print(f"  reboot sent ({exc})", flush=True)
        time.sleep(12.0)

    # [2/5] Wait for Android Slot B ADB
    print("[2/5] Waiting for Android Slot B (adb)...", flush=True)
    if not wait_adb(120.0):
        print("ERROR: ADB did not come online within 120s!", file=sys.stderr, flush=True)
        return 1

    # [3/5] Flash ONLY Slot A (retry=1 + --boot-b-sha)
    print("[3/5] Running run_stage1_trial.py (Slot A retry=1 ONLY; Slot B & LUN 5 untouched)...", flush=True)
    for attempt in range(2):
        p = subprocess.run(flash_cmd)
        if p.returncode == 0:
            break
        if attempt == 0:
            time.sleep(6.0)
            wait_adb(60.0)
            time.sleep(4.0)
        else:
            return p.returncode

    # [4/5] Start COM6 continuous logger & wait for booted COM7 hotd
    com6 = Com6ContinuousLogger(run_dir / "com6_live.log", list_serial_ports, open_port)
    com6.start()
    print(f"[4/5] COM6 continuous logger armed -> {run_dir / 'com6_live.log'}; waiting for COM7 (nxlog-id=bbm3)...", flush=True)

    t_boot = time.monotonic()
    hp = None
    bootargs = ""
    while time.monotonic() - t_boot < args.boot_timeout_s:
        try:
            cand = find_hotd_port()
        except Exception:
            cand = None
        if cand:
            try:
                with HotClient(cand) as c:
                    st, ba = hot_sysctl_str(c, "kern.bootargs", timeout_s=10.0)
                    if st == 0 and ba:
                        hp = cand
                        bootargs = ba
                        break
            except Exception:
                pass
        time.sleep(2.0)

    if not hp:
        com6.stop_and_get_text()
        print(f"ERROR: COM7 hotd did not respond within {args.boot_timeout_s:.0f}s!", file=sys.stderr, flush=True)
        return 2

    print(f"[ONLINE] {hp} (COM6={com6.port_name}) (+{time.monotonic() - t_boot:.1f}s) bootargs tail: {bootargs[-160:]}", flush=True)
    flush_text(run_dir / "bootargs.txt", bootargs + "\n")
    for req_arg in ("nxlog-id=bbm3", "bb_efs=1", "mpss_probe=6", "bb=1"):
        if req_arg not in bootargs:
            com6.stop_and_get_text()
            raise AssertionError(f"Missing expected boot-arg {req_arg!r} in live kern.bootargs: {bootargs}")

    summary: dict[str, Any] = {
        "trial": "bb-m3",
        "run_dir": str(run_dir),
        "bootargs": bootargs,
        "vboot_sha": info["vboot_sha"],
        "kernel_sha": info["kernel_sha"],
        "loader_sha": info["loader_sha"],
        "ramdisk_sha": info["ramdisk_sha"],
        "checks": {},
    }
    flush_json(run_dir / "acceptance_summary.partial.json", summary)

    # Pre-initialize all collected fields so partial disconnect preserves every completed capture
    efs_pre: dict[str, int | None] = {}
    efs_post: dict[str, int | None] = {}
    ps_sample1 = ""
    ps_sample2 = ""
    bb26_log_safe = ""
    overlay_plist_safe = ""
    cc_oslog_safe = ""
    ioreg_dt_out = ""
    ioreg_bb_safe = ""
    ifconfig_pdp0_out = ""
    cc_crash_files: list[str] = []
    ipa_stats_str = ""
    bb_bridge_stats_str = ""
    m1_poll_lines: list[str] = []
    m2_poll_lines: list[str] = []
    m2_raw_history: list[str] = []
    last_m1 = ""
    last_m2 = ""
    m1_state = ""
    st_ve = -1
    verify_efs_rc: int | None = None
    dmesg_txt = ""
    rc_aud = -1
    out_aud = ""
    st_sp2 = -1
    rc_wf = -1
    out_wf = ""
    rc_cp = -1
    out_cp = ""
    rc_sp = -1
    out_sp = ""
    disconnect_exc: Exception | None = None

    overlay_cmd = (
        'OV="/private/var/wireless/Library/Carrier Bundles/Overlay"; '
        'if [ -d "$OV" ]; then '
        '  for f in "$OV"/*.plist; do '
        '    [ -f "$f" ] || continue; '
        '    echo "=== $f ==="; '
        '    (plutil -p "$f" 2>/dev/null || cat "$f" 2>/dev/null || true) '
        '      | grep -E "EnableAPOnlyMode|UseAPMediaStack|VoiceOnAP|Internal" | head -n 20; '
        '  done; '
        'fi'
    )
    oslog_cmd = (
        "log show --style compact --last 5m --predicate 'process == \"CommCenter\"' 2>/dev/null "
        "| grep -E 'Updating usingBaseband|kRTPStackType|VerifyCarrierBundleSignature' | tail -n 60 || true"
    )

    def collect_and_flush_m3_probes(client: HotClient, phase_label: str) -> None:
        nonlocal bb26_log_safe, overlay_plist_safe, cc_oslog_safe, ioreg_dt_out, ioreg_bb_safe
        nonlocal ifconfig_pdp0_out, cc_crash_files, ipa_stats_str, bb_bridge_stats_str

        _, raw_bb26 = hot_run(client, "cat /tmp/hakios_bb26.log 2>/dev/null || true", timeout_s=10.0)
        if raw_bb26 or not bb26_log_safe:
            bb26_log_safe = flush_text(run_dir / "hakios_bb26.log", raw_bb26, redact=True)

        _, raw_ov = hot_run(client, overlay_cmd, timeout_s=15.0)
        if raw_ov or not overlay_plist_safe:
            overlay_plist_safe = flush_text(run_dir / "carrier_overlay_d4_1.log", raw_ov, redact=True)

        _, raw_dt = hot_run(client, "ioreg -p IODeviceTree -n baseband 2>/dev/null || true", timeout_s=15.0)
        if raw_dt or not ioreg_dt_out:
            ioreg_dt_out = flush_text(run_dir / "ioreg_dt_baseband.log", raw_dt)

        _, raw_bb = hot_run(
            client,
            "ioreg -l -w 0 -c AppleBasebandPCI 2>/dev/null || ioreg -l -w 0 -n AppleBaseband 2>/dev/null || true",
            timeout_s=20.0,
        )
        if raw_bb or not ioreg_bb_safe:
            ioreg_bb_safe = redact_cellular_pii(raw_bb)
            flush_text(
                run_dir / "ioreg_baseband.log",
                f"--- DT baseband ({phase_label}) ---\n{ioreg_dt_out}\n--- AppleBaseband ({phase_label}) ---\n{ioreg_bb_safe}\n",
            )

        st_ipa, s_ipa = hot_sysctl_str(client, "hw.nx789j_ipa_stats", timeout_s=10.0)
        if st_ipa == 0 and s_ipa:
            ipa_stats_str = s_ipa
        st_br, s_br = hot_sysctl_str(client, "hw.nx789j_bb_bridge", timeout_s=10.0)
        if st_br == 0 and s_br:
            bb_bridge_stats_str = s_br
        flush_json(
            run_dir / "ipa_bridge_stats.json",
            {"phase": phase_label, "ipa_stats": ipa_stats_str, "bb_bridge_stats": bb_bridge_stats_str},
        )

        _, raw_pdp0 = hot_run(client, "ifconfig pdp_ip0 2>&1 || true", timeout_s=10.0)
        if raw_pdp0 or not ifconfig_pdp0_out:
            ifconfig_pdp0_out = flush_text(run_dir / "pdp_ip0.log", raw_pdp0)

        _, raw_crash = hot_run(
            client,
            "ls /Library/Logs/CrashReporter/CommCenter* /var/mobile/Library/Logs/CrashReporter/CommCenter* 2>/dev/null || true",
            timeout_s=10.0,
        )
        cc_crash_files = [ln.strip() for ln in raw_crash.splitlines() if ln.strip()]
        flush_text(run_dir / "commcenter_crashes.log", "\n".join(cc_crash_files) + ("\n" if cc_crash_files else ""))

        _, raw_oslog = hot_run(client, oslog_cmd, timeout_s=25.0)
        if raw_oslog or not cc_oslog_safe:
            cc_oslog_safe = flush_text(run_dir / "commcenter_d4_1_oslog.log", raw_oslog, redact=True)

    try:
        with HotClient(hp) as c:
            # (a) /var RW smoke & EFS pre-check (each flushed immediately!)
            print("[5a] /var RW smoke & EFS gate pre-check...", flush=True)
            var_cmd = (
                "F=/private/var/tmp/bbm3_var_smoke.bin; rm -f \"$F\" \"${F}.2\"; "
                "dd if=/dev/urandom of=\"$F\" bs=4096 count=16 2>/dev/null && sync && "
                "cp \"$F\" \"${F}.2\" && sync && cmp -s \"$F\" \"${F}.2\" && "
                "SZ=$(wc -c < \"$F\" | tr -d ' ') && rm -f \"$F\" \"${F}.2\" && echo \"VAR_WRITE_OK sz=$SZ\""
            )
            rc_var, out_var = hot_run(c, var_cmd, timeout_s=20.0)
            ufs_var_sysctls = {}
            for sk in ("kern.redwood.ufs_var_ready", "kern.redwood.ufs_var_writes", "kern.redwood.ufs_var_errors", "kern.redwood.ufs_write_refused"):
                st_s, val_s = hot_sysctl_int(c, sk)
                ufs_var_sysctls[sk] = val_s if st_s == 0 else None
            var_ok = (rc_var == 0 and "VAR_WRITE_OK sz=65536" in out_var and (ufs_var_sysctls.get("kern.redwood.ufs_var_errors") in (0, None)))
            summary["checks"]["var_write_regression"] = {"pass": var_ok, "out": out_var.strip(), "sysctls": ufs_var_sysctls}
            flush_json(run_dir / "var_smoke.json", summary["checks"]["var_write_regression"])

            for sk in ("kern.hakios_bb_efs.denied", "kern.hakios_bb_efs.verify_ok", "kern.hakios_bb_efs.verify_fail"):
                st_s, val_s = hot_sysctl_int(c, sk)
                efs_pre[sk] = val_s if st_s == 0 else None
            flush_json(run_dir / "efs_pre.json", efs_pre)

            # (b/c/d/e) Live M3 CommCenter + inject_bb26 + D4-1 + virtual bridge + pdp_ip0 probes
            # Capture & flush pre-window snapshot FIRST so even a panic during the 20s sleep preserves all evidence!
            print(f"[5b] Capturing pre-window M3/D4-1 snapshot & probing CommCenter stability (window={int(args.cc_window_s)}s)...", flush=True)
            _, ps_sample1 = hot_run(c, "ps aux 2>/dev/null | grep -E 'CommCenter|abm-helper' | grep -v grep || true", timeout_s=15.0)
            flush_text(run_dir / "commcenter_ps.log", f"--- sample 1 ---\n{ps_sample1}\n")
            collect_and_flush_m3_probes(c, "pre_window")

            time.sleep(max(5.0, args.cc_window_s))
            _, ps_sample2 = hot_run(c, "ps aux 2>/dev/null | grep -E 'CommCenter|abm-helper' | grep -v grep || true", timeout_s=15.0)
            flush_text(
                run_dir / "commcenter_ps.log",
                f"--- sample 1 ---\n{ps_sample1}\n--- sample 2 (+{int(args.cc_window_s)}s) ---\n{ps_sample2}\n",
            )
            collect_and_flush_m3_probes(c, "post_window")

            # (f) Poll hw.nx789j_mpss_m1 & hw.nx789j_mpss_m2 until orderly shutdown (each line flushed immediately!)
            print(f"[5c] Polling hw.nx789j_mpss_m1 & hw.nx789j_mpss_m2 (timeout={int(args.mpss_wait_s)}s)...", flush=True)
            t_poll = time.monotonic()
            while time.monotonic() - t_poll < args.mpss_wait_s:
                elapsed_s = int(time.monotonic() - t_poll)
                st_m1, m1_str = hot_sysctl_str(c, "hw.nx789j_mpss_m1", timeout_s=10.0)
                st_m2, m2_str = hot_sysctl_str(c, "hw.nx789j_mpss_m2", timeout_s=10.0)
                if st_m1 == 0 and m1_str and m1_str != last_m1:
                    line = f"[+{elapsed_s:3d}s] M1: {m1_str}"
                    print(f"  {line}", flush=True)
                    m1_poll_lines.append(line)
                    append_line_flushed(run_dir / "mpss_m1_poll.log", line)
                    last_m1 = m1_str
                    m_st = re.search(r"\bstate=(\S+)", m1_str)
                    m1_state = m_st.group(1) if m_st else ""
                if st_m2 == 0 and m2_str and m2_str != last_m2:
                    line2 = f"[+{elapsed_s:3d}s] M2: {m2_str}"
                    print(f"  {line2}", flush=True)
                    m2_poll_lines.append(line2)
                    m2_raw_history.append(m2_str)
                    append_line_flushed(run_dir / "mpss_m2_poll.log", line2, redact=True)
                    last_m2 = m2_str
                if m1_state in TERMINAL_M1_STATES:
                    break
                time.sleep(5.0)

            st_ve, verify_efs_rc = hot_sysctl_int(c, "hw.nx789j_mpss_verify_efs", timeout_s=30.0)
            for sk in ("kern.hakios_bb_efs.denied", "kern.hakios_bb_efs.verify_ok", "kern.hakios_bb_efs.verify_fail"):
                st_s, val_s = hot_sysctl_int(c, sk)
                efs_post[sk] = val_s if st_s == 0 else None
            flush_json(run_dir / "efs_post.json", {"verify_efs_st": st_ve, "verify_efs_rc": verify_efs_rc, "efs_post": efs_post})

            _, dmesg_txt = hot_run(c, "dmesg 2>/dev/null || true", timeout_s=20.0)
            flush_text(run_dir / "dmesg_bbm3.log", dmesg_txt, redact=True)

            # Non-regression smoke tests: ADSP, Wi-Fi, Camera
            print("[5d] Running non-regression smoke tests (ADSP, Wi-Fi, Camera)...", flush=True)
            rc_aud, out_aud = hot_run(
                c,
                "test -c /dev/redwood-audio && dd if=/dev/zero of=/dev/redwood-audio bs=19200 count=1 2>&1 && echo AUDIO_SILENT_PLAY_OK",
                timeout_s=15.0,
            )
            st_sp2, _ = hot_sysctl_str(c, "hw.nx789j_speaker_stats", timeout_s=10.0)
            rc_wf, out_wf = hot_run(c, "ifconfig en0 2>&1", timeout_s=10.0)
            rc_cp, out_cp = hot_run(c, "/redwood/bin/cam3ad --ping 2>&1", timeout_s=15.0)
            rc_sp, out_sp = hot_run(c, "/redwood/bin/spectra_test --selftest 2>&1", timeout_s=45.0)

            # Cleanup temporary files on device
            hot_run(c, "rm -rf /private/var/tmp/bbm3* 2>/dev/null || true", timeout_s=10.0)
            time.sleep(1.0)
    except Exception as exc:
        disconnect_exc = exc
        print(f"WARN: COM7 session interrupted ({exc}); preserving all flushed logs & COM6 capture...", file=sys.stderr, flush=True)
    finally:
        com6_txt = com6.stop_and_get_text()

    if disconnect_exc is not None:
        partial_d4 = parse_d4_1_observability(bb26_log_safe, overlay_plist_safe, cc_oslog_safe)
        summary["disconnected_error"] = repr(disconnect_exc)
        summary["d4_1_observability"] = partial_d4
        summary["efs_pre"] = efs_pre
        summary["mpss_m1_last"] = last_m1
        summary["mpss_m2_last"] = last_m2
        summary["ipa_stats"] = ipa_stats_str
        summary["bb_bridge_stats"] = bb_bridge_stats_str
        flush_json(run_dir / "disconnected_partial_summary.json", summary)
        print(
            f"BB_M3_COM7_INTERRUPTED err={disconnect_exc!r} logs={run_dir} "
            f"d4_1_ims_patched={partial_d4['ims_config_patched_count']}",
            file=sys.stderr,
            flush=True,
        )
        return 4

    combined_log = com6_txt + "\n" + dmesg_txt
    m3_eval = evaluate_m3_acceptance(
        bootargs=bootargs,
        combined_log=combined_log,
        bb26_log=bb26_log_safe,
        ps_sample1=ps_sample1,
        ps_sample2=ps_sample2,
        ioreg_dt_out=ioreg_dt_out,
        ioreg_bb_out=ioreg_bb_safe,
        ipa_stats_str=ipa_stats_str,
        ifconfig_pdp0_out=ifconfig_pdp0_out,
        cc_crash_files=cc_crash_files,
        m2_poll_history=m2_raw_history,
        bb_bridge_stats_str=bb_bridge_stats_str,
        overlay_plist_out=overlay_plist_safe,
        cc_oslog_out=cc_oslog_safe,
    )

    efs_denied_ok = (efs_pre.get("kern.hakios_bb_efs.denied") == 0 and efs_post.get("kern.hakios_bb_efs.denied") == 0)
    efs_vfail_ok = (efs_post.get("kern.hakios_bb_efs.verify_fail") in (0, None))
    has_efs_load = bool(re.search(r"mpss-m1:\s+EFS gate load rc=0", combined_log)) or ("efs(rdy=1," in last_m1)
    has_rmtfs_open = bool(re.search(r"mpss-m1:\s+rmtfs OPEN.*EFS-RAM", combined_log))
    has_tftp_req = bool(re.search(r"mpss-tftp:", combined_log)) or bool(re.search(r"tftp\(rrq=[1-9]|tftp\([^)]*wrq=[1-9]", last_m1))
    has_shutdown_clean = (
        bool(re.search(r"EFS LUN5 verify \(shutdown\):\s*CLEAN", combined_log))
        and ("efs(rdy=1,vrc=0)" in last_m1)
    )
    verify_efs_ok = (st_ve == 0 and verify_efs_rc == 0)

    adsp_ok = (rc_aud == 0 and "AUDIO_SILENT_PLAY_OK" in out_aud and st_sp2 == 0)
    wifi_ok = (rc_wf == 0 and "en0:" in out_wf and "UP" in out_wf)
    cam_ok = (rc_cp == 0 and "CAM3AD_PING_OK" in out_cp and rc_sp == 0 and "SPECTRA_PHASE1_SELFTEST_PASS" in out_sp)

    summary["m3_evaluation"] = m3_eval
    summary["d4_1_observability"] = m3_eval["d4_1_observability"]
    summary["mpss_m1_final"] = last_m1
    summary["mpss_m2_final"] = last_m2
    summary["ipa_stats"] = ipa_stats_str
    summary["efs_pre"] = efs_pre
    summary["efs_post"] = efs_post
    summary["verify_efs_rc"] = verify_efs_rc
    summary["checks"].update({
        "efs_denied_zero": efs_denied_ok,
        "efs_verify_fail_zero": efs_vfail_ok,
        "mpss_efs_load_rc0": has_efs_load,
        "mpss_rmtfs_open_efs_ram": has_rmtfs_open,
        "mpss_tftp_requests": has_tftp_req,
        "m3_early_boot_services": m3_eval["m3_early_boot_services"],
        "m3_ipa_boot_ok": m3_eval["m3_ipa_boot_ok"],
        "m3_commcenter_stable": m3_eval["m3_commcenter_stable"],
        "m3_inject_bb26_ok": m3_eval["m3_inject_bb26_ok"],
        "m3_bridge_qmux_ok": m3_eval["m3_bridge_qmux_ok"],
        "m3_pdp_ip0_ok": m3_eval["m3_pdp_ip0_ok"],
        "m3_privacy_clean": m3_eval["m3_privacy_clean"],
        "mpss_shutdown_lun5_clean": has_shutdown_clean,
        "mpss_verify_efs_rc0": verify_efs_ok,
        "smoke_adsp_playback": adsp_ok,
        "smoke_wifi_en0": wifi_ok,
        "smoke_camera": cam_ok,
    })
    (run_dir / "acceptance_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("=== [auto_flash_bb_m3] Acceptance Summary ===", flush=True)
    for k, v in summary["checks"].items():
        status = v["pass"] if isinstance(v, dict) else v
        print(f"  {k:30s}: {'PASS' if status else 'FAIL'}", flush=True)
    d4 = m3_eval["d4_1_observability"]
    print(
        f"  [D4-1 AP Media Observability] ims_patched={d4['ims_config_patched_count']} "
        f"should_ap_hits={d4['should_use_ap_media_hits']} "
        f"overlay_files={d4['overlay_plist_files_sampled']} "
        f"(EnableAPOnlyMode_T={d4['overlay_enable_ap_only_true']}/F={d4['overlay_enable_ap_only_false']}, "
        f"UseAPMediaStack_T={d4['overlay_use_ap_media_true']}) "
        f"usingBaseband(0={d4['commcenter_using_baseband_0']},1={d4['commcenter_using_baseband_1']}) "
        f"rtp(AVC={d4['iptelephony_rtp_avc']},BB={d4['iptelephony_rtp_baseband']}) "
        f"cb_sig_fail={d4['carrier_bundle_sig_failures']}",
        flush=True,
    )

    failed = [k for k, v in summary["checks"].items() if not (v["pass"] if isinstance(v, dict) else v)]
    if failed:
        print(f"BB_M3_ACCEPTANCE_INCOMPLETE failed={failed} logs={run_dir}", file=sys.stderr, flush=True)
        return 3

    print(f"BB_M3_COLD_BOOT_AUTOMATED_ACCEPTANCE_PASS logs={run_dir}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
