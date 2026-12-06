#!/usr/bin/env python3
"""Strictly read-only, zero-write live & CI verifier for NX789J BT / Audio-AEC / Iris VPU.

Validates verbatim kernel sysctls across all three Wave-6/7 tracks:
  Track 1 (Bluetooth QCC2072 / WCN7851):
    - hw.nx789j_bt_stats       (shared_rails_touched==0, BT_EN r41=0x02 intact, 0 HWE, SE14/H4/ACL/SCO/ISO)
    - hw.nx789j_bt_audio_link  (srv/acl/sco/iso/a2dp/hint cross-checked against bt_stats, no dangling A2DP)
  Track 2 (Call Audio / Multi-Mic / Fixed-Point AEC / 5-Way Route / DSP):
    - hw.nx789j_audio_route    (0=spk, 1=rcv, 2=bt_a2dp, 3=bt_hfp, 4=usbc; cross-checked against adv_stats)
    - hw.nx789j_audio_adv_stats(route, multi-mic, AEC frames/DTD/ERLE, ref_act, BT link mirror)
    - hw.nx789j_audio_dsp_stats(optional: preset/EQ/DRC/delay<=8/de-pop/voice_dl)
    - hw.nx789j_voice_audio_stats (optional: vmode/earp_periods/prefill/parks)
    - hw.nx789j_speaker_stats  (optional: AW88261 broken==0/faults==0/temp bounds)
  Track 3 (SM8750 Iris VPU v3.5 Hardware VideoToolbox):
    - hw.nx789j_iris_diag      (fw/hw/active/enc/dec latency, last_err==0, idle rpmh_active==0 & dma_live==0)

Modes:
  1. --offline-fixture {all|series-all|<name>}   Deterministic CI checks (positive + negative tamper + RO guards)
  2. --stdin / --bundle-file PATH                Parse single captured snapshot (text / hot.py / JSON)
  3. --series-file PATH / --series-stdin         Parse multi-sample soak stream (JSON array / NDJSON / --- SAMPLE ---)
  4. --com7 PORT [--com7-series N] [--interval-ms MS] [--hot-py PATH] [--timeout SEC]
                                                 Strictly read-only live COM7 collection via whitelisted hot.py sysctl
  Optional outputs: --json, --json-out PATH, --report-html PATH, --report-md PATH

Schemas:
  - Single-shot: "nx789j.btaudio_iris.verify.v1"
  - Time-series: "nx789j.btaudio_iris.series.v1"
Auto-discovered by scripts/cam_eval/fleet_dashboard.py (--run-all-offline-ci & --run-live-com7).
Exit codes: 0 = PASS, 1 = FAIL, 2 = invalid arguments / readonly violation.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Sequence

SINGLE_SCHEMA = "nx789j.btaudio_iris.verify.v1"
SERIES_SCHEMA = "nx789j.btaudio_iris.series.v1"

CORE_REQUIRED_SYSCTLS: tuple[str, ...] = (
    "hw.nx789j_bt_stats",
    "hw.nx789j_bt_audio_link",
    "hw.nx789j_audio_route",
    "hw.nx789j_audio_adv_stats",
    "hw.nx789j_iris_diag",
)

OPTIONAL_ENRICHMENT_SYSCTLS: tuple[str, ...] = (
    "hw.nx789j_audio_dsp_stats",
    "hw.nx789j_voice_audio_stats",
    "hw.nx789j_speaker_stats",
)

READONLY_ALLOWED_SYSCTLS: tuple[str, ...] = CORE_REQUIRED_SYSCTLS + OPTIONAL_ENRICHMENT_SYSCTLS

ROUTE_NAMES: dict[int, str] = {
    0: "speaker",
    1: "receiver",
    2: "bt_a2dp",
    3: "bt_hfp",
    4: "usbc",
}

BT_STATES = frozenset({"idle", "probing", "ready", "off", "error"})
VALID_PROFILES = ("any", "boot-idle", "bt-a2dp", "hfp-call", "earpiece-call", "iris-video")
VALID_SERIES_PROFILES = ("any", "a2dp-disconnect", "hfp-call-soak", "iris-session-lifecycle")

LIVE_PORT_RE = re.compile(
    r"^(?:COM\d{1,3}|/dev/(?:tty(?:USB|ACM|S)\d+|(?:tty|cu)\.[A-Za-z0-9._-]+))$",
    re.I,
)

FORBIDDEN_WRITE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|\s)sysctl\s+-w\b", re.I),
    re.compile(r"[;&|`$<>=\n\r]"),
    re.compile(r"\b(kill|killall|launchctl|reboot|halt|shutdown|rm|dd|tee|chmod|chown|mount|nvram)\b", re.I),
    re.compile(r"\b(spmi|0x1ee|s7i|boot_b|vendor_boot_b|lun\s*5|/dev/sdf|rwtouch)\b", re.I),
    re.compile(r"hw\.nx789j_(bt_ctl|bt_nvm|voice_mode|audio_dsp)\b", re.I),
)

# Zero-PII & hygiene patterns (reject subscriber IDs or forbidden tokens in telemetry)
PII_OR_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("forbidden_annibale", re.compile(r"\bannibale\b", re.I)),
    ("forbidden_ufs_write", re.compile(r"\bredwood_ufs_write\b", re.I)),
    ("pii_imsi", re.compile(r"\bimsi\s*[:=]\s*\d{14,16}\b", re.I)),
    ("pii_iccid", re.compile(r"\biccid\s*[:=]\s*\d{18,22}\b", re.I)),
    ("pii_imei", re.compile(r"\bimei\s*[:=]\s*\d{14,16}\b", re.I)),
)


def assert_valid_serial_port(port: str) -> str:
    """Validate serial port name contains zero shell metacharacters."""
    s = (port or "").strip()
    if not s or not LIVE_PORT_RE.match(s):
        raise ValueError(f"READONLY_VIOLATION: invalid serial port {port!r}")
    return s


def assert_readonly_sysctl_name(sysctl_name: str) -> str:
    """Hard write-refusal guard: only exact allowlisted read-only sysctl names may be queried."""
    s = (sysctl_name or "").strip()
    if not s:
        raise ValueError("READONLY_VIOLATION: empty sysctl name")
    for pat in FORBIDDEN_WRITE_PATTERNS:
        if pat.search(s):
            raise ValueError(f"READONLY_VIOLATION: forbidden token in sysctl {s!r}")
    if s not in READONLY_ALLOWED_SYSCTLS:
        raise ValueError(f"READONLY_VIOLATION: sysctl not in strict read-only allowlist: {s!r}")
    return s


def assert_readonly_com7_argv(argv: Sequence[str]) -> None:
    """Verify subprocess argv is strictly `[python, hot.py, --port, PORT, sysctl, ALLOWED]`."""
    if len(argv) != 6:
        raise ValueError(f"READONLY_VIOLATION: expected exact 6-arg readonly sysctl argv, got {len(argv)}: {argv!r}")
    if argv[2] != "--port" or argv[4] != "sysctl":
        raise ValueError(f"READONLY_VIOLATION: non-readonly hot.py verb/flags: {argv!r}")
    assert_valid_serial_port(argv[3])
    assert_readonly_sysctl_name(argv[5])
    joined = " ".join(argv[2:])
    for pat in FORBIDDEN_WRITE_PATTERNS:
        if pat.search(joined):
            raise ValueError(f"READONLY_VIOLATION: forbidden token in COM7 argv: {argv!r}")


def _strip_sysctl_prefix(line: str, expected_name: str = "") -> str:
    """Normalize hot.py (`status=0: ...`), `sysctl` (`hw.foo: ...`), or raw lines."""
    s = line.strip()
    m_hot = re.match(r"^status\s*=\s*(-?\d+)\s*:\s*(.*)$", s)
    if m_hot:
        st = int(m_hot.group(1))
        if st != 0:
            raise ValueError(f"hot.py sysctl returned non-zero status={st}: {m_hot.group(2)}")
        s = m_hot.group(2).strip()
    if expected_name:
        if s.startswith(expected_name + ":"):
            return s[len(expected_name) + 1:].strip()
        if s.startswith(expected_name + "="):
            return s[len(expected_name) + 1:].strip()
    m_gen = re.match(r"^hw\.nx789j_[a-z0-9_]+\s*[:=]\s*(.*)$", s)
    if m_gen:
        return m_gen.group(1).strip()
    return s


def _to_int(raw: str, field: str) -> int:
    try:
        return int(raw.strip(), 0)
    except ValueError as exc:
        raise ValueError(f"invalid integer for {field}: {raw!r}") from exc


def _parse_group_kv(text: str, group_name: str) -> dict[str, str]:
    m = re.search(rf"\b{re.escape(group_name)}\(([^)]*)\)", text)
    if not m:
        raise ValueError(f"missing {group_name}(...) group")
    out: dict[str, str] = {}
    for item in m.group(1).split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"malformed entry in {group_name}: {item!r}")
        k, v = item.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _parse_pair(raw: str, field: str) -> tuple[int, int]:
    parts = raw.split("/")
    if len(parts) != 2:
        raise ValueError(f"expected a/b pair for {field}: {raw!r}")
    return _to_int(parts[0], f"{field}[0]"), _to_int(parts[1], f"{field}[1]")


def _parse_flat_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in text.strip().split():
        if "=" in tok and "(" not in tok.split("=", 1)[0]:
            k, v = tok.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_bt_stats(line: str) -> dict[str, Any]:
    """Parse verbatim `hw.nx789j_bt_stats` (redacting raw BD_ADDR bytes)."""
    s = _strip_sysctl_prefix(line, "hw.nx789j_bt_stats")
    if "state=" not in s or "shared_rails_touched=" not in s:
        raise ValueError(f"hw.nx789j_bt_stats missing core fields: {s[:120]!r}")

    m_head = re.search(
        r"\bstate=([a-zA-Z0-9_]+)\s+mode=(\d+)\s+err=(-?\d+)\s+phase=([^\s]+)",
        s,
    )
    if not m_head:
        raise ValueError("hw.nx789j_bt_stats missing state/mode/err/phase header")

    bt_en = _parse_group_kv(s, "bt_en")
    se14 = _parse_group_kv(s, "se14")
    chip = _parse_group_kv(s, "chip")
    hci = _parse_group_kv(s, "hci")
    rx = _parse_group_kv(s, "rx")
    le = _parse_group_kv(s, "le")
    s3 = _parse_group_kv(s, "s3")
    aud = _parse_group_kv(s, "aud")

    m_sw = re.search(r"\bsw_ctrl=(\d+)\b", s)
    m_sr = re.search(r"\bshared_rails_touched=(\d+)\b", s)
    m_bd = re.search(r"\bbdaddr=[0-9a-fA-F:]{17}\(ok=(\d+),def=(\d+),drv=(\d+)\)", s)
    if not m_sw or not m_sr or not m_bd:
        raise ValueError("hw.nx789j_bt_stats missing sw_ctrl, bdaddr metadata, or shared_rails_touched")

    kctl_up, kctl_conns = _parse_pair(s3["kctl"], "s3.kctl")
    tx_pkts_s, tx_bytes_s = s3["tx"].split("/", 1)
    h4_ok, h4_resync = _parse_pair(s3["h4"], "s3.h4")
    acl_tx, acl_rx = _parse_pair(s3["acl"], "s3.acl")
    sco_tx, sco_rx = _parse_pair(s3["sco"], "s3.sco")
    iso_tx, iso_rx = _parse_pair(s3["iso"], "s3.iso")

    return {
        "state": m_head.group(1),
        "mode": _to_int(m_head.group(2), "bt.mode"),
        "err": _to_int(m_head.group(3), "bt.err"),
        "phase": m_head.group(4),
        "sw_ctrl": _to_int(m_sw.group(1), "bt.sw_ctrl"),
        "shared_rails_touched": _to_int(m_sr.group(1), "bt.shared_rails_touched"),
        "bdaddr_ok": _to_int(m_bd.group(1), "bt.bdaddr_ok"),
        "bdaddr_def": _to_int(m_bd.group(2), "bt.bdaddr_def"),
        "bdaddr_drv": _to_int(m_bd.group(3), "bt.bdaddr_drv"),
        "bt_en": {
            "found": _to_int(bt_en["f"], "bt_en.f"),
            "apid": _to_int(bt_en["a"], "bt_en.a"),
            "owner": _to_int(bt_en["o"], "bt_en.o"),
            "r41": _to_int(bt_en["r41"], "bt_en.r41"),
            "on": _to_int(bt_en["on"], "bt_en.on"),
            "up": _to_int(bt_en["up"], "bt_en.up"),
            "dn": _to_int(bt_en["dn"], "bt_en.dn"),
            "rt": _to_int(bt_en["rt"], "bt_en.rt"),
            "brk": _to_int(bt_en["brk"], "bt_en.brk"),
        },
        "se14": {
            "map": _to_int(se14["map"], "se14.map"),
            "baud": _to_int(se14["baud"], "se14.baud"),
            "peri": _to_int(se14["peri"], "se14.peri"),
            "fb": _to_int(se14["fb"], "se14.fb"),
        },
        "chip": {
            "ok": _to_int(chip["ok"], "chip.ok"),
            "prod": _to_int(chip["prod"], "chip.prod"),
            "soc": _to_int(chip["soc"], "chip.soc"),
        },
        "hci": {
            "rst": _to_int(hci["rst"], "hci.rst"),
            "ver": _to_int(hci["ver"], "hci.ver"),
            "mfg": _to_int(hci["mfg"], "hci.mfg"),
        },
        "rx": {
            "tot": _to_int(rx["tot"], "rx.tot"),
            "lost": _to_int(rx["lost"], "rx.lost"),
            "ibs": _to_int(rx["ibs"], "rx.ibs"),
        },
        "le": {
            "rep": _to_int(le["rep"], "le.rep"),
            "dev": _to_int(le["dev"], "le.dev"),
        },
        "s3": {
            "en": _to_int(s3["en"], "s3.en"),
            "srv": _to_int(s3["srv"], "s3.srv"),
            "kctl_up": kctl_up,
            "kctl_conns": kctl_conns,
            "tx_pkts": _to_int(tx_pkts_s, "s3.tx_pkts"),
            "tx_bytes": _to_int(tx_bytes_s.rstrip("B"), "s3.tx_bytes"),
            "rx_bytes": _to_int(s3["rx"].rstrip("B"), "s3.rx_bytes"),
            "vsc": _to_int(s3["vsc"], "s3.vsc"),
            "h4_ok": h4_ok,
            "h4_resync": h4_resync,
            "acl_tx": acl_tx,
            "acl_rx": acl_rx,
            "sco_tx": sco_tx,
            "sco_rx": sco_rx,
            "iso_tx": iso_tx,
            "iso_rx": iso_rx,
            "hwe": _to_int(s3["hwe"], "s3.hwe"),
        },
        "aud": {
            "acl": _to_int(aud["acl"], "aud.acl"),
            "sco": _to_int(aud["sco"], "aud.sco"),
            "iso": _to_int(aud["iso"], "aud.iso"),
            "am": _to_int(aud["am"], "aud.am"),
            "cmd": _to_int(aud["cmd"], "aud.cmd"),
            "rst": _to_int(aud["rst"], "aud.rst"),
            "hid": _to_int(aud["hid"], "aud.hid"),
            "nrdy": _to_int(aud["nrdy"], "aud.nrdy"),
            "kw": _to_int(aud["kw"], "aud.kw"),
        },
    }


def parse_bt_audio_link(line: str) -> dict[str, int]:
    """Parse verbatim `hw.nx789j_bt_audio_link`."""
    s = _strip_sysctl_prefix(line, "hw.nx789j_bt_audio_link")
    kv = _parse_flat_kv(s)
    req = ("srv", "acl", "sco", "iso", "a2dp", "a2dp_codec", "hfp_codec", "hint", "acl_tx", "sco_tx", "a2dp_tx")
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_bt_audio_link missing keys: {missing}")
    return {k: _to_int(kv[k], f"bt_link.{k}") for k in req}


def parse_audio_route(line: str) -> int:
    """Parse verbatim `hw.nx789j_audio_route` integer (0..4)."""
    s = _strip_sysctl_prefix(line, "hw.nx789j_audio_route")
    toks = s.split()
    if not toks:
        raise ValueError("hw.nx789j_audio_route is empty")
    return _to_int(toks[0], "audio_route")


def parse_audio_adv_stats(line: str) -> dict[str, int]:
    """Parse verbatim `hw.nx789j_audio_adv_stats`."""
    s = _strip_sysctl_prefix(line, "hw.nx789j_audio_adv_stats")
    kv = _parse_flat_kv(s)
    req = (
        "route", "rchg", "spk_route", "mic_mode", "mic_ch", "mic_hw_ch",
        "amic", "aec", "aec_f", "aec_dtd", "aec_erle_x10", "ref_act",
        "bt_srv", "bt_acl", "bt_sco", "bt_iso", "bt_air",
    )
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_audio_adv_stats missing keys: {missing}")
    amic0, amic1 = _parse_pair(kv["amic"], "audio_adv.amic")
    aec_cfg, aec_mic = _parse_pair(kv["aec"], "audio_adv.aec")
    return {
        "route": _to_int(kv["route"], "audio_adv.route"),
        "rchg": _to_int(kv["rchg"], "audio_adv.rchg"),
        "spk_route": _to_int(kv["spk_route"], "audio_adv.spk_route"),
        "mic_mode": _to_int(kv["mic_mode"], "audio_adv.mic_mode"),
        "mic_ch": _to_int(kv["mic_ch"], "audio_adv.mic_ch"),
        "mic_hw_ch": _to_int(kv["mic_hw_ch"], "audio_adv.mic_hw_ch"),
        "primary_amic": amic0,
        "secondary_amic": amic1,
        "aec_cfg": aec_cfg,
        "aec_mic": aec_mic,
        "aec_f": _to_int(kv["aec_f"], "audio_adv.aec_f"),
        "aec_dtd": _to_int(kv["aec_dtd"], "audio_adv.aec_dtd"),
        "aec_erle_x10": _to_int(kv["aec_erle_x10"], "audio_adv.aec_erle_x10"),
        "ref_act": _to_int(kv["ref_act"], "audio_adv.ref_act"),
        "bt_srv": _to_int(kv["bt_srv"], "audio_adv.bt_srv"),
        "bt_acl": _to_int(kv["bt_acl"], "audio_adv.bt_acl"),
        "bt_sco": _to_int(kv["bt_sco"], "audio_adv.bt_sco"),
        "bt_iso": _to_int(kv["bt_iso"], "audio_adv.bt_iso"),
        "bt_air": _to_int(kv["bt_air"], "audio_adv.bt_air"),
    }


def parse_audio_dsp_stats(line: str) -> dict[str, int]:
    """Parse optional verbatim `hw.nx789j_audio_dsp_stats`."""
    s = _strip_sysctl_prefix(line, "hw.nx789j_audio_dsp_stats")
    kv = _parse_flat_kv(s)
    req = (
        "preset", "eq", "drc", "stereo", "trim", "width", "delay",
        "frames", "drc_f", "lim", "clip", "min_g", "pin", "pout",
        "depop_mode", "depop_tr", "depop_sil",
        "vdl_en", "vdl_g", "vdl_f", "vdl_pin", "vdl_pout", "vdl_lim", "vdl_clip",
    )
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_audio_dsp_stats missing keys: {missing}")
    trim_l, trim_r = _parse_pair(kv["trim"], "dsp.trim")
    delay_l, delay_r = _parse_pair(kv["delay"], "dsp.delay")
    vdl_rcv, vdl_spk = _parse_pair(kv["vdl_g"], "dsp.vdl_g")
    return {
        "preset": _to_int(kv["preset"], "dsp.preset"),
        "eq": _to_int(kv["eq"], "dsp.eq"),
        "drc": _to_int(kv["drc"], "dsp.drc"),
        "stereo": _to_int(kv["stereo"], "dsp.stereo"),
        "trim_l": trim_l,
        "trim_r": trim_r,
        "width": _to_int(kv["width"], "dsp.width"),
        "delay_l": delay_l,
        "delay_r": delay_r,
        "frames": _to_int(kv["frames"], "dsp.frames"),
        "drc_f": _to_int(kv["drc_f"], "dsp.drc_f"),
        "lim": _to_int(kv["lim"], "dsp.lim"),
        "clip": _to_int(kv["clip"], "dsp.clip"),
        "min_g": _to_int(kv["min_g"], "dsp.min_g"),
        "pin": _to_int(kv["pin"], "dsp.pin"),
        "pout": _to_int(kv["pout"], "dsp.pout"),
        "depop_mode": _to_int(kv["depop_mode"], "dsp.depop_mode"),
        "depop_tr": _to_int(kv["depop_tr"], "dsp.depop_tr"),
        "depop_sil": _to_int(kv["depop_sil"], "dsp.depop_sil"),
        "vdl_en": _to_int(kv["vdl_en"], "dsp.vdl_en"),
        "vdl_gain_rcv": vdl_rcv,
        "vdl_gain_spk": vdl_spk,
        "vdl_f": _to_int(kv["vdl_f"], "dsp.vdl_f"),
        "vdl_pin": _to_int(kv["vdl_pin"], "dsp.vdl_pin"),
        "vdl_pout": _to_int(kv["vdl_pout"], "dsp.vdl_pout"),
        "vdl_lim": _to_int(kv["vdl_lim"], "dsp.vdl_lim"),
        "vdl_clip": _to_int(kv["vdl_clip"], "dsp.vdl_clip"),
    }


def parse_voice_audio_stats(line: str) -> dict[str, int]:
    """Parse optional verbatim `hw.nx789j_voice_audio_stats`."""
    s = _strip_sysctl_prefix(line, "hw.nx789j_voice_audio_stats")
    kv = _parse_flat_kv(s)
    req = (
        "vmode", "changes", "spk_route", "trims", "earp_periods",
        "dtx_amp", "dtx_mic", "play_inflight", "play_prefill", "mic_keep",
        "parks", "parked", "eff_below",
    )
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_voice_audio_stats missing keys: {missing}")
    return {k: _to_int(kv[k], f"voice.{k}") for k in req}


def parse_speaker_stats(line: str) -> dict[str, int]:
    """Parse optional verbatim `hw.nx789j_speaker_stats`."""
    s = _strip_sysctl_prefix(line, "hw.nx789j_speaker_stats")
    kv = _parse_flat_kv(s)
    req = (
        "sm8750", "probe", "chip0", "chip1", "prep", "on", "broken",
        "vol", "temp", "vbat", "starts", "stops", "faults",
        "route", "rcv_prof", "rsw", "dsp_up", "periods", "refused", "last_st", "active",
    )
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_speaker_stats missing keys: {missing}")
    t0, t1 = _parse_pair(kv["temp"], "speaker.temp")
    v0, v1 = _parse_pair(kv["vbat"], "speaker.vbat")
    return {
        "sm8750": _to_int(kv["sm8750"], "speaker.sm8750"),
        "broken": _to_int(kv["broken"], "speaker.broken"),
        "temp0": t0,
        "temp1": t1,
        "vbat0": v0,
        "vbat1": v1,
        "starts": _to_int(kv["starts"], "speaker.starts"),
        "stops": _to_int(kv["stops"], "speaker.stops"),
        "faults": _to_int(kv["faults"], "speaker.faults"),
        "route": _to_int(kv["route"], "speaker.route"),
        "rcv_prof": _to_int(kv["rcv_prof"], "speaker.rcv_prof"),
        "rsw": _to_int(kv["rsw"], "speaker.rsw"),
        "dsp_up": _to_int(kv["dsp_up"], "speaker.dsp_up"),
        "periods": _to_int(kv["periods"], "speaker.periods"),
        "refused": _to_int(kv["refused"], "speaker.refused"),
        "active": _to_int(kv["active"], "speaker.active"),
    }


def parse_iris_diag(line: str) -> dict[str, Any]:
    """Parse verbatim `hw.nx789j_iris_diag` (supports both Wave-6 and Wave-7 `dma_live`)."""
    s = _strip_sysctl_prefix(line, "hw.nx789j_iris_diag")
    kv = _parse_flat_kv(s)
    req = (
        "fw", "hw", "active", "enc_sess", "enc_frames", "enc_avg_us", "enc_max_us",
        "dec_sess", "dec_frames", "last_err", "dec_avg_us", "dec_max_us", "rpmh_active",
    )
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_iris_diag missing keys: {missing}")
    out: dict[str, Any] = {k: _to_int(kv[k], f"iris.{k}") for k in req}
    out["dma_live"] = _to_int(kv["dma_live"], "iris.dma_live") if "dma_live" in kv else None
    return out


def parse_bundle_text(raw_text: str) -> dict[str, str]:
    """Extract sysctl values from a JSON dict, labeled sysctl dump, or unlabeled bundle."""
    text = raw_text.strip()
    if not text:
        raise ValueError("empty input bundle")
    if text.startswith("{"):
        obj = json.loads(text)
        if not isinstance(obj, dict):
            raise ValueError("JSON bundle must be an object")
        out: dict[str, str] = {}
        alias_map = {
            "bt_stats": "hw.nx789j_bt_stats",
            "bt_audio_link": "hw.nx789j_bt_audio_link",
            "audio_route": "hw.nx789j_audio_route",
            "audio_adv_stats": "hw.nx789j_audio_adv_stats",
            "audio_dsp_stats": "hw.nx789j_audio_dsp_stats",
            "voice_audio_stats": "hw.nx789j_voice_audio_stats",
            "speaker_stats": "hw.nx789j_speaker_stats",
            "iris_diag": "hw.nx789j_iris_diag",
            "iris_stats": "hw.nx789j_iris_diag",
        }
        for k, v in obj.items():
            if k in READONLY_ALLOWED_SYSCTLS:
                out[k] = str(v)
            elif k in alias_map:
                out[alias_map[k]] = str(v)
        return out

    found: dict[str, str] = {}
    for raw_ln in text.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        matched = False
        for name in READONLY_ALLOWED_SYSCTLS:
            if ln.startswith(name + ":") or ln.startswith(name + "=") or ln.startswith(name + " "):
                found[name] = ln
                matched = True
                break
        if matched:
            continue
        # Also tolerate alias `hw.nx789j_iris_stats:` -> `hw.nx789j_iris_diag`
        if ln.startswith("hw.nx789j_iris_stats:") or ln.startswith("hw.nx789j_iris_stats="):
            found["hw.nx789j_iris_diag"] = ln
            continue
        # Auto-classify unlabeled lines by unique signature tokens
        if "shared_rails_touched=" in ln and "bt_en(" in ln:
            found["hw.nx789j_bt_stats"] = ln
        elif "a2dp_codec=" in ln and "hfp_codec=" in ln and "a2dp_tx=" in ln:
            found["hw.nx789j_bt_audio_link"] = ln
        elif "aec_erle_x10=" in ln and "mic_hw_ch=" in ln:
            found["hw.nx789j_audio_adv_stats"] = ln
        elif "depop_mode=" in ln and "vdl_en=" in ln:
            found["hw.nx789j_audio_dsp_stats"] = ln
        elif "earp_periods=" in ln and "play_inflight=" in ln:
            found["hw.nx789j_voice_audio_stats"] = ln
        elif "chip0=" in ln and "rcv_prof=" in ln:
            found["hw.nx789j_speaker_stats"] = ln
        elif "enc_sess=" in ln and "dec_sess=" in ln and "rpmh_active=" in ln:
            found["hw.nx789j_iris_diag"] = ln
        elif re.fullmatch(r"[0-4]", ln) and "hw.nx789j_audio_route" not in found:
            found["hw.nx789j_audio_route"] = ln
    return found


def parse_series_stream(raw_text: str) -> list[dict[str, str]]:
    """Parse multi-sample stream from JSON array, NDJSON, or `--- SAMPLE ---` delimited text."""
    text = raw_text.strip()
    if not text:
        raise ValueError("empty series stream")
    if text.startswith("["):
        arr = json.loads(text)
        if not isinstance(arr, list):
            raise ValueError("JSON series must be a list")
        return [parse_bundle_text(json.dumps(item)) if isinstance(item, dict) else parse_bundle_text(str(item)) for item in arr]

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if lines and all(ln.startswith("{") and ln.endswith("}") for ln in lines):
        return [parse_bundle_text(ln) for ln in lines]

    chunks = re.split(r"(?m)^\s*(?:---|===)\s*SAMPLE\b[^\n]*$", text)
    samples: list[dict[str, str]] = []
    for ch in chunks:
        if ch.strip():
            samples.append(parse_bundle_text(ch))
    return samples


def verify_snapshot(
    bundle: dict[str, str],
    profile: str = "any",
    source: str = "bundle",
) -> dict[str, Any]:
    """Validate one full BT + Audio/AEC + Iris VPU telemetry snapshot."""
    if profile not in VALID_PROFILES:
        raise ValueError(f"unsupported profile: {profile!r}")

    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    warnings: list[str] = []

    def rec(name: str, ok: bool, detail: str, warn_only: bool = False) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            if warn_only:
                warnings.append(f"{name}: {detail}")
            else:
                failures.append(f"{name}: {detail}")

    # 0. Zero-PII & forbidden token audit on raw telemetry
    joined_raw = "\n".join(f"{k}={v}" for k, v in sorted(bundle.items()))
    pii_hits: list[str] = []
    for label, pat in PII_OR_FORBIDDEN_PATTERNS:
        if pat.search(joined_raw):
            pii_hits.append(label)
    zero_pii_ok = len(pii_hits) == 0
    rec("zero_pii_hygiene", zero_pii_ok, "clean" if zero_pii_ok else f"matched={pii_hits}")

    # Check required core sysctls present
    missing_core = [k for k in CORE_REQUIRED_SYSCTLS if k not in bundle]
    rec("core_sysctls_present", len(missing_core) == 0, f"present={len(CORE_REQUIRED_SYSCTLS) - len(missing_core)}/{len(CORE_REQUIRED_SYSCTLS)} missing={missing_core}")
    if missing_core:
        return {
            "schema": SINGLE_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "zero_pii_ok": zero_pii_ok,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "mode": source,
            "profile": profile,
            "checks_passed": sum(1 for c in checks if c["pass"]),
            "checks_failed": sum(1 for c in checks if not c["pass"]),
            "failures": failures,
            "warnings": warnings,
            "checks": checks,
            "telemetry": {},
        }

    # Parse all 5 core sysctls + optional enrichments
    try:
        bt = parse_bt_stats(bundle["hw.nx789j_bt_stats"])
        bt_link = parse_bt_audio_link(bundle["hw.nx789j_bt_audio_link"])
        route_val = parse_audio_route(bundle["hw.nx789j_audio_route"])
        audio_adv = parse_audio_adv_stats(bundle["hw.nx789j_audio_adv_stats"])
        iris = parse_iris_diag(bundle["hw.nx789j_iris_diag"])
        dsp = parse_audio_dsp_stats(bundle["hw.nx789j_audio_dsp_stats"]) if "hw.nx789j_audio_dsp_stats" in bundle else None
        voice = parse_voice_audio_stats(bundle["hw.nx789j_voice_audio_stats"]) if "hw.nx789j_voice_audio_stats" in bundle else None
        spk = parse_speaker_stats(bundle["hw.nx789j_speaker_stats"]) if "hw.nx789j_speaker_stats" in bundle else None
    except ValueError as exc:
        rec("sysctl_parse", False, str(exc))
        return {
            "schema": SINGLE_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "zero_pii_ok": zero_pii_ok,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "mode": source,
            "profile": profile,
            "checks_passed": sum(1 for c in checks if c["pass"]),
            "checks_failed": sum(1 for c in checks if not c["pass"]),
            "failures": failures,
            "warnings": warnings,
            "checks": checks,
            "telemetry": {},
        }

    # ---- Track 1: Bluetooth QCC2072 / WCN7851 ----
    rec(
        "bt_shared_rails_untouched",
        bt["shared_rails_touched"] == 0,
        f"shared_rails_touched={bt['shared_rails_touched']}",
    )
    rec(
        "bt_state_healthy",
        bt["state"] in BT_STATES and bt["state"] != "error" and bt["err"] == 0,
        f"state={bt['state']} err={bt['err']} phase={bt['phase']}",
    )
    bt_en = bt["bt_en"]
    bten_ok = (bt_en["brk"] == 0) and (
        bt_en["found"] == 0 or (bt_en["apid"] == 629 and bt_en["owner"] == 0 and bt_en["r41"] == 0x02)
    )
    rec(
        "bt_en_spmi_r41_intact",
        bten_ok,
        f"f={bt_en['found']} apid={bt_en['apid']} owner={bt_en['owner']} r41={bt_en['r41']:#04x} brk={bt_en['brk']}",
    )
    rec(
        "bt_zero_hw_errors",
        bt["s3"]["hwe"] == 0,
        f"hwe={bt['s3']['hwe']} h4_resync={bt['s3']['h4_resync']}",
    )
    if bt["state"] == "ready" and bt["s3"]["srv"] == 1:
        rec(
            "bt_ready_transport",
            bt["hci"]["rst"] == 1
            and bt["se14"]["map"] == 1
            and bt["se14"]["baud"] in (115200, 3200000)
            and bt["chip"]["ok"] == 1
            and bt["s3"]["kctl_up"] == 1,
            f"rst={bt['hci']['rst']} map={bt['se14']['map']} baud={bt['se14']['baud']} chip_ok={bt['chip']['ok']} kctl={bt['s3']['kctl_up']}",
        )
        rec(
            "bt_rx_zero_loss",
            bt["rx"]["lost"] == 0,
            f"rx_tot={bt['rx']['tot']} rx_lost={bt['rx']['lost']}",
        )

    rec(
        "bt_stats_link_parity",
        bt["s3"]["srv"] == bt_link["srv"]
        and bt["aud"]["acl"] == bt_link["acl"]
        and bt["aud"]["sco"] == bt_link["sco"]
        and bt["aud"]["iso"] == bt_link["iso"]
        and bt_link["hint"] in (0, 2, 3),
        f"srv={bt['s3']['srv']}/{bt_link['srv']} acl={bt['aud']['acl']}/{bt_link['acl']} sco={bt['aud']['sco']}/{bt_link['sco']} iso={bt['aud']['iso']}/{bt_link['iso']} hint={bt_link['hint']}",
    )
    rec(
        "bt_a2dp_no_dangling_handle",
        not (bt_link["acl"] == 0 and bt_link["a2dp"] != 0),
        f"acl={bt_link['acl']} a2dp={bt_link['a2dp']} a2dp_codec={bt_link['a2dp_codec']}",
    )
    rec(
        "bt_hfp_hint_priority",
        (bt_link["sco"] == 0 and bt_link["iso"] == 0) or bt_link["hint"] == 3,
        f"sco={bt_link['sco']} iso={bt_link['iso']} hint={bt_link['hint']}",
    )

    # ---- Track 2: Call Audio / Multi-Mic / AEC / 5-Way Route / DSP ----
    rec(
        "audio_route_valid_and_synced",
        route_val in ROUTE_NAMES and route_val == audio_adv["route"],
        f"sysctl_route={route_val} ({ROUTE_NAMES.get(route_val, 'invalid')}) adv_route={audio_adv['route']}",
    )
    rec(
        "audio_mic_geometry_valid",
        audio_adv["mic_mode"] in (0, 1, 2)
        and audio_adv["mic_ch"] in (1, 2)
        and audio_adv["mic_hw_ch"] in (0, 1, 2),
        f"mic_mode={audio_adv['mic_mode']} ch={audio_adv['mic_ch']} hw_ch={audio_adv['mic_hw_ch']}",
    )
    rec(
        "audio_bt_cross_track_parity",
        audio_adv["bt_srv"] == bt_link["srv"]
        and audio_adv["bt_acl"] == bt_link["acl"]
        and audio_adv["bt_sco"] == bt_link["sco"]
        and audio_adv["bt_iso"] == bt_link["iso"],
        f"adv_bt=({audio_adv['bt_srv']},{audio_adv['bt_acl']},{audio_adv['bt_sco']},{audio_adv['bt_iso']}) vs link=({bt_link['srv']},{bt_link['acl']},{bt_link['sco']},{bt_link['iso']})",
    )
    no_stale_bt_route = True
    if route_val == 2:
        no_stale_bt_route = bt_link["srv"] == 1 and (bt_link["acl"] > 0 or bt_link["a2dp"] == 1)
    elif route_val == 3:
        no_stale_bt_route = bt_link["srv"] == 1 and (bt_link["sco"] > 0 or bt_link["iso"] > 0)
    rec(
        "audio_no_stale_bt_route",
        no_stale_bt_route,
        f"route={ROUTE_NAMES.get(route_val, route_val)} srv={bt_link['srv']} acl={bt_link['acl']} sco={bt_link['sco']} iso={bt_link['iso']} a2dp={bt_link['a2dp']}",
    )
    rec(
        "audio_aec_erle_bounds",
        0 <= audio_adv["aec_erle_x10"] <= 900,
        f"aec={audio_adv['aec_cfg']}/{audio_adv['aec_mic']} frames={audio_adv['aec_f']} erle={audio_adv['aec_erle_x10'] / 10.0:.1f}dB dtd={audio_adv['aec_dtd']}",
    )

    if dsp is not None:
        rec(
            "audio_dsp_invariants",
            0 <= dsp["preset"] <= 3
            and 0 <= dsp["delay_l"] <= 8
            and 0 <= dsp["delay_r"] <= 8
            and dsp["min_g"] <= 32768
            and dsp["clip"] == 0
            and dsp["vdl_clip"] == 0,
            f"preset={dsp['preset']} delay={dsp['delay_l']}/{dsp['delay_r']} clip={dsp['clip']} vdl_clip={dsp['vdl_clip']} depop_tr={dsp['depop_tr']}",
        )
    if voice is not None:
        rec(
            "audio_voice_stats_valid",
            voice["vmode"] in (0, 1, 2) and voice["spk_route"] in (0, 1),
            f"vmode={voice['vmode']} spk_route={voice['spk_route']} earp_periods={voice['earp_periods']} eff_below={voice['eff_below']}",
        )
    if spk is not None:
        rec(
            "audio_speaker_hw_healthy",
            spk["broken"] == 0
            and spk["faults"] == 0
            and 0 <= spk["temp0"] <= 95
            and 0 <= spk["temp1"] <= 95,
            f"broken={spk['broken']} faults={spk['faults']} temp={spk['temp0']}/{spk['temp1']}C rcv_prof={spk['rcv_prof']}",
        )

    # ---- Track 3: SM8750 Iris VPU v3.5 ----
    rec(
        "iris_session_and_err_clean",
        0 <= iris["active"] <= 4 and iris["last_err"] == 0,
        f"fw={iris['fw']} hw={iris['hw']} active={iris['active']} last_err={iris['last_err']}",
    )
    if iris["active"] > 0:
        rec(
            "iris_active_power_and_hw",
            iris["fw"] == 1 and iris["hw"] == 1 and iris["rpmh_active"] == 1,
            f"active={iris['active']} fw={iris['fw']} hw={iris['hw']} rpmh_active={iris['rpmh_active']}",
        )
    else:
        rec(
            "iris_idle_zero_rpmh_leak",
            iris["rpmh_active"] == 0,
            f"active=0 rpmh_active={iris['rpmh_active']}",
        )
        if iris["dma_live"] is not None:
            rec(
                "iris_idle_zero_dma_leak",
                iris["dma_live"] == 0,
                f"active=0 dma_live={iris['dma_live']}",
            )
    if iris["enc_frames"] > 0:
        rec(
            "iris_enc_latency_sane",
            0 < iris["enc_avg_us"] <= iris["enc_max_us"] <= 250000,
            f"enc_frames={iris['enc_frames']} avg={iris['enc_avg_us']}us max={iris['enc_max_us']}us",
        )
    if iris["dec_frames"] > 0:
        rec(
            "iris_dec_latency_sane",
            0 < iris["dec_avg_us"] <= iris["dec_max_us"] <= 250000,
            f"dec_frames={iris['dec_frames']} avg={iris['dec_avg_us']}us max={iris['dec_max_us']}us",
        )

    # ---- Operational profile assertions ----
    if profile == "boot-idle":
        rec(
            "profile_boot_idle",
            route_val == 0 and iris["active"] == 0 and iris["rpmh_active"] == 0 and (iris["dma_live"] in (None, 0)),
            f"bt_state={bt['state']} route={route_val} iris_active={iris['active']} dma_live={iris['dma_live']}",
        )
    elif profile == "bt-a2dp":
        rec(
            "profile_bt_a2dp",
            bt["state"] == "ready"
            and bt_link["srv"] == 1
            and bt_link["acl"] >= 1
            and bt_link["a2dp"] == 1
            and bt_link["a2dp_tx"] > 0
            and route_val == 2,
            f"state={bt['state']} acl={bt_link['acl']} a2dp={bt_link['a2dp']} a2dp_tx={bt_link['a2dp_tx']} route={route_val}",
        )
    elif profile == "hfp-call":
        rec(
            "profile_hfp_call",
            bt["state"] == "ready"
            and bt_link["srv"] == 1
            and (bt_link["sco"] >= 1 or bt_link["iso"] >= 1)
            and route_val == 3
            and audio_adv["aec_cfg"] == 1
            and audio_adv["aec_f"] > 0
            and audio_adv["aec_erle_x10"] >= 80,
            f"sco={bt_link['sco']} iso={bt_link['iso']} route={route_val} aec_f={audio_adv['aec_f']} erle={audio_adv['aec_erle_x10'] / 10.0:.1f}dB",
        )
    elif profile == "earpiece-call":
        rec(
            "profile_earpiece_call",
            route_val == 1
            and audio_adv["spk_route"] == 1
            and audio_adv["mic_mode"] == 2
            and audio_adv["aec_cfg"] == 1
            and audio_adv["aec_mic"] == 1
            and audio_adv["aec_f"] >= 25
            and audio_adv["aec_erle_x10"] >= 80,
            f"route={route_val} spk_route={audio_adv['spk_route']} mic_mode={audio_adv['mic_mode']} aec_f={audio_adv['aec_f']} erle={audio_adv['aec_erle_x10'] / 10.0:.1f}dB",
        )
    elif profile == "iris-video":
        rec(
            "profile_iris_video",
            iris["fw"] == 1 and iris["hw"] == 1 and (iris["enc_frames"] > 0 or iris["dec_frames"] > 0),
            f"fw={iris['fw']} hw={iris['hw']} enc={iris['enc_frames']} dec={iris['dec_frames']} active={iris['active']}",
        )

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    verdict = "FAIL" if failures else ("WARN" if warnings else "PASS")
    return {
        "schema": SINGLE_SCHEMA,
        "verdict": verdict,
        "readonly": True,
        "zero_pii_ok": zero_pii_ok,
        "lun5_touched": False,
        "shared_rails_touched": bt["shared_rails_touched"],
        "mode": source,
        "profile": profile,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "failures": failures,
        "warnings": warnings,
        "checks": checks,
        "telemetry": {
            "bt": bt,
            "bt_link": bt_link,
            "audio_route": route_val,
            "audio_route_name": ROUTE_NAMES.get(route_val, "unknown"),
            "audio_adv": audio_adv,
            "audio_dsp": dsp,
            "voice_audio": voice,
            "speaker": spk,
            "iris": iris,
        },
    }


def verify_series(
    samples: Sequence[dict[str, str]],
    series_profile: str = "any",
    source: str = "series",
) -> dict[str, Any]:
    """Validate multi-sample time-series monotonicity, error stability & session lifecycles."""
    if series_profile not in VALID_SERIES_PROFILES:
        raise ValueError(f"unsupported series profile: {series_profile!r}")

    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    warnings: list[str] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    rec("series_min_samples", len(samples) >= 2, f"samples={len(samples)}")
    if len(samples) < 2:
        return {
            "schema": SERIES_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "mode": source,
            "series_profile": series_profile,
            "sample_count": len(samples),
            "checks_passed": sum(1 for c in checks if c["pass"]),
            "checks_failed": sum(1 for c in checks if not c["pass"]),
            "failures": failures,
            "warnings": warnings,
            "checks": checks,
            "samples_summary": [],
        }

    per_sample: list[dict[str, Any]] = []
    max_shared_rails = 0
    all_zero_pii = True
    for idx, b in enumerate(samples):
        res = verify_snapshot(b, profile="any", source=f"{source}[{idx}]")
        per_sample.append(res)
        max_shared_rails = max(max_shared_rails, int(res.get("shared_rails_touched") or 0))
        if not res.get("zero_pii_ok", True):
            all_zero_pii = False
        rec(
            f"sample_{idx}_snapshot",
            res["verdict"] == "PASS",
            f"verdict={res['verdict']} pass={res['checks_passed']} fail={res['checks_failed']}"
            + (f" ({res['failures'][0]})" if res["failures"] else ""),
        )

    # Extract parsed telemetry rows if all parsed
    tels = [r["telemetry"] for r in per_sample if r.get("telemetry")]
    if len(tels) == len(samples):
        mono_paths: list[tuple[str, Callable[[dict[str, Any]], int]]] = [
            ("bt.rx.tot", lambda t: t["bt"]["rx"]["tot"]),
            ("bt.s3.tx_pkts", lambda t: t["bt"]["s3"]["tx_pkts"]),
            ("bt.s3.h4_ok", lambda t: t["bt"]["s3"]["h4_ok"]),
            ("bt_link.acl_tx", lambda t: t["bt_link"]["acl_tx"]),
            ("bt_link.sco_tx", lambda t: t["bt_link"]["sco_tx"]),
            ("bt_link.a2dp_tx", lambda t: t["bt_link"]["a2dp_tx"]),
            ("audio_adv.rchg", lambda t: t["audio_adv"]["rchg"]),
            ("audio_adv.aec_f", lambda t: t["audio_adv"]["aec_f"]),
            ("iris.enc_sess", lambda t: t["iris"]["enc_sess"]),
            ("iris.enc_frames", lambda t: t["iris"]["enc_frames"]),
            ("iris.dec_sess", lambda t: t["iris"]["dec_sess"]),
            ("iris.dec_frames", lambda t: t["iris"]["dec_frames"]),
        ]
        mono_bad: list[str] = []
        for label, fn in mono_paths:
            for i in range(1, len(tels)):
                prev_v, cur_v = fn(tels[i - 1]), fn(tels[i])
                if cur_v < prev_v:
                    mono_bad.append(f"{label}[{i - 1}->{i}]:{prev_v}->{cur_v}")
        rec(
            "series_monotonic_counters",
            len(mono_bad) == 0,
            "12/12 monotonic" if not mono_bad else f"regressions={mono_bad}",
        )

        # Zero error growth across soak
        hwe_delta = tels[-1]["bt"]["s3"]["hwe"] - tels[0]["bt"]["s3"]["hwe"]
        lost_delta = tels[-1]["bt"]["rx"]["lost"] - tels[0]["bt"]["rx"]["lost"]
        brk_delta = tels[-1]["bt"]["bt_en"]["brk"] - tels[0]["bt"]["bt_en"]["brk"]
        rec(
            "series_zero_error_growth",
            hwe_delta == 0 and lost_delta == 0 and brk_delta == 0,
            f"delta_hwe={hwe_delta} delta_rx_lost={lost_delta} delta_spmi_brk={brk_delta}",
        )

        # Series operational profiles
        if series_profile == "a2dp-disconnect":
            first, last = tels[0], tels[-1]
            ok = (
                first["bt_link"]["a2dp"] == 1
                and first["audio_route"] == 2
                and last["bt_link"]["a2dp"] == 0
                and last["audio_route"] in (0, 1)
            )
            rec(
                "series_profile_a2dp_disconnect",
                ok,
                f"start(a2dp={first['bt_link']['a2dp']},route={first['audio_route']}) -> end(a2dp={last['bt_link']['a2dp']},route={last['audio_route']})",
            )
        elif series_profile == "hfp-call-soak":
            sco_delta = tels[-1]["bt_link"]["sco_tx"] - tels[0]["bt_link"]["sco_tx"]
            aec_delta = tels[-1]["audio_adv"]["aec_f"] - tels[0]["audio_adv"]["aec_f"]
            min_erle = min(t["audio_adv"]["aec_erle_x10"] for t in tels)
            all_hfp = all(t["audio_route"] == 3 and (t["bt_link"]["sco"] >= 1 or t["bt_link"]["iso"] >= 1) for t in tels)
            rec(
                "series_profile_hfp_call_soak",
                all_hfp and sco_delta > 0 and aec_delta > 0 and min_erle >= 120,
                f"all_hfp={all_hfp} delta_sco_tx={sco_delta} delta_aec_f={aec_delta} min_erle={min_erle / 10.0:.1f}dB",
            )
        elif series_profile == "iris-session-lifecycle":
            had_active = any(t["iris"]["active"] >= 1 and t["iris"]["rpmh_active"] == 1 for t in tels)
            frames_delta = (
                (tels[-1]["iris"]["enc_frames"] - tels[0]["iris"]["enc_frames"])
                + (tels[-1]["iris"]["dec_frames"] - tels[0]["iris"]["dec_frames"])
            )
            last_i = tels[-1]["iris"]
            clean_end = last_i["active"] == 0 and last_i["rpmh_active"] == 0 and (last_i["dma_live"] in (None, 0))
            rec(
                "series_profile_iris_lifecycle",
                had_active and frames_delta > 0 and clean_end,
                f"had_active={had_active} delta_frames={frames_delta} end(active={last_i['active']},rpmh={last_i['rpmh_active']},dma_live={last_i['dma_live']})",
            )

    samples_summary = [
        {
            "idx": i,
            "verdict": r["verdict"],
            "route": r["telemetry"].get("audio_route_name", "?") if r.get("telemetry") else "?",
            "bt_state": r["telemetry"]["bt"]["state"] if r.get("telemetry") else "?",
            "bt_a2dp": r["telemetry"]["bt_link"]["a2dp"] if r.get("telemetry") else 0,
            "bt_sco": r["telemetry"]["bt_link"]["sco"] if r.get("telemetry") else 0,
            "aec_erle_db": round(r["telemetry"]["audio_adv"]["aec_erle_x10"] / 10.0, 1) if r.get("telemetry") else 0.0,
            "aec_f": r["telemetry"]["audio_adv"]["aec_f"] if r.get("telemetry") else 0,
            "iris_active": r["telemetry"]["iris"]["active"] if r.get("telemetry") else 0,
            "iris_frames": (r["telemetry"]["iris"]["enc_frames"] + r["telemetry"]["iris"]["dec_frames"]) if r.get("telemetry") else 0,
            "iris_dma_live": r["telemetry"]["iris"]["dma_live"] if r.get("telemetry") else None,
        }
        for i, r in enumerate(per_sample)
    ]

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    verdict = "FAIL" if failures else ("WARN" if warnings else "PASS")
    return {
        "schema": SERIES_SCHEMA,
        "verdict": verdict,
        "readonly": True,
        "zero_pii_ok": all_zero_pii,
        "lun5_touched": False,
        "shared_rails_touched": max_shared_rails,
        "mode": source,
        "series_profile": series_profile,
        "sample_count": len(samples),
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "failures": failures,
        "warnings": warnings,
        "checks": checks,
        "samples_summary": samples_summary,
    }


def _find_hot_py(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return p
        raise FileNotFoundError(f"Specified --hot-py not found: {explicit}")
    repo_root = Path(__file__).resolve().parents[2]
    for cand in (
        repo_root / "scripts" / "host" / "hot.py",
        repo_root / "scripts" / "hot.py",
        Path("hot.py"),
    ):
        if cand.is_file():
            return cand
    raise FileNotFoundError("hot.py not found; pass --hot-py PATH or use --stdin / --offline-fixture")


def _run_readonly_com7_sysctl(
    hot_py: Path,
    port: str,
    sysctl_name: str,
    timeout_s: int,
    runner=subprocess.run,
) -> str:
    """Execute strictly read-only `hot.py --port PORT sysctl NAME` (ZERO value arg, shell=False)."""
    safe_port = assert_valid_serial_port(port)
    safe_name = assert_readonly_sysctl_name(sysctl_name)
    argv = [sys.executable, str(hot_py), "--port", safe_port, "sysctl", safe_name]
    assert_readonly_com7_argv(argv)
    proc = runner(argv, capture_output=True, text=True, timeout=timeout_s, shell=False)
    if proc.returncode != 0:
        raise RuntimeError(f"hot.py sysctl {safe_name} failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()[:160]}")
    return (proc.stdout or "").strip()


def capture_com7_snapshot(
    port: str,
    hot_py: Path,
    timeout_s: int,
    include_optional: bool = True,
    runner=subprocess.run,
) -> dict[str, str]:
    """Capture one strictly read-only snapshot over COM7."""
    bundle: dict[str, str] = {}
    for name in CORE_REQUIRED_SYSCTLS:
        bundle[name] = _run_readonly_com7_sysctl(hot_py, port, name, timeout_s, runner=runner)
    if include_optional:
        for name in OPTIONAL_ENRICHMENT_SYSCTLS:
            try:
                out = _run_readonly_com7_sysctl(hot_py, port, name, timeout_s, runner=runner)
                if out:
                    bundle[name] = out
            except Exception:
                pass
    return bundle


def run_com7_single(
    port: str,
    hot_py_arg: str | None,
    profile: str,
    timeout_s: int,
    runner=subprocess.run,
) -> dict[str, Any]:
    hot_py = _find_hot_py(hot_py_arg)
    bundle = capture_com7_snapshot(port, hot_py, timeout_s, include_optional=True, runner=runner)
    return verify_snapshot(bundle, profile=profile, source=f"com7:{port}")


def run_com7_series(
    port: str,
    count: int,
    interval_ms: int,
    hot_py_arg: str | None,
    series_profile: str,
    timeout_s: int,
    runner=subprocess.run,
    sleeper=time.sleep,
) -> dict[str, Any]:
    if not (2 <= count <= 120):
        raise ValueError(f"--com7-series count must be in 2..120 (got {count})")
    if not (50 <= interval_ms <= 60000):
        raise ValueError(f"--interval-ms must be in 50..60000 (got {interval_ms})")
    hot_py = _find_hot_py(hot_py_arg)
    samples: list[dict[str, str]] = []
    for idx in range(count):
        samples.append(capture_com7_snapshot(port, hot_py, timeout_s, include_optional=True, runner=runner))
        if idx + 1 < count:
            sleeper(interval_ms / 1000.0)
    return verify_series(samples, series_profile=series_profile, source=f"com7-series:{port}")


# ---- Deterministic Offline Fixtures (Verbatim Kernel Format Strings) ----

def _make_bt_stats(
    *,
    state: str = "ready",
    err: int = 0,
    r41: int = 0x02,
    brk: int = 0,
    srv: int = 1,
    kctl_up: int = 1,
    rx_tot: int = 4096,
    rx_lost: int = 0,
    tx_pkts: int = 120,
    h4_ok: int = 120,
    acl_tx: int = 0,
    sco_tx: int = 0,
    hwe: int = 0,
    acl_cnt: int = 0,
    sco_cnt: int = 0,
    iso_cnt: int = 0,
    shared_rails: int = 0,
) -> str:
    return (
        f"state={state} mode=3 err={err} phase={state} "
        f"bt_en(f=1,a=629,o=0,r41={r41:#04x},on=1,up=1,dn=0,rt=0,brk={brk}) sw_ctrl=0 "
        "se14(map=1,fw=0x206,p=2,txd=48,rxd=48,baud=3200000,os=16,div=2,peri=1,fb=0) "
        "chip(ok=1,prod=0x21,soc=0x40210200,rom=0x200,patch=0x0,sv=0x2000200,rv=20,pq=1,bid=0x2a/1) "
        "fw(part=bluetooth_b,patch=gngbtfw20.mbn/165000B/675s/m3,nvm=gngbtnv20.b2a/3100B/13s,rf=86:0000/222:0/267:0:0000) "
        "hci(rst=1,ver=13,rev=0x2000,lmp=13,mfg=0x001d,sub=0x2) "
        "bdaddr=02:00:00:00:00:01(ok=1,def=0,drv=1) "
        f"rx(tot={rx_tot},lost={rx_lost},ibs=0) le(rep=12,dev=3) rssi(adv=-52/-55,inq=-127/-127) "
        f"s3(en=1,srv={srv},kctl={kctl_up}/1,tx={tx_pkts}/{tx_pkts * 32}B,rx={rx_tot}B,vsc=4,lp=1,sc=1/0,iq=0/0,se=3,"
        f"adv=12,inq=0,h4={h4_ok}/0,acl={acl_tx}/{acl_tx},sco={sco_tx}/{sco_tx},iso=0/0,hwe={hwe},p18=1,ref=0/0x0:0x0) "
        f"aud(acl={acl_cnt},sco={sco_cnt},iso={iso_cnt},am=3,cmd=4,rst=1,hid=0,nrdy=0,kw=0) "
        f"shared_rails_touched={shared_rails}"
    )


def _make_bt_link(
    *,
    srv: int = 1,
    acl: int = 0,
    sco: int = 0,
    iso: int = 0,
    a2dp: int = 0,
    a2dp_codec: int = 0,
    hfp_codec: int = 0,
    hint: int = 0,
    acl_tx: int = 0,
    sco_tx: int = 0,
    a2dp_tx: int = 0,
) -> str:
    return (
        f"srv={srv} acl={acl} sco={sco} iso={iso} a2dp={a2dp} "
        f"a2dp_codec={a2dp_codec} hfp_codec={hfp_codec} hint={hint} "
        f"acl_tx={acl_tx} sco_tx={sco_tx} a2dp_tx={a2dp_tx}"
    )


def _make_audio_adv(
    *,
    route: int = 0,
    rchg: int = 1,
    spk_route: int = 0,
    mic_mode: int = 0,
    mic_ch: int = 1,
    mic_hw_ch: int = 1,
    aec_cfg: int = 1,
    aec_mic: int = 0,
    aec_f: int = 0,
    aec_dtd: int = 0,
    aec_erle_x10: int = 0,
    ref_act: int = 0,
    bt_srv: int = 1,
    bt_acl: int = 0,
    bt_sco: int = 0,
    bt_iso: int = 0,
    bt_air: int = 3,
) -> str:
    return (
        f"route={route} rchg={rchg} spk_route={spk_route} mic_mode={mic_mode} "
        f"mic_ch={mic_ch} mic_hw_ch={mic_hw_ch} amic=3/1 "
        f"aec={aec_cfg}/{aec_mic} aec_f={aec_f} aec_dtd={aec_dtd} aec_erle_x10={aec_erle_x10} ref_act={ref_act} "
        f"bt_srv={bt_srv} bt_acl={bt_acl} bt_sco={bt_sco} bt_iso={bt_iso} bt_air={bt_air}"
    )


def _make_audio_dsp(
    *,
    preset: int = 1,
    delay_l: int = 0,
    delay_r: int = 0,
    clip: int = 0,
    vdl_clip: int = 0,
    depop_tr: int = 2,
) -> str:
    return (
        f"preset={preset} eq=1 drc=1 stereo=1 trim=32768/32768 width=32768 delay={delay_l}/{delay_r} "
        f"frames=500 drc_f=120 lim=0 clip={clip} min_g=24576 pin=18000 pout=16200 "
        f"depop_mode=0 depop_tr={depop_tr} depop_sil=1 "
        f"vdl_en=1 vdl_g=16384/24576 vdl_f=100 vdl_pin=12000 vdl_pout=11500 vdl_lim=0 vdl_clip={vdl_clip}"
    )


def _make_iris_diag(
    *,
    fw: int = 1,
    hw: int = 1,
    active: int = 0,
    enc_sess: int = 0,
    enc_frames: int = 0,
    enc_avg_us: int = 0,
    enc_max_us: int = 0,
    dec_sess: int = 0,
    dec_frames: int = 0,
    last_err: int = 0,
    dec_avg_us: int = 0,
    dec_max_us: int = 0,
    rpmh_active: int = 0,
    dma_live: int | None = 0,
) -> str:
    base = (
        f"fw={fw} hw={hw} active={active} enc_sess={enc_sess} enc_frames={enc_frames} "
        f"enc_avg_us={enc_avg_us} enc_max_us={enc_max_us} dec_sess={dec_sess} dec_frames={dec_frames} "
        f"last_err={last_err} dec_avg_us={dec_avg_us} dec_max_us={dec_max_us} rpmh_active={rpmh_active}"
    )
    if dma_live is not None:
        base += f" dma_live={dma_live}"
    return base


def build_single_fixtures() -> dict[str, tuple[str, dict[str, str]]]:
    """Return deterministic healthy single-shot fixtures `(profile, bundle)`."""
    return {
        "boot-idle": (
            "boot-idle",
            {
                "hw.nx789j_bt_stats": _make_bt_stats(),
                "hw.nx789j_bt_audio_link": _make_bt_link(),
                "hw.nx789j_audio_route": "0",
                "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0),
                "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=1, delay_l=0, delay_r=0),
                "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
            },
        ),
        "bt-a2dp": (
            "bt-a2dp",
            {
                "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=1, acl_tx=820, rx_tot=32768, tx_pkts=900, h4_ok=900),
                "hw.nx789j_bt_audio_link": _make_bt_link(acl=1, a2dp=1, a2dp_codec=2, hint=2, acl_tx=820, a2dp_tx=800),
                "hw.nx789j_audio_route": "2",
                "hw.nx789j_audio_adv_stats": _make_audio_adv(route=2, rchg=3, bt_acl=1),
                "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=1, delay_l=8, delay_r=8),
                "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, dec_sess=1, dec_frames=300, dec_avg_us=1800, dec_max_us=4200, rpmh_active=0, dma_live=0),
            },
        ),
        "hfp-call": (
            "hfp-call",
            {
                "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=1, sco_cnt=1, acl_tx=400, sco_tx=1500, rx_tot=98000, tx_pkts=2000, h4_ok=2000),
                "hw.nx789j_bt_audio_link": _make_bt_link(acl=1, sco=1, hfp_codec=2, hint=3, acl_tx=400, sco_tx=1500),
                "hw.nx789j_audio_route": "3",
                "hw.nx789j_audio_adv_stats": _make_audio_adv(route=3, rchg=5, mic_mode=2, mic_ch=2, mic_hw_ch=2, aec_cfg=1, aec_mic=1, aec_f=480, aec_dtd=14, aec_erle_x10=285, ref_act=1, bt_acl=1, bt_sco=1),
                "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=2),
                "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, rpmh_active=0, dma_live=0),
            },
        ),
        "earpiece-call": (
            "earpiece-call",
            {
                "hw.nx789j_bt_stats": _make_bt_stats(),
                "hw.nx789j_bt_audio_link": _make_bt_link(),
                "hw.nx789j_audio_route": "1",
                "hw.nx789j_audio_adv_stats": _make_audio_adv(route=1, rchg=4, spk_route=1, mic_mode=2, mic_ch=2, mic_hw_ch=2, aec_cfg=1, aec_mic=1, aec_f=600, aec_dtd=9, aec_erle_x10=596, ref_act=1),
                "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=2, depop_tr=4),
                "hw.nx789j_voice_audio_stats": "vmode=2 changes=2 spk_route=1 trims=0 earp_periods=600 dtx_amp=0 dtx_mic=0 play_inflight=3 play_prefill=1920 mic_keep=480 parks=0 parked=0 eff_below=0",
                "hw.nx789j_speaker_stats": "sm8750=1 probe=2 chip0=0x2013 chip1=0x2013 prep=1/1 on=0/1 broken=0 vol=0/24 temp=32/34 vbat=4120/4115 starts=4 stops=3 faults=0 route=1 rcv_prof=1 rsw=2 dsp_up=1 periods=1200 refused=0 last_st=0x0 active=1",
                "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
            },
        ),
        "iris-video": (
            "iris-video",
            {
                "hw.nx789j_bt_stats": _make_bt_stats(),
                "hw.nx789j_bt_audio_link": _make_bt_link(),
                "hw.nx789j_audio_route": "0",
                "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0, mic_mode=1, mic_ch=2, mic_hw_ch=2),
                "hw.nx789j_iris_diag": _make_iris_diag(
                    fw=1, hw=1, active=1,
                    enc_sess=2, enc_frames=360, enc_avg_us=4100, enc_max_us=8900,
                    dec_sess=1, dec_frames=180, dec_avg_us=2200, dec_max_us=5100,
                    rpmh_active=1, dma_live=14,
                ),
            },
        ),
        "legacy-iris-compat": (
            "any",
            {
                "hw.nx789j_bt_stats": _make_bt_stats(),
                "hw.nx789j_bt_audio_link": _make_bt_link(),
                "hw.nx789j_audio_route": "0",
                "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0),
                "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, dec_sess=1, dec_frames=60, dec_avg_us=2100, dec_max_us=4500, rpmh_active=0, dma_live=None),
            },
        ),
    }


def build_negative_single_fixtures() -> dict[str, tuple[str, dict[str, str], str]]:
    """Return negative tamper cases `(profile, bundle, expected_failure_prefix)`."""
    base = build_single_fixtures()["boot-idle"][1]
    earp = build_single_fixtures()["earpiece-call"][1]
    return {
        "neg_shared_rail_touched": (
            "any",
            {**base, "hw.nx789j_bt_stats": _make_bt_stats(shared_rails=1)},
            "bt_shared_rails_untouched",
        ),
        "neg_bt_r41_mutated": (
            "any",
            {**base, "hw.nx789j_bt_stats": _make_bt_stats(r41=0x00)},
            "bt_en_spmi_r41_intact",
        ),
        "neg_bt_hw_error": (
            "any",
            {**base, "hw.nx789j_bt_stats": _make_bt_stats(hwe=1)},
            "bt_zero_hw_errors",
        ),
        "neg_a2dp_dangling_no_acl": (
            "any",
            {**base, "hw.nx789j_bt_audio_link": _make_bt_link(acl=0, a2dp=1, hint=2)},
            "bt_a2dp_no_dangling_handle",
        ),
        "neg_route_mismatch": (
            "any",
            {**base, "hw.nx789j_audio_route": "2"},
            "audio_route_valid_and_synced",
        ),
        "neg_stale_hfp_route": (
            "any",
            {**base, "hw.nx789j_audio_route": "3", "hw.nx789j_audio_adv_stats": _make_audio_adv(route=3)},
            "audio_no_stale_bt_route",
        ),
        "neg_aec_collapsed": (
            "earpiece-call",
            {
                **earp,
                "hw.nx789j_audio_adv_stats": _make_audio_adv(
                    route=1, rchg=4, spk_route=1, mic_mode=2, mic_ch=2, mic_hw_ch=2,
                    aec_cfg=1, aec_mic=1, aec_f=200, aec_erle_x10=10, ref_act=1,
                ),
            },
            "profile_earpiece_call",
        ),
        "neg_iris_dma_leak": (
            "any",
            {**base, "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, rpmh_active=0, dma_live=2)},
            "iris_idle_zero_dma_leak",
        ),
        "neg_iris_rpmh_leak": (
            "any",
            {**base, "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, rpmh_active=1, dma_live=0)},
            "iris_idle_zero_rpmh_leak",
        ),
    }


def build_series_fixtures() -> dict[str, tuple[str, list[dict[str, str]]]]:
    """Return deterministic healthy multi-sample soak scenarios."""
    return {
        "series-a2dp-disconnect": (
            "a2dp-disconnect",
            [
                {
                    "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=2, acl_tx=500, rx_tot=20000, tx_pkts=600, h4_ok=600),
                    "hw.nx789j_bt_audio_link": _make_bt_link(acl=2, a2dp=1, a2dp_codec=2, hint=2, acl_tx=500, a2dp_tx=480),
                    "hw.nx789j_audio_route": "2",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=2, rchg=2, bt_acl=2),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
                },
                {
                    "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=2, acl_tx=680, rx_tot=28000, tx_pkts=780, h4_ok=780),
                    "hw.nx789j_bt_audio_link": _make_bt_link(acl=2, a2dp=1, a2dp_codec=2, hint=2, acl_tx=680, a2dp_tx=650),
                    "hw.nx789j_audio_route": "2",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=2, rchg=2, bt_acl=2),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
                },
                {
                    # A2DP headset disconnected while 1 BLE keyboard ACL handle remains (Wave-6 BT-2 fix!)
                    "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=1, acl_tx=700, rx_tot=30000, tx_pkts=800, h4_ok=800),
                    "hw.nx789j_bt_audio_link": _make_bt_link(acl=1, a2dp=0, a2dp_codec=0, hint=0, acl_tx=700, a2dp_tx=650),
                    "hw.nx789j_audio_route": "0",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0, rchg=3, bt_acl=1),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
                },
            ],
        ),
        "series-hfp-call-soak": (
            "hfp-call-soak",
            [
                {
                    "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=1, sco_cnt=1, acl_tx=100, sco_tx=300, rx_tot=40000, tx_pkts=420, h4_ok=420),
                    "hw.nx789j_bt_audio_link": _make_bt_link(acl=1, sco=1, hfp_codec=2, hint=3, acl_tx=100, sco_tx=300),
                    "hw.nx789j_audio_route": "3",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=3, rchg=2, mic_mode=2, mic_ch=2, mic_hw_ch=2, aec_cfg=1, aec_mic=1, aec_f=150, aec_dtd=2, aec_erle_x10=210, ref_act=1, bt_acl=1, bt_sco=1),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
                },
                {
                    "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=1, sco_cnt=1, acl_tx=140, sco_tx=750, rx_tot=72000, tx_pkts=910, h4_ok=910),
                    "hw.nx789j_bt_audio_link": _make_bt_link(acl=1, sco=1, hfp_codec=2, hint=3, acl_tx=140, sco_tx=750),
                    "hw.nx789j_audio_route": "3",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=3, rchg=2, mic_mode=2, mic_ch=2, mic_hw_ch=2, aec_cfg=1, aec_mic=1, aec_f=420, aec_dtd=5, aec_erle_x10=380, ref_act=1, bt_acl=1, bt_sco=1),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
                },
                {
                    "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=1, sco_cnt=1, acl_tx=180, sco_tx=1200, rx_tot=105000, tx_pkts=1400, h4_ok=1400),
                    "hw.nx789j_bt_audio_link": _make_bt_link(acl=1, sco=1, hfp_codec=2, hint=3, acl_tx=180, sco_tx=1200),
                    "hw.nx789j_audio_route": "3",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=3, rchg=2, mic_mode=2, mic_ch=2, mic_hw_ch=2, aec_cfg=1, aec_mic=1, aec_f=700, aec_dtd=7, aec_erle_x10=520, ref_act=1, bt_acl=1, bt_sco=1),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
                },
            ],
        ),
        "series-iris-session-lifecycle": (
            "iris-session-lifecycle",
            [
                {
                    "hw.nx789j_bt_stats": _make_bt_stats(),
                    "hw.nx789j_bt_audio_link": _make_bt_link(),
                    "hw.nx789j_audio_route": "0",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, enc_sess=0, enc_frames=0, rpmh_active=0, dma_live=0),
                },
                {
                    "hw.nx789j_bt_stats": _make_bt_stats(rx_tot=4500),
                    "hw.nx789j_bt_audio_link": _make_bt_link(),
                    "hw.nx789j_audio_route": "0",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0, mic_mode=1, mic_ch=2, mic_hw_ch=2),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=1, enc_sess=1, enc_frames=120, enc_avg_us=3900, enc_max_us=7400, rpmh_active=1, dma_live=14),
                },
                {
                    "hw.nx789j_bt_stats": _make_bt_stats(rx_tot=4900),
                    "hw.nx789j_bt_audio_link": _make_bt_link(),
                    "hw.nx789j_audio_route": "0",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, enc_sess=1, enc_frames=240, enc_avg_us=4050, enc_max_us=8100, rpmh_active=0, dma_live=0),
                },
            ],
        ),
    }


def build_negative_series_fixtures() -> dict[str, tuple[str, list[dict[str, str]]]]:
    """Return negative multi-sample tamper cases (all must FAIL -> CAUGHT)."""
    hfp = build_series_fixtures()["series-hfp-call-soak"][1]
    a2dp = build_series_fixtures()["series-a2dp-disconnect"][1]
    iris = build_series_fixtures()["series-iris-session-lifecycle"][1]
    return {
        "neg_series_counter_regress": (
            "hfp-call-soak",
            [hfp[0], hfp[2], hfp[1]],
        ),
        "neg_series_shared_rail_mid": (
            "any",
            [iris[0], {**iris[1], "hw.nx789j_bt_stats": _make_bt_stats(rx_tot=4500, shared_rails=1)}, iris[2]],
        ),
        "neg_series_hwe_spike": (
            "any",
            [iris[0], {**iris[1], "hw.nx789j_bt_stats": _make_bt_stats(rx_tot=4500, hwe=1)}, iris[2]],
        ),
        "neg_series_a2dp_stuck_route": (
            "a2dp-disconnect",
            [
                a2dp[0],
                a2dp[1],
                {**a2dp[2], "hw.nx789j_audio_route": "2", "hw.nx789j_audio_adv_stats": _make_audio_adv(route=2, rchg=2, bt_acl=1)},
            ],
        ),
        "neg_series_iris_dma_leak_after_close": (
            "iris-session-lifecycle",
            [
                iris[0],
                iris[1],
                {**iris[2], "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, enc_sess=1, enc_frames=240, enc_avg_us=4050, enc_max_us=8100, rpmh_active=0, dma_live=1)},
            ],
        ),
        "neg_series_iris_rpmh_stuck_after_close": (
            "iris-session-lifecycle",
            [
                iris[0],
                iris[1],
                {**iris[2], "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, enc_sess=1, enc_frames=240, enc_avg_us=4050, enc_max_us=8100, rpmh_active=1, dma_live=0)},
            ],
        ),
    }


def _run_readonly_guard_selftest() -> tuple[int, list[str]]:
    """Verify 14 malicious write/mutation attempts are strictly refused."""
    bad_sysctls = [
        "",
        "hw.nx789j_bt_ctl",
        "hw.nx789j_bt_nvm",
        "hw.nx789j_voice_mode",
        "hw.nx789j_audio_dsp",
        "hw.nx789j_audio_route=2",
        "sysctl -w hw.nx789j_audio_route=2",
        "hw.nx789j_bt_stats; reboot",
        "hw.nx789j_bt_stats | tee /tmp/x",
        "hw.nx789j_spmi_s7i",
        "hw.nx789j_0x1ee_write",
        "hw.nx789j_lun5_test",
    ]
    errors: list[str] = []
    tested = 0
    for cand in bad_sysctls:
        tested += 1
        try:
            assert_readonly_sysctl_name(cand)
            errors.append(f"missed_bad_sysctl:{cand!r}")
        except ValueError:
            pass
    # Also test extra value argument & bad port in argv guard
    bad_argvs = [
        [sys.executable, "hot.py", "--port", "COM7", "sysctl", "hw.nx789j_audio_route", "2"],
        [sys.executable, "hot.py", "--port", "COM7;reboot", "sysctl", "hw.nx789j_bt_stats"],
    ]
    for argv in bad_argvs:
        tested += 1
        try:
            assert_readonly_com7_argv(argv)
            errors.append(f"missed_bad_argv:{argv!r}")
        except ValueError:
            pass
    return tested, errors


def _run_mock_com7_selftest(is_series: bool) -> tuple[bool, str]:
    """Deterministic mock COM7 transport check proving zero writes and exact allowlist usage."""
    queried: list[str] = []
    if is_series:
        series_samples = build_series_fixtures()["series-iris-session-lifecycle"][1]
        seen_bt = [0]

        def fake_series_runner(argv, capture_output=True, text=True, timeout=15, shell=False):
            assert shell is False
            assert_readonly_com7_argv(argv)
            name = argv[5]
            if name == "hw.nx789j_bt_stats":
                idx = seen_bt[0]
                seen_bt[0] += 1
            else:
                idx = max(0, seen_bt[0] - 1)
            queried.append(name)
            cur = series_samples[min(idx, len(series_samples) - 1)]
            val = cur.get(name, "")
            return subprocess.CompletedProcess(argv, 0, stdout=f"status=0: {val}\n" if val else "", stderr="")

        res = run_com7_series(
            port="COM7",
            count=3,
            interval_ms=100,
            hot_py_arg=__file__,
            series_profile="iris-session-lifecycle",
            timeout_s=5,
            runner=fake_series_runner,
            sleeper=lambda _s: None,
        )
        ok = res["verdict"] == "PASS" and len(queried) == 3 * len(READONLY_ALLOWED_SYSCTLS)
        return ok, f"verdict={res['verdict']} queries={len(queried)} readonly=True"

    fix = build_single_fixtures()["earpiece-call"][1]

    def fake_single_runner(argv, capture_output=True, text=True, timeout=15, shell=False):
        assert shell is False
        assert_readonly_com7_argv(argv)
        name = argv[5]
        queried.append(name)
        val = fix.get(name, "")
        return subprocess.CompletedProcess(argv, 0, stdout=f"status=0: {val}\n" if val else "", stderr="")

    res = run_com7_single(
        port="COM7",
        hot_py_arg=__file__,
        profile="earpiece-call",
        timeout_s=5,
        runner=fake_single_runner,
    )
    ok = res["verdict"] == "PASS" and len(queried) == len(READONLY_ALLOWED_SYSCTLS)
    return ok, f"verdict={res['verdict']} queries={len(queried)} readonly=True"


def run_offline_fixture(name: str) -> dict[str, Any]:
    """Run deterministic offline single-shot or multi-sample CI fixture(s)."""
    singles = build_single_fixtures()
    series_map = build_series_fixtures()

    if name == "all":
        profiles_out: dict[str, Any] = {}
        failures: list[str] = []
        total_pass = 0
        total_fail = 0
        for pname, (prof, bundle) in singles.items():
            # Exercise text bundle round-trip parser too
            txt = "\n".join(f"{k}: {v}" for k, v in bundle.items())
            parsed = parse_bundle_text(txt)
            res = verify_snapshot(parsed, profile=prof, source=f"offline-fixture:{pname}")
            profiles_out[pname] = {
                "verdict": res["verdict"],
                "checks_passed": res["checks_passed"],
                "checks_failed": res["checks_failed"],
                "route": res["telemetry"].get("audio_route_name"),
                "aec_erle_db": round(res["telemetry"]["audio_adv"]["aec_erle_x10"] / 10.0, 1),
                "iris_dma_live": res["telemetry"]["iris"]["dma_live"],
            }
            total_pass += res["checks_passed"]
            total_fail += res["checks_failed"]
            if res["verdict"] != "PASS":
                failures.append(f"fixture_{pname}_failed: {res['failures']}")

        neg_guards: dict[str, str] = {}
        for nname, (prof, bundle, exp_fail) in build_negative_single_fixtures().items():
            res = verify_snapshot(bundle, profile=prof, source=f"offline-neg:{nname}")
            caught = res["verdict"] == "FAIL" and any(exp_fail in f for f in res["failures"])
            neg_guards[nname] = "CAUGHT" if caught else "MISSED"
            if caught:
                total_pass += 1
            else:
                total_fail += 1
                failures.append(f"negative_guard_missed:{nname} (expected {exp_fail}, got {res['failures']})")

        ro_tested, ro_errors = _run_readonly_guard_selftest()
        total_pass += ro_tested - len(ro_errors)
        total_fail += len(ro_errors)
        failures.extend(ro_errors)

        mock_ok, mock_detail = _run_mock_com7_selftest(is_series=False)
        if mock_ok:
            total_pass += 1
        else:
            total_fail += 1
            failures.append(f"mock_com7_single_failed: {mock_detail}")

        return {
            "schema": SINGLE_SCHEMA,
            "verdict": "PASS" if not failures else "FAIL",
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "mode": "offline-fixture:all",
            "profile": "all",
            "checks_passed": total_pass,
            "checks_failed": total_fail,
            "failures": failures,
            "warnings": [],
            "profiles": profiles_out,
            "negative_guards": neg_guards,
            "readonly_guard_checks": ro_tested,
            "mock_com7_single": mock_detail,
        }

    if name == "series-all":
        scenarios_out: dict[str, Any] = {}
        failures = []
        total_pass = 0
        total_fail = 0
        for sname, (sprof, slist) in series_map.items():
            # Exercise delimited stream round-trip parser
            stream = "\n--- SAMPLE ---\n".join(
                "\n".join(f"{k}: {v}" for k, v in b.items()) for b in slist
            )
            reparsed = parse_series_stream(stream)
            res = verify_series(reparsed, series_profile=sprof, source=f"offline-series:{sname}")
            scenarios_out[sname] = {
                "verdict": res["verdict"],
                "sample_count": res["sample_count"],
                "checks_passed": res["checks_passed"],
                "checks_failed": res["checks_failed"],
                "samples_summary": res["samples_summary"],
            }
            total_pass += res["checks_passed"]
            total_fail += res["checks_failed"]
            if res["verdict"] != "PASS":
                failures.append(f"series_{sname}_failed: {res['failures']}")

        neg_guards = {}
        for nname, (sprof, slist) in build_negative_series_fixtures().items():
            res = verify_series(slist, series_profile=sprof, source=f"offline-series-neg:{nname}")
            caught = res["verdict"] == "FAIL"
            neg_guards[nname] = "CAUGHT" if caught else "MISSED"
            if caught:
                total_pass += 1
            else:
                total_fail += 1
                failures.append(f"negative_series_missed:{nname}")

        mock_ok, mock_detail = _run_mock_com7_selftest(is_series=True)
        if mock_ok:
            total_pass += 1
        else:
            total_fail += 1
            failures.append(f"mock_com7_series_failed: {mock_detail}")

        return {
            "schema": SERIES_SCHEMA,
            "verdict": "PASS" if not failures else "FAIL",
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "mode": "offline-fixture:series-all",
            "series_profile": "series-all",
            "sample_count": sum(len(v[1]) for v in series_map.values()),
            "checks_passed": total_pass,
            "checks_failed": total_fail,
            "failures": failures,
            "warnings": [],
            "scenarios": scenarios_out,
            "negative_guards": neg_guards,
            "mock_com7_series": mock_detail,
        }

    if name in singles:
        prof, bundle = singles[name]
        return verify_snapshot(bundle, profile=prof, source=f"offline-fixture:{name}")
    if name in series_map:
        sprof, slist = series_map[name]
        return verify_series(slist, series_profile=sprof, source=f"offline-fixture:{name}")
    raise ValueError(f"unknown offline fixture: {name!r}")


# ---- Offline Zero-CDN HTML5 + Inline SVG & Markdown Report Generators ----

def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _render_inline_svg(result: dict[str, Any]) -> str:
    """Render compact inline SVG chart (zero external assets, strictly escaped)."""
    rows = result.get("samples_summary")
    if not rows and isinstance(result.get("scenarios"), dict):
        # Pick the HFP soak or first scenario for visual waveform
        sc = result["scenarios"].get("series-hfp-call-soak") or next(iter(result["scenarios"].values()), {})
        rows = sc.get("samples_summary") or []

    if rows and len(rows) >= 2:
        w, h, pad_l, pad_r, pad_t, pad_b = 680, 210, 52, 24, 24, 34
        pw = w - pad_l - pad_r
        ph = h - pad_t - pad_b
        n = len(rows)
        erles = [float(r.get("aec_erle_db") or 0.0) for r in rows]
        frames = [int(r.get("iris_frames") or 0) for r in rows]
        max_e = max(60.0, max(erles) if erles else 60.0)
        max_f = max(10, max(frames) if frames else 10)

        def pts(vals, vmax):
            out = []
            for i, v in enumerate(vals):
                x = pad_l + (pw * i / max(1, n - 1))
                y = pad_t + ph - (ph * min(max(v, 0.0), vmax) / vmax)
                out.append(f"{x:.1f},{y:.1f}")
            return " ".join(out)

        e_pts = pts(erles, max_e)
        f_pts = pts(frames, float(max_f))
        return (
            f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
            'role="img" aria-label="BT Audio AEC and Iris Series Trend">\n'
            f'  <rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#0f172a"/>\n'
            f'  <line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + ph}" stroke="#334155" stroke-width="1"/>\n'
            f'  <line x1="{pad_l}" y1="{pad_t + ph}" x2="{w - pad_r}" y2="{pad_t + ph}" stroke="#334155" stroke-width="1"/>\n'
            f'  <polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{e_pts}"/>\n'
            f'  <polyline fill="none" stroke="#f59e0b" stroke-width="2" stroke-dasharray="5,4" points="{f_pts}"/>\n'
            f'  <text x="{pad_l}" y="16" fill="#e2e8f0" font-size="11" font-family="monospace">'
            'AEC ERLE dB (cyan) / Iris Frames (amber)</text>\n'
            f'  <text x="{pad_l}" y="{h - 10}" fill="#94a3b8" font-size="10" font-family="monospace">'
            f'samples={n} max_erle={max(erles):.1f}dB max_iris_frames={max(frames)}</text>\n'
            '</svg>'
        )

    # Single-shot KPI bar SVG
    cp = int(result.get("checks_passed") or 0)
    cf = int(result.get("checks_failed") or 0)
    tot = max(1, cp + cf)
    fill_w = int(round(520.0 * cp / tot))
    bar_col = "#22c55e" if cf == 0 else "#ef4444"
    return (
        '<svg viewBox="0 0 600 72" width="600" height="72" '
        'role="img" aria-label="Checks Pass Ratio">\n'
        '  <rect x="0" y="0" width="600" height="72" rx="8" fill="#0f172a"/>\n'
        '  <text x="16" y="24" fill="#e2e8f0" font-size="12" font-family="monospace">'
        f'Pass Ratio: {cp}/{cp + cf} ({_esc(result.get("verdict", "FAIL"))})</text>\n'
        '  <rect x="16" y="36" width="520" height="18" rx="4" fill="#1e293b"/>\n'
        f'  <rect x="16" y="36" width="{fill_w}" height="18" rx="4" fill="{bar_col}"/>\n'
        '</svg>'
    )


def render_report_html(result: dict[str, Any]) -> str:
    """Render self-contained zero-CDN offline HTML5 report (pure LF, strictly XSS-escaped)."""
    verdict = str(result.get("verdict") or "FAIL")
    badge_bg = "#16a34a" if verdict == "PASS" else ("#d97706" if verdict == "WARN" else "#dc2626")
    svg = _render_inline_svg(result)

    rows_html: list[str] = []
    if isinstance(result.get("profiles"), dict):
        for pname, pinfo in result["profiles"].items():
            rows_html.append(
                f"<tr><td>{_esc(pname)}</td><td>{_esc(pinfo.get('verdict'))}</td>"
                f"<td>{_esc(pinfo.get('checks_passed'))}/{_esc(pinfo.get('checks_failed'))}</td>"
                f"<td>route={_esc(pinfo.get('route'))}, erle={_esc(pinfo.get('aec_erle_db'))}dB, dma_live={_esc(pinfo.get('iris_dma_live'))}</td></tr>"
            )
    elif isinstance(result.get("scenarios"), dict):
        for sname, sinfo in result["scenarios"].items():
            rows_html.append(
                f"<tr><td>{_esc(sname)}</td><td>{_esc(sinfo.get('verdict'))}</td>"
                f"<td>{_esc(sinfo.get('checks_passed'))}/{_esc(sinfo.get('checks_failed'))}</td>"
                f"<td>samples={_esc(sinfo.get('sample_count'))}</td></tr>"
            )
    elif isinstance(result.get("checks"), list):
        for c in result["checks"]:
            st = "PASS" if c.get("pass") else "FAIL"
            rows_html.append(
                f"<tr><td>{_esc(c.get('name'))}</td><td>{_esc(st)}</td>"
                f"<td>-</td><td>{_esc(c.get('detail'))}</td></tr>"
            )

    neg_html = ""
    if isinstance(result.get("negative_guards"), dict) and result["negative_guards"]:
        neg_items = "".join(
            f"<li><code>{_esc(k)}</code>: <strong>{_esc(v)}</strong></li>"
            for k, v in result["negative_guards"].items()
        )
        neg_html = f"<h2>Negative Tamper Guards</h2><ul>{neg_items}</ul>"

    fail_html = ""
    if result.get("failures"):
        f_items = "".join(f"<li>{_esc(f)}</li>" for f in result["failures"])
        fail_html = f"<h2>Failures</h2><ul>{f_items}</ul>"

    doc = (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\"/>\n"
        "<title>NX789J BT / Audio-AEC / Iris VPU Verification Report</title>\n"
        "<style>\n"
        "body{font-family:system-ui,-apple-system,sans-serif;background:#0b1220;color:#e2e8f0;margin:24px;line-height:1.5}\n"
        "h1,h2{color:#f8fafc}table{border-collapse:collapse;width:100%;margin:12px 0;background:#111827}\n"
        "th,td{border:1px solid #334155;padding:8px 10px;text-align:left;font-size:13px}\n"
        "th{background:#1e293b}.badge{display:inline-block;padding:3px 10px;border-radius:6px;font-weight:700;color:#fff}\n"
        ".kpi{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}.card{background:#111827;border:1px solid #334155;border-radius:8px;padding:10px 14px}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        f"<h1>NX789J BT / Audio-AEC / Iris VPU Report <span class=\"badge\" style=\"background:{badge_bg}\">{_esc(verdict)}</span></h1>\n"
        "<div class=\"kpi\">\n"
        f"  <div class=\"card\"><strong>Schema</strong><br/><code>{_esc(result.get('schema'))}</code></div>\n"
        f"  <div class=\"card\"><strong>Mode</strong><br/>{_esc(result.get('mode'))}</div>\n"
        f"  <div class=\"card\"><strong>Read-Only</strong><br/>{_esc(result.get('readonly'))}</div>\n"
        f"  <div class=\"card\"><strong>Shared Rails Touched</strong><br/>{_esc(result.get('shared_rails_touched', 0))}</div>\n"
        f"  <div class=\"card\"><strong>Zero PII / LUN 5</strong><br/>pii={_esc(result.get('zero_pii_ok'))}, lun5={_esc(result.get('lun5_touched'))}</div>\n"
        f"  <div class=\"card\"><strong>Checks</strong><br/>{_esc(result.get('checks_passed'))} pass / {_esc(result.get('checks_failed'))} fail</div>\n"
        "</div>\n"
        f"{svg}\n"
        "<h2>Verification Details</h2>\n"
        "<table><thead><tr><th>Item</th><th>Status</th><th>Pass/Fail</th><th>Details</th></tr></thead>\n"
        f"<tbody>{''.join(rows_html)}</tbody></table>\n"
        f"{neg_html}\n"
        f"{fail_html}\n"
        "</body>\n"
        "</html>\n"
    )
    return doc.replace("\r\n", "\n").replace("\r", "\n")


def render_report_markdown(result: dict[str, Any]) -> str:
    """Render concise GitHub-Flavored Markdown summary (pure LF)."""
    lines = [
        f"# NX789J BT / Audio-AEC / Iris VPU Verification — **{result.get('verdict')}**",
        "",
        f"- **Schema**: `{result.get('schema')}`",
        f"- **Mode**: `{result.get('mode')}`",
        f"- **Safety**: `readonly={result.get('readonly')}`, `shared_rails_touched={result.get('shared_rails_touched', 0)}`, `zero_pii_ok={result.get('zero_pii_ok')}`, `lun5_touched={result.get('lun5_touched')}`",
        f"- **Checks**: `{result.get('checks_passed')}` passed, `{result.get('checks_failed')}` failed",
        "",
    ]
    if isinstance(result.get("profiles"), dict):
        lines.append("| Profile | Verdict | Pass/Fail | Route | AEC ERLE | Iris DMA Live |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for k, v in result["profiles"].items():
            lines.append(
                f"| `{k}` | **{v.get('verdict')}** | {v.get('checks_passed')}/{v.get('checks_failed')} "
                f"| `{v.get('route')}` | {v.get('aec_erle_db')} dB | `{v.get('iris_dma_live')}` |"
            )
    elif isinstance(result.get("scenarios"), dict):
        lines.append("| Scenario | Verdict | Samples | Pass/Fail |")
        lines.append("| --- | --- | --- | --- |")
        for k, v in result["scenarios"].items():
            lines.append(
                f"| `{k}` | **{v.get('verdict')}** | {v.get('sample_count')} | {v.get('checks_passed')}/{v.get('checks_failed')} |"
            )
    elif isinstance(result.get("checks"), list):
        lines.append("| Check | Status | Detail |")
        lines.append("| --- | --- | --- |")
        for c in result["checks"]:
            lines.append(f"| `{c.get('name')}` | {'PASS' if c.get('pass') else 'FAIL'} | {c.get('detail')} |")

    if isinstance(result.get("negative_guards"), dict) and result["negative_guards"]:
        lines.append("")
        lines.append("## Negative Tamper Guards")
        for k, v in result["negative_guards"].items():
            lines.append(f"- `{k}`: **{v}**")

    if result.get("failures"):
        lines.append("")
        lines.append("## Failures")
        for f in result["failures"]:
            lines.append(f"- {f}")

    return ("\n".join(lines) + "\n").replace("\r\n", "\n").replace("\r", "\n")


def _write_pure_lf(path_str: str, content: str) -> None:
    p = Path(path_str)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(content.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8"))


def build_arg_parser() -> argparse.ArgumentParser:
    fixture_choices = (
        "all",
        "series-all",
        *build_single_fixtures().keys(),
        *build_series_fixtures().keys(),
    )
    ap = argparse.ArgumentParser(
        description="Strictly read-only zero-write verifier for NX789J BT / Audio-AEC / Iris VPU."
    )
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--offline-fixture",
        choices=fixture_choices,
        help="Run deterministic offline CI fixtures (use 'all' for single-shot or 'series-all' for soak series).",
    )
    src.add_argument("--stdin", action="store_true", help="Read single sysctl bundle from stdin.")
    src.add_argument("--bundle-file", help="Read single sysctl bundle from file.")
    src.add_argument("--series-file", help="Read multi-sample series (JSON/NDJSON/--- SAMPLE ---) from file.")
    src.add_argument("--series-stdin", action="store_true", help="Read multi-sample series from stdin.")
    src.add_argument("--com7", metavar="PORT", help="Strictly read-only live COM7 collection via whitelisted hot.py sysctl.")

    ap.add_argument("--com7-series", type=int, metavar="N", help="With --com7, collect N readonly soak samples (2..120).")
    ap.add_argument("--interval-ms", type=int, default=500, help="Delay between --com7-series samples in ms (50..60000).")
    ap.add_argument("--hot-py", help="Explicit path to scripts/host/hot.py (for --com7 mode).")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout in seconds for --com7 mode.")
    ap.add_argument("--profile", choices=VALID_PROFILES, default="any", help="Single-shot operational profile to enforce.")
    ap.add_argument("--series-profile", choices=VALID_SERIES_PROFILES, default="any", help="Multi-sample soak profile to enforce.")
    ap.add_argument("--json", action="store_true", help="Emit strict RFC 8259 JSON verdict to stdout (default).")
    ap.add_argument("--json-out", help="Write strict JSON verdict to file (pure LF).")
    ap.add_argument("--report-html", help="Write zero-CDN self-contained offline HTML5 report (pure LF, XSS-safe).")
    ap.add_argument("--report-md", help="Write GitHub-Flavored Markdown diagnostic report (pure LF).")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)
    try:
        if args.offline_fixture:
            result = run_offline_fixture(args.offline_fixture)
        elif args.stdin:
            raw = sys.stdin.read()
            result = verify_snapshot(parse_bundle_text(raw), profile=args.profile, source="stdin")
        elif args.bundle_file:
            raw = Path(args.bundle_file).read_text(encoding="utf-8")
            result = verify_snapshot(parse_bundle_text(raw), profile=args.profile, source=f"file:{args.bundle_file}")
        elif args.series_file:
            raw = Path(args.series_file).read_text(encoding="utf-8")
            result = verify_series(parse_series_stream(raw), series_profile=args.series_profile, source=f"series-file:{args.series_file}")
        elif args.series_stdin:
            raw = sys.stdin.read()
            result = verify_series(parse_series_stream(raw), series_profile=args.series_profile, source="series-stdin")
        elif args.com7:
            if args.com7_series is not None:
                result = run_com7_series(
                    port=args.com7,
                    count=args.com7_series,
                    interval_ms=args.interval_ms,
                    hot_py_arg=args.hot_py,
                    series_profile=args.series_profile,
                    timeout_s=args.timeout,
                )
            else:
                result = run_com7_single(
                    port=args.com7,
                    hot_py_arg=args.hot_py,
                    profile=args.profile,
                    timeout_s=args.timeout,
                )
        else:
            ap.error("no input source selected")
            return 2
    except ValueError as exc:
        err_payload = {
            "schema": SERIES_SCHEMA if (args.series_file or args.series_stdin or args.com7_series) else SINGLE_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "mode": "error",
            "checks_passed": 0,
            "checks_failed": 1,
            "failures": [str(exc)],
            "warnings": [],
        }
        if args.report_html:
            _write_pure_lf(args.report_html, render_report_html(err_payload))
        if args.report_md:
            _write_pure_lf(args.report_md, render_report_markdown(err_payload))
        out_json = json.dumps(err_payload, indent=2, sort_keys=False) + "\n"
        if args.json_out:
            _write_pure_lf(args.json_out, out_json)
        sys.stdout.write(out_json)
        return 2

    out_json = json.dumps(result, indent=2, sort_keys=False) + "\n"
    if args.json_out:
        _write_pure_lf(args.json_out, out_json)
    if args.report_html:
        _write_pure_lf(args.report_html, render_report_html(result))
    if args.report_md:
        _write_pure_lf(args.report_md, render_report_markdown(result))
    sys.stdout.write(out_json)
    return 0 if result["verdict"] in ("PASS", "WARN") else 1


if __name__ == "__main__":
    raise SystemExit(main())
