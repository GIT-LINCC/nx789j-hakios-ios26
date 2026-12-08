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
  1. --offline-fixture {all|series-all|serial-all|diff-all|<name>}  Deterministic CI checks (pos + neg + RO guards)
  2. --stdin / --bundle-file PATH                Parse single captured snapshot (text / hot.py / JSON)
  3. --series-file PATH / --series-stdin         Parse multi-sample soak stream (JSON array / NDJSON / --- SAMPLE ---)
  4. --com7 PORT [--com7-series N] [--interval-ms MS] [--hot-py PATH] [--timeout SEC]
                                                 Strictly read-only live COM7 collection via whitelisted hot.py sysctl
  Optional outputs: --json, --json-out PATH, --report-html PATH, --report-md PATH

Schemas:
  - Single-shot: "nx789j.btaudio_iris.verify.v1"
  - Time-series: "nx789j.btaudio_iris.series.v1"
  - Serial log:  "nx789j.btaudio_iris.serial.v1"
  - Cross-wave:  "nx789j.btaudio_iris.diff.v1"
Auto-discovered by scripts/cam_eval/fleet_dashboard.py (--run-all-offline-ci, --run-live-com7 & --serial-log).
Exit codes: 0 = PASS, 1 = FAIL, 2 = regression (--compare) / invalid arguments / readonly violation.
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
from typing import Any, Callable, Sequence

SINGLE_SCHEMA = "nx789j.btaudio_iris.verify.v1"
SERIES_SCHEMA = "nx789j.btaudio_iris.series.v1"
SERIAL_SCHEMA = "nx789j.btaudio_iris.serial.v1"
DIFF_SCHEMA = "nx789j.btaudio_iris.diff.v1"
TREND_SCHEMA = "nx789j.btaudio_iris.trend.v1"
BUNDLE_SCHEMA = "nx789j.btaudio_iris.bundle.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.btaudio_iris.bundle_verify.v1"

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
VALID_SERIES_PROFILES = ("any", "a2dp-disconnect", "hfp-call-soak", "iris-session-lifecycle", "volte-route-switch")
VALID_SERIAL_PROFILES = ("any", "clean-boot", "a2dp-hfp-active", "iris-video")
MAC_ADDR_RE = re.compile(r"\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}\b")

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

# Zero-PII & hygiene patterns (reject subscriber IDs, emails, bare 15/19-20 digit IDs, or unsanitized BLE ADV digits)
PII_OR_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("forbidden_annibale", re.compile(r"\bannibale\b", re.I)),
    ("forbidden_ufs_write", re.compile(r"\bredwood_ufs_write\b", re.I)),
    ("pii_imsi", re.compile(r"\bimsi\s*[:=]\s*\d{14,16}\b", re.I)),
    ("pii_iccid", re.compile(r"\biccid\s*[:=]\s*\d{18,22}\b", re.I)),
    ("pii_imei", re.compile(r"\bimei\s*[:=]\s*\d{14,16}\b", re.I)),
    ("pii_email", re.compile(r"\b[A-Za-z0-9._%+-]+@(?:icloud|me|mac|apple|gmail|qq|163)\.com\b", re.I)),
    (
        "pii_bt_adv_unsanitized_digits",
        re.compile(r"bt:\s*s3\s+(?:rx\s+(?:LE\s+adv|Classic\s+inq)|Write_Local_Name)[^\n]*nm=\"[^\"]*\d{11,}[^\"]*\"", re.I),
    ),
)
PII_RAW_DIGITS_RE = re.compile(r"(?<![0-9A-Fa-fxX])(?:\d{15}|\d{19,20})(?![0-9A-Fa-f])")
PII_BENIGN_SENTINELS = frozenset({
    "18446744073709551615",  # UINT64_MAX (e.g. XNU UMD_INIT APNSID sentinel)
    "9223372036854775807",   # INT64_MAX
})


def scan_pii_and_forbidden(text: str) -> list[str]:
    """Fail-closed zero-PII and hygiene scan aligned with fleet verifiers."""
    hits: list[str] = []
    for label, pat in PII_OR_FORBIDDEN_PATTERNS:
        if pat.search(text):
            hits.append(label)
    if any(m.group(0) not in PII_BENIGN_SENTINELS for m in PII_RAW_DIGITS_RE.finditer(text)):
        hits.append("pii_raw_15_or_19_digit_id")
    return hits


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


def _strip_sysctl_prefix(line: str, expected_name: str = "", strip_nul: bool = True) -> str:
    """Normalize hot.py (`status=0: ...`), `sysctl` (`hw.foo: ...`), or raw lines."""
    s = line.rstrip("\r\n")
    if strip_nul:
        s = s.replace("\x00", "").strip()
    m_hot = re.match(r"^status\s*=\s*(-?\d+)\s*:\s?(.*)$", s, flags=re.DOTALL)
    if m_hot:
        st = int(m_hot.group(1))
        if st != 0:
            raise ValueError(f"hot.py sysctl returned non-zero status={st}: {m_hot.group(2).replace(chr(0), '')}")
        s = m_hot.group(2).strip() if strip_nul else m_hot.group(2)
    if expected_name:
        if s.startswith(expected_name + ":"):
            rest = s[len(expected_name) + 1:]
            return rest.strip() if strip_nul else rest.lstrip(" ")
        if s.startswith(expected_name + "="):
            rest = s[len(expected_name) + 1:]
            return rest.strip() if strip_nul else rest.lstrip(" ")
    if strip_nul:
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
    """Parse verbatim `hw.nx789j_audio_route` integer (0..4), including hot.py raw 4-byte LE int."""
    s_raw = _strip_sysctl_prefix(line, "hw.nx789j_audio_route", strip_nul=False)
    if "\x00" in s_raw:
        raw_b = s_raw.encode("latin-1", errors="ignore")
        if len(raw_b) in (4, 8):
            return int.from_bytes(raw_b, "little", signed=True)
    s = s_raw.replace("\x00", "").strip()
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
    on0, on1 = _parse_pair(kv["on"], "speaker.on")
    t0, t1 = _parse_pair(kv["temp"], "speaker.temp")
    v0, v1 = _parse_pair(kv["vbat"], "speaker.vbat")
    return {
        "sm8750": _to_int(kv["sm8750"], "speaker.sm8750"),
        "on0": on0,
        "on1": on1,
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
    pii_hits = scan_pii_and_forbidden(joined_raw)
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
            "iris_dma_leak": 0,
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
            "iris_dma_leak": 0,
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
            voice["vmode"] in (0, 1, 2) and voice["spk_route"] in (0, 1, 2),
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
        # Wave-14 read-only route & AW88261 hardware amplifier isolation health check
        amp_iso_ok = (
            spk["route"] in (0, 1, 2)
            and spk["on0"] in (0, 1)
            and spk["on1"] in (0, 1)
        )
        if route_val in (2, 3, 4):
            # External BT A2DP/HFP or USB-C: BOTH local AW88261 amps MUST be OFF & route==EXTERNAL(2)
            amp_iso_ok = amp_iso_ok and spk["on0"] == 0 and spk["on1"] == 0 and spk["route"] == 2
        elif route_val == 1:
            # Receiver earpiece: bottom amp (0x35) MUST be OFF, top amp (0x34) profile=10 valid, route==RECEIVER(1)
            amp_iso_ok = amp_iso_ok and spk["on0"] == 0 and spk["rcv_prof"] == 1 and spk["route"] == 1
        elif route_val == 0:
            amp_iso_ok = amp_iso_ok and spk["route"] == 0
        if voice is not None:
            amp_iso_ok = amp_iso_ok and voice["spk_route"] == spk["route"]
        rec(
            "audio_route_amp_isolation",
            amp_iso_ok,
            f"route={ROUTE_NAMES.get(route_val, route_val)} spk_route={spk['route']} on={spk['on0']}/{spk['on1']} rcv_prof={spk['rcv_prof']}"
            + (f" voice_spk_route={voice['spk_route']}" if voice is not None else ""),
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
    iris_dma_leak = int(iris["dma_live"] or 0) if (iris["active"] == 0 and iris["dma_live"] is not None) else 0
    return {
        "schema": SINGLE_SCHEMA,
        "verdict": verdict,
        "readonly": True,
        "zero_pii_ok": zero_pii_ok,
        "lun5_touched": False,
        "shared_rails_touched": bt["shared_rails_touched"],
        "iris_dma_leak": iris_dma_leak,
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
        if all(t.get("audio_dsp") is not None for t in tels):
            mono_paths.append(("audio_dsp.depop_tr", lambda t: t["audio_dsp"]["depop_tr"]))
        if all(t.get("speaker") is not None for t in tels):
            mono_paths.append(("speaker.rsw", lambda t: t["speaker"]["rsw"]))
        mono_bad: list[str] = []
        for label, fn in mono_paths:
            for i in range(1, len(tels)):
                prev_v, cur_v = fn(tels[i - 1]), fn(tels[i])
                if cur_v < prev_v:
                    mono_bad.append(f"{label}[{i - 1}->{i}]:{prev_v}->{cur_v}")
        rec(
            "series_monotonic_counters",
            len(mono_bad) == 0,
            f"{len(mono_paths)}/{len(mono_paths)} monotonic" if not mono_bad else f"regressions={mono_bad}",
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
        elif series_profile == "volte-route-switch":
            routes_seq = [t["audio_route"] for t in tels]
            distinct_routes = len(set(routes_seq))
            rchg_delta = tels[-1]["audio_adv"]["rchg"] - tels[0]["audio_adv"]["rchg"]
            had_call_hop = any(
                t["audio_route"] in (1, 3)
                or (t.get("voice_audio") is not None and t["voice_audio"]["vmode"] in (1, 2))
                for t in tels
            )
            hop_iso_bad: list[str] = []
            for idx_h, t in enumerate(tels):
                rv = t["audio_route"]
                sp = t.get("speaker")
                if sp is not None:
                    if rv in (2, 3, 4) and not (sp["on0"] == 0 and sp["on1"] == 0 and sp["route"] == 2):
                        hop_iso_bad.append(f"hop{idx_h}:ext_amp_on({sp['on0']}/{sp['on1']},r={sp['route']})")
                    elif rv == 1 and not (sp["on0"] == 0 and sp["rcv_prof"] == 1 and sp["route"] == 1):
                        hop_iso_bad.append(f"hop{idx_h}:rcv_bottom_on({sp['on0']}/{sp['on1']},r={sp['route']})")
                ds = t.get("audio_dsp")
                if ds is not None and (ds["clip"] != 0 or ds["vdl_clip"] != 0):
                    hop_iso_bad.append(f"hop{idx_h}:clip({ds['clip']}/{ds['vdl_clip']})")
            depop_ok = True
            depop_delta = 0
            if all(t.get("audio_dsp") is not None for t in tels):
                depop_delta = tels[-1]["audio_dsp"]["depop_tr"] - tels[0]["audio_dsp"]["depop_tr"]
                depop_ok = depop_delta >= 1
            rsw_ok = True
            rsw_delta = 0
            if all(t.get("speaker") is not None for t in tels):
                rsw_delta = tels[-1]["speaker"]["rsw"] - tels[0]["speaker"]["rsw"]
                rsw_ok = rsw_delta >= 1
            sm_ok = (
                distinct_routes >= 2
                and rchg_delta >= 1
                and had_call_hop
                and not hop_iso_bad
                and depop_ok
                and rsw_ok
            )
            route_path = "->".join(ROUTE_NAMES.get(r, str(r)) for r in routes_seq)
            rec(
                "series_profile_volte_route_switch",
                sm_ok,
                f"path={route_path} distinct={distinct_routes} delta_rchg={rchg_delta} delta_depop_tr={depop_delta} delta_rsw={rsw_delta}"
                + (f" bad={hop_iso_bad}" if hop_iso_bad else ""),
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
    max_dma_leak = max((int(r.get("iris_dma_leak") or 0) for r in per_sample), default=0)
    return {
        "schema": SERIES_SCHEMA,
        "verdict": verdict,
        "readonly": True,
        "zero_pii_ok": all_zero_pii,
        "lun5_touched": False,
        "shared_rails_touched": max_shared_rails,
        "iris_dma_leak": max_dma_leak,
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


TRANSIENT_COM7_TOKENS: tuple[str, ...] = (
    "busy",
    "in use",
    "access is denied",
    "permissionerror",
    "serialexception",
    "timed out",
    "timeout",
    "hotr",
    "crc",
    "broken pipe",
    "disconnected",
    "device not ready",
)


def _is_transient_com7_error(msg: str) -> bool:
    """Detect transient serial transport contention; NEVER classify READONLY_VIOLATION as transient."""
    low = (msg or "").lower()
    if "readonly_violation" in low:
        return False
    return any(tok in low for tok in TRANSIENT_COM7_TOKENS)


def _run_readonly_com7_sysctl(
    hot_py: Path,
    port: str,
    sysctl_name: str,
    timeout_s: int,
    runner=subprocess.run,
    retries: int = 0,
    sleeper=time.sleep,
) -> tuple[str, int]:
    """Execute strictly read-only `hot.py --port PORT sysctl NAME` with bounded transient retries."""
    if not (0 <= retries <= 3):
        raise ValueError(f"--com7-retries must be in 0..3 (got {retries})")
    safe_port = assert_valid_serial_port(port)
    safe_name = assert_readonly_sysctl_name(sysctl_name)
    argv = [sys.executable, str(hot_py), "--port", safe_port, "sysctl", safe_name]
    assert_readonly_com7_argv(argv)

    retries_used = 0
    for attempt in range(retries + 1):
        try:
            if runner is subprocess.run:
                proc = runner(
                    argv,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_s,
                    shell=False,
                )
            else:
                proc = runner(argv, capture_output=True, text=True, timeout=timeout_s, shell=False)
            if proc.returncode == 0:
                return (proc.stdout or "").rstrip("\r\n"), retries_used
            err_msg = f"hot.py sysctl {safe_name} failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()[:160]}"
        except subprocess.TimeoutExpired as exc:
            err_msg = f"hot.py sysctl {safe_name} timed out after {timeout_s}s: {exc}"
        except ValueError:
            raise
        except Exception as exc:
            err_msg = f"hot.py sysctl {safe_name} error: {exc}"

        if attempt < retries and _is_transient_com7_error(err_msg):
            retries_used += 1
            sleeper(0.15 * (attempt + 1))
            continue
        raise RuntimeError(err_msg)
    raise RuntimeError(f"hot.py sysctl {safe_name} exhausted retries")


def capture_com7_snapshot(
    port: str,
    hot_py: Path,
    timeout_s: int,
    include_optional: bool = True,
    runner=subprocess.run,
    retries: int = 0,
    sleeper=time.sleep,
) -> tuple[dict[str, str], int]:
    """Capture one strictly read-only snapshot over COM7."""
    bundle: dict[str, str] = {}
    total_retries = 0
    for name in CORE_REQUIRED_SYSCTLS:
        out, ru = _run_readonly_com7_sysctl(
            hot_py, port, name, timeout_s, runner=runner, retries=retries, sleeper=sleeper
        )
        bundle[name] = out
        total_retries += ru
    if include_optional:
        for name in OPTIONAL_ENRICHMENT_SYSCTLS:
            try:
                out, ru = _run_readonly_com7_sysctl(
                    hot_py, port, name, timeout_s, runner=runner, retries=retries, sleeper=sleeper
                )
                total_retries += ru
                if out:
                    bundle[name] = out
            except ValueError:
                raise
            except Exception:
                pass
    return bundle, total_retries


def _make_com7_query_error(schema: str, mode: str, err_msg: str, retries_used: int) -> dict[str, Any]:
    return {
        "schema": schema,
        "verdict": "FAIL",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "shared_rails_touched": 0,
        "iris_dma_leak": 0,
        "mode": mode,
        "com7_retries_used": retries_used,
        "com7_query_error": err_msg,
        "checks_passed": 0,
        "checks_failed": 1,
        "failures": [f"com7_query_error: {err_msg}"],
        "warnings": [],
    }


def run_com7_single(
    port: str,
    hot_py_arg: str | None,
    profile: str,
    timeout_s: int,
    runner=subprocess.run,
    retries: int = 0,
    sleeper=time.sleep,
) -> dict[str, Any]:
    if not (0 <= retries <= 3):
        raise ValueError(f"--com7-retries must be in 0..3 (got {retries})")
    assert_valid_serial_port(port)
    hot_py = _find_hot_py(hot_py_arg)
    try:
        bundle, retries_used = capture_com7_snapshot(
            port, hot_py, timeout_s, include_optional=True, runner=runner, retries=retries, sleeper=sleeper
        )
    except ValueError:
        raise
    except Exception as exc:
        return _make_com7_query_error(SINGLE_SCHEMA, f"com7:{port}", str(exc), 0)
    res = verify_snapshot(bundle, profile=profile, source=f"com7:{port}")
    res["com7_retries_used"] = retries_used
    return res


def run_com7_series(
    port: str,
    count: int,
    interval_ms: int,
    hot_py_arg: str | None,
    series_profile: str,
    timeout_s: int,
    runner=subprocess.run,
    sleeper=time.sleep,
    retries: int = 0,
) -> dict[str, Any]:
    if not (2 <= count <= 120):
        raise ValueError(f"--com7-series count must be in 2..120 (got {count})")
    if not (50 <= interval_ms <= 60000):
        raise ValueError(f"--interval-ms must be in 50..60000 (got {interval_ms})")
    if not (0 <= retries <= 3):
        raise ValueError(f"--com7-retries must be in 0..3 (got {retries})")
    assert_valid_serial_port(port)
    hot_py = _find_hot_py(hot_py_arg)
    samples: list[dict[str, str]] = []
    total_retries = 0
    try:
        for idx in range(count):
            snap, ru = capture_com7_snapshot(
                port, hot_py, timeout_s, include_optional=True, runner=runner, retries=retries, sleeper=sleeper
            )
            samples.append(snap)
            total_retries += ru
            if idx + 1 < count:
                sleeper(interval_ms / 1000.0)
    except ValueError:
        raise
    except Exception as exc:
        return _make_com7_query_error(SERIES_SCHEMA, f"com7-series:{port}", str(exc), total_retries)
    res = verify_series(samples, series_profile=series_profile, source=f"com7-series:{port}")
    res["com7_retries_used"] = total_retries
    return res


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
    frames: int = 500,
    clip: int = 0,
    vdl_clip: int = 0,
    depop_tr: int = 2,
    depop_sil: int = 1,
) -> str:
    return (
        f"preset={preset} eq=1 drc=1 stereo=1 trim=32768/32768 width=32768 delay={delay_l}/{delay_r} "
        f"frames={frames} drc_f=120 lim=0 clip={clip} min_g=24576 pin=18000 pout=16200 "
        f"depop_mode=0 depop_tr={depop_tr} depop_sil={depop_sil} "
        f"vdl_en=1 vdl_g=16384/24576 vdl_f=100 vdl_pin=12000 vdl_pout=11500 vdl_lim=0 vdl_clip={vdl_clip}"
    )


def _make_voice_stats(
    *,
    vmode: int = 0,
    changes: int = 0,
    spk_route: int = 0,
    earp_periods: int = 0,
    parks: int = 0,
    parked: int = 0,
    eff_below: int = 0,
) -> str:
    return (
        f"vmode={vmode} changes={changes} spk_route={spk_route} trims=0 earp_periods={earp_periods} "
        f"dtx_amp=0 dtx_mic=0 play_inflight=3 play_prefill=1920 mic_keep=480 "
        f"parks={parks} parked={parked} eff_below={eff_below}"
    )


def _make_speaker_stats(
    *,
    on0: int = 0,
    on1: int = 0,
    route: int = 0,
    rcv_prof: int = 1,
    rsw: int = 0,
    faults: int = 0,
    broken: int = 0,
    active: int = 0,
    periods: int = 1200,
) -> str:
    return (
        f"sm8750=1 probe=2 chip0=0x2013 chip1=0x2013 prep=1/1 on={on0}/{on1} broken={broken} "
        f"vol=48/48 temp=34/35 vbat=4110/4105 starts=4 stops=3 faults={faults} "
        f"route={route} rcv_prof={rcv_prof} rsw={rsw} dsp_up=1 periods={periods} refused=0 last_st=0x0 active={active}"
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
                "hw.nx789j_audio_adv_stats": _make_audio_adv(route=2, rchg=3, spk_route=2, bt_acl=1),
                "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=1, delay_l=8, delay_r=8, depop_tr=3, depop_sil=1),
                "hw.nx789j_voice_audio_stats": _make_voice_stats(vmode=0, changes=1, spk_route=2, parks=1, parked=1),
                "hw.nx789j_speaker_stats": _make_speaker_stats(on0=0, on1=0, route=2, rcv_prof=1, rsw=1, active=0),
                "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, dec_sess=1, dec_frames=300, dec_avg_us=1800, dec_max_us=4200, rpmh_active=0, dma_live=0),
            },
        ),
        "hfp-call": (
            "hfp-call",
            {
                "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=1, sco_cnt=1, acl_tx=400, sco_tx=1500, rx_tot=98000, tx_pkts=2000, h4_ok=2000),
                "hw.nx789j_bt_audio_link": _make_bt_link(acl=1, sco=1, hfp_codec=2, hint=3, acl_tx=400, sco_tx=1500),
                "hw.nx789j_audio_route": "3",
                "hw.nx789j_audio_adv_stats": _make_audio_adv(route=3, rchg=5, spk_route=2, mic_mode=2, mic_ch=2, mic_hw_ch=2, aec_cfg=1, aec_mic=1, aec_f=480, aec_dtd=14, aec_erle_x10=285, ref_act=1, bt_acl=1, bt_sco=1),
                "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=2, depop_tr=5, depop_sil=1),
                "hw.nx789j_voice_audio_stats": _make_voice_stats(vmode=2, changes=2, spk_route=2, parks=1, parked=1),
                "hw.nx789j_speaker_stats": _make_speaker_stats(on0=0, on1=0, route=2, rcv_prof=1, rsw=2, active=0),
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
        "v58w6-live-baseline": (
            "boot-idle",
            {
                # Real NX789J v58-wave6 hardware COM7 live baseline (#1110: 21/21 PASS, 0 FAIL)
                "hw.nx789j_bt_stats": _make_bt_stats(rx_tot=12535, rx_lost=0, shared_rails=0),
                "hw.nx789j_bt_audio_link": _make_bt_link(),
                "hw.nx789j_audio_route": "0",
                "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0, rchg=1, spk_route=0),
                "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=1, frames=124732800, clip=0, vdl_clip=0),
                "hw.nx789j_voice_audio_stats": "vmode=0 changes=0 spk_route=0 trims=0 earp_periods=0 dtx_amp=0 dtx_mic=0 play_inflight=3 play_prefill=1920 mic_keep=480 parks=0 parked=0 eff_below=48",
                "hw.nx789j_speaker_stats": "sm8750=1 probe=2 chip0=0x2013 chip1=0x2013 prep=1/1 on=0/0 broken=0 vol=48/48 temp=51/49 vbat=4085/4082 starts=6 stops=6 faults=0 route=0 rcv_prof=1 rsw=0 dsp_up=1 periods=129984 refused=0 last_st=0x0 active=0",
                "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, last_err=0, rpmh_active=0, dma_live=0),
            },
        ),
        "v58w7-live-baseline": (
            "boot-idle",
            {
                # Real NX789J v58-wave7 hardware COM7 live PASS baseline (#1158: 76.1s cold boot, 0 .ips, PASS)
                "hw.nx789j_bt_stats": _make_bt_stats(rx_tot=14820, rx_lost=0, shared_rails=0),
                "hw.nx789j_bt_audio_link": _make_bt_link(),
                "hw.nx789j_audio_route": "0",
                "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0, rchg=1, spk_route=0),
                "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=1, frames=138240000, clip=0, vdl_clip=0),
                "hw.nx789j_voice_audio_stats": "vmode=0 changes=0 spk_route=0 trims=0 earp_periods=0 dtx_amp=0 dtx_mic=0 play_inflight=3 play_prefill=1920 mic_keep=480 parks=0 parked=0 eff_below=48",
                "hw.nx789j_speaker_stats": "sm8750=1 probe=2 chip0=0x2013 chip1=0x2013 prep=1/1 on=0/0 broken=0 vol=48/48 temp=48/47 vbat=4095/4092 starts=6 stops=6 faults=0 route=0 rcv_prof=1 rsw=0 dsp_up=1 periods=144000 refused=0 last_st=0x0 active=0",
                "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, last_err=0, rpmh_active=0, dma_live=0),
            },
        ),
        "v58w8-live-baseline": (
            "boot-idle",
            {
                # Real NX789J v58-wave8 hardware COM7 live PASS baseline (#1196: 75.5s cold boot, 0 .ips, 12/14 PASS)
                "hw.nx789j_bt_stats": _make_bt_stats(rx_tot=16410, rx_lost=0, shared_rails=0),
                "hw.nx789j_bt_audio_link": _make_bt_link(),
                "hw.nx789j_audio_route": "0",
                "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0, rchg=1, spk_route=0),
                "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=1, frames=151200000, clip=0, vdl_clip=0),
                "hw.nx789j_voice_audio_stats": "vmode=0 changes=0 spk_route=0 trims=0 earp_periods=0 dtx_amp=0 dtx_mic=0 play_inflight=3 play_prefill=1920 mic_keep=480 parks=0 parked=0 eff_below=48",
                "hw.nx789j_speaker_stats": "sm8750=1 probe=2 chip0=0x2013 chip1=0x2013 prep=1/1 on=0/0 broken=0 vol=48/48 temp=47/46 vbat=4102/4100 starts=6 stops=6 faults=0 route=0 rcv_prof=1 rsw=0 dsp_up=1 periods=157500 refused=0 last_st=0x0 active=0",
                "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=1, active=0, last_err=0, rpmh_active=0, dma_live=0),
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
    hfp_fix = build_single_fixtures()["hfp-call"][1]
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
        "neg_hfp_local_amp_still_on": (
            "hfp-call",
            {
                **hfp_fix,
                "hw.nx789j_speaker_stats": _make_speaker_stats(on0=1, on1=1, route=0, rcv_prof=1, rsw=2, active=1),
            },
            "audio_route_amp_isolation",
        ),
        "neg_earpiece_bottom_amp_on": (
            "earpiece-call",
            {
                **earp,
                "hw.nx789j_speaker_stats": _make_speaker_stats(on0=1, on1=1, route=1, rcv_prof=1, rsw=2, active=1),
            },
            "audio_route_amp_isolation",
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
        "series-volte-route-switch": (
            "volte-route-switch",
            [
                {
                    # Hop 0: VoLTE speakerphone active (dual AW88261 Music profile=0)
                    "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=1, acl_tx=80, rx_tot=12000, tx_pkts=120, h4_ok=120),
                    "hw.nx789j_bt_audio_link": _make_bt_link(acl=1, sco=0, hint=0, acl_tx=80, sco_tx=0),
                    "hw.nx789j_audio_route": "0",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0, rchg=1, spk_route=0, mic_mode=2, mic_ch=2, mic_hw_ch=2, aec_cfg=1, aec_mic=1, aec_f=100, aec_dtd=1, aec_erle_x10=185, ref_act=1, bt_acl=1),
                    "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=2, frames=1000, depop_tr=2, depop_sil=0),
                    "hw.nx789j_voice_audio_stats": _make_voice_stats(vmode=1, changes=1, spk_route=0, earp_periods=0, parks=0, parked=0),
                    "hw.nx789j_speaker_stats": _make_speaker_stats(on0=1, on1=1, route=0, rcv_prof=1, rsw=0, active=1, periods=1200),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
                },
                {
                    # Hop 1: User raises phone to ear -> Receiver earpiece (top 0x34 profile=10, bottom 0x35 OFF)
                    "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=1, acl_tx=110, rx_tot=16000, tx_pkts=150, h4_ok=150),
                    "hw.nx789j_bt_audio_link": _make_bt_link(acl=1, sco=0, hint=0, acl_tx=110, sco_tx=0),
                    "hw.nx789j_audio_route": "1",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=1, rchg=2, spk_route=1, mic_mode=2, mic_ch=2, mic_hw_ch=2, aec_cfg=1, aec_mic=1, aec_f=250, aec_dtd=3, aec_erle_x10=340, ref_act=1, bt_acl=1),
                    "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=2, frames=1800, depop_tr=3, depop_sil=0),
                    "hw.nx789j_voice_audio_stats": _make_voice_stats(vmode=2, changes=2, spk_route=1, earp_periods=250, parks=0, parked=0),
                    "hw.nx789j_speaker_stats": _make_speaker_stats(on0=0, on1=1, route=1, rcv_prof=1, rsw=1, active=1, periods=2000),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
                },
                {
                    # Hop 2: Switch to BT HFP headset (mSBC SCO active, BOTH local AW88261 OFF, spk_route=EXTERNAL(2), feeder parked)
                    "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=1, sco_cnt=1, acl_tx=160, sco_tx=450, rx_tot=52000, tx_pkts=660, h4_ok=660),
                    "hw.nx789j_bt_audio_link": _make_bt_link(acl=1, sco=1, hfp_codec=2, hint=3, acl_tx=160, sco_tx=450),
                    "hw.nx789j_audio_route": "3",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=3, rchg=3, spk_route=2, mic_mode=2, mic_ch=2, mic_hw_ch=2, aec_cfg=1, aec_mic=1, aec_f=420, aec_dtd=5, aec_erle_x10=410, ref_act=1, bt_acl=1, bt_sco=1),
                    "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=2, frames=2000, depop_tr=4, depop_sil=1),
                    "hw.nx789j_voice_audio_stats": _make_voice_stats(vmode=2, changes=3, spk_route=2, earp_periods=250, parks=1, parked=1),
                    "hw.nx789j_speaker_stats": _make_speaker_stats(on0=0, on1=0, route=2, rcv_prof=1, rsw=2, active=0, periods=2000),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
                },
                {
                    # Hop 3: Switch back to VoLTE speakerphone (SCO torn down, zero stale HFP route, dual amps restored)
                    "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=1, sco_cnt=0, acl_tx=200, sco_tx=450, rx_tot=58000, tx_pkts=710, h4_ok=710),
                    "hw.nx789j_bt_audio_link": _make_bt_link(acl=1, sco=0, hfp_codec=0, hint=0, acl_tx=200, sco_tx=450),
                    "hw.nx789j_audio_route": "0",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0, rchg=4, spk_route=0, mic_mode=2, mic_ch=2, mic_hw_ch=2, aec_cfg=1, aec_mic=1, aec_f=600, aec_dtd=7, aec_erle_x10=480, ref_act=1, bt_acl=1, bt_sco=0),
                    "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=2, frames=2800, depop_tr=5, depop_sil=0),
                    "hw.nx789j_voice_audio_stats": _make_voice_stats(vmode=1, changes=4, spk_route=0, earp_periods=250, parks=1, parked=0),
                    "hw.nx789j_speaker_stats": _make_speaker_stats(on0=1, on1=1, route=0, rcv_prof=1, rsw=3, active=1, periods=2800),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
                },
                {
                    # Hop 4: Call ends & BT headset disconnects -> idle speaker (amps OFF, feeder parked, 0 stale BT links)
                    "hw.nx789j_bt_stats": _make_bt_stats(acl_cnt=0, sco_cnt=0, acl_tx=200, sco_tx=450, rx_tot=59000, tx_pkts=720, h4_ok=720),
                    "hw.nx789j_bt_audio_link": _make_bt_link(acl=0, sco=0, a2dp=0, hint=0, acl_tx=200, sco_tx=450),
                    "hw.nx789j_audio_route": "0",
                    "hw.nx789j_audio_adv_stats": _make_audio_adv(route=0, rchg=5, spk_route=0, mic_mode=0, mic_ch=1, mic_hw_ch=1, aec_cfg=1, aec_mic=0, aec_f=600, aec_dtd=7, aec_erle_x10=480, ref_act=0, bt_acl=0, bt_sco=0),
                    "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=1, frames=2800, depop_tr=6, depop_sil=1),
                    "hw.nx789j_voice_audio_stats": _make_voice_stats(vmode=0, changes=5, spk_route=0, earp_periods=250, parks=2, parked=1),
                    "hw.nx789j_speaker_stats": _make_speaker_stats(on0=0, on1=0, route=0, rcv_prof=1, rsw=3, active=0, periods=2800),
                    "hw.nx789j_iris_diag": _make_iris_diag(fw=1, hw=0, active=0, rpmh_active=0, dma_live=0),
                },
            ],
        ),
    }


def build_negative_series_fixtures() -> dict[str, tuple[str, list[dict[str, str]]]]:
    """Return negative multi-sample tamper cases (all must FAIL -> CAUGHT)."""
    hfp = build_series_fixtures()["series-hfp-call-soak"][1]
    a2dp = build_series_fixtures()["series-a2dp-disconnect"][1]
    iris = build_series_fixtures()["series-iris-session-lifecycle"][1]
    volte = build_series_fixtures()["series-volte-route-switch"][1]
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
        "neg_series_volte_hfp_amp_still_on": (
            "volte-route-switch",
            [
                volte[0],
                volte[1],
                {**volte[2], "hw.nx789j_speaker_stats": _make_speaker_stats(on0=1, on1=1, route=0, rcv_prof=1, rsw=2, active=1, periods=2000)},
                volte[3],
                volte[4],
            ],
        ),
        "neg_series_volte_earpiece_bottom_amp_on": (
            "volte-route-switch",
            [
                volte[0],
                {**volte[1], "hw.nx789j_speaker_stats": _make_speaker_stats(on0=1, on1=1, route=1, rcv_prof=1, rsw=1, active=1, periods=2000)},
                volte[2],
                volte[3],
                volte[4],
            ],
        ),
        "neg_series_volte_depop_tr_regress": (
            "volte-route-switch",
            [
                volte[0],
                volte[1],
                volte[2],
                {**volte[3], "hw.nx789j_audio_dsp_stats": _make_audio_dsp(preset=2, frames=2800, depop_tr=3, depop_sil=0)},
                volte[4],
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
        # Wave-14: also exercise COM7 read-only 5-hop volte-route-switch series
        volte_samples = build_series_fixtures()["series-volte-route-switch"][1]
        v_seen = [0]
        v_queried: list[str] = []

        def fake_volte_runner(argv, capture_output=True, text=True, timeout=15, shell=False):
            assert shell is False
            assert_readonly_com7_argv(argv)
            name = argv[5]
            if name == "hw.nx789j_bt_stats":
                idx = v_seen[0]
                v_seen[0] += 1
            else:
                idx = max(0, v_seen[0] - 1)
            v_queried.append(name)
            cur = volte_samples[min(idx, len(volte_samples) - 1)]
            val = cur.get(name, "")
            if name == "hw.nx789j_audio_route" and val:
                raw_le = int(val).to_bytes(4, "little", signed=True).decode("latin-1")
                return subprocess.CompletedProcess(argv, 0, stdout=f"status=0: {raw_le}\n", stderr="")
            return subprocess.CompletedProcess(argv, 0, stdout=f"status=0: {val}\x00\n" if val else "", stderr="")

        res_v = run_com7_series(
            port="COM7",
            count=5,
            interval_ms=100,
            hot_py_arg=__file__,
            series_profile="volte-route-switch",
            timeout_s=5,
            runner=fake_volte_runner,
            sleeper=lambda _s: None,
        )
        ok = (
            res["verdict"] == "PASS"
            and len(queried) == 3 * len(READONLY_ALLOWED_SYSCTLS)
            and res_v["verdict"] == "PASS"
            and len(v_queried) == 5 * len(READONLY_ALLOWED_SYSCTLS)
        )
        return ok, f"iris={res['verdict']}({len(queried)}q) volte={res_v['verdict']}({len(v_queried)}q) readonly=True"

    fix = build_single_fixtures()["earpiece-call"][1]

    transient_hit = [False]

    def fake_single_runner(argv, capture_output=True, text=True, timeout=15, shell=False):
        assert shell is False
        assert_readonly_com7_argv(argv)
        name = argv[5]
        queried.append(name)
        if name == "hw.nx789j_bt_stats" and not transient_hit[0]:
            transient_hit[0] = True
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="SerialException: COM7 busy (HOTR timeout)")
        val = fix.get(name, "")
        if name == "hw.nx789j_audio_route" and val:
            # Mirror real hotd/hot.py raw 4-byte LE SYSCTL_INT wire format
            raw_le = int(val).to_bytes(4, "little", signed=True).decode("latin-1")
            return subprocess.CompletedProcess(argv, 0, stdout=f"status=0: {raw_le}\n", stderr="")
        # Mirror real hotd/hot.py trailing NUL byte on SYSCTL_PROC strings
        return subprocess.CompletedProcess(argv, 0, stdout=f"status=0: {val}\x00\n" if val else "", stderr="")

    res = run_com7_single(
        port="COM7",
        hot_py_arg=__file__,
        profile="earpiece-call",
        timeout_s=5,
        runner=fake_single_runner,
        retries=2,
        sleeper=lambda _s: None,
    )

    # Also verify non-transient failure returns structured com7_query_error without retrying
    nt_calls = [0]

    def fake_nontransient_runner(argv, capture_output=True, text=True, timeout=15, shell=False):
        assert shell is False
        assert_readonly_com7_argv(argv)
        nt_calls[0] += 1
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="ENOENT: unknown sysctl")

    res_nt = run_com7_single(
        port="COM7",
        hot_py_arg=__file__,
        profile="any",
        timeout_s=5,
        runner=fake_nontransient_runner,
        retries=2,
        sleeper=lambda _s: None,
    )
    ok = (
        res["verdict"] == "PASS"
        and res.get("com7_retries_used") == 1
        and len(queried) == len(READONLY_ALLOWED_SYSCTLS) + 1
        and res_nt["verdict"] == "FAIL"
        and res_nt.get("readonly") is True
        and bool(res_nt.get("com7_query_error"))
        and nt_calls[0] == 1
    )
    return ok, f"verdict={res['verdict']} queries={len(queried)} retries_used={res.get('com7_retries_used')} nt_calls={nt_calls[0]} readonly=True"


# ---- Wave-8 COM6 Serial Boot-Log Replay Audit (`nx789j.btaudio_iris.serial.v1`) ----

def _redact_mac(line: str) -> str:
    return MAC_ADDR_RE.sub("<mac-redacted>", line)


def verify_serial_log(
    log_text: str,
    serial_profile: str = "any",
    source: str = "serial-log",
) -> dict[str, Any]:
    """Read-only COM6 boot/runtime serial log replay audit across BT, Audio/Speaker & Iris VPU."""
    if serial_profile not in VALID_SERIAL_PROFILES:
        raise ValueError(f"unsupported serial profile: {serial_profile!r}")

    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    warnings: list[str] = []
    timeline: list[dict[str, Any]] = []

    def rec(name: str, ok: bool, detail: str, warn_only: bool = False) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            if warn_only:
                warnings.append(f"{name}: {detail}")
            else:
                failures.append(f"{name}: {detail}")

    pii_hits = scan_pii_and_forbidden(log_text)
    zero_pii_ok = len(pii_hits) == 0
    rec("serial_zero_pii_hygiene", zero_pii_ok, "clean" if zero_pii_ok else f"matched={pii_hits}")

    bt_armed = False
    bt_ready = False
    bt_shared_rails_max = 0
    bt_hwe_cnt = 0
    bt_spmi_faults = 0
    bt_a2dp_or_sco_evts = 0
    bt_daemon_crash_cnt = 0
    bt_daemon_pac_0x105_cnt = 0
    periph_bt_file_spam_lines = 0
    adsp_lines = 0
    bt_local_cc_lines = 0
    spk_lines = 0

    spk_configured = False
    spk_chip_id_seen = False
    spk_rcv_prof_seen = False
    spk_i2c_nack_cnt = 0
    spk_emergency_pd_cnt = 0
    spk_bus_busy_cnt = 0
    spk_rcv_reject_cnt = 0

    audio_smmu_or_gpr_faults = 0
    audio_ready_lines = 0

    iris_psc_ok = 0
    iris_close_ok = 0
    iris_enc_ok = 0
    iris_fatal_cnt = 0
    iris_dma_leak_cnt = 0

    re_shared = re.compile(r"shared_rails_touched=(\d+)")
    re_bt_hwe = re.compile(r"bt:\s*s3\s+rx\s+HCI\s+Hardware\s+Error", re.I)
    re_bt_spmi_bad = re.compile(r"bt:.*(?:spmi.*(?:fail|broken|err)|r41.*(?:mutat|mismatch|bad))", re.I)
    re_bt_daemon_exit_reason = re.compile(
        r"com\.apple\.bluetoothd(?:\s*\[\d+\])?\)\s*<[^>]+>:\s*exited\s+with\s+exit\s+reason\s*"
        r"\(namespace:\s*(\d+)\s+code:\s*(0x[0-9a-fA-F]+|\d+)\)",
        re.I,
    )
    re_bt_daemon_fatal_exc = re.compile(
        r"\[bluetoothd\]\s+FATAL\s+exception:.*?(?:reason=(0x[0-9a-fA-F]+|\d+))?.*?(?:code=(0x[0-9a-fA-F]+|\d+))?",
        re.I,
    )
    re_periph_bt_spam = re.compile(r"periph-bt:\s+(?:\[\s*\d+\]|\[DIR\])\s", re.I)
    re_spk_line = re.compile(r"(?:^|\s)speaker:", re.I)
    re_audio_bad = re.compile(r"daudio:.*(?:smmu.*fail|gpr.*timeout|fatal|abort|panic)", re.I)
    re_iris_fatal = re.compile(r"iris:.*(?:fatal|panic|smmu\s+fault|pas\s+auth\s+fail|hfi\s+sys\s+error|iova.*zero)", re.I)
    re_iris_leak = re.compile(r"iris:.*(?:dma[_\s]?leak|dma_live=[1-9])", re.I)

    for lineno, raw_ln in enumerate(log_text.splitlines(), start=1):
        ln = raw_ln.strip()
        if not ln:
            continue
        low = ln.lower()

        m_sr = re_shared.search(ln)
        if m_sr:
            val = int(m_sr.group(1))
            if val > bt_shared_rails_max:
                bt_shared_rails_max = val
            if val != 0:
                timeline.append({"line": lineno, "track": "bt", "severity": "FAIL", "summary": _redact_mac(ln[:140])})

        if "bt:" in low:
            if "stage 3 armed" in low and "0 boot hw writes" in low:
                bt_armed = True
                timeline.append({"line": lineno, "track": "bt", "severity": "INFO", "summary": "BT Stage 3 armed (0 boot hw writes)"})
            elif "stage 2 ready" in low:
                bt_ready = True
                timeline.append({"line": lineno, "track": "bt", "severity": "INFO", "summary": _redact_mac(ln[:140])})
            elif "s3 conn/audio hci cmd" in low or "a2dp" in low or "sco" in low:
                bt_a2dp_or_sco_evts += 1
            if re_bt_hwe.search(ln):
                bt_hwe_cnt += 1
                timeline.append({"line": lineno, "track": "bt", "severity": "FAIL", "summary": _redact_mac(ln[:140])})
            if re_bt_spmi_bad.search(ln):
                bt_spmi_faults += 1
                timeline.append({"line": lineno, "track": "bt", "severity": "FAIL", "summary": _redact_mac(ln[:140])})

        if "bluetoothd" in low:
            m_btd_exit = re_bt_daemon_exit_reason.search(ln)
            if m_btd_exit:
                bt_daemon_crash_cnt += 1
                ns_val = int(m_btd_exit.group(1), 0)
                code_val = int(m_btd_exit.group(2), 0)
                if ns_val == 28 and code_val == 0x105:
                    bt_daemon_pac_0x105_cnt += 1
                timeline.append({"line": lineno, "track": "bt", "severity": "FAIL", "summary": _redact_mac(ln[:140])})
            else:
                m_btd_fatal = re_bt_daemon_fatal_exc.search(ln)
                if m_btd_fatal:
                    bt_daemon_crash_cnt += 1
                    r_tok = m_btd_fatal.group(1)
                    c_tok = m_btd_fatal.group(2)
                    r_val = int(r_tok, 0) if r_tok else -1
                    c_val = int(c_tok, 0) if c_tok else -1
                    if r_val == 28 or c_val == 0x105:
                        bt_daemon_pac_0x105_cnt += 1
                    timeline.append({"line": lineno, "track": "bt", "severity": "FAIL", "summary": _redact_mac(ln[:140])})

        if "periph-bt:" in low and re_periph_bt_spam.search(ln):
            periph_bt_file_spam_lines += 1
            if periph_bt_file_spam_lines <= 3:
                timeline.append({"line": lineno, "track": "bt", "severity": "FAIL", "summary": _redact_mac(ln[:140])})

        if low.startswith("adsp:"):
            adsp_lines += 1
        if "bt: s3 local cc for " in low:
            bt_local_cc_lines += 1

        if "speaker:" in low:
            if re_spk_line.search(ln):
                spk_lines += 1
            if "chip id 0x2013" in low or "aw88261" in low:
                spk_chip_id_seen = True
            if "both amplifiers are configured" in low:
                spk_configured = True
                timeline.append({"line": lineno, "track": "audio", "severity": "INFO", "summary": "AW88261 dual amplifiers configured"})
            if "receiver profile (profile=10)" in low:
                spk_rcv_prof_seen = True
                timeline.append({"line": lineno, "track": "audio", "severity": "INFO", "summary": "AW88261 Receiver profile=10 loaded"})
            if "not acknowledged" in low:
                spk_i2c_nack_cnt += 1
                timeline.append({"line": lineno, "track": "audio", "severity": "FAIL", "summary": ln[:140]})
            if "both amplifiers are powered down at once" in low:
                spk_emergency_pd_cnt += 1
                timeline.append({"line": lineno, "track": "audio", "severity": "FAIL", "summary": ln[:140]})
            if "i2c bus is not at rest" in low:
                spk_bus_busy_cnt += 1
                timeline.append({"line": lineno, "track": "audio", "severity": "FAIL", "summary": ln[:140]})
            if "receiver profile rejected" in low:
                spk_rcv_reject_cnt += 1
                timeline.append({"line": lineno, "track": "audio", "severity": "FAIL", "summary": ln[:140]})

        if "daudio:" in low:
            if re_audio_bad.search(ln):
                audio_smmu_or_gpr_faults += 1
                timeline.append({"line": lineno, "track": "audio", "severity": "FAIL", "summary": ln[:140]})
            elif "ready" in low or "started" in low or "adsp" in low or "route" in low:
                audio_ready_lines += 1

        if "iris:" in low:
            if "dec psc ok" in low:
                iris_psc_ok += 1
                timeline.append({"line": lineno, "track": "iris", "severity": "INFO", "summary": ln[:140]})
            if "close ok" in low:
                iris_close_ok += 1
                timeline.append({"line": lineno, "track": "iris", "severity": "INFO", "summary": ln[:140]})
            if "enc" in low and ("ok" in low or "ready" in low):
                iris_enc_ok += 1
                timeline.append({"line": lineno, "track": "iris", "severity": "INFO", "summary": ln[:140]})
            if re_iris_fatal.search(ln):
                iris_fatal_cnt += 1
                timeline.append({"line": lineno, "track": "iris", "severity": "FAIL", "summary": ln[:140]})
            if re_iris_leak.search(ln):
                iris_dma_leak_cnt += 1
                timeline.append({"line": lineno, "track": "iris", "severity": "FAIL", "summary": ln[:140]})

    rec("serial_bt_shared_rails_zero", bt_shared_rails_max == 0, f"max_shared_rails_touched={bt_shared_rails_max}")
    rec("serial_bt_zero_hw_errors", bt_hwe_cnt == 0, f"hci_hw_errors={bt_hwe_cnt}")
    rec("serial_bt_zero_spmi_faults", bt_spmi_faults == 0, f"spmi_or_r41_faults={bt_spmi_faults}")
    rec(
        "serial_bt_zero_bluetoothd_pac_crash",
        bt_daemon_crash_cnt == 0 and bt_daemon_pac_0x105_cnt == 0,
        f"bt_daemon_crashes={bt_daemon_crash_cnt} pac_0x105={bt_daemon_pac_0x105_cnt}",
    )
    rec(
        "serial_periph_bt_compact_log",
        periph_bt_file_spam_lines == 0,
        f"periph_bt_file_spam_lines={periph_bt_file_spam_lines}",
    )
    rec(
        "serial_adsp_bt_compact_log",
        adsp_lines <= 120 and bt_local_cc_lines <= 8,
        f"adsp_lines={adsp_lines} (<=120) bt_local_cc_lines={bt_local_cc_lines} (<=8)",
    )
    rec(
        "serial_speaker_compact_log",
        spk_lines <= 20,
        f"speaker_lines={spk_lines} (<=20)",
    )
    rec(
        "serial_speaker_zero_hw_faults",
        spk_i2c_nack_cnt == 0 and spk_emergency_pd_cnt == 0 and spk_bus_busy_cnt == 0 and spk_rcv_reject_cnt == 0,
        f"i2c_nack={spk_i2c_nack_cnt} emerg_pd={spk_emergency_pd_cnt} bus_busy={spk_bus_busy_cnt} rcv_rej={spk_rcv_reject_cnt}",
    )
    rec("serial_audio_zero_smmu_gpr_faults", audio_smmu_or_gpr_faults == 0, f"audio_faults={audio_smmu_or_gpr_faults}")
    rec(
        "serial_iris_zero_fatal_and_leak",
        iris_fatal_cnt == 0 and iris_dma_leak_cnt == 0,
        f"iris_fatal={iris_fatal_cnt} iris_dma_leak={iris_dma_leak_cnt} psc_ok={iris_psc_ok} close_ok={iris_close_ok}",
    )

    if serial_profile == "clean-boot":
        rec(
            "serial_profile_clean_boot",
            (bt_armed or bt_ready) and spk_configured,
            f"bt_armed={bt_armed} bt_ready={bt_ready} spk_configured={spk_configured} chip_2013={spk_chip_id_seen}",
        )
    elif serial_profile == "a2dp-hfp-active":
        rec(
            "serial_profile_a2dp_hfp",
            bt_ready and bt_a2dp_or_sco_evts >= 1 and spk_configured,
            f"bt_ready={bt_ready} bt_audio_evts={bt_a2dp_or_sco_evts} spk_configured={spk_configured}",
        )
    elif serial_profile == "iris-video":
        rec(
            "serial_profile_iris_video",
            (iris_psc_ok >= 1 or iris_enc_ok >= 1) and iris_close_ok >= 1,
            f"psc_ok={iris_psc_ok} enc_ok={iris_enc_ok} close_ok={iris_close_ok}",
        )

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    verdict = "FAIL" if failures else ("WARN" if warnings else "PASS")
    return {
        "schema": SERIAL_SCHEMA,
        "verdict": verdict,
        "readonly": True,
        "zero_pii_ok": zero_pii_ok,
        "lun5_touched": False,
        "shared_rails_touched": bt_shared_rails_max,
        "iris_dma_leak": iris_dma_leak_cnt,
        "mode": source,
        "serial_profile": serial_profile,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "failures": failures,
        "warnings": warnings,
        "checks": checks,
        "summary": {
            "bt_armed": bt_armed,
            "bt_ready": bt_ready,
            "bt_hwe": bt_hwe_cnt,
            "bt_daemon_crashes": bt_daemon_crash_cnt,
            "bt_daemon_pac_0x105": bt_daemon_pac_0x105_cnt,
            "periph_bt_file_spam_lines": periph_bt_file_spam_lines,
            "adsp_lines": adsp_lines,
            "bt_local_cc_lines": bt_local_cc_lines,
            "speaker_lines": spk_lines,
            "spk_configured": spk_configured,
            "spk_rcv_prof": spk_rcv_prof_seen,
            "audio_ready_lines": audio_ready_lines,
            "iris_psc_ok": iris_psc_ok,
            "iris_enc_ok": iris_enc_ok,
            "iris_close_ok": iris_close_ok,
            "iris_fatal": iris_fatal_cnt,
        },
        "timeline": timeline[:64],
    }


def build_serial_fixtures() -> dict[str, tuple[str, str]]:
    """Deterministic healthy COM6 serial boot/runtime log fixtures."""
    clean_boot = "\n".join([
        "periph-bt: [2/4] QCC2072 BT RO (zero BT_EN/rails) FAT16 /dev/rufs_bluetooth_b/image/: 102 files (2457600 B) 2 dirs bps=512 csz=4096",
        "bt: NX789J QCC2072 Stage 3 armed (0 boot hw writes; auto post-Wi-Fi + bluetoothd)",
        "speaker: the amplifier bottom: chip ID 0x2013, AW88261",
        "speaker: the amplifier top: chip ID 0x2013, AW88261",
        "speaker: the amplifier top: Receiver profile (profile=10) of 42 registers; RCV_MODE=1, -13.500 dB (0x006c)",
        "speaker: BOTH AMPLIFIERS ARE CONFIGURED as Android's Music profile has them: powered down, muted, at the lowest volume",
        "daudio: ADSP audio graphs ready (48 kHz stereo)",
        "bt: BT_EN(0x58a) apid=629 owner=0 type=0x10 sub=0x13 r41=0x02 writable=1",
        "bt: Stage 2 READY (baud=3200000, patch=gngbtfw20.mbn, nvm=gngbtnv20.b24, shared_rails_touched=0)",
        "bt: BD_ADDR 02:78:9e:a9:ab:0a (nvm_default=0, derived=1)",
    ])
    a2dp_hfp = clean_boot + "\n" + "\n".join([
        "bt: s3 conn/audio HCI cmd 0x0428 (plen=2)",
        "daudio: route switch speaker -> bt_hfp clean (depop=0)",
    ])
    iris_vid = clean_boot + "\n" + "\n".join([
        "iris: dec psc ok sid=1 codec=2 coded=3840x2176 disp=3840x2160 10bit=1 min=12 y=7680x2176",
        "iris: enc runtime params ok sid=2 bitrate=20000000 gop=60 rc=cbr",
        "iris: close ok slot=1 wire=1 dom=0",
        "iris: close ok slot=2 wire=2 dom=1",
    ])
    v58w11_w12_sanitized = clean_boot + "\n" + "\n".join([
        "UMD_INIT: diskLoadUserSessions, APNSID:, set to 18446744073709551615",
        'bt: s3 Write_Local_Name (0x0c13): nm_len=6 nm="iPhone"',
        'bt: s3 rx LE adv 82:05:xx:xx:70:92 (ev=4,at=0,rssi=-105,u16=0x0000,mfg=0x0000,nm_len=15,nm="***************")',
        'bt: s3 rx LE adv c0:cd:xx:xx:36:37 (ev=0,at=1,rssi=-102,u16=0x0000,mfg=0x3637,nm_len=9,nm="J********")',
        'bt: s3 rx LE adv ff:ff:xx:xx:02:78 (ev=4,at=0,rssi=-100,u16=0x0000,mfg=0x0000,nm_len=10,nm="VOLME_GATE")',
        'bt: s3 rx Classic inq(0x2f) 10:ee:xx:xx:bb:aa (cod=0x005a020c,rssi=-52,u16=0x0000,nm_len=14,nm="[redacted]")',
    ])
    return {
        "serial-clean-boot": ("clean-boot", clean_boot),
        "serial-a2dp-hfp-active": ("a2dp-hfp-active", a2dp_hfp),
        "serial-iris-video": ("iris-video", iris_vid),
        "serial-v58w11-w12-ble-sanitized": ("clean-boot", v58w11_w12_sanitized),
    }


def build_negative_serial_fixtures() -> dict[str, tuple[str, str, str]]:
    """Deterministic tampered COM6 logs (all must FAIL -> CAUGHT)."""
    base = build_serial_fixtures()["serial-clean-boot"][1]
    return {
        "neg_serial_bt_shared_rail": (
            "clean-boot",
            base.replace("shared_rails_touched=0", "shared_rails_touched=1"),
            "serial_bt_shared_rails_zero",
        ),
        "neg_serial_bt_hwe": (
            "clean-boot",
            base + "\nbt: s3 rx HCI Hardware Error (0x10, code=0x2a)",
            "serial_bt_zero_hw_errors",
        ),
        "neg_serial_speaker_i2c_nack": (
            "clean-boot",
            base + "\nspeaker: the amplifier top: 0x04 <- 0x0001 NOT ACKNOWLEDGED",
            "serial_speaker_zero_hw_faults",
        ),
        "neg_serial_speaker_emergency_pd": (
            "clean-boot",
            base + "\nspeaker: fault: BOTH AMPLIFIERS ARE POWERED DOWN AT ONCE (0x04: amplifier power-down)",
            "serial_speaker_zero_hw_faults",
        ),
        "neg_serial_iris_smmu_fault": (
            "any",
            base + "\niris: fatal SMMU fault on domain=0 iova=0x0",
            "serial_iris_zero_fatal_and_leak",
        ),
        "neg_serial_pii_leak": (
            "any",
            base + "\nbt: debug imsi=460001234567890",
            "serial_zero_pii_hygiene",
        ),
        "neg_serial_ble_adv_15digit_pii": (
            "clean-boot",
            base + '\nbt: s3 rx LE adv 82:05:30:58:70:92 (ev=4,at=0,rssi=-105,u16=000000,mfg=000000,nm="861234567890123")',
            "serial_zero_pii_hygiene",
        ),
        "neg_serial_ble_adv_email_pii": (
            "clean-boot",
            base + '\nbt: s3 rx LE adv c0:cd:a2:b6:36:37 (ev=0,at=1,rssi=-100,u16=0x0000,mfg=0x0000,nm="user@icloud.com")',
            "serial_zero_pii_hygiene",
        ),
        "neg_serial_bluetoothd_pac_0x105": (
            "clean-boot",
            base
            + "\nERROR: [bluetoothd] FATAL exception: type=0x1 reason=0x1c code=0x105 subcode=0xd61f081f"
            + "\ncom.apple.xpc.launchd|2026-12-08 07:23:10.000000 (user/501/com.apple.bluetoothd [52]) <Notice>: exited with exit reason (namespace: 28 code: 0x105) - (unknown reason), ran for 15909ms",
            "serial_bt_zero_bluetoothd_pac_crash",
        ),
        "neg_serial_periph_bt_file_spam": (
            "clean-boot",
            base + "\nperiph-bt:   [ 1] image/gngbtfw20.mbn (163840 B)",
            "serial_periph_bt_compact_log",
        ),
        "neg_serial_adsp_console_spam": (
            "clean-boot",
            base + ("\nadsp: glink: > intent 1 0x1" * 130),
            "serial_adsp_bt_compact_log",
        ),
        "neg_serial_bt_local_cc_spam": (
            "clean-boot",
            base + ("\nbt: s3 local CC for 0x2031 (plen=3 -> 7 B)" * 12),
            "serial_adsp_bt_compact_log",
        ),
        "neg_serial_speaker_console_spam": (
            "clean-boot",
            base + ("\nspeaker: the amplifier 0x35, slot 0's monitor: at 1 to 15 degrees, 0.000 dB less" * 24),
            "serial_speaker_compact_log",
        ),
    }


# ---- Wave-8 Cross-Wave Read-Only Regression Diff (`nx789j.btaudio_iris.diff.v1`) ----

def _verdict_rank(v: Any) -> int:
    s = str(v or "").upper()
    if s == "PASS":
        return 2
    if s == "WARN":
        return 1
    return 0


def compare_verdicts(
    base_obj: dict[str, Any],
    cur_obj: dict[str, Any],
    base_label: str = "base",
    cur_label: str = "cur",
) -> dict[str, Any]:
    """Compare two readonly verdict JSON payloads (`verify.v1` / `series.v1` / `serial.v1`)."""
    base_schema = str(base_obj.get("schema") or "")
    cur_schema = str(cur_obj.get("schema") or "")
    allowed_schemas = (SINGLE_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA)
    if base_schema not in allowed_schemas or cur_schema not in allowed_schemas:
        raise ValueError(f"unsupported schema(s) for --compare: base={base_schema!r}, cur={cur_schema!r}")
    if base_schema != cur_schema:
        raise ValueError(f"schema mismatch in --compare: base={base_schema!r} vs cur={cur_schema!r}")

    regressions: list[str] = []
    improvements: list[str] = []
    deltas: list[dict[str, Any]] = []

    def add_delta(metric: str, bval: Any, cval: Any, status: str, detail: str) -> None:
        deltas.append({"metric": metric, "base": bval, "cur": cval, "status": status, "detail": detail})
        if status == "REGRESSION":
            regressions.append(f"{metric}: {detail}")
        elif status == "IMPROVED":
            improvements.append(f"{metric}: {detail}")

    # 1. Hard safety redlines
    for key, safe_val in (
        ("readonly", True),
        ("zero_pii_ok", True),
        ("lun5_touched", False),
        ("shared_rails_touched", 0),
        ("iris_dma_leak", 0),
    ):
        bv = base_obj.get(key, safe_val)
        cv = cur_obj.get(key, safe_val)
        if cv != safe_val:
            add_delta(f"safety.{key}", bv, cv, "REGRESSION", f"{bv} -> {cv} (expected {safe_val})")
        elif bv != safe_val and cv == safe_val:
            add_delta(f"safety.{key}", bv, cv, "IMPROVED", f"repaired {bv} -> {cv}")
        else:
            add_delta(f"safety.{key}", bv, cv, "OK", f"unchanged ({cv})")

    # 2. Overall verdict
    bv_str, cv_str = str(base_obj.get("verdict") or "FAIL"), str(cur_obj.get("verdict") or "FAIL")
    br, cr = _verdict_rank(bv_str), _verdict_rank(cv_str)
    if cr < br or cr == 0:
        add_delta("verdict", bv_str, cv_str, "REGRESSION", f"{bv_str} -> {cv_str}")
    elif cr > br:
        add_delta("verdict", bv_str, cv_str, "IMPROVED", f"{bv_str} -> {cv_str}")
    else:
        add_delta("verdict", bv_str, cv_str, "OK", f"steady {cv_str}")

    # 3. Checks passed/failed counts
    b_fail, c_fail = int(base_obj.get("checks_failed") or 0), int(cur_obj.get("checks_failed") or 0)
    b_pass, c_pass = int(base_obj.get("checks_passed") or 0), int(cur_obj.get("checks_passed") or 0)
    if c_fail > b_fail:
        add_delta("checks_failed", b_fail, c_fail, "REGRESSION", f"+{c_fail - b_fail} new failures")
    elif c_fail < b_fail:
        add_delta("checks_failed", b_fail, c_fail, "IMPROVED", f"{b_fail} -> {c_fail}")
    else:
        add_delta("checks_failed", b_fail, c_fail, "OK", f"steady ({c_fail})")

    if c_pass < b_pass:
        add_delta("checks_passed", b_pass, c_pass, "REGRESSION", f"dropped {b_pass} -> {c_pass}")
    elif c_pass > b_pass:
        add_delta("checks_passed", b_pass, c_pass, "IMPROVED", f"expanded {b_pass} -> {c_pass}")
    else:
        add_delta("checks_passed", b_pass, c_pass, "OK", f"steady ({c_pass})")

    # 4. Negative tamper guard parity
    b_ng = base_obj.get("negative_guards") if isinstance(base_obj.get("negative_guards"), dict) else {}
    c_ng = cur_obj.get("negative_guards") if isinstance(cur_obj.get("negative_guards"), dict) else {}
    for gname, gstat in b_ng.items():
        cur_stat = c_ng.get(gname)
        if gstat == "CAUGHT" and cur_stat != "CAUGHT":
            add_delta(f"neg_guard.{gname}", gstat, cur_stat, "REGRESSION", f"lost tamper guard ({gstat} -> {cur_stat})")

    # 5. Deep single-shot telemetry regressions (BT HWE/loss, AEC ERLE, Iris latency/DMA)
    b_tel = base_obj.get("telemetry") if isinstance(base_obj.get("telemetry"), dict) else {}
    c_tel = cur_obj.get("telemetry") if isinstance(cur_obj.get("telemetry"), dict) else {}
    if b_tel and c_tel:
        b_hwe = int((b_tel.get("bt") or {}).get("s3", {}).get("hwe", 0))
        c_hwe = int((c_tel.get("bt") or {}).get("s3", {}).get("hwe", 0))
        if c_hwe > b_hwe:
            add_delta("bt.hwe", b_hwe, c_hwe, "REGRESSION", f"HCI hardware errors rose {b_hwe} -> {c_hwe}")
        b_lost = int((b_tel.get("bt") or {}).get("rx", {}).get("lost", 0))
        c_lost = int((c_tel.get("bt") or {}).get("rx", {}).get("lost", 0))
        if c_lost > b_lost:
            add_delta("bt.rx_lost", b_lost, c_lost, "REGRESSION", f"BT RX loss rose {b_lost} -> {c_lost}")

        b_adv = b_tel.get("audio_adv") or {}
        c_adv = c_tel.get("audio_adv") or {}
        if int(b_adv.get("aec_f", 0)) >= 25 and int(c_adv.get("aec_f", 0)) >= 25:
            b_erle = int(b_adv.get("aec_erle_x10", 0))
            c_erle = int(c_adv.get("aec_erle_x10", 0))
            if b_erle - c_erle > 30:
                add_delta("audio.aec_erle_db", b_erle / 10.0, c_erle / 10.0, "REGRESSION", f"ERLE dropped {b_erle / 10.0:.1f} -> {c_erle / 10.0:.1f} dB")
            elif c_erle - b_erle >= 30:
                add_delta("audio.aec_erle_db", b_erle / 10.0, c_erle / 10.0, "IMPROVED", f"ERLE rose {b_erle / 10.0:.1f} -> {c_erle / 10.0:.1f} dB")
            else:
                add_delta("audio.aec_erle_db", b_erle / 10.0, c_erle / 10.0, "OK", f"{b_erle / 10.0:.1f} -> {c_erle / 10.0:.1f} dB")

        b_ir = b_tel.get("iris") or {}
        c_ir = c_tel.get("iris") or {}
        for fld in ("enc_avg_us", "dec_avg_us"):
            bv_u = int(b_ir.get(fld, 0))
            cv_u = int(c_ir.get(fld, 0))
            if bv_u > 0 and cv_u > 0:
                if cv_u > bv_u + 500 and cv_u * 10 > bv_u * 13:
                    add_delta(f"iris.{fld}", bv_u, cv_u, "REGRESSION", f"latency regressed {bv_u} -> {cv_u} us")
                elif cv_u + 500 < bv_u and cv_u * 10 < bv_u * 8:
                    add_delta(f"iris.{fld}", bv_u, cv_u, "IMPROVED", f"latency improved {bv_u} -> {cv_u} us")

    c_ok = sum(1 for d in deltas if d["status"] != "REGRESSION")
    c_reg = len(regressions)
    return {
        "schema": DIFF_SCHEMA,
        "verdict": "FAIL" if regressions else "PASS",
        "overall_pass": len(regressions) == 0,
        "readonly": True,
        "zero_pii_ok": bool(cur_obj.get("zero_pii_ok", True)),
        "lun5_touched": bool(cur_obj.get("lun5_touched", False)),
        "shared_rails_touched": int(cur_obj.get("shared_rails_touched") or 0),
        "iris_dma_leak": int(cur_obj.get("iris_dma_leak") or 0),
        "mode": f"compare:{base_label}->{cur_label}",
        "compared_schema": cur_schema,
        "base_label": base_label,
        "cur_label": cur_label,
        "checks_passed": c_ok,
        "checks_failed": c_reg,
        "failures": regressions,
        "blocking_reasons": list(regressions),
        "warnings": [],
        "regressions": regressions,
        "improvements": improvements,
        "deltas": deltas,
    }


def _run_compare_selftest() -> tuple[int, list[str]]:
    """Verify cross-wave `--compare` catches regressions & passes steady/improved snapshots."""
    earp_fix = build_single_fixtures()["earpiece-call"][1]
    base_res = verify_snapshot(earp_fix, profile="earpiece-call", source="wave7")
    errors: list[str] = []
    tested = 0

    # 1. Identical -> PASS
    tested += 1
    d_same = compare_verdicts(base_res, base_res, "wave7", "wave8")
    if d_same["verdict"] != "PASS" or d_same["regressions"]:
        errors.append(f"compare_same_failed:{d_same['regressions']}")

    # 2. AEC ERLE improved -> PASS + IMPROVED
    tested += 1
    imp_fix = dict(earp_fix)
    imp_fix["hw.nx789j_audio_adv_stats"] = _make_audio_adv(
        route=1, rchg=4, spk_route=1, mic_mode=2, mic_ch=2, mic_hw_ch=2,
        aec_cfg=1, aec_mic=1, aec_f=600, aec_dtd=9, aec_erle_x10=640, ref_act=1,
    )
    d_imp = compare_verdicts(base_res, verify_snapshot(imp_fix, profile="earpiece-call", source="wave8"), "wave7", "wave8")
    if d_imp["verdict"] != "PASS" or not d_imp["improvements"]:
        errors.append("compare_improved_not_detected")

    # 3. AEC ERLE dropped > 3.0 dB -> FAIL
    tested += 1
    drop_fix = dict(earp_fix)
    drop_fix["hw.nx789j_audio_adv_stats"] = _make_audio_adv(
        route=1, rchg=4, spk_route=1, mic_mode=2, mic_ch=2, mic_hw_ch=2,
        aec_cfg=1, aec_mic=1, aec_f=600, aec_dtd=9, aec_erle_x10=420, ref_act=1,
    )
    d_drop = compare_verdicts(base_res, verify_snapshot(drop_fix, profile="earpiece-call", source="wave8"), "wave7", "wave8")
    if d_drop["verdict"] != "FAIL" or not any("audio.aec_erle_db" in r for r in d_drop["regressions"]):
        errors.append("compare_erle_drop_missed")

    # 4. Shared rail touched -> FAIL
    tested += 1
    sr_fix = dict(earp_fix)
    sr_fix["hw.nx789j_bt_stats"] = _make_bt_stats(shared_rails=1)
    d_sr = compare_verdicts(base_res, verify_snapshot(sr_fix, profile="earpiece-call", source="wave8"), "wave7", "wave8")
    if d_sr["verdict"] != "FAIL" or not any("safety.shared_rails_touched" in r for r in d_sr["regressions"]):
        errors.append("compare_shared_rail_missed")

    # 5. Iris idle DMA leak -> FAIL
    tested += 1
    lk_fix = dict(earp_fix)
    lk_fix["hw.nx789j_iris_diag"] = _make_iris_diag(fw=1, hw=1, active=0, rpmh_active=0, dma_live=2)
    d_lk = compare_verdicts(base_res, verify_snapshot(lk_fix, profile="earpiece-call", source="wave8"), "wave7", "wave8")
    if d_lk["verdict"] != "FAIL" or not any("safety.iris_dma_leak" in r for r in d_lk["regressions"]):
        errors.append("compare_iris_dma_leak_missed")

    # 6. Iris latency regression > 30% -> FAIL
    tested += 1
    v_fix = build_single_fixtures()["iris-video"][1]
    v_base = verify_snapshot(v_fix, profile="iris-video", source="wave7")
    v_slow = dict(v_fix)
    v_slow["hw.nx789j_iris_diag"] = _make_iris_diag(
        fw=1, hw=1, active=1,
        enc_sess=2, enc_frames=360, enc_avg_us=6500, enc_max_us=11000,
        dec_sess=1, dec_frames=180, dec_avg_us=2200, dec_max_us=5100,
        rpmh_active=1, dma_live=14,
    )
    d_lat = compare_verdicts(v_base, verify_snapshot(v_slow, profile="iris-video", source="wave8"), "wave7", "wave8")
    if d_lat["verdict"] != "FAIL" or not any("iris.enc_avg_us" in r for r in d_lat["regressions"]):
        errors.append("compare_iris_latency_missed")

    return tested, errors


def analyze_trend(entries: Sequence[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    """Read-only multi-wave evolution trend & regression gate (`nx789j.btaudio_iris.trend.v1`)."""
    points: list[dict[str, Any]] = []
    regressions: list[dict[str, str]] = []
    improvements: list[dict[str, str]] = []

    def add_reg(code: str, detail: str) -> None:
        regressions.append({"code": code, "detail": detail})

    def add_imp(code: str, detail: str) -> None:
        improvements.append({"code": code, "detail": detail})

    for idx, (label, obj) in enumerate(entries):
        if not isinstance(obj, dict):
            add_reg("TREND_INVALID_INPUT", f"wave={label!r} payload is not a JSON object")
            continue
        wlabel = str(label or f"wave-{idx + 1}")
        ver = str(obj.get("verdict") or "FAIL").upper()
        ok = ver in ("PASS", "WARN")
        ro = obj.get("readonly") is True
        zpii = obj.get("zero_pii_ok") is not False
        lun5 = bool(obj.get("lun5_touched", False))
        srails = int(obj.get("shared_rails_touched") or 0)
        dma_lk = int(obj.get("iris_dma_leak") or 0)
        cp = int(obj.get("checks_passed") or 0)
        cf = int(obj.get("checks_failed") or 0)

        tel = obj.get("telemetry") if isinstance(obj.get("telemetry"), dict) else {}
        bt = tel.get("bt") if isinstance(tel.get("bt"), dict) else {}
        adv = tel.get("audio_adv") if isinstance(tel.get("audio_adv"), dict) else {}
        dsp = tel.get("audio_dsp") if isinstance(tel.get("audio_dsp"), dict) else {}
        iris = tel.get("iris") if isinstance(tel.get("iris"), dict) else {}

        erle_x10 = adv.get("aec_erle_x10")
        erle_db = round(int(erle_x10) / 10.0, 1) if isinstance(erle_x10, int) and erle_x10 > 0 else None
        enc_us = int(iris["enc_avg_us"]) if isinstance(iris.get("enc_avg_us"), int) and int(iris["enc_avg_us"]) > 0 else None
        dec_us = int(iris["dec_avg_us"]) if isinstance(iris.get("dec_avg_us"), int) and int(iris["dec_avg_us"]) > 0 else None
        bt_hwe = int(bt.get("s3_hwe") or 0)
        if bt_hwe == 0 and isinstance(obj.get("summary"), dict):
            bt_hwe = int(obj["summary"].get("bt_hwe_events") or 0)

        points.append({
            "wave": wlabel,
            "schema": str(obj.get("schema") or ""),
            "verdict": ver,
            "ok": ok,
            "readonly": ro,
            "zero_pii_ok": zpii,
            "lun5_touched": lun5,
            "shared_rails_touched": srails,
            "iris_dma_leak": dma_lk,
            "bt_state": str(bt.get("state") or "n/a"),
            "bt_rx_tot": int(bt["rx_tot"]) if isinstance(bt.get("rx_tot"), int) else None,
            "bt_hwe": bt_hwe,
            "audio_route": str(tel.get("audio_route_name") or "n/a"),
            "aec_erle_db": erle_db,
            "dsp_frames": int(dsp["frames"]) if isinstance(dsp.get("frames"), int) else None,
            "dsp_clip": int(dsp.get("clip") or 0) if dsp else 0,
            "iris_enc_avg_us": enc_us,
            "iris_dec_avg_us": dec_us,
            "iris_dma_live": int(iris["dma_live"]) if isinstance(iris.get("dma_live"), int) else None,
            "checks_passed": cp,
            "checks_failed": cf,
        })

    if not points:
        add_reg("TREND_EMPTY_INPUT", "no verdict JSON inputs provided for trend computation")
    else:
        for p in points:
            if not p["readonly"]:
                add_reg("TREND_READONLY_BREACH", f"wave={p['wave']} lost readonly=true")
            if not p["zero_pii_ok"]:
                add_reg("TREND_PII_BREACH", f"wave={p['wave']} reported zero_pii_ok=false")
            if p["lun5_touched"]:
                add_reg("TREND_LUN5_BREACH", f"wave={p['wave']} reported lun5_touched=true")
            if p["shared_rails_touched"] > 0:
                add_reg("TREND_SHARED_RAIL_BREACH", f"wave={p['wave']} shared_rails_touched={p['shared_rails_touched']} > 0")
            if p["iris_dma_leak"] > 0:
                add_reg("TREND_IRIS_DMA_LEAK", f"wave={p['wave']} iris_dma_leak={p['iris_dma_leak']} > 0")
            if p["bt_hwe"] > 0:
                add_reg("TREND_BT_HWE_SPIKE", f"wave={p['wave']} bt_hwe={p['bt_hwe']} > 0")

        last = points[-1]
        if not last["ok"]:
            add_reg("TREND_LATEST_VERDICT_FAIL", f"latest wave={last['wave']} verdict={last['verdict']}")

        erles = [p["aec_erle_db"] for p in points if p["aec_erle_db"] is not None]
        if len(erles) >= 2:
            peak_erle = max(erles[:-1])
            cur_erle = erles[-1]
            if cur_erle < peak_erle - 3.0:
                add_reg("TREND_AEC_ERLE_DROP", f"AEC ERLE dropped from peak {peak_erle:.1f} dB to {cur_erle:.1f} dB (>3.0 dB)")
            elif cur_erle >= erles[0] + 2.0:
                add_imp("TREND_AEC_ERLE_IMPROVED", f"AEC ERLE improved {erles[0]:.1f} -> {cur_erle:.1f} dB (+{cur_erle - erles[0]:.1f} dB)")

        for metric_key, label_txt in (("iris_enc_avg_us", "Iris encode"), ("iris_dec_avg_us", "Iris decode")):
            lats = [p[metric_key] for p in points if isinstance(p[metric_key], int)]
            if len(lats) >= 2:
                b_us, c_us = lats[0], lats[-1]
                if c_us > int(b_us * 1.30) and (c_us - b_us) > 500:
                    add_reg("TREND_IRIS_LATENCY_REGRESSION", f"{label_txt} avg latency regressed {b_us} -> {c_us} us")
                elif c_us <= int(b_us * 0.90) and (b_us - c_us) >= 200:
                    add_imp("TREND_IRIS_LATENCY_IMPROVED", f"{label_txt} avg latency improved {b_us} -> {c_us} us (-{b_us - c_us} us)")

        if len(points) >= 2 and points[-1]["checks_passed"] > points[0]["checks_passed"]:
            add_imp(
                "TREND_CHECKS_GREW",
                f"checks_passed grew {points[0]['checks_passed']} -> {points[-1]['checks_passed']} (+{points[-1]['checks_passed'] - points[0]['checks_passed']})",
            )

    erles_all = [p["aec_erle_db"] for p in points if p["aec_erle_db"] is not None]
    enc_all = [p["iris_enc_avg_us"] for p in points if isinstance(p["iris_enc_avg_us"], int)]
    dec_all = [p["iris_dec_avg_us"] for p in points if isinstance(p["iris_dec_avg_us"], int)]
    rx_all = [p["bt_rx_tot"] for p in points if isinstance(p["bt_rx_tot"], int)]
    all_safe = bool(points) and all(
        p["readonly"] and p["zero_pii_ok"] and not p["lun5_touched"]
        and p["shared_rails_touched"] == 0 and p["iris_dma_leak"] == 0 and p["bt_hwe"] == 0
        for p in points
    )
    regressed = len(regressions) > 0
    err_lines = [f"{r['code']}: {r['detail']}" for r in regressions]
    summary = {
        "all_waves_pass": bool(points) and all(p["ok"] for p in points),
        "all_safety_intact": all_safe,
        "latest_bt_rx_tot": rx_all[-1] if rx_all else None,
        "min_aec_erle_db": min(erles_all) if erles_all else None,
        "max_aec_erle_db": max(erles_all) if erles_all else None,
        "min_iris_enc_avg_us": min(enc_all) if enc_all else None,
        "max_iris_enc_avg_us": max(enc_all) if enc_all else None,
        "min_iris_dec_avg_us": min(dec_all) if dec_all else None,
        "checks_passed_delta": (points[-1]["checks_passed"] - points[0]["checks_passed"]) if len(points) >= 2 else 0 if len(points) == 1 else None,
    }
    return {
        "schema": TREND_SCHEMA,
        "verdict": "FAIL" if regressed else "PASS",
        "ok": not regressed,
        "overall_pass": not regressed,
        "regressed": regressed,
        "readonly": True,
        "zero_pii_ok": bool(points) and all(p["zero_pii_ok"] for p in points),
        "lun5_touched": any(p["lun5_touched"] for p in points),
        "shared_rails_touched": max((p["shared_rails_touched"] for p in points), default=0),
        "iris_dma_leak": max((p["iris_dma_leak"] for p in points), default=0),
        "mode": "trend",
        "wave_count": len(points),
        "waves": [p["wave"] for p in points],
        "summary": summary,
        "points": points,
        "improvements": improvements,
        "regressions": regressions,
        "blocking_reasons": list(err_lines),
        "checks_passed": 0 if regressed else max(1, len(points) + len(improvements)),
        "checks_failed": len(regressions),
        "errors": list(err_lines),
        "failures": list(err_lines),
        "warnings": [],
    }


def run_offline_fixture(name: str) -> dict[str, Any]:
    """Run deterministic offline single-shot, multi-sample, or serial CI fixture(s)."""
    singles = build_single_fixtures()
    series_map = build_series_fixtures()
    serial_map = build_serial_fixtures()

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

        cmp_tested, cmp_errors = _run_compare_selftest()
        total_pass += cmp_tested - len(cmp_errors)
        total_fail += len(cmp_errors)
        failures.extend(cmp_errors)

        mock_ok, mock_detail = _run_mock_com7_selftest(is_series=False)
        if mock_ok:
            total_pass += 1
        else:
            total_fail += 1
            failures.append(f"mock_com7_single_failed: {mock_detail}")

        bnd_tested, bnd_errors = _run_bundle_selftest()
        total_pass += bnd_tested - len(bnd_errors)
        total_fail += len(bnd_errors)
        failures.extend(bnd_errors)

        return {
            "schema": SINGLE_SCHEMA,
            "verdict": "PASS" if not failures else "FAIL",
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "iris_dma_leak": 0,
            "mode": "offline-fixture:all",
            "profile": "all",
            "checks_passed": total_pass,
            "checks_failed": total_fail,
            "failures": failures,
            "warnings": [],
            "profiles": profiles_out,
            "negative_guards": neg_guards,
            "readonly_guard_checks": ro_tested,
            "compare_selftest_checks": cmp_tested,
            "bundle_selftest_checks": bnd_tested,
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
            "iris_dma_leak": 0,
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

    if name == "serial-all":
        scenarios_out = {}
        failures = []
        total_pass = 0
        total_fail = 0
        merged_timeline: list[dict[str, Any]] = []
        for sname, (sprof, slog) in serial_map.items():
            res = verify_serial_log(slog, serial_profile=sprof, source=f"offline-serial:{sname}")
            scenarios_out[sname] = {
                "verdict": res["verdict"],
                "checks_passed": res["checks_passed"],
                "checks_failed": res["checks_failed"],
                "summary": res["summary"],
                "timeline_events": len(res["timeline"]),
            }
            if not merged_timeline:
                merged_timeline = res["timeline"]
            total_pass += res["checks_passed"]
            total_fail += res["checks_failed"]
            if res["verdict"] != "PASS":
                failures.append(f"serial_{sname}_failed: {res['failures']}")

        neg_guards = {}
        for nname, (sprof, slog, exp_fail) in build_negative_serial_fixtures().items():
            res = verify_serial_log(slog, serial_profile=sprof, source=f"offline-serial-neg:{nname}")
            caught = res["verdict"] == "FAIL" and any(exp_fail in f for f in res["failures"])
            neg_guards[nname] = "CAUGHT" if caught else "MISSED"
            if caught:
                total_pass += 1
            else:
                total_fail += 1
                failures.append(f"negative_serial_missed:{nname} (expected {exp_fail}, got {res['failures']})")

        return {
            "schema": SERIAL_SCHEMA,
            "verdict": "PASS" if not failures else "FAIL",
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "iris_dma_leak": 0,
            "mode": "offline-fixture:serial-all",
            "serial_profile": "serial-all",
            "checks_passed": total_pass,
            "checks_failed": total_fail,
            "failures": failures,
            "warnings": [],
            "scenarios": scenarios_out,
            "negative_guards": neg_guards,
            "timeline": merged_timeline,
        }

    if name == "diff-all":
        w6_prof, w6_bundle = singles["v58w6-live-baseline"]
        w6_res = verify_snapshot(w6_bundle, profile=w6_prof, source="v58-wave6-live")
        w7_bundle = dict(w6_bundle)
        w7_bundle["hw.nx789j_bt_stats"] = _make_bt_stats(rx_tot=15200, rx_lost=0, shared_rails=0)
        w7_bundle["hw.nx789j_audio_dsp_stats"] = _make_audio_dsp(preset=1, frames=140000000, clip=0, vdl_clip=0)
        w7_res = verify_snapshot(w7_bundle, profile=w6_prof, source="v58-wave7-live")

        earp_res = verify_snapshot(singles["earpiece-call"][1], profile="earpiece-call", source="wave8")
        earp_base = json.loads(json.dumps(earp_res))
        earp_base["telemetry"]["audio_adv"]["aec_erle_x10"] = 520

        iris_res = verify_snapshot(singles["iris-video"][1], profile="iris-video", source="wave8")
        iris_fast = json.loads(json.dumps(iris_res))
        iris_fast["telemetry"]["iris"]["enc_avg_us"] = 2900

        ser_res = verify_series(series_map["series-iris-session-lifecycle"][1], series_profile="iris-session-lifecycle", source="wave8-series")
        com6_res = verify_serial_log(serial_map["serial-clean-boot"][1], serial_profile="clean-boot", source="wave8-serial")

        pos_pairs: list[tuple[str, dict[str, Any], dict[str, Any], bool]] = [
            ("diff_v58w6_live_identical", w6_res, w6_res, False),
            ("diff_v58w6_to_w7_steady", w6_res, w7_res, False),
            ("diff_aec_erle_improved", earp_base, earp_res, True),
            ("diff_iris_latency_improved", iris_res, iris_fast, True),
            ("diff_series_soak_steady", ser_res, ser_res, False),
            ("diff_serial_boot_steady", com6_res, com6_res, False),
        ]

        scenarios_out = {}
        failures = []
        all_improvements: list[str] = []
        summary_deltas: list[dict[str, Any]] = []
        total_pass = 0
        total_fail = 0

        for dname, b_obj, c_obj, expect_imp in pos_pairs:
            dres = compare_verdicts(b_obj, c_obj, base_label=f"{dname}:base", cur_label=f"{dname}:cur")
            ok_case = dres["verdict"] == "PASS" and not dres["regressions"] and (not expect_imp or bool(dres["improvements"]))
            scenarios_out[dname] = {
                "verdict": "PASS" if ok_case else "FAIL",
                "compared_schema": dres["compared_schema"],
                "checks_passed": dres["checks_passed"],
                "checks_failed": dres["checks_failed"],
                "improvements": len(dres["improvements"]),
                "regressions": len(dres["regressions"]),
            }
            all_improvements.extend(dres["improvements"])
            if not summary_deltas:
                summary_deltas = list(dres["deltas"])
            elif expect_imp:
                summary_deltas.extend(d for d in dres["deltas"] if d["status"] == "IMPROVED")
            total_pass += dres["checks_passed"]
            total_fail += dres["checks_failed"]
            if not ok_case:
                total_fail += 1
                failures.append(f"{dname}_failed: reg={dres['regressions']} imp={dres['improvements']}")

        neg_specs: list[tuple[str, dict[str, Any], Callable[[dict[str, Any]], None]]] = [
            ("neg_diff_erle_drop", earp_res, lambda d: d["telemetry"]["audio_adv"].__setitem__("aec_erle_x10", 450)),
            ("neg_diff_shared_rail_breach", w6_res, lambda d: d.__setitem__("shared_rails_touched", 1)),
            ("neg_diff_iris_dma_leak", w6_res, lambda d: d.__setitem__("iris_dma_leak", 2)),
            ("neg_diff_iris_enc_slowdown", iris_res, lambda d: d["telemetry"]["iris"].__setitem__("enc_avg_us", 6500)),
            ("neg_diff_pii_leak", com6_res, lambda d: d.__setitem__("zero_pii_ok", False)),
            ("neg_diff_verdict_downgrade", ser_res, lambda d: d.__setitem__("verdict", "FAIL")),
        ]
        neg_guards = {}
        for nname, b_obj, mutate in neg_specs:
            bad = json.loads(json.dumps(b_obj))
            mutate(bad)
            dres = compare_verdicts(b_obj, bad, base_label="base", cur_label=nname)
            caught = dres["verdict"] == "FAIL" and len(dres["regressions"]) >= 1
            neg_guards[nname] = "CAUGHT" if caught else "MISSED"
            if caught:
                total_pass += 1
            else:
                total_fail += 1
                failures.append(f"negative_diff_missed:{nname}")

        return {
            "schema": DIFF_SCHEMA,
            "verdict": "PASS" if not failures else "FAIL",
            "overall_pass": len(failures) == 0,
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "iris_dma_leak": 0,
            "mode": "offline-fixture:diff-all",
            "checks_passed": total_pass,
            "checks_failed": total_fail,
            "failures": failures,
            "blocking_reasons": list(failures),
            "warnings": [],
            "regressions": list(failures),
            "improvements": all_improvements,
            "scenarios": scenarios_out,
            "negative_guards": neg_guards,
            "deltas": summary_deltas,
        }

    if name == "bundle-all":
        def _resign_dir(bdir: Path) -> None:
            man_p = bdir / "bundle_manifest.json"
            man = json.loads(man_p.read_text(encoding="utf-8"))
            new_arts: list[dict[str, Any]] = []
            for a in man.get("artifacts", []):
                rel = str(a["path"])
                fp = bdir / rel
                data = fp.read_bytes()
                new_arts.append({"path": rel, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            man["artifacts"] = new_arts
            _write_pure_lf(man_p, json.dumps(man, indent=2, sort_keys=False) + "\n")
            s_lines = [f"{a['sha256']}  {a['path']}" for a in new_arts]
            m_b = man_p.read_bytes()
            s_lines.append(f"{hashlib.sha256(m_b).hexdigest()}  bundle_manifest.json")
            _write_pure_lf(bdir / "SHA256SUMS.txt", "\n".join(s_lines) + "\n")

        scenarios_out = {}
        failures = []
        total_pass = 0
        total_fail = 0
        neg_guards: dict[str, str] = {}
        with tempfile.TemporaryDirectory(prefix="nx789j_btaudio_ball_") as td:
            tdp = Path(td)
            clean_inputs = (
                ("bundle_single_v58w6", verify_snapshot(singles["v58w6-live-baseline"][1], profile="boot-idle", source="bundle-all:single")),
                ("bundle_series_soak", run_offline_fixture("series-all")),
                ("bundle_serial_com6", run_offline_fixture("serial-all")),
                ("bundle_diff_matrix", run_offline_fixture("diff-all")),
                ("bundle_trend_matrix", run_offline_fixture("trend-all")),
            )
            base_bdir: Path | None = None
            for bname, payload in clean_inputs:
                bdir = tdp / bname
                export_signed_bundle(payload, bdir)
                vres = verify_signed_bundle(bdir, require_pass=True)
                scenarios_out[bname] = {
                    "verdict": vres["verdict"],
                    "checks_passed": vres["checks_passed"],
                    "checks_failed": vres["checks_failed"],
                }
                total_pass += vres["checks_passed"]
                total_fail += vres["checks_failed"]
                if vres["verdict"] != "PASS" or vres["checks_passed"] != 7:
                    failures.append(f"{bname}_verify_failed:{vres['failures']}")
                if base_bdir is None:
                    base_bdir = bdir

            assert base_bdir is not None
            # 6 independent tamper guards (including forged re-signing after injection)
            # 1. 1-byte mutation in report.html
            html_p = base_bdir / "report.html"
            orig_html = html_p.read_bytes()
            html_p.write_bytes(orig_html + b"X")
            v1 = verify_signed_bundle(base_bdir, require_pass=True)
            html_p.write_bytes(orig_html)
            ok1 = v1["verdict"] == "FAIL" and any("sha256sums_and_manifest_verified" in f for f in v1["failures"])
            neg_guards["tamper_1byte_html"] = "CAUGHT" if ok1 else "MISSED"

            # 2. Untracked rogue file
            rogue_p = base_bdir / "rogue.txt"
            rogue_p.write_text("rogue\n", encoding="utf-8")
            v2 = verify_signed_bundle(base_bdir, require_pass=True)
            rogue_p.unlink()
            ok2 = v2["verdict"] == "FAIL" and any("no_untracked_files_in_bundle" in f for f in v2["failures"])
            neg_guards["tamper_untracked_file"] = "CAUGHT" if ok2 else "MISSED"

            # 3. Forged re-signed CRLF injection
            cr_dir = tdp / "tamper_crlf"
            export_signed_bundle(clean_inputs[0][1], cr_dir)
            md_cr = cr_dir / "report.md"
            md_cr.write_bytes(md_cr.read_bytes().replace(b"\n", b"\r\n"))
            _resign_dir(cr_dir)
            v3 = verify_signed_bundle(cr_dir, require_pass=True)
            ok3 = v3["verdict"] == "FAIL" and any("pure_lf_all_text_artifacts" in f for f in v3["failures"])
            neg_guards["tamper_resigned_crlf"] = "CAUGHT" if ok3 else "MISSED"

            # 4. Forged re-signed <script> + external URL injection
            xss_dir = tdp / "tamper_xss"
            export_signed_bundle(clean_inputs[0][1], xss_dir)
            h_xss = xss_dir / "report.html"
            h_xss.write_bytes(h_xss.read_bytes() + b"<script>https://evil.invalid/x.js</script>\n")
            _resign_dir(xss_dir)
            v4 = verify_signed_bundle(xss_dir, require_pass=True)
            ok4 = v4["verdict"] == "FAIL" and any("zero_cdn_and_script_html" in f for f in v4["failures"])
            neg_guards["tamper_resigned_html_script_cdn"] = "CAUGHT" if ok4 else "MISSED"

            # 5. Forged re-signed PII leak injection (synthetic IMSI)
            pii_dir = tdp / "tamper_pii"
            export_signed_bundle(clean_inputs[0][1], pii_dir)
            m_pii = pii_dir / "report.md"
            m_pii.write_bytes(m_pii.read_bytes() + b"imsi=460010000000001\n")
            _resign_dir(pii_dir)
            v5 = verify_signed_bundle(pii_dir, require_pass=True)
            ok5 = v5["verdict"] == "FAIL" and any("zero_pii_and_safety_invariants" in f for f in v5["failures"])
            neg_guards["tamper_resigned_pii_imsi"] = "CAUGHT" if ok5 else "MISSED"

            # 6. FAIL verdict bundle gated by --require-pass
            fail_dir = tdp / "tamper_fail_verdict"
            bad_snap = dict(singles["v58w6-live-baseline"][1])
            bad_snap["hw.nx789j_bt_stats"] = _make_bt_stats(hwe=2)
            export_signed_bundle(verify_snapshot(bad_snap, profile="boot-idle", source="bundle-all:fail"), fail_dir)
            v6 = verify_signed_bundle(fail_dir, require_pass=True)
            ok6 = v6["verdict"] == "FAIL" and any("verdict_json_contract_valid" in f for f in v6["failures"])
            neg_guards["tamper_fail_bundle_require_pass"] = "CAUGHT" if ok6 else "MISSED"

            for gk, gv in neg_guards.items():
                if gv == "CAUGHT":
                    total_pass += 1
                else:
                    total_fail += 1
                    failures.append(f"bundle_guard_missed:{gk}")

        return {
            "schema": BUNDLE_VERIFY_SCHEMA,
            "verdict": "PASS" if not failures else "FAIL",
            "overall_pass": len(failures) == 0,
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "iris_dma_leak": 0,
            "mode": "offline-fixture:bundle-all",
            "checks_passed": total_pass,
            "checks_failed": total_fail,
            "failures": failures,
            "warnings": [],
            "scenarios": scenarios_out,
            "negative_guards": neg_guards,
        }

    if name == "trend-all":
        w6_res = verify_snapshot(singles["v58w6-live-baseline"][1], profile="boot-idle", source="v58-wave6")
        w7_res = verify_snapshot(singles["v58w7-live-baseline"][1], profile="boot-idle", source="v58-wave7")
        w8_res = verify_snapshot(singles["v58w8-live-baseline"][1], profile="boot-idle", source="v58-wave8")

        earp_w6 = verify_snapshot(singles["earpiece-call"][1], profile="earpiece-call", source="v58-wave6")
        earp_w6["telemetry"]["audio_adv"]["aec_erle_x10"] = 520
        earp_w7 = verify_snapshot(singles["earpiece-call"][1], profile="earpiece-call", source="v58-wave7")
        earp_w8 = verify_snapshot(singles["earpiece-call"][1], profile="earpiece-call", source="v58-wave8")
        earp_w8["telemetry"]["audio_adv"]["aec_erle_x10"] = 640

        iris_w6 = verify_snapshot(singles["iris-video"][1], profile="iris-video", source="v58-wave6")
        iris_w6["telemetry"]["iris"]["enc_avg_us"] = 4400
        iris_w7 = verify_snapshot(singles["iris-video"][1], profile="iris-video", source="v58-wave7")
        iris_w7["telemetry"]["iris"]["enc_avg_us"] = 3800
        iris_w8 = verify_snapshot(singles["iris-video"][1], profile="iris-video", source="v58-wave8")
        iris_w8["telemetry"]["iris"]["enc_avg_us"] = 2900

        cov_w6 = json.loads(json.dumps(w6_res))
        cov_w6["checks_passed"] = 18
        cov_w7 = json.loads(json.dumps(w7_res))
        cov_w7["checks_passed"] = 21
        cov_w8 = json.loads(json.dumps(w8_res))
        cov_w8["checks_passed"] = 24

        pos_trajs: list[tuple[str, list[tuple[str, dict[str, Any]]], str | None]] = [
            ("trend_live_v58w6_to_v58w8", [("v58-wave6", w6_res), ("v58-wave7", w7_res), ("v58-wave8", w8_res)], None),
            ("trend_aec_erle_evolution", [("v58-wave6", earp_w6), ("v58-wave7", earp_w7), ("v58-wave8", earp_w8)], "TREND_AEC_ERLE_IMPROVED"),
            ("trend_iris_enc_latency_evolution", [("v58-wave6", iris_w6), ("v58-wave7", iris_w7), ("v58-wave8", iris_w8)], "TREND_IRIS_LATENCY_IMPROVED"),
            ("trend_checks_coverage_evolution", [("v58-wave6", cov_w6), ("v58-wave7", cov_w7), ("v58-wave8", cov_w8)], "TREND_CHECKS_GREW"),
        ]

        scenarios_out = {}
        failures = []
        all_imps: list[dict[str, str]] = []
        total_pass = 0
        total_fail = 0
        primary_trend: dict[str, Any] | None = None

        for tname, entries, req_imp in pos_trajs:
            tres = analyze_trend(entries)
            if primary_trend is None:
                primary_trend = tres
            imp_codes = {i["code"] for i in tres["improvements"]}
            ok_case = tres["verdict"] == "PASS" and not tres["regressions"] and (req_imp is None or req_imp in imp_codes)
            scenarios_out[tname] = {
                "verdict": "PASS" if ok_case else "FAIL",
                "wave_count": tres["wave_count"],
                "checks_passed": tres["checks_passed"],
                "checks_failed": tres["checks_failed"],
                "improvements": len(tres["improvements"]),
                "regressions": len(tres["regressions"]),
            }
            all_imps.extend(tres["improvements"])
            total_pass += tres["checks_passed"]
            total_fail += tres["checks_failed"]
            if not ok_case:
                total_fail += 1
                failures.append(f"{tname}_failed: reg={tres['regressions']} imp={tres['improvements']}")

        neg_trajs: list[tuple[str, list[tuple[str, dict[str, Any]]], str]] = []
        # 1. Mid-wave shared rail breach
        sr_w7 = json.loads(json.dumps(w7_res))
        sr_w7["shared_rails_touched"] = 1
        neg_trajs.append(("neg_trend_shared_rail_mid", [("v58-wave6", w6_res), ("v58-wave7", sr_w7), ("v58-wave8", w8_res)], "TREND_SHARED_RAIL_BREACH"))
        # 2. Latest-wave Iris DMA leak
        lk_w8 = json.loads(json.dumps(w8_res))
        lk_w8["iris_dma_leak"] = 2
        neg_trajs.append(("neg_trend_iris_dma_leak_latest", [("v58-wave6", w6_res), ("v58-wave7", w7_res), ("v58-wave8", lk_w8)], "TREND_IRIS_DMA_LEAK"))
        # 3. AEC ERLE drop > 3 dB from peak
        erle_bad = json.loads(json.dumps(earp_w8))
        erle_bad["telemetry"]["audio_adv"]["aec_erle_x10"] = 440
        neg_trajs.append(("neg_trend_aec_erle_drop", [("v58-wave6", earp_w6), ("v58-wave7", earp_w7), ("v58-wave8", erle_bad)], "TREND_AEC_ERLE_DROP"))
        # 4. Iris encode latency spike > 30%
        lat_bad = json.loads(json.dumps(iris_w8))
        lat_bad["telemetry"]["iris"]["enc_avg_us"] = 6500
        neg_trajs.append(("neg_trend_iris_latency_spike", [("v58-wave6", iris_w6), ("v58-wave7", iris_w7), ("v58-wave8", lat_bad)], "TREND_IRIS_LATENCY_REGRESSION"))
        # 5. Mid-wave BT hardware error spike
        hwe_w7 = json.loads(json.dumps(w7_res))
        hwe_w7["telemetry"]["bt"]["s3_hwe"] = 1
        neg_trajs.append(("neg_trend_bt_hwe_spike", [("v58-wave6", w6_res), ("v58-wave7", hwe_w7), ("v58-wave8", w8_res)], "TREND_BT_HWE_SPIKE"))
        # 6. Latest-wave PII breach + FAIL verdict
        pii_w8 = json.loads(json.dumps(w8_res))
        pii_w8["zero_pii_ok"] = False
        pii_w8["verdict"] = "FAIL"
        neg_trajs.append(("neg_trend_pii_and_verdict_fail", [("v58-wave6", w6_res), ("v58-wave7", w7_res), ("v58-wave8", pii_w8)], "TREND_PII_BREACH"))

        neg_guards = {}
        for nname, entries, exp_code in neg_trajs:
            tres = analyze_trend(entries)
            codes = {r["code"] for r in tres["regressions"]}
            caught = tres["verdict"] == "FAIL" and exp_code in codes
            neg_guards[nname] = "CAUGHT" if caught else "MISSED"
            if caught:
                total_pass += 1
            else:
                total_fail += 1
                failures.append(f"negative_trend_missed:{nname} (expected {exp_code}, got {sorted(codes)})")

        assert primary_trend is not None
        return {
            "schema": TREND_SCHEMA,
            "verdict": "PASS" if not failures else "FAIL",
            "ok": len(failures) == 0,
            "overall_pass": len(failures) == 0,
            "regressed": len(failures) > 0,
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "iris_dma_leak": 0,
            "mode": "offline-fixture:trend-all",
            "wave_count": primary_trend["wave_count"],
            "waves": primary_trend["waves"],
            "summary": primary_trend["summary"],
            "points": primary_trend["points"],
            "improvements": all_imps,
            "regressions": [{"code": "TREND_SUITE_FAIL", "detail": f} for f in failures],
            "blocking_reasons": list(failures),
            "scenarios": scenarios_out,
            "negative_guards": neg_guards,
            "checks_passed": total_pass,
            "checks_failed": total_fail,
            "errors": list(failures),
            "failures": list(failures),
            "warnings": [],
        }

    if name in singles:
        prof, bundle = singles[name]
        return verify_snapshot(bundle, profile=prof, source=f"offline-fixture:{name}")
    if name in series_map:
        sprof, slist = series_map[name]
        return verify_series(slist, series_profile=sprof, source=f"offline-fixture:{name}")
    if name in serial_map:
        sprof, slog = serial_map[name]
        return verify_serial_log(slog, serial_profile=sprof, source=f"offline-fixture:{name}")
    raise ValueError(f"unknown offline fixture: {name!r}")


# ---- Offline Zero-CDN HTML5 + Inline SVG & Markdown Report Generators ----

def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _render_inline_svg(result: dict[str, Any]) -> str:
    """Render compact inline SVG chart (zero external assets, strictly escaped)."""
    # 0. Cross-wave diff summary SVG
    if result.get("schema") == DIFF_SCHEMA and isinstance(result.get("deltas"), list) and result["deltas"]:
        ds = result["deltas"]
        n_ok = sum(1 for d in ds if d.get("status") == "OK")
        n_imp = sum(1 for d in ds if d.get("status") == "IMPROVED")
        n_reg = sum(1 for d in ds if d.get("status") == "REGRESSION")
        tot = max(1, n_ok + n_imp + n_reg)
        w_ok = int(round(520.0 * n_ok / tot))
        w_imp = int(round(520.0 * n_imp / tot))
        w_reg = max(0, 520 - w_ok - w_imp) if n_reg > 0 else 0
        return (
            '<svg viewBox="0 0 600 84" width="600" height="84" '
            'role="img" aria-label="Cross-Wave Regression Diff Summary">\n'
            '  <rect x="0" y="0" width="600" height="84" rx="8" fill="#0f172a"/>\n'
            '  <text x="16" y="24" fill="#e2e8f0" font-size="12" font-family="monospace">'
            f'Cross-Wave Diff: OK={n_ok} IMPROVED={n_imp} REGRESSION={n_reg} ({_esc(result.get("verdict", "FAIL"))})</text>\n'
            '  <rect x="16" y="38" width="520" height="18" rx="4" fill="#1e293b"/>\n'
            f'  <rect x="16" y="38" width="{w_ok}" height="18" fill="#22c55e"/>\n'
            f'  <rect x="{16 + w_ok}" y="38" width="{w_imp}" height="18" fill="#38bdf8"/>\n'
            f'  <rect x="{16 + w_ok + w_imp}" y="38" width="{w_reg}" height="18" fill="#ef4444"/>\n'
            '  <text x="16" y="72" fill="#94a3b8" font-size="10" font-family="monospace">'
            f'mode={_esc(result.get("mode", "compare"))}</text>\n'
            '</svg>'
        )

    # 1. Serial boot timeline SVG
    if result.get("schema") == SERIAL_SCHEMA and isinstance(result.get("timeline"), list) and result["timeline"]:
        evts = result["timeline"][:16]
        w, h = 680, 120
        track_y = {"bt": 42, "audio": 68, "iris": 94}
        track_col = {"bt": "#38bdf8", "audio": "#34d399", "iris": "#f59e0b"}
        dots: list[str] = []
        n = len(evts)
        for i, ev in enumerate(evts):
            x = 76 + (570 * i / max(1, n - 1)) if n > 1 else 360
            tr = str(ev.get("track") or "bt")
            y = track_y.get(tr, 42)
            col = "#ef4444" if ev.get("severity") == "FAIL" else track_col.get(tr, "#38bdf8")
            dots.append(f'  <circle cx="{x:.1f}" cy="{y}" r="5.5" fill="{col}"><title>L{_esc(ev.get("line"))}: {_esc(ev.get("summary"))}</title></circle>')
        return (
            f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="COM6 Boot Timeline">\n'
            f'  <rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#0f172a"/>\n'
            '  <text x="16" y="20" fill="#e2e8f0" font-size="11" font-family="monospace">COM6 Serial Boot Timeline (BT / Audio / Iris)</text>\n'
            '  <line x1="70" y1="42" x2="656" y2="42" stroke="#1e293b" stroke-width="2"/>\n'
            '  <line x1="70" y1="68" x2="656" y2="68" stroke="#1e293b" stroke-width="2"/>\n'
            '  <line x1="70" y1="94" x2="656" y2="94" stroke="#1e293b" stroke-width="2"/>\n'
            '  <text x="16" y="46" fill="#38bdf8" font-size="10" font-family="monospace">BT</text>\n'
            '  <text x="16" y="72" fill="#34d399" font-size="10" font-family="monospace">AUDIO</text>\n'
            '  <text x="16" y="98" fill="#f59e0b" font-size="10" font-family="monospace">IRIS</text>\n'
            + "\n".join(dots) + "\n"
            '</svg>'
        )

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

    if result.get("schema") == TREND_SCHEMA and isinstance(result.get("points"), list) and result["points"]:
        pts_list = result["points"]
        n = len(pts_list)
        w, h = 640, 148
        pad_l, pad_r, pad_t, pad_b = 42, 20, 26, 26
        pw, ph = w - pad_l - pad_r, h - pad_t - pad_b
        rxs = [int(p.get("bt_rx_tot") or 0) for p in pts_list]
        cps = [int(p.get("checks_passed") or 0) for p in pts_list]
        max_rx = max(1, max(rxs))
        max_cp = max(1, max(cps))

        def _tpts(vals: list[int], mx: int) -> str:
            out: list[str] = []
            for idx, v in enumerate(vals):
                x = pad_l + (pw * idx / max(1, n - 1)) if n > 1 else pad_l + pw / 2.0
                y = pad_t + ph - (ph * max(0, v) / mx)
                out.append(f"{x:.1f},{y:.1f}")
            return " ".join(out)

        rx_pts = _tpts(rxs, max_rx)
        cp_pts = _tpts(cps, max_cp)
        return (
            f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
            'role="img" aria-label="BT Audio Iris Multi-Wave Trend">\n'
            f'  <rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#0f172a"/>\n'
            f'  <line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + ph}" stroke="#334155" stroke-width="1"/>\n'
            f'  <line x1="{pad_l}" y1="{pad_t + ph}" x2="{w - pad_r}" y2="{pad_t + ph}" stroke="#334155" stroke-width="1"/>\n'
            f'  <polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{rx_pts}"/>\n'
            f'  <polyline fill="none" stroke="#22c55e" stroke-width="2" stroke-dasharray="5,4" points="{cp_pts}"/>\n'
            f'  <text x="{pad_l}" y="16" fill="#e2e8f0" font-size="11" font-family="monospace">'
            'Multi-Wave Trend: BT RX (cyan) / Checks Passed (green)</text>\n'
            f'  <text x="{pad_l}" y="{h - 8}" fill="#94a3b8" font-size="10" font-family="monospace">'
            f'waves={n} latest_rx={rxs[-1]} latest_checks={cps[-1]}</text>\n'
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
    if isinstance(result.get("points"), list) and result.get("schema") == TREND_SCHEMA:
        for p in result["points"]:
            rows_html.append(
                f"<tr><td><code>{_esc(p.get('wave'))}</code></td><td>{_esc(p.get('verdict'))}</td>"
                f"<td>{_esc(p.get('checks_passed'))}/{_esc(p.get('checks_failed'))}</td>"
                f"<td>bt_rx={_esc(p.get('bt_rx_tot'))}, erle={_esc(p.get('aec_erle_db'))}dB, "
                f"iris_enc={_esc(p.get('iris_enc_avg_us'))}us, rails={_esc(p.get('shared_rails_touched'))}</td></tr>"
            )
    elif isinstance(result.get("deltas"), list):
        for d in result["deltas"]:
            rows_html.append(
                f"<tr><td><code>{_esc(d.get('metric'))}</code></td><td>{_esc(d.get('status'))}</td>"
                f"<td>{_esc(d.get('base'))} -&gt; {_esc(d.get('cur'))}</td><td>{_esc(d.get('detail'))}</td></tr>"
            )
    elif isinstance(result.get("profiles"), dict):
        for pname, pinfo in result["profiles"].items():
            rows_html.append(
                f"<tr><td>{_esc(pname)}</td><td>{_esc(pinfo.get('verdict'))}</td>"
                f"<td>{_esc(pinfo.get('checks_passed'))}/{_esc(pinfo.get('checks_failed'))}</td>"
                f"<td>route={_esc(pinfo.get('route'))}, erle={_esc(pinfo.get('aec_erle_db'))}dB, dma_live={_esc(pinfo.get('iris_dma_live'))}</td></tr>"
            )
    elif isinstance(result.get("scenarios"), dict):
        for sname, sinfo in result["scenarios"].items():
            extra = (
                f"samples={_esc(sinfo.get('sample_count'))}"
                if "sample_count" in sinfo
                else f"events={_esc(sinfo.get('timeline_events', 0))}"
            )
            rows_html.append(
                f"<tr><td>{_esc(sname)}</td><td>{_esc(sinfo.get('verdict'))}</td>"
                f"<td>{_esc(sinfo.get('checks_passed'))}/{_esc(sinfo.get('checks_failed'))}</td>"
                f"<td>{extra}</td></tr>"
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
    if isinstance(result.get("points"), list) and result.get("schema") == TREND_SCHEMA:
        lines.append("| Wave | Verdict | Pass/Fail | BT RX | AEC ERLE | Iris Enc (us) | Shared Rails |")
        lines.append("| --- | --- | --- | ---: | ---: | ---: | ---: |")
        for p in result["points"]:
            lines.append(
                f"| `{p.get('wave')}` | **{p.get('verdict')}** | {p.get('checks_passed')}/{p.get('checks_failed')} "
                f"| `{p.get('bt_rx_tot')}` | `{p.get('aec_erle_db')}` | `{p.get('iris_enc_avg_us')}` | `{p.get('shared_rails_touched')}` |"
            )
    elif isinstance(result.get("deltas"), list):
        lines.append("| Metric | Status | Base -> Cur | Detail |")
        lines.append("| --- | --- | --- | --- |")
        for d in result["deltas"]:
            lines.append(f"| `{d.get('metric')}` | **{d.get('status')}** | `{d.get('base')}` -> `{d.get('cur')}` | {d.get('detail')} |")
    elif isinstance(result.get("profiles"), dict):
        lines.append("| Profile | Verdict | Pass/Fail | Route | AEC ERLE | Iris DMA Live |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for k, v in result["profiles"].items():
            lines.append(
                f"| `{k}` | **{v.get('verdict')}** | {v.get('checks_passed')}/{v.get('checks_failed')} "
                f"| `{v.get('route')}` | {v.get('aec_erle_db')} dB | `{v.get('iris_dma_live')}` |"
            )
    elif isinstance(result.get("scenarios"), dict):
        lines.append("| Scenario | Verdict | Pass/Fail | Info |")
        lines.append("| --- | --- | --- | --- |")
        for k, v in result["scenarios"].items():
            info = f"samples={v.get('sample_count')}" if "sample_count" in v else f"events={v.get('timeline_events', 0)}"
            lines.append(
                f"| `{k}` | **{v.get('verdict')}** | {v.get('checks_passed')}/{v.get('checks_failed')} | {info} |"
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


def _natural_wave_sort_key(name: str) -> tuple[Any, ...]:
    """Sort wave labels/filenames naturally (e.g. v58-wave6 < v58-wave7 < v58-wave10)."""
    parts = re.split(r"(\d+)", str(name).lower())
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts if p)


def load_trend_dir_entries(dir_path: Path) -> list[tuple[str, dict[str, Any]]]:
    """Read-only natural-order discovery of verdict JSONs in a directory (flat *.json or <wave>/verdict.json)."""
    if not dir_path.is_dir():
        raise ValueError(f"trend_dir_not_found:{dir_path}")
    allowed = {SINGLE_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA}
    candidates: list[tuple[str, Path]] = []
    for child in sorted(dir_path.iterdir(), key=lambda p: _natural_wave_sort_key(p.name)):
        if child.is_file() and child.suffix.lower() == ".json":
            if child.name.lower() == "bundle_manifest.json":
                continue
            candidates.append((child.stem, child))
        elif child.is_dir():
            vp = child / "verdict.json"
            if vp.is_file():
                candidates.append((child.name, vp))

    entries: list[tuple[str, dict[str, Any]]] = []
    for label, fp in candidates:
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(obj, dict) and str(obj.get("schema") or "") in allowed:
            entries.append((label, obj))
    if len(entries) < 2:
        raise ValueError(f"trend_dir_insufficient_waves:found={len(entries)} (need>=2)")
    return entries


def _csv_escape(val: Any) -> str:
    s = "" if val is None else str(val)
    if any(ch in s for ch in (",", '"', "\n", "\r")):
        return '"' + s.replace('"', '""') + '"'
    return s


def render_trend_csv(result: dict[str, Any]) -> str:
    """Render pure-LF RFC-4180 CSV ledger for multi-wave trend (or single-row summary fallback)."""
    cols = (
        "wave",
        "schema",
        "verdict",
        "ok",
        "readonly",
        "zero_pii_ok",
        "lun5_touched",
        "shared_rails_touched",
        "iris_dma_leak",
        "bt_rx_tot",
        "bt_hwe",
        "aec_erle_db",
        "iris_enc_avg_us",
        "checks_passed",
        "checks_failed",
    )
    rows = [",".join(cols)]
    pts = result.get("points") if isinstance(result.get("points"), list) else None
    if pts:
        for p in pts:
            rows.append(",".join(_csv_escape(p.get(c)) for c in cols))
    else:
        tel = result.get("telemetry") if isinstance(result.get("telemetry"), dict) else {}
        bt = tel.get("bt") if isinstance(tel.get("bt"), dict) else {}
        adv = tel.get("audio_adv") if isinstance(tel.get("audio_adv"), dict) else {}
        iris = tel.get("iris") if isinstance(tel.get("iris"), dict) else {}
        erle_x10 = adv.get("aec_erle_x10")
        row = {
            "wave": str(result.get("mode") or "single"),
            "schema": str(result.get("schema") or ""),
            "verdict": str(result.get("verdict") or "FAIL"),
            "ok": str(result.get("verdict") or "").upper() in ("PASS", "WARN"),
            "readonly": bool(result.get("readonly", True)),
            "zero_pii_ok": bool(result.get("zero_pii_ok", True)),
            "lun5_touched": bool(result.get("lun5_touched", False)),
            "shared_rails_touched": int(result.get("shared_rails_touched") or 0),
            "iris_dma_leak": int(result.get("iris_dma_leak") or 0),
            "bt_rx_tot": bt.get("rx_tot"),
            "bt_hwe": bt.get("s3_hwe"),
            "aec_erle_db": round(int(erle_x10) / 10.0, 1) if isinstance(erle_x10, int) and erle_x10 > 0 else None,
            "iris_enc_avg_us": iris.get("enc_avg_us"),
            "checks_passed": int(result.get("checks_passed") or 0),
            "checks_failed": int(result.get("checks_failed") or 0),
        }
        rows.append(",".join(_csv_escape(row.get(c)) for c in cols))
    return ("\n".join(rows) + "\n").replace("\r\n", "\n").replace("\r", "\n")


def _write_pure_lf(path_str: str, content: str) -> None:
    p = Path(path_str)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(content.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8"))


# ---- Wave-10 Self-Contained Tamper-Evident Signed Evidence Bundle (`--export-bundle` / `--verify-bundle`) ----

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def export_signed_bundle(result: dict[str, Any], bundle_dir: Path) -> dict[str, Any]:
    """Write pure-LF zero-CDN signed archive bundle (`verdict.json`, `report.{html,md}`, `bundle_manifest.json`, `SHA256SUMS.txt`)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    verdict_txt = (json.dumps(result, indent=2, sort_keys=False) + "\n").replace("\r\n", "\n").replace("\r", "\n")
    html_txt = render_report_html(result)
    md_txt = render_report_markdown(result)

    core_files: list[tuple[str, bytes]] = [
        ("verdict.json", verdict_txt.encode("utf-8")),
        ("report.html", html_txt.encode("utf-8")),
        ("report.md", md_txt.encode("utf-8")),
    ]
    if str(result.get("schema") or "") == TREND_SCHEMA:
        core_files.append(("trend.csv", render_trend_csv(result).encode("utf-8")))
    artifacts: list[dict[str, Any]] = []
    for fname, raw in core_files:
        (bundle_dir / fname).write_bytes(raw)
        artifacts.append({"path": fname, "bytes": len(raw), "sha256": _sha256_bytes(raw)})

    manifest = {
        "schema": BUNDLE_SCHEMA,
        "readonly": True,
        "verdict_schema": str(result.get("schema") or ""),
        "verdict": str(result.get("verdict") or "FAIL"),
        "mode": str(result.get("mode") or ""),
        "zero_pii_ok": bool(result.get("zero_pii_ok", True)),
        "lun5_touched": bool(result.get("lun5_touched", False)),
        "shared_rails_touched": int(result.get("shared_rails_touched") or 0),
        "iris_dma_leak": int(result.get("iris_dma_leak") or 0),
        "artifacts": artifacts,
    }
    man_bytes = (json.dumps(manifest, indent=2, sort_keys=False) + "\n").replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    (bundle_dir / "bundle_manifest.json").write_bytes(man_bytes)

    sum_entries = [(a["sha256"], a["path"]) for a in artifacts] + [(_sha256_bytes(man_bytes), "bundle_manifest.json")]
    sums_txt = "".join(f"{hx}  {rel}\n" for hx, rel in sum_entries)
    (bundle_dir / "SHA256SUMS.txt").write_bytes(sums_txt.encode("utf-8"))
    return manifest


def verify_signed_bundle(bundle_dir: Path, require_pass: bool = False) -> dict[str, Any]:
    """Strictly read-only 7-point tamper-evident bundle auditor (`nx789j.btaudio_iris.bundle_verify.v1`)."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    req_files = ("verdict.json", "report.html", "report.md", "bundle_manifest.json", "SHA256SUMS.txt")
    missing = [f for f in req_files if not (bundle_dir / f).is_file()] if bundle_dir.is_dir() else list(req_files)

    # 1. Directory, required files & manifest structure
    man: dict[str, Any] = {}
    man_ok = False
    if bundle_dir.is_dir() and (bundle_dir / "bundle_manifest.json").is_file():
        try:
            man = json.loads((bundle_dir / "bundle_manifest.json").read_text(encoding="utf-8"))
            man_ok = (
                isinstance(man, dict)
                and man.get("schema") == BUNDLE_SCHEMA
                and man.get("readonly") is True
                and isinstance(man.get("artifacts"), list)
                and len(man["artifacts"]) >= 3
            )
        except Exception:
            man_ok = False
    rec("bundle_dir_and_manifest_valid", bundle_dir.is_dir() and not missing and man_ok, f"manifest_ok={man_ok} missing={missing}")

    # 2. Cryptographic SHA256SUMS.txt & manifest artifact hash verification
    sum_errs: list[str] = []
    listed: set[str] = set()
    sums_path = bundle_dir / "SHA256SUMS.txt"
    if bundle_dir.is_dir() and sums_path.is_file():
        lines = [ln for ln in sums_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        if not lines:
            sum_errs.append("EMPTY_SHA256SUMS")
        for ln in lines:
            parts = ln.split("  ", 1)
            if len(parts) != 2:
                sum_errs.append(f"MALFORMED:{ln[:40]}")
                continue
            exp_h, rel = parts[0].strip().lower(), parts[1].strip()
            listed.add(rel)
            fp = bundle_dir / rel
            if not fp.is_file():
                sum_errs.append(f"MISSING:{rel}")
                continue
            if _sha256_bytes(fp.read_bytes()) != exp_h:
                sum_errs.append(f"SHA256_MISMATCH:{rel}")
        for rf in ("verdict.json", "report.html", "report.md", "bundle_manifest.json"):
            if rf not in listed:
                sum_errs.append(f"UNLISTED_REQUIRED:{rf}")
    else:
        sum_errs.append("MISSING_SHA256SUMS")
    if man_ok and bundle_dir.is_dir():
        for art in man.get("artifacts", []):
            rel = str(art.get("path") or "")
            fp = bundle_dir / rel
            if not fp.is_file():
                sum_errs.append(f"MANIFEST_MISSING:{rel}")
                continue
            raw = fp.read_bytes()
            if len(raw) != int(art.get("bytes") or -1) or _sha256_bytes(raw) != str(art.get("sha256") or ""):
                sum_errs.append(f"MANIFEST_MISMATCH:{rel}")
    rec("sha256sums_and_manifest_verified", len(sum_errs) == 0, "ok" if not sum_errs else f"errors={sum_errs[:4]}")

    # 3. Zero untracked rogue files
    untracked: list[str] = []
    if bundle_dir.is_dir() and sums_path.is_file():
        for fp in sorted(bundle_dir.rglob("*")):
            if not fp.is_file() or fp.name == "SHA256SUMS.txt":
                continue
            rel = fp.relative_to(bundle_dir).as_posix()
            if rel not in listed:
                untracked.append(rel)
    rec("no_untracked_files_in_bundle", bundle_dir.is_dir() and sums_path.is_file() and not untracked, f"untracked={untracked[:4]}")

    # 4. Pure LF (CR=0) across all text files
    cr_files: list[str] = []
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and fp.suffix.lower() in {".json", ".html", ".md", ".txt", ".csv"}:
                if b"\r" in fp.read_bytes():
                    cr_files.append(fp.relative_to(bundle_dir).as_posix())
    rec("pure_lf_all_text_artifacts", bundle_dir.is_dir() and not cr_files, f"cr_files={cr_files[:4]}")

    # 5. Zero external URLs & zero <script> tags in HTML/MD reports
    web_issues: list[str] = []
    if bundle_dir.is_dir():
        for fname in ("report.html", "report.md"):
            fp = bundle_dir / fname
            if not fp.is_file():
                web_issues.append(f"missing:{fname}")
                continue
            txt = fp.read_text(encoding="utf-8", errors="replace")
            low = txt.lower()
            if fname.endswith(".html") and not txt.startswith("<!DOCTYPE html>"):
                web_issues.append(f"{fname}:missing_doctype")
            if "http://" in low or "https://" in low:
                web_issues.append(f"{fname}:external_url")
            if "<script" in low:
                web_issues.append(f"{fname}:script_tag")
    rec("zero_cdn_and_script_html", len(web_issues) == 0, "clean" if not web_issues else f"issues={web_issues[:4]}")

    # 6. Zero PII / forbidden tokens & safety invariants
    pii_hits: list[str] = []
    verdict_obj: dict[str, Any] = {}
    verdict_json_ok = False
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and fp.suffix.lower() in {".json", ".html", ".md", ".txt", ".csv"}:
                txt = fp.read_text(encoding="utf-8", errors="replace")
                for label in scan_pii_and_forbidden(txt):
                    pii_hits.append(f"{fp.name}:{label}")
        vp = bundle_dir / "verdict.json"
        if vp.is_file():
            try:
                verdict_obj = json.loads(vp.read_text(encoding="utf-8"))
                verdict_json_ok = isinstance(verdict_obj, dict)
            except Exception:
                verdict_json_ok = False
    safety_ok = (
        len(pii_hits) == 0
        and verdict_json_ok
        and verdict_obj.get("readonly") is True
        and verdict_obj.get("zero_pii_ok") is True
        and verdict_obj.get("lun5_touched") is False
        and int(verdict_obj.get("shared_rails_touched") or 0) == 0
        and int(verdict_obj.get("iris_dma_leak") or 0) == 0
    )
    rec("zero_pii_and_safety_invariants", safety_ok, f"pii_hits={pii_hits[:3]} safety_ok={safety_ok}")

    # 7. Verdict JSON schema & optional require-pass gate (+ signed trend.csv for TREND_SCHEMA)
    v_schema = str(verdict_obj.get("schema") or "")
    v_verdict = str(verdict_obj.get("verdict") or "")
    allowed_v = (SINGLE_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA, DIFF_SCHEMA, TREND_SCHEMA)
    csv_ok = (v_schema != TREND_SCHEMA) or ("trend.csv" in listed and (bundle_dir / "trend.csv").is_file())
    contract_ok = verdict_json_ok and (v_schema in allowed_v) and csv_ok and (not require_pass or v_verdict in ("PASS", "WARN"))
    rec("verdict_json_contract_valid", contract_ok, f"schema={v_schema!r} verdict={v_verdict!r} csv_ok={csv_ok} require_pass={require_pass}")

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "verdict": "PASS" if not failures else "FAIL",
        "overall_pass": len(failures) == 0,
        "readonly": True,
        "zero_pii_ok": len(pii_hits) == 0,
        "lun5_touched": False,
        "shared_rails_touched": int(verdict_obj.get("shared_rails_touched") or 0) if verdict_json_ok else 0,
        "iris_dma_leak": int(verdict_obj.get("iris_dma_leak") or 0) if verdict_json_ok else 0,
        "mode": f"verify-bundle:{bundle_dir.name}",
        "bundle_dir": str(bundle_dir),
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "failures": failures,
        "warnings": [],
        "checks": checks,
    }


def _run_bundle_selftest() -> tuple[int, list[str]]:
    """Verify --export-bundle + 7-point --verify-bundle PASS, 1-byte tamper CAUGHT, rogue file CAUGHT, CRLF CAUGHT."""
    errors: list[str] = []
    tested = 0
    sample_res = verify_snapshot(build_single_fixtures()["v58w6-live-baseline"][1], profile="boot-idle", source="bundle-selftest")
    with tempfile.TemporaryDirectory(prefix="btaudio_bnd_") as td:
        bdir = Path(td) / "bundle"
        export_signed_bundle(sample_res, bdir)

        # 1. Clean 7/7 verify PASS
        tested += 1
        v_ok = verify_signed_bundle(bdir, require_pass=True)
        if v_ok["verdict"] != "PASS" or v_ok["checks_passed"] != 7 or v_ok["checks_failed"] != 0:
            errors.append(f"bundle_clean_verify_failed:{v_ok['failures']}")

        # 2. 1-byte tamper in report.md -> CAUGHT
        tested += 1
        md_p = bdir / "report.md"
        orig_md = md_p.read_bytes()
        md_p.write_bytes(orig_md + b" ")
        v_t = verify_signed_bundle(bdir, require_pass=True)
        md_p.write_bytes(orig_md)
        if v_t["verdict"] != "FAIL" or not any("sha256sums_and_manifest_verified" in f for f in v_t["failures"]):
            errors.append(f"bundle_1byte_tamper_missed:{v_t['failures']}")

        # 3. Rogue untracked file -> CAUGHT
        tested += 1
        rogue = bdir / "rogue.txt"
        rogue.write_text("rogue\n", encoding="utf-8")
        v_r = verify_signed_bundle(bdir, require_pass=True)
        rogue.unlink()
        if v_r["verdict"] != "FAIL" or not any("no_untracked_files_in_bundle" in f for f in v_r["failures"]):
            errors.append(f"bundle_rogue_file_missed:{v_r['failures']}")

        # 4. CRLF injection -> CAUGHT
        tested += 1
        md_p.write_bytes(orig_md.replace(b"\n", b"\r\n"))
        v_cr = verify_signed_bundle(bdir, require_pass=True)
        md_p.write_bytes(orig_md)
        if v_cr["verdict"] != "FAIL" or not any("pure_lf_all_text_artifacts" in f for f in v_cr["failures"]):
            errors.append(f"bundle_crlf_tamper_missed:{v_cr['failures']}")

    return tested, errors


def build_arg_parser() -> argparse.ArgumentParser:
    fixture_choices = (
        "all",
        "series-all",
        "serial-all",
        "diff-all",
        "bundle-all",
        "trend-all",
        *build_single_fixtures().keys(),
        *build_series_fixtures().keys(),
        *build_serial_fixtures().keys(),
    )
    ap = argparse.ArgumentParser(
        description="Strictly read-only zero-write verifier for NX789J BT / Audio-AEC / Iris VPU."
    )
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--offline-fixture",
        choices=fixture_choices,
        metavar="NAME",
        help="CI: all, series-all, serial-all, diff-all, bundle-all, trend-all.",
    )
    src.add_argument("--stdin", action="store_true", help="Read single sysctl bundle from stdin.")
    src.add_argument("--bundle-file", help="Read single sysctl bundle from file.")
    src.add_argument("--series-file", help="Read multi-sample series (JSON/NDJSON/--- SAMPLE ---) from file.")
    src.add_argument("--series-stdin", action="store_true", help="Read multi-sample series from stdin.")
    src.add_argument("--serial-log", metavar="PATH", help="Read-only COM6 boot/runtime serial log file audit.")
    src.add_argument("--serial-stdin", action="store_true", help="Read-only COM6 serial log audit from stdin.")
    src.add_argument("--compare", nargs=2, metavar=("BASE_JSON", "CUR_JSON"), help="Cross-wave readonly regression diff between two verdict JSON files.")
    src.add_argument("--trend", nargs="+", metavar="[LABEL=]JSON", help="Multi-wave readonly evolution trend & regression gate across verdict JSON files.")
    src.add_argument("--trend-dir", metavar="DIR", help="Read-only natural wave-order directory trend aggregator (>=2 verdict JSONs).")
    src.add_argument("--com7", metavar="PORT", help="Strictly read-only live COM7 collection via whitelisted hot.py sysctl.")
    src.add_argument("--verify-bundle", metavar="DIR", help="Read-only 7-point tamper-evident SHA256SUMS archive audit.")

    ap.add_argument("--com7-series", type=int, metavar="N", help="With --com7, collect N readonly soak samples (2..120).")
    ap.add_argument("--com7-retries", type=int, default=0, metavar="N", help="With --com7, transient serial retries 0..3 (never retries FAIL/RO violation).")
    ap.add_argument("--interval-ms", type=int, default=500, help="Delay between --com7-series samples in ms (50..60000).")
    ap.add_argument("--hot-py", help="Explicit path to scripts/host/hot.py (for --com7 mode).")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout in seconds for --com7 mode.")
    ap.add_argument("--profile", choices=VALID_PROFILES, default="any", help="Single-shot operational profile to enforce.")
    ap.add_argument("--series-profile", choices=VALID_SERIES_PROFILES, default="any", help="Multi-sample soak profile to enforce.")
    ap.add_argument("--serial-profile", choices=VALID_SERIAL_PROFILES, default="any", help="COM6 serial log profile to enforce.")
    ap.add_argument("--json", action="store_true", help="Emit strict RFC 8259 JSON verdict to stdout (default).")
    ap.add_argument("--json-out", help="Write strict JSON verdict to file (pure LF).")
    ap.add_argument("--report-html", help="Write zero-CDN self-contained offline HTML5 report (pure LF, XSS-safe).")
    ap.add_argument("--report-md", help="Write GitHub-Flavored Markdown diagnostic report (pure LF).")
    ap.add_argument("--report-csv", help="Write pure-LF RFC-4180 CSV trend/summary ledger.")
    ap.add_argument("--export-bundle", metavar="DIR", help="Export tamper-evident pure-LF signed archive bundle (verdict/HTML/MD/manifest/SHA256SUMS).")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, require bundled verdict.json to be PASS/WARN.")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)
    is_compare = bool(args.compare)
    is_trend = bool(args.trend or args.trend_dir)
    is_verify_bundle = bool(args.verify_bundle)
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
        elif args.serial_log:
            raw = Path(args.serial_log).read_text(encoding="utf-8", errors="replace")
            result = verify_serial_log(raw, serial_profile=args.serial_profile, source=f"serial-log:{args.serial_log}")
        elif args.serial_stdin:
            raw = sys.stdin.read()
            result = verify_serial_log(raw, serial_profile=args.serial_profile, source="serial-stdin")
        elif args.compare:
            base_p, cur_p = Path(args.compare[0]), Path(args.compare[1])
            base_obj = json.loads(base_p.read_text(encoding="utf-8"))
            cur_obj = json.loads(cur_p.read_text(encoding="utf-8"))
            result = compare_verdicts(base_obj, cur_obj, base_label=base_p.name, cur_label=cur_p.name)
        elif args.trend:
            t_entries: list[tuple[str, dict[str, Any]]] = []
            for spec in args.trend:
                if "=" in spec and not Path(spec).is_file():
                    lbl, pstr = spec.split("=", 1)
                else:
                    pstr = spec
                    lbl = Path(pstr).stem
                tp = Path(pstr)
                t_entries.append((lbl, json.loads(tp.read_text(encoding="utf-8"))))
            result = analyze_trend(t_entries)
        elif args.trend_dir:
            result = analyze_trend(load_trend_dir_entries(Path(args.trend_dir)))
            result["mode"] = f"trend-dir:{Path(args.trend_dir).name}"
        elif args.verify_bundle:
            result = verify_signed_bundle(Path(args.verify_bundle), require_pass=bool(args.require_pass))
        elif args.com7:
            if args.com7_series is not None:
                result = run_com7_series(
                    port=args.com7,
                    count=args.com7_series,
                    interval_ms=args.interval_ms,
                    hot_py_arg=args.hot_py,
                    series_profile=args.series_profile,
                    timeout_s=args.timeout,
                    retries=args.com7_retries,
                )
            else:
                result = run_com7_single(
                    port=args.com7,
                    hot_py_arg=args.hot_py,
                    profile=args.profile,
                    timeout_s=args.timeout,
                    retries=args.com7_retries,
                )
        else:
            ap.error("no input source selected")
            return 2
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        err_schema = (
            BUNDLE_VERIFY_SCHEMA if is_verify_bundle
            else (TREND_SCHEMA if is_trend
                  else (DIFF_SCHEMA if is_compare
                        else (SERIAL_SCHEMA if (args.serial_log or args.serial_stdin)
                              else (SERIES_SCHEMA if (args.series_file or args.series_stdin or args.com7_series) else SINGLE_SCHEMA))))
        )
        err_payload = {
            "schema": err_schema,
            "verdict": "FAIL",
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "shared_rails_touched": 0,
            "iris_dma_leak": 0,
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
        if args.report_csv:
            _write_pure_lf(args.report_csv, render_trend_csv(err_payload))
        if args.export_bundle and not is_verify_bundle:
            export_signed_bundle(err_payload, Path(args.export_bundle))
        out_json = json.dumps(err_payload, indent=2, sort_keys=False) + "\n"
        if args.json_out:
            _write_pure_lf(args.json_out, out_json)
        sys.stdout.write(out_json)
        return 2

    if args.export_bundle and not is_verify_bundle:
        export_signed_bundle(result, Path(args.export_bundle))
    out_json = json.dumps(result, indent=2, sort_keys=False) + "\n"
    if args.json_out:
        _write_pure_lf(args.json_out, out_json)
    if args.report_html:
        _write_pure_lf(args.report_html, render_report_html(result))
    if args.report_md:
        _write_pure_lf(args.report_md, render_report_markdown(result))
    if args.report_csv:
        _write_pure_lf(args.report_csv, render_trend_csv(result))
    sys.stdout.write(out_json)
    if result["verdict"] in ("PASS", "WARN"):
        return 0
    return 2 if (is_compare or is_trend) else 1


if __name__ == "__main__":
    raise SystemExit(main())
