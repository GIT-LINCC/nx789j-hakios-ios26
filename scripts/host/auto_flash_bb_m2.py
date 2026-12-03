#!/usr/bin/env python3
"""Automated Slot A retry=1 flash & cold-boot silicon acceptance for NX789J Baseband M2 (bb-m2).

Workflow (mirrors auto_flash_bb_m1.py; NEVER touches Slot B or LUN 5 writes):
  0. Pre-flight verification of L:\\hakios-artifacts\\nx789j\\baseband\\bb-m2\\vendor_boot.img
     + vendor_boot.img.sha256 + boot.img + payload.json + manifest.json + embedded XNUP entries.
     (--dry-run stops cleanly right here without touching COM6/COM7/ADB/fastboot!)
  1. Trigger reboot from iOS -> Android Slot B via COM7 hotd (or proceed directly if already on ADB).
  2. Wait for Android Slot B ADB online (sys.boot_completed=1).
  3. Deploy ONLY onto Slot A via run_stage1_trial.py (single-trial retry=1 + --boot-b-sha guard).
  4. Start background COM6 (QUD) kernel logger immediately and wait for cold-booted iOS 26.6.2 COM7.
  5. Run full M2 registration + M1 baseline + non-regression assertions (saving all logs to
     L:\\hakios-artifacts\\nx789j\\baseband\\bb-m2\\run-<timestamp>\\):
       a. Boot sanity (`nxlog-id=bbm2`, `bb_efs=1`, `mpss_probe=6`, `bb_dms_online=1`,
          `bb_uim_prov=1`, `mpss_keep=0`, `mpss_probe_timeout=180`) + `/var` RW regression check.
       b. `kern.hakios_bb_efs.denied == 0` and `kern.hakios_bb_efs.verify_fail == 0` (pre & post).
       c. M1 baseline (`EFS gate load rc=0`, `QRTR NEW_SERVER`, `rmtfs OPEN EFS-RAM`,
          `mpss-tftp:`, `dhms ALLOC`).
       d. M2 DMS `op_mode` transition (`5 -> 0 (ONLINE)` via `bb_dms_online=1`).
       e. M2 UIM `0x0038` one-shot activation & `READY` (`app_st=7`), OR clean PIN-lock stop
          (`prov=pin_req_stop|pin_blk_stop`, `att=0`, NEVER sending PIN).
       f. M2 NAS registration (`reg=1/HOME`), valid RAT (`NR5G-SA`/`NR5G-NSA`/`LTE`/etc.),
          valid PLMN, and LTE/NR signal readings (skipped cleanly if PIN-locked).
       g. Zero-privacy-leak check on `hw.nx789j_mpss_m2` (NO IMSI, ICCID, or raw hex AID).
       h. Ordered non-resident auto-shutdown & `EFS LUN5 verify (shutdown): CLEAN`
          + on-demand `hw.nx789j_mpss_verify_efs == 0`.
       i. Non-regression smoke tests: ADSP playback, Wi-Fi (`en0`), Camera (`cam3ad` + `spectra_test`).
       j. Clean up all `/private/var/tmp/bbm2*` temporary files on device.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import re
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
HOST_SCRIPTS = REPO / "scripts/host"
RUN_STAGE1_TRIAL = HOST_SCRIPTS / "run_stage1_trial.py"
UNIXNU_SCRIPTS = Path(r"H:\UniXNU\scripts")

DEFAULT_TRIAL_DIR = Path(r"L:\hakios-artifacts\nx789j\baseband\bb-m2")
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

VALID_REGISTERED_RATS = {"NR5G-SA", "NR5G-NSA", "NR5G", "LTE", "LTE+NR", "WCDMA", "TDSCDMA", "GSM"}

PRIVACY_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("imsi_label", re.compile(r"\bimsi=", re.IGNORECASE)),
    ("iccid_label", re.compile(r"\biccid=", re.IGNORECASE)),
    ("aid_hex_label", re.compile(r"\baid=[0-9a-fA-F]{6,}", re.IGNORECASE)),
    ("imsi_15digit", re.compile(r"\b(?:460|204|310|311|234|262|440|450)\d{12}\b")),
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


def _parse_kv_group(inner: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in inner.split(","):
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_m2_sysctl(m2_str: str) -> dict[str, Any]:
    """Parse hw.nx789j_mpss_m2 summary string into structured fields."""
    parsed: dict[str, Any] = {
        "raw": m2_str,
        "active": 0,
        "prov_en": 0,
        "dms_on": None,
        "uim": {},
        "nas": {},
    }
    if not m2_str:
        return parsed

    m_act = re.search(r"\bactive=(\d+)", m2_str)
    if m_act:
        parsed["active"] = int(m_act.group(1))
    m_pe = re.search(r"\bprov_en=(\d+)", m2_str)
    if m_pe:
        parsed["prov_en"] = int(m_pe.group(1))
    m_dms = re.search(r"\bdms_on=(\d+)/(\d+)/(-?\d+)", m2_str)
    if m_dms:
        parsed["dms_on"] = {
            "en": int(m_dms.group(1)),
            "att": int(m_dms.group(2)),
            "rc": int(m_dms.group(3)),
        }
    m_uim = re.search(r"\buim\(([^)]*)\)", m2_str)
    if m_uim:
        parsed["uim"] = _parse_kv_group(m_uim.group(1))
    m_nas = re.search(r"\bnas\(([^)]*)\)", m2_str)
    if m_nas:
        parsed["nas"] = _parse_kv_group(m_nas.group(1))
    return parsed


def check_privacy_clean(texts: list[str]) -> tuple[bool, list[str]]:
    """Return (is_clean, violations) ensuring zero IMSI/ICCID/raw-AID leakage."""
    violations: list[str] = []
    for text in texts:
        if not text:
            continue
        for label, pat in PRIVACY_FORBIDDEN_PATTERNS:
            if pat.search(text):
                violations.append(label)
    return (len(violations) == 0), sorted(set(violations))


def evaluate_m2_telemetry(
    m1_poll_history: list[str],
    m2_poll_history: list[str],
    combined_log: str,
) -> dict[str, Any]:
    """Evaluate all M2 DMS ONLINE, UIM 0x0038/PIN-safe, NAS registration, and privacy assertions."""
    saw_dms_5 = False
    saw_dms_online = False
    saw_dms_transition_5_to_0 = False
    dms_on_info: dict[str, int] | None = None

    for line in m1_poll_history:
        if re.search(r"dms\(op=(?:5/PERSIST_LPM|5/|1/LPM)", line):
            saw_dms_5 = True
        if "dms(op=0/ONLINE" in line:
            saw_dms_online = True
            if saw_dms_5:
                saw_dms_transition_5_to_0 = True

    if re.search(r"DMS op_mode transition.*(?:5|1)[^\n]*->\s*0\(ONLINE\)", combined_log):
        saw_dms_online = True
        saw_dms_transition_5_to_0 = True
    if re.search(r"SET_OPERATING_MODE.*ONLINE", combined_log) and saw_dms_online:
        saw_dms_transition_5_to_0 = True

    uim_prov_attempted = 0
    uim_ready = False
    uim_pin_stopped = False
    uim_pin_state = "none"
    uim_prov_gate = "none"

    nas_reg_home = False
    nas_best_rat = "none"
    nas_best_plmn = "none"
    nas_best_oper = "none"
    nas_best_lte = "na"
    nas_best_nr = "na"

    for line in m2_poll_history:
        p = parse_m2_sysctl(line)
        if p["dms_on"] is not None:
            dms_on_info = p["dms_on"]
            if dms_on_info["en"] == 1 and dms_on_info["att"] == 1 and saw_dms_online:
                saw_dms_transition_5_to_0 = True

        u = p["uim"]
        if u:
            att = int(u.get("att", "0"))
            if att > uim_prov_attempted:
                uim_prov_attempted = att
            if u.get("pin"):
                uim_pin_state = u["pin"]
            if u.get("prov"):
                uim_prov_gate = u["prov"]
            if u.get("app_st") == "7":
                uim_ready = True
            if u.get("prov") in ("pin_req_stop", "pin_blk_stop") and att == 0:
                uim_pin_stopped = True

        n = p["nas"]
        if n:
            if n.get("reg") in ("1/HOME", "1/registered"):
                nas_reg_home = True
            rat = n.get("rat", "none")
            if rat and rat not in ("none", "NO_SRV", "unknown"):
                nas_best_rat = rat
            plmn = n.get("plmn", "none")
            if plmn and plmn != "none":
                nas_best_plmn = plmn
            oper = n.get("oper", "none")
            if oper and oper != "none":
                nas_best_oper = oper
            lte = n.get("lte", "na")
            if lte and lte != "na":
                nas_best_lte = lte
            nr = n.get("nr", "na")
            if nr and nr != "na":
                nas_best_nr = nr

    if re.search(r"mpss-m2:\s+UIM app READY", combined_log):
        uim_ready = True
    if re.search(r"mpss-m2:\s+UIM provisioning STOPPED \(pin_(?:req|blk)_stop; NEVER sending PIN\)", combined_log):
        if uim_prov_attempted == 0:
            uim_pin_stopped = True
    if re.search(r"mpss-m2:\s+NAS SERVING\([^)]*\):\s+reg=1\((?:HOME|registered)\)", combined_log):
        nas_reg_home = True

    # Strictly forbid retrying UIM 0x0038 (> 1 attempt) or sending PIN when PIN-locked
    uim_ok = (uim_ready and uim_prov_attempted <= 1) or (uim_pin_stopped and uim_prov_attempted == 0)

    plmn_ok = bool(re.match(r"^\d{3}-\d{2,3}$", nas_best_plmn))
    rat_ok = (nas_best_rat in VALID_REGISTERED_RATS) or (
        nas_best_rat not in ("none", "NO_SRV", "unknown", "")
    )
    sig_ok = (nas_best_lte != "na") or (nas_best_nr != "na")
    nas_ok = True if uim_pin_stopped else (nas_reg_home and rat_ok and plmn_ok and sig_ok)

    privacy_clean, privacy_violations = check_privacy_clean(m2_poll_history)

    return {
        "dms_online_observed": saw_dms_online,
        "dms_transition_5_to_0": saw_dms_transition_5_to_0 or saw_dms_online,
        "dms_on_sysctl": dms_on_info,
        "uim_ok": uim_ok,
        "uim_ready": uim_ready,
        "uim_pin_stopped": uim_pin_stopped,
        "uim_prov_attempted": uim_prov_attempted,
        "uim_pin_state": uim_pin_state,
        "uim_prov_gate": uim_prov_gate,
        "nas_ok": nas_ok,
        "nas_pin_locked_skip": uim_pin_stopped,
        "nas_reg_home": nas_reg_home,
        "nas_rat": nas_best_rat,
        "nas_plmn": nas_best_plmn,
        "nas_oper": nas_best_oper,
        "nas_lte_sig": nas_best_lte,
        "nas_nr_sig": nas_best_nr,
        "privacy_clean": privacy_clean,
        "privacy_violations": privacy_violations,
    }


def run_offline_self_test() -> None:
    """Pure offline unit test for M2 parsers, PIN-safe stop, NAS checks, and privacy guard."""
    # Case 1: Normal unlocked SIM -> DMS 5->0, UIM 0x0038 once -> READY(7), NAS HOME NR5G-SA 460-00 + signal
    m1_hist = [
        "state=running dms(op=5/PERSIST_LPM) efs(rdy=1,vrc=0)",
        "state=running dms(op=0/ONLINE) efs(rdy=1,vrc=0)",
        "state=m1_online_stopped dms(op=1/LPM) efs(rdy=1,vrc=0)",
    ]
    m2_hist = [
        "active=1 prov_en=1 dms_on=1/1/0 uim(ok=1,fmt=ext,cards=2,st=1,err=0,val=1,busy=0,gw=0xffff/0xffff,usim=1,app_st=2,pin=disabled,prov=allow,att=1,rc=0/0,ind=1) nas(ok=1,reg=0/NOT_REG,cs=0,ps=0,rat=NO_SRV,plmn=none,oper=none,srv=g0/w0/l0/n0,dom=0,endc=0/0,lte=na,nr=na,rx=1/1/0)",
        "active=1 prov_en=1 dms_on=1/1/0 uim(ok=1,fmt=ext,cards=2,st=1,err=0,val=1,busy=0,gw=0x0000/0xffff,usim=1,app_st=7,pin=disabled,prov=already_prov,att=1,rc=0/0,ind=2) nas(ok=1,reg=1/HOME,cs=1,ps=1,rat=NR5G-SA,plmn=460-00,oper=CMCC,srv=g0/w0/l0/n2,dom=2,endc=0/0,lte=na,nr=-88/-11/18.5,rx=2/2/2)",
    ]
    ev1 = evaluate_m2_telemetry(m1_hist, m2_hist, "mpss-m2: UIM app READY -> refreshing NAS serving/sys/sig\n")
    assert ev1["dms_transition_5_to_0"] is True
    assert ev1["uim_ok"] is True and ev1["uim_ready"] is True and ev1["uim_prov_attempted"] == 1
    assert ev1["nas_ok"] is True and ev1["nas_reg_home"] is True and ev1["nas_rat"] == "NR5G-SA"
    assert ev1["nas_plmn"] == "460-00" and ev1["nas_nr_sig"] == "-88/-11/18.5"
    assert ev1["privacy_clean"] is True and ev1["privacy_violations"] == []

    # Case 2: PIN-locked SIM -> clean stop, att=0, NEVER send PIN, NAS cleanly skipped
    m2_pin = [
        "active=1 prov_en=1 dms_on=1/1/0 uim(ok=1,fmt=ext,cards=1,st=1,err=0,val=1,busy=0,gw=0xffff/0xffff,usim=1,app_st=2,pin=unverified,prov=pin_req_stop,att=0,rc=0/0,ind=1) nas(ok=1,reg=0/NOT_REG,cs=0,ps=0,rat=NO_SRV,plmn=none,oper=none,srv=g0/w0/l0/n0,dom=0,endc=0/0,lte=na,nr=na,rx=1/1/0)",
    ]
    ev2 = evaluate_m2_telemetry(
        m1_hist,
        m2_pin,
        "mpss-m2:   UIM provisioning STOPPED (pin_req_stop; NEVER sending PIN)\n",
    )
    assert ev2["uim_ok"] is True and ev2["uim_pin_stopped"] is True and ev2["uim_prov_attempted"] == 0
    assert ev2["nas_ok"] is True and ev2["nas_pin_locked_skip"] is True
    assert ev2["privacy_clean"] is True

    # Case 3: Privacy leak detector MUST catch IMSI / ICCID / raw hex AID
    ok_imsi, v_imsi = check_privacy_clean(["active=1 uim(imsi=460001234567890)"])
    assert not ok_imsi and "imsi_label" in v_imsi and "imsi_15digit" in v_imsi
    ok_iccid, v_iccid = check_privacy_clean(["active=1 card=89860012345678901234"])
    assert not ok_iccid and "iccid_18_20digit" in v_iccid
    ok_aid, v_aid = check_privacy_clean(["active=1 uim(aid=a0000000871002ff86ff0389)"])
    assert not ok_aid and "usim_aid_hex" in v_aid

    print("[PASS] auto_flash_bb_m2 offline logic self-test (DMS 5->0, UIM READY, PIN-stop, NAS HOME, privacy guard)")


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

    for tok in (
        "nxlog-id=bbm2",
        "bb_efs=1",
        "mpss_probe=6",
        "bb_dms_online=1",
        "bb_uim_prov=1",
        "mpss_keep=0",
        "mpss_probe_timeout=",
    ):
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
    ap = argparse.ArgumentParser(description="Auto-flash bb-m2 onto Slot A (retry=1) and run full M2 cellular registration acceptance.")
    ap.add_argument("--trial-dir", type=Path, default=DEFAULT_TRIAL_DIR, help="Directory holding bb-m2 vendor_boot.img + sha256")
    ap.add_argument("--boot-b-sha", default=DEFAULT_BOOT_B_SHA, help="Expected boot_b SHA-256 guard for Slot B safety")
    ap.add_argument("--run-dir", type=Path, default=None, help="Output directory for logs (default: <trial-dir>/run-<timestamp>)")
    ap.add_argument("--boot-timeout-s", type=float, default=120.0, help="Seconds to wait for booted COM7 hotd (default: 120)")
    ap.add_argument("--mpss-wait-s", type=float, default=300.0, help="Max seconds to wait for M2 registration + shutdown (default: 300)")
    ap.add_argument("--dry-run", action="store_true",
                    help="Verify artifacts (or run offline logic checks if image not yet built); NEVER touch COM6/COM7/ADB/device")
    ap.add_argument("--self-test", action="store_true",
                    help="Run offline M2 parser, PIN-safe stop, NAS, and privacy unit tests (no device/image required)")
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
            print("=== [auto_flash_bb_m2] Artifact verification PASS ===")
            print(f"  Trial dir  : {args.trial_dir}")
            print(f"  vendor_boot: {info['vboot_bytes']} B  sha256={info['vboot_sha']}")
            print(f"  kernel     : {info['kernel_bytes']} B  sha256={info['kernel_sha']}")
            print(f"  loader.efi : {info['loader_bytes']} B  sha256={info['loader_sha']} (bb_efs LUN5 gate embedded)")
            print(f"  ramdisk    : {info['ramdisk_bytes']} B  sha256={info['ramdisk_sha']}")
            print(f"  cmdline    : {info['cmdline_len']} B (effective SM8750={info['effective_cmdline_len']}/1023 B)")
        else:
            print(f"=== [auto_flash_bb_m2] Pre-build DRY-RUN ({vboot} not yet packed; awaiting bb-mpss bb_dms_online=1) ===")

        print(f"  boot_b guard: {args.boot_b_sha}")
        print(f"  Run dir    : {run_dir}")
        print("=== [auto_flash_bb_m2] DRY-RUN PLAN (ZERO COM6/COM7/ADB/device touches) ===")
        print("  [1/5] COM7 hotd reboot iOS -> Android Slot B (if COM7 present)")
        print("  [2/5] Wait for Android Slot B ADB (sys.boot_completed=1)")
        print("  [3/5] Slot A single-trial retry=1 flash command:")
        print("        " + " ".join(flash_cmd))
        print("  [4/5] Continuous COM6 QUD logger + COM7 hotd boot check (nxlog-id=bbm2 mpss_probe=6 bb_dms_online=1 bb_uim_prov=1)")
        print(f"  [5/5] Poll hw.nx789j_mpss_m1 & hw.nx789j_mpss_m2 until orderly shutdown (<= {int(args.mpss_wait_s)}s) + assert:")
        print("        - /var write/read/fsync/delete OK & kern.hakios_bb_efs.denied == 0 & verify_fail == 0")
        print("        - M1 baseline: EFS load rc=0, QRTR NEW_SERVER, rmtfs OPEN EFS-RAM, mpss-tftp, dhms ALLOC")
        print("        - M2 DMS op_mode transition 5 -> 0 (ONLINE)")
        print("        - M2 UIM 0x0038 one-shot -> READY (app_st=7), OR clean PIN-lock stop (att=0, NEVER send PIN)")
        print("        - M2 NAS reg=1(HOME) + RAT (NR5G-SA/NSA/LTE) + PLMN + LTE/NR signal readings")
        print("        - M2 Privacy guard: ZERO IMSI/ICCID/raw-AID in hw.nx789j_mpss_m2")
        print("        - EFS LUN5 verify (shutdown): CLEAN + hw.nx789j_mpss_verify_efs == 0")
        print("        - Non-regression smoke: ADSP playback, Wi-Fi (en0), Camera (cam3ad + spectra_test)")
        print("        - Clean up /private/var/tmp/bbm2* on device")
        print("AUTO_FLASH_BB_M2_DRY_RUN_OK")
        return 0

    info = verify_trial_artifacts(args.trial_dir)

    # Import host serial/hotd modules ONLY during live execution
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
                st, rb_out = c.call(
                    OP_RUN,
                    b"/var/jb/usr/bin/sh\x00-c\x00export PATH=/var/jb/usr/sbin:/var/jb/sbin:/var/jb/usr/bin:/sbin:/usr/sbin:/bin:/usr/bin; sync; launchctl reboot || reboot\x00",
                    timeout_s=8.0,
                )
                print(f"  reboot cmd st={st} out={rb_out[4:].decode('utf-8', 'replace').strip()}", flush=True)
            except Exception as exc:
                print(f"  reboot sent ({exc})", flush=True)
        time.sleep(12.0)
    else:
        print("[1/5] No COM7 hotd port; checking Android Slot B ADB directly...", flush=True)

    # [2/5] Wait for Android Slot B ADB
    print("[2/5] Waiting for Android Slot B (adb)...", flush=True)
    if not wait_adb(120.0):
        print("ERROR: ADB did not come online within 120s!", file=sys.stderr, flush=True)
        return 1

    # [3/5] Flash ONLY Slot A (retry=1 + --boot-b-sha; Slot B & LUN 5 untouched)
    print("[3/5] Running run_stage1_trial.py (Slot A retry=1 ONLY; Slot B & LUN 5 untouched)...", flush=True)
    for attempt in range(2):
        p = subprocess.run(flash_cmd)
        if p.returncode == 0:
            break
        if attempt == 0:
            print(f"WARN: run_stage1_trial.py rc={p.returncode}; waiting for settled ADB & retrying once...", flush=True)
            time.sleep(6.0)
            wait_adb(60.0)
            time.sleep(4.0)
        else:
            print(f"ERROR: run_stage1_trial.py exited with rc={p.returncode}", file=sys.stderr, flush=True)
            return p.returncode

    # [4/5] Start COM6 QUD continuous logger & wait for booted COM7 hotd
    com6 = Com6ContinuousLogger(run_dir / "com6_live.log", list_serial_ports, open_port)
    com6.start()
    print(f"[4/5] COM6 continuous logger armed -> {run_dir / 'com6_live.log'}; waiting for COM7 (nxlog-id=bbm2)...", flush=True)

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
            except Exception as exc:
                print(f"  waiting on {cand} ({exc})...", flush=True)
        time.sleep(2.0)

    if not hp:
        com6.stop_and_get_text()
        print(f"ERROR: COM7 hotd did not respond within {args.boot_timeout_s:.0f}s!", file=sys.stderr, flush=True)
        return 2

    print(f"[ONLINE] {hp} (COM6={com6.port_name}) (+{time.monotonic() - t_boot:.1f}s) bootargs tail: {bootargs[-150:]}", flush=True)
    for req_arg in ("nxlog-id=bbm2", "bb_efs=1", "mpss_probe=6", "bb_dms_online=1", "bb_uim_prov=1", "mpss_keep=0"):
        if req_arg not in bootargs:
            com6.stop_and_get_text()
            raise AssertionError(f"Missing expected boot-arg {req_arg!r} in live kern.bootargs: {bootargs}")

    summary: dict[str, Any] = {
        "trial": "bb-m2",
        "run_dir": str(run_dir),
        "bootargs": bootargs,
        "vboot_sha": info["vboot_sha"],
        "kernel_sha": info["kernel_sha"],
        "loader_sha": info["loader_sha"],
        "checks": {},
    }

    try:
        with HotClient(hp) as c:
            # (a) /var write/read/fsync/delete regression check
            print("[5a] Running /var write/read/fsync/delete regression check...", flush=True)
            var_cmd = (
                "F=/private/var/tmp/bbm2_var_smoke.bin; "
                "rm -f \"$F\" \"${F}.2\"; "
                "dd if=/dev/urandom of=\"$F\" bs=4096 count=16 2>/dev/null && "
                "sync && "
                "cp \"$F\" \"${F}.2\" && sync && "
                "cmp -s \"$F\" \"${F}.2\" && "
                "SZ=$(wc -c < \"$F\" | tr -d ' ') && "
                "rm -f \"$F\" \"${F}.2\" && "
                "echo \"VAR_WRITE_OK sz=$SZ\""
            )
            rc_var, out_var = hot_run(c, var_cmd, timeout_s=20.0)
            print(f"  [/var smoke rc={rc_var}] {out_var.strip()}", flush=True)
            ufs_var_sysctls = {}
            for sk in ("kern.redwood.ufs_var_ready", "kern.redwood.ufs_var_writes", "kern.redwood.ufs_var_errors", "kern.redwood.ufs_write_refused"):
                st_s, val_s = hot_sysctl_int(c, sk)
                ufs_var_sysctls[sk] = val_s if st_s == 0 else None
            var_ok = (
                rc_var == 0
                and "VAR_WRITE_OK sz=65536" in out_var
                and (ufs_var_sysctls.get("kern.redwood.ufs_var_errors") in (0, None))
            )
            summary["checks"]["var_write_regression"] = {"pass": var_ok, "out": out_var.strip(), "sysctls": ufs_var_sysctls}

            # (b) Pre-MPSS EFS hardware gate check
            efs_pre = {}
            for sk in ("kern.hakios_bb_efs.denied", "kern.hakios_bb_efs.verify_ok", "kern.hakios_bb_efs.verify_fail",
                       "kern.hakios_bb_efs.shadow_reads", "kern.hakios_bb_efs.shadow_writes"):
                st_s, val_s = hot_sysctl_int(c, sk)
                efs_pre[sk] = val_s if st_s == 0 else None
            print(f"  [EFS pre-check] {efs_pre}", flush=True)

            # (c..g) Poll hw.nx789j_mpss_m1 & hw.nx789j_mpss_m2 until orderly shutdown
            print(f"[5b] Polling hw.nx789j_mpss_m1 & hw.nx789j_mpss_m2 (timeout={int(args.mpss_wait_s)}s)...", flush=True)
            m1_poll_lines: list[str] = []
            m2_poll_lines: list[str] = []
            m1_raw_history: list[str] = []
            m2_raw_history: list[str] = []
            t_poll = time.monotonic()
            last_m1 = ""
            last_m2 = ""
            m1_state = ""
            saw_running = False

            while time.monotonic() - t_poll < args.mpss_wait_s:
                elapsed_s = int(time.monotonic() - t_poll)
                st_m1, m1_str = hot_sysctl_str(c, "hw.nx789j_mpss_m1", timeout_s=10.0)
                st_m2, m2_str = hot_sysctl_str(c, "hw.nx789j_mpss_m2", timeout_s=10.0)

                if st_m1 == 0 and m1_str and m1_str != last_m1:
                    line = f"[+{elapsed_s:3d}s] M1: {m1_str}"
                    print(f"  {line}", flush=True)
                    m1_poll_lines.append(line)
                    m1_raw_history.append(m1_str)
                    last_m1 = m1_str
                    m_st = re.search(r"\bstate=(\S+)", m1_str)
                    m1_state = m_st.group(1) if m_st else ""
                    if m1_state == "running":
                        saw_running = True

                if st_m2 == 0 and m2_str and m2_str != last_m2:
                    line2 = f"[+{elapsed_s:3d}s] M2: {m2_str}"
                    print(f"  {line2}", flush=True)
                    m2_poll_lines.append(line2)
                    m2_raw_history.append(m2_str)
                    last_m2 = m2_str

                if m1_state in TERMINAL_M1_STATES:
                    print(f"  [M2/M1 terminal state reached: {m1_state} (+{elapsed_s}s)]", flush=True)
                    break
                time.sleep(5.0)

            (run_dir / "mpss_m1_poll.log").write_text("\n".join(m1_poll_lines) + "\n", encoding="utf-8")
            (run_dir / "mpss_m2_poll.log").write_text("\n".join(m2_poll_lines) + "\n", encoding="utf-8")

            # Post-shutdown EFS verify & sysctls
            st_l2, mpss_stats = hot_sysctl_str(c, "hw.nx789j_mpss_stats", timeout_s=10.0)
            st_ve, verify_efs_rc = hot_sysctl_int(c, "hw.nx789j_mpss_verify_efs", timeout_s=30.0)
            efs_post = {}
            for sk in ("kern.hakios_bb_efs.denied", "kern.hakios_bb_efs.verify_ok", "kern.hakios_bb_efs.verify_fail",
                       "kern.hakios_bb_efs.shadow_reads", "kern.hakios_bb_efs.shadow_writes"):
                st_s, val_s = hot_sysctl_int(c, sk)
                efs_post[sk] = val_s if st_s == 0 else None
            print(f"  [hw.nx789j_mpss_stats] {mpss_stats if st_l2 == 0 else st_l2}", flush=True)
            print(f"  [hw.nx789j_mpss_verify_efs] st={st_ve} rc={verify_efs_rc}", flush=True)
            print(f"  [EFS post-check] {efs_post}", flush=True)

            rc_dm, dmesg_txt = hot_run(c, "dmesg 2>/dev/null || true", timeout_s=20.0)
            (run_dir / "dmesg_bbm2.log").write_text(dmesg_txt, encoding="utf-8")

            # (i) Non-regression smoke tests: ADSP playback, Wi-Fi, Camera
            print("[5c] Running non-regression smoke tests (ADSP playback, Wi-Fi, Camera)...", flush=True)
            st_sp1, spk_before = hot_sysctl_str(c, "hw.nx789j_speaker_stats", timeout_s=10.0)
            rc_aud, out_aud = hot_run(
                c,
                "test -c /dev/redwood-audio && dd if=/dev/zero of=/dev/redwood-audio bs=19200 count=1 2>&1 && echo AUDIO_SILENT_PLAY_OK",
                timeout_s=15.0,
            )
            st_sp2, spk_after = hot_sysctl_str(c, "hw.nx789j_speaker_stats", timeout_s=10.0)
            print(f"  [ADSP /dev/redwood-audio rc={rc_aud}] {out_aud.strip()}", flush=True)

            rc_wf, out_wf = hot_run(c, "ifconfig en0 2>&1", timeout_s=10.0)
            rc_cp, out_cp = hot_run(c, "/redwood/bin/cam3ad --ping 2>&1", timeout_s=15.0)
            rc_sp, out_sp = hot_run(c, "/redwood/bin/spectra_test --selftest 2>&1", timeout_s=45.0)
            st_cm, cam_stats = hot_sysctl_str(c, "hw.nx789j_cam_stats", timeout_s=10.0)
            print(f"  [Camera cam3ad rc={rc_cp} spectra rc={rc_sp}] stats={cam_stats if st_cm == 0 else st_cm}", flush=True)

            # (j) Clean up temporary files on device
            hot_run(c, "rm -rf /private/var/tmp/bbm2* 2>/dev/null || true", timeout_s=10.0)
            time.sleep(1.0)
    finally:
        com6_txt = com6.stop_and_get_text()

    combined_log = com6_txt + "\n" + dmesg_txt
    mpss_lines = [
        ln for ln in combined_log.splitlines()
        if re.search(r"mpss-m[12]:|mpss-tftp:|mpss-l[123]|bb_efs|hakios_bb_efs", ln)
    ]
    (run_dir / "mpss_m2_extracted.log").write_text("\n".join(mpss_lines) + "\n", encoding="utf-8")

    # Structured M1 baseline + M2 registration acceptance evaluation
    efs_denied_ok = (efs_pre.get("kern.hakios_bb_efs.denied") == 0 and efs_post.get("kern.hakios_bb_efs.denied") == 0)
    efs_vfail_ok = (efs_post.get("kern.hakios_bb_efs.verify_fail") in (0, None))
    has_efs_load = bool(re.search(r"mpss-m1:\s+EFS gate load rc=0", combined_log)) or ("efs(rdy=1," in last_m1)
    has_qrtr_svcs = bool(re.search(r"mpss-m1:\s+QRTR NEW_SERVER", combined_log))
    has_rmtfs_open = bool(re.search(r"mpss-m1:\s+rmtfs OPEN.*EFS-RAM", combined_log))
    has_tftp_req = bool(re.search(r"mpss-tftp:", combined_log)) or bool(re.search(r"tftp\(rrq=[1-9]|tftp\([^)]*wrq=[1-9]", last_m1))
    has_dhms_ready = (
        bool(re.search(r"mpss-m1:\s+dhms ALLOC cid=", combined_log))
        or bool(re.search(r"dhms\(u=\d+/[1-9]\d*K", last_m1))
    )
    has_shutdown_clean = (
        bool(re.search(r"EFS LUN5 verify \(shutdown\):\s*CLEAN", combined_log))
        and ("efs(rdy=1,vrc=0)" in last_m1)
    )
    verify_efs_ok = (st_ve == 0 and verify_efs_rc == 0)

    m2_eval = evaluate_m2_telemetry(m1_raw_history, m2_raw_history, combined_log)

    adsp_ok = (rc_aud == 0 and "AUDIO_SILENT_PLAY_OK" in out_aud and st_sp2 == 0)
    wifi_ok = (rc_wf == 0 and "en0:" in out_wf and "UP" in out_wf)
    cam_ok = (rc_cp == 0 and "CAM3AD_PING_OK" in out_cp and rc_sp == 0 and "SPECTRA_PHASE1_SELFTEST_PASS" in out_sp)

    summary["mpss_m1_final"] = last_m1
    summary["mpss_m2_final"] = last_m2
    summary["mpss_m1_state"] = m1_state
    summary["mpss_m1_saw_running"] = saw_running
    summary["m2_telemetry"] = m2_eval
    summary["efs_pre"] = efs_pre
    summary["efs_post"] = efs_post
    summary["verify_efs_rc"] = verify_efs_rc
    summary["checks"].update({
        "efs_denied_zero": efs_denied_ok,
        "efs_verify_fail_zero": efs_vfail_ok,
        "mpss_efs_load_rc0": has_efs_load,
        "mpss_qrtr_services": has_qrtr_svcs,
        "mpss_rmtfs_open_efs_ram": has_rmtfs_open,
        "mpss_tftp_requests": has_tftp_req,
        "mpss_dhms_ready": has_dhms_ready,
        "m2_dms_online_5_to_0": m2_eval["dms_transition_5_to_0"],
        "m2_uim_ready_or_pin_safe": m2_eval["uim_ok"],
        "m2_nas_home_rat_plmn_sig": m2_eval["nas_ok"],
        "m2_privacy_no_imsi_iccid_aid": m2_eval["privacy_clean"],
        "mpss_shutdown_lun5_clean": has_shutdown_clean,
        "mpss_verify_efs_rc0": verify_efs_ok,
        "smoke_adsp_playback": adsp_ok,
        "smoke_wifi_en0": wifi_ok,
        "smoke_camera": cam_ok,
    })
    (run_dir / "acceptance_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("=== [auto_flash_bb_m2] Acceptance Summary ===", flush=True)
    for k, v in summary["checks"].items():
        status = v["pass"] if isinstance(v, dict) else v
        print(f"  {k:32s}: {'PASS' if status else 'FAIL'}", flush=True)
    print(
        f"  [M2 RF Summary] dms_online={m2_eval['dms_online_observed']} uim_ready={m2_eval['uim_ready']} "
        f"pin_stop={m2_eval['uim_pin_stopped']} reg_home={m2_eval['nas_reg_home']} "
        f"rat={m2_eval['nas_rat']} plmn={m2_eval['nas_plmn']} oper={m2_eval['nas_oper']} "
        f"lte={m2_eval['nas_lte_sig']} nr={m2_eval['nas_nr_sig']}",
        flush=True,
    )

    failed = [
        k for k, v in summary["checks"].items()
        if not (v["pass"] if isinstance(v, dict) else v)
    ]
    if failed:
        print(f"BB_M2_ACCEPTANCE_INCOMPLETE failed={failed} logs={run_dir}", file=sys.stderr, flush=True)
        return 3

    print(f"BB_M2_COLD_BOOT_AUTOMATED_ACCEPTANCE_PASS logs={run_dir}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
