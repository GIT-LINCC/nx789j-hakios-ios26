#!/usr/bin/env python3
"""Zero-write read-only live acceptance verifier for NX789J iOS 26 baseband userland.

Strictly READ-ONLY: NEVER writes sysctls, never mutates CarrierBundles or plists,
never kills/restarts CommCenter or abm-helper, never flashes, and never touches
boot_b / vendor_boot_b / LUN 5.

Validates live (or captured) NX789J baseband userland contracts against verbatim
`userland/inject_bb26.c` log lines (`/tmp/hakios_bb26.log`), `ps aux`, CrashReporter
listings, and optional `kern.bootargs`:
  - `hakios-bb: init proc=CommCenter pid=...`: parses active policy flags across
    Wave 1-8 (fake_boot, ap_media, no_reset_panic, no_esim, no_skywalk, sms_fb,
    no_pkt_flt, no_dual_sa, pdp_cap, no_emerg_ext) for the latest CommCenter PID
  - MobileGestalt parity: `HasBaseband=1` and `cellular-data=1`
  - Fake Boot & Reset Guard: `shouldBoot -> 0`, `shouldPanicOnBasebandReset -> 0`
  - No-eSIM / Vinyl alignment: `getProvisioningProfileSupport -> 0`,
    `supportedVinylSlotCount -> 0`
  - AP Media Stack (Belt #1 + Belt #2) & NoSkywalk:
    `ipt rtp guard armed`, `PSVoiceOnApUseSkywalk -> 0`, `patched IMSConfig plist`,
    `aliased RTPManager::m_controllers[Baseband(2)] -> AVCRTPStackController`,
    and zero fail-closed prologue/layout mismatch errors
  - Wave 6/7/8 overrides: `getPacketFilteringVersion -> 0`,
    `supportsSimultaneousNRStandaloneInDualSIMMode -> 0`,
    `supportedPDPContextCount -> 4` (matching `pdp_cap`),
    `supportsEmergencyQMIExtensions -> 0` (when `no_emerg_ext=1`)
  - Live process liveness & PID parity (`CommCenter` non-zombie matching latest init PID)
  - Zero CrashReporter `.ips`/`.crash` entries for `CommCenter` / `abm-helper`
  - Zero forbidden Wave 6/7/8 `kern.bootargs` tokens

Emits strict JSON (`schema="nx789j.bb_userland.verify.v1"`, `readonly=true`, zero PII).
Exit codes: `0` on PASS, `1` on FAIL.

Modes:
  --offline-fixture <all|boot-ready|ims-ready|volte-active|wave7-compat|
                     fault-prologue|fault-skywalk|fault-pdp-cap|fault-emerg-ext|
                     fault-crash|fault-pid-mismatch|fault-bootarg>
  --stdin [--expect-profile PROFILE] [--json-out PATH]
  --bundle-file PATH | --log-file/--ps-file/--crash-file/--bootargs-file
  --com7 COM7 [--hot-py PATH] [--expect-profile PROFILE] [--timeout 15]
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

VERIFY_SCHEMA = "nx789j.bb_userland.verify.v1"

VALID_PROFILES = (
    "any",
    "boot-ready",
    "ims-ready",
    "volte-active",
    "wave7-compat",
)

ALL_FIXTURES = (
    "all",
    "boot-ready",
    "ims-ready",
    "volte-active",
    "wave7-compat",
    "fault-prologue",
    "fault-skywalk",
    "fault-pdp-cap",
    "fault-emerg-ext",
    "fault-crash",
    "fault-pid-mismatch",
    "fault-bootarg",
)

# Strictly read-only commands used in --com7 mode (enforced by whitelist + token guard).
READONLY_LOG_CMD = "cat /tmp/hakios_bb26.log 2>/dev/null || true"
READONLY_PS_CMD = "ps aux | grep -E '[C]ommCenter|[a]bm-helper' || true"
READONLY_CRASH_CMD = (
    "ls -1t /var/mobile/Library/Logs/CrashReporter /Library/Logs/CrashReporter 2>/dev/null "
    "| grep -iE '(CommCenter|abm-helper)' | head -n 20 || true"
)
READONLY_BOOTARGS_CMD = "sysctl -n kern.bootargs 2>/dev/null || true"

ALLOWED_READONLY_COM7_CMDS = frozenset({
    READONLY_LOG_CMD,
    READONLY_PS_CMD,
    READONLY_CRASH_CMD,
    READONLY_BOOTARGS_CMD,
})

FORBIDDEN_WRITE_TOKENS = (
    "sysctl -w",
    "nvram ",
    "kill ",
    "killall",
    "pkill",
    "launchctl",
    "reboot",
    "halt",
    "shutdown",
    "rm ",
    "mv ",
    "cp ",
    "dd ",
    "chmod",
    "chown",
    "fastboot",
    "flash",
    " >",
    ">>",
    "tee ",
    "plutil",
    "defaults write",
)

FORBIDDEN_BOOTARG_KEYS = (
    "bb_sms_fallback",
    "bb_pkt_filter",
    "bb_dsds_dual_sa",
    "bb_pdp_count",
    "bb_emerg_qmi_ext",
)

CRASH_PROC_RE = re.compile(
    r"(?:CommCenter|abm-helper).*\.(?:ips|crash)(?:\.synced)?$",
    re.I,
)

INIT_RE = re.compile(r"^hakios-bb:\s+init\s+(.+)$")
MG_RE = re.compile(r"^hakios-bb:\s+mg\s+HasBaseband=(\d+)\s+cellular-data=(\d+)\s*$")
SKYWALK_RE = re.compile(
    r"^hakios-bb:\s+PSVoiceOnApUseSkywalk\s+(\d+)\s*->\s*(\d+)\s+\(once=(-?\d+)\s+flag=(\d+)->(\d+)\s+addr=(0x[0-9a-fA-F]+)\)\s*$"
)
CAP_BOOL_RE = re.compile(
    r"^hakios-bb:\s+(capabilities::[A-Za-z0-9_:]+)\s+(\d+)\s*->\s*(\d+)\s+\(flag=(0x[0-9a-fA-F]+)\s+guard=(0x[0-9a-fA-F]+)\)\s*$"
)
CAP_SCALAR_RE = re.compile(
    r"^hakios-bb:\s+(capabilities::[A-Za-z0-9_:]+)\s+(\d+)\s*->\s*(\d+)\s+\(val=(0x[0-9a-fA-F]+)\s+width=(\d+)\s+guard=(0x[0-9a-fA-F]+)\)\s*$"
)
IMS_PATCH_RE = re.compile(
    r"^hakios-bb:\s+patched\s+IMSConfig\s+plist\s+\(src=([^\s)]+)\s+count=(\d+)(?:\s+ap=(\d+)\s+sms_fb=(\d+))?\)\s*$"
)
VERIFY_SKIP_RE = re.compile(
    r"^hakios-bb:\s+skip\s+IMSConfig\s+patch\s+during\s+CarrierBundle\s+verify\s+\(src=([^\s)]+)\s+depth=(\d+)\s+count=(\d+)\)\s*$"
)
SHOULD_AP_RE = re.compile(
    r"^hakios-bb:\s+shouldUseAPMediaStack\(wifi=(\d+)\s+apOnly=(\d+)\s+cs=(\d+)\)\s*->\s*(\d+)\s+\(count=(\d+)\)\s*$"
)
IPT_ARMED_RE = re.compile(
    r"^hakios-bb:\s+ipt\s+rtp\s+guard\s+armed\s+\(queue_slot=(0x[0-9a-fA-F]+)\s+mgr_slot=(0x[0-9a-fA-F]+)\s+span=(0x[0-9a-fA-F]+)\s+rel=(\d+)\)\s*$"
)
RTP_ALIAS_RE = re.compile(
    r"^hakios-bb:\s+aliased\s+RTPManager::m_controllers\[Baseband\(2\)\]\s*->\s*AVCRTPStackController\s+\(status=(\d+)\s+rtp=(0x[0-9a-fA-F]+)\s+avc=(0x[0-9a-fA-F]+)\s+prev_qmi=(0x[0-9a-fA-F]+)\s+released=(\d+)\)\s*$"
)

FAIL_CLOSED_PATTERNS = (
    "prologue mismatch",
    "layout mismatch",
    "guard uninitialized",
    "slot span invalid",
    "symbols unavailable",
    "unsupported scalar width",
    "buffer too small",
    "refusing unsafe write",
)


def assert_readonly_command(cmd: str, *, enforce_whitelist: bool = True) -> None:
    """Reject any command not in the strict read-only whitelist or containing write tokens."""
    stripped = cmd.strip()
    if enforce_whitelist and stripped not in ALLOWED_READONLY_COM7_CMDS:
        raise RuntimeError(f"Refusing non-whitelisted COM7 command: {cmd}")
    low = f" {stripped.lower()} "
    sanitized = re.sub(r"2>/dev/null", "", low)
    for tok in FORBIDDEN_WRITE_TOKENS:
        if tok in sanitized:
            raise RuntimeError(f"Refusing non-readonly command (matched {tok!r}): {cmd}")


def _parse_int(val: str, base: int = 10) -> Optional[int]:
    try:
        return int(val, base)
    except ValueError:
        return None


def _extract_latest_commcenter_session(lines: Sequence[str]) -> Tuple[List[str], int]:
    """Slice `/tmp/hakios_bb26.log` from the latest `init proc=CommCenter` line onward.

    Returns (session_lines, commcenter_init_count). Also tracks whether non-CommCenter
    lines (such as `abm-helper` init) appeared without corrupting the CommCenter session.
    """
    cc_starts: List[int] = []
    for idx, raw in enumerate(lines):
        s = raw.strip()
        m = INIT_RE.match(s)
        if m:
            kv = dict(tok.split("=", 1) for tok in m.group(1).split() if "=" in tok)
            if kv.get("proc") == "CommCenter":
                cc_starts.append(idx)
    if not cc_starts:
        return [ln.strip() for ln in lines if ln.strip()], 0

    start = cc_starts[-1]
    out: List[str] = []
    in_other_proc = False
    for raw in lines[start:]:
        s = raw.strip()
        if not s:
            continue
        m = INIT_RE.match(s)
        if m:
            kv = dict(tok.split("=", 1) for tok in m.group(1).split() if "=" in tok)
            proc = kv.get("proc")
            if proc == "CommCenter":
                in_other_proc = False
                out.append(s)
            else:
                # Ignore interleaved abm-helper init + its immediate capability lines?
                # abm-helper only runs fake_boot/reset/no_esim in its own process, never ap_media/Wave6-8.
                in_other_proc = True
            continue
        if in_other_proc:
            # Once CommCenter emits IMSConfig/shouldUseAP/RTP/Skywalk/Wave6-8 lines, resume attribution.
            if any(k in s for k in ("IMSConfig", "shouldUseAPMediaStack", "RTPManager", "PSVoiceOnApUseSkywalk", "ipt rtp guard")):
                in_other_proc = False
                out.append(s)
            continue
        out.append(s)
    return out, len(cc_starts)


def parse_bb26_log(text: str) -> Dict[str, Any]:
    """Parse `/tmp/hakios_bb26.log` (latest CommCenter session) with zero PII."""
    raw_lines = text.splitlines()
    session_lines, cc_init_count = _extract_latest_commcenter_session(raw_lines)

    init_kv: Dict[str, Any] = {}
    abm_init_seen = False
    for raw in raw_lines:
        m = INIT_RE.match(raw.strip())
        if m and "proc=abm-helper" in m.group(1):
            abm_init_seen = True

    mg: Dict[str, Optional[int]] = {"has_baseband": None, "cellular_data": None}
    skywalk: Dict[str, Any] = {"present": False, "before": None, "after": None, "flag_after": None}
    caps: Dict[str, Dict[str, Any]] = {}
    ipt_guard: Dict[str, Any] = {"armed": False, "span": None, "rel": None}
    rtp_alias: Dict[str, Any] = {"aliased": False, "status": None, "released": None}
    ims_patches: Dict[str, Any] = {"count": 0, "ap_count": 0, "sms_fb_max": 0, "sources": []}
    verify_skips = 0
    should_ap_calls: List[Dict[str, int]] = []
    fail_closed_warnings: List[str] = []

    for line in session_lines:
        low = line.lower()
        for pat in FAIL_CLOSED_PATTERNS:
            if pat in low:
                fail_closed_warnings.append(pat)

        m = INIT_RE.match(line)
        if m:
            for tok in m.group(1).split():
                if "=" not in tok:
                    continue
                k, v = tok.split("=", 1)
                if k == "proc":
                    init_kv[k] = v
                else:
                    iv = _parse_int(v)
                    init_kv[k] = iv if iv is not None else v
            continue

        m = MG_RE.match(line)
        if m:
            mg["has_baseband"] = int(m.group(1))
            mg["cellular_data"] = int(m.group(2))
            continue

        m = SKYWALK_RE.match(line)
        if m:
            skywalk = {
                "present": True,
                "before": int(m.group(1)),
                "after": int(m.group(2)),
                "once": int(m.group(3)),
                "flag_before": int(m.group(4)),
                "flag_after": int(m.group(5)),
            }
            continue

        m = CAP_BOOL_RE.match(line)
        if m:
            caps[m.group(1)] = {
                "before": int(m.group(2)),
                "after": int(m.group(3)),
                "width": 1,
                "kind": "bool",
            }
            continue

        m = CAP_SCALAR_RE.match(line)
        if m:
            caps[m.group(1)] = {
                "before": int(m.group(2)),
                "after": int(m.group(3)),
                "width": int(m.group(5)),
                "kind": "scalar",
            }
            continue

        m = IPT_ARMED_RE.match(line)
        if m:
            ipt_guard = {
                "armed": True,
                "span": int(m.group(3), 16),
                "rel": int(m.group(4)),
            }
            continue

        m = RTP_ALIAS_RE.match(line)
        if m:
            rtp_alias = {
                "aliased": True,
                "status": int(m.group(1)),
                "released": int(m.group(5)),
            }
            continue

        m = IMS_PATCH_RE.match(line)
        if m:
            src = m.group(1)
            cnt = int(m.group(2))
            ap = int(m.group(3)) if m.group(3) is not None else 1
            sms_fb = int(m.group(4)) if m.group(4) is not None else 0
            ims_patches["count"] = max(ims_patches["count"], cnt)
            if ap == 1:
                ims_patches["ap_count"] += 1
            ims_patches["sms_fb_max"] = max(ims_patches["sms_fb_max"], sms_fb)
            if src not in ims_patches["sources"]:
                ims_patches["sources"].append(src)
            continue

        m = VERIFY_SKIP_RE.match(line)
        if m:
            verify_skips = max(verify_skips, int(m.group(3)))
            continue

        m = SHOULD_AP_RE.match(line)
        if m:
            should_ap_calls.append({
                "wifi": int(m.group(1)),
                "ap_only": int(m.group(2)),
                "cs": int(m.group(3)),
                "ret": int(m.group(4)),
            })
            continue

    return {
        "present": bool(init_kv),
        "commcenter_init_count": cc_init_count,
        "abm_helper_init_seen": abm_init_seen,
        "init": init_kv,
        "mobilegestalt": mg,
        "skywalk": skywalk,
        "capabilities": caps,
        "ipt_guard": ipt_guard,
        "rtp_alias": rtp_alias,
        "ims_patches": ims_patches,
        "verify_guard_skips": verify_skips,
        "should_ap_calls": should_ap_calls,
        "fail_closed_warnings": fail_closed_warnings,
    }


def parse_ps_output(text: str) -> Dict[str, Any]:
    """Detect live `CommCenter` and `abm-helper` processes and zombie states from `ps aux`."""
    procs: Dict[str, List[Dict[str, Any]]] = {"CommCenter": [], "abm-helper": []}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("USER ") or "grep " in line:
            continue
        parts = line.split(None, 10)
        if len(parts) < 11:
            continue
        pid = _parse_int(parts[1])
        stat = parts[7]
        cmd = parts[10]
        if pid is None:
            continue
        base_exe = cmd.split()[0].rsplit("/", 1)[-1]
        entry = {"pid": pid, "stat": stat, "zombie": stat.upper().startswith("Z")}
        if base_exe == "CommCenter":
            procs["CommCenter"].append(entry)
        elif base_exe == "abm-helper":
            procs["abm-helper"].append(entry)

    cc_pids = [p["pid"] for p in procs["CommCenter"] if not p["zombie"]]
    return {
        "present": bool(text.strip()),
        "commcenter_alive": bool(cc_pids),
        "commcenter_pids": cc_pids,
        "abm_helper_alive": any(not p["zombie"] for p in procs["abm-helper"]),
        "zombies": [
            f"{k}:{p['pid']}"
            for k, plist in procs.items()
            for p in plist
            if p["zombie"]
        ],
    }


def parse_crash_list(text: str) -> List[str]:
    """Extract CommCenter / abm-helper `.ips` / `.crash` filenames from CrashReporter listing."""
    hits: List[str] = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("["):
            continue
        name = s.rsplit("/", 1)[-1]
        if CRASH_PROC_RE.search(name):
            hits.append(name)
    return hits


def parse_bootargs_audit(text: str) -> Dict[str, Any]:
    """Verify zero forbidden Wave 6/7/8 boot-arg tokens appear in `kern.bootargs`."""
    raw = text.strip()
    if raw.startswith("kern.bootargs:"):
        raw = raw.split(":", 1)[1].strip()
    tokens = raw.split() if raw else []
    found_forbidden: List[str] = []
    for tok in tokens:
        key = tok.split("=", 1)[0]
        if key in FORBIDDEN_BOOTARG_KEYS and key not in found_forbidden:
            found_forbidden.append(key)
    return {
        "present": bool(raw),
        "token_count": len(tokens),
        "forbidden_tokens": found_forbidden,
    }


def split_combined_bundle(text: str) -> Dict[str, str]:
    """Split a combined `--stdin` or bundle text into log/ps/crashes/bootargs sections."""
    sections: Dict[str, List[str]] = {"log": [], "ps": [], "crashes": [], "bootargs": []}
    cur: Optional[str] = None
    header_map = {
        "[LOG]": "log",
        "[LOGS]": "log",
        "[BB26_LOG]": "log",
        "[PS]": "ps",
        "[CRASHES]": "crashes",
        "[CRASH]": "crashes",
        "[BOOTARGS]": "bootargs",
    }
    for raw in text.splitlines():
        s = raw.strip()
        if s.upper() in header_map:
            cur = header_map[s.upper()]
            continue
        if cur is not None:
            sections[cur].append(raw)
            continue
        # Headerless auto-routing
        if s.startswith("hakios-bb:"):
            sections["log"].append(raw)
        elif s.startswith("kern.bootargs:") or any(k in s for k in ("bb_fake_boot=", "bb_ap_media=", "serial=", "debug=")) and "hakios-bb:" not in s and len(s.split(None, 10)) < 11:
            sections["bootargs"].append(raw)
        elif CRASH_PROC_RE.search(s.rsplit("/", 1)[-1]) and len(s.split()) == 1:
            sections["crashes"].append(raw)
        elif len(s.split(None, 10)) >= 11 and _parse_int(s.split(None, 10)[1]) is not None:
            sections["ps"].append(raw)
    return {k: "\n".join(v) for k, v in sections.items()}


def verify_bb_userland_live(
    log_text: str,
    ps_text: str = "",
    crash_text: str = "",
    bootargs_text: str = "",
    expect_profile: str = "any",
    require_ps: bool = True,
) -> Dict[str, Any]:
    """Evaluate all read-only NX789J baseband userland invariants and emit strict JSON verdict."""
    if expect_profile not in VALID_PROFILES:
        raise ValueError(f"Unknown profile {expect_profile!r}; expected one of {VALID_PROFILES}")

    log = parse_bb26_log(log_text)
    ps = parse_ps_output(ps_text)
    crashes = parse_crash_list(crash_text)
    ba = parse_bootargs_audit(bootargs_text)

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    init = log["init"]
    caps = log["capabilities"]

    # 1. Core constructor init & MobileGestalt
    _chk(
        "bb26_commcenter_init_present",
        bool(log["present"] and init.get("proc") == "CommCenter" and isinstance(init.get("pid"), int)),
        f"proc={init.get('proc')} pid={init.get('pid')} init_count={log['commcenter_init_count']}",
    )
    _chk(
        "bb26_zero_fail_closed_warnings",
        len(log["fail_closed_warnings"]) == 0,
        f"warnings={log['fail_closed_warnings'][:5]}",
    )
    mg = log["mobilegestalt"]
    _chk(
        "bb26_mobilegestalt_ready",
        mg["has_baseband"] == 1 and mg["cellular_data"] == 1,
        f"HasBaseband={mg['has_baseband']} cellular_data={mg['cellular_data']}",
    )

    # 2. Fake boot, reset-panic guard & no-eSIM alignment
    if init.get("fake_boot") == 1:
        sb = caps.get("capabilities::abs::shouldBoot")
        _chk("cap_should_boot_zero", bool(sb and sb["after"] == 0), f"entry={sb}")
    if init.get("no_reset_panic") == 1:
        sp = caps.get("capabilities::abs::shouldPanicOnBasebandReset")
        _chk("cap_no_panic_on_reset", bool(sp and sp["after"] == 0), f"entry={sp}")
    if init.get("no_esim") == 1:
        pp = caps.get("capabilities::ct::getProvisioningProfileSupport")
        vs = caps.get("capabilities::ct::supportedVinylSlotCount")
        _chk(
            "cap_no_esim_vinyl_zero",
            bool(pp and pp["after"] == 0 and pp["width"] == 4 and vs and vs["after"] == 0 and vs["width"] == 8),
            f"prov={pp} vinyl={vs}",
        )

    # 3. AP Media Stack & NoSkywalk
    if init.get("no_skywalk") == 1:
        sw = log["skywalk"]
        _chk(
            "skywalk_disabled",
            bool(sw["present"] and sw["after"] == 0),
            f"before={sw.get('before')} after={sw.get('after')} flag_after={sw.get('flag_after')}",
        )
    if init.get("ap_media") == 1:
        ig = log["ipt_guard"]
        _chk(
            "ipt_rtp_guard_armed",
            bool(ig["armed"] and ig["span"] == 0x20 and ig["rel"] == 1),
            f"armed={ig['armed']} span={hex(ig['span']) if ig['span'] is not None else None} rel={ig['rel']}",
        )

    # 4. Wave 6 capability overrides
    if init.get("no_pkt_flt") == 1:
        pf = caps.get("capabilities::radio::getPacketFilteringVersion")
        _chk(
            "wave6_pkt_filter_disabled",
            bool(pf and pf["after"] == 0 and pf["width"] == 4),
            f"entry={pf}",
        )
    if init.get("no_dual_sa") == 1:
        dsa = caps.get("capabilities::ct::supportsSimultaneousNRStandaloneInDualSIMMode")
        _chk(
            "wave6_dsds_dual_sa_disabled",
            bool(dsa and dsa["after"] == 0 and dsa["width"] == 1),
            f"entry={dsa}",
        )

    # 5. Wave 7 PDP context slot alignment (10 -> 4)
    pdp_cap = init.get("pdp_cap")
    if isinstance(pdp_cap, int) and pdp_cap > 0:
        pdp_ov = caps.get("capabilities::ct::supportedPDPContextCount")
        _chk(
            "wave7_pdp_count_aligned",
            bool(pdp_ov and pdp_ov["after"] == pdp_cap and pdp_ov["width"] == 8 and 1 <= pdp_cap <= 10),
            f"init_pdp_cap={pdp_cap} override={pdp_ov}",
        )

    # 6. Wave 8 Emergency QMI extensions override (1 -> 0)
    no_emerg_ext = init.get("no_emerg_ext")
    if no_emerg_ext == 1:
        ee = caps.get("capabilities::ct::supportsEmergencyQMIExtensions")
        _chk(
            "wave8_emerg_qmi_ext_disabled",
            bool(ee and ee["after"] == 0 and ee["width"] == 1),
            f"entry={ee}",
        )
    elif expect_profile in ("boot-ready", "ims-ready", "volte-active"):
        _chk(
            "wave8_emerg_qmi_ext_present",
            False,
            f"no_emerg_ext missing or disabled in init (got {no_emerg_ext}); use --expect-profile wave7-compat for pre-Wave8 logs",
        )

    # 7. Profile-specific runtime checks (IMSConfig + RTP alias + shouldUseAPMediaStack)
    if expect_profile in ("ims-ready", "volte-active"):
        ip = log["ims_patches"]
        _chk(
            "profile_ims_config_patched",
            ip["count"] >= 1 and ip["ap_count"] >= 1,
            f"count={ip['count']} ap_count={ip['ap_count']} sms_fb_max={ip['sms_fb_max']} sources={ip['sources']}",
        )
        if init.get("sms_fb") == 1:
            _chk(
                "profile_wave6_sms_fallback_applied",
                ip["sms_fb_max"] >= 1,
                f"sms_fb_max={ip['sms_fb_max']}",
            )
        ra = log["rtp_alias"]
        _chk(
            "profile_belt2_rtp_aliased",
            bool(ra["aliased"] and ra["status"] in (1, 2)),
            f"aliased={ra['aliased']} status={ra['status']} released={ra['released']}",
        )
    if expect_profile == "volte-active":
        non_cs_true = [c for c in log["should_ap_calls"] if c["cs"] == 0 and c["ret"] == 1]
        cs_bad = [c for c in log["should_ap_calls"] if c["cs"] == 1 and c["ret"] != 0]
        _chk(
            "profile_volte_should_use_ap_active",
            len(non_cs_true) >= 1 and len(cs_bad) == 0,
            f"non_cs_true={len(non_cs_true)} cs_bad={len(cs_bad)}",
        )
    if expect_profile == "wave7-compat":
        _chk(
            "profile_wave7_pdp_cap_4",
            pdp_cap == 4,
            f"pdp_cap={pdp_cap}",
        )

    # 8. Live process liveness & PID parity
    if require_ps or ps["present"]:
        _chk("proc_commcenter_alive", bool(ps["commcenter_alive"]), f"pids={ps['commcenter_pids']}")
        _chk("proc_zero_zombies", len(ps["zombies"]) == 0, f"zombies={ps['zombies']}")
        init_pid = init.get("pid")
        if isinstance(init_pid, int) and ps["commcenter_pids"]:
            _chk(
                "proc_commcenter_pid_matches_log",
                init_pid in ps["commcenter_pids"],
                f"log_pid={init_pid} live_pids={ps['commcenter_pids']}",
            )

    # 9. Zero CrashReporter `.ips` / `.crash`
    _chk("crashreporter_zero_bb_ips", len(crashes) == 0, f"count={len(crashes)} files={crashes[:5]}")

    # 10. Zero forbidden Wave 6/7/8 boot-args
    if ba["present"]:
        _chk(
            "bootargs_zero_forbidden_wave678_tokens",
            len(ba["forbidden_tokens"]) == 0,
            f"forbidden={ba['forbidden_tokens']} token_count={ba['token_count']}",
        )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "readonly": True,
        "profile": expect_profile,
        "checks_passed": passed,
        "checks_failed": failed,
        "failures": failures,
        "checks": checks,
        "parsed": {
            "log": log,
            "processes": {
                "commcenter_alive": ps["commcenter_alive"],
                "commcenter_pids": ps["commcenter_pids"],
                "abm_helper_alive": ps["abm_helper_alive"],
                "zombies": ps["zombies"],
            },
            "crashes": crashes,
            "bootargs": ba,
        },
    }


def _make_fixture(name: str) -> Tuple[str, str, str, str, str]:
    """Return (log, ps, crashes, bootargs, expect_profile) deterministic CI fixtures."""
    ps_ok = (
        "root   241  0.3  0.4 380000 18200 ??  Ss  02:00AM 0:01.05 /usr/libexec/abm-helper\n"
        "mobile 318  1.2  1.8 890000 64200 ??  Ss  02:00AM 0:11.40 /System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter\n"
    )
    bootargs_ok = "serial=3 debug=0x8 bb_fake_boot=1 bb_ap_media=1 bb_no_esim=1 bb_skywalk=0\n"

    abm_hdr = (
        "hakios-bb: init proc=abm-helper pid=241 fake_boot=1 ap_media=0 block_resets=0 no_reset_panic=1 "
        "no_esim=1 no_skywalk=0 sms_fb=0 no_pkt_flt=0 no_dual_sa=0 pdp_cap=0 no_emerg_ext=0\n"
        "hakios-bb: mg HasBaseband=1 cellular-data=1\n"
        "hakios-bb: capabilities::abs::shouldBoot 1 -> 0 (flag=0x1ed0aa4ca guard=0x1ed0aa560)\n"
    )
    cc_boot_w8 = (
        "hakios-bb: init proc=CommCenter pid=318 fake_boot=1 ap_media=1 block_resets=0 no_reset_panic=1 "
        "no_esim=1 no_skywalk=1 sms_fb=1 no_pkt_flt=1 no_dual_sa=1 pdp_cap=4 no_emerg_ext=1\n"
        "hakios-bb: mg HasBaseband=1 cellular-data=1\n"
        "hakios-bb: ipt rtp guard armed (queue_slot=0x280f64a60 mgr_slot=0x280f64a40 span=0x20 rel=1)\n"
        "hakios-bb: PSVoiceOnApUseSkywalk 0 -> 0 (once=0 flag=0->1 addr=0x2808a86d0)\n"
        "hakios-bb: capabilities::abs::shouldBoot 1 -> 0 (flag=0x1ed0aa4ca guard=0x1ed0aa560)\n"
        "hakios-bb: capabilities::abs::shouldPanicOnBasebandReset 1 -> 0 (flag=0x1ed0aa4ce guard=0x1ed0aa590)\n"
        "hakios-bb: capabilities::ct::getProvisioningProfileSupport 1 -> 0 (val=0x1ed0aaf94 width=4 guard=0x1ed0ab460)\n"
        "hakios-bb: capabilities::ct::supportedVinylSlotCount 1 -> 0 (val=0x1ed0ab170 width=8 guard=0x1ed0ab178)\n"
        "hakios-bb: capabilities::radio::getPacketFilteringVersion 3 -> 0 (val=0x1ed0ab988 width=4 guard=0x1ed0aba08)\n"
        "hakios-bb: capabilities::ct::supportsSimultaneousNRStandaloneInDualSIMMode 1 -> 0 (val=0x1ed0aaf1d width=1 guard=0x1ed0ab560)\n"
        "hakios-bb: capabilities::ct::supportedPDPContextCount 10 -> 4 (val=0x1ed0ab280 width=8 guard=0x1ed0ab288)\n"
        "hakios-bb: capabilities::ct::supportsEmergencyQMIExtensions 1 -> 0 (val=0x1ed0aaf0a width=1 guard=0x1ed0ab4c0)\n"
    )
    ims_lines = (
        "hakios-bb: skip IMSConfig patch during CarrierBundle verify (src=CFPropertyListCreateWithStream depth=1 count=1)\n"
        "hakios-bb: patched IMSConfig plist (src=dictAfterMergingPlistsAtPath count=1 ap=1 sms_fb=1)\n"
        "hakios-bb: aliased RTPManager::m_controllers[Baseband(2)] -> AVCRTPStackController (status=1 rtp=0x120040000 avc=0x120050100 prev_qmi=0x120050800 released=1)\n"
    )
    volte_lines = (
        "hakios-bb: shouldUseAPMediaStack(wifi=0 apOnly=0 cs=0) -> 1 (count=1)\n"
    )

    if name == "boot-ready":
        return abm_hdr + cc_boot_w8, ps_ok, "", bootargs_ok, "boot-ready"
    if name == "ims-ready":
        return abm_hdr + cc_boot_w8 + ims_lines, ps_ok, "", bootargs_ok, "ims-ready"
    if name == "volte-active":
        return abm_hdr + cc_boot_w8 + ims_lines + volte_lines, ps_ok, "", bootargs_ok, "volte-active"
    if name == "wave7-compat":
        w7_log = cc_boot_w8.replace(" no_emerg_ext=1", "").replace(
            "hakios-bb: capabilities::ct::supportsEmergencyQMIExtensions 1 -> 0 (val=0x1ed0aaf0a width=1 guard=0x1ed0ab4c0)\n",
            "",
        )
        return w7_log + ims_lines, ps_ok, "", bootargs_ok, "wave7-compat"
    if name == "fault-prologue":
        bad = cc_boot_w8.replace(
            "hakios-bb: capabilities::ct::supportedPDPContextCount 10 -> 4 (val=0x1ed0ab280 width=8 guard=0x1ed0ab288)\n",
            "hakios-bb: capabilities::ct::supportedPDPContextCount framed prologue mismatch at 0x1cde14468 (refusing unsafe write)\n",
        )
        return bad, ps_ok, "", bootargs_ok, "boot-ready"
    if name == "fault-skywalk":
        bad = cc_boot_w8.replace("PSVoiceOnApUseSkywalk 0 -> 0", "PSVoiceOnApUseSkywalk 1 -> 1")
        return bad, ps_ok, "", bootargs_ok, "boot-ready"
    if name == "fault-pdp-cap":
        bad = cc_boot_w8.replace("supportedPDPContextCount 10 -> 4", "supportedPDPContextCount 10 -> 10")
        return bad, ps_ok, "", bootargs_ok, "boot-ready"
    if name == "fault-emerg-ext":
        bad = cc_boot_w8.replace("supportsEmergencyQMIExtensions 1 -> 0", "supportsEmergencyQMIExtensions 1 -> 1")
        return bad, ps_ok, "", bootargs_ok, "boot-ready"
    if name == "fault-crash":
        return abm_hdr + cc_boot_w8 + ims_lines, ps_ok, "CommCenter-2026-12-07-055500.ips\n", bootargs_ok, "ims-ready"
    if name == "fault-pid-mismatch":
        return abm_hdr + cc_boot_w8, ps_ok.replace(" 318 ", " 999 "), "", bootargs_ok, "boot-ready"
    if name == "fault-bootarg":
        return abm_hdr + cc_boot_w8, ps_ok, "", bootargs_ok.strip() + " bb_pdp_count=4\n", "boot-ready"

    raise ValueError(f"Unknown fixture: {name}")


def run_offline_suite(fixture: str) -> Dict[str, Any]:
    if fixture != "all":
        log, ps, crashes, ba, prof = _make_fixture(fixture)
        return verify_bb_userland_live(log, ps, crashes, ba, expect_profile=prof)

    healthy_profiles = ("boot-ready", "ims-ready", "volte-active", "wave7-compat")
    profile_results: Dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0

    for name in healthy_profiles:
        log, ps, crashes, ba, prof = _make_fixture(name)
        res = verify_bb_userland_live(log, ps, crashes, ba, expect_profile=prof)
        profile_results[name] = {
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False

    neg_names = (
        "fault-prologue",
        "fault-skywalk",
        "fault-pdp-cap",
        "fault-emerg-ext",
        "fault-crash",
        "fault-pid-mismatch",
        "fault-bootarg",
    )
    neg_results: Dict[str, str] = {}
    for name in neg_names:
        log, ps, crashes, ba, prof = _make_fixture(name)
        res = verify_bb_userland_live(log, ps, crashes, ba, expect_profile=prof)
        caught = res["verdict"] == "FAIL"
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
        "profiles": profile_results,
        "negative_guards": neg_results,
    }


def _find_hot_py(explicit: Optional[str]) -> pathlib.Path:
    if explicit:
        p = pathlib.Path(explicit)
        if p.is_file():
            return p
        raise FileNotFoundError(f"Specified hot.py not found: {explicit}")
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    for cand in (repo_root / "scripts" / "hot.py", repo_root / "tools" / "hot.py", pathlib.Path("hot.py")):
        if cand.is_file():
            return cand
    raise FileNotFoundError("hot.py not found; pass --hot-py PATH or use --stdin / --bundle-file")


def _run_readonly_com7_cmd(hot_py: pathlib.Path, port: str, cmd: str, timeout_s: int) -> str:
    """Execute a strictly whitelisted read-only command via hot.py over COM7 (zero writes)."""
    assert_readonly_command(cmd, enforce_whitelist=True)
    proc = subprocess.run(
        [sys.executable, str(hot_py), "--port", port, "exec", cmd],
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    return (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")


def run_com7_live(
    port: str,
    hot_py_arg: Optional[str],
    expect_profile: str,
    timeout_s: int,
    transport_fn: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    """Read-only live capture over COM7 (or mock transport in CI)."""
    if transport_fn is None:
        hot_py = _find_hot_py(hot_py_arg)

        def _exec(cmd: str) -> str:
            return _run_readonly_com7_cmd(hot_py, port, cmd, timeout_s)
    else:
        def _exec(cmd: str) -> str:
            assert_readonly_command(cmd, enforce_whitelist=True)
            return transport_fn(cmd)

    log_out = _exec(READONLY_LOG_CMD)
    ps_out = _exec(READONLY_PS_CMD)
    crash_out = _exec(READONLY_CRASH_CMD)
    ba_out = _exec(READONLY_BOOTARGS_CMD)
    return verify_bb_userland_live(
        log_text=log_out,
        ps_text=ps_out,
        crash_text=crash_out,
        bootargs_text=ba_out,
        expect_profile=expect_profile,
        require_ps=True,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Zero-write read-only NX789J baseband userland verifier (nx789j.bb_userland.verify.v1)"
    )
    ap.add_argument("--offline-fixture", choices=ALL_FIXTURES, help="Run deterministic offline CI fixture suite")
    ap.add_argument("--stdin", action="store_true", help="Read combined telemetry stream from stdin")
    ap.add_argument("--bundle-file", type=pathlib.Path, help="Read combined telemetry stream from file")
    ap.add_argument("--log-file", type=pathlib.Path, help="Captured `/tmp/hakios_bb26.log` file")
    ap.add_argument("--ps-file", type=pathlib.Path, help="Captured `ps aux` output file")
    ap.add_argument("--crash-file", type=pathlib.Path, help="Captured CrashReporter listing file")
    ap.add_argument("--bootargs-file", type=pathlib.Path, help="Captured `sysctl -n kern.bootargs` file")
    ap.add_argument("--com7", help="Run strictly read-only live check via hot.py on COM port (e.g. COM7)")
    ap.add_argument("--hot-py", help="Path to hot.py for --com7 mode")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout seconds in --com7 mode (default: 15)")
    ap.add_argument("--expect-profile", choices=VALID_PROFILES, default="any", help="Expected baseband userland profile")
    ap.add_argument("--no-require-ps", action="store_true", help="Do not fail if ps output is omitted")
    ap.add_argument("--json-out", type=pathlib.Path, help="Write JSON verdict to file")
    args = ap.parse_args(argv)

    if args.offline_fixture:
        res = run_offline_suite(args.offline_fixture)
    elif args.com7:
        res = run_com7_live(args.com7, args.hot_py, args.expect_profile, args.timeout)
    elif args.stdin or args.bundle_file:
        raw = sys.stdin.read() if args.stdin else args.bundle_file.read_text(encoding="utf-8", errors="replace")
        sec = split_combined_bundle(raw)
        if args.log_file and args.log_file.exists():
            sec["log"] = args.log_file.read_text(encoding="utf-8", errors="replace")
        if args.ps_file and args.ps_file.exists():
            sec["ps"] = args.ps_file.read_text(encoding="utf-8", errors="replace")
        if args.crash_file and args.crash_file.exists():
            sec["crashes"] = args.crash_file.read_text(encoding="utf-8", errors="replace")
        if args.bootargs_file and args.bootargs_file.exists():
            sec["bootargs"] = args.bootargs_file.read_text(encoding="utf-8", errors="replace")
        res = verify_bb_userland_live(
            log_text=sec["log"],
            ps_text=sec["ps"],
            crash_text=sec["crashes"],
            bootargs_text=sec["bootargs"],
            expect_profile=args.expect_profile,
            require_ps=not args.no_require_ps,
        )
    elif args.log_file:
        log_t = args.log_file.read_text(encoding="utf-8", errors="replace") if args.log_file.exists() else ""
        ps_t = args.ps_file.read_text(encoding="utf-8", errors="replace") if (args.ps_file and args.ps_file.exists()) else ""
        crash_t = args.crash_file.read_text(encoding="utf-8", errors="replace") if (args.crash_file and args.crash_file.exists()) else ""
        ba_t = args.bootargs_file.read_text(encoding="utf-8", errors="replace") if (args.bootargs_file and args.bootargs_file.exists()) else ""
        res = verify_bb_userland_live(
            log_text=log_t,
            ps_text=ps_t,
            crash_text=crash_t,
            bootargs_text=ba_t,
            expect_profile=args.expect_profile,
            require_ps=(not args.no_require_ps) and bool(args.ps_file),
        )
    else:
        ap.error("Specify one of --offline-fixture, --stdin, --bundle-file, --log-file, or --com7")

    out_txt = json.dumps(res, indent=2, ensure_ascii=False)
    print(out_txt)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(out_txt + "\n", encoding="utf-8")
    return 0 if res["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
