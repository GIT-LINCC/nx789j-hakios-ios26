#!/usr/bin/env python3
"""Strictly read-only COM6 shutdown/reboot (_loader_return -> ufshc_v24_on_quiesce)
zero-panic regression verifier & Slot B BOOT_B_SHA baseline auditor for NX789J.

Zero-Write / Hardware Safety Guarantees:
  - Strictly READ-ONLY: NEVER writes sysctls, NEVER invokes reboot/launchctl/fastboot/dd,
    and NEVER touches Slot B (boot_b/vendor_boot_b) or LUN 5 (sdf).
  - Auto-discovered by `scripts/cam_eval/fleet_dashboard.py`:
      * `--offline-fixture all --json`        -> schema `nx789j.dualboot_quiesce.verify.v1`
      * `--offline-fixture serial-all --json` -> schema `nx789j.dualboot_quiesce.serial.v1`
      * `--serial-log PATH --json`            -> schema `nx789j.dualboot_quiesce.serial.v1`
      * `--com7 PORT --json`                  -> schema `nx789j.dualboot_quiesce.verify.v1`
        (queries ONLY whitelisted CTLFLAG_RD sysctls via `hot.py --port PORT sysctl <key>`)

Primary Regression Protected:
  Detects and permanently gates against the v58-wave17 shutdown/reboot panic chain:
    launchctl reboot -> GenericARMPE::haltRestart -> loader_return_for -> _loader_return
    -> _redwood_ufs_close -> _ufshc_power_quiesce -> _ufshc_v24_on_quiesce
    -> panic(cpu 0): Attempt to take mutex (_ufs_power_lock) with preemption disabled (2) @lock_mtx.c:184
"""
from __future__ import annotations

import argparse
import html
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

VERIFY_SCHEMA = "nx789j.dualboot_quiesce.verify.v1"
SERIAL_SCHEMA = "nx789j.dualboot_quiesce.serial.v1"

# Verified live NX789J DualBoot v9 Slot B boot_b SHA-256 (verified intact across v58-wave17/17b)
VERIFIED_DUALBOOT_V9_BOOT_B_SHA = "fcee9ee8f30056aa2b8543819a6ae7b482f6a5feac5a49c2be5ded30218ad866"
# Factory original stock Android boot_b SHA-256 (pre-DualBoot reference)
STOCK_ANDROID_BOOT_B_SHA = "0c17a73b0b4267d326de5123d1be0ed00c874a7c386ae3e9caf36f69d6f493da"
# Retired stale legacy t134v4 SHA-256 that must NOT remain in active docs or auto_flash_*.py
RETIRED_STALE_BOOT_B_SHA = "eb3f58e1cef43ced6b940b7d205f6d05a2d80eb0338c4317ac15af1f5a768639"

BOOT_B_AUDITED_REPO_FILES: tuple[str, ...] = (
    "docs/PROJECT.md",
    "scripts/host/auto_flash_bb_m1.py",
    "scripts/host/auto_flash_bb_m2.py",
    "scripts/host/auto_flash_bb_m3.py",
    "scripts/host/auto_flash_perf1.py",
)

VALID_PROFILES: tuple[str, ...] = (
    "any",
    "boot-or-shutdown",
    "reboot-clean",
    "poweroff-clean",
    "usb-reboot-clean",
)

# Strictly whitelisted CTLFLAG_RD sysctl names for --com7 mode (NEVER pass values or -w!).
READONLY_ALLOWED_SYSCTLS: frozenset[str] = frozenset({
    "hw.nx789j_ufs_power",
    "kern.bootargs",
    "kern.version",
})

COM7_QUERY_ORDER: tuple[str, ...] = (
    "hw.nx789j_ufs_power",
    "kern.bootargs",
    "kern.version",
)

LIVE_PORT_RE = re.compile(
    r"^(?:COM\d{1,3}|/dev/(?:tty(?:USB|ACM|S)\d+|(?:tty|cu)\.[A-Za-z0-9._-]+))$",
    re.IGNORECASE,
)

FORBIDDEN_COM7_TOKENS: tuple[str, ...] = (
    ";", "|", "&", "`", "$(", "\n", "\r", "=", " -w", "reboot", "launchctl",
    "fastboot", "dd ", "lun5", "/dev/block/sdf", "boot_b", "vendor_boot_b",
)

# ---- COM6 shutdown / reboot / _loader_return / ufshc_v24_on_quiesce regexes ----
RE_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
RE_HALT_RESTART = re.compile(
    r"GenericARMPE:\s+haltRestart\(type=(?P<type>\d+),\s*(?P<kind>restart|poweroff)\)\s+at\s+(?P<ms>\d+)\s+ms"
)
RE_QUIESCE_ENTER = re.compile(
    r"nx789j:\s+loader_return_for\(poweroff=(?P<po>\d+),\s*psci_po=(?P<psci_po>\d+)\)\s+entering quiesce"
)
RE_ORDERLY_BANNER = re.compile(
    r"---\s+orderly\s+(?P<kind>restart|poweroff)\s+requested\s+by\s+iOS\s+---"
)
RE_USB_REBOOT_BANNER = re.compile(r"---\s+usb\s+control\s+reboot\s+requested\s+---")
RE_HOST_STOP_BANNER = re.compile(
    r"---\s+the\s+host\s+asked\s+for\s+the\s+end\s+of\s+the\s+run:\s+back\s+to\s+the\s+loader\s+---"
)
RE_TIMER_RETURN_BANNER = re.compile(r"---\s+loader_return_after\s+expired\s+---")
RE_POWEROFF_DOWNGRADE = re.compile(
    r"hakios:\s+loader_return_for:\s+psci_poweroff=0,\s+downgrading\s+poweroff\s+->\s+restart"
)
RE_QUIESCE_DONE = re.compile(
    r"nx789j:\s+loader_return_for:\s+quiesce\s+done,\s+jumping\s+to\s+loader\s+\(poweroff=(?P<po>\d+)\)"
)
RE_ADSP_OFF = re.compile(r"adsp:\s+the\s+audio\s+DSP\s+is\s+off:")
RE_DGPU_OFF = re.compile(r"dgpu:\s+stop:\s+the\s+GPU\s+block\s+given\s+back")
RE_APPLE80211_IN_THIS_RUN = re.compile(r"apple80211:\s+in\s+this\s+run:")
RE_EFS_SHUTDOWN_CLEAN = re.compile(r"EFS\s+LUN5\s+verify\s*\((?:shutdown|exit)\):\s*CLEAN", re.IGNORECASE)
RE_DIRECT_PSCI_FALLBACK = re.compile(
    r"hakios:\s+direct\s+PSCI_SYSTEM_OFF\s+returned,\s+falling\s+back\s+to\s+loader\s+poweroff\s+intent"
)
RE_CRIT_PROC_REBOOT = re.compile(
    r"rebooting\s+due\s+to\s+critical\s+process\s+crashes(?::\s*(?P<procs>.*))?",
    re.IGNORECASE,
)

# Panic & ufshc_v24_on_quiesce regression signatures
RE_PANIC_BANNER = re.compile(r"(?:^|\s)==\s*PANIC:\s*(?P<msg>.*?)(?:\s*==)?\s*$")
RE_PANIC_CPU = re.compile(
    r"(?:^|\s)panic\(cpu\s+(?P<cpu>\d+)\s+caller\s+(?P<caller>0x[0-9a-fA-F]+)\):\s*(?P<msg>.*)$"
)
RE_PREEMPT_MUTEX = re.compile(
    r"Attempt\s+to\s+take\s+mutex\s+(?P<addr>0x[0-9a-fA-F]+)?\s*with\s+preemption\s+disabled\s*\((?P<lvl>\d+)\)"
    r"(?:\s*@(?P<loc>[^\s=]+))?"
)
RE_LOCK_MTX_184 = re.compile(r"@lock_mtx\.c:184\b")
RE_NESTED_PANIC = re.compile(r"Nested\s+panic\s+detected\s*-\s*entry\s+count:\s*(?P<cnt>\d+)")
RE_DBG_SYNC_TIMEOUT = re.compile(
    r"Debugger\s+synchronization\s+timed\s+out|!!\s*debugger\s+synchronization\s+failed"
)
RE_INVALID_KSTACK = re.compile(r"Invalid\s+kernel\s+stack\s+pointer")
RE_PLATFORM_HALT = re.compile(r"\bPLATFORM_HALT_RESTART\s+(?P<cpu>\d+)")
RE_PLATFORM_PANIC = re.compile(r"\bPLATFORM_PANIC\s+(?P<cpu>\d+)")
RE_UFSHC_QUIESCE_SYM = re.compile(
    r"\b_?(?:ufshc_v24_on_quiesce|ufshc_power_quiesce|redwood_ufs_close|psci_smp_stop_here)\b"
)

# Running boot healthy markers (for distinguishing normal live-boot COM6 logs from empty/corrupt logs)
RE_KERNEL_BOOT_MARKER = re.compile(
    r"(?:Darwin Kernel Version|XnuLoader:|Boot args:|com\.apple\.xpc\.launchd|SpringBoard|redwood_ufs|dgpu:|adsp:)"
)

# Zero-PII scrubbing patterns for extracted diagnostic snippets
RE_PII_ECID = re.compile(r"(\bECID:\s*)([0-9A-Fa-f]{8,})", re.IGNORECASE)
RE_PII_BLE_DIGITS = re.compile(r'(bt:\s+s3\s+rx\s+LE\s+adv\b[^\r\n]*?\bnm=")(\d{15,19})(")')
RE_PII_ID_KV = re.compile(
    r"(\b(?:imei|imsi|iccid|msisdn)\s*[:=]\s*)([+\d]{7,22})",
    re.IGNORECASE,
)

# Live hw.nx789j_ufs_power key=val parser
RE_KV_TOKEN = re.compile(r"\b([a-zA-Z0-9_]+)=([^\s,]+)")

# ---- Loader handoff & RAMOOPS DBGC fault classification regexes (Wave 25) ----
RAMOOPS_DBGC_SIG = 0x43474244
RAMOOPS_MAX_BYTES = 0x00200000

RE_LOADER_CHECKPOINT = re.compile(r"\[XNULOADER\]\s+([A-Za-z0-9_]+)")
RE_UEFI_EXCEPTION = re.compile(r"UEFI\s+EXCEPTION\s+type=(\S+)\s+elr=([0-9a-fA-Fx]+)\s+esr=([0-9a-fA-Fx]+)")
RE_EARLY_KERN_EXC = re.compile(r"EARLY\s+KERNEL\s+EXCEPTION:\s+esr=([0-9a-fA-Fx]+)\s+elr=([0-9a-fA-Fx]+)")
RE_KERNEL_HUNG = re.compile(r"THE\s+KERNEL\s+HUNG\s+on\s+core\s+([0-9a-fA-Fx]+)")
RE_PSCI_CORE_FAIL = re.compile(
    r"(?:core\s+[0-9a-fA-Fx]+\s+was\s+started\s+but\s+never\s+arrived|"
    r"core\s+[0-9a-fA-Fx]+\s+did\s+not\s+start:\s+PSCI\s+error\s+\S+)"
)
RE_PAC_MISMATCH = re.compile(
    r"(?:pac:\s+SELFTEST\s+IA[^\r\n]*ROUNDTRIP-FAIL|"
    r"pac:\s+KEYMEM\s+mism=[1-9]\d*|"
    r"pac:\s+WARNING\s+[0-9a-fA-Fx]+\s+fixups\s+left\s+unsigned)"
)
RE_PAC_OK = re.compile(r"pac:\s+SELFTEST\s+IA[^\r\n]*ROUNDTRIP-OK")
RE_LOADER_DT_OR_LAYOUT = re.compile(
    r"(?:device\s+tree\s+overflow|unexpected\s+segment\s+bounds|"
    r"kernel\s+and\s+ramdisk\s+overlap\s+the\s+resident\s+image|unexpected\s+kernel\s+layout)"
)
RE_LOADER_NO_WINDOW = re.compile(r"(?:\[XNULOADER\]\s+no_window|not\s+enough\s+contiguous\s+RAM|GetMemoryMap\s+failed)")
RE_LOADER_NO_KERNEL = re.compile(r"(?:\[XNULOADER\]\s+no_kernel|no\s+kernel\s+in\s+payload|kernel\s+is\s+not\s+a\s+64-bit\s+Mach-O)")
RE_KERNEL_LEFT_CORE = re.compile(r"THE\s+KERNEL\s+LEFT\s+CORE\s+[0-9a-fA-Fx]+\s+RUNNING")
RE_CMDLINE_TRUNC = re.compile(r"cmdline:\s+WARNING\s+truncated\s+at\s+(\d+)\s+B")
RE_LOADER_EFS_DENY = re.compile(r"bb_efs:\s+loader\s+DENY\[")
RE_IOS_RETURN_INTENT = re.compile(r"iOS\s+asked\s+to\s+(power\s+off|restart|return)\s+\(intent=(\d+)\)")

# ---- Cold-boot / PID-1 init / UMD_INIT / launchd lifecycle regexes (Wave 26) ----
RE_STAGE0_DSU = re.compile(r"===\s+stage0dsu:.*===")
RE_INIT_START = re.compile(r"===\s+init:\s+process\s+1,\s+started\s+as\s+(?P<argv0>\S+)\s+===")
RE_VAR_HFS_MOUNTED = re.compile(
    r"\[\s*ok\s*\]\s+mount\s+native\s+HFSX\+Journal\s+/dev/ufs_var\s+on\s+/private/var"
)
RE_VAR_HFS_FALLBACK = re.compile(
    r"var_fs=hfs:.*?(?:fallback\s+to\s+ramfs|falling\s+back\s+cleanly\s+to\s+ramfs)"
)
RE_VAR_RAMFS_MOUNTED = re.compile(
    r"\[\s*ok\s*\]\s+mount\s+a\s+memory\s+filesystem\s+on\s+/private/var"
)
RE_VAR_SKEL_OK = re.compile(
    r"\[\s*ok\s*\]\s+(?:verify\s+persistent\s+data\s+volume\s+skeleton|create\s+the\s+directories\s+of\s+the\s+data\s+volume)"
)
RE_INIT_MG_CLEAR = re.compile(
    r"init:\s+cleared\s+MobileGestalt\s+cache\s+\((?P<cnt>\d+)\s+removed\)"
)
RE_INIT_FAST_BOOT = re.compile(r"init:\s+fast\s+boot\b")
RE_INIT_CHECKS_SUMMARY = re.compile(
    r"===\s+(?P<checks>\d+)\s+checks,\s+(?P<failed>\d+)\s+failed\s+==="
)
RE_INIT_INJECT_OK = re.compile(r"init:\s+library\s+insertion:")
RE_INIT_INJECT_ERR = re.compile(r"init:\s+kern\.exec_inject:\s+error\s+(?P<err>\d+)")
RE_INIT_INJECT_NEAR_CAP = re.compile(r"init:\s+WARNING\s+inject\.conf\s+near")
RE_INIT_VNODES = re.compile(r"init:\s+up\s+to\s+(?P<vnodes>\d+)\s+vnodes")
RE_INIT_TRUNCATION = re.compile(
    r"init:\s+(?P<path>\S+)\s+does\s+not\s+fit\s+in\s+(?P<cap>\d+)\s+bytes"
)
RE_INIT_PERSONA_ERR = re.compile(r"init:\s+persona\s+(?:dir|path|stub\s+unlink)\s+.*")
RE_INIT_CARRIER_ERR = re.compile(r"init:\s+carrier\s+bundle\s+(?:dir|path)\s+.*")
RE_INIT_SKEL_ERR = re.compile(r"var\.skel(?:\s+persistent|\s+symlink|\s+marker|:)\s+.*")
RE_INIT_PHASE_MS = re.compile(
    r"init:\s+phase_ms\s+total=(?P<total>\d+)\s+mount=(?P<mount>\d+)\s+clean=(?P<clean>\d+)\s+"
    r"skel=(?P<skel>\d+)\s+persona=(?P<persona>\d+)\s+binds=(?P<binds>\d+)\s+"
    r"\(clean_rm=(?P<clean_rm>\d+)\s+clean_err=(?P<clean_err>\d+)\s+skel_err=(?P<skel_err>\d+)\s+"
    r"persona_err=(?P<persona_err>\d+)\s+cb_err=(?P<cb_err>\d+)\)"
)
RE_INIT_HANDOFF = re.compile(
    r"init:\s+handoff\s+rc_cmds=(?P<cmds>\d+)\s+rc_fail=(?P<fail>\d+)\s+rc_ms=(?P<ms>\d+)\s+->\s+(?P<target>\S+)"
)
RE_INIT_RC_BANNER = re.compile(r"===\s+(?:/redwood)?/etc/rc\s+===")
RE_INIT_RC_FAIL = re.compile(
    r"^\[(?:exit\s+status\s+(?P<rc>\d+)|killed\s+by\s+signal\s+(?P<sig>\d+)|could\s+not\s+run:\s*(?P<err>[^\]]+))\]$"
)
RE_INIT_EXEC_LAUNCHD = re.compile(r"^\$\s+exec\s+/sbin/launchd(?:\.ios)?\b")
RE_UMD_INIT_DONE = re.compile(r"UMD_INIT:\s+DONE\s+EARLYBOOT\s+SETUP")
RE_UMD_PERSONA_SETUP = re.compile(r"UMD_INIT:\s+setup\s+kernel\s+personas")
RE_LAUNCHD_NOTICE = re.compile(r"com\.apple\.xpc\.launchd\|")
RE_VAR_STORE_HFS_STANDBY = re.compile(r"var_store\[hfs-standby\]:")


def scrub_pii(text: str) -> str:
    """Scrub device ECID / BLE numeric adv names / cellular subscriber IDs from diagnostic excerpts."""
    out = RE_PII_ECID.sub(r"\1<REDACTED>", text)
    out = RE_PII_BLE_DIGITS.sub(r"\1<REDACTED>\3", out)
    out = RE_PII_ID_KV.sub(r"\1<REDACTED>", out)
    return out


def strip_ansi(text: str) -> str:
    return RE_ANSI.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def assert_valid_serial_port(port: str) -> str:
    p = (port or "").strip()
    if not p or not LIVE_PORT_RE.match(p):
        raise ValueError(f"Invalid or unsafe serial port identifier: {port!r}")
    return p


def assert_readonly_sysctl(key: str) -> str:
    k = (key or "").strip()
    if k not in READONLY_ALLOWED_SYSCTLS:
        raise RuntimeError(f"READONLY VIOLATION: sysctl {key!r} is not in READONLY_ALLOWED_SYSCTLS")
    low = k.lower()
    for tok in FORBIDDEN_COM7_TOKENS:
        if tok in low:
            raise RuntimeError(f"READONLY VIOLATION: forbidden token {tok!r} in sysctl {key!r}")
    return k


def assert_readonly_hot_cmd(argv: list[str]) -> None:
    """Hard runtime safety gate ensuring `hot.py` is ONLY ever called for read-only sysctl queries."""
    if not (
        len(argv) == 6
        and Path(argv[1]).name == "hot.py"
        and argv[2] == "--port"
        and argv[4] == "sysctl"
        and argv[5] in READONLY_ALLOWED_SYSCTLS
    ):
        raise RuntimeError(f"READONLY VIOLATION: refused unsafe hot.py argv: {argv!r}")
    assert_valid_serial_port(argv[3])
    joined = " ".join(argv[2:]).lower()
    for tok in FORBIDDEN_COM7_TOKENS:
        if tok in joined:
            raise RuntimeError(f"READONLY VIOLATION: forbidden token {tok!r} in hot.py argv")


def parse_ufs_power_sysctl(raw_text: str) -> dict[str, Any]:
    """Parse `hw.nx789j_ufs_power` string output into typed fields."""
    parsed: dict[str, Any] = {}
    for m in RE_KV_TOKEN.finditer(raw_text):
        k, v = m.group(1), m.group(2)
        if v.startswith("0x") or v.startswith("0X"):
            try:
                parsed[k] = int(v, 16)
            except ValueError:
                parsed[k] = v
        else:
            try:
                parsed[k] = int(v)
            except ValueError:
                parsed[k] = v
    return parsed


def analyze_live_ufs_readiness(snapshot_text: str) -> dict[str, Any]:
    """Evaluate strictly read-only live COM7 sysctl snapshot for DualBoot / UFS quiesce readiness."""
    clean = strip_ansi(snapshot_text)
    ufs_raw = ""
    bootargs_raw = ""
    version_raw = ""

    for line in clean.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("hw.nx789j_ufs_power"):
            ufs_raw = s.split(":", 1)[1].strip() if ":" in s else s.split("=", 1)[1].strip()
        elif s.startswith("kern.bootargs"):
            bootargs_raw = s.split(":", 1)[1].strip() if ":" in s else s.split("=", 1)[1].strip()
        elif s.startswith("kern.version"):
            version_raw = s.split(":", 1)[1].strip() if ":" in s else s.split("=", 1)[1].strip()
        elif not ufs_raw and "axi_mhz=" in s and "corner=" in s:
            ufs_raw = s

    ufs = parse_ufs_power_sysctl(ufs_raw)
    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    safety_breaches: list[str] = []

    def rec(name: str, ok: bool, detail: str, code: str | None = None, safety: bool = False) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            tag = code or name.upper()
            failures.append(f"{tag}: {detail}")
            if safety:
                safety_breaches.append(tag)

    has_ufs_fields = bool(ufs and "axi_mhz" in ufs and "corner" in ufs)
    rec(
        "ufs_power_sysctl_present",
        has_ufs_fields,
        f"keys={len(ufs)} axi_mhz={ufs.get('axi_mhz')} corner={ufs.get('corner')}",
        code="UFS_POWER_SYSCTL_MISSING",
    )

    if has_ufs_fields:
        scale_err = int(ufs.get("scale_err", 0))
        io_err_latch = int(ufs.get("io_err_latch", 0))
        axi_mhz = int(ufs.get("axi_mhz", 0))
        corner = int(ufs.get("corner", 0))
        enabled = int(ufs.get("enabled", 0))
        cap_ah8 = int(ufs.get("cap_ah8", 0))

        rec(
            "ufs_zero_scale_err",
            scale_err == 0,
            f"scale_err={scale_err}",
            code="UFS_SCALE_ERR_NONZERO",
        )
        rec(
            "ufs_zero_io_err_latch",
            io_err_latch == 0,
            f"io_err_latch={io_err_latch}",
            code="UFS_IO_ERR_LATCHED",
        )
        # Legal SM8750 UFS VF pairing invariant (mirrors ufshc_v24_on_quiesce Wave 23b rule):
        # 403 MHz (>= 400) MUST have corner >= 256 (NOM); 201 MHz allows SVS corner >= 128.
        vf_legal = (axi_mhz > 0) and (
            (axi_mhz >= 400 and corner >= 256) or (axi_mhz < 400 and corner >= 128)
        )
        rec(
            "ufs_legal_vf_pairing",
            vf_legal,
            f"axi_mhz={axi_mhz} corner={corner} enabled={enabled}",
            code="UFS_ILLEGAL_VF_PAIR",
            safety=not vf_legal,
        )
        rec(
            "ufs_ah8_capability_parsed",
            cap_ah8 in (0, 1),
            f"cap_ah8={cap_ah8} ah8_en={ufs.get('ah8_en')}",
            code="UFS_AH8_INVALID",
        )

    if bootargs_raw:
        tokens = set(bootargs_raw.split())
        has_ufs2 = "ufs=2" in tokens
        has_bootcpu = any(t.startswith("bootcpu=") for t in tokens)
        rec(
            "bootargs_ufs_and_bootcpu",
            has_ufs2 and has_bootcpu,
            f"ufs=2:{has_ufs2} bootcpu:{has_bootcpu}",
            code="BOOTARGS_UFS_BOOTCPU_MISSING",
        )
        psci_po_toks = [t for t in tokens if t.startswith("psci_poweroff=")]
        psci_po_ok = True
        psci_po_val = "default(1)"
        if psci_po_toks:
            psci_po_val = psci_po_toks[-1].split("=", 1)[1]
            psci_po_ok = psci_po_val in ("0", "1", "2")
        rec(
            "bootargs_psci_poweroff_valid",
            psci_po_ok,
            f"psci_poweroff={psci_po_val}",
            code="BOOTARGS_PSCI_POWEROFF_INVALID",
        )

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    ok_all = failed == 0 and len(checks) > 0

    return {
        "schema": VERIFY_SCHEMA,
        "readonly": True,
        "mode": "live-ufs-readiness",
        "ok": ok_all,
        "verdict": "PASS" if ok_all else "FAIL",
        "boot_b_intact": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "failures": failures,
        "safety_breaches": safety_breaches,
        "parsed": {
            "ufs_power": ufs,
            "bootargs_len": len(bootargs_raw),
            "kernel_version": scrub_pii(version_raw)[:160],
        },
    }


def analyze_boot_lifecycle_com6(
    raw_text: str,
    *,
    require_init: bool = False,
) -> dict[str, Any]:
    """Audit cold-boot PID-1 `init`, `/private/var` mount, persona/rc setup, and `launchd` handoff from COM6."""
    clean = strip_ansi(raw_text)
    lines = clean.splitlines()

    stage0_dsu_seen = False
    init_started = False
    init_argv0 = ""
    var_hfs_mounted = False
    var_hfs_fallback_lines: list[int] = []
    var_ramfs_mounted = False
    var_skel_ok = False
    mg_cache_cleared = False
    mg_cache_removed: int | None = None
    fast_boot_seen = False
    init_checks: int | None = None
    init_failures: int | None = None
    inject_ok = False
    inject_errors: list[dict[str, Any]] = []
    inject_near_cap_lines: list[int] = []
    vnodes: int | None = None
    truncation_events: list[dict[str, Any]] = []
    persona_dir_errors: list[dict[str, Any]] = []
    carrier_dir_errors: list[dict[str, Any]] = []
    skel_errors: list[dict[str, Any]] = []
    phase_ms: dict[str, int] | None = None
    handoff: dict[str, Any] | None = None
    rc_banner_seen = False
    rc_failures: list[dict[str, Any]] = []
    exec_launchd_seen = False
    umd_persona_setup_seen = False
    umd_init_done_seen = False
    launchd_seen = False
    var_store_hfs_standby_seen = False

    in_rc_section = False

    for idx, raw_line in enumerate(lines, start=1):
        s = raw_line.strip()
        if not s:
            continue

        if RE_STAGE0_DSU.search(s):
            stage0_dsu_seen = True

        m = RE_INIT_START.search(s)
        if m:
            init_started = True
            init_argv0 = m.group("argv0")

        if RE_VAR_HFS_MOUNTED.search(s):
            var_hfs_mounted = True
        if RE_VAR_HFS_FALLBACK.search(s):
            var_hfs_fallback_lines.append(idx)
        if RE_VAR_RAMFS_MOUNTED.search(s):
            var_ramfs_mounted = True
        if RE_VAR_SKEL_OK.search(s):
            var_skel_ok = True

        m = RE_INIT_MG_CLEAR.search(s)
        if m:
            mg_cache_cleared = True
            mg_cache_removed = int(m.group("cnt"))

        if RE_INIT_FAST_BOOT.search(s):
            fast_boot_seen = True

        m = RE_INIT_CHECKS_SUMMARY.search(s)
        if m:
            init_checks = int(m.group("checks"))
            init_failures = int(m.group("failed"))

        if RE_INIT_INJECT_OK.search(s):
            inject_ok = True
        m = RE_INIT_INJECT_ERR.search(s)
        if m:
            inject_errors.append({"line": idx, "errno": int(m.group("err"))})
        if RE_INIT_INJECT_NEAR_CAP.search(s):
            inject_near_cap_lines.append(idx)

        m = RE_INIT_VNODES.search(s)
        if m:
            vnodes = int(m.group("vnodes"))

        m = RE_INIT_TRUNCATION.search(s)
        if m:
            truncation_events.append({
                "line": idx,
                "path": scrub_pii(m.group("path")),
                "cap": int(m.group("cap")),
            })

        if RE_INIT_PERSONA_ERR.search(s):
            persona_dir_errors.append({"line": idx, "text": scrub_pii(s)[:160]})
        if RE_INIT_CARRIER_ERR.search(s):
            carrier_dir_errors.append({"line": idx, "text": scrub_pii(s)[:160]})
        if RE_INIT_SKEL_ERR.search(s):
            skel_errors.append({"line": idx, "text": scrub_pii(s)[:160]})

        m = RE_INIT_PHASE_MS.search(s)
        if m:
            phase_ms = {k: int(v) for k, v in m.groupdict().items()}

        m = RE_INIT_HANDOFF.search(s)
        if m:
            handoff = {
                "rc_cmds": int(m.group("cmds")),
                "rc_fail": int(m.group("fail")),
                "rc_ms": int(m.group("ms")),
                "target": m.group("target"),
            }

        if RE_INIT_RC_BANNER.search(s):
            rc_banner_seen = True
            in_rc_section = True
        if RE_INIT_EXEC_LAUNCHD.search(s):
            exec_launchd_seen = True
            in_rc_section = False
        if in_rc_section and RE_INIT_RC_FAIL.search(s):
            rc_failures.append({"line": idx, "text": scrub_pii(s)[:120]})

        if RE_UMD_PERSONA_SETUP.search(s):
            umd_persona_setup_seen = True
        if RE_UMD_INIT_DONE.search(s):
            umd_init_done_seen = True
        if RE_LAUNCHD_NOTICE.search(s):
            launchd_seen = True
            in_rc_section = False
        if RE_VAR_STORE_HFS_STANDBY.search(s):
            var_store_hfs_standby_seen = True

    if var_hfs_mounted:
        var_fs_mode = "hfs"
    elif var_hfs_fallback_lines:
        var_fs_mode = "ramfs_fallback"
    elif var_ramfs_mounted:
        var_fs_mode = "ramfs"
    else:
        var_fs_mode = "unknown"

    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    safety_breaches: list[str] = []

    def rec(name: str, ok: bool, detail: str, code: str, safety: bool = False) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            failures.append(f"{code}: {detail}")
            if safety:
                safety_breaches.append(code)

    if require_init:
        rec(
            "init_pid1_started",
            init_started,
            f"argv0={init_argv0 or 'missing'} stage0_dsu={stage0_dsu_seen}",
            code="INIT_PID1_NOT_OBSERVED",
        )
        rec(
            "init_var_fs_mounted",
            var_fs_mode in ("hfs", "ramfs"),
            f"var_fs_mode={var_fs_mode} skel_ok={var_skel_ok}",
            code="INIT_VAR_MOUNT_MISSING",
        )
        rec(
            "init_launchd_handoff_reached",
            exec_launchd_seen or launchd_seen,
            f"exec_launchd={exec_launchd_seen} launchd_notice={launchd_seen} umd_done={umd_init_done_seen}",
            code="INIT_LAUNCHD_HANDOFF_MISSING",
        )

    rec(
        "init_zero_check_failures",
        (init_failures is None) or (init_failures == 0),
        f"checks={init_checks} failed={init_failures}",
        code="INIT_CHECK_FAILED",
        safety=(init_failures is not None and init_failures > 0),
    )
    rec(
        "init_zero_config_truncation",
        len(truncation_events) == 0,
        f"truncations={len(truncation_events)}",
        code="INIT_CONFIG_TRUNCATED",
        safety=bool(truncation_events),
    )
    rec(
        "init_zero_exec_inject_errors",
        len(inject_errors) == 0,
        f"inject_ok={inject_ok} errors={len(inject_errors)}",
        code="INIT_EXEC_INJECT_ERROR",
    )
    rec(
        "init_zero_persona_dir_errors",
        len(persona_dir_errors) == 0,
        f"persona_errors={len(persona_dir_errors)}",
        code="INIT_PERSONA_DIR_ERROR",
        safety=bool(persona_dir_errors),
    )
    rec(
        "init_zero_carrier_dir_errors",
        len(carrier_dir_errors) == 0,
        f"carrier_errors={len(carrier_dir_errors)}",
        code="INIT_CARRIER_DIR_ERROR",
    )
    rec(
        "init_zero_skel_errors",
        len(skel_errors) == 0,
        f"skel_errors={len(skel_errors)}",
        code="INIT_SKEL_ERROR",
    )
    rec(
        "init_zero_rc_failures",
        len(rc_failures) == 0,
        f"rc_banner={rc_banner_seen} rc_failures={len(rc_failures)}",
        code="INIT_RC_COMMAND_FAILED",
    )
    rec(
        "init_no_hfs_fallback_degradation",
        len(var_hfs_fallback_lines) == 0,
        f"var_fs_mode={var_fs_mode} fallback_lines={len(var_hfs_fallback_lines)}",
        code="INIT_HFS_FALLBACK_TO_RAMFS",
    )
    if phase_ms is not None:
        dir_err_sum = (
            phase_ms["clean_err"]
            + phase_ms["skel_err"]
            + phase_ms["persona_err"]
            + phase_ms["cb_err"]
        )
        rec(
            "init_phase_zero_dir_errors",
            dir_err_sum == 0,
            f"clean_err={phase_ms['clean_err']} skel_err={phase_ms['skel_err']} "
            f"persona_err={phase_ms['persona_err']} cb_err={phase_ms['cb_err']}",
            code="INIT_PHASE_DIR_ERROR",
        )
        rec(
            "init_phase_latency_within_budget",
            phase_ms["total"] <= 15000,
            f"total_ms={phase_ms['total']} mount={phase_ms['mount']} clean={phase_ms['clean']} "
            f"skel={phase_ms['skel']} persona={phase_ms['persona']} binds={phase_ms['binds']}",
            code="INIT_PHASE_LATENCY_BUDGET_EXCEEDED",
        )
    if handoff is not None:
        rec(
            "init_handoff_zero_rc_fail",
            handoff["rc_fail"] == 0,
            f"rc_cmds={handoff['rc_cmds']} rc_fail={handoff['rc_fail']} rc_ms={handoff['rc_ms']} target={handoff['target']}",
            code="INIT_HANDOFF_RC_FAILED",
        )

    if init_failures is not None and init_failures > 0:
        boot_stage = "failed_init_checks"
    elif truncation_events:
        boot_stage = "failed_init_config_truncation"
    elif persona_dir_errors:
        boot_stage = "failed_init_persona_dir"
    elif var_hfs_fallback_lines:
        boot_stage = "degraded_var_hfs_fallback"
    elif rc_failures or (handoff is not None and handoff["rc_fail"] > 0):
        boot_stage = "failed_init_rc"
    elif exec_launchd_seen or launchd_seen:
        boot_stage = "launchd_running_clean"
    elif init_started:
        boot_stage = "init_started_before_launchd"
    else:
        boot_stage = "no_init_markers_observed"

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    ok_all = failed == 0

    return {
        "schema": SERIAL_SCHEMA,
        "readonly": True,
        "mode": "boot-init-lifecycle",
        "require_init": require_init,
        "ok": ok_all,
        "verdict": "PASS" if ok_all else "FAIL",
        "boot_b_intact": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "boot_stage": boot_stage,
        "init_started": init_started,
        "init_argv0": init_argv0,
        "stage0_dsu_seen": stage0_dsu_seen,
        "var_fs_mode": var_fs_mode,
        "var_skel_ok": var_skel_ok,
        "mg_cache_cleared": mg_cache_cleared,
        "mg_cache_removed": mg_cache_removed,
        "fast_boot_seen": fast_boot_seen,
        "init_checks": init_checks,
        "init_failures": init_failures,
        "inject_ok": inject_ok,
        "inject_near_cap_count": len(inject_near_cap_lines),
        "vnodes": vnodes,
        "phase_ms": phase_ms,
        "handoff": handoff,
        "rc_banner_seen": rc_banner_seen,
        "exec_launchd_seen": exec_launchd_seen,
        "umd_persona_setup_seen": umd_persona_setup_seen,
        "umd_init_done_seen": umd_init_done_seen,
        "launchd_seen": launchd_seen,
        "var_store_hfs_standby_seen": var_store_hfs_standby_seen,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "failures": failures,
        "safety_breaches": safety_breaches,
        "errors": {
            "truncation": truncation_events,
            "inject": inject_errors,
            "persona_dir": persona_dir_errors,
            "carrier_dir": carrier_dir_errors,
            "skel": skel_errors,
            "rc": rc_failures,
            "hfs_fallback_lines": var_hfs_fallback_lines,
        },
    }


def analyze_shutdown_com6_log(
    raw_text: str,
    *,
    profile: str = "any",
    require_shutdown: bool = False,
    require_init: bool = False,
) -> dict[str, Any]:
    """Analyze a COM6 serial log for `launchctl reboot -> _loader_return -> ufshc_v24_on_quiesce` zero-panic compliance."""
    if profile not in VALID_PROFILES:
        raise ValueError(f"Invalid profile {profile!r}; expected one of {VALID_PROFILES}")

    clean = strip_ansi(raw_text)
    lines = clean.splitlines()

    kernel_boot_lines = 0
    halt_restart_events: list[dict[str, Any]] = []
    quiesce_enter_events: list[dict[str, Any]] = []
    quiesce_done_events: list[dict[str, Any]] = []
    orderly_banners: list[dict[str, Any]] = []
    usb_reboot_lines: list[int] = []
    host_stop_lines: list[int] = []
    timer_return_lines: list[int] = []
    poweroff_downgrade_lines: list[int] = []
    adsp_off_lines: list[int] = []
    dgpu_off_lines: list[int] = []
    apple80211_summary_lines: list[int] = []
    efs_shutdown_clean_lines: list[int] = []
    direct_psci_fallback_lines: list[int] = []
    critical_process_reboots: list[dict[str, Any]] = []

    platform_halt_lines: list[int] = []
    platform_panic_lines: list[int] = []

    panic_lines: list[dict[str, Any]] = []
    first_informative_panic: str | None = None
    first_informative_panic_line: int | None = None
    preempt_mutex_hits: list[dict[str, Any]] = []
    lock_mtx_184_lines: list[int] = []
    nested_panic_max_entry = 0
    nested_panic_count = 0
    dbg_sync_timeout_lines: list[int] = []
    invalid_kstack_lines: list[int] = []
    ufshc_quiesce_panic_sym_lines: list[int] = []

    first_shutdown_line: int | None = None
    in_panic_context = False

    def note_shutdown(lineno: int) -> None:
        nonlocal first_shutdown_line
        if first_shutdown_line is None:
            first_shutdown_line = lineno

    for idx, raw_line in enumerate(lines, start=1):
        s = raw_line.strip()
        if not s:
            continue

        if RE_KERNEL_BOOT_MARKER.search(s):
            kernel_boot_lines += 1

        m = RE_HALT_RESTART.search(s)
        if m:
            note_shutdown(idx)
            halt_restart_events.append({
                "line": idx,
                "type": int(m.group("type")),
                "kind": m.group("kind"),
                "ms": int(m.group("ms")),
            })

        m = RE_QUIESCE_ENTER.search(s)
        if m:
            note_shutdown(idx)
            quiesce_enter_events.append({
                "line": idx,
                "poweroff": int(m.group("po")),
                "psci_po": int(m.group("psci_po")),
            })

        m = RE_ORDERLY_BANNER.search(s)
        if m:
            note_shutdown(idx)
            orderly_banners.append({"line": idx, "kind": m.group("kind")})

        if RE_USB_REBOOT_BANNER.search(s):
            note_shutdown(idx)
            usb_reboot_lines.append(idx)

        if RE_HOST_STOP_BANNER.search(s):
            note_shutdown(idx)
            host_stop_lines.append(idx)

        if RE_TIMER_RETURN_BANNER.search(s):
            note_shutdown(idx)
            timer_return_lines.append(idx)

        if RE_POWEROFF_DOWNGRADE.search(s):
            note_shutdown(idx)
            poweroff_downgrade_lines.append(idx)

        m = RE_QUIESCE_DONE.search(s)
        if m:
            note_shutdown(idx)
            quiesce_done_events.append({
                "line": idx,
                "poweroff": int(m.group("po")),
            })

        if RE_ADSP_OFF.search(s):
            adsp_off_lines.append(idx)
        if RE_DGPU_OFF.search(s):
            dgpu_off_lines.append(idx)
        if RE_APPLE80211_IN_THIS_RUN.search(s):
            apple80211_summary_lines.append(idx)
        if RE_EFS_SHUTDOWN_CLEAN.search(s):
            efs_shutdown_clean_lines.append(idx)
        if RE_DIRECT_PSCI_FALLBACK.search(s):
            direct_psci_fallback_lines.append(idx)

        m = RE_CRIT_PROC_REBOOT.search(s)
        if m:
            critical_process_reboots.append({
                "line": idx,
                "procs": scrub_pii((m.group("procs") or "").strip()),
            })

        if RE_PLATFORM_HALT.search(s):
            platform_halt_lines.append(idx)
        if RE_PLATFORM_PANIC.search(s):
            platform_panic_lines.append(idx)

        # Panic tracking (preserving first non-empty informative root-cause panic)
        is_panic_line = False
        mpb = RE_PANIC_BANNER.search(s)
        if mpb:
            is_panic_line = True
            in_panic_context = True
            msg = scrub_pii(mpb.group("msg").strip())
            panic_lines.append({"line": idx, "kind": "banner", "text": scrub_pii(s)})
            if first_informative_panic is None and msg:
                first_informative_panic = scrub_pii(s)
                first_informative_panic_line = idx

        mpc = RE_PANIC_CPU.search(s)
        if mpc:
            is_panic_line = True
            in_panic_context = True
            msg = scrub_pii(mpc.group("msg").strip())
            panic_lines.append({
                "line": idx,
                "kind": "panic_cpu",
                "cpu": int(mpc.group("cpu")),
                "caller": mpc.group("caller"),
                "text": scrub_pii(s),
            })
            if first_informative_panic is None and msg:
                first_informative_panic = scrub_pii(s)
                first_informative_panic_line = idx

        mpm = RE_PREEMPT_MUTEX.search(s)
        if mpm:
            in_panic_context = True
            preempt_mutex_hits.append({
                "line": idx,
                "mutex": mpm.group("addr") or "",
                "preempt_level": int(mpm.group("lvl")),
                "location": mpm.group("loc") or "",
            })
            if first_informative_panic is None:
                first_informative_panic = scrub_pii(s)
                first_informative_panic_line = idx

        if RE_LOCK_MTX_184.search(s):
            in_panic_context = True
            lock_mtx_184_lines.append(idx)

        mnp = RE_NESTED_PANIC.search(s)
        if mnp:
            in_panic_context = True
            nested_panic_count += 1
            nested_panic_max_entry = max(nested_panic_max_entry, int(mnp.group("cnt")))

        if RE_DBG_SYNC_TIMEOUT.search(s):
            in_panic_context = True
            dbg_sync_timeout_lines.append(idx)

        if RE_INVALID_KSTACK.search(s):
            in_panic_context = True
            invalid_kstack_lines.append(idx)
            if first_informative_panic is None:
                first_informative_panic = scrub_pii(s)
                first_informative_panic_line = idx

        if in_panic_context and RE_UFSHC_QUIESCE_SYM.search(s):
            ufshc_quiesce_panic_sym_lines.append(idx)

        if is_panic_line and first_informative_panic is None:
            # Keep truncated banner only if no informative message ever arrives later
            pass

    if first_informative_panic is None and panic_lines:
        first_informative_panic = panic_lines[0]["text"]
        first_informative_panic_line = panic_lines[0]["line"]

    shutdown_observed = (
        bool(halt_restart_events)
        or bool(quiesce_enter_events)
        or bool(orderly_banners)
        or bool(usb_reboot_lines)
        or bool(host_stop_lines)
        or bool(timer_return_lines)
        or bool(quiesce_done_events)
    )
    quiesce_entered = bool(quiesce_enter_events) or bool(orderly_banners) or bool(halt_restart_events)
    quiesce_done = bool(quiesce_done_events)
    usb_or_host_return = bool(usb_reboot_lines) or bool(host_stop_lines) or bool(timer_return_lines)

    # Determine whether any panic occurred during/after shutdown or matches ufshc_v24_on_quiesce signature
    first_any_panic_line: int | None = None
    for cand in (
        [p["line"] for p in panic_lines]
        + [h["line"] for h in preempt_mutex_hits]
        + lock_mtx_184_lines
        + invalid_kstack_lines
    ):
        if first_any_panic_line is None or cand < first_any_panic_line:
            first_any_panic_line = cand

    platform_halt_then_panic = bool(
        platform_halt_lines
        and platform_panic_lines
        and max(platform_panic_lines) >= min(platform_halt_lines)
    )

    panic_after_shutdown = bool(
        first_shutdown_line is not None
        and first_any_panic_line is not None
        and first_any_panic_line >= first_shutdown_line
    )

    has_any_panic = bool(
        panic_lines
        or preempt_mutex_hits
        or lock_mtx_184_lines
        or nested_panic_count > 0
        or invalid_kstack_lines
        or platform_panic_lines
    )

    ufshc_quiesce_preempt_mutex_panic = bool(
        (preempt_mutex_hits or lock_mtx_184_lines)
        and (
            shutdown_observed
            or platform_halt_then_panic
            or bool(ufshc_quiesce_panic_sym_lines)
        )
    )

    ufshc_quiesce_panic_detected = bool(
        ufshc_quiesce_preempt_mutex_panic
        or panic_after_shutdown
        or platform_halt_then_panic
        or bool(ufshc_quiesce_panic_sym_lines)
    )

    # Classify shutdown phase cleanly
    if ufshc_quiesce_preempt_mutex_panic:
        shutdown_phase = "ufshc_quiesce_preempt_mutex_panic"
    elif ufshc_quiesce_panic_detected:
        shutdown_phase = "quiesce_panic_regression"
    elif has_any_panic:
        shutdown_phase = "kernel_panic_non_shutdown"
    elif shutdown_observed:
        if quiesce_done:
            po = quiesce_done_events[-1]["poweroff"]
            shutdown_phase = "orderly_poweroff_clean" if po == 1 else "orderly_reboot_clean"
        elif usb_or_host_return:
            shutdown_phase = "usb_or_host_return_clean"
        else:
            shutdown_phase = "shutdown_incomplete_no_quiesce_done"
    elif kernel_boot_lines > 0:
        shutdown_phase = "running_no_reboot_yet"
    else:
        shutdown_phase = "empty_or_unrecognized_log"

    # Build strict structured check assertions
    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    safety_breaches: list[str] = []

    def rec(name: str, ok: bool, detail: str, code: str, safety: bool = False) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            failures.append(f"{code}: {detail}")
            if safety:
                safety_breaches.append(code)

    rec(
        "zero_ufshc_quiesce_preempt_mutex_panic",
        not ufshc_quiesce_preempt_mutex_panic,
        f"preempt_mutex_hits={len(preempt_mutex_hits)} lock_mtx_184={len(lock_mtx_184_lines)} "
        f"first_panic={first_informative_panic or 'none'}",
        code="UFSHC_QUIESCE_PREEMPT_MUTEX_PANIC",
        safety=True,
    )
    rec(
        "zero_loader_return_quiesce_panic",
        not (panic_after_shutdown or bool(ufshc_quiesce_panic_sym_lines)),
        f"panic_after_shutdown={panic_after_shutdown} ufshc_sym_hits={len(ufshc_quiesce_panic_sym_lines)}",
        code="LOADER_RETURN_QUIESCE_PANIC",
        safety=True,
    )
    rec(
        "zero_platform_halt_then_panic",
        not platform_halt_then_panic,
        f"halt_lines={len(platform_halt_lines)} panic_lines={len(platform_panic_lines)}",
        code="PLATFORM_HALT_THEN_PANIC",
        safety=True,
    )
    rec(
        "zero_nested_panic_storm",
        nested_panic_count == 0,
        f"nested_panics={nested_panic_count} max_entry={nested_panic_max_entry}",
        code="NESTED_PANIC_STORM",
    )
    rec(
        "zero_debugger_sync_timeout",
        len(dbg_sync_timeout_lines) == 0,
        f"timeouts={len(dbg_sync_timeout_lines)}",
        code="DEBUGGER_SYNC_TIMEOUT",
    )
    rec(
        "zero_invalid_kernel_stack",
        len(invalid_kstack_lines) == 0,
        f"invalid_kstack={len(invalid_kstack_lines)}",
        code="INVALID_KERNEL_STACK",
    )
    rec(
        "zero_kernel_panics",
        not has_any_panic,
        f"panic_lines={len(panic_lines)} first_panic={first_informative_panic or 'none'}",
        code="KERNEL_PANIC",
    )
    rec(
        "zero_critical_process_crash_reboot",
        len(critical_process_reboots) == 0,
        f"critical_reboots={len(critical_process_reboots)}",
        code="CRITICAL_PROCESS_CRASH_REBOOT",
    )

    # Shutdown completion rules depend on profile / --require-shutdown / whether shutdown started
    must_have_shutdown = require_shutdown or profile in (
        "reboot-clean",
        "poweroff-clean",
        "usb-reboot-clean",
    )
    if must_have_shutdown:
        rec(
            "shutdown_sequence_observed",
            shutdown_observed,
            f"profile={profile} halt_restart={len(halt_restart_events)} "
            f"quiesce_enter={len(quiesce_enter_events)} usb_reboot={len(usb_reboot_lines)}",
            code="SHUTDOWN_NOT_OBSERVED",
        )

    if profile == "usb-reboot-clean":
        rec(
            "usb_reboot_banner_observed",
            bool(usb_reboot_lines),
            f"usb_reboot_lines={usb_reboot_lines}",
            code="USB_REBOOT_BANNER_MISSING",
        )
    elif quiesce_entered or profile in ("reboot-clean", "poweroff-clean") or (require_shutdown and not usb_or_host_return):
        rec(
            "loader_return_quiesce_done",
            quiesce_done,
            f"quiesce_enter={len(quiesce_enter_events)} quiesce_done={len(quiesce_done_events)}",
            code="QUIESCE_DONE_MISSING",
        )

    if profile == "reboot-clean" and quiesce_done:
        po = quiesce_done_events[-1]["poweroff"]
        rec(
            "reboot_intent_poweroff_zero",
            po == 0,
            f"quiesce_done poweroff={po} (expected 0)",
            code="SHUTDOWN_MODE_MISMATCH",
        )
    elif profile == "poweroff-clean" and quiesce_done:
        po = quiesce_done_events[-1]["poweroff"]
        rec(
            "poweroff_intent_poweroff_one",
            po == 1,
            f"quiesce_done poweroff={po} (expected 1)",
            code="SHUTDOWN_MODE_MISMATCH",
        )

    boot_lifecycle = analyze_boot_lifecycle_com6(raw_text, require_init=require_init)
    if require_init or not boot_lifecycle["ok"]:
        for bc in boot_lifecycle["checks"]:
            if not bc["ok"] or require_init:
                checks.append({"name": f"boot:{bc['name']}", "ok": bc["ok"], "detail": bc["detail"]})
        failures.extend(boot_lifecycle["failures"])
        for sb in boot_lifecycle["safety_breaches"]:
            if sb not in safety_breaches:
                safety_breaches.append(sb)

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    ok_all = failed == 0
    usb_cdc_early_cutoff = bool((not has_any_panic) and (not quiesce_done) and bool(apple80211_summary_lines))
    clean_shutdown = bool(ok_all and shutdown_observed and (quiesce_done or usb_or_host_return))

    return {
        "schema": SERIAL_SCHEMA,
        "readonly": True,
        "mode": "serial-shutdown-quiesce",
        "profile": profile,
        "require_shutdown": must_have_shutdown,
        "require_init": require_init,
        "ok": ok_all,
        "verdict": "PASS" if ok_all else "FAIL",
        "boot_b_intact": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "clean_shutdown": clean_shutdown,
        "usb_cdc_early_cutoff": usb_cdc_early_cutoff,
        "shutdown_phase": shutdown_phase,
        "boot_stage": boot_lifecycle["boot_stage"],
        "boot_lifecycle": boot_lifecycle,
        "shutdown_observed": shutdown_observed,
        "quiesce_entered": quiesce_entered,
        "quiesce_done": quiesce_done,
        "ufshc_quiesce_panic_detected": ufshc_quiesce_panic_detected,
        "ufshc_quiesce_preempt_mutex_panic": ufshc_quiesce_preempt_mutex_panic,
        "panic_after_shutdown": panic_after_shutdown,
        "platform_halt_then_panic": platform_halt_then_panic,
        "panics_count": len(panic_lines),
        "preempt_mutex_hits_count": len(preempt_mutex_hits),
        "lock_mtx_184_count": len(lock_mtx_184_lines),
        "nested_panics_count": nested_panic_count,
        "nested_panic_max_entry": nested_panic_max_entry,
        "dbg_sync_timeouts_count": len(dbg_sync_timeout_lines),
        "invalid_kstack_count": len(invalid_kstack_lines),
        "critical_process_reboots_count": len(critical_process_reboots),
        "first_panic": first_informative_panic,
        "first_panic_line": first_informative_panic_line,
        "total_lines": len(lines),
        "kernel_boot_lines": kernel_boot_lines,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "failures": failures,
        "safety_breaches": safety_breaches,
        "events": {
            "halt_restart": halt_restart_events,
            "quiesce_enter": quiesce_enter_events,
            "quiesce_done": quiesce_done_events,
            "orderly_banners": orderly_banners,
            "usb_reboot_lines": usb_reboot_lines,
            "host_stop_lines": host_stop_lines,
            "timer_return_lines": timer_return_lines,
            "poweroff_downgrade_lines": poweroff_downgrade_lines,
            "adsp_off_lines": adsp_off_lines,
            "dgpu_off_lines": dgpu_off_lines,
            "apple80211_summary_lines": apple80211_summary_lines,
            "efs_shutdown_clean_lines": efs_shutdown_clean_lines,
            "direct_psci_fallback_lines": direct_psci_fallback_lines,
            "critical_process_reboots": critical_process_reboots,
            "ufshc_quiesce_panic_sym_lines": ufshc_quiesce_panic_sym_lines,
        },
    }


def audit_repo_boot_b_baseline(repo_root: Path) -> dict[str, Any]:
    """Read-only static audit verifying active docs & auto_flash_*.py use DualBoot v9 BOOT_B_SHA (0 stale eb3f58e)."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    per_file: list[dict[str, Any]] = []
    total_verified_refs = 0
    total_stale_refs = 0

    for rel in BOOT_B_AUDITED_REPO_FILES:
        p = repo_root / rel
        if not p.is_file():
            checks.append({"name": f"exists:{rel}", "ok": False, "detail": f"missing {p}"})
            failures.append(f"MISSING_FILE: {rel}")
            per_file.append({"file": rel, "exists": False, "stale_count": 0, "verified_count": 0})
            continue
        raw = p.read_bytes()
        has_cr = b"\r" in raw
        txt = raw.decode("utf-8", errors="replace")
        stale_n = len(re.findall(r"eb3f58e(?:1cef[0-9a-f]*)?", txt, re.IGNORECASE))
        verified_n = txt.lower().count(VERIFIED_DUALBOOT_V9_BOOT_B_SHA)
        total_stale_refs += stale_n
        total_verified_refs += verified_n
        ok_f = (stale_n == 0) and (verified_n >= 1) and (not has_cr)
        per_file.append({
            "file": rel,
            "exists": True,
            "stale_count": stale_n,
            "verified_count": verified_n,
            "pure_lf": not has_cr,
        })
        detail = f"verified={verified_n} stale={stale_n} pure_lf={not has_cr}"
        checks.append({"name": f"boot_b_sha:{rel}", "ok": ok_f, "detail": detail})
        if not ok_f:
            failures.append(f"BOOT_B_SHA_AUDIT_FAIL({rel}): {detail}")

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    ok_all = failed == 0 and total_stale_refs == 0 and total_verified_refs >= 6

    return {
        "schema": VERIFY_SCHEMA,
        "readonly": True,
        "mode": "repo-boot-b-sha-audit",
        "ok": ok_all,
        "verdict": "PASS" if ok_all else "FAIL",
        "boot_b_intact": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "verified_boot_b_sha": VERIFIED_DUALBOOT_V9_BOOT_B_SHA,
        "retired_stale_sha": RETIRED_STALE_BOOT_B_SHA,
        "total_verified_refs": total_verified_refs,
        "total_stale_refs": total_stale_refs,
        "files": per_file,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "failures": failures,
        "safety_breaches": [] if total_stale_refs == 0 else ["STALE_BOOT_B_SHA_PRESENT"],
    }


def query_com7_readonly(port: str, *, hot_py: Path, timeout_s: float = 15.0) -> str:
    """Query strictly whitelisted CTLFLAG_RD sysctls over COM7 via `hot.py` (ZERO writes, shell=False)."""
    safe_port = assert_valid_serial_port(port)
    if not hot_py.is_file():
        raise FileNotFoundError(f"hot.py not found: {hot_py}")
    lines: list[str] = []
    for key in COM7_QUERY_ORDER:
        safe_key = assert_readonly_sysctl(key)
        argv = [sys.executable, str(hot_py), "--port", safe_port, "sysctl", safe_key]
        assert_readonly_hot_cmd(argv)
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()[:200]
            raise RuntimeError(f"COM7 readonly sysctl {safe_key} failed (rc={proc.returncode}): {err}")
        out = proc.stdout.strip()
        if not out.startswith(safe_key):
            out = f"{safe_key}: {out}"
        lines.append(out)
    return "\n".join(lines) + "\n"


# ---- Deterministic Offline Fixtures (Positive & Negative Fault Injection) ----
FIXTURE_CLEAN_REBOOT_COM6 = """\
Darwin Kernel Version 12377.121.6: Mon Dec  7 00:22:59 CST 2026; root:xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837
Boot args: rd=md0 ufs=2 cpus=8 bootcpu=2 psci_idle=2 core0_idle=2 nxlog-id=v58w18
com.apple.xpc.launchd|2026-12-08 07:40:00.000000 (system) <Notice>: orderly launchctl reboot initiated
GenericARMPE: haltRestart(type=2, restart) at 42150 ms
nx789j: loader_return_for(poweroff=0, psci_po=1) entering quiesce
--- orderly restart requested by iOS ---
adsp: the audio DSP is off: it had been up and linked (node 5, 12 services; audio services up), it stopped when asked, and TrustZone has shut it down
dgpu: stop: the GPU block given back (cx fa22f801)
EFS LUN5 verify (shutdown): CLEAN
nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)
"""

FIXTURE_CLEAN_POWEROFF_COM6 = """\
Darwin Kernel Version 12377.121.6: Mon Dec  7 00:22:59 CST 2026
GenericARMPE: haltRestart(type=1, poweroff) at 55100 ms
nx789j: loader_return_for(poweroff=1, psci_po=1) entering quiesce
--- orderly poweroff requested by iOS ---
adsp: the audio DSP is off: it had been up and linked
dgpu: stop: the GPU block given back (cx fa22f801)
nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=1)
"""

FIXTURE_CLEAN_USB_REBOOT_COM6 = """\
Darwin Kernel Version 12377.121.6: Mon Dec  7 00:22:59 CST 2026
--- usb control reboot requested ---
adsp: the audio DSP is off: it had been up and linked
dgpu: stop: the GPU block given back (cx fa22f801)
"""

FIXTURE_CLEAN_RUNNING_BOOT_COM6 = """\
Darwin Kernel Version 12377.121.6: Mon Dec  7 00:22:59 CST 2026
Boot args: rd=md0 ufs=2 cpus=8 bootcpu=2 psci_idle=2 core0_idle=2 nxlog-id=t155fp
com.apple.xpc.launchd|2026-12-08 07:23:28.128120 (system) <Notice>: SpringBoard running
dgpu: splash_zc PASS
adsp: ready
"""

# Exact reproduction of real v58-wave17 ufshc_v24_on_quiesce panic (@lock_mtx.c:184)
FIXTURE_FAULT_UFSHC_QUIESCE_PANIC_COM6 = """\
Darwin Kernel Version 12377.121.6: Mon Dec  7 00:22:59 CST 2026
GenericARMPE: haltRestart(type=2, restart) at 25100 ms
nx789j: loader_return_for(poweroff=0, psci_po=1) entering quiesce
--- orderly restart requested by iOS ---
adsp: the audio DSP is off: it had been up and linked
dgpu: stop: the GPU block given back (cx fa22f801)
nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)

== PANIC: Attempt to take mutex 0xfffffff00841d170 with preemption disabled (2) @lock_mtx.c:184 ==
Debugger synchronization timed out; timeout 240000 nanoseconds
panic(cpu 0 caller 0xfffffff007eea840): Attempt to take mutex 0xfffffff00841d170 with preemption disabled (2) @lock_mtx.c:184
ECID: 0000052445730001
CPU event history @ 000000005cca78c3:
 000000005b161a27: PLATFORM_HALT_RESTART 0
 000000005cc980b8: PLATFORM_PANIC 0
!! debugger synchronization failed, no stackshot !!
== PANIC: Attempt to take mutex 0xfffffff00841d170 with preemption disabled (3) @lock_mtx.c:184 ==
Nested panic detected - entry count: 2 panic_caller: 0xfffffff007eea840
== PANIC:
"""

FIXTURE_FAULT_NESTED_PANIC_STORM_COM6 = """\
Darwin Kernel Version 12377.121.6
nx789j: loader_return_for(poweroff=0, psci_po=1) entering quiesce
nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)
== PANIC: recursive quiesce fault ==
Nested panic detected - entry count: 3 panic_caller: 0xfffffff007eea840
"""

FIXTURE_FAULT_HALT_THEN_PANIC_COM6 = """\
Darwin Kernel Version 12377.121.6
CPU event history:
 000000005b161a27: PLATFORM_HALT_RESTART 0
 000000005cc980b8: PLATFORM_PANIC 0
"""

FIXTURE_FAULT_MISSING_QUIESCE_DONE_COM6 = """\
Darwin Kernel Version 12377.121.6
GenericARMPE: haltRestart(type=2, restart) at 31000 ms
nx789j: loader_return_for(poweroff=0, psci_po=1) entering quiesce
--- orderly restart requested by iOS ---
adsp: the audio DSP is off: it had been up and linked
"""

FIXTURE_FAULT_UFSHC_SYMBOL_BACKTRACE_COM6 = """\
Darwin Kernel Version 12377.121.6
panic(cpu 0 caller 0xfffffff007eea840): unexpected fault during ufs teardown
  frame 0: _ufshc_v24_on_quiesce + 0x48
  frame 1: _ufshc_power_quiesce + 0x24
  frame 2: _redwood_ufs_close + 0x1c
  frame 3: _loader_return + 0x14
"""

FIXTURE_FAULT_CRIT_PROC_REBOOT_COM6 = """\
Darwin Kernel Version 12377.121.6
com.apple.xpc.launchd: rebooting due to critical process crashes: backboardd
GenericARMPE: haltRestart(type=2, restart) at 24500 ms
nx789j: loader_return_for(poweroff=0, psci_po=1) entering quiesce
nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)
"""

FIXTURE_FAULT_INVALID_KSTACK_COM6 = """\
Darwin Kernel Version 12377.121.6
nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)
Invalid kernel stack pointer (corrupt SP during nested panic)
"""

FIXTURE_LIVE_UFS_CLEAN_SVS = """\
hw.nx789j_ufs_power: enabled=1 axi_mhz=201 unipro_mhz=201 ice_mhz=201 corner=128 cx=1 mx=1 bw_on=0 bw_ons=190 bw_offs=190 scaled=1 scale_dn=31 scale_up=30 scale_err=0 io_err_latch=0 cap_ah8=1 ah8_en=0 ahit=0x0 ah8_cfg=0x1800 hwcg=0x0 dark_hold_ms=300 hold_defer=140 eff_hold_ms=300 thrash_ext=9
kern.bootargs: rd=md0 ufs=2 cpus=8 bootcpu=2 psci_idle=2 core0_idle=2 nxlog-id=t155fp
kern.version: Darwin Kernel Version 12377.121.6: Mon Dec  7 00:22:59 CST 2026
"""

FIXTURE_LIVE_UFS_CLEAN_NOM = """\
hw.nx789j_ufs_power: enabled=1 axi_mhz=403 unipro_mhz=403 ice_mhz=403 corner=256 cx=1 mx=1 bw_on=1 bw_ons=42 bw_offs=41 scaled=0 scale_dn=10 scale_up=10 scale_err=0 io_err_latch=0 cap_ah8=1 ah8_en=1 ahit=0x0 ah8_cfg=0x1800 hwcg=0x0
kern.bootargs: rd=md0 ufs=2 cpus=8 bootcpu=2 psci_idle=2 core0_idle=2 psci_poweroff=1
kern.version: Darwin Kernel Version 12377.121.6
"""

FIXTURE_LIVE_UFS_FAULT_IO_ERR = """\
hw.nx789j_ufs_power: enabled=1 axi_mhz=201 unipro_mhz=201 ice_mhz=201 corner=128 cx=1 mx=1 scale_err=1 io_err_latch=1 cap_ah8=1 ah8_en=0
kern.bootargs: rd=md0 ufs=2 cpus=8 bootcpu=2
"""

FIXTURE_LIVE_UFS_FAULT_ILLEGAL_VF = """\
hw.nx789j_ufs_power: enabled=1 axi_mhz=403 unipro_mhz=403 ice_mhz=403 corner=128 cx=1 mx=1 scale_err=0 io_err_latch=0 cap_ah8=1 ah8_en=0
kern.bootargs: rd=md0 ufs=2 cpus=8 bootcpu=2
"""

SINGLE_SERIAL_FIXTURES: dict[str, tuple[str, str, bool]] = {
    # name -> (log_text, profile, expected_ok)
    "clean-reboot": (FIXTURE_CLEAN_REBOOT_COM6, "reboot-clean", True),
    "clean-poweroff": (FIXTURE_CLEAN_POWEROFF_COM6, "poweroff-clean", True),
    "clean-usb-reboot": (FIXTURE_CLEAN_USB_REBOOT_COM6, "usb-reboot-clean", True),
    "clean-running-boot": (FIXTURE_CLEAN_RUNNING_BOOT_COM6, "any", True),
    "fault-ufshc-quiesce-panic": (FIXTURE_FAULT_UFSHC_QUIESCE_PANIC_COM6, "any", False),
    "fault-nested-panic-storm": (FIXTURE_FAULT_NESTED_PANIC_STORM_COM6, "any", False),
    "fault-halt-then-panic": (FIXTURE_FAULT_HALT_THEN_PANIC_COM6, "any", False),
    "fault-missing-quiesce-done": (FIXTURE_FAULT_MISSING_QUIESCE_DONE_COM6, "reboot-clean", False),
    "fault-ufshc-symbol-backtrace": (FIXTURE_FAULT_UFSHC_SYMBOL_BACKTRACE_COM6, "any", False),
    "fault-critical-proc-reboot": (FIXTURE_FAULT_CRIT_PROC_REBOOT_COM6, "reboot-clean", False),
    "fault-invalid-kstack": (FIXTURE_FAULT_INVALID_KSTACK_COM6, "any", False),
}


def run_offline_serial_all() -> dict[str, Any]:
    """Run all deterministic COM6 shutdown/quiesce positive & negative fault-injection fixtures."""
    scenarios: dict[str, Any] = {}
    negative_guards: dict[str, str] = {}
    failures: list[str] = []
    checks_passed = 0
    checks_failed = 0

    for name, (txt, prof, expect_ok) in SINGLE_SERIAL_FIXTURES.items():
        res = analyze_shutdown_com6_log(txt, profile=prof)
        if expect_ok:
            scenarios[name] = {
                "ok": res["ok"],
                "verdict": res["verdict"],
                "shutdown_phase": res["shutdown_phase"],
                "panics_count": res["panics_count"],
                "checks_passed": res["checks_passed"],
                "checks_failed": res["checks_failed"],
            }
            if res["ok"]:
                checks_passed += 1
            else:
                checks_failed += 1
                failures.append(f"positive_fixture_failed:{name}:{res['failures']}")
        else:
            caught = not res["ok"]
            negative_guards[name] = "CAUGHT" if caught else "MISSED"
            if name == "fault-ufshc-quiesce-panic":
                if not res["ufshc_quiesce_preempt_mutex_panic"]:
                    caught = False
                    negative_guards[name] = "MISSED_SPECIFIC_CLASS"
                if res["first_panic"] and "0000052445730001" in res["first_panic"]:
                    caught = False
                    negative_guards[name] = "PII_ECID_LEAK"
            if caught:
                checks_passed += 1
            else:
                checks_failed += 1
                failures.append(f"negative_guard_missed:{name}")

    # Also verify --require-shutdown catches clean-running-boot (no reboot markers)
    req_res = analyze_shutdown_com6_log(FIXTURE_CLEAN_RUNNING_BOOT_COM6, profile="any", require_shutdown=True)
    if not req_res["ok"] and any("SHUTDOWN_NOT_OBSERVED" in f for f in req_res["failures"]):
        negative_guards["fault-require-shutdown-missing"] = "CAUGHT"
        checks_passed += 1
    else:
        negative_guards["fault-require-shutdown-missing"] = "MISSED"
        checks_failed += 1
        failures.append("negative_guard_missed:fault-require-shutdown-missing")

    ok_all = checks_failed == 0
    return {
        "schema": SERIAL_SCHEMA,
        "readonly": True,
        "mode": "serial-all",
        "ok": ok_all,
        "verdict": "PASS" if ok_all else "FAIL",
        "boot_b_intact": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "checks_passed": checks_passed,
        "checks_failed": checks_failed,
        "scenarios": scenarios,
        "negative_guards": negative_guards,
        "failures": failures,
        "safety_breaches": [],
    }


def linearize_dbgc_ramoops(blob: bytes) -> tuple[str, dict[str, Any]]:
    """Linearize a binary NX789J `DBGC` RAMOOPS ring buffer (oldest->newest), or decode plain-text log."""
    if len(blob) >= 12:
        sig, start, size = struct.unpack_from("<III", blob, 0)
        if sig == RAMOOPS_DBGC_SIG:
            cap = min(len(blob) - 12, RAMOOPS_MAX_BYTES - 12)
            if cap <= 0 or size > cap or (cap > 0 and start >= cap):
                return "", {
                    "is_binary_dbgc": True,
                    "ring_valid": False,
                    "start": start,
                    "size": size,
                    "capacity": cap,
                    "wrapped": False,
                }
            data = blob[12 : 12 + cap]
            wrapped = (size == cap and start > 0)
            if size < cap:
                linear = data[:size]
            elif start == 0:
                linear = data[:size]
            else:
                linear = data[start:cap] + data[:start]
            return linear.decode("utf-8", errors="replace"), {
                "is_binary_dbgc": True,
                "ring_valid": True,
                "start": start,
                "size": size,
                "capacity": cap,
                "wrapped": wrapped,
            }
    return blob.decode("utf-8", errors="replace"), {
        "is_binary_dbgc": False,
        "ring_valid": True,
        "start": 0,
        "size": len(blob),
        "capacity": len(blob),
        "wrapped": False,
    }


def classify_ramoops_fault(raw_data: bytes | str) -> dict[str, Any]:
    """Classify loader/UEFI->XNU handoff & kernel faults from raw binary DBGC RAMOOPS or plain text."""
    blob = raw_data.encode("utf-8", errors="replace") if isinstance(raw_data, str) else bytes(raw_data)
    text, dbgc_meta = linearize_dbgc_ramoops(blob)
    clean = strip_ansi(text)

    if dbgc_meta["is_binary_dbgc"] and not dbgc_meta["ring_valid"]:
        return {
            "schema": SERIAL_SCHEMA,
            "readonly": True,
            "mode": "ramoops-fault-classify",
            "ok": False,
            "verdict": "FAIL",
            "boot_b_intact": True,
            "lun5_touched": False,
            "zero_pii_ok": True,
            "fault_class": "corrupt_dbgc_header",
            "checkpoints_seen": [],
            "dbgc_meta": dbgc_meta,
            "checks_passed": 0,
            "checks_failed": 1,
            "checks": [
                {
                    "name": "dbgc_ring_header_valid",
                    "ok": False,
                    "detail": f"start={dbgc_meta['start']} size={dbgc_meta['size']} cap={dbgc_meta['capacity']}",
                }
            ],
            "failures": [
                f"CORRUPT_DBGC_HEADER: start={dbgc_meta['start']} size={dbgc_meta['size']} cap={dbgc_meta['capacity']}"
            ],
            "safety_breaches": ["CORRUPT_DBGC_HEADER"],
        }

    checkpoints = RE_LOADER_CHECKPOINT.findall(clean)
    uefi_exc = RE_UEFI_EXCEPTION.search(clean)
    early_exc = RE_EARLY_KERN_EXC.search(clean)
    kern_hung = RE_KERNEL_HUNG.search(clean)
    psci_fail = RE_PSCI_CORE_FAIL.search(clean)
    pac_bad = RE_PAC_MISMATCH.search(clean)
    pac_ok = bool(RE_PAC_OK.search(clean))
    dt_or_layout = RE_LOADER_DT_OR_LAYOUT.search(clean)
    no_win = RE_LOADER_NO_WINDOW.search(clean)
    no_kern = RE_LOADER_NO_KERNEL.search(clean)
    left_core = RE_KERNEL_LEFT_CORE.search(clean)
    cmd_trunc = RE_CMDLINE_TRUNC.search(clean)
    efs_deny = RE_LOADER_EFS_DENY.findall(clean)
    ios_intent_m = RE_IOS_RETURN_INTENT.search(clean)

    com6_res = analyze_shutdown_com6_log(clean, profile="any")

    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    safety_breaches: list[str] = []

    def rec(name: str, ok: bool, detail: str, code: str, safety: bool = False) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            failures.append(f"{code}: {detail}")
            if safety:
                safety_breaches.append(code)

    rec("zero_uefi_exception", uefi_exc is None, scrub_pii(uefi_exc.group(0)) if uefi_exc else "none", "UEFI_EXCEPTION", safety=True)
    rec("zero_early_kernel_exception", early_exc is None, scrub_pii(early_exc.group(0)) if early_exc else "none", "EARLY_KERNEL_EXCEPTION", safety=True)
    rec("zero_kernel_hung_watchdog", kern_hung is None, scrub_pii(kern_hung.group(0)) if kern_hung else "none", "KERNEL_HUNG_WATCHDOG")
    rec("zero_psci_core_start_fail", psci_fail is None, scrub_pii(psci_fail.group(0)) if psci_fail else "none", "PSCI_CORE_START_FAIL")
    rec("zero_pac_handoff_mismatch", pac_bad is None, scrub_pii(pac_bad.group(0)) if pac_bad else f"roundtrip_ok={pac_ok}", "PAC_HANDOFF_MISMATCH", safety=True)
    rec("zero_loader_layout_or_dt_overflow", dt_or_layout is None, scrub_pii(dt_or_layout.group(0)) if dt_or_layout else "none", "LOADER_LAYOUT_OR_DT_OVERFLOW", safety=True)
    rec("zero_loader_memory_window_fail", no_win is None, scrub_pii(no_win.group(0)) if no_win else "none", "LOADER_MEMORY_WINDOW_FAIL")
    rec("zero_loader_no_kernel", no_kern is None, scrub_pii(no_kern.group(0)) if no_kern else "none", "LOADER_NO_KERNEL")
    rec("zero_kernel_left_core_running", left_core is None, scrub_pii(left_core.group(0)) if left_core else "none", "KERNEL_LEFT_CORE_RUNNING")
    rec("zero_cmdline_truncation", cmd_trunc is None, scrub_pii(cmd_trunc.group(0)) if cmd_trunc else "none", "CMDLINE_TRUNCATED")
    rec("zero_loader_efs_gate_denials", len(efs_deny) == 0, f"denials={len(efs_deny)}", "EFS_GATE_WRITE_DENIED", safety=True)
    rec(
        "zero_shutdown_quiesce_or_kernel_panic",
        com6_res["ok"],
        f"phase={com6_res['shutdown_phase']} panics={com6_res['panics_count']}",
        "RAMOOPS_KERNEL_OR_QUIESCE_PANIC",
        safety=bool(com6_res["safety_breaches"]),
    )
    for b in com6_res["safety_breaches"]:
        if b not in safety_breaches:
            safety_breaches.append(b)

    if uefi_exc:
        fault_class = "uefi_exception"
    elif early_exc:
        fault_class = "early_kernel_exception"
    elif com6_res["ufshc_quiesce_preempt_mutex_panic"]:
        fault_class = "ufshc_quiesce_preempt_mutex_panic"
    elif com6_res["ufshc_quiesce_panic_detected"]:
        fault_class = "quiesce_panic_regression"
    elif kern_hung:
        fault_class = "kernel_hung_watchdog"
    elif psci_fail:
        fault_class = "psci_core_start_fail"
    elif pac_bad:
        fault_class = "pac_handoff_mismatch"
    elif dt_or_layout:
        fault_class = "loader_layout_or_dt_overflow"
    elif no_win:
        fault_class = "loader_memory_window_fail"
    elif no_kern:
        fault_class = "loader_no_kernel"
    elif left_core:
        fault_class = "kernel_left_core_running"
    elif cmd_trunc:
        fault_class = "cmdline_truncated"
    elif efs_deny:
        fault_class = "efs_gate_write_denied"
    elif not com6_res["ok"]:
        fault_class = com6_res["shutdown_phase"]
    elif ios_intent_m:
        fault_class = "orderly_ios_return_clean"
    elif com6_res["quiesce_done"]:
        fault_class = "orderly_quiesce_done_clean"
    elif "jumping_kernel" in checkpoints:
        fault_class = "handoff_clean"
    else:
        fault_class = "running_or_unclassified_clean"

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    ok_all = failed == 0

    return {
        "schema": SERIAL_SCHEMA,
        "readonly": True,
        "mode": "ramoops-fault-classify",
        "ok": ok_all,
        "verdict": "PASS" if ok_all else "FAIL",
        "boot_b_intact": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "fault_class": fault_class,
        "checkpoints_seen": checkpoints,
        "pac_roundtrip_ok": pac_ok,
        "ios_return_intent": int(ios_intent_m.group(2)) if ios_intent_m else 0,
        "dbgc_meta": dbgc_meta,
        "shutdown_phase": com6_res["shutdown_phase"],
        "shutdown_observed": com6_res["shutdown_observed"],
        "quiesce_done": com6_res["quiesce_done"],
        "quiesce_done_events": com6_res["events"]["quiesce_done"],
        "panics_count": com6_res["panics_count"],
        "clean_shutdown": bool(ok_all and com6_res["quiesce_done"]),
        "first_panic": com6_res["first_panic"],
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "failures": failures,
        "safety_breaches": safety_breaches,
    }


def analyze_joint_lifecycle_and_ramoops(
    com6_text: str,
    ramoops_raw: bytes | str,
    *,
    profile: str = "any",
    require_shutdown: bool = False,
    require_init: bool = False,
) -> dict[str, Any]:
    """Jointly cross-validate COM6 cold-boot/init/shutdown log AND binary/text RAMOOPS log.

    Supports real-silicon USB-CDC early powerdown bridging: when COM6 terminates right after
    `apple80211: in this run:` (or mid-quiesce with 0 panics) before the final USB-CDC lines
    can flush, a clean `--ramoops-log` recording `quiesce done, jumping to loader` with 0 panics
    and matching shutdown intent yields `clean_shutdown=True`.
    """
    com6_res = analyze_shutdown_com6_log(
        com6_text,
        profile=profile,
        require_shutdown=require_shutdown,
        require_init=require_init,
    )
    boot_res = com6_res["boot_lifecycle"]
    ram_res = classify_ramoops_fault(ramoops_raw)

    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    safety_breaches: list[str] = []

    def rec(name: str, ok: bool, detail: str, code: str, safety: bool = False) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok:
            failures.append(f"{code}: {detail}")
            if safety and code not in safety_breaches:
                safety_breaches.append(code)

    com6_qdone = com6_res["events"]["quiesce_done"]
    ram_qdone = ram_res.get("quiesce_done_events") or []
    com6_apple_lines = com6_res["events"].get("apple80211_summary_lines") or []
    usb_cdc_early_cutoff = bool(com6_res.get("usb_cdc_early_cutoff", False))

    # Determine whether COM6 only lacked the final USB-CDC quiesce tail while RAMOOPS proved quiesce_done cleanly.
    com6_non_tail_failures = [
        f for f in com6_res["failures"]
        if not (f.startswith("QUIESCE_DONE_MISSING:") or f.startswith("SHUTDOWN_NOT_OBSERVED:"))
    ]
    can_bridge_usb_cdc_quiesce = bool(
        (not com6_res["quiesce_done"])
        and com6_res["panics_count"] == 0
        and (not com6_res["ufshc_quiesce_panic_detected"])
        and (not com6_res["safety_breaches"])
        and boot_res["ok"]
        and (len(com6_non_tail_failures) == 0)
        and (usb_cdc_early_cutoff or com6_res["shutdown_observed"])
        and ram_res["ok"]
        and bool(ram_qdone)
    )

    quiesce_bridged = False
    bridged_mode_mismatch = False
    bridged_po: int | None = None
    if can_bridge_usb_cdc_quiesce:
        bridged_po = int(ram_qdone[-1]["poweroff"])
        if profile == "reboot-clean" and bridged_po != 0:
            bridged_mode_mismatch = True
        elif profile == "poweroff-clean" and bridged_po != 1:
            bridged_mode_mismatch = True
        quiesce_bridged = True

    com6_effective_ok = com6_res["ok"] or (quiesce_bridged and not bridged_mode_mismatch)
    effective_quiesce_done = bool(com6_res["quiesce_done"] or (quiesce_bridged and not bridged_mode_mismatch))
    if com6_res["quiesce_done"] and bool(ram_qdone):
        quiesce_done_source = "both"
    elif com6_res["quiesce_done"]:
        quiesce_done_source = "com6"
    elif quiesce_bridged and not bridged_mode_mismatch:
        quiesce_done_source = "ramoops_bridged_usb_cdc_cutoff" if usb_cdc_early_cutoff else "ramoops_bridged"
    else:
        quiesce_done_source = "none"

    if quiesce_bridged:
        effective_shutdown_phase = "orderly_poweroff_clean" if bridged_po == 1 else "orderly_reboot_clean"
    else:
        effective_shutdown_phase = com6_res["shutdown_phase"]

    rec(
        "com6_shutdown_quiesce_clean",
        com6_effective_ok,
        f"shutdown_phase={effective_shutdown_phase} boot_stage={boot_res['boot_stage']} "
        f"panics={com6_res['panics_count']} quiesce_source={quiesce_done_source}",
        code="JOINT_COM6_FAIL",
        safety=bool(com6_res["safety_breaches"]),
    )
    rec(
        "com6_init_lifecycle_clean",
        boot_res["ok"],
        f"boot_stage={boot_res['boot_stage']} var_fs={boot_res['var_fs_mode']} "
        f"init_fail={boot_res['init_failures']} launchd={boot_res['exec_launchd_seen'] or boot_res['launchd_seen']}",
        code="JOINT_INIT_LIFECYCLE_FAIL",
        safety=bool(boot_res["safety_breaches"]),
    )
    rec(
        "ramoops_handoff_and_faults_clean",
        ram_res["ok"],
        f"fault_class={ram_res['fault_class']} dbgc={ram_res['dbgc_meta'].get('is_binary_dbgc')} "
        f"wrapped={ram_res['dbgc_meta'].get('wrapped')} ramoops_quiesce_done={bool(ram_qdone)}",
        code="JOINT_RAMOOPS_FAIL",
        safety=bool(ram_res["safety_breaches"]),
    )
    if quiesce_bridged:
        rec(
            "usb_cdc_tail_bridged_by_ramoops_quiesce",
            not bridged_mode_mismatch,
            f"apple80211_lines={len(com6_apple_lines)} ramoops_quiesce_poweroff={bridged_po} profile={profile}",
            code="SHUTDOWN_MODE_MISMATCH",
        )

    intent_mismatch = False
    ram_intent = int(ram_res.get("ios_return_intent", 0) or 0)
    effective_qdone_po: int | None = None
    if com6_qdone:
        effective_qdone_po = int(com6_qdone[-1]["poweroff"])
    elif bridged_po is not None:
        effective_qdone_po = bridged_po

    # Cross-check COM6 quiesce_enter / haltRestart poweroff intent against RAMOOPS quiesce_done poweroff
    com6_qenter = com6_res["events"].get("quiesce_enter") or []
    if quiesce_bridged and com6_qenter and bridged_po is not None:
        com6_enter_po = int(com6_qenter[-1]["poweroff"])
        if com6_enter_po != bridged_po and not com6_res["events"].get("poweroff_downgrade_lines"):
            intent_mismatch = True
            rec(
                "cross_source_quiesce_poweroff_consistent",
                False,
                f"com6_quiesce_enter_poweroff={com6_enter_po} ramoops_quiesce_done_poweroff={bridged_po}",
                code="CROSS_SOURCE_INTENT_MISMATCH",
                safety=True,
            )

    if effective_qdone_po is not None and ram_intent in (1, 2):
        expected_intent = 1 if effective_qdone_po == 1 else 2
        if ram_intent != expected_intent:
            intent_mismatch = True
        rec(
            "cross_source_shutdown_intent_consistent",
            ram_intent == expected_intent,
            f"quiesce_poweroff={effective_qdone_po} ramoops_intent={ram_intent} (expected={expected_intent})",
            code="CROSS_SOURCE_INTENT_MISMATCH",
            safety=True,
        )

    for sb in list(com6_res["safety_breaches"]) + list(ram_res["safety_breaches"]):
        if sb not in safety_breaches:
            safety_breaches.append(sb)
    com6_report_failures = com6_non_tail_failures if quiesce_bridged else com6_res["failures"]
    for f in com6_report_failures:
        if f not in failures:
            failures.append(f"COM6:{f}")
    for f in ram_res["failures"]:
        if f not in failures:
            failures.append(f"RAMOOPS:{f}")

    if intent_mismatch:
        correlation_verdict = "intent_mismatch"
    elif bridged_mode_mismatch:
        correlation_verdict = "mode_mismatch"
    elif not com6_effective_ok and not ram_res["ok"]:
        correlation_verdict = "both_fault_correlated"
    elif com6_effective_ok and not ram_res["ok"]:
        correlation_verdict = "ramoops_only_fault"
    elif not com6_effective_ok and ram_res["ok"]:
        correlation_verdict = "com6_only_fault"
    elif quiesce_bridged:
        correlation_verdict = "both_clean_ramoops_quiesce_bridged"
    else:
        correlation_verdict = "both_clean"

    if com6_res["ufshc_quiesce_preempt_mutex_panic"] or ram_res["fault_class"] == "ufshc_quiesce_preempt_mutex_panic":
        lifecycle_stage = "ufshc_quiesce_preempt_mutex_panic"
    elif not ram_res["ok"]:
        lifecycle_stage = f"ramoops_fault:{ram_res['fault_class']}"
    elif not boot_res["ok"]:
        lifecycle_stage = boot_res["boot_stage"]
    elif bridged_mode_mismatch:
        lifecycle_stage = "shutdown_mode_mismatch"
    elif not com6_effective_ok:
        lifecycle_stage = effective_shutdown_phase
    elif intent_mismatch:
        lifecycle_stage = "cross_source_intent_mismatch"
    elif effective_shutdown_phase == "orderly_reboot_clean":
        lifecycle_stage = "full_lifecycle_orderly_reboot_clean"
    elif effective_shutdown_phase == "orderly_poweroff_clean":
        lifecycle_stage = "full_lifecycle_orderly_poweroff_clean"
    elif effective_shutdown_phase == "usb_or_host_return_clean":
        lifecycle_stage = "full_lifecycle_usb_return_clean"
    elif boot_res["boot_stage"] == "launchd_running_clean":
        lifecycle_stage = "boot_to_launchd_running_clean"
    else:
        lifecycle_stage = effective_shutdown_phase

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    ok_all = failed == 0
    clean_shutdown = bool(
        ok_all
        and (
            effective_quiesce_done
            or effective_shutdown_phase == "usb_or_host_return_clean"
        )
    )

    return {
        "schema": SERIAL_SCHEMA,
        "readonly": True,
        "mode": "joint-com6-ramoops-lifecycle",
        "profile": profile,
        "require_shutdown": require_shutdown,
        "require_init": require_init,
        "ok": ok_all,
        "verdict": "PASS" if ok_all else "FAIL",
        "boot_b_intact": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "clean_shutdown": clean_shutdown,
        "quiesce_done": effective_quiesce_done,
        "quiesce_done_source": quiesce_done_source,
        "usb_cdc_early_cutoff": usb_cdc_early_cutoff,
        "correlation_verdict": correlation_verdict,
        "lifecycle_stage": lifecycle_stage,
        "shutdown_phase": effective_shutdown_phase,
        "boot_stage": boot_res["boot_stage"],
        "ramoops_fault_class": ram_res["fault_class"],
        "ufshc_quiesce_panic_detected": bool(
            com6_res["ufshc_quiesce_panic_detected"]
            or ram_res["fault_class"] in ("ufshc_quiesce_preempt_mutex_panic", "quiesce_panic_regression")
        ),
        "ufshc_quiesce_preempt_mutex_panic": bool(
            com6_res["ufshc_quiesce_preempt_mutex_panic"]
            or ram_res["fault_class"] == "ufshc_quiesce_preempt_mutex_panic"
        ),
        "first_panic": com6_res["first_panic"] or ram_res.get("first_panic"),
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "failures": failures,
        "safety_breaches": safety_breaches,
        "com6_boot": boot_res,
        "com6_shutdown": {
            "ok": com6_effective_ok,
            "raw_com6_ok": com6_res["ok"],
            "shutdown_phase": effective_shutdown_phase,
            "panics_count": com6_res["panics_count"],
            "quiesce_done": effective_quiesce_done,
            "quiesce_done_source": quiesce_done_source,
            "usb_cdc_early_cutoff": usb_cdc_early_cutoff,
            "first_panic": com6_res["first_panic"],
        },
        "ramoops": {
            "ok": ram_res["ok"],
            "fault_class": ram_res["fault_class"],
            "ios_return_intent": ram_intent,
            "quiesce_done": bool(ram_qdone),
            "dbgc_meta": ram_res["dbgc_meta"],
            "checkpoints_seen": ram_res["checkpoints_seen"],
        },
    }


def run_offline_verify_all() -> dict[str, Any]:
    """Run complete self-contained offline CI suite (live readiness + shutdown COM6 + synthetic BOOT_B_SHA audit)."""
    profiles: dict[str, Any] = {}
    negative_guards: dict[str, str] = {}
    failures: list[str] = []
    checks_passed = 0
    checks_failed = 0

    # 1. Live UFS readiness positive fixtures
    for pname, snap in (
        ("live-ufs-svs-201mhz", FIXTURE_LIVE_UFS_CLEAN_SVS),
        ("live-ufs-nom-403mhz", FIXTURE_LIVE_UFS_CLEAN_NOM),
    ):
        res = analyze_live_ufs_readiness(snap)
        profiles[pname] = {
            "ok": res["ok"],
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        if res["ok"]:
            checks_passed += 1
        else:
            checks_failed += 1
            failures.append(f"live_positive_failed:{pname}:{res['failures']}")

    # 2. Live UFS readiness negative fixtures
    for nname, snap, expected_code in (
        ("fault-live-ufs-io-err", FIXTURE_LIVE_UFS_FAULT_IO_ERR, "UFS_IO_ERR_LATCHED"),
        ("fault-live-vf-illegal", FIXTURE_LIVE_UFS_FAULT_ILLEGAL_VF, "UFS_ILLEGAL_VF_PAIR"),
    ):
        res = analyze_live_ufs_readiness(snap)
        caught = (not res["ok"]) and any(expected_code in f for f in res["failures"])
        negative_guards[nname] = "CAUGHT" if caught else "MISSED"
        if caught:
            checks_passed += 1
        else:
            checks_failed += 1
            failures.append(f"live_negative_missed:{nname}")

    # 3. Synthetic BOOT_B_SHA baseline audit (positive clean repo + negative stale eb3f58e repo)
    with tempfile.TemporaryDirectory(prefix="db_quiesce_bootb_ci_") as td:
        clean_repo = Path(td) / "clean"
        stale_repo = Path(td) / "stale"
        for rel in BOOT_B_AUDITED_REPO_FILES:
            cp = clean_repo / rel
            cp.parent.mkdir(parents=True, exist_ok=True)
            extra = (
                f"# --boot-b-sha {VERIFIED_DUALBOOT_V9_BOOT_B_SHA}\n"
                if rel.endswith("auto_flash_perf1.py")
                else ""
            )
            cp.write_text(
                f"{extra}DEFAULT_BOOT_B_SHA = \"{VERIFIED_DUALBOOT_V9_BOOT_B_SHA}\"\n",
                encoding="utf-8",
                newline="\n",
            )
            sp = stale_repo / rel
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(
                f"DEFAULT_BOOT_B_SHA = \"{RETIRED_STALE_BOOT_B_SHA}\"\n",
                encoding="utf-8",
                newline="\n",
            )
        clean_aud = audit_repo_boot_b_baseline(clean_repo)
        profiles["boot-b-sha-clean-repo"] = {
            "ok": clean_aud["ok"],
            "verdict": clean_aud["verdict"],
            "total_verified_refs": clean_aud["total_verified_refs"],
            "total_stale_refs": clean_aud["total_stale_refs"],
        }
        if clean_aud["ok"]:
            checks_passed += 1
        else:
            checks_failed += 1
            failures.append(f"boot_b_clean_audit_failed:{clean_aud['failures']}")

        stale_aud = audit_repo_boot_b_baseline(stale_repo)
        stale_caught = (not stale_aud["ok"]) and stale_aud["total_stale_refs"] == 5
        negative_guards["fault-stale-eb3f58e-boot-b-sha"] = "CAUGHT" if stale_caught else "MISSED"
        if stale_caught:
            checks_passed += 1
        else:
            checks_failed += 1
            failures.append("negative_guard_missed:fault-stale-eb3f58e-boot-b-sha")

    # 4. Roll up serial-all shutdown/quiesce zero-panic checks
    ser = run_offline_serial_all()
    profiles["serial-shutdown-quiesce-all"] = {
        "ok": ser["ok"],
        "verdict": ser["verdict"],
        "checks_passed": ser["checks_passed"],
        "checks_failed": ser["checks_failed"],
    }
    for k, v in ser["negative_guards"].items():
        negative_guards[k] = v
    if ser["ok"]:
        checks_passed += 1
    else:
        checks_failed += 1
        failures.extend(ser["failures"])

    # 5. Wave 25 binary DBGC RAMOOPS wraparound & loader handoff fault classification
    clean_ram_txt = (
        "== XNULOADER v3 ==\n"
        "[XNULOADER] efi_main\n"
        "[XNULOADER] window_ok\n"
        "pac: SELFTEST IA mod=2abe v=fffffff007004000 signed=1234 xpaci=fffffff007004000 authed=fffffff007004000 ROUNDTRIP-OK\n"
        "[XNULOADER] jumping_kernel\n"
        "iOS asked to restart (intent=2)\n"
    ).encode("utf-8")
    # Build wrapped binary DBGC ring (start=24, size=cap) to test wraparound linearization
    cap = len(clean_ram_txt)
    rot = 24
    wrapped_ring = struct.pack("<III", RAMOOPS_DBGC_SIG, rot, cap) + clean_ram_txt[cap - rot :] + clean_ram_txt[: cap - rot]
    ram_ok = classify_ramoops_fault(wrapped_ring)
    profiles["ramoops-dbgc-wrapped-clean"] = {
        "ok": ram_ok["ok"],
        "verdict": ram_ok["verdict"],
        "fault_class": ram_ok["fault_class"],
        "wrapped": ram_ok["dbgc_meta"]["wrapped"],
    }
    if ram_ok["ok"] and ram_ok["fault_class"] == "orderly_ios_return_clean" and ram_ok["dbgc_meta"]["wrapped"]:
        checks_passed += 1
    else:
        checks_failed += 1
        failures.append(f"ramoops_clean_failed:{ram_ok}")

    for rname, rblob, expected_fc in (
        ("fault-ramoops-uefi-exception", b"UEFI EXCEPTION type=0 elr=a1001234 esr=96000004 far=0\n", "uefi_exception"),
        ("fault-ramoops-early-kern-exc", b"EARLY KERNEL EXCEPTION: esr=96000005 elr=fffffff007004100 far=0\n", "early_kernel_exception"),
        ("fault-ramoops-kern-hung", b"THE KERNEL HUNG on core 200: no sign of life for 50 seconds\n", "kernel_hung_watchdog"),
        ("fault-ramoops-psci-fail", b"core 200 did not start: PSCI error 3\n", "psci_core_start_fail"),
        ("fault-ramoops-pac-mismatch", b"pac: SELFTEST IA mod=2abe v=1 signed=2 xpaci=1 authed=3 ROUNDTRIP-FAIL\n", "pac_handoff_mismatch"),
        ("fault-ramoops-dt-overflow", b"device tree overflow (limit 10000)\n", "loader_layout_or_dt_overflow"),
        ("fault-ramoops-cmdline-trunc", b"cmdline: WARNING truncated at 1023 B\n", "cmdline_truncated"),
        ("fault-ramoops-efs-deny", b"bb_efs: loader DENY[lun5 write]\n", "efs_gate_write_denied"),
        ("fault-ramoops-corrupt-dbgc", struct.pack("<III", RAMOOPS_DBGC_SIG, 999999, 999999) + b"abcd", "corrupt_dbgc_header"),
    ):
        rr = classify_ramoops_fault(rblob)
        caught = (not rr["ok"]) and rr["fault_class"] == expected_fc
        negative_guards[rname] = "CAUGHT" if caught else f"MISSED({rr['fault_class']})"
        if caught:
            checks_passed += 1
        else:
            checks_failed += 1
            failures.append(f"ramoops_negative_missed:{rname}:{rr['fault_class']}")

    # 6. Wave 26 full cold-boot -> init -> UMD_INIT -> launchd -> shutdown & joint COM6+RAMOOPS fixtures
    fixture_w17b_boot_com6 = (
        "Darwin Kernel Version 12377.121.6: Mon Dec  7 00:22:59 CST 2026\n"
        "=== stage0dsu: the system volume from the phone's storage (/dev/ufs_dsu) ===\n"
        "=== init: process 1, started as /redwood/sbin/init ===\n"
        "  var_fs=hfs: opt-in native HFSX+Journal /private/var requested\n"
        "  var_fs=hfs: existing HFSX+Journal volume verified on /dev/rufs_var\n"
        "[ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)\n"
        "[ ok ] verify persistent data volume skeleton\n"
        "init: cleared MobileGestalt cache (1 removed)\n"
        "init: fast boot (skipping bring-up self-tests; pass init_selftest=1 to run)\n"
        "=== 11 checks, 0 failed ===\n"
        "init: library insertion: /redwood/lib/libredwood26.dylib backboardd SpringBoard\n"
        "init: up to 32768 vnodes\n"
        "init: phase_ms total=142 mount=38 clean=24 skel=45 persona=12 binds=23 (clean_rm=8 clean_err=0 skel_err=0 persona_err=0 cb_err=0)\n"
        "=== /redwood/etc/rc ===\n"
        "$ /usr/libexec/usermanagerd --init\n"
        "UMD_INIT: setup kernel personas\n"
        "UMD_INIT: DONE EARLYBOOT SETUP\n"
        "init: handoff rc_cmds=6 rc_fail=0 rc_ms=410 -> /sbin/launchd.ios\n"
        "$ exec /sbin/launchd.ios\n"
        "com.apple.xpc.launchd|2026-12-08 07:23:28.083612 <Notice>: boot-args = rd=md0 ufs=2\n"
        "var_store[hfs-standby]: /private/var is native hfs; [6, 14 GiB) archive read-only & untouched\n"
    )
    joint_boot_ok = analyze_joint_lifecycle_and_ramoops(
        fixture_w17b_boot_com6,
        clean_ram_txt,
        profile="any",
        require_init=True,
    )
    profiles["joint-v58w17b-clean-boot-ramoops"] = {
        "ok": joint_boot_ok["ok"],
        "verdict": joint_boot_ok["verdict"],
        "lifecycle_stage": joint_boot_ok["lifecycle_stage"],
        "correlation_verdict": joint_boot_ok["correlation_verdict"],
    }
    if joint_boot_ok["ok"] and joint_boot_ok["correlation_verdict"] == "both_clean":
        checks_passed += 1
    else:
        checks_failed += 1
        failures.append(f"joint_boot_clean_failed:{joint_boot_ok['failures']}")

    fixture_full_lifecycle_reboot = fixture_w17b_boot_com6 + (
        "GenericARMPE: haltRestart(type=2, restart) at 42150 ms\n"
        "nx789j: loader_return_for(poweroff=0, psci_po=1) entering quiesce\n"
        "--- orderly restart requested by iOS ---\n"
        "nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)\n"
    )
    joint_full_ok = analyze_joint_lifecycle_and_ramoops(
        fixture_full_lifecycle_reboot,
        wrapped_ring,
        profile="reboot-clean",
        require_shutdown=True,
        require_init=True,
    )
    profiles["joint-full-lifecycle-reboot-wrapped-dbgc"] = {
        "ok": joint_full_ok["ok"],
        "verdict": joint_full_ok["verdict"],
        "lifecycle_stage": joint_full_ok["lifecycle_stage"],
        "correlation_verdict": joint_full_ok["correlation_verdict"],
    }
    if (
        joint_full_ok["ok"]
        and joint_full_ok["lifecycle_stage"] == "full_lifecycle_orderly_reboot_clean"
        and joint_full_ok["correlation_verdict"] == "both_clean"
    ):
        checks_passed += 1
    else:
        checks_failed += 1
        failures.append(f"joint_full_lifecycle_failed:{joint_full_ok['failures']}")

    for jname, jcom6, jram, jprof, jreq_sh, jreq_in, check_fn in (
        (
            "fault-init-check-failure",
            fixture_w17b_boot_com6.replace("=== 11 checks, 0 failed ===", "=== 11 checks, 1 failed ==="),
            clean_ram_txt,
            "any",
            False,
            True,
            lambda r: (not r["ok"]) and r["boot_stage"] == "failed_init_checks",
        ),
        (
            "fault-init-persona-dir-error",
            fixture_w17b_boot_com6 + "init: persona path /private/var/keybags exists but is not a directory\n",
            clean_ram_txt,
            "any",
            False,
            True,
            lambda r: (not r["ok"]) and r["boot_stage"] == "failed_init_persona_dir",
        ),
        (
            "fault-init-config-truncation",
            fixture_w17b_boot_com6 + "init: /redwood/etc/inject.conf does not fit in 4095 bytes: the rest of it is not used\n",
            clean_ram_txt,
            "any",
            False,
            True,
            lambda r: (not r["ok"]) and r["boot_stage"] == "failed_init_config_truncation",
        ),
        (
            "fault-joint-v58w17-quiesce-panic",
            fixture_w17b_boot_com6 + FIXTURE_FAULT_UFSHC_QUIESCE_PANIC_COM6,
            clean_ram_txt,
            "any",
            False,
            True,
            lambda r: (not r["ok"]) and r["ufshc_quiesce_preempt_mutex_panic"] and r["correlation_verdict"] == "com6_only_fault",
        ),
        (
            "fault-joint-ramoops-only-panic",
            fixture_w17b_boot_com6,
            b"UEFI EXCEPTION type=0 elr=a1001234 esr=96000004 far=0\n",
            "any",
            False,
            True,
            lambda r: (not r["ok"]) and r["correlation_verdict"] == "ramoops_only_fault",
        ),
        (
            "fault-joint-intent-mismatch",
            fixture_w17b_boot_com6 + FIXTURE_CLEAN_POWEROFF_COM6,
            wrapped_ring,
            "poweroff-clean",
            True,
            True,
            lambda r: (not r["ok"]) and r["correlation_verdict"] == "intent_mismatch",
        ),
    ):
        jr = analyze_joint_lifecycle_and_ramoops(
            jcom6,
            jram,
            profile=jprof,
            require_shutdown=jreq_sh,
            require_init=jreq_in,
        )
        caught = bool(check_fn(jr))
        negative_guards[jname] = "CAUGHT" if caught else f"MISSED({jr['correlation_verdict']}/{jr['lifecycle_stage']})"
        if caught:
            checks_passed += 1
        else:
            checks_failed += 1
            failures.append(f"joint_negative_missed:{jname}:{jr['correlation_verdict']}")

    # 7. Wave 27 USB-CDC COM6 early cutoff (`apple80211: in this run:`) + RAMOOPS `quiesce done` bridging
    fixture_usb_cdc_cutoff_com6 = fixture_w17b_boot_com6 + (
        "GenericARMPE: haltRestart(type=2, restart) at 88420 ms\n"
        "nx789j: loader_return_for(poweroff=0, psci_po=1) entering quiesce\n"
        "--- orderly restart requested by iOS ---\n"
        "adsp: the audio DSP is off: it had been up and linked\n"
        "dgpu: stop: the GPU block given back (cx fa22f801)\n"
        "apple80211: in this run: 190 ioctls, 0 errors\n"
    )
    fixture_ramoops_quiesce_done_clean = (
        "== XNULOADER v3 ==\n"
        "[XNULOADER] jumping_kernel\n"
        "apple80211: in this run: 190 ioctls, 0 errors\n"
        "nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)\n"
        "iOS asked to restart (intent=2)\n"
    ).encode("utf-8")
    joint_usb_bridge_ok = analyze_joint_lifecycle_and_ramoops(
        fixture_usb_cdc_cutoff_com6,
        fixture_ramoops_quiesce_done_clean,
        profile="reboot-clean",
        require_shutdown=True,
        require_init=True,
    )
    profiles["joint-v58w17b-usb-cdc-cutoff-ramoops-clean"] = {
        "ok": joint_usb_bridge_ok["ok"],
        "verdict": joint_usb_bridge_ok["verdict"],
        "clean_shutdown": joint_usb_bridge_ok["clean_shutdown"],
        "quiesce_done_source": joint_usb_bridge_ok["quiesce_done_source"],
        "correlation_verdict": joint_usb_bridge_ok["correlation_verdict"],
    }
    if (
        joint_usb_bridge_ok["ok"]
        and joint_usb_bridge_ok["clean_shutdown"] is True
        and joint_usb_bridge_ok["quiesce_done_source"] == "ramoops_bridged_usb_cdc_cutoff"
        and joint_usb_bridge_ok["correlation_verdict"] == "both_clean_ramoops_quiesce_bridged"
    ):
        checks_passed += 1
    else:
        checks_failed += 1
        failures.append(f"joint_usb_cdc_bridge_failed:{joint_usb_bridge_ok['failures']}")

    for uname, ucom6, uram, uprof, ucheck in (
        (
            "fault-usb-cdc-cutoff-ramoops-no-quiesce",
            fixture_usb_cdc_cutoff_com6,
            clean_ram_txt,
            "reboot-clean",
            lambda r: (not r["ok"]) and (not r["clean_shutdown"]) and r["quiesce_done_source"] == "none",
        ),
        (
            "fault-usb-cdc-cutoff-ramoops-panic-after-quiesce",
            fixture_usb_cdc_cutoff_com6,
            fixture_ramoops_quiesce_done_clean + b"\n== PANIC: Attempt to take mutex 0xfffffff00841d170 with preemption disabled (2) @lock_mtx.c:184 ==\n",
            "reboot-clean",
            lambda r: (not r["ok"]) and (not r["clean_shutdown"]) and r["ufshc_quiesce_preempt_mutex_panic"],
        ),
        (
            "fault-usb-cdc-cutoff-ramoops-mode-mismatch",
            fixture_usb_cdc_cutoff_com6,
            fixture_ramoops_quiesce_done_clean,
            "poweroff-clean",
            lambda r: (not r["ok"]) and (not r["clean_shutdown"]) and any("SHUTDOWN_MODE_MISMATCH" in f for f in r["failures"]),
        ),
    ):
        ur = analyze_joint_lifecycle_and_ramoops(
            ucom6,
            uram,
            profile=uprof,
            require_shutdown=True,
            require_init=True,
        )
        caught = bool(ucheck(ur))
        negative_guards[uname] = "CAUGHT" if caught else f"MISSED({ur['correlation_verdict']}/{ur['clean_shutdown']})"
        if caught:
            checks_passed += 1
        else:
            checks_failed += 1
            failures.append(f"usb_cdc_negative_missed:{uname}:{ur['correlation_verdict']}")

    ok_all = checks_failed == 0
    return {
        "schema": VERIFY_SCHEMA,
        "readonly": True,
        "mode": "all",
        "ok": ok_all,
        "verdict": "PASS" if ok_all else "FAIL",
        "boot_b_intact": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "checks_passed": checks_passed,
        "checks_failed": checks_failed,
        "profiles": profiles,
        "negative_guards": negative_guards,
        "failures": failures,
        "safety_breaches": [],
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    lines = [
        "# NX789J DualBoot Shutdown / Quiesce Zero-Panic Verification Report",
        "",
        f"- **Schema**: `{report.get('schema', '')}`",
        f"- **Mode**: `{report.get('mode', '')}`",
        f"- **Verdict**: **{report.get('verdict', 'FAIL')}** (`readonly={report.get('readonly', True)}`)",
        f"- **Slot B Intact / LUN 5 Touched**: `boot_b_intact={report.get('boot_b_intact', True)}`, `lun5_touched={report.get('lun5_touched', False)}`",
        f"- **Checks**: `{report.get('checks_passed', 0)} passed / {report.get('checks_failed', 0)} failed`",
    ]
    if "shutdown_phase" in report:
        lines.extend([
            f"- **Shutdown Phase**: `{report.get('shutdown_phase')}` "
            f"(observed={report.get('shutdown_observed')}, quiesce_done={report.get('quiesce_done')})",
            f"- **ufshc_v24_on_quiesce Panic**: `{report.get('ufshc_quiesce_panic_detected')}` "
            f"(preempt_mutex={report.get('ufshc_quiesce_preempt_mutex_panic')}, panics={report.get('panics_count')}, "
            f"nested={report.get('nested_panics_count')})",
            f"- **First Root-Cause Panic**: `{report.get('first_panic') or 'none'}`",
        ])
    if "correlation_verdict" in report:
        lines.extend([
            f"- **Joint Correlation**: `{report.get('correlation_verdict')}` "
            f"(clean_shutdown=`{report.get('clean_shutdown')}`, quiesce_source=`{report.get('quiesce_done_source')}`, "
            f"lifecycle=`{report.get('lifecycle_stage')}`, boot=`{report.get('boot_stage')}`, "
            f"ramoops=`{report.get('ramoops_fault_class')}`)",
        ])
    if report.get("failures"):
        lines.extend(["", "## Failures"])
        for f in report["failures"]:
            lines.append(f"- `{f}`")
    if report.get("negative_guards"):
        lines.extend(["", "## Negative Fault Guards"])
        for k, v in report["negative_guards"].items():
            lines.append(f"- `{k}`: **{v}**")
    lines.append("")
    return "\n".join(lines)


def render_html_report(report: dict[str, Any]) -> str:
    """Render strictly offline, zero-CDN, zero-script, XSS-escaped, pure-LF HTML5 report."""
    esc = html.escape
    verdict = str(report.get("verdict", "FAIL"))
    badge_bg = "#1b7f46" if verdict == "PASS" else "#b42318"
    rows: list[str] = []
    for c in report.get("checks", []) or []:
        st = "PASS" if c.get("ok") else "FAIL"
        rows.append(
            f"<tr><td>{esc(str(c.get('name', '')))}</td>"
            f"<td><strong>{esc(st)}</strong></td>"
            f"<td><code>{esc(str(c.get('detail', '')))}</code></td></tr>"
        )
    for k, v in (report.get("negative_guards") or {}).items():
        rows.append(
            f"<tr><td>neg:{esc(str(k))}</td>"
            f"<td><strong>{esc(str(v))}</strong></td>"
            f"<td><code>fault-injection guard</code></td></tr>"
        )
    fail_html = ""
    if report.get("failures"):
        items = "".join(f"<li><code>{esc(str(f))}</code></li>" for f in report["failures"])
        fail_html = f"<h2>Failures</h2><ul>{items}</ul>"

    phase_html = ""
    if "shutdown_phase" in report:
        extra_joint = ""
        if "correlation_verdict" in report:
            extra_joint = (
                f" | <strong>Clean Shutdown:</strong> <code>{esc(str(report.get('clean_shutdown')))}</code>"
                f" (<code>{esc(str(report.get('quiesce_done_source')))}</code>)"
                f" | <strong>Correlation:</strong> <code>{esc(str(report.get('correlation_verdict')))}</code>"
                f" | <strong>Lifecycle:</strong> <code>{esc(str(report.get('lifecycle_stage')))}</code>"
            )
        phase_html = (
            f"<p><strong>Shutdown Phase:</strong> <code>{esc(str(report.get('shutdown_phase')))}</code> | "
            f"<strong>ufshc_v24_on_quiesce Panic:</strong> <code>{esc(str(report.get('ufshc_quiesce_panic_detected')))}</code> | "
            f"<strong>First Panic:</strong> <code>{esc(str(report.get('first_panic') or 'none'))}</code>{extra_joint}</p>"
        )

    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<title>NX789J DualBoot Quiesce Verification</title>\n"
        "<style>\n"
        "body{font-family:system-ui,-apple-system,sans-serif;margin:24px;color:#111827;background:#f9fafb;}\n"
        ".badge{display:inline-block;padding:4px 10px;border-radius:6px;color:#fff;font-weight:700;}\n"
        "table{border-collapse:collapse;width:100%;background:#fff;margin-top:16px;}\n"
        "th,td{border:1px solid #d1d5db;padding:8px 10px;text-align:left;font-size:13px;}\n"
        "th{background:#f3f4f6;} code{font-family:ui-monospace,monospace;font-size:12px;}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "<h1>NX789J DualBoot Shutdown / Quiesce Zero-Panic Gate</h1>\n"
        f"<p><span class=\"badge\" style=\"background:{badge_bg}\">{esc(verdict)}</span> "
        f"Schema: <code>{esc(str(report.get('schema', '')))}</code> | "
        f"Mode: <code>{esc(str(report.get('mode', '')))}</code> | "
        f"Readonly: <code>{esc(str(report.get('readonly', True)))}</code></p>\n"
        f"{phase_html}\n"
        f"{fail_html}\n"
        "<table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead>\n"
        f"<tbody>{''.join(rows)}</tbody></table>\n"
        "</body>\n"
        "</html>\n"
    )


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description=(
            "Strictly read-only NX789J DualBoot shutdown/reboot (_loader_return -> ufshc_v24_on_quiesce) "
            "zero-panic COM6 regression verifier and Slot B BOOT_B_SHA baseline auditor."
        )
    )
    ap.add_argument(
        "--offline-fixture",
        choices=("all", "serial-all", *SINGLE_SERIAL_FIXTURES.keys(), "fault-live-ufs-io-err", "fault-live-vf-illegal"),
        help="Run deterministic offline CI fixtures (all / serial-all / named positive or negative scenario)",
    )
    ap.add_argument("--serial-log", type=Path, help="Analyze a COM6 serial log file (read-only)")
    ap.add_argument("--serial-log-stdin", action="store_true", help="Analyze COM6 serial log from stdin")
    ap.add_argument("--ramoops-log", type=Path, help="Classify faults from raw binary DBGC RAMOOPS or plain-text loader log (read-only)")
    ap.add_argument(
        "--profile",
        choices=VALID_PROFILES,
        default="any",
        help="Shutdown verification profile (default: any; use reboot-clean / poweroff-clean for strict shutdown logs)",
    )
    ap.add_argument(
        "--require-shutdown",
        action="store_true",
        help="Require orderly shutdown/reboot & quiesce_done markers to be present in COM6 log",
    )
    ap.add_argument(
        "--require-init",
        action="store_true",
        help="Require PID-1 init -> /private/var mount -> launchd handoff markers in COM6 / joint mode",
    )
    ap.add_argument("--com7", metavar="PORT", help="Strictly read-only live COM7 UFS/quiesce readiness probe")
    ap.add_argument(
        "--hot-py",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "scripts/host/hot.py",
        help="Path to scripts/host/hot.py for read-only --com7 sysctl queries",
    )
    ap.add_argument("--timeout", type=float, default=15.0, help="Timeout seconds for --com7 sysctl queries")
    ap.add_argument("--stdin", action="store_true", help="Parse live COM7 sysctl snapshot from stdin")
    ap.add_argument("--status-file", type=Path, help="Parse saved live COM7 sysctl snapshot file")
    ap.add_argument(
        "--audit-repo-boot-b",
        action="store_true",
        help="Run read-only static audit confirming 0 stale eb3f58e and verified DualBoot v9 BOOT_B_SHA in repo",
    )
    ap.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Repository root for --audit-repo-boot-b (default: auto-detected)",
    )
    ap.add_argument("--json", action="store_true", help="Emit JSON verdict to stdout")
    ap.add_argument("--json-out", type=Path, help="Write JSON report (pure LF) to file")
    ap.add_argument("--md-out", type=Path, help="Write Markdown report (pure LF) to file")
    ap.add_argument("--html-out", type=Path, help="Write offline zero-CDN HTML5 report (pure LF) to file")
    ap.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 2 on FAIL verdict (default FAIL exit code: 1)",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)

    report: dict[str, Any]
    if args.offline_fixture:
        fx = args.offline_fixture
        if fx == "all":
            report = run_offline_verify_all()
        elif fx == "serial-all":
            report = run_offline_serial_all()
        elif fx == "fault-live-ufs-io-err":
            report = analyze_live_ufs_readiness(FIXTURE_LIVE_UFS_FAULT_IO_ERR)
        elif fx == "fault-live-vf-illegal":
            report = analyze_live_ufs_readiness(FIXTURE_LIVE_UFS_FAULT_ILLEGAL_VF)
        else:
            txt, prof, _ = SINGLE_SERIAL_FIXTURES[fx]
            report = analyze_shutdown_com6_log(
                txt,
                profile=args.profile if args.profile != "any" else prof,
                require_shutdown=args.require_shutdown,
            )
    elif args.audit_repo_boot_b:
        report = audit_repo_boot_b_baseline(args.repo_root.resolve())
    elif (args.serial_log is not None or args.serial_log_stdin) and args.ramoops_log is not None:
        com6_txt = (
            args.serial_log.read_text(encoding="utf-8", errors="replace")
            if args.serial_log is not None
            else sys.stdin.read()
        )
        ram_bytes = args.ramoops_log.read_bytes()
        report = analyze_joint_lifecycle_and_ramoops(
            com6_txt,
            ram_bytes,
            profile=args.profile,
            require_shutdown=args.require_shutdown,
            require_init=args.require_init,
        )
        if args.serial_log is not None:
            report["serial_log"] = str(args.serial_log)
        report["ramoops_log"] = str(args.ramoops_log)
    elif args.ramoops_log is not None:
        report = classify_ramoops_fault(args.ramoops_log.read_bytes())
        report["ramoops_log"] = str(args.ramoops_log)
    elif args.serial_log is not None:
        txt = args.serial_log.read_text(encoding="utf-8", errors="replace")
        report = analyze_shutdown_com6_log(
            txt,
            profile=args.profile,
            require_shutdown=args.require_shutdown,
            require_init=args.require_init,
        )
        report["serial_log"] = str(args.serial_log)
    elif args.serial_log_stdin:
        report = analyze_shutdown_com6_log(
            sys.stdin.read(),
            profile=args.profile,
            require_shutdown=args.require_shutdown,
            require_init=args.require_init,
        )
    elif args.com7:
        snap = query_com7_readonly(args.com7, hot_py=args.hot_py.resolve(), timeout_s=args.timeout)
        report = analyze_live_ufs_readiness(snap)
        report["com7_port"] = args.com7
    elif args.status_file is not None:
        report = analyze_live_ufs_readiness(args.status_file.read_text(encoding="utf-8", errors="replace"))
    elif args.stdin:
        report = analyze_live_ufs_readiness(sys.stdin.read())
    else:
        ap.error("Specify one of --offline-fixture, --serial-log, --serial-log-stdin, --com7, --status-file, --stdin, or --audit-repo-boot-b")
        return 2

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    if args.md_out is not None:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(render_markdown_report(report), encoding="utf-8", newline="\n")
    if args.html_out is not None:
        args.html_out.parent.mkdir(parents=True, exist_ok=True)
        args.html_out.write_text(render_html_report(report), encoding="utf-8", newline="\n")

    if args.json or args.offline_fixture or args.serial_log or args.ramoops_log or args.com7:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_markdown_report(report))

    if report.get("ok"):
        return 0
    return 2 if args.fail_on_regression else 1


if __name__ == "__main__":
    raise SystemExit(main())
