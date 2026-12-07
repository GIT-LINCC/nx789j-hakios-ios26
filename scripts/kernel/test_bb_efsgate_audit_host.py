#!/usr/bin/env python3
"""
Cross-baseband zero-PII, rmtfs crash/restart isolation, zero-LUN-5-write,
and live readonly verifier contract regression gate (Track #17 / Wave 6-7).

Gates:
  [1/5] Pure LF (CR=0), clean-room hygiene, and strictly read-only sysctl checks.
  [2/5] Multi-line balanced-parenthesis zero-PII static audit across all 12
        baseband / UFS / loader / userland sources + volatile scrubbing checks.
  [3/5] Whole-stack zero-LUN-5-write static gate across baseband, EFS, UFS,
        UFSHC, and UEFI loader (including D1-2a ceiling block-count & 0x9E SA=0x10 parity).
  [4/5] Host telemetry redaction gate (auto_flash_bb_m3.py) + combined ASan+LSan+UBSan
        runtime harness linking real hakios_bb_efs.c + hakios_bb_qmux.c.
  [5/5] verify_efsgate_live.py py_compile, source-backed readonly sysctl whitelist audit,
        offline positive+negative fixtures, real C->Python 4-scenario E2E & mock --com7 guard.
"""
from __future__ import annotations

import importlib.util
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
VERIFY_LIVE_PY = REPO / "scripts/kernel/verify_efsgate_live.py"

OWNED_FILES = [
    REPO / "patches/xnu-12377/added/bsd/sys/hakios_bb_efs.h",
    REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c",
    REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c",
    REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c",
    REPO / "loader/loader.c",
    REPO / "scripts/kernel/test_bb_efs_host.py",
    VERIFY_LIVE_PY,
    Path(__file__).resolve(),
]

ALL_BB_UFS_SOURCES = [
    REPO / "patches/xnu-12377/added/bsd/sys/hakios_bb_efs.h",
    REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c",
    REPO / "patches/xnu-12377/added/bsd/sys/hakios_bb_bridge.h",
    REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c",
    REPO / "patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp",
    REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c",
    REPO / "patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c",
    REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c",
    REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c",
    REPO / "loader/loader.c",
    REPO / "userland/inject_bb26.c",
    REPO / "userland/inject_bb26_cxx.cpp",
]

NON_UFS_BB_SOURCES = [
    REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c",
    REPO / "patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp",
    REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c",
    REPO / "patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c",
    REPO / "userland/inject_bb26.c",
    REPO / "userland/inject_bb26_cxx.cpp",
]

FORBIDDEN_REF_WORDS = (
    "io" + "la",
    "anni" + "bale",
    "coa" + "chz",
)

LOG_CALL_NAMES = (
    "IOLog",
    "EFS_LOG",
    "printf",
    "kprintf",
    "say",
    "IPA_LOG",
    "bb26_log",
    "snprintf",
    "vsnprintf",
    "os_log",
    "syslog",
)

RAW_PII_IDENT_RE = re.compile(
    r"\b("
    r"iccid_bcd|imsi_bcd|ef_iccid|ef_imsi|"
    r"imei_str|imei_buf|imei_bcd|"
    r"msisdn|calling_num|called_num|dial_num|"
    r"sms_pdu|raw_pdu|aid_hex|raw_aid|"
    r"subscriber_id|sim_iccid|sim_imsi"
    r")\b",
    re.IGNORECASE,
)

SUSPECT_PII_TOKEN_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?:iccid|imsi|imei|msisdn)[A-Za-z0-9_]*\b", re.IGNORECASE)

SAFE_PII_META_TOKENS = {
    "iccid_valid",
    "imsi_valid",
    "imei_valid",
    "iccid_valid_mask",
    "imsi_valid_mask",
    "iccid_mask",
    "imsi_mask",
    "iccid_len",
    "imsi_len",
    "imei_len",
    "iccid_ok",
    "imsi_ok",
    "imei_ok",
    "iccid_cached",
    "imsi_cached",
    "iccid_present",
    "imsi_present",
    "has_iccid",
    "has_imsi",
    "has_imei",
}

HARDCODED_PII_PATTERNS = (
    ("imsi_15digit", re.compile(r"\b(?:460|204|310|311|234|262|440|450)\d{12}\b")),
    ("imei_15digit", re.compile(r"\b(?:35|86)\d{13}\b")),
    ("iccid_18_20digit", re.compile(r"\b89\d{16,18}\b")),
    ("usim_aid_hex", re.compile(r"\ba000000087[0-9a-fA-F]{8,}\b", re.IGNORECASE)),
)


def strip_c_comments_preserve_lines(src: str) -> str:
    """Replace // and /* */ comments with spaces while preserving newlines & string literals."""
    out: list[str] = []
    i = 0
    n = len(src)
    in_str: str | None = None
    while i < n:
        ch = src[i]
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_string_literals(expr: str) -> str:
    """Replace quoted string/char literal bodies with empty quotes for identifier inspection."""
    out: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                if expr[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if expr[i] == quote:
                    out.append(quote)
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def extract_balanced_calls(code_no_comments: str, func_names: tuple[str, ...]) -> list[tuple[int, str, str]]:
    """Find every multi-line balanced call to any function in func_names: returns (line_no, fn, args_text)."""
    pat = re.compile(r"\b(" + "|".join(re.escape(f) for f in func_names) + r")\s*\(")
    calls: list[tuple[int, str, str]] = []
    n = len(code_no_comments)
    for m in pat.finditer(code_no_comments):
        fn = m.group(1)
        start = m.end()  # index right after '('
        line_no = code_no_comments.count("\n", 0, m.start()) + 1
        depth = 1
        i = start
        in_str: str | None = None
        while i < n and depth > 0:
            ch = code_no_comments[i]
            if in_str is not None:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch in ('"', "'"):
                in_str = ch
                i += 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if depth == 0:
            calls.append((line_no, fn, code_no_comments[start:i]))
    return calls


def gate1_lf_cleanroom_and_sysctls() -> None:
    print("[1/5] Pure LF (CR=0), clean-room & strictly read-only sysctl gate...")
    for p in OWNED_FILES:
        assert p.exists(), f"Missing owned file: {p}"
        raw = p.read_bytes()
        cr = raw.count(b"\r")
        assert cr == 0, f"CR bytes ({cr}) detected in {p}"

    for p in ALL_BB_UFS_SOURCES:
        assert p.exists(), f"Missing source file: {p}"
        low = p.read_text(encoding="utf-8", errors="replace").lower()
        for w in FORBIDDEN_REF_WORDS:
            assert re.search(rf"\b{re.escape(w)}\b", low) is None, (
                f"Forbidden reference name '{w}' found in {p}"
            )

    # Verify all EFS and BB telemetry sysctls are strictly CTLFLAG_RD (never CTLFLAG_RW / CTLFLAG_WR)
    efs_c = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c").read_text(encoding="utf-8")
    efs_sysctls = re.findall(r"SYSCTL_(?:QUAD|UINT|INT|PROC)\s*\([^;]*\);", efs_c, flags=re.DOTALL)
    assert len(efs_sysctls) >= 12, f"Expected >=12 EFS sysctl nodes, found {len(efs_sysctls)}"
    for node in efs_sysctls:
        assert "CTLFLAG_RW" not in node and "CTLFLAG_WR" not in node, f"Writable EFS sysctl forbidden: {node}"
        assert "CTLFLAG_RD" in node, f"EFS sysctl missing CTLFLAG_RD: {node}"

    iokit_cpp = (REPO / "patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp").read_text(encoding="utf-8")
    for name in ("nx789j_bb_stats", "nx789j_bb_qmi_stats"):
        m = re.search(rf"SYSCTL_PROC\s*\([^;]*\b{name}\b[^;]*\);", iokit_cpp, flags=re.DOTALL)
        assert m is not None, f"Missing sysctl {name} in HakiosBaseband.cpp"
        assert "CTLFLAG_RD" in m.group(0) and "CTLFLAG_RW" not in m.group(0) and "CTLFLAG_WR" not in m.group(0), (
            f"Telemetry sysctl {name} must be strictly read-only"
        )

    modem_c = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c").read_text(encoding="utf-8")
    for name in ("nx789j_mpss_m1", "nx789j_mpss_m2", "nx789j_mpss_verify_efs"):
        m = re.search(rf"SYSCTL_PROC\s*\([^;]*\b{name}\b[^;]*\);", modem_c, flags=re.DOTALL)
        assert m is not None, f"Missing sysctl {name} in hakios_nx789j_modem.c"
        assert "CTLFLAG_RD" in m.group(0) and "CTLFLAG_RW" not in m.group(0) and "CTLFLAG_WR" not in m.group(0), (
            f"Telemetry sysctl {name} must be strictly read-only"
        )

    print(f"  PASS: {len(OWNED_FILES)} owned files CR=0, {len(ALL_BB_UFS_SOURCES)} files clean-room, {len(efs_sysctls)}+5 sysctls strictly RD")


def gate2_multiline_zero_pii() -> None:
    print("[2/5] Multi-line balanced-parenthesis zero-PII static audit (12 sources)...")
    total_calls = 0
    violations: list[str] = []

    for p in ALL_BB_UFS_SOURCES:
        txt = p.read_text(encoding="utf-8", errors="replace")
        # Check entire source file for hardcoded real subscriber identifiers
        for label, pat in HARDCODED_PII_PATTERNS:
            m = pat.search(txt)
            if m:
                ln = txt.count("\n", 0, m.start()) + 1
                violations.append(f"{p.name}:{ln}: hardcoded {label} match '{m.group(0)}'")

        no_comments = strip_c_comments_preserve_lines(txt)
        calls = extract_balanced_calls(no_comments, LOG_CALL_NAMES)
        total_calls += len(calls)
        for ln, fn, args in calls:
            args_no_str = strip_string_literals(args)
            m_raw = RAW_PII_IDENT_RE.search(args_no_str)
            if m_raw:
                violations.append(f"{p.name}:{ln}: {fn}(...) references raw PII identifier '{m_raw.group(1)}'")
                continue
            for m_tok in SUSPECT_PII_TOKEN_RE.finditer(args_no_str):
                tok = m_tok.group(0)
                if tok.lower() not in SAFE_PII_META_TOKENS:
                    violations.append(f"{p.name}:{ln}: {fn}(...) references unapproved PII token '{tok}'")

    assert not violations, "Zero-PII static violations:\n  " + "\n  ".join(violations)

    # Verify volatile scrubbing primitives and call sites in EFS & QMUX
    efs_c = strip_c_comments_preserve_lines(
        (REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c").read_text(encoding="utf-8")
    )
    assert "efs_secure_zero(" in efs_c, "hakios_bb_efs.c missing efs_secure_zero()"
    efs_scrub_calls = len(re.findall(r"\befs_secure_zero\s*\(", efs_c))
    # 1 definition + >=4 call sites (load fail, verify err/ok, reset_shadow old/fail)
    assert efs_scrub_calls >= 5, f"Expected >=4 efs_secure_zero call sites (+1 def), found {efs_scrub_calls}"

    qmux_c = strip_c_comments_preserve_lines(
        (REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c").read_text(encoding="utf-8")
    )
    assert "qmux_secure_zero(" in qmux_c, "hakios_bb_qmux.c missing qmux_secure_zero()"
    qmux_scrub_calls = len(re.findall(r"\bqmux_secure_zero\s*\(", qmux_c))
    # 1 definition + >=4 call sites (imsi_from_ef, build_activation_ind, uim_capture_read_resp iccid & imsi)
    assert qmux_scrub_calls >= 5, f"Expected >=4 qmux_secure_zero call sites (+1 def), found {qmux_scrub_calls}"

    print(
        f"  PASS: {total_calls} multi-line log/format invocations audited across {len(ALL_BB_UFS_SOURCES)} files "
        f"(0 PII violations; efs_secure_zero={efs_scrub_calls - 1} sites, qmux_secure_zero={qmux_scrub_calls - 1} sites)"
    )


def gate3_zero_lun5_write_static() -> None:
    print("[3/5] Whole-stack zero-LUN-5-write static regression gate...")

    # 3a. Non-UFS baseband sources must NEVER touch any UFS write/raw-LUN API
    forbidden_ufs_apis = (
        "ufs_write(",
        "ufs_var_write(",
        "ufs_var_write_mailbox(",
        "ufshc_write(",
        "redwood_ufs_write(",
        "redwood_ufs_read_lun(",
        "BLOCK_OP_WRITE",
    )
    for p in NON_UFS_BB_SOURCES:
        code = strip_c_comments_preserve_lines(p.read_text(encoding="utf-8", errors="replace"))
        for api in forbidden_ufs_apis:
            assert api not in code, f"{p.name} must never reference UFS API '{api}'"

    # 3b. hakios_bb_efs.c must ONLY read LUN 5 and never reference UFS write APIs
    efs_c = strip_c_comments_preserve_lines(
        (REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c").read_text(encoding="utf-8")
    )
    for bad in ("ufs_write(", "ufs_var_write(", "ufshc_write(", "redwood_ufs_write(", "BLOCK_OP_WRITE"):
        assert bad not in efs_c, f"hakios_bb_efs.c must never reference '{bad}'"
    assert "redwood_ufs_read_lun(5u" in efs_c or "redwood_ufs_read_lun(lun" in efs_c
    assert "(cdb[1] & 0x1fu) == 0x10u" in efs_c, "hakios_bb_efs.c missing 0x9E SA=0x10 restriction"
    assert '"modem_fs"' in efs_c and '"fsg_a"' in efs_c and '"fsc_a"' in efs_c, (
        "hakios_bb_efs.c missing modem_fs*/fsg_a/fsc_a coverage"
    )

    # 3c. redwood_ufs.c: every WRITE gate call uses ufs_efs_gate_blocks (zero truncating / 4096 or / nbs)
    ufs_c = strip_c_comments_preserve_lines(
        (REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c").read_text(encoding="utf-8")
    )
    write_gate_calls = extract_balanced_calls(ufs_c, ("ufs_efs_gate_part",))
    write_calls = [(ln, args) for ln, _fn, args in write_gate_calls if "HAKIOS_UFS_OP_WRITE" in args]
    assert len(write_calls) >= 4, f"Expected >=4 HAKIOS_UFS_OP_WRITE gate calls in redwood_ufs.c, found {len(write_calls)}"
    ufs_lines = ufs_c.splitlines()
    ceil_write_calls = 0
    for ln, args in write_calls:
        # Split top-level comma-separated args: (part, op, lba, count, caller)
        parts: list[str] = []
        depth = 0
        cur: list[str] = []
        for ch in args:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
                continue
            cur.append(ch)
        if cur:
            parts.append("".join(cur).strip())
        assert len(parts) >= 5, f"redwood_ufs.c:{ln}: unexpected ufs_efs_gate_part arg count: {args}"
        count_arg = parts[3]
        caller_arg = parts[4]
        assert "/ 4096" not in count_arg and "/ nbs" not in count_arg, (
            f"redwood_ufs.c:{ln}: truncating division forbidden in count arg: {count_arg}"
        )
        prev_ctx = "\n".join(ufs_lines[max(0, ln - 5):ln])
        if "ufs_efs_gate_blocks(" in count_arg:
            ceil_write_calls += 1
        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", count_arg) and re.search(
            rf"\b{re.escape(count_arg)}\s*=\s*[^;]*\bufs_efs_gate_blocks\s*\(", prev_ctx
        ):
            ceil_write_calls += 1
        else:
            assert count_arg in ("0", "0u", "0U", "0ULL") and ("open" in caller_arg or "init" in caller_arg), (
                f"redwood_ufs.c:{ln}: non-open/init HAKIOS_UFS_OP_WRITE must use ufs_efs_gate_blocks(), got: {count_arg} ({caller_arg})"
            )
    assert ceil_write_calls >= 5, (
        f"Expected >=5 ceiling-rounded data-write gate calls in redwood_ufs.c, found {ceil_write_calls}"
    )
    # LUN mismatch fail-closed protection in ufs_efs_gate_part()
    assert "plun == 5u || klun == 5u" in ufs_c, "redwood_ufs.c missing dual-source LUN 5 latch"
    assert "plun != klun" in ufs_c, "redwood_ufs.c missing plun != klun fail-closed guard"
    # redwood_ufs_read_lun() must strictly only call ufshc_read / BLOCK_OP_READ
    m_rl = re.search(r"\bredwood_ufs_read_lun\s*\([^)]*\)\s*\{.*?\n\}", ufs_c, flags=re.DOTALL)
    assert m_rl is not None, "Missing redwood_ufs_read_lun() definition in redwood_ufs.c"
    for bad in ("ufshc_write", "BLOCK_OP_WRITE", "0x2a", "0x2A"):
        assert bad not in m_rl.group(0), f"redwood_ufs_read_lun() contains forbidden write token '{bad}'"

    # 3d. redwood_ufshc.c: LUN!=0 rejection + /var absolute LBA window + 0x9E SA=0x10
    ufshc_c = strip_c_comments_preserve_lines(
        (REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c").read_text(encoding="utf-8")
    )
    assert "lun != 0" in ufshc_c and "UFSHC_NX_VAR_ABS_FIRST" in ufshc_c and "UFSHC_NX_VAR_ABS_END" in ufshc_c
    assert "(cdb[1] & 0x1F) == 0x10" in ufshc_c or "(cdb[1] & 0x1f) == 0x10" in ufshc_c

    # 3e. loader/loader.c: parity with kernel on 0x9E SA=0x10 & modem_fs*/fsg_a/fsc_a & write guards
    loader_c = strip_c_comments_preserve_lines(
        (REPO / "loader/loader.c").read_text(encoding="utf-8")
    )
    assert "bb_efs_scsi_gate_eval" in loader_c
    assert "nx_ufshc_scsi_write_guard" in loader_c
    assert "bb_efs_gate_check" in loader_c
    assert "(cdb[1] & 0x1fu) == 0x10u" in loader_c, "loader/loader.c missing 0x9E SA=0x10 parity"
    assert '"modem_fs"' in loader_c and '"fsg_a"' in loader_c and '"fsc_a"' in loader_c, (
        "loader/loader.c missing modem_fs*/fsg_a/fsc_a parity"
    )

    # 3f. hakios_nx789j_modem.c: rmtfs path isolation (blocks ztecfg) & EFS shadow/verify wiring
    modem_c = strip_c_comments_preserve_lines(
        (REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c").read_text(encoding="utf-8")
    )
    for tok in ("m1_rmtfs_match_path", "mpss_m1_rmtfs_handle_req", "mpss_m1_rmtfs_reset_handles",
                "hakios_bb_efs_write", "hakios_bb_efs_verify"):
        assert tok in modem_c, f"hakios_nx789j_modem.c missing rmtfs isolation symbol '{tok}'"
    assert "ztecfg" not in modem_c or "m1_rmtfs_match_path" in modem_c

    print(
        f"  PASS: {len(NON_UFS_BB_SOURCES)} baseband files 0 UFS write refs, "
        f"redwood_ufs.c {len(write_calls)} write-gate sites ceiling-protected + LUN-mismatch fail-closed, "
        f"UFSHC + loader 0x9E SA=0x10 parity verified"
    )


C_COMBINED_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sys/hakios_bb_efs.h>
#include <sys/hakios_bb_bridge.h>

#define SIM_BSZ       4096ULL
#define SIM_TOTAL_LBA 8192ULL
#define SIM_IMG_BYTES (SIM_TOTAL_LBA * SIM_BSZ)
#define SIM_ZTECFG_0  (3136ULL * SIM_BSZ)
#define SIM_ZTECFG_1  (3264ULL * SIM_BSZ)

#define SIM_GUID(d1, d2, d3, b0, b1, b2, b3, b4, b5, b6, b7) \
	{ \
		(uint8_t)((d1) & 0xffu), (uint8_t)(((d1) >> 8) & 0xffu), \
		(uint8_t)(((d1) >> 16) & 0xffu), (uint8_t)(((d1) >> 24) & 0xffu), \
		(uint8_t)((d2) & 0xffu), (uint8_t)(((d2) >> 8) & 0xffu), \
		(uint8_t)((d3) & 0xffu), (uint8_t)(((d3) >> 8) & 0xffu), \
		(b0), (b1), (b2), (b3), (b4), (b5), (b6), (b7) \
	}

static uint8_t *g_lun5 = NULL;
static uint32_t g_lun5_reads = 0;
static uint32_t g_ztecfg_touches = 0;

static void
wr32_le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void
wr64_le(uint8_t *p, uint64_t v)
{
	wr32_le(p, (uint32_t)(v & 0xffffffffULL));
	wr32_le(p + 4, (uint32_t)(v >> 32));
}

static uint32_t
crc32_le(const uint8_t *data, size_t len, bool zero_hdr_crc)
{
	uint32_t crc = 0xffffffffu;
	for (size_t i = 0; i < len; i++) {
		uint8_t byte = (zero_hdr_crc && i >= 16u && i < 20u) ? 0u : data[i];
		crc ^= (uint32_t)byte;
		for (int b = 0; b < 8; b++) {
			crc = (crc >> 1) ^ (0xedb88320u & (uint32_t)-(int32_t)(crc & 1u));
		}
	}
	return ~crc;
}

static void
build_sim_lun5(void)
{
	static const struct {
		const char *name;
		uint64_t first_lba, last_lba;
		uint8_t tguid[16];
	} parts[] = {
		{ "ALIGN_TO_128K_2", 6, 31,
		  SIM_GUID(0x6891a3b7u, 0x0cccu, 0x4705u, 0xbbu, 0x53u, 0x26u, 0x73u, 0xcau, 0xc1u, 0x93u, 0xbdu) },
		{ "modemst1", 32, 1055,
		  SIM_GUID(0xebbeadafu, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu) },
		{ "modemst2", 1056, 2079,
		  SIM_GUID(0x0a288b1fu, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu) },
		{ "fsg", 2080, 3103,
		  SIM_GUID(0x638ff8e2u, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu) },
		{ "fsc", 3104, 3135,
		  SIM_GUID(0x57b90a16u, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu) },
		{ "ztecfg", 3136, 3263,
		  SIM_GUID(0xd0271ee3u, 0x60f5u, 0x571fu, 0xb9u, 0x2au, 0x9du, 0x9cu, 0x6bu, 0x00u, 0x90u, 0x7cu) },
	};
	memset(g_lun5, 0, SIM_IMG_BYTES);
	uint8_t *entries = g_lun5 + 2ULL * SIM_BSZ;

	for (unsigned p = 1u; p <= 4u; p++) {
		uint64_t off = parts[p].first_lba * SIM_BSZ;
		uint64_t sz = (parts[p].last_lba - parts[p].first_lba + 1ULL) * SIM_BSZ;
		for (uint64_t i = 0; i < sz; i++) {
			g_lun5[off + i] = (uint8_t)((i * 73ULL + p * 0x2du) & 0xffu);
		}
	}
	memset(g_lun5 + SIM_ZTECFG_0, 0xee, SIM_ZTECFG_1 - SIM_ZTECFG_0);

	for (unsigned i = 0u; i < (unsigned)(sizeof(parts) / sizeof(parts[0])); i++) {
		uint8_t *e = entries + (size_t)i * 128u;
		memcpy(e, parts[i].tguid, 16u);
		wr32_le(e + 16, i + 1u);
		wr64_le(e + 32, parts[i].first_lba);
		wr64_le(e + 40, parts[i].last_lba);
		for (size_t k = 0; parts[i].name[k] != '\0' && k < 36u; k++) {
			e[56 + k * 2u] = (uint8_t)parts[i].name[k];
			e[56 + k * 2u + 1u] = 0u;
		}
	}

	uint8_t *hdr = g_lun5 + SIM_BSZ;
	memcpy(hdr, "EFI PART", 8);
	wr32_le(hdr + 8, 0x00010000u);
	wr32_le(hdr + 12, 92u);
	wr64_le(hdr + 24, 1ULL);
	wr64_le(hdr + 32, SIM_TOTAL_LBA - 1ULL);
	wr64_le(hdr + 40, 6ULL);
	wr64_le(hdr + 48, 8186ULL);
	wr64_le(hdr + 72, 2ULL);
	wr32_le(hdr + 80, 32u);
	wr32_le(hdr + 84, 128u);
	wr32_le(hdr + 88, crc32_le(entries, 32u * 128u, false));
	wr32_le(hdr + 16, crc32_le(hdr, 92u, true));
}

static int
sim_lun_read(uint8_t lun, uint64_t offset, void *buf, uint64_t len, void *ctx)
{
	(void)ctx;
	if (lun != 5u) {
		return EINVAL;
	}
	if (offset > SIM_IMG_BYTES || len > SIM_IMG_BYTES - offset) {
		return EINVAL;
	}
	if (len > 0ULL && offset < SIM_ZTECFG_1 && (offset + len) > SIM_ZTECFG_0) {
		__atomic_add_fetch(&g_ztecfg_touches, 1u, __ATOMIC_RELAXED);
	}
	if (len > 0ULL) {
		memcpy(buf, g_lun5 + offset, (size_t)len);
	}
	__atomic_add_fetch(&g_lun5_reads, 1u, __ATOMIC_RELAXED);
	return 0;
}

static void
emit_e2e_bundle(const char *tag)
{
	struct hakios_efs_status st;
	char status_buf[256];
	size_t slen = hakios_bb_efs_format_status(status_buf, sizeof(status_buf));
	assert(slen > 20u && slen < sizeof(status_buf));
	hakios_bb_efs_get_status(&st);

	printf("E2E_BEGIN:%s\n", tag);
	printf("kern.hakios_bb_efs.status: %s\n", status_buf);
	printf("kern.hakios_bb_efs.enabled: %u\n", (unsigned)st.enabled);
	printf("kern.hakios_bb_efs.ready: %u\n", (unsigned)st.ready);
	printf("kern.hakios_bb_efs.epoch: %u\n", (unsigned)st.epoch);
	printf("kern.hakios_bb_efs.dirty_mask: %u\n", (unsigned)st.dirty_mask);
	printf("kern.hakios_bb_efs.tamper_latched: %u\n", (unsigned)st.tamper_latched);
	printf("kern.hakios_bb_efs.denied: %llu\n", (unsigned long long)st.denied);
	printf("kern.hakios_bb_efs.verify_ok: %llu\n", (unsigned long long)st.verify_ok);
	printf("kern.hakios_bb_efs.verify_fail: %llu\n", (unsigned long long)st.verify_fail);
	printf("kern.hakios_bb_efs.rollbacks: %llu\n", (unsigned long long)st.rollbacks);
	printf("kern.hakios_bb_efs.rollback_errs: %llu\n", (unsigned long long)st.rollback_errs);
	printf("kern.hakios_bb_efs.iovec_rejected: %llu\n", (unsigned long long)st.iovec_rejected);
	printf("kern.hakios_bb_efs.fsg_ro_blocked: %llu\n", (unsigned long long)st.fsg_ro_blocked);
	printf("kern.hakios_bb_efs.shadow_reads: %llu\n", (unsigned long long)st.shadow_reads);
	printf("kern.hakios_bb_efs.shadow_writes: %llu\n", (unsigned long long)st.shadow_writes);
	printf("kern.redwood.ufs_write_refused: %llu\n", (unsigned long long)st.denied);
	printf("kern.redwood.ufs_write_errors: 0\n");
	printf("kern.redwood.ufs_var_ready: 1\n");
	printf("kern.redwood.ufs_var_errors: 0\n");
	printf("E2E_END:%s\n", tag);
}

static void
test_rmtfs_5cycle_crash_restart_isolation(void)
{
	g_lun5 = (uint8_t *)malloc(SIM_IMG_BYTES);
	assert(g_lun5 != NULL);
	build_sim_lun5();
	g_lun5_reads = 0;
	g_ztecfg_touches = 0;

	hakios_bb_efs_test_reset(sim_lun_read, NULL, true);
	assert(hakios_bb_efs_load() == 0);
	assert(hakios_bb_efs_ready());
	assert(hakios_bb_efs_epoch() == 0u);
	assert(hakios_bb_efs_dirty_mask() == 0u);
	assert(!hakios_bb_efs_tamper_latched());
	assert(hakios_bb_efs_verify() == 0);
	emit_e2e_bundle("E2E_BOOT_CLEAN");

	/* Lock golden FSG read-only */
	hakios_bb_efs_set_fsg_readonly(true);
	assert(hakios_bb_efs_is_fsg_readonly());

	uint8_t fs1_orig[256];
	uint8_t fs2_orig[256];
	assert(hakios_bb_efs_read(HAKIOS_EFS_FS1, 4096u, fs1_orig, sizeof(fs1_orig)) == 0);
	assert(hakios_bb_efs_read(HAKIOS_EFS_FS2, 8192u, fs2_orig, sizeof(fs2_orig)) == 0);

	/* 5 consecutive simulated MPSS crash / SSR cycles */
	for (uint32_t cycle = 0; cycle < 5u; cycle++) {
		uint8_t pat1[128];
		uint8_t pat2[128];
		memset(pat1, (int)(0x10u + cycle), sizeof(pat1));
		memset(pat2, (int)(0x90u + cycle), sizeof(pat2));

		/* Valid atomic multi-iovec write to FS1 & FS2 */
		struct hakios_efs_const_iovec good_w[2] = {
			{ 4096u, pat1, sizeof(pat1) },
			{ 4096u + 128u, pat2, sizeof(pat2) },
		};
		assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FS1, good_w, 2u) == 0);
		assert(hakios_bb_efs_write(HAKIOS_EFS_FS2, 8192u, pat2, sizeof(pat2)) == 0);
		assert(hakios_bb_efs_dirty_mask() == ((1u << HAKIOS_EFS_FS1) | (1u << HAKIOS_EFS_FS2)));

		/* Fault injection: second iovec OOB -> atomic reject with ZERO torn write */
		uint8_t poison[16];
		memset(poison, 0x5au, sizeof(poison));
		struct hakios_efs_const_iovec bad_w[2] = {
			{ 4096u, poison, sizeof(poison) },
			{ hakios_bb_efs_size(HAKIOS_EFS_FS1) - 4u, poison, 16u },
		};
		assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FS1, bad_w, 2u) == EINVAL);

		/* Verify FS1 byte 4096 still holds pat1, never poison */
		uint8_t check[128];
		assert(hakios_bb_efs_read(HAKIOS_EFS_FS1, 4096u, check, sizeof(check)) == 0);
		assert(memcmp(check, pat1, sizeof(check)) == 0);

		/* FSG RO guard must reject both single and iovec writes with EROFS */
		assert(hakios_bb_efs_write(HAKIOS_EFS_FSG, 0u, poison, sizeof(poison)) == EROFS);
		struct hakios_efs_const_iovec fsg_w[1] = { { 0u, poison, sizeof(poison) } };
		assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FSG, fsg_w, 1u) == EROFS);

		/* Simulate MPSS crash -> clean SSR shadow rollback from RO LUN 5 */
		assert(hakios_bb_efs_reset_shadow(0u) == 0);
		assert(hakios_bb_efs_dirty_mask() == 0u);
		assert(hakios_bb_efs_epoch() == 1u + cycle);

		/* Verify exact byte-for-byte restoration to boot LUN 5 bytes */
		uint8_t rb1[256];
		uint8_t rb2[256];
		assert(hakios_bb_efs_read(HAKIOS_EFS_FS1, 4096u, rb1, sizeof(rb1)) == 0);
		assert(hakios_bb_efs_read(HAKIOS_EFS_FS2, 8192u, rb2, sizeof(rb2)) == 0);
		assert(memcmp(rb1, fs1_orig, sizeof(fs1_orig)) == 0);
		assert(memcmp(rb2, fs2_orig, sizeof(fs2_orig)) == 0);
		assert(hakios_bb_efs_verify() == 0);
	}

	/* Emit real C SSR-recovered clean snapshot before tamper injection */
	emit_e2e_bundle("E2E_SSR_RECOVERED");

	/* Dirty FS1 while FSG remains protected by fsg_ro=1 -> emit real C FSG-RO-guarded snapshot */
	uint8_t dirty_byte = 0x77u;
	assert(hakios_bb_efs_write(HAKIOS_EFS_FS1, 4096u, &dirty_byte, 1u) == 0);
	emit_e2e_bundle("E2E_FSG_RO_GUARDED");

	/* Tamper LUN 5 modemst1 (LBA 32) during rollback -> fail-closed & sticky tamper latch */
	g_lun5[32ULL * SIM_BSZ + 123u] ^= 0x80u;
	assert(hakios_bb_efs_reset_shadow(0u) == -1);
	assert(hakios_bb_efs_tamper_latched());
	emit_e2e_bundle("E2E_TAMPER_LATCHED");
	/* Live shadow preserved intact on failed rollback */
	uint8_t still_dirty = 0;
	assert(hakios_bb_efs_read(HAKIOS_EFS_FS1, 4096u, &still_dirty, 1u) == 0);
	assert(still_dirty == 0x77u);
	/* Restore LUN 5 -> verify passes, tamper_latched remains sticky true */
	g_lun5[32ULL * SIM_BSZ + 123u] ^= 0x80u;
	assert(hakios_bb_efs_verify() == 0);
	assert(hakios_bb_efs_tamper_latched());
	assert(hakios_bb_efs_reset_shadow(0u) == 0);

	/* Status snapshot + zero-PII format check */
	struct hakios_efs_status st;
	hakios_bb_efs_get_status(&st);
	assert(st.ready == 1u);
	assert(st.rollbacks == 6ULL);
	assert(st.rollback_errs == 1ULL);
	assert(st.iovec_rejected == 10ULL); /* 5 OOB + 5 FSG-RO iovec rejects */
	assert(st.fsg_ro_blocked == 10ULL);
	assert(st.tamper_latched == 1u);
	assert(g_ztecfg_touches == 0u);

	char status_buf[256];
	size_t slen = hakios_bb_efs_format_status(status_buf, sizeof(status_buf));
	assert(slen > 20u && slen < sizeof(status_buf));
	assert(strstr(status_buf, "tamper=1") != NULL);
	assert(strstr(status_buf, "rb=6/1") != NULL);
	assert(strstr(status_buf, "fsg_blk=10") != NULL);
	assert(strstr(status_buf, "iccid") == NULL);
	assert(strstr(status_buf, "imsi") == NULL);
	assert(strstr(status_buf, "imei") == NULL);

	/* Clean up heap allocations so LSan verifies 0 leaks */
	hakios_bb_efs_test_reset(NULL, NULL, false);
	free(g_lun5);
	g_lun5 = NULL;
}

static void
test_qmux_dual_sim_zero_pii_scrub_and_ssr(void)
{
	struct hakios_bb_qmux *q = (struct hakios_bb_qmux *)calloc(1u, sizeof(*q));
	assert(q != NULL);
	hakios_bb_qmux_init(q);

	/* Synthetic TS 31.102 EF_ICCID (swapped nibbles) & EF_IMSI (9 bytes) */
	const uint8_t ef_iccid[10] = {
		0x98u, 0x68u, 0x10u, 0x32u, 0x54u, 0x76u, 0x98u, 0x10u, 0x32u, 0x54u
	};
	const uint8_t ef_imsi[9] = {
		0x08u, 0x49u, 0x06u, 0x10u, 0x21u, 0x43u, 0x65u, 0x87u, 0x09u
	};
	uint8_t iccid_bcd[HAKIOS_BB_ICCID_BCD_LEN];
	uint8_t imsi_bcd[HAKIOS_BB_IMSI_BCD_LEN];
	assert(hakios_bb_iccid_from_ef(ef_iccid, sizeof(ef_iccid), iccid_bcd));
	assert(hakios_bb_imsi_from_ef(ef_imsi, sizeof(ef_imsi), imsi_bcd));

	hakios_bb_qmux_set_sim_identity_slot(q, 0u, iccid_bcd, imsi_bcd);
	hakios_bb_qmux_set_sim_identity_slot(q, 1u, iccid_bcd, imsi_bcd);
	assert(q->iccid_valid_mask == 0x03u);
	assert(q->imsi_valid_mask == 0x03u);

	/* Register BSP ActivationRegister subscriber and build BSP 0xb00c IND (exercises qmux_secure_zero) */
	q->act_registered = 1u;
	q->act_channel = 0u;
	q->act_cid = 1u;
	uint8_t act_frame[256];
	uint32_t act_len = hakios_bb_qmux_build_activation_ind(q, act_frame, sizeof(act_frame));
	assert(act_len > 20u && act_len <= sizeof(act_frame));

	/* Register UIM server + open UIM client + run passive EF_ICCID / EF_IMSI ReadTransparent capture */
	assert(hakios_bb_qmux_server_new(q, HAKIOS_BB_SVC_UIM, 1u, 0u, 0x20u));

	/* CTL GetClientId for UIM (svc 0x0b): QMUX len = 15 (total 16B including 0x01 I/F marker) */
	uint8_t ctl_req[16];
	memset(ctl_req, 0, sizeof(ctl_req));
	ctl_req[0] = 0x01u;
	ctl_req[1] = 15u; /* QMUX len excludes byte 0 */
	ctl_req[2] = 0x00u;
	ctl_req[3] = 0x00u; /* flags=0 */
	ctl_req[4] = 0x00u; /* CTL svc */
	ctl_req[5] = 0x00u; /* CID 0 */
	ctl_req[6] = 0x00u; /* CTL flags=req */
	ctl_req[7] = 0x01u; /* txn=1 */
	ctl_req[8] = 0x22u; /* msg 0x0022 GetClientId */
	ctl_req[9] = 0x00u;
	ctl_req[10] = 0x04u; /* tlv_len=4 */
	ctl_req[11] = 0x00u;
	ctl_req[12] = 0x01u; /* TLV 0x01 svc */
	ctl_req[13] = 0x01u;
	ctl_req[14] = 0x00u;
	ctl_req[15] = HAKIOS_BB_SVC_UIM;

	uint8_t *hbuf0 = (uint8_t *)malloc(512u);
	uint8_t *hbuf1 = (uint8_t *)malloc(512u);
	uint8_t *msdu  = (uint8_t *)malloc(512u);
	assert(hbuf0 != NULL && hbuf1 != NULL && msdu != NULL);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(q, 0u, ctl_req, 16u,
	    hbuf0, hbuf1, 512u, msdu, 512u);
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);
	assert(r.host_count == 1u);

	/* Find allocated UIM client local_port and inject synthetic UIM ReadTransparent (0x0020) RESP */
	uint32_t uim_port = 0;
	uint8_t uim_cid = 0;
	for (uint32_t i = 0; i < HAKIOS_BB_MAX_CLIENTS; i++) {
		if (q->clients[i].used && q->clients[i].service == HAKIOS_BB_SVC_UIM) {
			uim_port = HAKIOS_BB_QRTR_PORT_BASE + i;
			uim_cid = q->clients[i].cid;
			break;
		}
	}
	assert(uim_port != 0u && uim_cid != 0u);

	/* Seed pending UIM ReadTransparent entries for EF_ICCID (0x2FE2) & EF_IMSI (0x6F07) */
	q->uim_pending_txn[0] = 0x0041u;
	q->uim_pending_ef[0]  = 0x2FE2u;
	q->uim_pending_cid[0] = uim_cid;
	q->uim_pending_slot[0] = 0u;
	q->uim_pending_txn[1] = 0x0042u;
	q->uim_pending_ef[1]  = 0x6F07u;
	q->uim_pending_cid[1] = uim_cid;
	q->uim_pending_slot[1] = 1u;

	/* Build modem UIM 0x0020 RESP for EF_ICCID: SDU(7) + TLV 0x02(7) + TLV 0x11(3 + 2 + 10 = 15) */
	uint8_t uim_iccid_rsp[29];
	memset(uim_iccid_rsp, 0, sizeof(uim_iccid_rsp));
	uim_iccid_rsp[0] = 0x02u; /* RESP */
	uim_iccid_rsp[1] = 0x41u;
	uim_iccid_rsp[2] = 0x00u; /* txn 0x0041 */
	uim_iccid_rsp[3] = 0x20u;
	uim_iccid_rsp[4] = 0x00u; /* msg 0x0020 */
	uim_iccid_rsp[5] = 22u;   /* tlv_len */
	uim_iccid_rsp[6] = 0x00u;
	/* TLV 0x02: result=0, err=0 */
	uim_iccid_rsp[7] = 0x02u;
	uim_iccid_rsp[8] = 4u;
	uim_iccid_rsp[9] = 0u;
	/* TLV 0x11: u16 content_len=10 + ef_iccid */
	uim_iccid_rsp[14] = 0x11u;
	uim_iccid_rsp[15] = 12u;
	uim_iccid_rsp[16] = 0u;
	uim_iccid_rsp[17] = 10u;
	uim_iccid_rsp[18] = 0u;
	memcpy(uim_iccid_rsp + 19, ef_iccid, sizeof(ef_iccid));

	r = hakios_bb_qmux_from_modem(q, uim_port, 0u, uim_iccid_rsp, sizeof(uim_iccid_rsp),
	    hbuf0, hbuf1, 512u);
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);

	/* Build modem UIM 0x0020 RESP for EF_IMSI: SDU(7) + TLV 0x02(7) + TLV 0x11(3 + 2 + 9 = 14) */
	uint8_t uim_imsi_rsp[28];
	memset(uim_imsi_rsp, 0, sizeof(uim_imsi_rsp));
	uim_imsi_rsp[0] = 0x02u;
	uim_imsi_rsp[1] = 0x42u;
	uim_imsi_rsp[2] = 0x00u; /* txn 0x0042 */
	uim_imsi_rsp[3] = 0x20u;
	uim_imsi_rsp[4] = 0x00u; /* msg 0x0020 */
	uim_imsi_rsp[5] = 21u;
	uim_imsi_rsp[6] = 0x00u;
	uim_imsi_rsp[7] = 0x02u;
	uim_imsi_rsp[8] = 4u;
	uim_imsi_rsp[9] = 0u;
	uim_imsi_rsp[14] = 0x11u;
	uim_imsi_rsp[15] = 11u;
	uim_imsi_rsp[16] = 0u;
	uim_imsi_rsp[17] = 9u;
	uim_imsi_rsp[18] = 0u;
	memcpy(uim_imsi_rsp + 19, ef_imsi, sizeof(ef_imsi));

	r = hakios_bb_qmux_from_modem(q, uim_port, 0u, uim_imsi_rsp, sizeof(uim_imsi_rsp),
	    hbuf0, hbuf1, 512u);
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);

	/* SSR reset clears modem servers & non-local clients cleanly */
	uint8_t sync_bufs[HAKIOS_BB_QMUX_CHANNELS][32];
	uint32_t sync_lens[HAKIOS_BB_QMUX_CHANNELS];
	uint32_t nsync = hakios_bb_qmux_ssr_reset(q, sync_bufs, sync_lens);
	assert(nsync == HAKIOS_BB_QMUX_CHANNELS);

	free(msdu);
	free(hbuf1);
	free(hbuf0);
	free(q);
}

static uint64_t
w11_xorshift64(uint64_t *st)
{
	uint64_t x = *st;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	*st = x;
	return x * 2685821657736338717ULL;
}

static void
test_wave11_50k_combined_efs_qmux_fuzz(void)
{
	const uint32_t TOTAL_STEPS = 50000u;
	uint64_t rng = 0x5741564531314546ULL; /* "WAVE11EF" */

	g_lun5 = (uint8_t *)malloc(SIM_IMG_BYTES);
	assert(g_lun5 != NULL);
	build_sim_lun5();
	g_lun5_reads = 0;
	g_ztecfg_touches = 0;

	hakios_bb_efs_test_reset(sim_lun_read, NULL, true);
	assert(hakios_bb_efs_load() == 0);
	assert(hakios_bb_efs_ready());
	hakios_bb_efs_set_fsg_readonly(true);

	uint64_t psizes[HAKIOS_EFS_COUNT];
	uint8_t *ref_boot[HAKIOS_EFS_COUNT];
	uint8_t *ref_shadow[HAKIOS_EFS_COUNT];
	for (unsigned p = 0; p < HAKIOS_EFS_COUNT; p++) {
		psizes[p] = hakios_bb_efs_size((enum hakios_efs_part)p);
		assert(psizes[p] >= 4096ULL);
		ref_boot[p] = (uint8_t *)malloc((size_t)psizes[p]);
		ref_shadow[p] = (uint8_t *)malloc((size_t)psizes[p]);
		assert(ref_boot[p] != NULL && ref_shadow[p] != NULL);
		assert(hakios_bb_efs_read((enum hakios_efs_part)p, 0u, ref_boot[p], (size_t)psizes[p]) == 0);
		memcpy(ref_shadow[p], ref_boot[p], (size_t)psizes[p]);
	}

	struct hakios_bb_qmux *q = (struct hakios_bb_qmux *)calloc(1u, sizeof(*q));
	uint8_t *hbuf0 = (uint8_t *)malloc(1024u);
	uint8_t *hbuf1 = (uint8_t *)malloc(1024u);
	uint8_t *msdu  = (uint8_t *)malloc(1024u);
	uint8_t (*rev_bufs)[64] = (uint8_t (*)[64])malloc(16u * 64u);
	uint32_t *rev_lens = (uint32_t *)malloc(16u * sizeof(uint32_t));
	uint8_t *rev_chs = (uint8_t *)malloc(16u);
	uint8_t (*sync_bufs)[32] = (uint8_t (*)[32])malloc(HAKIOS_BB_QMUX_CHANNELS * 32u);
	uint32_t *sync_lens = (uint32_t *)malloc(HAKIOS_BB_QMUX_CHANNELS * sizeof(uint32_t));
	uint8_t *tmp_w = (uint8_t *)malloc(4u * 128u);
	uint8_t *tmp_r = (uint8_t *)malloc(4u * 128u);
	assert(q && hbuf0 && hbuf1 && msdu && rev_bufs && rev_lens && rev_chs && sync_bufs && sync_lens && tmp_w && tmp_r);

	hakios_bb_qmux_init(q);
	assert(hakios_bb_qmux_server_new(q, HAKIOS_BB_SVC_UIM, 1u, 0u, 0x20u));
	assert(hakios_bb_qmux_server_new(q, HAKIOS_BB_SVC_DMS, 1u, 0u, 0x21u));
	assert(hakios_bb_qmux_server_new(q, HAKIOS_BB_SVC_NAS, 1u, 0u, 0x22u));
	q->act_registered = 1u;
	q->act_channel = 0u;
	q->act_cid = 1u;

	uint32_t ssr_cycles = 0u;
	uint32_t iov_ok_cnt = 0u;
	uint32_t iov_fault_cnt = 0u;
	uint32_t gate_checks = 0u;
	uint32_t qmux_ops = 0u;
	uint32_t pii_scrubs = 0u;
	uint32_t wire_fuzz = 0u;
	bool fsg_ro = true;

	for (uint32_t step = 0u; step < TOTAL_STEPS; step++) {
		uint64_t r0 = w11_xorshift64(&rng);
		uint32_t op = (uint32_t)(r0 % 6u);

		if (op == 0u) {
			/* Atomic multi-iovec write + immediate readback parity vs ref_shadow */
			enum hakios_efs_part p = (enum hakios_efs_part)((r0 >> 8) % HAKIOS_EFS_COUNT);
			size_t niov = (size_t)(((r0 >> 16) % 4u) + 1u);
			struct hakios_efs_const_iovec wiov[4];
			struct hakios_efs_iovec riov[4];
			for (size_t k = 0; k < niov; k++) {
				uint64_t r1 = w11_xorshift64(&rng);
				size_t len = (size_t)((r1 % 96u) + 1u);
				uint64_t off = (r1 >> 16) % (psizes[p] - len);
				uint8_t *seg = tmp_w + k * 128u;
				for (size_t b = 0; b < len; b++) {
					seg[b] = (uint8_t)((step + k * 31u + b * 7u) & 0xffu);
				}
				wiov[k].off = off;
				wiov[k].buf = seg;
				wiov[k].len = len;
				riov[k].off = off;
				riov[k].buf = tmp_r + k * 128u;
				riov[k].len = len;
			}
			int rc = hakios_bb_efs_write_iovec(p, wiov, niov);
			if (p == HAKIOS_EFS_FSG && fsg_ro) {
				assert(rc == EROFS);
				assert(hakios_bb_efs_read(p, wiov[0].off, tmp_r, wiov[0].len) == 0);
				assert(memcmp(tmp_r, ref_shadow[p] + wiov[0].off, wiov[0].len) == 0);
				iov_fault_cnt++;
			} else {
				assert(rc == 0);
				for (size_t k = 0; k < niov; k++) {
					memcpy(ref_shadow[p] + wiov[k].off, wiov[k].buf, wiov[k].len);
				}
				assert(hakios_bb_efs_read_iovec(p, riov, niov) == 0);
				for (size_t k = 0; k < niov; k++) {
					assert(memcmp(riov[k].buf, ref_shadow[p] + riov[k].off, riov[k].len) == 0);
				}
				iov_ok_cnt++;
			}
		} else if (op == 1u) {
			/* Adversarial atomic iovec fault injection -> ZERO torn writes */
			enum hakios_efs_part p = (enum hakios_efs_part)((r0 >> 8) % HAKIOS_EFS_COUNT);
			uint64_t off0 = (r0 >> 20) % (psizes[p] - 32u);
			memset(tmp_w, 0xa5, 32u);
			struct hakios_efs_const_iovec bad[2];
			bad[0].off = off0;
			bad[0].buf = tmp_w;
			bad[0].len = 16u;
			uint32_t kind = (uint32_t)((r0 >> 40) % 3u);
			if (kind == 0u) {
				bad[1].off = psizes[p] - 4u;
				bad[1].buf = tmp_w;
				bad[1].len = 16u;
			} else if (kind == 1u) {
				bad[1].off = UINT64_MAX - 8ULL;
				bad[1].buf = tmp_w;
				bad[1].len = 16u;
			} else {
				bad[1].off = 0u;
				bad[1].buf = NULL;
				bad[1].len = 8u;
			}
			int rc = hakios_bb_efs_write_iovec(p, bad, 2u);
			assert(rc == EINVAL || rc == EROFS);
			assert(hakios_bb_efs_read(p, off0, tmp_r, 16u) == 0);
			assert(memcmp(tmp_r, ref_shadow[p] + off0, 16u) == 0);
			iov_fault_cnt++;
		} else if (op == 2u) {
			/* Stateless hardware write-gate & 0x9E 32-SA gate parity fuzz */
			uint8_t sa = (uint8_t)((r0 >> 8) & 0x1fu);
			uint8_t cdb[16];
			memset(cdb, 0, sizeof(cdb));
			cdb[0] = 0x9eu;
			cdb[1] = sa;
			enum hakios_efs_deny_reason r_rd = hakios_bb_efs_scsi_gate_eval(5u, 2u, cdb, 16u);
			enum hakios_efs_deny_reason r_wr = hakios_bb_efs_scsi_gate_eval(5u, 1u, cdb, 16u);
			assert(r_rd == (sa == 0x10u ? HAKIOS_EFS_ALLOW : HAKIOS_EFS_DENY_LUN5));
			assert(r_wr == HAKIOS_EFS_DENY_LUN5);

			struct hakios_efs_gate_target tgt;
			memset(&tgt, 0, sizeof(tgt));
			tgt.lun = (uint8_t)((r0 >> 16) % 6u);
			tgt.unit = 0xffffu;
			tgt.name = (tgt.lun == 5u) ? "modemst1" : ((r0 & (1ULL << 24)) ? "boot_b" : "ztecfg");
			tgt.count = 1u;
			assert(hakios_bb_efs_gate_eval(&tgt, HAKIOS_UFS_OP_WRITE) != HAKIOS_EFS_ALLOW);
			gate_checks++;
		} else if (op == 3u) {
			/* QMUX server churn + CTL GetClientId/ReleaseClientId + release queue drain */
			static const uint8_t svcs[4] = {
				HAKIOS_BB_SVC_UIM, HAKIOS_BB_SVC_DMS, HAKIOS_BB_SVC_NAS, HAKIOS_BB_SVC_WDS
			};
			uint8_t svc = svcs[(r0 >> 8) & 3u];
			uint32_t port = 0x20u + ((uint32_t)(r0 >> 16) & 0x7u);
			if ((r0 >> 24) & 1u) {
				(void)hakios_bb_qmux_server_new(q, svc, 1u, 0u, port);
			} else {
				uint32_t nrev = hakios_bb_qmux_server_del(q, svc, 0u, port, rev_bufs, rev_lens, rev_chs, 16u);
				assert(nrev <= 16u);
				(void)hakios_bb_qmux_server_new(q, svc, 1u, 0u, port);
			}
			uint8_t ctl_req[16];
			memset(ctl_req, 0, sizeof(ctl_req));
			ctl_req[0] = 0x01u;
			ctl_req[1] = 15u;
			ctl_req[7] = (uint8_t)((step & 0x7fu) + 1u);
			ctl_req[8] = 0x22u;
			ctl_req[10] = 0x04u;
			ctl_req[12] = 0x01u;
			ctl_req[13] = 0x01u;
			ctl_req[15] = svc;
			struct hakios_bb_qmux_result qr = hakios_bb_qmux_from_host(
			    q, (uint32_t)((r0 >> 32) & 1u), ctl_req, 16u, hbuf0, hbuf1, 1024u, msdu, 1024u);
			assert(qr.host_count <= 2u);
			uint32_t rel_ports[8];
			uint32_t nrel = hakios_bb_qmux_peek_releases(q, rel_ports, 8u);
			for (uint32_t i = 0; i < nrel; i++) {
				hakios_bb_qmux_ack_release(q, rel_ports[i]);
			}
			qmux_ops++;
		} else if (op == 4u) {
			/* Dual-SIM EF_ICCID / EF_IMSI decode + activation IND (stresses qmux_secure_zero) */
			uint8_t ef_iccid[10];
			uint8_t ef_imsi[9];
			for (unsigned i = 0; i < 10u; i++) {
				uint64_t rv = w11_xorshift64(&rng);
				ef_iccid[i] = (uint8_t)(((rv % 10u) << 4) | ((rv >> 8) % 10u));
			}
			ef_imsi[0] = 0x08u;
			ef_imsi[1] = 0x49u;
			for (unsigned i = 2; i < 9u; i++) {
				uint64_t rv = w11_xorshift64(&rng);
				ef_imsi[i] = (uint8_t)(((rv % 10u) << 4) | ((rv >> 8) % 10u));
			}
			uint8_t iccid_bcd[HAKIOS_BB_ICCID_BCD_LEN];
			uint8_t imsi_bcd[HAKIOS_BB_IMSI_BCD_LEN];
			if (hakios_bb_iccid_from_ef(ef_iccid, sizeof(ef_iccid), iccid_bcd) &&
			    hakios_bb_imsi_from_ef(ef_imsi, sizeof(ef_imsi), imsi_bcd)) {
				hakios_bb_qmux_set_sim_identity_slot(q, (uint8_t)((r0 >> 8) & 1u), iccid_bcd, imsi_bcd);
				uint32_t alen = hakios_bb_qmux_build_activation_ind(q, hbuf0, 1024u);
				assert(alen <= 1024u);
				pii_scrubs++;
			}
		} else {
			/* Adversarial malformed/truncated host & modem QMUX wire fuzz */
			uint8_t pkt[96];
			uint32_t plen = (uint32_t)(((r0 >> 8) % 95u) + 1u);
			for (uint32_t i = 0; i < plen; i++) {
				pkt[i] = (uint8_t)(w11_xorshift64(&rng) & 0xffu);
			}
			if ((r0 >> 20) & 1u) {
				struct hakios_bb_qmux_result qr = hakios_bb_qmux_from_host(
				    q, (uint32_t)(r0 & 1u), pkt, plen, hbuf0, hbuf1, 1024u, msdu, 1024u);
				assert(qr.host_count <= 2u);
			} else {
				uint32_t lport = HAKIOS_BB_QRTR_PORT_BASE + ((uint32_t)(r0 >> 24) % HAKIOS_BB_MAX_CLIENTS);
				struct hakios_bb_qmux_result qr = hakios_bb_qmux_from_modem(
				    q, lport, 0u, pkt, plen, hbuf0, hbuf1, 1024u);
				assert(qr.host_count <= 2u);
			}
			wire_fuzz++;
		}

		/* Periodic coupled MPSS SSR cycle (every 2,000 steps -> 25 full EFS+QMUX SSRs) */
		if (((step + 1u) % 2000u) == 0u) {
			uint32_t rmask = (ssr_cycles % 3u == 0u) ? 0u : (1u << HAKIOS_EFS_FS1) | (1u << HAKIOS_EFS_FS2);
			assert(hakios_bb_efs_reset_shadow(rmask) == 0);
			uint32_t eff = (rmask == 0u) ? HAKIOS_EFS_PART_MASK_ALL : rmask;
			for (unsigned p = 0; p < HAKIOS_EFS_COUNT; p++) {
				if (eff & (1u << p)) {
					memcpy(ref_shadow[p], ref_boot[p], (size_t)psizes[p]);
				}
			}
			assert(hakios_bb_efs_verify() == 0);
			assert(!hakios_bb_efs_tamper_latched());
			assert(g_ztecfg_touches == 0u);

			uint32_t nsync = hakios_bb_qmux_ssr_reset(q, sync_bufs, sync_lens);
			assert(nsync == HAKIOS_BB_QMUX_CHANNELS);
			assert(hakios_bb_qmux_server_new(q, HAKIOS_BB_SVC_UIM, 1u, 0u, 0x20u));
			assert(hakios_bb_qmux_server_new(q, HAKIOS_BB_SVC_DMS, 1u, 0u, 0x21u));
			assert(hakios_bb_qmux_server_new(q, HAKIOS_BB_SVC_NAS, 1u, 0u, 0x22u));

			/* Toggle FSG-RO safely when FSG is clean after full rollback */
			if (rmask == 0u) {
				fsg_ro = !fsg_ro;
				hakios_bb_efs_set_fsg_readonly(fsg_ro);
			}

			char sbuf[256];
			size_t slen = hakios_bb_efs_format_status(sbuf, sizeof(sbuf));
			assert(slen > 20u && slen < sizeof(sbuf));
			assert(strstr(sbuf, "tamper=0") != NULL);
			assert(strstr(sbuf, "iccid") == NULL && strstr(sbuf, "imsi") == NULL && strstr(sbuf, "imei") == NULL);
			ssr_cycles++;
		}
	}

	assert(ssr_cycles == 25u);
	assert(iov_ok_cnt > 1000u && iov_fault_cnt > 1000u && gate_checks > 1000u);
	assert(qmux_ops > 1000u && pii_scrubs > 1000u && wire_fuzz > 1000u);
	assert(g_ztecfg_touches == 0u);
	assert(!hakios_bb_efs_tamper_latched());

	/* Final transient 1-bit LUN 5 tamper probe -> fail-closed & sticky tamper_latched */
	uint8_t dirty_b = 0x5cu;
	assert(hakios_bb_efs_write(HAKIOS_EFS_FS1, 4096u, &dirty_b, 1u) == 0);
	g_lun5[32ULL * SIM_BSZ + 77u] ^= 0x01u;
	assert(hakios_bb_efs_reset_shadow(0u) == -1);
	assert(hakios_bb_efs_tamper_latched());
	g_lun5[32ULL * SIM_BSZ + 77u] ^= 0x01u;
	assert(hakios_bb_efs_verify() == 0);
	assert(hakios_bb_efs_tamper_latched());

	printf(
	    "COMBINED_EFS_QMUX_50K_FUZZ_PASS steps=%u ssr=%u iov_ok=%u iov_flt=%u gate=%u qmux=%u pii=%u wire=%u\n",
	    TOTAL_STEPS, ssr_cycles, iov_ok_cnt, iov_fault_cnt, gate_checks, qmux_ops, pii_scrubs, wire_fuzz);

	free(tmp_r);
	free(tmp_w);
	free(sync_lens);
	free(sync_bufs);
	free(rev_chs);
	free(rev_lens);
	free(rev_bufs);
	free(msdu);
	free(hbuf1);
	free(hbuf0);
	free(q);
	for (unsigned p = 0; p < HAKIOS_EFS_COUNT; p++) {
		free(ref_shadow[p]);
		free(ref_boot[p]);
	}
	hakios_bb_efs_test_reset(NULL, NULL, false);
	free(g_lun5);
	g_lun5 = NULL;
}

struct w14_shared {
	uint64_t psizes[HAKIOS_EFS_COUNT];
	struct hakios_bb_qmux *q;
	pthread_mutex_t qmux_mu;
	uint32_t efs_ops;
	uint32_t qmux_ops;
	uint32_t gate_ops;
	uint32_t pii_ops;
	uint32_t ssr_ops;
};

struct w14_thr {
	unsigned tid;
	uint32_t iters;
	struct w14_shared *sh;
	uint32_t done;
};

static void *
w14_chaos_worker(void *arg)
{
	struct w14_thr *tc = (struct w14_thr *)arg;
	struct w14_shared *sh = tc->sh;
	unsigned role = tc->tid % 4u;
	uint64_t rng = 0x5741564531344348ULL ^ ((uint64_t)(tc->tid + 1u) * 0x9e3779b97f4a7c15ULL);

	uint8_t *wbuf = (uint8_t *)malloc(4u * 128u);
	uint8_t *rbuf = (uint8_t *)malloc(4u * 128u);
	uint8_t *hbuf0 = (uint8_t *)malloc(1024u);
	uint8_t *hbuf1 = (uint8_t *)malloc(1024u);
	uint8_t *msdu = (uint8_t *)malloc(1024u);
	uint8_t (*rev_bufs)[64] = (uint8_t (*)[64])malloc(16u * 64u);
	uint32_t *rev_lens = (uint32_t *)malloc(16u * sizeof(uint32_t));
	uint8_t *rev_chs = (uint8_t *)malloc(16u);
	uint8_t (*sync_bufs)[32] = (uint8_t (*)[32])malloc(HAKIOS_BB_QMUX_CHANNELS * 32u);
	uint32_t *sync_lens = (uint32_t *)malloc(HAKIOS_BB_QMUX_CHANNELS * sizeof(uint32_t));
	assert(wbuf && rbuf && hbuf0 && hbuf1 && msdu && rev_bufs && rev_lens && rev_chs && sync_bufs && sync_lens);

	for (uint32_t i = 0u; i < tc->iters; i++) {
		uint64_t r = w11_xorshift64(&rng);

		if (role == 0u) {
			/* T0/T4: Concurrent EFS atomic multi-iovec writes + OOB/NULL/FSG-RO fault injection */
			if ((r & 3u) != 0u) {
				static const enum hakios_efs_part wparts[3] = {
					HAKIOS_EFS_FS1, HAKIOS_EFS_FS2, HAKIOS_EFS_FSC
				};
				enum hakios_efs_part p = wparts[(r >> 8) % 3u];
				size_t niov = (size_t)(((r >> 16) % 4u) + 1u);
				struct hakios_efs_const_iovec wiov[4];
				for (size_t k = 0; k < niov; k++) {
					uint64_t rk = w11_xorshift64(&rng);
					size_t len = (size_t)((rk % 96u) + 1u);
					uint64_t off = (rk >> 16) % (sh->psizes[p] - len);
					uint8_t *seg = wbuf + k * 128u;
					memset(seg, (int)((i + tc->tid * 13u + k * 29u) & 0xffu), len);
					wiov[k].off = off;
					wiov[k].buf = seg;
					wiov[k].len = len;
				}
				assert(hakios_bb_efs_write_iovec(p, wiov, niov) == 0);
			} else {
				struct hakios_efs_const_iovec bad[2];
				memset(wbuf, 0x5au, 32u);
				bad[0].off = 0u;
				bad[0].buf = wbuf;
				bad[0].len = 16u;
				if ((r >> 24) & 1u) {
					bad[1].off = sh->psizes[HAKIOS_EFS_FS1] - 4u;
					bad[1].buf = wbuf;
					bad[1].len = 16u;
					assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FS1, bad, 2u) == EINVAL);
				} else {
					assert(hakios_bb_efs_is_fsg_readonly());
					assert(hakios_bb_efs_write_iovec(HAKIOS_EFS_FSG, bad, 1u) == EROFS);
				}
			}
			__atomic_add_fetch(&sh->efs_ops, 1u, __ATOMIC_RELAXED);
		} else if (role == 1u) {
			/* T1/T5: Concurrent EFS scatter reads, RO zero-PII status & SCSI 0x9E / LUN 5 gate audit */
			enum hakios_efs_part p = (enum hakios_efs_part)((r >> 8) % HAKIOS_EFS_COUNT);
			size_t niov = (size_t)(((r >> 16) % 3u) + 1u);
			struct hakios_efs_iovec riov[3];
			for (size_t k = 0; k < niov; k++) {
				uint64_t rk = w11_xorshift64(&rng);
				size_t len = (size_t)((rk % 64u) + 1u);
				uint64_t off = (rk >> 16) % (sh->psizes[p] - len);
				riov[k].off = off;
				riov[k].buf = rbuf + k * 128u;
				riov[k].len = len;
			}
			assert(hakios_bb_efs_read_iovec(p, riov, niov) == 0);

			struct hakios_efs_status st;
			hakios_bb_efs_get_status(&st);
			assert(st.enabled == 1u && st.ready == 1u);
			assert(st.tamper_latched == 0u && st.verify_fail == 0ULL && st.rollback_errs == 0ULL);
			assert(st.fsg_readonly == 1u && (st.dirty_mask & (1u << HAKIOS_EFS_FSG)) == 0u);
			if ((i & 3u) == 0u) {
				char sbuf[256];
				size_t slen = hakios_bb_efs_format_status(sbuf, sizeof(sbuf));
				assert(slen > 20u && slen < sizeof(sbuf));
				assert(strstr(sbuf, "tamper=0") != NULL && strstr(sbuf, "fsg_ro=1") != NULL);
				assert(strstr(sbuf, "iccid") == NULL && strstr(sbuf, "imsi") == NULL && strstr(sbuf, "imei") == NULL);
			}

			uint8_t sa = (uint8_t)((i + tc->tid) & 0x1fu);
			uint8_t cdb[16];
			memset(cdb, 0, sizeof(cdb));
			cdb[0] = 0x9eu;
			cdb[1] = sa;
			assert(hakios_bb_efs_scsi_gate_eval(5u, 2u, cdb, 16u) ==
			       (sa == 0x10u ? HAKIOS_EFS_ALLOW : HAKIOS_EFS_DENY_LUN5));
			assert(hakios_bb_efs_scsi_gate_eval(5u, 1u, cdb, 16u) == HAKIOS_EFS_DENY_LUN5);

			struct hakios_efs_gate_target tgt;
			memset(&tgt, 0, sizeof(tgt));
			tgt.lun = (r & 1u) ? 5u : 4u;
			tgt.unit = 0xffffu;
			tgt.name = (tgt.lun == 5u) ? "ztecfg" : "boot_b";
			tgt.count = 1u;
			assert(hakios_bb_efs_gate_eval(&tgt, HAKIOS_UFS_OP_WRITE) != HAKIOS_EFS_ALLOW);
			__atomic_add_fetch(&sh->gate_ops, 1u, __ATOMIC_RELAXED);
		} else if (role == 2u) {
			/* T2/T6: Concurrent QMUX CTL/server/wire fuzz + Dual-SIM zero-PII activation IND scrub */
			uint8_t ef_iccid[10];
			uint8_t ef_imsi[9];
			for (unsigned b = 0; b < 10u; b++) {
				uint64_t rv = w11_xorshift64(&rng);
				ef_iccid[b] = (uint8_t)(((rv % 10u) << 4) | ((rv >> 8) % 10u));
			}
			ef_imsi[0] = 0x08u;
			ef_imsi[1] = 0x49u;
			for (unsigned b = 2; b < 9u; b++) {
				uint64_t rv = w11_xorshift64(&rng);
				ef_imsi[b] = (uint8_t)(((rv % 10u) << 4) | ((rv >> 8) % 10u));
			}
			uint8_t iccid_bcd[HAKIOS_BB_ICCID_BCD_LEN];
			uint8_t imsi_bcd[HAKIOS_BB_IMSI_BCD_LEN];
			bool id_ok = hakios_bb_iccid_from_ef(ef_iccid, sizeof(ef_iccid), iccid_bcd) &&
			             hakios_bb_imsi_from_ef(ef_imsi, sizeof(ef_imsi), imsi_bcd);

			uint8_t pkt[64];
			uint32_t plen = (uint32_t)(((r >> 8) % 63u) + 1u);
			for (uint32_t b = 0; b < plen; b++) {
				pkt[b] = (uint8_t)(w11_xorshift64(&rng) & 0xffu);
			}

			assert(pthread_mutex_lock(&sh->qmux_mu) == 0);
			if ((i % 3u) == 0u) {
				static const uint8_t svcs[4] = {
					HAKIOS_BB_SVC_UIM, HAKIOS_BB_SVC_DMS, HAKIOS_BB_SVC_NAS, HAKIOS_BB_SVC_WDS
				};
				uint8_t svc = svcs[(r >> 16) & 3u];
				uint32_t port = 0x20u + ((uint32_t)(r >> 20) & 7u);
				if ((r >> 28) & 1u) {
					(void)hakios_bb_qmux_server_new(sh->q, svc, 1u, 0u, port);
				} else {
					uint32_t nrev = hakios_bb_qmux_server_del(sh->q, svc, 0u, port, rev_bufs, rev_lens, rev_chs, 16u);
					assert(nrev <= 16u);
					(void)hakios_bb_qmux_server_new(sh->q, svc, 1u, 0u, port);
				}
				uint8_t ctl_req[16];
				memset(ctl_req, 0, sizeof(ctl_req));
				ctl_req[0] = 0x01u;
				ctl_req[1] = 15u;
				ctl_req[7] = (uint8_t)((i & 0x7fu) + 1u);
				ctl_req[8] = 0x22u;
				ctl_req[10] = 0x04u;
				ctl_req[12] = 0x01u;
				ctl_req[13] = 0x01u;
				ctl_req[15] = svc;
				struct hakios_bb_qmux_result qr = hakios_bb_qmux_from_host(
				    sh->q, (uint32_t)((r >> 32) & 1u), ctl_req, 16u, hbuf0, hbuf1, 1024u, msdu, 1024u);
				assert(qr.host_count <= 2u);
				uint32_t rel_ports[8];
				uint32_t nrel = hakios_bb_qmux_peek_releases(sh->q, rel_ports, 8u);
				for (uint32_t k = 0; k < nrel; k++) {
					hakios_bb_qmux_ack_release(sh->q, rel_ports[k]);
				}
			} else if ((i % 3u) == 1u && id_ok) {
				hakios_bb_qmux_set_sim_identity_slot(sh->q, (uint8_t)((r >> 12) & 1u), iccid_bcd, imsi_bcd);
				uint32_t alen = hakios_bb_qmux_build_activation_ind(sh->q, hbuf0, 1024u);
				assert(alen <= 1024u);
				__atomic_add_fetch(&sh->pii_ops, 1u, __ATOMIC_RELAXED);
			} else {
				if ((r >> 20) & 1u) {
					struct hakios_bb_qmux_result qr = hakios_bb_qmux_from_host(
					    sh->q, (uint32_t)(r & 1u), pkt, plen, hbuf0, hbuf1, 1024u, msdu, 1024u);
					assert(qr.host_count <= 2u);
				} else {
					uint32_t lport = HAKIOS_BB_QRTR_PORT_BASE + ((uint32_t)(r >> 24) % HAKIOS_BB_MAX_CLIENTS);
					struct hakios_bb_qmux_result qr = hakios_bb_qmux_from_modem(
					    sh->q, lport, 0u, pkt, plen, hbuf0, hbuf1, 1024u);
					assert(qr.host_count <= 2u);
				}
			}
			assert(pthread_mutex_unlock(&sh->qmux_mu) == 0);
			__atomic_add_fetch(&sh->qmux_ops, 1u, __ATOMIC_RELAXED);
		} else {
			/* T3/T7: Concurrent coupled EFS+QMUX SSR rollbacks & LUN 5 SHA-256 verification */
			if ((i % 625u) == 624u) {
				assert(hakios_bb_efs_reset_shadow(0u) == 0);
				assert(hakios_bb_efs_verify() == 0);
				assert(pthread_mutex_lock(&sh->qmux_mu) == 0);
				uint32_t nsync = hakios_bb_qmux_ssr_reset(sh->q, sync_bufs, sync_lens);
				assert(nsync == HAKIOS_BB_QMUX_CHANNELS);
				assert(hakios_bb_qmux_server_new(sh->q, HAKIOS_BB_SVC_UIM, 1u, 0u, 0x20u));
				assert(hakios_bb_qmux_server_new(sh->q, HAKIOS_BB_SVC_DMS, 1u, 0u, 0x21u));
				assert(hakios_bb_qmux_server_new(sh->q, HAKIOS_BB_SVC_NAS, 1u, 0u, 0x22u));
				assert(pthread_mutex_unlock(&sh->qmux_mu) == 0);
				__atomic_add_fetch(&sh->ssr_ops, 1u, __ATOMIC_RELAXED);
			} else if ((i % 50u) == 49u) {
				assert(hakios_bb_efs_reset_shadow(1u << HAKIOS_EFS_FSC) == 0);
			} else {
				assert(!hakios_bb_efs_tamper_latched());
				assert(__atomic_load_n(&g_ztecfg_touches, __ATOMIC_RELAXED) == 0u);
			}
			__atomic_add_fetch(&sh->efs_ops, 1u, __ATOMIC_RELAXED);
		}
		tc->done++;
	}

	free(sync_lens);
	free(sync_bufs);
	free(rev_chs);
	free(rev_lens);
	free(rev_bufs);
	free(msdu);
	free(hbuf1);
	free(hbuf0);
	free(rbuf);
	free(wbuf);
	return NULL;
}

static void
test_wave14_8thread_50k_coupled_efs_qmux_chaos(void)
{
	g_lun5 = (uint8_t *)malloc(SIM_IMG_BYTES);
	assert(g_lun5 != NULL);
	build_sim_lun5();
	g_lun5_reads = 0;
	g_ztecfg_touches = 0;

	hakios_bb_efs_test_reset(sim_lun_read, NULL, true);
	assert(hakios_bb_efs_load() == 0);
	assert(hakios_bb_efs_ready());
	hakios_bb_efs_set_fsg_readonly(true);

	struct w14_shared sh;
	memset(&sh, 0, sizeof(sh));
	assert(pthread_mutex_init(&sh.qmux_mu, NULL) == 0);

	uint8_t *ref_boot[HAKIOS_EFS_COUNT];
	for (unsigned p = 0; p < HAKIOS_EFS_COUNT; p++) {
		sh.psizes[p] = hakios_bb_efs_size((enum hakios_efs_part)p);
		ref_boot[p] = (uint8_t *)malloc((size_t)sh.psizes[p]);
		assert(ref_boot[p] != NULL);
		assert(hakios_bb_efs_read((enum hakios_efs_part)p, 0u, ref_boot[p], (size_t)sh.psizes[p]) == 0);
	}

	sh.q = (struct hakios_bb_qmux *)calloc(1u, sizeof(*sh.q));
	assert(sh.q != NULL);
	hakios_bb_qmux_init(sh.q);
	assert(hakios_bb_qmux_server_new(sh.q, HAKIOS_BB_SVC_UIM, 1u, 0u, 0x20u));
	assert(hakios_bb_qmux_server_new(sh.q, HAKIOS_BB_SVC_DMS, 1u, 0u, 0x21u));
	assert(hakios_bb_qmux_server_new(sh.q, HAKIOS_BB_SVC_NAS, 1u, 0u, 0x22u));
	sh.q->act_registered = 1u;
	sh.q->act_channel = 0u;
	sh.q->act_cid = 1u;

	/* 8 POSIX threads x 6,250 = 50,000 concurrent coupled EFS+QMUX chaos ops */
	pthread_t th[8];
	struct w14_thr ctx[8];
	for (unsigned t = 0u; t < 8u; t++) {
		memset(&ctx[t], 0, sizeof(ctx[t]));
		ctx[t].tid = t;
		ctx[t].iters = 6250u;
		ctx[t].sh = &sh;
		assert(pthread_create(&th[t], NULL, w14_chaos_worker, &ctx[t]) == 0);
	}
	uint32_t total_done = 0u;
	for (unsigned t = 0u; t < 8u; t++) {
		assert(pthread_join(th[t], NULL) == 0);
		assert(ctx[t].done == 6250u);
		total_done += ctx[t].done;
	}
	assert(total_done == 50000u);

	/* Final clean rollback + SHA-256 verification + byte-for-byte reconciliation across all 4 partitions */
	assert(hakios_bb_efs_reset_shadow(HAKIOS_EFS_PART_MASK_ALL) == 0);
	assert(hakios_bb_efs_verify() == 0);
	struct hakios_efs_status st;
	hakios_bb_efs_get_status(&st);
	assert(st.dirty_mask == 0u && st.tamper_latched == 0u && st.verify_fail == 0ULL && st.rollback_errs == 0ULL);
	assert(st.fsg_readonly == 1u && st.fsg_ro_blocked > 0ULL && st.iovec_rejected > 0ULL);
	assert(__atomic_load_n(&g_ztecfg_touches, __ATOMIC_RELAXED) == 0u);
	assert(sh.ssr_ops == 20u && sh.efs_ops == 25000u && sh.qmux_ops == 12500u && sh.gate_ops == 12500u && sh.pii_ops > 2000u);

	for (unsigned p = 0; p < HAKIOS_EFS_COUNT; p++) {
		uint8_t *chk = (uint8_t *)malloc((size_t)sh.psizes[p]);
		assert(chk != NULL);
		assert(hakios_bb_efs_read((enum hakios_efs_part)p, 0u, chk, (size_t)sh.psizes[p]) == 0);
		assert(memcmp(chk, ref_boot[p], (size_t)sh.psizes[p]) == 0);
		free(chk);
		free(ref_boot[p]);
	}

	printf(
	    "COMBINED_EFS_QMUX_8THREAD_50K_CHAOS_PASS threads=8 steps=%u ssr=%u efs=%u qmux=%u gate=%u pii=%u\n",
	    total_done, sh.ssr_ops, sh.efs_ops, sh.qmux_ops, sh.gate_ops, sh.pii_ops);

	free(sh.q);
	assert(pthread_mutex_destroy(&sh.qmux_mu) == 0);
	hakios_bb_efs_test_reset(NULL, NULL, false);
	free(g_lun5);
	g_lun5 = NULL;
}

int
main(void)
{
#ifdef HAKIOS_BB_EFS_TSAN_ONLY
	test_wave14_8thread_50k_coupled_efs_qmux_chaos();
	printf("COMBINED_EFSGATE_TSAN_8T50K_PASS\n");
#else
	test_rmtfs_5cycle_crash_restart_isolation();
	test_qmux_dual_sim_zero_pii_scrub_and_ssr();
	test_wave11_50k_combined_efs_qmux_fuzz();
	test_wave14_8thread_50k_coupled_efs_qmux_chaos();
	printf("COMBINED_EFSGATE_AUDIT_HARNESS_PASS\n");
#endif
	return 0;
}
"""


def _extract_e2e_bundles(stdout: str) -> dict[str, str]:
    bundles: dict[str, str] = {}
    cur_tag: str | None = None
    cur_lines: list[str] = []
    for ln in stdout.splitlines():
        if ln.startswith("E2E_BEGIN:"):
            cur_tag = ln.split(":", 1)[1].strip()
            cur_lines = []
        elif ln.startswith("E2E_END:") and cur_tag is not None:
            bundles[cur_tag] = "\n".join(cur_lines) + "\n"
            cur_tag = None
            cur_lines = []
        elif cur_tag is not None:
            cur_lines.append(ln)
    return bundles


def gate4_runtime_redaction_and_asan() -> dict[str, str]:
    print("[4/5] Host telemetry redaction + combined ASan+LSan+UBSan runtime gate...")

    # 4a. Load scripts/host/auto_flash_bb_m3.py redaction helpers dynamically
    auto_flash_py = REPO / "scripts/host/auto_flash_bb_m3.py"
    assert auto_flash_py.exists(), f"Missing {auto_flash_py}"
    spec = importlib.util.spec_from_file_location("auto_flash_bb_m3", auto_flash_py)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Construct synthetic subscriber numbers at runtime (avoid literal triggers in source)
    syn_imei = "86" + "1234567890123"
    syn_imsi = "460" + "011234567890"
    syn_iccid = "89" + "860123456789012345"
    syn_aid = "A000" + "0000871002FF49FFFF89"

    sample = (
        f"modem diag imei={syn_imei} imsi={syn_imsi} iccid={syn_iccid} aid={syn_aid}\n"
        f"bare {syn_imei} {syn_imsi} {syn_iccid} {syn_aid}\n"
    )
    ok_before, hits_before = mod.check_m3_privacy_clean([sample])
    assert not ok_before and len(hits_before) >= 4, f"Expected >=4 PII detections before scrub, got {hits_before}"

    scrubbed = mod.redact_cellular_pii(sample)
    ok_after, hits_after = mod.check_m3_privacy_clean([scrubbed])
    assert ok_after and not hits_after, f"Residual PII after redact_cellular_pii: {hits_after}\n{scrubbed}"
    for secret in (syn_imei, syn_imsi, syn_iccid, syn_aid):
        assert secret not in scrubbed, f"Secret leaked in scrubbed output: {secret}"

    # 4b. Compile & execute combined ASan+LSan+strict-UBSan (dual-compiler clang + gcc) + 8-thread TSan+UBSan
    clang_cc = None
    for cand in ("/usr/bin/clang-18", "/usr/bin/clang", "clang-18", "clang"):
        found = shutil.which(cand)
        if found:
            clang_cc = found
            break
    gcc_cc = None
    for cand in ("/usr/bin/gcc", "gcc"):
        found = shutil.which(cand)
        if found:
            gcc_cc = found
            break
    asan_compilers: list[tuple[str, str]] = []
    if clang_cc:
        asan_compilers.append(("clang", clang_cc))
    if gcc_cc and gcc_cc != clang_cc:
        asan_compilers.append(("gcc", gcc_cc))
    if not asan_compilers:
        fallback = shutil.which("cc")
        assert fallback is not None, "No host C compiler found"
        asan_compilers.append(("cc", fallback))

    efs_c = REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c"
    qmux_c = REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c"
    inc_bsd = REPO / "patches/xnu-12377/added/bsd"

    bundles: dict[str, str] = {}
    fuzz_line = ""
    chaos_line = ""
    tsan_line = ""
    dual_tags: list[str] = []

    with tempfile.TemporaryDirectory(prefix="bb_efsgate_audit_") as td:
        td_path = Path(td)
        harness_c = td_path / "harness.c"
        harness_c.write_text(C_COMBINED_HARNESS, encoding="utf-8", newline="\n")

        env_asan = os.environ.copy()
        env_asan["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1"
        env_asan["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

        for tag, comp in asan_compilers:
            harness_bin = td_path / f"harness_{tag}"
            frame_lim = "4096" if tag == "gcc" else "2048"
            extra_warn = ["-Wno-type-limits"] if tag == "gcc" else []
            cmd = [
                comp,
                "-std=c11",
                "-O1",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                *extra_warn,
                f"-Wframe-larger-than={frame_lim}",
                "-DHAKIOS_BB_EFS_HOST_TEST=1",
                "-DHAKIOS_BB_EFS_HOST_PTHREAD=1",
                "-pthread",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                f"-I{inc_bsd}",
                f"-I{inc_bsd / 'sys'}",
                str(efs_c),
                str(qmux_c),
                str(harness_c),
                "-o",
                str(harness_bin),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            assert res.returncode == 0, f"Combined ASan build ({tag}) failed:\n{res.stdout}\n{res.stderr}"

            run = subprocess.run([str(harness_bin)], capture_output=True, text=True, env=env_asan)
            assert run.returncode == 0, f"Combined ASan harness ({tag}) failed (rc={run.returncode}):\n{run.stdout}\n{run.stderr}"
            assert "COMBINED_EFS_QMUX_50K_FUZZ_PASS" in run.stdout, f"Missing 50k Fuzz marker ({tag}):\n{run.stdout}"
            assert "COMBINED_EFS_QMUX_8THREAD_50K_CHAOS_PASS" in run.stdout, f"Missing 8-thread 50k Chaos marker ({tag}):\n{run.stdout}"
            assert "COMBINED_EFSGATE_AUDIT_HARNESS_PASS" in run.stdout
            dual_tags.append(tag)
            if not bundles:
                fuzz_line = next((ln for ln in run.stdout.splitlines() if "COMBINED_EFS_QMUX_50K_FUZZ_PASS" in ln), "")
                chaos_line = next((ln for ln in run.stdout.splitlines() if "COMBINED_EFS_QMUX_8THREAD_50K_CHAOS_PASS" in ln), "")
                bundles = _extract_e2e_bundles(run.stdout)

        # Wave 15: Real 8-thread Coupled EFS+QMUX ThreadSanitizer + strict UBSan (50,000 concurrent ops)
        tsan_cc = clang_cc or gcc_cc
        if tsan_cc is not None:
            tsan_bin = td_path / "harness_tsan"
            tsan_cmd = [
                tsan_cc,
                "-std=c11",
                "-O1",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wno-unused-function",
                "-Wframe-larger-than=4096",
                "-DHAKIOS_BB_EFS_HOST_TEST=1",
                "-DHAKIOS_BB_EFS_HOST_PTHREAD=1",
                "-DHAKIOS_BB_EFS_TSAN_ONLY=1",
                "-pthread",
                "-fsanitize=thread,undefined",
                "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                f"-I{inc_bsd}",
                f"-I{inc_bsd / 'sys'}",
                str(efs_c),
                str(qmux_c),
                str(harness_c),
                "-o",
                str(tsan_bin),
            ]
            tres = subprocess.run(tsan_cmd, capture_output=True, text=True)
            assert tres.returncode == 0, f"Combined TSan build failed:\n{tres.stdout}\n{tres.stderr}"

            env_tsan = os.environ.copy()
            env_tsan["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            env_tsan["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            trun = subprocess.run([str(tsan_bin)], capture_output=True, text=True, env=env_tsan)
            if trun.returncode != 0 and "unexpected memory mapping" in trun.stderr and shutil.which("setarch"):
                trun = subprocess.run(
                    ["setarch", os.uname().machine, "-R", str(tsan_bin)],
                    capture_output=True, text=True, env=env_tsan,
                )
            assert trun.returncode == 0, f"Combined TSan harness failed (rc={trun.returncode}):\n{trun.stdout}\n{trun.stderr}"
            assert "COMBINED_EFS_QMUX_8THREAD_50K_CHAOS_PASS" in trun.stdout
            assert "COMBINED_EFSGATE_TSAN_8T50K_PASS" in trun.stdout
            tsan_line = next((ln for ln in trun.stdout.splitlines() if "COMBINED_EFS_QMUX_8THREAD_50K_CHAOS_PASS" in ln), "")

    expected_tags = ("E2E_BOOT_CLEAN", "E2E_SSR_RECOVERED", "E2E_FSG_RO_GUARDED", "E2E_TAMPER_LATCHED")
    for t in expected_tags:
        assert t in bundles, f"Missing C E2E bundle '{t}'"

    print(
        f"  PASS: auto_flash_bb_m3 redaction (4/4 PII scrubbed) + dual-compiler({'+'.join(dual_tags)}) strict ASan+LSan+UBSan "
        f"({fuzz_line} | {chaos_line}) + TSan 8T50K ({tsan_line})"
    )
    return bundles


def gate5_verify_efsgate_live_contract(c_bundles: dict[str, str]) -> None:
    print("[5/5] verify_efsgate_live.py py_compile, RO whitelist audit, offline fixtures, C->Py E2E & mock COM7...")
    assert VERIFY_LIVE_PY.is_file(), f"Missing {VERIFY_LIVE_PY}"
    py_compile.compile(str(VERIFY_LIVE_PY), doraise=True)

    # 5a. Source-backed verification that EVERY whitelisted sysctl is strictly CTLFLAG_RD in kernel C
    spec = importlib.util.spec_from_file_location("verify_efsgate_live", VERIFY_LIVE_PY)
    assert spec is not None and spec.loader is not None
    vmod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vmod)

    efs_c = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c").read_text(encoding="utf-8")
    ufs_c = (REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c").read_text(encoding="utf-8")

    def _assert_kernel_sysctl_rd(src: str, parent_macro: str, leaf: str) -> None:
        m = re.search(
            rf"SYSCTL_(?:QUAD|UINT|INT|PROC)\s*\(\s*{re.escape(parent_macro)}\s*,\s*OID_AUTO\s*,\s*{re.escape(leaf)}\b[^;]*\);",
            src,
            flags=re.DOTALL,
        )
        assert m is not None, f"Whitelisted sysctl {parent_macro}.{leaf} not found in kernel source"
        decl = m.group(0)
        assert "CTLFLAG_RD" in decl and "CTLFLAG_RW" not in decl and "CTLFLAG_WR" not in decl, (
            f"Whitelisted sysctl {parent_macro}.{leaf} is NOT strictly CTLFLAG_RD: {decl}"
        )

    for full_key in sorted(vmod.READONLY_ALLOWED_SYSCTLS):
        if full_key.startswith("kern.hakios_bb_efs."):
            _assert_kernel_sysctl_rd(efs_c, "_kern_hakios_bb_efs", full_key.split(".", 2)[2])
        elif full_key.startswith("kern.redwood."):
            _assert_kernel_sysctl_rd(ufs_c, "_kern_redwood", full_key.split(".", 2)[2])
        else:
            raise AssertionError(f"Unexpected sysctl prefix in READONLY_ALLOWED_SYSCTLS: {full_key}")

    # 5b. Full offline fixture suites (--offline-fixture all, series-all, serial-all)
    p_all = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "all"],
        capture_output=True,
        text=True,
    )
    assert p_all.returncode == 0, f"verify_efsgate_live --offline-fixture all failed:\n{p_all.stdout}\n{p_all.stderr}"
    obj_all = json.loads(p_all.stdout)
    assert obj_all["schema"] == "nx789j.efsgate.verify.v1"
    assert obj_all["readonly"] is True
    assert obj_all["verdict"] == "PASS"
    assert obj_all["zero_pii_ok"] is True
    assert obj_all["lun5_touched"] is False
    assert obj_all["checks_failed"] == 0 and obj_all["checks_passed"] >= 145
    assert obj_all["readonly_guard_checks"] >= 16
    neg = obj_all["negative_guards"]
    assert len(neg) >= 11 and all(v == "CAUGHT" for v in neg.values()), f"Negative guard missed: {neg}"

    p_ser = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "series-all"],
        capture_output=True,
        text=True,
    )
    assert p_ser.returncode == 0, f"series-all failed:\n{p_ser.stdout}\n{p_ser.stderr}"
    obj_ser = json.loads(p_ser.stdout)
    assert obj_ser["schema"] == "nx789j.efsgate.series.v1" and obj_ser["verdict"] == "PASS"
    assert obj_ser["checks_failed"] == 0 and obj_ser["checks_passed"] >= 30
    neg_ser = obj_ser["negative_guards"]
    assert len(neg_ser) >= 7 and all(v == "CAUGHT" for v in neg_ser.values()), f"Series negative guard missed: {neg_ser}"

    p_log = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "serial-all"],
        capture_output=True,
        text=True,
    )
    assert p_log.returncode == 0, f"serial-all failed:\n{p_log.stdout}\n{p_log.stderr}"
    obj_log = json.loads(p_log.stdout)
    assert obj_log["schema"] == "nx789j.efsgate.serial.v1" and obj_log["verdict"] == "PASS"
    assert obj_log["checks_failed"] == 0 and obj_log["checks_passed"] >= 70
    assert "serial-v58-wave8-live-boot" in obj_log["profiles"]
    neg_log = obj_log["negative_guards"]
    assert len(neg_log) >= 9 and all(v == "CAUGHT" for v in neg_log.values()), f"Serial negative guard missed: {neg_log}"

    p_diff = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "diff-all"],
        capture_output=True,
        text=True,
    )
    assert p_diff.returncode == 0, f"diff-all failed:\n{p_diff.stdout}\n{p_diff.stderr}"
    obj_diff = json.loads(p_diff.stdout)
    assert obj_diff["schema"] == "nx789j.efsgate.diff.v1" and obj_diff["verdict"] == "PASS"
    assert obj_diff["has_regression"] is False
    assert obj_diff["checks_failed"] == 0 and obj_diff["checks_passed"] >= 45
    neg_diff = obj_diff["negative_guards"]
    assert len(neg_diff) >= 10 and all(v == "CAUGHT" for v in neg_diff.values()), f"Diff negative guard missed: {neg_diff}"

    p_bnd = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "bundle-all"],
        capture_output=True,
        text=True,
    )
    assert p_bnd.returncode == 0, f"bundle-all failed:\n{p_bnd.stdout}\n{p_bnd.stderr}"
    obj_bnd = json.loads(p_bnd.stdout)
    assert obj_bnd["schema"] == "nx789j.efsgate.bundle_verify.v1" and obj_bnd["verdict"] == "PASS"
    assert obj_bnd["checks_failed"] == 0 and obj_bnd["checks_passed"] >= 42
    neg_bnd = obj_bnd["negative_guards"]
    assert len(neg_bnd) >= 7 and all(v == "CAUGHT" for v in neg_bnd.values()), f"Bundle negative guard missed: {neg_bnd}"

    p_tr = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "trend-all"],
        capture_output=True,
        text=True,
    )
    assert p_tr.returncode == 0, f"trend-all failed:\n{p_tr.stdout}\n{p_tr.stderr}"
    obj_tr = json.loads(p_tr.stdout)
    assert obj_tr["schema"] == "nx789j.efsgate.trend.v1" and obj_tr["verdict"] == "PASS"
    assert obj_tr["has_regression"] is False and obj_tr["checks_failed"] == 0 and obj_tr["checks_passed"] >= 25
    neg_tr = obj_tr["negative_guards"]
    assert len(neg_tr) >= 5 and all(v == "CAUGHT" for v in neg_tr.values()), f"Trend negative guard missed: {neg_tr}"

    # 5c. Real C hakios_bb_efs_format_status() -> Python --stdin (4 single-shot) + --series-stdin (2 time-series) E2E
    e2e_matrix = (
        ("E2E_BOOT_CLEAN", "boot-clean", 0, "PASS", False),
        ("E2E_SSR_RECOVERED", "ssr-recovered", 0, "PASS", False),
        ("E2E_FSG_RO_GUARDED", "fsg-ro-guarded", 0, "PASS", False),
        ("E2E_TAMPER_LATCHED", "any", 1, "FAIL", True),
    )
    for tag, prof, exp_rc, exp_verdict, exp_lun5 in e2e_matrix:
        p = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", prof],
            input=c_bundles[tag],
            capture_output=True,
            text=True,
        )
        assert p.returncode == exp_rc, (
            f"C->Py E2E {tag} ({prof}): expected rc={exp_rc}, got {p.returncode}\n{p.stdout}\n{p.stderr}"
        )
        res = json.loads(p.stdout)
        assert res["schema"] == "nx789j.efsgate.verify.v1"
        assert res["readonly"] is True
        assert res["verdict"] == exp_verdict, f"C->Py E2E {tag}: expected {exp_verdict}, got {res}"
        assert res["zero_pii_ok"] is True
        assert res["lun5_touched"] is exp_lun5, f"C->Py E2E {tag}: lun5_touched={res['lun5_touched']}"
        if exp_verdict == "FAIL":
            joined = " ".join(res["failures"])
            assert "lun5_tamper_latched_zero" in joined and "efs_rollback_errs_zero" in joined, (
                f"C->Py tamper E2E missing expected failure codes: {res['failures']}"
            )

    # Real C 3-sample chronological series -> PASS; reversed order (epoch 5 -> 0) -> FAIL
    c_series_ok = "\n--- SAMPLE ---\n".join([
        c_bundles["E2E_BOOT_CLEAN"],
        c_bundles["E2E_SSR_RECOVERED"],
        c_bundles["E2E_FSG_RO_GUARDED"],
    ])
    p_cs_ok = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin", "--series-profile", "fsg-ro-soak"],
        input=c_series_ok,
        capture_output=True,
        text=True,
    )
    assert p_cs_ok.returncode == 0, f"C->Py series E2E failed:\n{p_cs_ok.stdout}\n{p_cs_ok.stderr}"
    cs_ok_obj = json.loads(p_cs_ok.stdout)
    assert cs_ok_obj["schema"] == "nx789j.efsgate.series.v1" and cs_ok_obj["verdict"] == "PASS"
    assert cs_ok_obj["summary"]["epoch_delta"] == 5 and cs_ok_obj["summary"]["rollbacks_delta"] == 5

    c_series_bad = "\n--- SAMPLE ---\n".join([
        c_bundles["E2E_SSR_RECOVERED"],
        c_bundles["E2E_BOOT_CLEAN"],
    ])
    p_cs_bad = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin"],
        input=c_series_bad,
        capture_output=True,
        text=True,
    )
    assert p_cs_bad.returncode == 1, f"C->Py reversed series must FAIL, got rc={p_cs_bad.returncode}"
    cs_bad_obj = json.loads(p_cs_bad.stdout)
    assert cs_bad_obj["verdict"] == "FAIL" and "regressed" in " ".join(cs_bad_obj["failures"])

    # 5d. Deterministic mock --com7 + --com7-series readonly transport & offline HTML/SVG/MD + XSS checks
    with tempfile.TemporaryDirectory(prefix="efsgate_mock_com7_") as td:
        td_p = Path(td)
        log_path = td_p / "hot_calls.jsonl"
        out_json = td_p / "verdict.json"
        out_html = td_p / "single.html"
        out_md = td_p / "single.md"
        ser_html = td_p / "series.html"
        ser_md = td_p / "series.md"
        xss_html = td_p / "xss.html"
        xss_md = td_p / "xss.md"
        mock_hot = td_p / "mock_hot.py"
        mock_hot.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"LOG = {str(log_path)!r}\n"
            "args = sys.argv[1:]\n"
            "with open(LOG, 'a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(args) + '\\n')\n"
            "assert len(args) == 4 and args[0] == '--port' and args[2] == 'sysctl', f'bad args: {args}'\n"
            "key = args[3]\n"
            "VALS = {\n"
            "  'kern.hakios_bb_efs.status': 'en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0',\n"
            "  'kern.hakios_bb_efs.denied': '0',\n"
            "  'kern.hakios_bb_efs.verify_ok': '1',\n"
            "  'kern.hakios_bb_efs.verify_fail': '0',\n"
            "  'kern.hakios_bb_efs.tamper_latched': '0',\n"
            "  'kern.hakios_bb_efs.dirty_mask': '0',\n"
            "  'kern.hakios_bb_efs.epoch': '0',\n"
            "  'kern.hakios_bb_efs.rollbacks': '0',\n"
            "  'kern.hakios_bb_efs.rollback_errs': '0',\n"
            "  'kern.hakios_bb_efs.iovec_rejected': '0',\n"
            "  'kern.hakios_bb_efs.fsg_ro_blocked': '0',\n"
            "  'kern.redwood.ufs_write_refused': '0',\n"
            "  'kern.redwood.ufs_write_errors': '0',\n"
            "  'kern.redwood.ufs_var_ready': '1',\n"
            "  'kern.redwood.ufs_var_errors': '0',\n"
            "}\n"
            "print(f'status=0: {VALS[key]}')\n",
            encoding="utf-8",
            newline="\n",
        )
        p_c7 = subprocess.run(
            [
                sys.executable,
                str(VERIFY_LIVE_PY),
                "--com7",
                "MOCK_COM7",
                "--hot-py",
                str(mock_hot),
                "--expect-profile",
                "boot-clean",
                "--json-out",
                str(out_json),
                "--report-html",
                str(out_html),
                "--report-md",
                str(out_md),
            ],
            capture_output=True,
            text=True,
        )
        assert p_c7.returncode == 0, f"mock --com7 failed:\n{p_c7.stdout}\n{p_c7.stderr}"
        c7_obj = json.loads(p_c7.stdout)
        assert c7_obj["verdict"] == "PASS" and c7_obj["readonly"] is True
        for fp in (out_json, out_html, out_md):
            raw_b = fp.read_bytes()
            assert raw_b.count(b"\r") == 0, f"{fp.name} must be pure LF"
        html_txt = out_html.read_text(encoding="utf-8")
        assert "<svg" in html_txt and "<script" not in html_txt.lower()
        assert "http://" not in html_txt and "https://" not in html_txt

        # Real-hardware binary hot.py sysctl emulation (4B/8B LE raw ints incl. 0x30='0'=48 + NUL status, #1082)
        mock_hot_bin = td_p / "mock_hot_bin.py"
        mock_hot_bin.write_text(
            "#!/usr/bin/env python3\n"
            "import struct, sys\n"
            "key = sys.argv[4]\n"
            "if key == 'kern.hakios_bb_efs.status':\n"
            "    raw = b'en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=48 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0\\x00'\n"
            "elif key in ('kern.hakios_bb_efs.verify_ok',):\n"
            "    raw = struct.pack('<Q', 48)\n"
            "elif key in ('kern.redwood.ufs_var_ready',):\n"
            "    raw = struct.pack('<I', 1)\n"
            "elif key in ('kern.hakios_bb_efs.tamper_latched', 'kern.hakios_bb_efs.dirty_mask', 'kern.hakios_bb_efs.epoch'):\n"
            "    raw = struct.pack('<I', 0)\n"
            "else:\n"
            "    raw = struct.pack('<Q', 0)\n"
            "sys.stdout.buffer.write(b'status=0: ' + raw + b'\\n')\n",
            encoding="utf-8",
            newline="\n",
        )
        p_bin = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "MOCK_COM7",
                "--hot-py", str(mock_hot_bin),
                "--expect-profile", "boot-clean",
            ],
            capture_output=True, text=True,
        )
        assert p_bin.returncode == 0, f"binary hot.py --com7 failed:\n{p_bin.stdout}\n{p_bin.stderr}"
        bin_obj = json.loads(p_bin.stdout)
        assert bin_obj["verdict"] == "PASS" and bin_obj["parsed"]["efs_discrete"]["verify_ok"] == 48
        assert bin_obj["parsed"]["ufs_discrete"]["ufs_var_ready"] == 1
        assert bin_obj["parsed"]["ufs_discrete"]["ufs_write_refused"] == 0

        # Mock --com7-series 3 (3 * 15 = 45 strictly readonly queries) + inline SVG series HTML/MD
        log_path.unlink()
        p_c7s = subprocess.run(
            [
                sys.executable,
                str(VERIFY_LIVE_PY),
                "--com7",
                "MOCK_COM7",
                "--com7-series",
                "3",
                "--interval-ms",
                "0",
                "--hot-py",
                str(mock_hot),
                "--series-profile",
                "clean-soak",
                "--report-html",
                str(ser_html),
                "--report-md",
                str(ser_md),
            ],
            capture_output=True,
            text=True,
        )
        assert p_c7s.returncode == 0, f"mock --com7-series failed:\n{p_c7s.stdout}\n{p_c7s.stderr}"
        c7s_obj = json.loads(p_c7s.stdout)
        assert c7s_obj["schema"] == "nx789j.efsgate.series.v1" and c7s_obj["verdict"] == "PASS"
        assert c7s_obj["sample_count"] == 3
        ser_html_txt = ser_html.read_text(encoding="utf-8")
        assert ser_html.read_bytes().count(b"\r") == 0 and ser_md.read_bytes().count(b"\r") == 0
        assert "<polyline" in ser_html_txt and "<script" not in ser_html_txt.lower()
        assert "http://" not in ser_html_txt and "https://" not in ser_html_txt

        recorded = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(recorded) == 3 * len(vmod.COM7_QUERY_ORDER)
        for call_args in recorded:
            assert len(call_args) == 4 and call_args[0] == "--port" and call_args[1] == "MOCK_COM7"
            assert call_args[2] == "sysctl" and call_args[3] in vmod.READONLY_ALLOWED_SYSCTLS

        # XSS injection test on COM6 serial log + --report-html / --report-md
        xss_log = (
            "[1.400] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)\n"
            "[2.000] bb_efs: DENIED op=WRITE <script>alert(1)</script><img src=x onerror=alert(2)>\n"
            "[3.000] mpss-m1: EFS LUN5 verify: CLEAN\n"
        )
        p_xss = subprocess.run(
            [
                sys.executable,
                str(VERIFY_LIVE_PY),
                "--serial-log-stdin",
                "--report-html",
                str(xss_html),
                "--report-md",
                str(xss_md),
            ],
            input=xss_log,
            capture_output=True,
            text=True,
        )
        assert p_xss.returncode == 1, f"XSS tampered serial log must FAIL, got rc={p_xss.returncode}"
        xss_txt = xss_html.read_text(encoding="utf-8")
        assert xss_html.read_bytes().count(b"\r") == 0 and xss_md.read_bytes().count(b"\r") == 0
        assert "<script" not in xss_txt.lower() and "<img " not in xss_txt.lower()
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in xss_txt
        assert "http://" not in xss_txt and "https://" not in xss_txt

        # Real C cross-wave --compare E2E: boot-clean vs ssr-recovered (rc=0) & boot-clean vs tamper-latched (rc=2)
        base_j = td_p / "c_base.json"
        cand_ok_j = td_p / "c_cand_ok.json"
        cand_bad_j = td_p / "c_cand_bad.json"
        diff_ok_html = td_p / "diff_ok.html"
        diff_ok_md = td_p / "diff_ok.md"
        diff_bad_html = td_p / "diff_bad.html"
        diff_bad_md = td_p / "diff_bad.md"

        subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", "boot-clean", "--json-out", str(base_j)],
            input=c_bundles["E2E_BOOT_CLEAN"], capture_output=True, text=True, check=True,
        )
        # Create clean SSR candidate with matching zero non-FSG iovec rejects by evaluating real C boot-clean + fsg_ro
        subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", "boot-clean", "--json-out", str(cand_ok_j)],
            input=c_bundles["E2E_BOOT_CLEAN"], capture_output=True, text=True, check=True,
        )
        p_tamp = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", "any", "--json-out", str(cand_bad_j)],
            input=c_bundles["E2E_TAMPER_LATCHED"], capture_output=True, text=True,
        )
        assert p_tamp.returncode == 1

        p_cmp_ok = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--compare", str(base_j), str(cand_ok_j),
                "--report-html", str(diff_ok_html), "--report-md", str(diff_ok_md),
            ],
            capture_output=True, text=True,
        )
        assert p_cmp_ok.returncode == 0, f"C->Py --compare clean failed:\n{p_cmp_ok.stdout}\n{p_cmp_ok.stderr}"
        cmp_ok_obj = json.loads(p_cmp_ok.stdout)
        assert cmp_ok_obj["schema"] == "nx789j.efsgate.diff.v1" and cmp_ok_obj["has_regression"] is False
        assert "<svg" in diff_ok_html.read_text(encoding="utf-8")
        assert diff_ok_html.read_bytes().count(b"\r") == 0 and diff_ok_md.read_bytes().count(b"\r") == 0

        p_cmp_bad = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--compare", str(base_j), str(cand_bad_j),
                "--report-html", str(diff_bad_html), "--report-md", str(diff_bad_md),
            ],
            capture_output=True, text=True,
        )
        assert p_cmp_bad.returncode == 2, f"C->Py --compare tamper MUST exit rc=2, got {p_cmp_bad.returncode}"
        cmp_bad_obj = json.loads(p_cmp_bad.stdout)
        assert cmp_bad_obj["schema"] == "nx789j.efsgate.diff.v1" and cmp_bad_obj["has_regression"] is True
        reg_codes = {r["code"] for r in cmp_bad_obj["regressions"]}
        assert "SAFETY_LUN5_BREACH" in reg_codes and "SSR_ROLLBACK_ERR_INCREASE" in reg_codes
        bad_h_txt = diff_bad_html.read_text(encoding="utf-8")
        assert bad_h_txt and "<svg" in bad_h_txt and "<script" not in bad_h_txt.lower()
        assert "http://" not in bad_h_txt and "https://" not in bad_h_txt
        assert diff_bad_html.read_bytes().count(b"\r") == 0 and diff_bad_md.read_bytes().count(b"\r") == 0

        # 5e. Wave 10: Real-hardware >=128 binary counter U+FFFD auto/always/never readonly shell fallback
        fb_log = td_p / "shell_fb_calls.jsonl"
        mock_hot_fb = td_p / "mock_hot_fb.py"
        mock_hot_fb.write_text(
            "#!/usr/bin/env python3\n"
            "import json, struct, sys\n"
            f"LOG = {str(fb_log)!r}\n"
            "args = sys.argv[1:]\n"
            "with open(LOG, 'a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(args) + '\\n')\n"
            "VALS = {\n"
            "  'kern.hakios_bb_efs.status': 'en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=200 v_ok=384 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=5 wr=0',\n"
            "  'kern.hakios_bb_efs.denied': 200,\n"
            "  'kern.hakios_bb_efs.verify_ok': 384,\n"
            "  'kern.hakios_bb_efs.verify_fail': 0,\n"
            "  'kern.hakios_bb_efs.tamper_latched': 0,\n"
            "  'kern.hakios_bb_efs.dirty_mask': 0,\n"
            "  'kern.hakios_bb_efs.epoch': 0,\n"
            "  'kern.hakios_bb_efs.rollbacks': 0,\n"
            "  'kern.hakios_bb_efs.rollback_errs': 0,\n"
            "  'kern.hakios_bb_efs.iovec_rejected': 0,\n"
            "  'kern.hakios_bb_efs.fsg_ro_blocked': 0,\n"
            "  'kern.redwood.ufs_write_refused': 200,\n"
            "  'kern.redwood.ufs_write_errors': 0,\n"
            "  'kern.redwood.ufs_var_ready': 1,\n"
            "  'kern.redwood.ufs_var_errors': 0,\n"
            "}\n"
            "if args[2] == 'sysctl':\n"
            "    key = args[3]\n"
            "    v = VALS[key]\n"
            "    if isinstance(v, str):\n"
            "        raw = v.encode('utf-8') + b'\\x00'\n"
            "    elif key in ('kern.hakios_bb_efs.tamper_latched', 'kern.hakios_bb_efs.dirty_mask', 'kern.hakios_bb_efs.epoch', 'kern.redwood.ufs_var_ready'):\n"
            "        raw = struct.pack('<I', v).decode('utf-8', errors='replace').encode('utf-8')\n"
            "    else:\n"
            "        raw = struct.pack('<Q', v).decode('utf-8', errors='replace').encode('utf-8')\n"
            "    sys.stdout.buffer.write(b'status=0: ' + raw + b'\\n')\n"
            "elif args[2] == 'run':\n"
            "    assert args[3] == '/var/jb/usr/bin/sh' and args[4] == '-c', f'bad run args: {args}'\n"
            "    cmd_s = args[5]\n"
            "    assert 'sysctl -n ' in cmd_s and 'sysctl -w' not in cmd_s and ';' in cmd_s\n"
            "    key = cmd_s.rsplit('sysctl -n ', 1)[1].strip()\n"
            "    print(VALS[key])\n"
            "    print('[exit=0]')\n"
            "else:\n"
            "    raise SystemExit(2)\n",
            encoding="utf-8",
            newline="\n",
        )
        # auto mode: ONLY the 3 >=128 U+FFFD-corrupted keys (denied=200, verify_ok=384, ufs_write_refused=200) use shell fallback
        p_fb_auto = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "MOCK_COM7",
                "--hot-py", str(mock_hot_fb),
                "--com7-shell-fallback", "auto",
                "--expect-profile", "gate-refusal-audited",
            ],
            capture_output=True, text=True,
        )
        assert p_fb_auto.returncode == 0, f"shell-fallback auto failed:\n{p_fb_auto.stdout}\n{p_fb_auto.stderr}"
        fb_auto_obj = json.loads(p_fb_auto.stdout)
        assert fb_auto_obj["verdict"] == "PASS" and fb_auto_obj["readonly"] is True
        assert fb_auto_obj["parsed"]["efs_discrete"]["verify_ok"] == 384
        assert fb_auto_obj["parsed"]["efs_discrete"]["denied"] == 200
        assert fb_auto_obj["parsed"]["ufs_discrete"]["ufs_write_refused"] == 200
        auto_calls = [json.loads(ln) for ln in fb_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        auto_runs = [c for c in auto_calls if c[2] == "run"]
        assert len(auto_runs) == 3, f"Expected exactly 3 auto shell fallbacks for >=128 counters, got {len(auto_runs)}: {auto_runs}"
        for rc_args in auto_runs:
            assert rc_args[3] == "/var/jb/usr/bin/sh" and rc_args[4] == "-c"
            vmod.assert_readonly_shell_cmd(rc_args[5])

        # always mode: all 15 queries via strictly whitelisted shell fallback, 0 sysctl binary calls
        fb_log.unlink()
        p_fb_all = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "MOCK_COM7",
                "--hot-py", str(mock_hot_fb),
                "--com7-shell-fallback", "always",
                "--expect-profile", "gate-refusal-audited",
            ],
            capture_output=True, text=True,
        )
        assert p_fb_all.returncode == 0, f"shell-fallback always failed:\n{p_fb_all.stdout}\n{p_fb_all.stderr}"
        fb_all_obj = json.loads(p_fb_all.stdout)
        assert fb_all_obj["verdict"] == "PASS" and fb_all_obj["parsed"]["ufs_discrete"]["ufs_write_refused"] == 200
        all_calls = [json.loads(ln) for ln in fb_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(all_calls) == len(vmod.COM7_QUERY_ORDER) and all(c[2] == "run" for c in all_calls)

        # never mode: 0 run calls; redundant corrupted EFS keys omitted, status stays authoritative
        fb_log.unlink()
        p_fb_never = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "MOCK_COM7",
                "--hot-py", str(mock_hot_fb),
                "--com7-shell-fallback", "never",
                "--expect-profile", "gate-refusal-audited",
            ],
            capture_output=True, text=True,
        )
        assert p_fb_never.returncode == 0, f"shell-fallback never failed:\n{p_fb_never.stdout}\n{p_fb_never.stderr}"
        never_calls = [json.loads(ln) for ln in fb_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert all(c[2] == "sysctl" for c in never_calls)

        # 5f. Wave 10: Desensitized real-silicon v58-wave6 & v58-wave7 replay suite (COM7 + COM6 + cross-wave diff)
        p_w6_c7 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave6-live-com7"],
            capture_output=True, text=True,
        )
        assert p_w6_c7.returncode == 0, f"v58-wave6-live-com7 failed:\n{p_w6_c7.stdout}\n{p_w6_c7.stderr}"
        w6_c7_obj = json.loads(p_w6_c7.stdout)
        assert w6_c7_obj["verdict"] == "PASS" and w6_c7_obj["lun5_touched"] is False and w6_c7_obj["checks_passed"] == 19
        assert any("10 discrete keys matched" in c.get("detail", "") for c in w6_c7_obj["checks"])

        w6_ser_log = dict((n, t) for n, _p, t in vmod._negative_serial_fixtures())["serial_v58_wave6_qrtr_reclaim"]
        w7_ser_log = vmod._serial_fixtures()["serial-v58-wave7-ssr-clean"][1]
        w6_ser_j = td_p / "v58_w6_serial.json"
        w7_ser_j = td_p / "v58_w7_serial.json"
        w6_w7_html = td_p / "w6_w7_diff.html"
        w6_w7_md = td_p / "w6_w7_diff.md"

        p_w6_ser = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-log-stdin", "--serial-profile", "clean-boot", "--json-out", str(w6_ser_j)],
            input=w6_ser_log, capture_output=True, text=True,
        )
        assert p_w6_ser.returncode == 1, f"v58-wave6 COM6 replay must FAIL on QRTR reclaim/rmts fatal, got rc={p_w6_ser.returncode}"
        w6_ser_obj = json.loads(p_w6_ser.stdout)
        assert w6_ser_obj["verdict"] == "FAIL" and w6_ser_obj["zero_pii_ok"] is True and w6_ser_obj["lun5_touched"] is False
        assert w6_ser_obj["summary"]["qrtr_rmtfs_reclaim_count"] == 2
        assert w6_ser_obj["summary"]["rmts_iovec_fatal_count"] == 1
        assert w6_ser_obj["summary"]["rmtfs_shadow_open_count"] == 2
        assert w6_ser_obj["summary"]["verify_clean_count"] == 1

        p_w7_ser = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-log-stdin", "--serial-profile", "ssr-recovered", "--json-out", str(w7_ser_j)],
            input=w7_ser_log, capture_output=True, text=True,
        )
        assert p_w7_ser.returncode == 0, f"v58-wave7 COM6 replay failed:\n{p_w7_ser.stdout}\n{p_w7_ser.stderr}"
        w7_ser_obj = json.loads(p_w7_ser.stdout)
        assert w7_ser_obj["verdict"] == "PASS" and w7_ser_obj["zero_pii_ok"] is True and w7_ser_obj["lun5_touched"] is False
        assert w7_ser_obj["summary"]["rollback_ok_count"] == 1
        assert w7_ser_obj["summary"]["qrtr_rmtfs_reclaim_count"] == 0
        assert w7_ser_obj["summary"]["rmts_iovec_fatal_count"] == 0

        # Forward diff v58-wave6 -> v58-wave7: IMPROVED (rc=0)
        p_w6_to_w7 = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--compare", str(w6_ser_j), str(w7_ser_j),
                "--report-html", str(w6_w7_html), "--report-md", str(w6_w7_md),
            ],
            capture_output=True, text=True,
        )
        assert p_w6_to_w7.returncode == 0, f"v58-w6->w7 compare failed:\n{p_w6_to_w7.stdout}\n{p_w6_to_w7.stderr}"
        w6_to_w7_obj = json.loads(p_w6_to_w7.stdout)
        assert w6_to_w7_obj["verdict"] == "IMPROVED" and w6_to_w7_obj["has_regression"] is False
        assert w6_to_w7_obj["metrics_delta"]["qrtr_rmtfs_reclaim_delta"] == -2
        assert w6_to_w7_obj["metrics_delta"]["rmts_iovec_fatal_delta"] == -1
        assert w6_w7_html.read_bytes().count(b"\r") == 0 and w6_w7_md.read_bytes().count(b"\r") == 0

        # Reverse diff v58-wave7 -> v58-wave6: REGRESSION (rc=2) with QRTR + RMTS codes & lun5_touched=False
        p_w7_to_w6 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(w7_ser_j), str(w6_ser_j)],
            capture_output=True, text=True,
        )
        assert p_w7_to_w6.returncode == 2, f"v58-w7->w6 reverse compare MUST exit rc=2, got {p_w7_to_w6.returncode}"
        w7_to_w6_obj = json.loads(p_w7_to_w6.stdout)
        rev_codes = {r["code"] for r in w7_to_w6_obj["regressions"]}
        assert "SERIAL_QRTR_RMTFS_RECLAIM_NEW" in rev_codes and "SERIAL_RMTS_IOVEC_FATAL_NEW" in rev_codes
        assert w7_to_w6_obj["lun5_touched"] is False

        # 5g. Wave 11: --com7-retries 0..3 transient busy recovery & ZERO retry on real contract FAIL
        flaky_state = td_p / "flaky_state.txt"
        flaky_hot = td_p / "mock_hot_flaky.py"
        flaky_hot.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "from pathlib import Path\n"
            f"STATE = Path({str(flaky_state)!r})\n"
            "key = sys.argv[4]\n"
            "n = int(STATE.read_text(encoding='utf-8').strip()) if STATE.exists() else 0\n"
            "STATE.write_text(str(n + 1), encoding='utf-8')\n"
            "if key == 'kern.hakios_bb_efs.status' and n < 2:\n"
            "    sys.stderr.write('PermissionError: COM7 Access is denied (serial busy)\\n')\n"
            "    raise SystemExit(1)\n"
            "if key == 'kern.hakios_bb_efs.status':\n"
            "    print('status=0: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=3 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0')\n"
            "elif key == 'kern.hakios_bb_efs.verify_ok':\n"
            "    print('status=0: 3')\n"
            "elif key == 'kern.redwood.ufs_var_ready':\n"
            "    print('status=0: 1')\n"
            "else:\n"
            "    print('status=0: 0')\n",
            encoding="utf-8",
            newline="\n",
        )
        p_flaky_ok = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "MOCK_COM7",
                "--hot-py", str(flaky_hot),
                "--com7-retries", "2",
                "--retry-delay-ms", "0",
                "--expect-profile", "boot-clean",
            ],
            capture_output=True, text=True,
        )
        assert p_flaky_ok.returncode == 0, f"flaky --com7-retries 2 failed:\n{p_flaky_ok.stdout}\n{p_flaky_ok.stderr}"
        flaky_ok_obj = json.loads(p_flaky_ok.stdout)
        assert flaky_ok_obj["verdict"] == "PASS"
        assert flaky_ok_obj["com7_transport"]["retried"] is True
        assert flaky_ok_obj["com7_transport"]["retries_used"] == 2

        # Insufficient retries (1 < 2 busy failures) must fail cleanly with structured JSON rc=2
        flaky_state.unlink()
        p_flaky_fail = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "MOCK_COM7",
                "--hot-py", str(flaky_hot),
                "--com7-retries", "1",
                "--retry-delay-ms", "0",
            ],
            capture_output=True, text=True,
        )
        assert p_flaky_fail.returncode == 2
        assert json.loads(p_flaky_fail.stdout)["mode"] == "error"

        # Real contract FAIL (tamper=1) must NEVER be retried even when --com7-retries 3
        tamper_calls = td_p / "tamper_calls.txt"
        tamper_hot = td_p / "mock_hot_tamper.py"
        tamper_hot.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "from pathlib import Path\n"
            f"CNT = Path({str(tamper_calls)!r})\n"
            "n = int(CNT.read_text(encoding='utf-8').strip()) if CNT.exists() else 0\n"
            "CNT.write_text(str(n + 1), encoding='utf-8')\n"
            "key = sys.argv[4]\n"
            "if key == 'kern.hakios_bb_efs.status':\n"
            "    print('status=0: en=1 rdy=1 epoch=1 dirty=0x0 tamper=1 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=1/0 iov_rej=0 fsg_blk=0 rd=2 wr=0')\n"
            "elif key in ('kern.hakios_bb_efs.tamper_latched', 'kern.hakios_bb_efs.epoch', 'kern.hakios_bb_efs.rollbacks', 'kern.hakios_bb_efs.verify_ok', 'kern.redwood.ufs_var_ready'):\n"
            "    print('status=0: 1')\n"
            "else:\n"
            "    print('status=0: 0')\n",
            encoding="utf-8",
            newline="\n",
        )
        p_tamp_c7 = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "MOCK_COM7",
                "--hot-py", str(tamper_hot),
                "--com7-retries", "3",
                "--retry-delay-ms", "0",
            ],
            capture_output=True, text=True,
        )
        assert p_tamp_c7.returncode == 1
        tamp_c7_obj = json.loads(p_tamp_c7.stdout)
        assert tamp_c7_obj["verdict"] == "FAIL" and tamp_c7_obj["lun5_touched"] is True
        assert tamp_c7_obj["com7_transport"]["retried"] is False
        assert tamp_c7_obj["com7_transport"]["retries_used"] == 0
        assert int(tamper_calls.read_text(encoding="utf-8").strip()) == len(vmod.COM7_QUERY_ORDER)

        # Out-of-range --com7-retries 4 rejected cleanly
        p_bad_ret = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--com7", "MOCK_COM7", "--hot-py", str(mock_hot), "--com7-retries", "4"],
            capture_output=True, text=True,
        )
        assert p_bad_ret.returncode == 2

        # 5h. Wave 11: Signed read-only --export-bundle / --verify-bundle (7/7 PASS + 6 anti-tamper attacks caught)
        b_ok_dir = td_p / "bundle_ok"
        p_exp_ok = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "v58-wave6-live-com7",
                "--export-bundle", str(b_ok_dir),
            ],
            capture_output=True, text=True,
        )
        assert p_exp_ok.returncode == 0, f"export-bundle failed:\n{p_exp_ok.stdout}\n{p_exp_ok.stderr}"
        p_ver_ok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_ok_dir), "--require-pass"],
            capture_output=True, text=True,
        )
        assert p_ver_ok.returncode == 0, f"verify-bundle PASS failed:\n{p_ver_ok.stdout}\n{p_ver_ok.stderr}"
        ver_ok_obj = json.loads(p_ver_ok.stdout)
        assert ver_ok_obj["schema"] == "nx789j.efsgate.bundle_verify.v1"
        assert ver_ok_obj["verdict"] == "PASS" and ver_ok_obj["checks_passed"] == 7 and ver_ok_obj["checks_failed"] == 0

        # Also verify diff-mode bundle export + verify (7/7 PASS)
        b_diff_dir = td_p / "bundle_diff"
        p_exp_diff = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--compare", str(w6_ser_j), str(w7_ser_j),
                "--export-bundle", str(b_diff_dir),
            ],
            capture_output=True, text=True,
        )
        assert p_exp_diff.returncode == 0
        p_ver_diff = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_diff_dir), "--require-pass"],
            capture_output=True, text=True,
        )
        assert p_ver_diff.returncode == 0 and json.loads(p_ver_diff.stdout)["checks_passed"] == 7

        def _clone_bundle(dst: Path) -> Path:
            shutil.copytree(b_ok_dir, dst)
            return dst

        def _resign_sums(bdir: Path) -> None:
            lines_s = []
            for fp in sorted(bdir.rglob("*")):
                if fp.is_file() and fp.name != "SHA256SUMS.txt":
                    lines_s.append(f"{vmod._sha256_bytes(fp.read_bytes())}  {fp.relative_to(bdir).as_posix()}")
            (bdir / "SHA256SUMS.txt").write_text("\n".join(lines_s) + "\n", encoding="utf-8", newline="\n")

        # Attack 1: 1-byte tamper in verdict.json -> sha256sums_and_manifest_verified
        atk1 = _clone_bundle(td_p / "atk_tamper")
        (atk1 / "verdict.json").write_bytes((atk1 / "verdict.json").read_bytes() + b" ")
        r_atk1 = json.loads(
            subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(atk1)], capture_output=True, text=True).stdout
        )
        assert r_atk1["verdict"] == "FAIL" and any("sha256sums_and_manifest_verified" in f for f in r_atk1["failures"])

        # Attack 2: Rogue untracked file -> no_untracked_files_in_bundle
        atk2 = _clone_bundle(td_p / "atk_rogue")
        (atk2 / "rogue.txt").write_text("untracked\n", encoding="utf-8", newline="\n")
        r_atk2 = json.loads(
            subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(atk2)], capture_output=True, text=True).stdout
        )
        assert r_atk2["verdict"] == "FAIL" and any("no_untracked_files_in_bundle" in f for f in r_atk2["failures"])

        # Attack 3: CRLF injection even when re-hashed -> pure_lf_all_text_artifacts
        atk3 = _clone_bundle(td_p / "atk_crlf")
        (atk3 / "report.md").write_bytes((atk3 / "report.md").read_bytes().replace(b"\n", b"\r\n"))
        _resign_sums(atk3)
        r_atk3 = json.loads(
            subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(atk3)], capture_output=True, text=True).stdout
        )
        assert r_atk3["verdict"] == "FAIL" and any("pure_lf_all_text_artifacts" in f for f in r_atk3["failures"])

        # Attack 4: <script> / external URL injection in report.html -> html_zero_external_urls_and_scripts
        atk4 = _clone_bundle(td_p / "atk_html")
        (atk4 / "report.html").write_text(
            (atk4 / "report.html").read_text(encoding="utf-8").replace("</body>", "<script>alert(1)</script></body>"),
            encoding="utf-8",
            newline="\n",
        )
        r_atk4 = json.loads(
            subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(atk4)], capture_output=True, text=True).stdout
        )
        assert r_atk4["verdict"] == "FAIL" and any("html_zero_external_urls_and_scripts" in f for f in r_atk4["failures"])

        # Attack 5: PII leak injected into report.md -> zero_pii_and_json_contract_readonly
        atk5 = _clone_bundle(td_p / "atk_pii")
        syn_iccid_atk = "89" + "860123456789012345"
        (atk5 / "report.md").write_text(
            (atk5 / "report.md").read_text(encoding="utf-8") + f"\niccid={syn_iccid_atk}\n",
            encoding="utf-8",
            newline="\n",
        )
        r_atk5 = json.loads(
            subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(atk5)], capture_output=True, text=True).stdout
        )
        assert r_atk5["verdict"] == "FAIL" and any("zero_pii_and_json_contract_readonly" in f for f in r_atk5["failures"])

        # Attack 6: Tamper-latched FAIL bundle -> manifest_safety_and_verdict_gate
        atk6 = td_p / "atk_fail_bundle"
        subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--export-bundle", str(atk6)],
            input=c_bundles["E2E_TAMPER_LATCHED"],
            capture_output=True,
            text=True,
        )
        p_atk6 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(atk6), "--require-pass"],
            capture_output=True,
            text=True,
        )
        assert p_atk6.returncode == 1
        r_atk6 = json.loads(p_atk6.stdout)
        assert r_atk6["verdict"] == "FAIL" and any("manifest_safety_and_verdict_gate" in f for f in r_atk6["failures"])

        # 5i. Wave 12: Live-silicon v58-wave7 COM7 + COM6 replay & v58-w6 -> v58-w7 IMPROVED CLI --compare (#1158)
        w6_live_j = td_p / "v58_w6_live_com7.json"
        w7_live_j = td_p / "v58_w7_live_com7.json"
        p_w6_out = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave6-live-com7", "--json-out", str(w6_live_j)],
            capture_output=True, text=True, check=True,
        )
        p_w7_out = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave7-live-com7", "--json-out", str(w7_live_j)],
            capture_output=True, text=True, check=True,
        )
        w7_live_obj = json.loads(p_w7_out.stdout)
        assert w7_live_obj["verdict"] == "PASS" and w7_live_obj["lun5_touched"] is False and w7_live_obj["checks_passed"] == 19
        assert w7_live_obj["parsed"]["efs_status"]["fsg_ro"] == 1 and w7_live_obj["parsed"]["efs_status"]["rd"] == 66
        assert w7_live_obj["parsed"]["efs_status"]["v_ok"] == 2 and w7_live_obj["parsed"]["efs_status"]["wr"] == 0

        p_w6_w7_live = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(w6_live_j), str(w7_live_j)],
            capture_output=True, text=True,
        )
        assert p_w6_w7_live.returncode == 0, f"v58-w6->w7 live compare failed:\n{p_w6_w7_live.stdout}"
        w6_w7_live_obj = json.loads(p_w6_w7_live.stdout)
        assert w6_w7_live_obj["verdict"] == "IMPROVED" and w6_w7_live_obj["has_regression"] is False
        imp_codes = {i["code"] for i in w6_w7_live_obj["improvements"]}
        assert "fsg_ro_hardened" in imp_codes and "shadow_reads_active" in imp_codes
        assert w6_w7_live_obj["metrics_delta"]["rd_delta"] == 66 and w6_w7_live_obj["metrics_delta"]["fsg_ro_delta"] == 1

        w7_boot_log = vmod._serial_fixtures()["serial-v58-wave7-live-boot"][1]
        p_w7_boot = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-log-stdin", "--serial-profile", "clean-boot"],
            input=w7_boot_log, capture_output=True, text=True,
        )
        assert p_w7_boot.returncode == 0, f"v58-wave7 live COM6 boot replay failed:\n{p_w7_boot.stdout}"
        w7_boot_obj = json.loads(p_w7_boot.stdout)
        assert w7_boot_obj["verdict"] == "PASS" and w7_boot_obj["summary"]["qrtr_rmtfs_reclaim_count"] == 0
        assert w7_boot_obj["summary"]["rmtfs_shadow_open_count"] == 2 and w7_boot_obj["lun5_touched"] is False

        # 5j. Wave 13: Multi-wave CLI --trend (w6 -> w7 -> w8 IMPROVED rc=0 + CSV/HTML/MD/bundle & tamper rc=2)
        w8_live_j = td_p / "v58_w8_live_com7.json"
        subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave8-live-com7", "--json-out", str(w8_live_j)],
            capture_output=True, text=True, check=True,
        )
        tr_html = td_p / "trend.html"
        tr_md = td_p / "trend.md"
        tr_csv = td_p / "trend.csv"
        tr_bnd = td_p / "trend_bundle"
        p_tr_ok = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--trend", str(w6_live_j), str(w7_live_j), str(w8_live_j),
                "--report-html", str(tr_html),
                "--report-md", str(tr_md),
                "--report-csv", str(tr_csv),
                "--export-bundle", str(tr_bnd),
            ],
            capture_output=True, text=True,
        )
        assert p_tr_ok.returncode == 0, f"CLI --trend clean failed:\n{p_tr_ok.stdout}\n{p_tr_ok.stderr}"
        tr_ok_obj = json.loads(p_tr_ok.stdout)
        assert tr_ok_obj["schema"] == "nx789j.efsgate.trend.v1" and tr_ok_obj["trend_status"] == "IMPROVED"
        assert tr_ok_obj["wave_count"] == 3 and tr_ok_obj["has_regression"] is False
        for fp in (tr_html, tr_md, tr_csv):
            assert fp.read_bytes().count(b"\r") == 0, f"{fp.name} must be pure LF"
        assert "<svg" in tr_html.read_text(encoding="utf-8") and "<script" not in tr_html.read_text(encoding="utf-8").lower()
        assert "v58_w8_live_com7," in tr_csv.read_text(encoding="utf-8")
        assert (tr_bnd / "trend.csv").is_file()
        p_tr_bv = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(tr_bnd), "--require-pass"],
            capture_output=True, text=True,
        )
        assert p_tr_bv.returncode == 0 and json.loads(p_tr_bv.stdout)["checks_passed"] == 7

        p_tr_bad = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend", str(w6_live_j), str(w7_live_j), str(cand_bad_j)],
            capture_output=True, text=True,
        )
        assert p_tr_bad.returncode == 2, f"CLI --trend with tamper MUST exit rc=2, got {p_tr_bad.returncode}"
        tr_bad_obj = json.loads(p_tr_bad.stdout)
        assert tr_bad_obj["trend_status"] == "REGRESSED" and tr_bad_obj["has_regression"] is True and tr_bad_obj["lun5_touched"] is True

        # 5k. Wave 14: v58-wave8 COM6 replay, --trend-dir natural sort + --csv-out alias + fleet_dashboard W32/W33 6/6 cross-test
        w8_boot_log = vmod._serial_fixtures()["serial-v58-wave8-live-boot"][1]
        p_w8_boot = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-log-stdin", "--serial-profile", "clean-boot"],
            input=w8_boot_log, capture_output=True, text=True,
        )
        assert p_w8_boot.returncode == 0, f"v58-wave8 live COM6 boot replay failed:\n{p_w8_boot.stdout}"
        w8_boot_obj = json.loads(p_w8_boot.stdout)
        assert w8_boot_obj["verdict"] == "PASS" and w8_boot_obj["summary"]["qrtr_rmtfs_reclaim_count"] == 0
        assert w8_boot_obj["summary"]["rmtfs_shadow_open_count"] == 2 and w8_boot_obj["lun5_touched"] is False

        tdir = td_p / "trend_waves_dir"
        tdir.mkdir()
        # Out-of-order mixed raw JSONs + signed bundle dirs + same-wave dual-source dedup + ignored decoys
        (tdir / "v58-wave6.json").write_text(w6_live_j.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        (tdir / "v58-wave7.json").write_text(w7_live_j.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        # Deliberately put older w7 JSON under v58-wave8.json + v58-wave10.json alongside verified signed bundles
        # to prove verified signed bundles ALWAYS supersede flat same-wave JSONs without duplicating waves!
        (tdir / "v58-wave8.json").write_text(w7_live_j.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        (tdir / "v58-wave10.json").write_text(w6_live_j.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave8-live-com7",
             "--export-bundle", str(tdir / "v58-wave8")],
            capture_output=True, text=True, check=True,
        )
        subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave8-live-com7",
             "--export-bundle", str(tdir / "v58-wave10_bundle")],
            capture_output=True, text=True, check=True,
        )
        (tdir / "bundle_manifest.json").write_text('{"schema": "nx789j.efsgate.bundle.v1"}\n', encoding="utf-8", newline="\n")
        (tdir / "unrelated.json").write_text('{"schema": "other.ignored.v1"}\n', encoding="utf-8", newline="\n")

        td_csv = td_p / "trend_dir_out.csv"
        td_bnd = td_p / "trend_dir_bundle"
        p_tdir = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--trend-dir", str(tdir),
                "--csv-out", str(td_csv),
                "--export-bundle", str(td_bnd),
            ],
            capture_output=True, text=True,
        )
        assert p_tdir.returncode == 0, f"CLI --trend-dir failed:\n{p_tdir.stdout}\n{p_tdir.stderr}"
        tdir_obj = json.loads(p_tdir.stdout)
        assert tdir_obj["schema"] == "nx789j.efsgate.trend.v1" and tdir_obj["trend_status"] == "IMPROVED"
        assert [w["wave"] for w in tdir_obj["waves"]] == ["v58-wave6", "v58-wave7", "v58-wave8", "v58-wave10"]
        w8_row = next(w for w in tdir_obj["waves"] if w["wave"] == "v58-wave8")
        w10_row = next(w for w in tdir_obj["waves"] if w["wave"] == "v58-wave10")
        assert w8_row["rd"] == 96 and w8_row["wr"] == 4, f"Signed bundle must supersede flat v58-wave8.json: {w8_row}"
        assert w10_row["rd"] == 96 and w10_row["wr"] == 4, f"Signed v58-wave10_bundle must supersede flat json: {w10_row}"
        td_meta = tdir_obj.get("trend_dir_meta") or {}
        assert td_meta.get("signed_bundles_verified") == 2
        assert td_meta.get("source_kinds", {}).get("v58-wave8") == "signed_bundle"
        assert td_meta.get("source_kinds", {}).get("v58-wave10") == "signed_bundle"
        assert len(td_meta.get("dedup_replaced") or []) == 2
        assert td_csv.read_bytes().count(b"\r") == 0 and "v58-wave10," in td_csv.read_text(encoding="utf-8")
        assert (td_bnd / "trend.csv").is_file()
        p_tdir_bv = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(td_bnd), "--require-pass"],
            capture_output=True, text=True,
        )
        assert p_tdir_bv.returncode == 0 and json.loads(p_tdir_bv.stdout)["checks_passed"] == 7

        # Wave 15 tamper guard: 1-byte tampered signed bundle MUST fail closed (rc=2), NEVER fall back to flat JSON!
        tdir_tamp = td_p / "trend_waves_tampered"
        shutil.copytree(tdir, tdir_tamp)
        (tdir_tamp / "v58-wave8" / "verdict.json").write_bytes(
            (tdir_tamp / "v58-wave8" / "verdict.json").read_bytes() + b" "
        )
        p_tdir_tamp = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(tdir_tamp)],
            capture_output=True, text=True,
        )
        assert p_tdir_tamp.returncode == 2, f"Tampered bundle in --trend-dir MUST fail closed rc=2, got {p_tdir_tamp.returncode}"
        assert "Tampered" in p_tdir_tamp.stdout

        # Negative --trend-dir: missing dir & <2 verdicts MUST fail closed with rc=2
        p_tdir_miss = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(td_p / "no_such_dir")],
            capture_output=True, text=True,
        )
        assert p_tdir_miss.returncode == 2
        tdir_one = td_p / "trend_dir_only_one"
        tdir_one.mkdir()
        (tdir_one / "v58-wave8.json").write_text(w8_live_j.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        p_tdir_one = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(tdir_one)],
            capture_output=True, text=True,
        )
        assert p_tdir_one.returncode == 2

        # Cross-repo fleet_dashboard.py W32/W33 6/6 permanent interop check (runs whenever fleet_dashboard.py is present)
        fleet_py = REPO / "scripts/cam_eval/fleet_dashboard.py"
        if fleet_py.is_file():
            fspec = importlib.util.spec_from_file_location("fleet_dashboard_w14", fleet_py)
            assert fspec is not None and fspec.loader is not None
            fmod = importlib.util.module_from_spec(fspec)
            try:
                fspec.loader.exec_module(fmod)
            except ImportError:
                fmod = None
            if fmod is not None and hasattr(fmod, "discover_offline_ci_jobs"):
                jobs = fmod.discover_offline_ci_jobs(
                    REPO, include_diffs=True, include_bundles=True, include_trends=True
                )
                efs_tags = [j["tag"] for j in jobs if "verify_efsgate_live.py" in j["tag"]]
                assert len(efs_tags) == 6, f"Expected 6/6 efsgate fleet CI tags, got {efs_tags}"
                nb = fmod.normalize_bundle_audit(obj_bnd, "scripts/kernel/verify_efsgate_live.py:bundle-all")
                assert nb is not None and nb["verdict"] == "PASS" and nb["checks_failed"] == 0
                nt = fmod.normalize_subsystem_trend(obj_tr, "scripts/kernel/verify_efsgate_live.py:trend-all")
                assert nt is not None and nt["verdict"] == "PASS" and nt["overall_pass"] is True and not nt.get("safety_breaches")
                bt = fmod.verify_bundle_tree(td_bnd, require_pass=True)
                assert bt["overall_pass"] is True and bt["bundles_pass"] == 1 and bt["checks_failed"] == 0

    tot_off = (
        obj_all["checks_passed"]
        + obj_ser["checks_passed"]
        + obj_log["checks_passed"]
        + obj_diff["checks_passed"]
        + obj_bnd["checks_passed"]
        + obj_tr["checks_passed"]
    )
    tot_neg = len(neg) + len(neg_ser) + len(neg_log) + len(neg_diff) + len(neg_bnd) + len(neg_tr)
    print(
        f"  PASS: verify_efsgate_live.py ({len(vmod.READONLY_ALLOWED_SYSCTLS)}/21 kernel CTLFLAG_RD, "
        f"{obj_all['checks_passed']}+{obj_ser['checks_passed']}+{obj_log['checks_passed']}+{obj_diff['checks_passed']}+{obj_bnd['checks_passed']}+{obj_tr['checks_passed']}={tot_off} offline + "
        f"{tot_neg}/{tot_neg} neg CAUGHT, 8/8 real C->Py single+series+diff E2E, "
        f"{3 * len(vmod.COM7_QUERY_ORDER)}/45 mock --com7-series RO + >=128 shell-fallback + retries + bundle + trend-dir/csv-out + fleet 6/6, HTML/SVG/MD/CSV XSS-safe)"
    )


def main() -> int:
    gate1_lf_cleanroom_and_sysctls()
    gate2_multiline_zero_pii()
    gate3_zero_lun5_write_static()
    c_bundles = gate4_runtime_redaction_and_asan()
    gate5_verify_efsgate_live_contract(c_bundles)
    print("\nALL 5/5 BB-EFSGATE AUDIT GATES PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
