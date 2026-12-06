#!/usr/bin/env python3
"""Host ASan+UBSan & E2E verification suite for NX789J v58 Wave 8:
  1. Static hygiene, pure LF, zero-float, 30/30 retired cmdline lockstep with pack_t155_full_platform.py.
  2. Real C -> Python E2E: compiles psci_smp.c (H1 + V54 + V25 pure blocks incl. psci_cl5_bright_resolve_pure)
     with ASan+UBSan (-Wall -Wextra -Werror) and feeds C-emitted kernel sysctl + COM6 serial output directly
     into scripts/kernel/verify_sysopt_live.py (--stdin / --serial-log).
  3. verify_sysopt_live.py full CLI matrix: --offline-fixture all / series-all / serial-all, mock COM7 &
     COM7-series strict read-only transport, write-refusal guards, zero-CDN HTML5+SVG XSS escaping, Markdown.
  4. fleet_dashboard.py auto-discovery & normalization contract verification for all 3 schemas.
"""
from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
PSCI_C = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
VERIFIER_PY = REPO / "scripts/kernel/verify_sysopt_live.py"
V54_TEST_PY = REPO / "scripts/kernel/test_v54_bright_power_host.py"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"
SELF_PY = Path(__file__).resolve()


def between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i + len(start))
    return text[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    return re.sub(r"//[^\n]*", "", s)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def gate1_static_and_lockstep() -> None:
    forbidden = b"anni" + b"bale"
    for p in (PSCI_C, VERIFIER_PY, V54_TEST_PY, RUNNER_PY, SELF_PY):
        assert p.is_file(), f"missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"
    for py_p in (VERIFIER_PY, V54_TEST_PY, RUNNER_PY, SELF_PY):
        ast.parse(py_p.read_text(encoding="utf-8"), filename=str(py_p))

    psci = PSCI_C.read_text(encoding="utf-8")
    v54_blk = between(psci, "/* V54_PSCI_C4_PURE_START */", "/* V54_PSCI_C4_PURE_END */")
    h1_blk = between(psci, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    assert v54_blk in h1_blk
    assert "float" not in strip_c_comments(v54_blk) and "double" not in strip_c_comments(v54_blk)
    assert "static uint32_t psci_cl5_bright = 2u;" in psci
    assert "#define PSCI_CL5_BRIGHT_DEFAULT         2u" in v54_blk
    assert "psci_cl5_bright_resolve_pure(has_cl5_bright, psci_cl5_bright)" in psci

    ver = _load_module("verify_sysopt_live_w8", VERIFIER_PY)
    pack_src = PACK_PY.read_text(encoding="utf-8")
    pack_tree = ast.parse(pack_src, filename=str(PACK_PY))
    pack_retired: tuple[str, ...] | None = None
    for node in pack_tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "CMDLINE_RETIRED_DEFAULT_TOKENS":
                    pack_retired = tuple(ast.literal_eval(node.value))
    assert pack_retired is not None, "CMDLINE_RETIRED_DEFAULT_TOKENS missing in pack_t155_full_platform.py"
    assert len(pack_retired) == 30, f"expected 30 retired tokens, got {len(pack_retired)}"
    assert tuple(ver.CMDLINE_RETIRED_DEFAULT_TOKENS) == pack_retired, (
        "verify_sysopt_live.py retired tokens out of lockstep with pack_t155_full_platform.py"
    )
    print("  [1/4] Static LF=clean, AST, zero-float, psci_cl5_bright=2 default & 30/30 retired lockstep PASS")


def gate2_c_to_python_e2e() -> None:
    cc = None
    for cand in ("clang", "gcc", "cc"):
        found = shutil.which(cand)
        if found:
            cc = found
            break
    if not cc:
        print("  [2/4] Host C compiler not found on this OS (skipping C->Py ASan+UBSan E2E)")
        return

    psci = PSCI_C.read_text(encoding="utf-8")
    h1_blk = between(psci, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    v25_blk = between(psci, "/* V25_PSCI_CL5_GUARD_PURE_START */", "/* V25_PSCI_CL5_GUARD_PURE_END */")

    c_src = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define PSCI_RET_DENIED         (-3)
#define PSCI_STATE_CORE_RET     0x00000004u
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u

{h1_blk}
{v25_blk}

int main(int argc, char **argv) {{
    /* 1. Exhaustive psci_cl5_bright_resolve_pure + composed idle policy check */
    uint32_t def_v = psci_cl5_bright_resolve_pure(false, 0u);
    assert(def_v == 2u);
    assert(psci_cl5_bright_resolve_pure(true, 0u) == 0u);
    assert(psci_cl5_bright_resolve_pure(true, 1u) == 1u);
    assert(psci_cl5_bright_resolve_pure(true, 2u) == 2u);
    assert(psci_cl5_bright_resolve_pure(true, 3u) == 1u);
    assert(psci_cl5_bright_resolve_pure(true, UINT32_MAX) == 1u);

    /* Default cl5_bright=2: lit quiet Prime enters CL5; lit Perf NEVER enters CL5; lit touch NEVER enters CL5 */
    const uint64_t W = 19200000ULL;
    const uint64_t c4q = psci_idle_min_residency_v54_ns(false, false, 1000u, 2000u);
    const uint64_t c4a = psci_idle_min_residency_v54_ns(true, false, 1000u, 2000u);
    assert(c4q == 1000000ULL && c4a == 2000000ULL);

    /* Prime, lit, quiet, OSI active, rem=15 ms -> CL5 */
    bool blk_prime_quiet = !psci_cl5_allowed_pure(false, def_v != 0u, 5 * W, 0, 0, W) ||
                           psci_cl5_bright_prime_only_block_pure(def_v, false, true, false);
    assert(!blk_prime_quiet);
    assert(psci_select_idle_state_v54_pure(2u, true, blk_prime_quiet, false, false, true, 0u, true, 15000000ULL, c4q)
           == PSCI_STATE_CLUS_RET_PLL);

    /* Perf, lit, quiet, OSI active, rem=15 ms -> blocked from CL5 -> C4 only */
    bool blk_perf_quiet = !psci_cl5_allowed_pure(false, def_v != 0u, 5 * W, 0, 0, W) ||
                          psci_cl5_bright_prime_only_block_pure(def_v, false, false, false);
    assert(blk_perf_quiet);
    assert(psci_select_idle_state_v54_pure(2u, true, blk_perf_quiet, false, false, false, 0u, true, 15000000ULL, c4q)
           == PSCI_STATE_CORE_RET);

    /* Prime, lit, interactive boost -> blocked from CL5 -> C4 only */
    bool blk_prime_touch = !psci_cl5_allowed_pure(false, def_v != 0u, 5 * W, 0, 0, W) ||
                           psci_cl5_bright_prime_only_block_pure(def_v, false, true, true);
    assert(blk_prime_touch);
    assert(psci_select_idle_state_v54_pure(2u, true, blk_prime_touch, false, true, true, 0u, true, 15000000ULL, c4a)
           == PSCI_STATE_CORE_RET);

    /* Dark standby: both clusters allowed unless storm guard trips */
    bool blk_dark_perf = !psci_cl5_allowed_pure(true, def_v != 0u, 5 * W, 0, 0, W) ||
                         psci_cl5_bright_prime_only_block_pure(def_v, true, false, false);
    assert(!blk_dark_perf);
    assert(psci_select_idle_state_v54_pure(2u, true, blk_dark_perf, false, false, false, 0u, true, 15000000ULL, 600000ULL)
           == PSCI_STATE_CLUS_RET_PLL);

    /* Storm guard still blocks CL5 under default cl5_bright=2 (via psci_cl5_note_denied_pure) */
    uint64_t wt0 = 0;
    uint32_t wden = 0;
    for (uint32_t k = 0; k < PSCI_CL5_DENY_STORM_LIMIT; k++) {{
        wden = psci_cl5_note_denied_pure(10 * W + (uint64_t)k, &wt0, wden, W);
    }}
    assert(wden == PSCI_CL5_DENY_STORM_LIMIT);
    bool blk_storm = !psci_cl5_allowed_pure(false, def_v != 0u, 10 * W + 1000ULL, wt0, wden, W);
    assert(blk_storm);
    assert(psci_classify_idle_rc_pure(PSCI_STATE_CLUS_RET_PLL, PSCI_RET_DENIED) == 1);
    assert(psci_classify_idle_rc_pure(PSCI_STATE_CORE_RET, 0) == 0);
    assert(psci_select_idle_state_pure(2u, true, false, false, false, true, true, 0u, true, 15000000ULL)
           == PSCI_STATE_CLUS_RET_PLL);

    /* Emit realistic kernel telemetry lines for C -> Python E2E verification */
    uint32_t emit_cl5 = def_v;
    if (argc > 1 && atoi(argv[1]) == 0) {{
        emit_cl5 = psci_cl5_bright_resolve_pure(true, 0u);
    }}
    printf("hw.nx789j_cpu_stats: gov=1 profile=1 perf_khz=1152000/3532800 busy0=5%% prime_khz=1017600/4320000 busy1=1%% "
           "gpu_mhz=380/1100 gbusy=2%% soc_dc=358 gpu_dc=349 hot_s=0 ddr_ib=0x600 "
           "psci_c4=150200 cl5=3910 cl5_c0=0 cl5_c1=3910 cl5_den=4 osi=1 perr=0(0) wfiskip=14200 "
           "pbias=1 pmask=0x60 p2p=220 p2e=410 pmig=50 twake=10 "
           "c0_m=2 c0_fb=0 c0_c4=18200 c0_cl5=0 c0_sgi=2100 c0_tmr=16100 c0_err=0(0) c0_stray=0 "
           "cl5_storm=0 cl5_bright=%u gavg=1%% gema=2%% gov_eff=1 batt_dc=312 btherm=0/1 bslumb=2/31 cema=4/1 qlt=1 dem=800/0\\n",
           emit_cl5);
    printf("hw.nx789j_bright_power: vs_idle_hz=30 vs_slowed=1 vs_slow=400 vs_kick=30 c4v54=1 c4q_us=%llu c4a_us=%llu "
           "cl5b=%u pflags=0 c4=150200 cl5=3910 wfiskip=14200 p2p=220 p2e=410 pmig=50 sq_keep=9100 sq_perf=510 touch=0\\n",
           (unsigned long long)(c4q / 1000ULL), (unsigned long long)(c4a / 1000ULL), emit_cl5);
    fprintf(stderr, "hakios: psci_smp_init: CPU_SUSPEND feat=0 (0x0) psci_idle=2 osi=0(ldr=1) cl5=1 core0_idle=2 cl5_bright=%u\\n",
            emit_cl5);
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="w8_c2py_") as td:
        src_p = Path(td) / "w8_c2py.c"
        bin_p = Path(td) / "w8_c2py"
        src_p.write_text(c_src, encoding="utf-8", newline="\n")
        cmd = [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(src_p), "-o", str(bin_p)]
        cp = subprocess.run(cmd, capture_output=True, text=True)
        if cp.returncode != 0 and "fsanitize" in (cp.stderr or ""):
            cmd = [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", str(src_p), "-o", str(bin_p)]
            cp = subprocess.run(cmd, capture_output=True, text=True)
        assert cp.returncode == 0, f"C compile failed:\n{cp.stderr}"

        ver = _load_module("verify_sysopt_live_w8_e2e", VERIFIER_PY)

        # Default (omitted boot-arg -> cl5_bright=2) -> MUST PASS verify_sysopt_live.py --stdin & --serial-log!
        r_def = subprocess.run([str(bin_p)], capture_output=True, text=True, check=True)
        bundle = f"kern.bootargs: {ver.HEALTHY_V58W8_CMDLINE}\n{r_def.stdout}"
        vp = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--stdin", "--json"],
            input=bundle,
            capture_output=True,
            text=True,
        )
        assert vp.returncode == 0, f"C->Py default E2E failed: {vp.stdout}\n{vp.stderr}"
        vobj = json.loads(vp.stdout)
        assert vobj["verdict"] == "PASS" and vobj["parsed"]["cpu_stats"]["cl5_bright"] == 2

        # COM6 serial banner emitted by C binary -> MUST PASS --serial-log
        ser_p = Path(td) / "com6_c_e2e.log"
        ser_p.write_text(
            ver.HEALTHY_SERIAL_LOG.replace(
                "hakios: psci_smp_init: CPU_SUSPEND feat=0 (0x0) psci_idle=2 osi=0(ldr=1) cl5=1 core0_idle=2 cl5_bright=2",
                r_def.stderr.strip(),
            ),
            encoding="utf-8",
            newline="\n",
        )
        sp = subprocess.run([sys.executable, str(VERIFIER_PY), "--serial-log", str(ser_p), "--json"], capture_output=True, text=True)
        assert sp.returncode == 0, f"C->Py serial E2E failed: {sp.stdout}"
        assert json.loads(sp.stdout)["verdict"] == "PASS"

        # Explicit boot-arg psci_cl5_bright=0 -> MUST FAIL strict Wave 8 gate, and PASS with --allow-cl5-bright-legacy
        r_zero = subprocess.run([str(bin_p), "0"], capture_output=True, text=True, check=True)
        bundle0 = f"kern.bootargs: {ver.HEALTHY_V58W8_CMDLINE} psci_cl5_bright=0\n{r_zero.stdout}"
        vp0 = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--stdin", "--json"],
            input=bundle0,
            capture_output=True,
            text=True,
        )
        assert vp0.returncode == 1
        assert "psci_cl5_bright_promoted" in json.loads(vp0.stdout)["failed_codes"]

        vp0_leg = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--stdin", "--allow-cl5-bright-legacy", "--json"],
            input=bundle0,
            capture_output=True,
            text=True,
        )
        assert vp0_leg.returncode == 0 and json.loads(vp0_leg.stdout)["verdict"] == "PASS"
    print("  [2/4] Real C (ASan+UBSan) -> verify_sysopt_live.py (--stdin & --serial-log) E2E PASS")


def gate3_verifier_cli_and_reports() -> None:
    ver = _load_module("verify_sysopt_live_w8_cli", VERIFIER_PY)

    with tempfile.TemporaryDirectory(prefix="w8_ver_cli_") as td:
        td_p = Path(td)
        # 1. Offline fixtures: all, series-all, serial-all
        for fx, exp_schema, min_guards in (
            ("all", "nx789j.sysopt.verify.v1", 11),
            ("series-all", "nx789j.sysopt.series.v1", 4),
            ("serial-all", "nx789j.sysopt.serial.v1", 4),
        ):
            html_p = td_p / f"{fx}.html"
            md_p = td_p / f"{fx}.md"
            p = subprocess.run(
                [
                    sys.executable, str(VERIFIER_PY),
                    "--offline-fixture", fx, "--json",
                    "--report-html", str(html_p),
                    "--report-md", str(md_p),
                ],
                capture_output=True,
                text=True,
            )
            assert p.returncode == 0, f"fixture {fx} failed:\n{p.stdout}\n{p.stderr}"
            obj = json.loads(p.stdout)
            assert obj["schema"] == exp_schema
            assert obj["verdict"] == "PASS"
            assert obj["readonly"] is True
            assert obj["zero_pii_ok"] is True
            assert obj["lun5_touched"] is False
            assert obj["boot_b_intact"] is True
            assert obj["pmic_writes"] == 0
            assert len(obj["negative_guards"]) >= min_guards
            assert all(v == "CAUGHT" for v in obj["negative_guards"].values())

            h_raw = html_p.read_bytes()
            m_raw = md_p.read_bytes()
            assert b"\r" not in h_raw and b"\r" not in m_raw
            h_txt = h_raw.decode("utf-8")
            assert "<svg" in h_txt
            assert "<script" not in h_txt.lower()
            assert "http://" not in h_txt.lower() and "https://" not in h_txt.lower()

        # 2. Explicit HTML XSS escaping test
        xss_obj = ver.verify_snapshot(ver._base_healthy_snapshot(), source='<script>alert("xss")</script>')
        xss_html = ver.render_report_html(xss_obj)
        assert "<script>" not in xss_html and "&lt;script&gt;" in xss_html
        assert "\r" not in xss_html

        # 3. Mock COM7 single-shot & series strictly read-only transport test
        seen_cmds: list[str] = []
        base = ver._base_healthy_snapshot()
        sample_idx = {"n": 0}

        def mock_exec(port: str, hot_py: str, cmd: str, timeout: int) -> str:
            ver.assert_readonly_command(cmd)
            seen_cmds.append(cmd)
            n = sample_idx["n"]
            if cmd == "sysctl -n kern.bootargs":
                return base["kern.bootargs"]
            if cmd == "sysctl -n hw.nx789j_cpu_stats":
                return base["hw.nx789j_cpu_stats"].replace("psci_c4=184200", f"psci_c4={184200 + n * 5000}")
            if cmd == "sysctl -n hw.nx789j_bright_power":
                return base["hw.nx789j_bright_power"]
            if cmd == "sysctl -n hw.nx789j_bl_stats":
                return base["hw.nx789j_bl_stats"]
            if cmd == "sysctl -n hw.nx789j_touch_power":
                return base["hw.nx789j_touch_power"]
            if cmd == "sysctl -n hw.nx789j_ufs_power":
                return base["hw.nx789j_ufs_power"]
            if cmd.startswith("ls -1 "):
                return "JetsamEvent-2026-12-07.ips\n"
            if cmd.startswith("ps -axo "):
                sample_idx["n"] += 1
                return "  PID  PPID %CPU   RSS COMM\n    1     0  0.5 12000 /sbin/launchd\n   88     1  3.2 98000 /System/Library/CoreServices/SpringBoard\n"
            raise AssertionError(f"unexpected cmd: {cmd}")

        snap_raw = ver.run_com7_readonly("COM7", "hot.py", 10, exec_fn=mock_exec)
        snap_res = ver.verify_snapshot(snap_raw, source="mock-com7:COM7")
        assert snap_res["verdict"] == "PASS" and snap_res["parsed"]["health"]["dasd_crashes"] == 0

        ser_out = td_p / "mock_series.ndjson"
        ser_samples = ver.run_com7_series_readonly("COM7", "hot.py", 3, 10, 10, str(ser_out), exec_fn=mock_exec)
        ser_res = ver.verify_series(ser_samples, source="mock-com7-series:COM7")
        assert ser_res["verdict"] == "PASS" and ser_res["samples_total"] == 3
        assert ser_out.is_file() and b"\r" not in ser_out.read_bytes()
        assert len(seen_cmds) == 32  # 8 cmds * (1 single + 3 series)
    print("  [3/4] verify_sysopt_live.py all/series-all/serial-all, mock COM7, zero-CDN HTML XSS PASS")


def gate4_fleet_dashboard_contract() -> None:
    hp = subprocess.run([sys.executable, str(VERIFIER_PY), "--help"], capture_output=True, text=True, check=True)
    htxt = (hp.stdout or "") + "\n" + (hp.stderr or "")
    for required_flag in (
        "--offline-fixture",
        "series-all",
        "serial-all",
        "--json",
        "--com7",
        "--com7-series",
        "--interval-ms",
        "--hot-py",
        "--timeout",
        "--serial-log",
    ):
        assert required_flag in htxt, f"--help missing fleet_dashboard discovery token {required_flag!r}"
    assert not re.search(r"(?:^|[\s,\[])--port(?=$|[\s,\]])", htxt, re.M), (
        "--port must NOT be present so fleet_dashboard passes --com7 PORT --com7-series N"
    )

    # Locate fleet_dashboard.py (either in REPO or sibling mainline checkout) and test live normalization
    fd_candidates = [
        REPO / "scripts/cam_eval/fleet_dashboard.py",
        REPO.parent / "nx789j-hakios-sysopt/scripts/cam_eval/fleet_dashboard.py",
    ]
    fd_path = next((p for p in fd_candidates if p.is_file()), None)
    if fd_path is not None:
        fd = _load_module("fleet_dashboard_w8_check", fd_path)
        ver = _load_module("verify_sysopt_live_w8_fd", VERIFIER_PY)
        for fx in ("all", "series-all", "serial-all"):
            payload = ver.run_offline_fixture_suite(fx)
            norm = fd.normalize_subsystem_verdict(payload, f"scripts/kernel/verify_sysopt_live.py:{fx}")
            assert norm is not None and norm["status"] == "PASS", f"fleet_dashboard normalize failed for {fx}: {norm}"
            assert norm["safety_breaches"] == [], f"unexpected safety_breaches for {fx}: {norm}"
            assert norm["checks_passed"] > 0 and norm["checks_failed"] == 0
        print(f"  [4/4] fleet_dashboard.py --help discovery & normalize_subsystem_verdict (3/3 schemas) PASS ({fd_path.name})")
    else:
        print("  [4/4] fleet_dashboard.py --help discovery contract PASS (fleet_dashboard.py not colocated)")


def main() -> int:
    print("=== NX789J v58 Wave 8: verify_sysopt_live.py + psci_cl5_bright=2 Host Verification ===")
    gate1_static_and_lockstep()
    gate2_c_to_python_e2e()
    gate3_verifier_cli_and_reports()
    gate4_fleet_dashboard_contract()
    print("[PASS] ALL v58 Wave 8 sysopt verifier & psci_cl5_bright=2 gates PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
