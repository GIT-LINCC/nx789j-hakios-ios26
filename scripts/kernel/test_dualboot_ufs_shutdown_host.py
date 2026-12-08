#!/usr/bin/env python3
"""Wave 24 Host Regression Suite: DualBoot v9 BOOT_B_SHA Cleanup & Shutdown Quiesce Zero-Panic Gate.

Verifies:
  [1/6] Pure-LF (CR=0) hygiene + 6/6 stale `eb3f58e...` references retired across
        docs/PROJECT.md and scripts/host/auto_flash_{bb_m1,bb_m2,bb_m3,perf1}.py ->
        verified DualBoot v9 `fcee9ee8f30056aa2b8543819a6ae7b482f6a5feac5a49c2be5ded30218ad866`,
        plus syntax/self-test integrity of all 4 auto_flash_*.py scripts.
  [2/6] `verify_dualboot_quiesce_live.py` COM6 shutdown/reboot zero-panic regression gate:
        clean launchctl reboot / poweroff / usb-reboot / running boot (0 false positives) +
        negative catches for v58-wave17 `ufshc_v24_on_quiesce` `@lock_mtx.c:184` preemption mutex panic,
        timestamp-prefixed panics, truncated `== PANIC:` tail root-cause preservation, nested panic storms,
        `PLATFORM_HALT_RESTART -> PLATFORM_PANIC`, stalled quiesce missing `quiesce done`,
        critical-process crash reboots, invalid kernel stack, and `--require-shutdown` / mode mismatch.
  [3/6] Strictly read-only COM7 probe guards (port injection, write/reboot/shell rejection,
        mocked `hot.py` E2E, legal SVS 201/128 & NOM 403/256 VF pairs, illegal 403/128 VF catch).
  [4/6] Offline CLI suites (`--offline-fixture all`, `--offline-fixture serial-all`,
        `--audit-repo-boot-b`, `--fail-on-regression` exit code 2, XSS-safe zero-CDN HTML & MD, zero PII).
  [5/6] Cross-check `patches/xnu-12377/added/bsd/dev/redwood_ufshc.c` atomic quiesce lock-free guard intact.
  [6/6] Seamless integration with `fleet_dashboard.py` discovery & `run_all_host_tests.py` (`other == 0`).
"""
from __future__ import annotations

import importlib.util
import json
import py_compile
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
VERIFIER = REPO / "scripts/kernel/verify_dualboot_quiesce_live.py"
RUNNER = REPO / "scripts/kernel/run_all_host_tests.py"
FLEET = REPO / "scripts/cam_eval/fleet_dashboard.py"
UFSHC_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"

VERIFIED_SHA = "fcee9ee8f30056aa2b8543819a6ae7b482f6a5feac5a49c2be5ded30218ad866"
STALE_SHA = "eb3f58e1cef43ced6b940b7d205f6d05a2d80eb0338c4317ac15af1f5a768639"

AUDITED_FILES = (
    ("docs/PROJECT.md", 1),
    ("scripts/host/auto_flash_bb_m1.py", 1),
    ("scripts/host/auto_flash_bb_m2.py", 1),
    ("scripts/host/auto_flash_bb_m3.py", 1),
    ("scripts/host/auto_flash_perf1.py", 2),
)


def load_module(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, f"Cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def gate1_boot_b_sha_cleanup_and_hygiene() -> None:
    # Pure LF + UTF-8 check on all Wave 24 owned files
    check_paths = [VERIFIER, Path(__file__)] + [REPO / rel for rel, _ in AUDITED_FILES]
    for p in check_paths:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"
        raw.decode("utf-8")

    # Exact 6/6 stale eb3f58e -> verified fcee9ee8 migration across PROJECT.md & auto_flash_*.py
    total_verified = 0
    for rel, min_expected in AUDITED_FILES:
        txt = (REPO / rel).read_text(encoding="utf-8")
        assert STALE_SHA not in txt.lower(), f"Stale BOOT_B_SHA still present in {rel}"
        assert "eb3f58e" not in txt.lower(), f"Stale eb3f58e prefix still present in {rel}"
        cnt = txt.lower().count(VERIFIED_SHA)
        assert cnt >= min_expected, f"Expected >= {min_expected} verified BOOT_B_SHA in {rel}, got {cnt}"
        total_verified += cnt
    assert total_verified >= 6, f"Expected >= 6 total verified BOOT_B_SHA refs, got {total_verified}"

    # Verify syntax & DEFAULT_BOOT_B_SHA runtime constant in all 4 auto_flash_*.py scripts
    for rel in (
        "scripts/host/auto_flash_bb_m1.py",
        "scripts/host/auto_flash_bb_m2.py",
        "scripts/host/auto_flash_bb_m3.py",
        "scripts/host/auto_flash_perf1.py",
    ):
        fp = REPO / rel
        py_compile.compile(str(fp), doraise=True)
        mod = load_module(fp, fp.stem)
        assert getattr(mod, "DEFAULT_BOOT_B_SHA", None) == VERIFIED_SHA, (
            f"{rel} DEFAULT_BOOT_B_SHA mismatch: {getattr(mod, 'DEFAULT_BOOT_B_SHA', None)!r}"
        )

    # Verify built-in offline self-tests of auto_flash_bb_m2.py and auto_flash_bb_m3.py still pass 100%
    for rel in ("scripts/host/auto_flash_bb_m2.py", "scripts/host/auto_flash_bb_m3.py"):
        r = subprocess.run([sys.executable, str(REPO / rel), "--self-test"], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, f"{rel} --self-test failed:\n{r.stdout}\n{r.stderr}"

    print(f"  [1/6] Pure-LF hygiene & 6/6 BOOT_B_SHA -> {VERIFIED_SHA[:12]}... cleanup PASS")


def gate2_shutdown_quiesce_com6_analysis() -> None:
    v = load_module(VERIFIER, "verify_dualboot_quiesce_live")

    # 2a. Clean orderly launchctl reboot -> _loader_return (0 panics)
    r_reb = v.analyze_shutdown_com6_log(v.FIXTURE_CLEAN_REBOOT_COM6, profile="reboot-clean")
    assert r_reb["ok"] and r_reb["verdict"] == "PASS", r_reb
    assert r_reb["shutdown_phase"] == "orderly_reboot_clean", r_reb
    assert r_reb["shutdown_observed"] and r_reb["quiesce_entered"] and r_reb["quiesce_done"]
    assert not r_reb["ufshc_quiesce_panic_detected"] and r_reb["panics_count"] == 0
    assert r_reb["events"]["efs_shutdown_clean_lines"], "Expected EFS shutdown CLEAN line captured"

    # 2b. Clean orderly poweroff
    r_po = v.analyze_shutdown_com6_log(v.FIXTURE_CLEAN_POWEROFF_COM6, profile="poweroff-clean")
    assert r_po["ok"] and r_po["shutdown_phase"] == "orderly_poweroff_clean", r_po

    # 2c. Profile mismatch negative guard (reboot log checked with poweroff-clean MUST fail)
    r_mis = v.analyze_shutdown_com6_log(v.FIXTURE_CLEAN_REBOOT_COM6, profile="poweroff-clean")
    assert not r_mis["ok"] and any("SHUTDOWN_MODE_MISMATCH" in f for f in r_mis["failures"]), r_mis

    # 2d. Clean USB control reboot
    r_usb = v.analyze_shutdown_com6_log(v.FIXTURE_CLEAN_USB_REBOOT_COM6, profile="usb-reboot-clean")
    assert r_usb["ok"] and r_usb["shutdown_phase"] == "usb_or_host_return_clean", r_usb

    # 2e. Healthy running boot (like v58-wave17b) MUST NOT false-FAIL under default profile=any
    r_run = v.analyze_shutdown_com6_log(v.FIXTURE_CLEAN_RUNNING_BOOT_COM6, profile="any")
    assert r_run["ok"] and r_run["shutdown_phase"] == "running_no_reboot_yet", r_run

    # 2f. Same running boot MUST fail under --require-shutdown / profile=reboot-clean
    r_req = v.analyze_shutdown_com6_log(v.FIXTURE_CLEAN_RUNNING_BOOT_COM6, profile="any", require_shutdown=True)
    assert not r_req["ok"] and any("SHUTDOWN_NOT_OBSERVED" in f for f in r_req["failures"]), r_req

    # 2g. Real v58-wave17 ufshc_v24_on_quiesce @lock_mtx.c:184 panic MUST fail & preserve root cause
    r_w17 = v.analyze_shutdown_com6_log(v.FIXTURE_FAULT_UFSHC_QUIESCE_PANIC_COM6, profile="any")
    assert not r_w17["ok"] and r_w17["verdict"] == "FAIL", r_w17
    assert r_w17["shutdown_phase"] == "ufshc_quiesce_preempt_mutex_panic", r_w17
    assert r_w17["ufshc_quiesce_panic_detected"] and r_w17["ufshc_quiesce_preempt_mutex_panic"]
    assert r_w17["platform_halt_then_panic"]
    assert r_w17["nested_panics_count"] == 1 and r_w17["nested_panic_max_entry"] == 2
    assert r_w17["dbg_sync_timeouts_count"] == 2
    assert r_w17["first_panic"] is not None and "preemption disabled (2) @lock_mtx.c:184" in r_w17["first_panic"], r_w17
    assert "UFSHC_QUIESCE_PREEMPT_MUTEX_PANIC" in r_w17["safety_breaches"]
    assert "PLATFORM_HALT_THEN_PANIC" in r_w17["safety_breaches"]

    # 2h. Timestamp-prefixed COM6 panic line must ALSO be caught
    ts_log = (
        "[07:22:50.101] nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)\n"
        "[07:22:50.120] == PANIC: Attempt to take mutex 0xfffffff00841d170 with preemption disabled (2) @lock_mtx.c:184 ==\n"
    )
    r_ts = v.analyze_shutdown_com6_log(ts_log, profile="any")
    assert not r_ts["ok"] and r_ts["ufshc_quiesce_preempt_mutex_panic"], r_ts

    # 2i. Missing quiesce_done after entering quiesce MUST fail even under profile=any
    r_stall = v.analyze_shutdown_com6_log(v.FIXTURE_FAULT_MISSING_QUIESCE_DONE_COM6, profile="any")
    assert not r_stall["ok"] and any("QUIESCE_DONE_MISSING" in f for f in r_stall["failures"]), r_stall

    # 2j. ufshc_v24_on_quiesce symbol in panic backtrace MUST fail & set ufshc_quiesce_panic_detected
    r_sym = v.analyze_shutdown_com6_log(v.FIXTURE_FAULT_UFSHC_SYMBOL_BACKTRACE_COM6, profile="any")
    assert not r_sym["ok"] and r_sym["ufshc_quiesce_panic_detected"], r_sym
    assert len(r_sym["events"]["ufshc_quiesce_panic_sym_lines"]) >= 3, r_sym

    # 2k. Critical-process crash reboot & invalid kernel stack MUST fail
    r_crit = v.analyze_shutdown_com6_log(v.FIXTURE_FAULT_CRIT_PROC_REBOOT_COM6, profile="reboot-clean")
    assert not r_crit["ok"] and any("CRITICAL_PROCESS_CRASH_REBOOT" in f for f in r_crit["failures"]), r_crit

    r_kst = v.analyze_shutdown_com6_log(v.FIXTURE_FAULT_INVALID_KSTACK_COM6, profile="any")
    assert not r_kst["ok"] and any("INVALID_KERNEL_STACK" in f for f in r_kst["failures"]), r_kst

    print("  [2/6] COM6 shutdown/reboot -> _loader_return -> ufshc_v24_on_quiesce positive & negative gates PASS")


def gate3_readonly_com7_and_vf_guards() -> None:
    v = load_module(VERIFIER, "verify_dualboot_quiesce_live")

    # Port validation
    for ok_port in ("COM7", "com12", "/dev/ttyUSB0", "/dev/ttyACM0", "/dev/cu.usbmodem1"):
        v.assert_valid_serial_port(ok_port)
    for bad_port in ("", "COM7; reboot", "COM7 && launchctl reboot", "$(id)", "COM7 | cat"):
        try:
            v.assert_valid_serial_port(bad_port)
            raise AssertionError(f"Should have rejected port {bad_port!r}")
        except ValueError:
            pass

    # Sysctl whitelist & hot.py argv enforcement
    for k in v.COM7_QUERY_ORDER:
        v.assert_readonly_sysctl(k)
    for bad_key in ("hw.nx789j_ufs_power=0", "kern.bootargs;reboot", "hw.nx789j_fan_auto", "kern.redwood.var_save"):
        try:
            v.assert_readonly_sysctl(bad_key)
            raise AssertionError(f"Should have rejected sysctl {bad_key!r}")
        except RuntimeError:
            pass

    for bad_argv in (
        [sys.executable, "hot.py", "--port", "COM7", "run", "launchctl", "reboot"],
        [sys.executable, "hot.py", "--port", "COM7", "reboot"],
        [sys.executable, "hot.py", "--port", "COM7", "hw.nx789j_ufs_power"],
        [sys.executable, "evil.py", "--port", "COM7", "sysctl", "hw.nx789j_ufs_power"],
        [sys.executable, "hot.py", "--port", "COM7", "sysctl", "hw.nx789j_fan_auto"],
    ):
        try:
            v.assert_readonly_hot_cmd(bad_argv)
            raise AssertionError(f"Should have blocked unsafe hot.py argv: {bad_argv!r}")
        except RuntimeError:
            pass

    # Live UFS VF legality checks
    ok_svs = v.analyze_live_ufs_readiness(v.FIXTURE_LIVE_UFS_CLEAN_SVS)
    assert ok_svs["ok"] and ok_svs["verdict"] == "PASS", ok_svs
    ok_nom = v.analyze_live_ufs_readiness(v.FIXTURE_LIVE_UFS_CLEAN_NOM)
    assert ok_nom["ok"] and ok_nom["verdict"] == "PASS", ok_nom

    bad_io = v.analyze_live_ufs_readiness(v.FIXTURE_LIVE_UFS_FAULT_IO_ERR)
    assert not bad_io["ok"] and any("UFS_IO_ERR_LATCHED" in f for f in bad_io["failures"]), bad_io
    bad_vf = v.analyze_live_ufs_readiness(v.FIXTURE_LIVE_UFS_FAULT_ILLEGAL_VF)
    assert not bad_vf["ok"] and "UFS_ILLEGAL_VF_PAIR" in bad_vf["safety_breaches"], bad_vf

    # Mocked hot.py E2E over --com7 COM7
    with tempfile.TemporaryDirectory(prefix="db_quiesce_mock_hot_") as td:
        tdp = Path(td)
        mock_hot = tdp / "hot.py"
        mock_hot.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "assert sys.argv[1] == '--port' and sys.argv[3] == 'sysctl', sys.argv\n"
            "k = sys.argv[4]\n"
            "vals = {\n"
            "  'hw.nx789j_ufs_power': 'enabled=1 axi_mhz=201 unipro_mhz=201 ice_mhz=201 corner=128 cx=1 mx=1 scale_err=0 io_err_latch=0 cap_ah8=1 ah8_en=0',\n"
            "  'kern.bootargs': 'rd=md0 ufs=2 cpus=8 bootcpu=2 psci_idle=2 core0_idle=2',\n"
            "  'kern.version': 'Darwin Kernel Version 12377.121.6',\n"
            "}\n"
            "print(vals[k])\n",
            encoding="utf-8",
            newline="\n",
        )
        r = subprocess.run(
            [sys.executable, str(VERIFIER), "--com7", "COM7", "--hot-py", str(mock_hot), "--json"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert r.returncode == 0, f"Mocked --com7 failed:\n{r.stdout}\n{r.stderr}"
        obj = json.loads(r.stdout)
        assert obj["schema"] == v.VERIFY_SCHEMA and obj["verdict"] == "PASS" and obj["readonly"] is True, obj

    print("  [3/6] Strictly read-only COM7 guards, mocked hot.py E2E & UFS VF legality PASS")


def gate4_cli_offline_reports_and_xss() -> None:
    with tempfile.TemporaryDirectory(prefix="db_quiesce_cli_") as td:
        tdp = Path(td)

        # 4a. --offline-fixture all --json + HTML/MD/JSON outputs
        j_out = tdp / "all.json"
        m_out = tdp / "all.md"
        h_out = tdp / "all.html"
        r = subprocess.run(
            [
                sys.executable, str(VERIFIER),
                "--offline-fixture", "all", "--json",
                "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                "--fail-on-regression",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert r.returncode == 0, f"--offline-fixture all failed:\n{r.stdout}\n{r.stderr}"
        obj = json.loads(r.stdout)
        assert obj["schema"] == "nx789j.dualboot_quiesce.verify.v1" and obj["verdict"] == "PASS", obj
        assert obj["readonly"] is True and obj["boot_b_intact"] is True and obj["lun5_touched"] is False
        assert len(obj["negative_guards"]) >= 10 and all(v == "CAUGHT" for v in obj["negative_guards"].values()), obj
        for p in (j_out, m_out, h_out):
            raw = p.read_bytes()
            assert b"\r" not in raw, f"CR in output {p}"
        h_txt = h_out.read_text(encoding="utf-8")
        assert "<script" not in h_txt.lower() and "http://" not in h_txt and "https://" not in h_txt

        # 4b. --offline-fixture serial-all --json
        r_ser = subprocess.run(
            [sys.executable, str(VERIFIER), "--offline-fixture", "serial-all", "--json", "--fail-on-regression"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert r_ser.returncode == 0, f"--offline-fixture serial-all failed:\n{r_ser.stdout}\n{r_ser.stderr}"
        ser = json.loads(r_ser.stdout)
        assert ser["schema"] == "nx789j.dualboot_quiesce.serial.v1" and ser["verdict"] == "PASS", ser

        # 4c. --audit-repo-boot-b on real repo
        r_aud = subprocess.run(
            [sys.executable, str(VERIFIER), "--audit-repo-boot-b", "--repo-root", str(REPO), "--json", "--fail-on-regression"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert r_aud.returncode == 0, f"--audit-repo-boot-b failed:\n{r_aud.stdout}\n{r_aud.stderr}"
        aud = json.loads(r_aud.stdout)
        assert aud["ok"] and aud["total_stale_refs"] == 0 and aud["total_verified_refs"] >= 6, aud

        # 4d. --fail-on-regression exit code 2 + XSS escaping + ECID redaction on fault log
        xss_log = tdp / "xss_panic.log"
        xss_log.write_text(
            "nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)\n"
            "== PANIC: <script>alert(1)</script> Attempt to take mutex 0xfffffff00841d170 with preemption disabled (2) @lock_mtx.c:184 ECID: 0000052445730001 ==\n",
            encoding="utf-8",
            newline="\n",
        )
        xss_html = tdp / "xss.html"
        r_fail = subprocess.run(
            [
                sys.executable, str(VERIFIER),
                "--serial-log", str(xss_log),
                "--html-out", str(xss_html),
                "--json", "--fail-on-regression",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert r_fail.returncode == 2, f"Expected exit code 2 on --fail-on-regression, got {r_fail.returncode}"
        fobj = json.loads(r_fail.stdout)
        assert fobj["verdict"] == "FAIL" and fobj["ufshc_quiesce_preempt_mutex_panic"], fobj
        assert "0000052445730001" not in r_fail.stdout, "ECID leaked in JSON stdout!"
        xh = xss_html.read_text(encoding="utf-8")
        assert "<script>" not in xh.lower() and "&lt;script&gt;" in xh, "XSS payload not escaped in HTML!"
        assert "0000052445730001" not in xh, "ECID leaked in HTML!"

    print("  [4/6] CLI offline suites, repo BOOT_B_SHA audit, rc=2 regression, XSS & zero-PII PASS")


def gate5_ufshc_atomic_quiesce_source_guard() -> None:
    assert UFSHC_C.is_file(), f"Missing {UFSHC_C}"
    src = UFSHC_C.read_text(encoding="utf-8")
    assert "ufs_v24_quiesce_is_atomic(" in src, "Missing ufs_v24_quiesce_is_atomic() guard in redwood_ufshc.c"
    assert "ufshc_v24_drain_doorbells_nolock();" in src, "Missing lock-free doorbell drain in redwood_ufshc.c"
    assert "ufshc_v24_restore_ah8_nolock();" in src, "Missing lock-free AH8 restore in redwood_ufshc.c"
    print("  [5/6] redwood_ufshc.c atomic lock-free quiesce source cross-check PASS")


def gate6_fleet_and_runner_integration() -> None:
    # 6a. run_all_host_tests.py MUST NOT put this test into 'other'
    runner = load_module(RUNNER, "run_all_host_tests")
    rel_self = str(Path(__file__).resolve().relative_to(REPO)).replace("\\", "/")
    sub = runner.classify_subsystem(rel_self)
    assert sub != "other", f"Suite {rel_self} fell into 'other' subsystem!"
    suites = runner.discover_suites(REPO)
    other_suites = [s.rel_path for s in suites if s.subsystem == "other"]
    assert not other_suites, f"Unclassified suites in 'other': {other_suites}"

    # 6b. fleet_dashboard.py auto-discovers verify_dualboot_quiesce_live.py for offline CI, serial-log, AND live COM7
    fleet = load_module(FLEET, "fleet_dashboard")
    ci_jobs = fleet.discover_offline_ci_jobs(REPO)
    ci_tags = {j["tag"] for j in ci_jobs}
    assert "scripts/kernel/verify_dualboot_quiesce_live.py:all" in ci_tags, f"Missing :all in {ci_tags}"
    assert "scripts/kernel/verify_dualboot_quiesce_live.py:serial-all" in ci_tags, f"Missing :serial-all in {ci_tags}"

    live_jobs = fleet.discover_live_com7_jobs(REPO, port="COM7", hot_py=REPO / "scripts/host/hot.py")
    live_tags = {j["tag"] for j in live_jobs}
    assert "scripts/kernel/verify_dualboot_quiesce_live.py:com7" in live_tags, f"Missing :com7 in {live_tags}"

    with tempfile.TemporaryDirectory(prefix="db_quiesce_fleet_ser_") as td:
        log_f = Path(td) / "clean_reboot.log"
        log_f.write_text(
            "Darwin Kernel Version 12377.121.6\n"
            "GenericARMPE: haltRestart(type=2, restart) at 42150 ms\n"
            "nx789j: loader_return_for(poweroff=0, psci_po=1) entering quiesce\n"
            "--- orderly restart requested by iOS ---\n"
            "nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)\n",
            encoding="utf-8",
            newline="\n",
        )
        ser_jobs = fleet.discover_serial_log_jobs(REPO, log_f)
        ser_tags = {j["tag"] for j in ser_jobs}
        assert "scripts/kernel/verify_dualboot_quiesce_live.py:serial-log" in ser_tags, f"Missing :serial-log in {ser_tags}"

        # Normalize both verify and serial payloads through fleet_dashboard.normalize_subsystem_verdict()
        v = load_module(VERIFIER, "verify_dualboot_quiesce_live_norm")
        n_all = fleet.normalize_subsystem_verdict(v.run_offline_verify_all(), source="ci:all")
        n_ser = fleet.normalize_subsystem_verdict(v.run_offline_serial_all(), source="ci:serial-all")
        assert n_all is not None and n_all["status"] == "PASS" and n_all["key"] == "dualboot_quiesce", n_all
        assert n_ser is not None and n_ser["status"] == "PASS" and n_ser["key"] == "dualboot_quiesce_serial", n_ser

    print("  [6/6] fleet_dashboard.py discovery & run_all_host_tests.py (other==0) integration PASS")


def main() -> int:
    print(f"=== DualBoot Wave 24 Host Regression Suite (repo={REPO}) ===")
    gate1_boot_b_sha_cleanup_and_hygiene()
    gate2_shutdown_quiesce_com6_analysis()
    gate3_readonly_com7_and_vf_guards()
    gate4_cli_offline_reports_and_xss()
    gate5_ufshc_atomic_quiesce_source_guard()
    gate6_fleet_and_runner_integration()
    print("DUALBOOT_WAVE24_SHUTDOWN_QUIESCE_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
