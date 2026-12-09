#!/usr/bin/env python3
"""Host verification & cross-repo fleet_dashboard integration suite for verify_gpu_live.py (Wave 8-10).

Verifies:
  1. `py_compile` & pure-LF (0 CR) on `scripts/gpu2/verify_gpu_live.py`.
  2. CLI `--help` contract matching `fleet_dashboard.py` auto-discovery (`--offline-fixture`,
     `all`, `series-all`, `--com7`, `--com7-series`, `--hot-py`, `--timeout`, `--interval-ms`, `--json`).
  3. Subprocess `--offline-fixture all` (`nx789j.gpu.verify.v1`, exit 0, 2 positive + 8 negative + guard tests)
     and `--offline-fixture series-all` (`nx789j.gpu.series.v1`, exit 0, 3 positive + 5 negative + guard tests).
  4. Every negative fixture individually returns exit code 1 with `verdict="FAIL"` and accurate failure tags.
  5. `--stdin`, `--bundle-file`, `--series-file` (JSON array, NDJSON, `--- SAMPLE ---`), `--series-stdin`,
     benign `BinaryArchiveMiss` ignore, and pre-G22 `prime.log` backward-compatibility.
  6. Mock `--com7` & `--com7-series` readonly transport + strict write/injection/LUN5/Slot-B refusal guards.
  7. Zero-CDN inline-SVG `--report-html` + XSS escaping + `--report-md` (pure LF).
  8. Live cross-repo E2E integration with `fleet_dashboard.py` (when available read-only in sibling sysopt repo)
     verifying auto-discovery (`gpu` + `gpu_series`) and fleet verdict aggregation (`PASS`).
"""
from __future__ import annotations

import json
import py_compile
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
VERIFIER = SCRIPT_DIR / "verify_gpu_live.py"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import verify_gpu_live as vgl  # noqa: E402


def run_cli(*args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFIER), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_compile_and_lf() -> None:
    raw = VERIFIER.read_bytes()
    assert b"\r" not in raw, "CR found in verify_gpu_live.py"
    py_compile.compile(str(VERIFIER), doraise=True)
    print("  [PASS] 1. py_compile + pure-LF (0 CR)")


def test_help_and_fleet_cli_contract() -> None:
    p = run_cli("--help")
    assert p.returncode == 0, p.stderr
    h = p.stdout
    for tok in (
        "--offline-fixture",
        "all",
        "series-all",
        "serial-all",
        "diff-all",
        "bundle-all",
        "trend-all",
        "--compare",
        "--trend",
        "--trend-dir",
        "--max-c2c-reg-pct",
        "--max-c2c-reg-us",
        "--export-bundle",
        "--verify-bundle",
        "--require-pass",
        "--wave-name",
        "--serial-log",
        "--serial-stdin",
        "--com7",
        "--com7-series",
        "--com7-retries",
        "--interval-ms",
        "--hot-py",
        "--timeout",
        "--json",
        "--report-html",
        "--report-md",
    ):
        assert tok in h, f"Missing CLI token in --help: {tok}"
    for forbidden in ("--write", "--flash", "--reboot", "--reset", "--selftest", "--port"):
        assert forbidden not in h, f"Unexpected flag in --help: {forbidden}"
    print("  [PASS] 2. CLI --help contract matches fleet_dashboard auto-discovery")


def test_offline_all_and_series_all() -> None:
    with tempfile.TemporaryDirectory(prefix="gpu_verify_ci_") as td:
        tdir = Path(td)
        json_all = tdir / "gpu_all.json"
        html_all = tdir / "gpu_all.html"
        md_all = tdir / "gpu_all.md"
        p1 = run_cli(
            "--offline-fixture", "all", "--json",
            "--json-out", str(json_all),
            "--report-html", str(html_all),
            "--report-md", str(md_all),
        )
        assert p1.returncode == 0, f"all failed: {p1.stdout}\n{p1.stderr}"
        d1 = json.loads(p1.stdout)
        assert d1["schema"] == "nx789j.gpu.verify.v1"
        assert d1["verdict"] == "PASS"
        assert d1["readonly"] is True
        assert d1["zero_pii_ok"] is True
        assert d1["lun5_touched"] is False
        assert d1["boot_b_intact"] is True
        assert d1["checks_failed"] == 0
        assert d1["fixtures_passed"] == d1["fixtures_total"] == 22
        assert "v58-wave16b-soak-8h2" in d1["scenarios"]
        assert "w17-kernel-nc-ring" in d1["scenarios"]
        assert "w18-dark-spike-guard" in d1["scenarios"]
        assert "w19-hysteresis-coalesce-gate" in d1["scenarios"]
        assert "w20-slumber-zero-ddr-bw" in d1["scenarios"]
        assert "w21-inline-preempt-smooth-ramp" in d1["scenarios"]
        assert d1["readonly_guard_checks"] >= 16
        assert all(v == "CAUGHT" for v in d1["negative_guards"].values())
        assert len(d1["negative_guards"]) == 14
        assert d1["negative_guards"].get("fault-slumber-imbalance") == "CAUGHT"
        assert d1["negative_guards"].get("fault-scratch-nc-fallback") == "CAUGHT"
        assert d1["negative_guards"].get("fault-preempt-fault-nonzero") == "CAUGHT"
        assert d1["negative_guards"].get("fault-wake-rate-regression") == "CAUGHT"
        assert d1["negative_guards"].get("fault-ring-nc-disabled") == "CAUGHT"
        assert d1["negative_guards"].get("fault-slumber-ddr-bw-leak") == "CAUGHT"

        # Check HTML/MD report properties
        h1 = html_all.read_bytes()
        m1 = md_all.read_bytes()
        assert b"\r" not in h1 and b"\r" not in m1
        h1_s = h1.decode("utf-8")
        assert "<svg " in h1_s and "GMEM Render Ratio" in h1_s
        for bad in ("http://", "https://", "<script", "cdn.", "@import"):
            assert bad not in h1_s.lower(), f"Forbidden CDN/script token in HTML: {bad}"

        json_ser = tdir / "gpu_series.json"
        html_ser = tdir / "gpu_series.html"
        md_ser = tdir / "gpu_series.md"
        p2 = run_cli(
            "--offline-fixture", "series-all", "--json",
            "--json-out", str(json_ser),
            "--report-html", str(html_ser),
            "--report-md", str(md_ser),
        )
        assert p2.returncode == 0, f"series-all failed: {p2.stdout}\n{p2.stderr}"
        d2 = json.loads(p2.stdout)
        assert d2["schema"] == "nx789j.gpu.series.v1"
        assert d2["verdict"] == "PASS"
        assert d2["readonly"] is True
        assert d2["zero_pii_ok"] is True
        assert d2["lun5_touched"] is False
        assert d2["checks_failed"] == 0
        assert d2["fixtures_passed"] == d2["fixtures_total"] == 8
        assert all(v == "CAUGHT" for v in d2["negative_guards"].values())
        assert len(d2["negative_guards"]) == 5

        h2_s = html_ser.read_text(encoding="utf-8")
        assert "<polyline " in h2_s and "GMEM Ratio Series" in h2_s
        for bad in ("http://", "https://", "<script", "cdn.", "@import"):
            assert bad not in h2_s.lower()
    print("  [PASS] 3. --offline-fixture all (10/10) + series-all (8/8) + zero-CDN inline-SVG reports")


def test_individual_negative_fixtures() -> None:
    expected_fail_keys = {
        "gmem-regression": "turnip_gmem_ratio_healthy",
        "imageio-fallback": "zero_imageio_simd_fallback",
        "espresso-fail": "zero_espresso_url_failures",
        "gpu-fault": "zero_gpu_gmu_smmu_faults",
        "runtime-mismatch": "nmb_runtime_id_exact_match",
        "prime-inventory-fail": "gpu_prime_zero_inventory_failures",
        "fault-crash": "zero_gpu_daemon_crashes",
        "fault-pii": "zero_pii_telemetry",
        "fault-slumber-imbalance": "kernel_gpu_slumber_balance",
        "fault-scratch-nc-fallback": "kernel_gpu_nc_fastpath",
        "fault-preempt-fault-nonzero": "kernel_gpu_preempt_zero_faults",
        "fault-wake-rate-regression": "kernel_gpu_wake_efficiency",
        "fault-ring-nc-disabled": "kernel_gpu_nc_fastpath",
        "fault-slumber-ddr-bw-leak": "kernel_gpu_slumber_zero_ddr_bw",
    }
    for name, check_key in expected_fail_keys.items():
        p = run_cli("--offline-fixture", name)
        assert p.returncode == 1, f"Expected FAIL exit 1 for {name}, got {p.returncode}"
        d = json.loads(p.stdout)
        assert d["verdict"] == "FAIL"
        assert any(f.startswith(check_key + ":") for f in d["failures"]), (
            f"Expected {check_key} failure for {name}, got {d['failures']}"
        )
        if name == "fault-pii":
            assert d["zero_pii_ok"] is False
    print(f"  [PASS] 4. All {len(expected_fail_keys)} negative fixtures exit 1 with exact failure keys")


def test_stdin_bundle_series_and_compat() -> None:
    snap = vgl._make_snapshot_bundle(
        extra_log="gpu2-metal[backboardd 142]: problem: BinaryArchiveMiss for shader X\n"
    )
    bundle = (
        "=== STATS ===\n" + snap["stats"]
        + "=== PRIME ===\n" + snap["prime"]
        + "=== LOG ===\n" + snap["log"]
        + "=== PS ===\n" + snap["ps"]
        + "=== CRASHES ===\n" + snap["crashes"]
    )
    p = run_cli("--stdin", "--expect-profile", "healthy-g22", stdin_text=bundle)
    assert p.returncode == 0, f"Benign BinaryArchiveMiss caused FAIL: {p.stdout}"
    d = json.loads(p.stdout)
    assert d["verdict"] == "PASS"

    # Pre-G22 prime.log format (no opt-skip= token) MUST still parse cleanly
    legacy_prime = (
        "list embedded lines=116 kept=116 stat-failed=0 errno=0 invalid=0 inventory=1\n"
        f"pass boot=22A8F4D0-8B51-4C92-9E14-9F10B4A10001 scope=2 build={vgl.DEFAULT_EXPECTED_RUNTIME_ID} "
        "inputs=3 libraries=116 eligible=116 finished=116 failed=0 refused=10 bad=0 missing=0 "
        "excluded=0 binary=1320 complete=1 ms=3900\n"
    )
    r_leg = vgl.verify_gpu_live(
        stats_text=snap["stats"], prime_text=legacy_prime, log_text=snap["log"], ps_text=snap["ps"]
    )
    assert r_leg["verdict"] == "PASS", r_leg["failures"]

    # Series formats: JSON array, NDJSON, and delimited text
    s0 = vgl._make_snapshot_bundle(gmem_passes=600, busy_us=10_000_000, round_idx=0)
    s1 = vgl._make_snapshot_bundle(gmem_passes=950, busy_us=14_500_000, round_idx=1)
    with tempfile.TemporaryDirectory(prefix="gpu_ser_fmt_") as td:
        tdir = Path(td)
        f_arr = tdir / "arr.json"
        f_arr.write_text(json.dumps([s0, s1]), encoding="utf-8", newline="\n")
        pa = run_cli("--series-file", str(f_arr), "--series-mode", "soak")
        assert pa.returncode == 0, pa.stdout
        assert json.loads(pa.stdout)["gmem_passes_delta"] == 350

        ndjson = json.dumps(s0) + "\n" + json.dumps(s1) + "\n"
        pn = run_cli("--series-stdin", "--series-mode", "soak", stdin_text=ndjson)
        assert pn.returncode == 0, pn.stdout
        assert json.loads(pn.stdout)["busy_us_delta"] == 4_500_000

        delim = (
            "--- SAMPLE 1 ---\n=== STATS ===\n" + s0["stats"]
            + "=== PRIME ===\n" + s0["prime"] + "=== LOG ===\n" + s0["log"] + "=== PS ===\n" + s0["ps"]
            + "--- SAMPLE 2 ---\n=== STATS ===\n" + s1["stats"]
            + "=== PRIME ===\n" + s1["prime"] + "=== LOG ===\n" + s1["log"] + "=== PS ===\n" + s1["ps"]
        )
        pd = run_cli("--series-stdin", "--series-mode", "soak", stdin_text=delim)
        assert pd.returncode == 0, pd.stdout
        assert json.loads(pd.stdout)["verdict"] == "PASS"
    print("  [PASS] 5. --stdin / BinaryArchiveMiss ignore / legacy prime.log / 3 series formats")


def test_mock_com7_and_readonly_guards() -> None:
    seen_cmds: list[str] = []
    call_idx = [0]

    def mock_transport(cmd: str) -> str:
        seen_cmds.append(cmd)
        step = call_idx[0] // 5
        call_idx[0] += 1
        snap = vgl._make_snapshot_bundle(
            gmem_passes=700 + 180 * step,
            busy_us=20_000_000 + 2_200_000 * step,
            round_idx=step,
        )
        if cmd == vgl.READONLY_SYSCTL_CMD:
            return snap["stats"] + "[exit=0]\n"
        if cmd == vgl.READONLY_PRIME_CMD:
            return snap["prime"] + "[exit=0]\n"
        if cmd == vgl.READONLY_LOG_CMD:
            return snap["log"] + "[exit=0]\n"
        if cmd == vgl.READONLY_PS_CMD:
            return snap["ps"] + "[exit=0]\n"
        if cmd == vgl.READONLY_CRASH_CMD:
            return "[exit=0]\n"
        raise AssertionError(f"Unexpected non-whitelisted command: {cmd}")

    r1 = vgl.run_com7_live(
        "COM7", None, "healthy-g22", vgl.DEFAULT_EXPECTED_RUNTIME_ID, 65.0, 10, transport_fn=mock_transport
    )
    assert r1["verdict"] == "PASS" and r1["mode"] == "com7-live:COM7"
    assert len(seen_cmds) == 5

    r2 = vgl.run_com7_series(
        "COM7", None, 3, 0, "soak", vgl.DEFAULT_EXPECTED_RUNTIME_ID, 65.0, 10, transport_fn=mock_transport
    )
    assert r2["verdict"] == "PASS" and r2["sample_count"] == 3 and r2["gmem_passes_delta"] == 360

    # Strict refusal of non-whitelisted or mutating commands & shell-injection ports
    for bad in (
        "sysctl -w hw.nx789j_gpu_boost=1",
        "cat /etc/passwd",  # not in fixed whitelist!
        "dd if=/dev/zero of=/dev/block/sdf",
        "fastboot flash vendor_boot_b x.img",
        "rwtouch 0x1ee 0x1",
    ):
        try:
            vgl.assert_readonly_command(bad, require_whitelist=True)
            raise AssertionError(f"Should have refused: {bad}")
        except RuntimeError:
            pass
    try:
        vgl.run_com7_live("COM7; reboot", None, "any", vgl.DEFAULT_EXPECTED_RUNTIME_ID, 65.0, 5, transport_fn=mock_transport)
        raise AssertionError("Should have rejected shell-injected port")
    except ValueError:
        pass
    print("  [PASS] 6. Mock --com7 & --com7-series transport + strict readonly/whitelist/port guards")


def test_html_xss_escaping() -> None:
    xss = "<script>alert('xss')</script><img src=x onerror=alert(1)>"
    snap = vgl._make_snapshot_bundle(extra_log=f"RedwoodGPU: GPU fault {xss}\n")
    res = vgl.verify_gpu_live(
        stats_text=snap["stats"], prime_text=snap["prime"], log_text=snap["log"], ps_text=snap["ps"]
    )
    assert res["verdict"] == "FAIL"
    # Inject XSS into a check detail explicitly to verify html.escape in render_report_html
    res["checks"].append({"name": f"xss_{xss}", "pass": False, "detail": xss})
    doc = vgl.render_report_html(res)
    assert "<script>" not in doc
    assert "onerror=alert(1)>" not in doc
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in doc
    print("  [PASS] 7. HTML report XSS escaping verified")


def test_fleet_dashboard_cross_repo_integration() -> None:
    """Read-only E2E check against fleet_dashboard.py (sibling sysopt repo if present)."""
    candidates = (
        Path(r"H:\nx789j-hakios-sysopt\scripts\cam_eval\fleet_dashboard.py"),
        SCRIPT_DIR.parents[1] / "scripts" / "cam_eval" / "fleet_dashboard.py",
    )
    dash = next((p for p in candidates if p.is_file()), None)
    if dash is None:
        print("  [SKIP] 8. fleet_dashboard.py not present on this host (skipped gracefully)")
        return

    with tempfile.TemporaryDirectory(prefix="gpu_fleet_e2e_") as td:
        tdir = Path(td)
        # 8a. Feed verify_gpu_live JSON outputs into fleet_dashboard.py --inputs
        j_all = tdir / "gpu_all.json"
        j_ser = tdir / "gpu_series.json"
        assert run_cli("--offline-fixture", "all", "--json-out", str(j_all)).returncode == 0
        assert run_cli("--offline-fixture", "series-all", "--json-out", str(j_ser)).returncode == 0

        fleet_json = tdir / "fleet.json"
        fleet_html = tdir / "fleet.html"
        pf = subprocess.run(
            [
                sys.executable, str(dash),
                "--input", str(j_all),
                "--input", str(j_ser),
                "--json-out", str(fleet_json),
                "--html-out", str(fleet_html),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert pf.returncode == 0, f"fleet_dashboard failed: {pf.stdout}\n{pf.stderr}"
        fd = json.loads(fleet_json.read_text(encoding="utf-8"))
        assert fd["verdict"] == "PASS", fd
        assert fd["readonly"] is True
        assert fd["safety_invariants_ok"] is True
        domains = {s["key"]: s["status"] for s in fd["subsystems"]}
        assert domains.get("gpu") == "PASS", domains
        assert domains.get("gpu_series") == "PASS", domains
        assert all(not s["safety_breaches"] for s in fd["subsystems"])
        gpu_sub = next(s for s in fd["subsystems"] if s["key"] == "gpu")
        assert "rid=f8fcb6abbe64.." in gpu_sub["highlight"], gpu_sub
        assert "inv_fail=0" in gpu_sub["highlight"] and "gpu_faults=0" in gpu_sub["highlight"], gpu_sub

        # 8a-neg. Verify fleet_dashboard hard-escalates GPU_HARDWARE_FAULT & GPU_PRIME_INVENTORY_ERROR
        j_fault = tdir / "gpu_fault.json"
        j_inv = tdir / "gpu_inv.json"
        assert run_cli("--offline-fixture", "gpu-fault", "--json-out", str(j_fault)).returncode == 1
        assert run_cli("--offline-fixture", "prime-inventory-fail", "--json-out", str(j_inv)).returncode == 1
        fault_out = tdir / "fleet_fault.json"
        inv_out = tdir / "fleet_inv.json"
        subprocess.run([sys.executable, str(dash), "--input", str(j_fault), "--json-out", str(fault_out)], capture_output=True, text=True, timeout=30)
        subprocess.run([sys.executable, str(dash), "--input", str(j_inv), "--json-out", str(inv_out)], capture_output=True, text=True, timeout=30)
        ff = json.loads(fault_out.read_text(encoding="utf-8"))
        fi = json.loads(inv_out.read_text(encoding="utf-8"))
        assert ff["verdict"] == "FAIL" and ff["safety_invariants_ok"] is False
        assert "GPU_HARDWARE_FAULT" in ff["subsystems"][0]["safety_breaches"], ff
        assert fi["verdict"] == "FAIL"
        assert any("GPU_PRIME_INVENTORY_ERROR" in x for x in fi["subsystems"][0]["failures"]), fi

        # 8b. Real end-to-end `--run-all-offline-ci --repo-root <fake_repo>` auto-discovery + execution!
        fake_repo = tdir / "fake_repo"
        (fake_repo / "scripts" / "gpu2").mkdir(parents=True)
        (fake_repo / "scripts" / "gpu2" / "verify_gpu_live.py").write_bytes(VERIFIER.read_bytes())
        auto_json = tdir / "fleet_auto.json"
        auto_html = tdir / "fleet_auto.html"
        pa = subprocess.run(
            [
                sys.executable, str(dash),
                "--run-all-offline-ci",
                "--repo-root", str(fake_repo),
                "--json-out", str(auto_json),
                "--html-out", str(auto_html),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert pa.returncode == 0, f"fleet_dashboard --run-all-offline-ci failed: {pa.stdout}\n{pa.stderr}"
        ad = json.loads(auto_json.read_text(encoding="utf-8"))
        assert ad["verdict"] == "PASS", ad
        assert ad["safety_invariants_ok"] is True
        auto_domains = {s["key"]: s["status"] for s in ad["subsystems"]}
        assert auto_domains.get("gpu") == "PASS" and auto_domains.get("gpu_series") == "PASS", auto_domains
        assert auto_domains.get("gpu_serial") == "PASS", auto_domains

        # 8b-ser. Real end-to-end `fleet_dashboard.py --serial-log FILE --repo-root <fake_repo>`!
        ser_log = tdir / "com6_gpu_boot.log"
        ser_log.write_text(vgl._make_serial_boot_log(), encoding="utf-8", newline="\n")
        ser_fleet_json = tdir / "fleet_serial.json"
        ps = subprocess.run(
            [
                sys.executable, str(dash),
                "--serial-log", str(ser_log),
                "--repo-root", str(fake_repo),
                "--json-out", str(ser_fleet_json),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert ps.returncode == 0, f"fleet_dashboard --serial-log failed: {ps.stdout}\n{ps.stderr}"
        sd = json.loads(ser_fleet_json.read_text(encoding="utf-8"))
        assert sd["verdict"] == "PASS" and sd["safety_invariants_ok"] is True, sd
        ser_domains = {s["key"]: s["status"] for s in sd["subsystems"]}
        assert ser_domains.get("gpu_serial") == "PASS", ser_domains

        # 8c. Also verify live-COM7 discovery builds readonly jobs for BOTH single & series!
        probe_code = (
            "import importlib.util, pathlib, json; "
            f"spec = importlib.util.spec_from_file_location('fd', r'{dash}'); "
            "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); "
            f"root = pathlib.Path(r'{fake_repo}'); "
            "jobs = m.discover_live_com7_jobs(root, 'COM7', None, 3, 500, 15); "
            "print(json.dumps([(j['tag'], j['args'], j['is_series']) for j in jobs]))"
        )
        pd = subprocess.run([sys.executable, "-c", probe_code], capture_output=True, text=True, timeout=30)
        assert pd.returncode == 0, pd.stderr
        jobs = json.loads(pd.stdout)
        tags = {j[0] for j in jobs}
        assert "scripts/gpu2/verify_gpu_live.py:com7" in tags, tags
        assert "scripts/gpu2/verify_gpu_live.py:com7-series" in tags, tags
    print("  [PASS] 8. Cross-repo fleet_dashboard.py ingestion + auto-discovery (gpu & gpu_series PASS)")


def test_serial_log_audit_and_offline_suite() -> None:
    with tempfile.TemporaryDirectory(prefix="gpu_serial_ci_") as td:
        tdir = Path(td)
        html_s = tdir / "gpu_serial.html"
        md_s = tdir / "gpu_serial.md"
        p = run_cli(
            "--offline-fixture", "serial-all", "--json",
            "--report-html", str(html_s),
            "--report-md", str(md_s),
        )
        assert p.returncode == 0, f"serial-all failed: {p.stdout}\n{p.stderr}"
        d = json.loads(p.stdout)
        assert d["schema"] == "nx789j.gpu.serial.v1"
        assert d["verdict"] == "PASS"
        assert d["readonly"] is True and d["zero_pii_ok"] is True and d["lun5_touched"] is False
        assert d["checks_failed"] == 0
        assert d["fixtures_passed"] == d["fixtures_total"] == 20
        assert "boot-v58-wave8-live-prc-active" in d["scenarios"]
        assert "boot-v58-wave9-gpu25-live" in d["scenarios"]
        assert "boot-v58-wave11-gpu26-live" in d["scenarios"]
        assert "boot-v58-wave16b-8h2-gpu26" in d["scenarios"]
        assert "boot-v58-wave17-live-com6" in d["scenarios"]
        assert "boot-v58-wave20-compact-com6" in d["scenarios"]
        assert "boot-v58-wave21-compact-com6" in d["scenarios"]
        assert len(d["negative_guards"]) == 10 and all(v == "CAUGHT" for v in d["negative_guards"].values())
        assert d["negative_guards"].get("fault-serial-ring-nc-fallback") == "CAUGHT"
        assert d["negative_guards"].get("fault-serial-preempt-window-faulted") == "CAUGHT"
        assert d["negative_guards"].get("fault-serial-ifpc-wake-timeout") == "CAUGHT"

        hs = html_s.read_text(encoding="utf-8")
        assert "Adreno 830 COM6 Bring-up Phases" in hs and "<svg " in hs
        for bad in ("http://", "https://", "<script", "cdn.", "@import"):
            assert bad not in hs.lower()

        # Test --serial-log file + --serial-stdin + kernel-only --no-require-metal-banner + fault exit 1
        boot_f = tdir / "boot.log"
        boot_f.write_text(vgl._make_serial_boot_log(), encoding="utf-8", newline="\n")
        pf = run_cli("--serial-log", str(boot_f), "--json")
        assert pf.returncode == 0, pf.stdout
        df = json.loads(pf.stdout)
        assert df["schema"] == "nx789j.gpu.serial.v1" and df["gmu_up"] is True and df["smmu_ready"] is True
        assert df["preemption_on"] is True and df["zero_pool_active"] is True

        kern_only = vgl._make_serial_boot_log(include_metal=False)
        pk = run_cli("--serial-stdin", "--no-require-metal-banner", stdin_text=kern_only)
        assert pk.returncode == 0, pk.stdout

        bad_log = vgl._make_serial_boot_log(
            extra_lines="[20.1] dgpu: 5: THE SMMU REFUSED the 3D core: fsr 00000402 far 0000000100000000 fsynr0 00000012\n"
        )
        pb = run_cli("--serial-stdin", stdin_text=bad_log)
        assert pb.returncode == 1, pb.stdout
        db = json.loads(pb.stdout)
        assert db["verdict"] == "FAIL" and db["gpu_fault_detected"] is True and db["gpu_faults"] >= 1

        # Real-hardware v58-wave6 calibration regression guards:
        # 1) UINT64_MAX sentinel & benign `dgpu: 6: auth and reset: 0 (0)` + non-fatal app warning MUST PASS
        hw_cal_log = vgl._make_serial_boot_log(
            extra_lines=(
                "UMD_INIT: diskLoadUserSessions, APNSID:, set to 18446744073709551615\n"
                "dgpu: 6: auth and reset: 0 (0)\n"
                "dgpu: splash_zc probe PASS (pa=0xff2ff000 done=1 fault=0 word=5a0c0de9)\n"
                "gpu2-metal[Measure 408]: problem: native-metal: command buffer refused: Refused(EncoderOpen)\n"
            )
        )
        pc = run_cli("--serial-stdin", stdin_text=hw_cal_log)
        assert pc.returncode == 0, pc.stdout
        dc = json.loads(pc.stdout)
        assert dc["verdict"] == "PASS" and dc["zero_pii_ok"] is True and dc["gpu_faults"] == 0
        assert any("app_metal_problem_warnings=1" in w for w in dc["warnings"]), dc["warnings"]

        # 2) Fatal plugin init error (`no-turnip`) and real non-zero reset MUST STILL FAIL
        fatal_log = vgl._make_serial_boot_log(
            extra_lines="gpu2-metal[backboardd 25]: no-turnip: libvulkan_freedreno.dylib missing\n"
        )
        pfatal = run_cli("--serial-stdin", stdin_text=fatal_log)
        assert pfatal.returncode == 1, pfatal.stdout

        # 3) Real-HW v58-wave8 calibration: PRc failed=3 missing=0 (foreign Apple .metallib skipped during
        #    active gpu-prime pass) PASSes with warning, while missing=1 OR failed=12 MUST FAIL!
        w8_prime_log = vgl._make_serial_boot_log(
            extra_lines=(
                "redwood-metal T4 PR compiling=2 libs=19/120 made=126 rate=1 resumed=357 yield=2\n"
                "redwood-metal T4 PRc state=0 failed=3 refused=22 bad=1 missing=0\n"
            )
        )
        pw8 = run_cli("--serial-stdin", stdin_text=w8_prime_log)
        assert pw8.returncode == 0, pw8.stdout
        dw8 = json.loads(pw8.stdout)
        assert dw8["verdict"] == "PASS" and dw8["prime_inventory_failed"] == 0
        assert any("prime_libraries_compile_failed=3" in w for w in dw8["warnings"]), dw8["warnings"]

        bad_miss_log = vgl._make_serial_boot_log(
            extra_lines="redwood-metal T4 PRc state=0 failed=0 refused=0 bad=0 missing=1\n"
        )
        assert run_cli("--serial-stdin", stdin_text=bad_miss_log).returncode == 1
        bad_spike_log = vgl._make_serial_boot_log(
            extra_lines="redwood-metal T4 PRc state=0 failed=12 refused=0 bad=0 missing=0\n"
        )
        assert run_cli("--serial-stdin", stdin_text=bad_spike_log).returncode == 1

        # 4) Real-HW v58-wave11 calibration: non-GPU COM6 PII line (e.g. BLE adv 15-digit nm) STILL fails closed
        #    (`serial_zero_pii` FAIL, zero_pii_ok=False) while accurately scoping gpu_lines=0 vs other_com6_lines=1!
        non_gpu_pii_log = vgl._make_serial_boot_log(
            extra_lines='bt: s3 rx LE adv 02:00:00:00:00:01 (ev=4,at=0,rssi=-99,nm="123456789012345")\n'
        )
        ppii = run_cli("--serial-stdin", stdin_text=non_gpu_pii_log)
        assert ppii.returncode == 1, ppii.stdout
        dpii = json.loads(ppii.stdout)
        assert dpii["verdict"] == "FAIL" and dpii["zero_pii_ok"] is False
        assert dpii["pii_gpu_lines"] == 0 and dpii["pii_other_com6_lines"] == 1
        assert any("gpu_lines=0 other_com6_lines=1" in f for f in dpii["failures"]), dpii["failures"]

        # 5) Real-HW v58-wave12 calibration: COM6 UART-interleaved banner tail (missing closing ')') MUST still parse!
        uart_clip_log = vgl._make_serial_boot_log(include_metal=False) + (
            "redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR88+PR89 "
            "G11-v24+G25-v58+G26-v58 + m2v 87a869f7+0001..0014+0096 "
            "(cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v TU_DEBUG=nocb SFLUSH=0 CLKU="
            "MiniIOSurface: opened by backboardd[25], type 0\n"
            "redwood-metal T4 PR compiling=0 libs=120/120 made=0 rate=0 resumed=6134 yield=0\n"
            "redwood-metal T4 PRc state=1 failed=0 refused=0 bad=0 missing=0\n"
        )
        puart = run_cli("--serial-stdin", stdin_text=uart_clip_log)
        assert puart.returncode == 0, puart.stdout
        duart = json.loads(puart.stdout)
        assert duart["verdict"] == "PASS" and duart["metal_banner_seen"] is True
    print("  [PASS] 9. COM6 --serial-log / --serial-stdin / serial-all (13/13, v58-w8/w9/w11 gpu26 live, 7/7 faults CAUGHT, zero-PII scope triage, w12 UART-clip banner) + 5-phase SVG")


def test_compare_diff_and_com7_live_fallback() -> None:
    with tempfile.TemporaryDirectory(prefix="gpu_diff_ci_") as td:
        tdir = Path(td)
        html_d = tdir / "gpu_diff.html"
        md_d = tdir / "gpu_diff.md"
        p = run_cli(
            "--offline-fixture", "diff-all", "--json",
            "--report-html", str(html_d),
            "--report-md", str(md_d),
        )
        assert p.returncode == 0, f"diff-all failed: {p.stdout}\n{p.stderr}"
        d = json.loads(p.stdout)
        assert d["schema"] == "nx789j.gpu.diff.v1"
        assert d["verdict"] == "PASS" and d["overall_pass"] is True
        assert d["fixtures_passed"] == d["fixtures_total"] == 12
        assert "real-hw-v58-w6-to-w8-live" in d["scenarios"]
        assert "real-hw-v58-w8-to-w9-gpu25-live" in d["scenarios"]
        assert "real-hw-v58-w9-to-w11-gpu26-live" in d["scenarios"]
        assert "real-hw-v58-w11-to-w16b-8h2-soak" in d["scenarios"]
        assert len(d["negative_guards"]) == 6 and all(v == "CAUGHT" for v in d["negative_guards"].values())
        assert d["negative_guards"].get("reg-c2c-latency-spike") == "CAUGHT"
        assert d["base_c2c_mean_us"] == 3135 and d["cand_c2c_mean_us"] == 2600

        hd = html_d.read_text(encoding="utf-8")
        assert "Cross-Wave GPU GMEM Ratio" in hd and "Commit-to-Complete Latency" in hd and "<svg " in hd
        for bad in ("http://", "https://", "<script", "cdn.", "@import"):
            assert bad not in hd.lower()

        # File-based --compare: PASS (rc=0) vs GMEM REGRESSED (rc=2) vs C2C Latency REGRESSED (rc=2) + hysteresis floor
        v58_c2c_lines = (
            "redwood-metal T4 G commit-to-complete n=8788 total=27554ms max=16ms mean=3135us\n"
            "redwood-metal T4 H frame-gpu <1=762 <2=1088 <4=5780 <8=1111 <16=29 <32=1 <64=0 <128=0 <256=0 more=0\n"
            "redwood-metal T4 TH cpu 30488ms in 30007ms | ca.display.prim:21988 native-metal-en:5104 m2v-complete:1920\n"
            "RedwoodGPU: 598 submissions in 5008 ms: 4005 command buffers and 52070 buffers named, "
            "308 KB out of the cache in 41 us a submission; the GPU worked 3248 us on each of 598\n"
        )
        base_snap = vgl._make_snapshot_bundle(
            gmem_passes=850, sys_auto_passes=60, sys_other_passes=15, extra_log=v58_c2c_lines
        )
        base_r = vgl.verify_gpu_live(
            stats_text=base_snap["stats"], prime_text=base_snap["prime"],
            log_text=base_snap["log"], ps_text=base_snap["ps"],
        )
        assert base_r["commit_to_complete_mean_us"] == 3135
        assert base_r["commit_to_complete_max_ms"] == 16
        assert base_r["commit_to_complete_count"] == 8788
        assert base_r["frame_gpu_under_8ms_pct"] == 99.66
        assert base_r["gpu_work_mean_us"] == 3248
        assert base_r["parsed"]["telemetry"]["thread_cpu"]["native-metal-en"] == 5104

        good_r = dict(base_r, gmem_pct=95.0, commit_to_complete_mean_us=3400)  # +265us / +8.5% within hysteresis
        bad_r = dict(base_r, gmem_pct=70.0)
        bad_c2c_r = dict(base_r, commit_to_complete_mean_us=4600)  # +1465us / +46.7% -> REGRESSED rc=2
        f_base = tdir / "base.json"
        f_good = tdir / "good.json"
        f_bad = tdir / "bad.json"
        f_bad_c2c = tdir / "bad_c2c.json"
        f_base.write_text(json.dumps(base_r), encoding="utf-8", newline="\n")
        f_good.write_text(json.dumps(good_r), encoding="utf-8", newline="\n")
        f_bad.write_text(json.dumps(bad_r), encoding="utf-8", newline="\n")
        f_bad_c2c.write_text(json.dumps(bad_c2c_r), encoding="utf-8", newline="\n")

        p_ok = run_cli("--compare", str(f_base), str(f_good))
        assert p_ok.returncode == 0, p_ok.stdout
        d_ok = json.loads(p_ok.stdout)
        assert d_ok["verdict"] == "PASS" and d_ok["overall_pass"] is True

        p_reg = run_cli("--compare", str(f_base), str(f_bad))
        assert p_reg.returncode == 2, f"Expected exit code 2 on regression, got {p_reg.returncode}: {p_reg.stdout}"
        d_reg = json.loads(p_reg.stdout)
        assert d_reg["verdict"] == "REGRESSED" and d_reg["overall_pass"] is False
        assert any("GMEM_RATIO_REGRESSION" in r for r in d_reg["blocking_reasons"]), d_reg["blocking_reasons"]

        p_c2c = run_cli("--compare", str(f_base), str(f_bad_c2c), "--max-c2c-reg-pct", "25", "--max-c2c-reg-us", "500")
        assert p_c2c.returncode == 2, f"Expected exit code 2 on c2c latency regression, got {p_c2c.returncode}: {p_c2c.stdout}"
        d_c2c = json.loads(p_c2c.stdout)
        assert d_c2c["verdict"] == "REGRESSED" and d_c2c["overall_pass"] is False
        assert any("COMMIT_TO_COMPLETE_LATENCY_REGRESSION" in r for r in d_c2c["blocking_reasons"]), d_c2c["blocking_reasons"]

        # Test --com7-retries recovery via temporary mock hot.py (first call returns RUN error, second succeeds)
        state_file = tdir / "retry_cnt.txt"
        mock_hot = tdir / "mock_hot.py"
        mock_hot.write_text(
            "import pathlib, sys\n"
            f"sf = pathlib.Path({str(state_file)!r})\n"
            "n = int(sf.read_text()) if sf.exists() else 0\n"
            "sf.write_text(str(n + 1))\n"
            "if n < 2:\n"
            "    print('RUN error: busy')\n"
            "else:\n"
            "    print('hw.nx789j_gpu_stats: cur_mhz=900 busy_us=12345 gpu_faults=0\\n[exit=0]')\n",
            encoding="utf-8",
            newline="\n",
        )
        out_retry = vgl._run_readonly_com7_cmd(mock_hot, "COM7", vgl.READONLY_SYSCTL_CMD, 10, retries=2)
        assert "cur_mhz=900" in out_retry and int(state_file.read_text()) == 3, out_retry

        # Real-HW COM7 console-only live mode (installed-bundle markers + prime.log + hot.py OP_PS + NUL-padded sysctl)
        def hw_com7_mock(cmd: str) -> str:
            if cmd == vgl.READONLY_SYSCTL_CMD:
                return (
                    "hw.nx789j_gpu_stats: cur_mhz=342 busy_us=31886631 gpu_faults=0\x00\n"
                    "hw.nx789j_fan_stats: soc_dc=505 batt_dc=410 rpm=0\x00\n"
                    "kern.bootsessionuuid: DD7D5A87-3727-4359-89AB-F55158D4D9EA\n[exit=0]\n"
                )
            if cmd == vgl.READONLY_PRIME_CMD:
                return base_snap["prime"] + "[exit=0]\n"
            if cmd == vgl.READONLY_LOG_CMD:
                return (
                    "[installed-bundle] G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86\n"
                    "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g23-v58\n"
                    f"[installed-bundle] {vgl.DEFAULT_EXPECTED_RUNTIME_ID}\n[exit=0]\n"
                )
            if cmd == vgl.READONLY_PS_CMD:
                return "25 /usr/libexec/backboardd\n11 /System/Library/CoreServices/SpringBoard.app/SpringBoard\n"
            if cmd == vgl.READONLY_CRASH_CMD:
                return "[exit=0]\n"
            raise AssertionError(f"Unexpected cmd: {cmd}")

        r_hw = vgl.run_com7_live(
            "COM7", None, "healthy-g22", vgl.DEFAULT_EXPECTED_RUNTIME_ID, 65.0, 10, transport_fn=hw_com7_mock
        )
        assert r_hw["verdict"] == "PASS", f"Live COM7 console-only mock failed: {r_hw['failures']}"
        assert r_hw["nmb_runtime_id"] == vgl.DEFAULT_EXPECTED_RUNTIME_ID
        assert r_hw["rm_telemetry_scope"] == "com6_console_only", r_hw.get("rm_telemetry_scope")
        assert r_hw["warnings"] == [], f"Active live COM7 should have 0 spurious warnings: {r_hw['warnings']}"

        # Cross-repo fleet_dashboard.normalize_subsystem_diff check (when sibling sysopt repo exists)
        fleet_py = Path(r"H:\nx789j-hakios-sysopt\scripts\cam_eval\fleet_dashboard.py")
        if fleet_py.is_file():
            probe = (
                f"import json, sys; sys.path.insert(0, {str(fleet_py.parent)!r}); "
                "import fleet_dashboard as fd; "
                f"obj = json.loads({p.stdout!r}); "
                "row = fd.normalize_subsystem_diff(obj, source='scripts/gpu2/verify_gpu_live.py:diff-all'); "
                "assert row is not None and row['domain'] == 'gpu' and row['schema'] == 'nx789j.gpu.diff.v1' and row['overall_pass'], row; "
                "print('FLEET_GPU_DIFF_NORM_OK')"
            )
            pf = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=20)
            assert pf.returncode == 0 and "FLEET_GPU_DIFF_NORM_OK" in pf.stdout, pf.stdout + pf.stderr
    print("  [PASS] 10. --compare / diff-all (11/11, w6->w8->w9->w11 gpu26 live, c2c rc=2) + --com7-retries + v58-wave6 c2c/hist/work parse + fleet diff norm")


def test_signed_bundle_export_verify_and_fleet_tree() -> None:
    with tempfile.TemporaryDirectory(prefix="gpu_bundle_host_") as td:
        tdir = Path(td)
        # 11a. --offline-fixture bundle-all (4 positive bundles + 6 independent tamper guards)
        html_b = tdir / "bundle_all.html"
        md_b = tdir / "bundle_all.md"
        pb = run_cli(
            "--offline-fixture", "bundle-all", "--json",
            "--report-html", str(html_b),
            "--report-md", str(md_b),
        )
        assert pb.returncode == 0, f"bundle-all failed: {pb.stdout}\n{pb.stderr}"
        db = json.loads(pb.stdout)
        assert db["schema"] == "nx789j.gpu.bundle_verify.v1"
        assert db["verdict"] == "PASS" and db["overall_pass"] is True
        assert db["fixtures_passed"] == db["fixtures_total"] == 14
        assert db["checks_passed"] == 45 and db["checks_failed"] == 0
        assert "bundle-trend-all" in db["scenarios"] and db["scenarios"]["bundle-trend-all"]["artifact_count"] == 4
        assert db["scenarios"]["bundle-trend-all"]["checks_passed"] == 8
        assert len(db["negative_guards"]) == 9 and all(v == "CAUGHT" for v in db["negative_guards"].values())
        assert db["negative_guards"].get("tamper-trend-csv-crlf-resigned") == "CAUGHT"
        assert db["negative_guards"].get("tamper-trend-csv-1byte") == "CAUGHT"
        assert db["negative_guards"].get("tamper-trend-csv-semantic-drift-resigned") == "CAUGHT"
        hb = html_b.read_text(encoding="utf-8")
        assert "GPU Signed Bundle Integrity Audit" in hb and "<svg " in hb
        for bad in ("http://", "https://", "<script", "cdn.", "@import"):
            assert bad not in hb.lower()

        # 11b. CLI --export-bundle + --verify-bundle --require-pass across ALL 5 modes (including trend+CSV)
        tree_root = tdir / "signed_tree"
        for mode in ("all", "series-all", "serial-all", "diff-all", "trend-all"):
            bdir = tree_root / f"gpu_{mode}"
            pe = run_cli("--offline-fixture", mode, "--export-bundle", str(bdir), "--wave-name", "v58-wave14")
            assert pe.returncode == 0, f"export {mode} failed: {pe.stdout}\n{pe.stderr}"
            if mode == "trend-all":
                csv_f = bdir / "gpu_trend.csv"
                assert csv_f.is_file() and b"\r" not in csv_f.read_bytes()
            pv = run_cli("--verify-bundle", str(bdir), "--require-pass")
            assert pv.returncode == 0, f"verify {mode} failed: {pv.stdout}\n{pv.stderr}"
            dv = json.loads(pv.stdout)
            exp_checks = 8 if mode == "trend-all" else 7
            assert dv["schema"] == "nx789j.gpu.bundle_verify.v1" and dv["checks_passed"] == exp_checks and dv["checks_failed"] == 0

        # 11c. Cross-repo fleet_dashboard.py --verify-bundle-tree --require-pass (5/5 bundles, 35/35 PASS!)
        fleet_py = Path(r"H:\nx789j-hakios-sysopt\scripts\cam_eval\fleet_dashboard.py")
        if fleet_py.is_file():
            pt = subprocess.run(
                [sys.executable, str(fleet_py), "--verify-bundle-tree", str(tree_root), "--require-pass"],
                capture_output=True, text=True, timeout=30,
            )
            assert pt.returncode == 0, f"fleet --verify-bundle-tree failed: {pt.stdout}\n{pt.stderr}"
            dt = json.loads(pt.stdout)
            assert dt["verdict"] == "PASS" and dt["overall_pass"] is True
            assert dt["bundles_pass"] == dt["bundles_total"] == 5
            assert dt["checks_passed"] == 35 and dt["checks_failed"] == 0

        # 11d. Tamper 1 byte in gpu_trend.csv -> BOTH --verify-bundle (rc=2) AND fleet --verify-bundle-tree (rc=2) catch it!
        target_csv = tree_root / "gpu_trend-all" / "gpu_trend.csv"
        orig_csv = target_csv.read_bytes()
        # 11d-1. Forged re-signed semantic drift in gpu_trend.csv -> Check 8 (bundle_trend_csv_semantic_parity) catches it (rc=2)!
        target_csv.write_text(orig_csv.decode("utf-8").replace(",PASS,", ",FAIL,", 1), encoding="utf-8", newline="\n")
        vgl._resign_bundle_for_tamper_test(tree_root / "gpu_trend-all")
        pv_sem = run_cli("--verify-bundle", str(tree_root / "gpu_trend-all"), "--require-pass")
        assert pv_sem.returncode == 2, f"Expected rc=2 on re-signed semantic drift CSV, got {pv_sem.returncode}"
        d_sem = json.loads(pv_sem.stdout)
        assert any(f.startswith("bundle_trend_csv_semantic_parity:") for f in d_sem["failures"]), d_sem["failures"]
        # Restore & test unsigned 1-byte bitflip -> caught by BOTH verify-bundle and fleet tree!
        target_csv.write_bytes(orig_csv)
        vgl._resign_bundle_for_tamper_test(tree_root / "gpu_trend-all")
        raw = bytearray(target_csv.read_bytes())
        raw[-2] ^= 0x01
        target_csv.write_bytes(bytes(raw))
        pv_bad = run_cli("--verify-bundle", str(tree_root / "gpu_trend-all"), "--require-pass")
        assert pv_bad.returncode == 2, f"Expected rc=2 on tampered trend CSV bundle, got {pv_bad.returncode}"
        if fleet_py.is_file():
            pt_bad = subprocess.run(
                [sys.executable, str(fleet_py), "--verify-bundle-tree", str(tree_root), "--require-pass"],
                capture_output=True, text=True, timeout=30,
            )
            assert pt_bad.returncode == 2, f"Expected fleet tree rc=2 on tampered trend CSV bundle, got {pt_bad.returncode}"
    print("  [PASS] 11. --export-bundle / --verify-bundle / bundle-all (14/14, 45/0, 8-check trend CSV semantic parity, 9/9 tamper CAUGHT) + fleet --verify-bundle-tree (5/5, 35/35 PASS)")


def test_multiwave_trend_engine() -> None:
    with tempfile.TemporaryDirectory(prefix="gpu_trend_host_") as td:
        tdir = Path(td)
        html_t = tdir / "trend.html"
        md_t = tdir / "trend.md"
        csv_t = tdir / "trend.csv"
        pt = run_cli(
            "--offline-fixture", "trend-all", "--json",
            "--report-html", str(html_t),
            "--report-md", str(md_t),
            "--csv-out", str(csv_t),
        )
        assert pt.returncode == 0, f"trend-all failed: {pt.stdout}\n{pt.stderr}"
        dt = json.loads(pt.stdout)
        assert dt["schema"] == "nx789j.gpu.trend.v1"
        assert dt["verdict"] == "PASS" and dt["overall_pass"] is True
        assert dt["trend_status"] == "IMPROVED"
        assert dt["fixtures_passed"] == dt["fixtures_total"] == 10
        assert "real-hw-v58-w6-to-w8-to-w9-gpu25" in dt["scenarios"]
        assert "real-hw-v58-w6-to-w8-to-w9-to-w11-gpu26" in dt["scenarios"]
        assert "real-hw-v58-w6-to-w16b-5wave-gpu26" in dt["scenarios"]
        assert len(dt["negative_guards"]) == 5 and all(v == "CAUGHT" for v in dt["negative_guards"].values())
        assert dt["net_c2c_mean_us_delta"] == -995.0 and dt["net_gmem_pct_delta"] == 19.29

        # Pure-LF RFC-4180 CSV ledger checks
        raw_csv = csv_t.read_bytes()
        assert b"\r" not in raw_csv, "CR found in --csv-out ledger"
        csv_lines = raw_csv.decode("utf-8").splitlines()
        assert len(csv_lines) == 4 and csv_lines[0].startswith("wave_index,wave,schema,verdict,"), csv_lines
        assert "v58-wave6-gpu22" in csv_lines[1] and "v58-wave7-gpu23" in csv_lines[2] and "v58-wave9-gpu25" in csv_lines[3]

        ht = html_t.read_text(encoding="utf-8")
        assert "Multi-Wave GPU Evolution" in ht and "<polyline " in ht
        for bad in ("http://", "https://", "<script", "cdn.", "@import"):
            assert bad not in ht.lower()
        mt = md_t.read_text(encoding="utf-8")
        assert "## Multi-Wave GPU Evolution" in mt and "v58-wave6-gpu22" in mt and "v58-wave7-gpu23" in mt

        # File-based + signed-bundle mixed --trend-dir (natural wave order) + signed trend bundle with embedded CSV + rc=2
        wdir = tdir / "waves"
        wdir.mkdir()
        (wdir / "v58-wave6.json").write_text(
            json.dumps(vgl._make_trend_wave_obj(gmem_pct=25.21, c2c_us=3135, gpu_work_us=3248, under_8ms_pct=99.66)),
            encoding="utf-8", newline="\n",
        )
        # Put wave 7 BOTH as stale flat JSON AND as a signed GPU bundle subdir -> dual-source dedup prefers signed bundle!
        (wdir / "v58_wave7.json").write_text(
            json.dumps(vgl._make_trend_wave_obj(gmem_pct=10.0, c2c_us=9999, gpu_work_us=9999, under_8ms_pct=10.0)),
            encoding="utf-8", newline="\n",
        )
        w7_bdir = wdir / "v58-wave7"
        vgl.export_gpu_bundle(
            vgl._make_trend_wave_obj(gmem_pct=42.05, c2c_us=2292, gpu_work_us=3009, under_8ms_pct=93.75),
            w7_bdir,
            wave_name="v58-wave7-bundle",
        )
        (wdir / "v58-wave10.json").write_text(
            json.dumps(vgl._make_trend_wave_obj(gmem_pct=44.50, c2c_us=2140, gpu_work_us=2920, under_8ms_pct=96.80)),
            encoding="utf-8", newline="\n",
        )
        tb = tdir / "trend_bundle"
        p_ok = run_cli("--trend-dir", str(wdir), "--verify-signed-inputs", "--export-bundle", str(tb), "--wave-name", "v58-w15-trend")
        assert p_ok.returncode == 0, p_ok.stdout
        d_ok = json.loads(p_ok.stdout)
        assert d_ok["verdict"] == "PASS" and d_ok["trend_status"] == "IMPROVED" and d_ok["wave_count"] == 3
        assert [w["wave"] for w in d_ok["waves"]] == ["v58-wave6", "v58-wave7-bundle", "v58-wave10"]
        assert (tb / "gpu_trend.csv").is_file() and b"\r" not in (tb / "gpu_trend.csv").read_bytes()
        pv = run_cli("--verify-bundle", str(tb), "--require-pass")
        assert pv.returncode == 0 and json.loads(pv.stdout)["checks_passed"] == 8

        # Tamper 1 byte in signed wave-7 bundle -> --verify-signed-inputs MUST fail closed (rc=2, never fall back to flat JSON!)
        bad_md = w7_bdir / "gpu_report.md"
        orig_md = bad_md.read_bytes()
        bad_md.write_bytes(bytes([orig_md[0] ^ 0x20]) + orig_md[1:])
        p_tamp = run_cli("--trend-dir", str(wdir), "--verify-signed-inputs")
        assert p_tamp.returncode == 2, f"Expected rc=2 on tampered signed input, got {p_tamp.returncode}"
        d_tamp = json.loads(p_tamp.stdout)
        assert d_tamp["overall_pass"] is False and any("SIGNED_INPUT_INTEGRITY_FAILED" in r for r in d_tamp["blocking_reasons"])
        bad_md.write_bytes(orig_md)

        # Regressed wave 11 -> exit code 2
        f_bad = tdir / "v58-wave11-bad.json"
        f_bad.write_text(
            json.dumps(vgl._make_trend_wave_obj(gmem_pct=42.0, c2c_us=3950, gpu_work_us=3100, under_8ms_pct=88.0)),
            encoding="utf-8", newline="\n",
        )
        p_reg = run_cli("--trend", str(wdir / "v58-wave6.json"), str(w7_bdir), str(f_bad), "--verify-signed-inputs")
        assert p_reg.returncode == 2, f"Expected rc=2 on trend regression, got {p_reg.returncode}"
        d_reg = json.loads(p_reg.stdout)
        assert d_reg["verdict"] == "REGRESSED" and d_reg["overall_pass"] is False
        assert any("COMMIT_TO_COMPLETE_LATENCY_REGRESSION" in r for r in d_reg["blocking_reasons"])
    print("  [PASS] 12. --trend / --trend-dir (dual-source dedup + --verify-signed-inputs) / --csv-out / trend-all (9/9, w6->w8->w9->w11 gpu26, 5/5 reg CAUGHT, rc=2) + signed CSV bundle 8/8 PASS")


def test_wave17_v58_w16b_live_kernel_baseline_and_sha_lock() -> None:
    # Verify locked binary SHA-256 constants (read-only metadata lock: no blind binary churn)
    assert len(vgl.LOCKED_REDWOOD_METAL_GPU26_SHA256) == 64
    assert len(vgl.LOCKED_TURNIP_GPU19_SHA256) == 64
    # Verbatim 8.2h real-HW v58-wave16b hw.nx789j_gpu_stats parsing & balance verification
    sc = vgl.parse_gpu_sysctls(vgl.V58_WAVE16B_LIVE_GPU_STATS)
    assert sc["present"] is True and sc["ready"] == 1
    assert sc["gpu_mhz"] == 342.0 and sc["cur_idx"] == 3 and sc["max_idx"] == 14 and sc["max_mhz"] == 1100
    assert sc["bus"] == 3 and sc["bus_kbps"] == 5285156 and sc["busy_us"] == 509340465
    assert sc["submits_r0"] == 231302 and sc["submits_r1"] == 2215 and sc["submits_total"] == 233517
    assert sc["preempts"] == 1309 and sc["scratch_nc"] == 1 and sc["ring_flushes"] == 233517
    assert sc["ring_flush_ratio"] == 1.0
    assert sc["slumber"] == 1 and sc["idle_bw"] == 1 and sc["floor_hot_dc"] == 810 and sc["splash_zc"] == 1
    assert sc["slumb_e"] == 135 and sc["slumb_w"] == 134

    # Wave 17 post-fix NC ring fixture must report 0 ring flushes, ring_nc=1, rec_nc=1, balanced slumber
    p17 = run_cli("--offline-fixture", "w17-kernel-nc-ring", "--json")
    assert p17.returncode == 0, p17.stdout
    d17 = json.loads(p17.stdout)
    assert d17["verdict"] == "PASS" and d17["kernel_slumber_balanced"] is True
    assert d17["kernel_ring_flush_ratio"] == 0.0
    sc17 = d17["parsed"]["sysctls"]
    assert sc17["ring_nc"] == 1 and sc17["rec_nc"] == 1 and sc17["nc_sub"] == 233517 and sc17["pre_wakes"] == 2450

    # Regression guard: ring_nc=1 yet ring_flushes still 1:1 with nc_sub -> MUST FAIL kernel_gpu_nc_fastpath!
    snap_bad_nc = vgl._make_snapshot_bundle(wave_tag="G22-v58+G26-v58")
    snap_bad_nc["stats"] = (
        "hw.nx789j_gpu_stats: ready=1 cur_mhz=342 idx=3/14 max_mhz=1100 bus=3 bus_kbps=5285156 "
        "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1309 scratch_nc=1 "
        "ring_flushes=233517 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=135 slumb_w=134 "
        "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=2450\n"
    )
    r_bad_nc = vgl.verify_gpu_live(
        stats_text=snap_bad_nc["stats"], prime_text=snap_bad_nc["prime"],
        log_text=snap_bad_nc["log"], ps_text=snap_bad_nc["ps"],
    )
    assert r_bad_nc["verdict"] == "FAIL"
    assert any(f.startswith("kernel_gpu_nc_fastpath:") for f in r_bad_nc["failures"]), r_bad_nc["failures"]

    # Wave 18 dark-screen wake & preemption spike guard telemetry fixture
    p18 = run_cli("--offline-fixture", "w18-dark-spike-guard", "--json")
    assert p18.returncode == 0, p18.stdout
    d18 = json.loads(p18.stdout)
    assert d18["verdict"] == "PASS" and d18["kernel_slumber_balanced"] is True
    assert d18["kernel_ring_flush_ratio"] == 0.0
    sc18 = d18["parsed"]["sysctls"]
    assert sc18["dk_sup"] == 42 and sc18["spk_flt"] == 19 and sc18["gpu_mhz"] == 195.0
    print("  [PASS] 13. Wave 17-18 v58-wave16b 8.2h live hw.nx789j_gpu_stats baseline, slumber balance, NC ring & dark/spike gates PASS")


def test_wave19_hysteresis_coalesce_and_v58_w17_com6_gates() -> None:
    # 14a. Wave 19 full telemetry positive fixture
    p19 = run_cli("--offline-fixture", "w19-hysteresis-coalesce-gate", "--json")
    assert p19.returncode == 0, p19.stdout
    d19 = json.loads(p19.stdout)
    assert d19["verdict"] == "PASS" and d19["kernel_slumber_balanced"] is True
    assert d19["kernel_ring_flush_ratio"] == 0.0
    assert d19["kernel_preempt_faults"] == 0
    assert d19["kernel_reclaim_level"] == 2 and d19["kernel_reclaim_cap_mb"] == 0
    assert d19["kernel_preempt_wake_rate_pct"] is not None and d19["kernel_preempt_wake_rate_pct"] < 2.0
    sc19 = d19["parsed"]["sysctls"]
    assert sc19["sl_def"] == 18 and sc19["r1_def"] == 124 and sc19["pre_flt"] == 0
    assert sc19["rclm_level"] == 2 and sc19["rclm_cap_mb"] == 0

    # 14b. Negative guard: ring_nc=1 with even ring_flushes=1 (strict ==0 check) MUST FAIL!
    snap_bad_fl = vgl._make_snapshot_bundle(wave_tag="G22-v58+G26-v58")
    snap_bad_fl["stats"] = (
        "hw.nx789j_gpu_stats: ready=1 cur_mhz=342 idx=3/14 max_mhz=1100 bus=3 bus_kbps=5285156 "
        "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1309 scratch_nc=1 "
        "ring_flushes=1 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=135 slumb_w=134 "
        "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=2450 sl_def=10 r1_def=50 rclm=1/64 pre_flt=0\n"
    )
    r_bad_fl = vgl.verify_gpu_live(
        stats_text=snap_bad_fl["stats"], prime_text=snap_bad_fl["prime"],
        log_text=snap_bad_fl["log"], ps_text=snap_bad_fl["ps"],
    )
    assert r_bad_fl["verdict"] == "FAIL"
    assert any(f.startswith("kernel_gpu_nc_fastpath:") for f in r_bad_fl["failures"]), r_bad_fl["failures"]

    # 14c. Negative guard: inconsistent deep reclaim cap (rclm=2/192) MUST FAIL!
    snap_bad_rclm = vgl._make_snapshot_bundle(wave_tag="G22-v58+G26-v58")
    snap_bad_rclm["stats"] = (
        "hw.nx789j_gpu_stats: ready=1 cur_mhz=195 idx=1/14 max_mhz=1100 bus=1 bus_kbps=1555000 "
        "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1309 scratch_nc=1 "
        "ring_flushes=0 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=135 slumb_w=134 "
        "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=2450 sl_def=10 r1_def=50 rclm=2/192 pre_flt=0\n"
    )
    r_bad_rclm = vgl.verify_gpu_live(
        stats_text=snap_bad_rclm["stats"], prime_text=snap_bad_rclm["prime"],
        log_text=snap_bad_rclm["log"], ps_text=snap_bad_rclm["ps"],
    )
    assert r_bad_rclm["verdict"] == "FAIL"
    assert any(f.startswith("kernel_gpu_dark_reclaim_hysteresis:") for f in r_bad_rclm["failures"]), r_bad_rclm["failures"]

    # 14d. Verbatim real-silicon v58-wave17 COM6 log milestones parse & gate verification
    w17_com6 = vgl._make_serial_boot_log(
        extra_lines=(
            "[0.490] dgpu: ring_nc=1/1 rec_nc=1/1 (scratch_nc=1)\n"
            "[0.494] dgpu: splash_zc probe PASS (pa=0xff2ff000 done=1 fault=0 word=5a0c0de9)\n"
            "[48.500] dgpu: IFPC slumber entered #2 (gx 00000000)\n"
            "[51.900] dgpu: IFPC wake #2 (g2h 80000000 gx 80000000)\n"
            "[52.001] dgpu: gpu: preemption, 10 s: 2 triggered, 1 completed, 0 faulted; "
            "a switch took 168 us on average, 168 at most; submissions 28 to ring 0, 1 to ring 1 (0, 0 waited for room); now on ring 0\n"
            "[72.003] dgpu: gpu: preemption, 10 s: 3 triggered, 4 completed, 0 faulted; "
            "a switch took 166 us on average, 198 at most; submissions 106 to ring 0, 1 to ring 1 (0, 0 waited for room); now on ring 0\n"
            "[120.001] dgpu: the run is about to end: the GPU is given back (idle)\n"
            "[120.002] dgpu: 7: the GMU does not answer (0) to prepare slumber\n"
            "[120.003] dgpu: stop: the GPU block given back (cx fa22f801)\n"
        )
    )
    r_ser = vgl.verify_gpu_serial_log(w17_com6)
    assert r_ser["verdict"] == "PASS", r_ser["failures"]
    assert any("shutdown_prepare_slumber_no_ack=1" in w for w in r_ser["warnings"]), r_ser["warnings"]
    assert r_ser["ring_nc_ready"] is True and r_ser["rec_nc_ready"] is True and r_ser["scratch_nc_ready"] is True
    assert r_ser["splash_zc_probe"] == "PASS"
    assert r_ser["preempt_windows"] == 2 and r_ser["preempt_faulted_total"] == 0 and r_ser["preempt_max_switch_us"] == 198
    assert r_ser["ifpc_slumber_entries"] == 2 and r_ser["ifpc_wakes"] == 2 and r_ser["ifpc_wake_timeouts"] == 0
    print("  [PASS] 14. Wave 19 live gates (ring_nc/rec_nc/ring_flushes=0, wake_rate<=25%, pre_flt=0, rclm hysteresis) + real v58-wave17 COM6 parser PASS")


def test_wave20_slumber_zero_ddr_bw_and_compact_com6_gates() -> None:
    # 15a. Wave 20 positive slumber zero-DDR-BW fixture
    p20 = run_cli("--offline-fixture", "w20-slumber-zero-ddr-bw", "--json")
    assert p20.returncode == 0, p20.stdout
    d20 = json.loads(p20.stdout)
    assert d20["verdict"] == "PASS" and d20["kernel_slumber_balanced"] is True
    assert d20["kernel_slumber_bus_kbps"] == 0 and d20["kernel_slumber_bw_blocked"] == 3
    sc20 = d20["parsed"]["sysctls"]
    assert sc20["bus"] == 0 and sc20["bus_kbps"] == 0 and sc20["slumber"] == 1 and sc20["idle_bw"] == 1
    assert sc20["slumber_bus_kbps"] == 0 and sc20["sl_bw_blk"] == 3

    # 15b. Wave 20 negative guard: idle_bw=1 with bus=2 bus_kbps=2136718 (exact v58-wave17b leak) MUST FAIL
    # even if slumber_bus_kbps reports 0!
    snap_leak = vgl._make_snapshot_bundle(wave_tag="G22-v58+G26-v58")
    snap_leak["stats"] = (
        "hw.nx789j_gpu_stats: ready=1 cur_mhz=160 idx=1/14 max_mhz=1100 bus=2 bus_kbps=2136718 "
        "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1185 scratch_nc=1 "
        "ring_flushes=0 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=118 slumb_w=117 "
        "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=2180 dk_sup=42 spk_flt=19 "
        "sl_def=18 r1_def=124 rclm=2/0 pre_flt=0 slumber_bus_kbps=0 sl_bw_blk=0\n"
    )
    r_leak = vgl.verify_gpu_live(
        stats_text=snap_leak["stats"], prime_text=snap_leak["prime"],
        log_text=snap_leak["log"], ps_text=snap_leak["ps"],
    )
    assert r_leak["verdict"] == "FAIL"
    assert any(f.startswith("kernel_gpu_slumber_zero_ddr_bw:") for f in r_leak["failures"]), r_leak["failures"]

    # 15c. Wave 20 compact COM6 log replay: <=25 dgpu lines & <=10 MiniIOSurface lines STILL passes 100% of gates!
    compact_lines = "\n".join([
        "[0.405] dgpu: speed bin: the fuse says 0xe8: bin 0xe8 allows 1100 MHz; its levels used (dadagpu_bin=1), to 1100 MHz (15 speeds)",
        "[0.406] dgpu: Adreno 830: phases 1..6",
        "[0.412] dgpu: 1: PLL0 locked: mode 00000007 L 00440034 user 00000407",
        "[0.416] dgpu: 1: GMU crystal counter: 19200000 Hz; sysreset 00000000, fw version word 05000001",
        "[0.425] dgpu: 2: SMMU context 1 for the GMU's stream 5 (the first SMMU writes)",
        "[0.440] dgpu: 3: THE GMU'S FIRMWARE RUNS (init result 00000100)",
        "[0.444] dgpu: 3: THE GMU'S MESSAGE QUEUES ARE UP (hfi status 00000001)",
        "[0.452] dgpu: 4: GMU IFPC feature enabled (hyst 0x1680)",
        "[0.455] dgpu: 4: THE GMU HAS ITS TABLES",
        "[0.458] dgpu: 4: the 3D core at 734 MHz (speed 9), bus level 8 (12449218 KB/s)",
        "[0.470] dgpu: 5: SMMU context 0 for the core's streams 0 and 1",
        "[0.474] dgpu: 5: Adreno 830 HWCG enabled (p2s 00000001)",
        "[0.480] dgpu: 6: the word reads 600dc0de: THE 3D CORE WRITES OUR MEMORY ON COMMAND",
        "[0.482] dgpu: TWO RINGS, PREEMPTION ON: ring 0 for backboardd, ring 1 for everybody else (on ring 0; ring 0 rptr 12, its shadow 12, wptr 12; ring 1's shadow 0)",
        "[0.490] dgpu: ring_nc=1/1 rec_nc=1/1 (scratch_nc=1)",
        "[0.494] dgpu: splash_zc probe PASS (pa=0xff2ff000 done=1 fault=0 word=5a0c0de9)",
        "[0.496] dgpu: THE GPU STAYS ON for the system to draw with: the service RedwoodGPU",
        "[0.510] RedwoodGPU: async zero-pool 2.0 active (cap=192 MB: big=128 MB/16 + mid=64 MB/16, prewarm=4)",
        "[5.200] MiniIOSurface: opened by backboardd[25], type 0",
        "[5.210] MiniIOSurface: opened by SpringBoard[41], type 0",
        "[5.400] MiniIOSurface: surface 1 backed by DPU splash slot 0 (pa=0xfc800000, 14680064 B, zero-copy)",
        "[5.410] MiniIOSurface: surface 2 backed by DPU splash slot 1 (pa=0xfd600000, 14680064 B, zero-copy)",
        "[35.800] dgpu: IFPC slumber entered #1 (gx 00000000)",
        "[36.120] dgpu: IFPC wake #1 (g2h 80000000 gx 80000000)",
        "[52.001] dgpu: gpu: preemption, 10 s: 2 triggered, 2 completed, 0 faulted; a switch took 92 us on average, 114 at most; submissions 42 to ring 0, 2 to ring 1 (0, 0 waited for room); now on ring 0",
        "[52.100] redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR88+PR89 "
        "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58 "
        "+ m2v 87a869f7+0001..0014+0096 (cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v "
        "TU_DEBUG=nocb TU_AUTOTUNE=bw PRIME=1/90s SYS_CACHE=1 PRIME_YIELD=1 RS_SYNC=0 LR_GMEM=1 SFLUSH=0 CLKU=0)",
        f"[52.110] list embedded lines=129 kept=126 stat-failed=0 opt-skip=3 errno=0 invalid=0 inventory=1",
        f"[52.112] pass boot=22A8F4D0-8B51-4C92-9E14-9F10B4A10001 scope=2 build={vgl.DEFAULT_EXPECTED_RUNTIME_ID} inputs=3 "
        "libraries=126 eligible=126 finished=126 failed=0 refused=14 bad=0 missing=0 excluded=0 binary=1480 complete=1 ms=112",
    ]) + "\n"
    rc = vgl.verify_gpu_serial_log(compact_lines)
    assert rc["verdict"] == "PASS", rc["failures"]
    assert rc["dgpu_log_lines"] == 20 and rc["minisurf_log_lines"] == 4
    assert rc["gmu_up"] is True and rc["hfi_up"] is True and rc["smmu_ready"] is True
    assert rc["hwcg_enabled"] is True and rc["ifpc_enabled"] is True and rc["preemption_on"] is True
    assert rc["ring_nc_ready"] is True and rc["rec_nc_ready"] is True and rc["scratch_nc_ready"] is True
    assert rc["splash_zc_probe"] == "PASS" and rc["preempt_windows"] == 1
    assert rc["ifpc_slumber_entries"] == 1 and rc["ifpc_wakes"] == 1 and rc["ifpc_wake_timeouts"] == 0
    print("  [PASS] 15. Wave 20 slumber zero-DDR-BW gate (0 KB/s PASS vs 2.14 GB/s leak FAIL) + compact COM6 (20 dgpu / 4 MiniIOSurface) PASS")


def test_wave21_inline_preempt_smooth_ramp_and_redwoodgpu_compact_com6() -> None:
    # 16a. Wave 21 positive snapshot fixture: in_pre + sm_step parsed & sanity-checked
    p21 = run_cli("--offline-fixture", "w21-inline-preempt-smooth-ramp", "--json")
    assert p21.returncode == 0, p21.stdout
    d21 = json.loads(p21.stdout)
    assert d21["verdict"] == "PASS", d21["failures"]
    assert d21["kernel_inline_preempts"] == 842 and d21["kernel_smooth_steps"] == 37
    assert d21["kernel_wake_coalesced"] == 1420
    sc21 = d21["parsed"]["sysctls"]
    assert sc21["in_pre"] == 842 and sc21["sm_step"] == 37 and sc21["wk_coal"] == 1420 and sc21["preempts"] == 1210

    # 16b. Wave 21 negative guard: impossible in_pre > preempts MUST FAIL
    snap_bad = vgl._make_snapshot_bundle(wave_tag="G22-v58+G26-v58")
    snap_bad["stats"] = (
        "hw.nx789j_gpu_stats: ready=1 cur_mhz=342 idx=3/14 max_mhz=1100 bus=3 bus_kbps=5285156 "
        "busy_us=512840120 submits_r0=248910 submits_r1=2405 preempts=100 scratch_nc=1 "
        "ring_flushes=0 slumber=0 idle_bw=0 floor_hot_dc=810 splash_zc=1 slumb_e=122 slumb_w=122 "
        "ring_nc=1 rec_nc=1 nc_sub=251315 pre_wakes=1420 dk_sup=48 spk_flt=21 "
        "sl_def=19 r1_def=132 rclm=0/192 pre_flt=0 slumber_bus_kbps=0 sl_bw_blk=3 "
        "in_pre=101 sm_step=5\n"
    )
    r_bad = vgl.verify_gpu_live(
        stats_text=snap_bad["stats"], prime_text=snap_bad["prime"],
        log_text=snap_bad["log"], ps_text=snap_bad["ps"],
    )
    assert r_bad["verdict"] == "FAIL"
    assert any(f.startswith("kernel_gpu_inline_preempt_sanity:") for f in r_bad["failures"]), r_bad["failures"]

    # 16c. Wave 21 compact COM6 log replay: RedwoodGPU compressed from 47 -> 3 lines while preserving
    # async zero-pool 2.0 active, gpu_work_mean_us (215 us), and Ring-0/Ring-1 sync telemetry!
    w21_lines = "\n".join([
        "[0.405] dgpu: speed bin: the fuse says 0xe8: bin 0xe8 allows 1100 MHz; its levels used (dadagpu_bin=1), to 1100 MHz (15 speeds)",
        "[0.406] dgpu: Adreno 830: phases 1..6",
        "[0.412] dgpu: 1: PLL0 locked: mode 00000007 L 00440034 user 00000407",
        "[0.416] dgpu: 1: GMU crystal counter: 19200000 Hz; sysreset 00000000, fw version word 05000001",
        "[0.425] dgpu: 2: SMMU context 1 for the GMU's stream 5 (the first SMMU writes)",
        "[0.440] dgpu: 3: THE GMU'S FIRMWARE RUNS (init result 00000100)",
        "[0.444] dgpu: 3: THE GMU'S MESSAGE QUEUES ARE UP (hfi status 00000001)",
        "[0.452] dgpu: 4: GMU IFPC feature enabled (hyst 0x1680)",
        "[0.455] dgpu: 4: THE GMU HAS ITS TABLES",
        "[0.458] dgpu: 4: the 3D core at 734 MHz (speed 9), bus level 8 (12449218 KB/s)",
        "[0.470] dgpu: 5: SMMU context 0 for the core's streams 0 and 1",
        "[0.474] dgpu: 5: Adreno 830 HWCG enabled (p2s 00000001)",
        "[0.480] dgpu: 6: the word reads 600dc0de: THE 3D CORE WRITES OUR MEMORY ON COMMAND",
        "[0.482] dgpu: TWO RINGS, PREEMPTION ON: ring 0 for backboardd, ring 1 for everybody else (on ring 0; ring 0 rptr 12, its shadow 12, wptr 12; ring 1's shadow 0)",
        "[0.490] dgpu: ring_nc=1/1 rec_nc=1/1 (scratch_nc=1)",
        "[0.494] dgpu: splash_zc probe PASS (pa=0xff2ff000 done=1 fault=0 word=5a0c0de9)",
        "[0.496] dgpu: THE GPU STAYS ON for the system to draw with: the service RedwoodGPU",
        "[0.510] RedwoodGPU: async zero-pool 2.0 active (cap=192 MB: big=128 MB/16 + mid=64 MB/16, prewarm=4)",
        "[5.200] MiniIOSurface: opened by backboardd[25], type 0",
        "[5.210] MiniIOSurface: opened by SpringBoard[41], type 0",
        "[5.400] MiniIOSurface: surface 1 backed by DPU splash slot 0 (pa=0xfc800000, 14680064 B, zero-copy)",
        "[5.410] MiniIOSurface: surface 2 backed by DPU splash slot 1 (pa=0xfd600000, 14680064 B, zero-copy)",
        "[35.800] dgpu: IFPC slumber entered #1 (gx 00000000)",
        "[36.120] dgpu: IFPC wake #1 (g2h 80000000 gx 80000000)",
        "[52.001] dgpu: gpu: preemption, 10 s: 2 triggered, 2 completed, 0 faulted; a switch took 48 us on average, 64 at most; submissions 42 to ring 0, 2 to ring 1 (0, 0 waited for room); now on ring 0",
        "[52.005] RedwoodGPU: 48 submissions in 5010 ms: 56 command buffers and 312 buffers named, 0 KB out of the cache in 2 us a submission; the GPU worked 215 us on each of 48 (18 under 0.1 ms, 16 under 0.25, 10 under 0.5, 3 under 1, 1 under 2, 0 under 4, 0 longer; 10 ms in all); 24 waits of 145 us, 0 over before they began; 4 IOSurfaces taken as buffers in 18 us each; 42 buffers, 184 MB",
        "[52.006] RedwoodGPU: 2 Ring-0 compositor submits synced Ring-1 surfaces (gpu_ring_sync_ms=3, skipped=0), 112 us each",
        "[52.100] redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR88+PR89 "
        "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58 "
        "+ m2v 87a869f7+0001..0014+0096 (cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v "
        "TU_DEBUG=nocb TU_AUTOTUNE=bw PRIME=1/90s SYS_CACHE=1 PRIME_YIELD=1 RS_SYNC=0 LR_GMEM=1 SFLUSH=0 CLKU=0)",
        "[52.110] list embedded lines=129 kept=126 stat-failed=0 opt-skip=3 errno=0 invalid=0 inventory=1",
        f"[52.112] pass boot=22A8F4D0-8B51-4C92-9E14-9F10B4A10001 scope=2 build={vgl.DEFAULT_EXPECTED_RUNTIME_ID} inputs=3 "
        "libraries=126 eligible=126 finished=126 failed=0 refused=14 bad=0 missing=0 excluded=0 binary=1480 complete=1 ms=112",
    ]) + "\n"
    r21s = vgl.verify_gpu_serial_log(w21_lines)
    assert r21s["verdict"] == "PASS", r21s["failures"]
    assert r21s["redwood_gpu_log_lines"] == 3, r21s["redwood_gpu_log_lines"]
    assert r21s["dgpu_log_lines"] == 20 and r21s["minisurf_log_lines"] == 4
    assert r21s["zero_pool_active"] is True and r21s["gpu_work_mean_us"] == 215
    print("  [PASS] 16. Wave 21 inline R0 preempt + smooth ramp gates (in_pre/sm_step) + RedwoodGPU compact COM6 (3 lines) PASS")


def test_wave22_live_com7_zero_warn_and_v58_w21_replay() -> None:
    """Wave 22: active live COM7 telemetry produces clean 0-warn PASS (clearing Fleet P2 GPU_WARN),
    while an unready/zero-activity COM7 capture still surfaces live_com7_rm_on_com6_console_only_idle."""
    base_snap = vgl._make_snapshot_bundle(wave_tag="G26-v58")

    # 17a. Exact v58-wave21 real-silicon COM7 replay -> verdict=PASS, warnings=[], 18 checks passed
    def w21_live_com7_mock(cmd: str) -> str:
        if cmd == vgl.READONLY_SYSCTL_CMD:
            return (
                "hw.nx789j_gpu_stats: ready=1 cur_mhz=195 idx=1/14 max_mhz=1100 bus=0 bus_kbps=0 "
                "busy_us=10756037 submits_r0=5242 submits_r1=103 preempts=138 scratch_nc=1 ring_flushes=0 "
                "min_mhz=0 max_cap_mhz=0 lock_mhz=0 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 "
                "slumb_e=13 slumb_w=12 ring_nc=1 rec_nc=1 nc_sub=5345 pre_wakes=174 dk_sup=0 spk_flt=0 "
                "sl_def=27 r1_def=15 rclm=0/192 pre_flt=0 slumber_bus_kbps=0 sl_bw_blk=0 in_pre=0 sm_step=17 wk_coal=1399\x00\n"
                "hw.nx789j_fan_stats: soc_dc=412 batt_dc=335 rpm=0\x00\n"
                "kern.bootsessionuuid: 99B4E210-1234-4567-89AB-000000000021\n[exit=0]\n"
            )
        if cmd == vgl.READONLY_PRIME_CMD:
            return base_snap["prime"] + "[exit=0]\n"
        if cmd == vgl.READONLY_LOG_CMD:
            return (
                "[installed-bundle] G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58\n"
                f"[installed-bundle] {vgl.DEFAULT_EXPECTED_RUNTIME_ID}\n[exit=0]\n"
            )
        if cmd == vgl.READONLY_PS_CMD:
            return "25 /usr/libexec/backboardd\n11 /System/Library/CoreServices/SpringBoard.app/SpringBoard\n"
        if cmd == vgl.READONLY_CRASH_CMD:
            return "[exit=0]\n"
        raise AssertionError(f"Unexpected cmd: {cmd}")

    r_w21 = vgl.run_com7_live(
        "COM7", None, "healthy-g22", vgl.DEFAULT_EXPECTED_RUNTIME_ID, 65.0, 10, transport_fn=w21_live_com7_mock
    )
    assert r_w21["verdict"] == "PASS", f"v58-wave21 COM7 replay failed: {r_w21['failures']}"
    assert r_w21["warnings"] == [], f"Expected 0 warnings on active v58-wave21 COM7: {r_w21['warnings']}"
    assert r_w21["rm_telemetry_scope"] == "com6_console_only", r_w21.get("rm_telemetry_scope")
    assert r_w21["kernel_wake_coalesced"] == 1399
    assert r_w21["kernel_smooth_steps"] == 17
    assert r_w21["kernel_slumber_bus_kbps"] == 0

    # 17b. Zero-activity COM7 mock -> still warns live_com7_rm_on_com6_console_only_idle
    def idle_com7_mock(cmd: str) -> str:
        if cmd == vgl.READONLY_SYSCTL_CMD:
            return (
                "hw.nx789j_gpu_stats: ready=1 cur_mhz=195 idx=1/14 max_mhz=1100 bus=0 bus_kbps=0 "
                "busy_us=0 submits_r0=0 submits_r1=0 preempts=0 scratch_nc=1 ring_flushes=0 "
                "slumber=1 idle_bw=1 slumber_bus_kbps=0 pre_flt=0\x00\n"
                "hw.nx789j_fan_stats: soc_dc=350 batt_dc=310 rpm=0\x00\n"
                "kern.bootsessionuuid: 99B4E210-1234-4567-89AB-000000000022\n[exit=0]\n"
            )
        return w21_live_com7_mock(cmd)

    r_idle = vgl.run_com7_live(
        "COM7", None, "healthy-g22", vgl.DEFAULT_EXPECTED_RUNTIME_ID, 65.0, 10, transport_fn=idle_com7_mock
    )
    assert r_idle["verdict"] == "PASS", r_idle["failures"]
    assert r_idle["rm_telemetry_scope"] == "com6_console_only"
    assert "live_com7_rm_on_com6_console_only_idle" in r_idle["warnings"], r_idle["warnings"]

    # 17c. Inline RM telemetry still reports rm_telemetry_scope == "inline"
    r_inline = vgl.verify_gpu_live(
        stats_text=base_snap["stats"], prime_text=base_snap["prime"],
        log_text=base_snap["log"], ps_text=base_snap["ps"],
    )
    assert r_inline["verdict"] == "PASS" and r_inline["rm_telemetry_scope"] == "inline"
    print("  [PASS] 17. Wave 22 live COM7 0-warn active PASS (v58-wave21 replay) + idle warning guard + rm_telemetry_scope PASS")


def test_wave23_prewakes_elevated_warn_and_g30_banner() -> None:
    """Wave 23: v58-wave23e near-redline pre_wakes=7270/30333 (23.97%) surfaces proactive
    kernel_gpu_wake_rate_elevated=23.97% warning, while Wave 23 (<10%, in_pre>0) + G29/G30
    banner produces clean 0-warn PASS with exact locked NMB_RUNTIME_ID."""
    # 18a. Exact v58-wave23e CoolMarket HDR 15-min stress stats -> PASS with proactive >20% WARN
    snap_w23e = vgl._make_snapshot_bundle(wave_tag="G26-v58+G27-v58+G28-v58+G29-v58")
    snap_w23e["stats"] = (
        "hw.nx789j_gpu_stats: ready=1 cur_mhz=1100 idx=13/14 max_mhz=1100 bus=11 bus_kbps=16885742 "
        "busy_us=185420310 submits_r0=20112 submits_r1=10221 preempts=9908 scratch_nc=1 ring_flushes=0 "
        "slumber=0 idle_bw=0 floor_hot_dc=810 splash_zc=1 slumb_e=18 slumb_w=18 "
        "ring_nc=1 rec_nc=1 nc_sub=30333 pre_wakes=7270 dk_sup=0 spk_flt=4 "
        "sl_def=12 r1_def=418 rclm=0/192 pre_flt=0 slumber_bus_kbps=0 sl_bw_blk=0 in_pre=0 sm_step=88 wk_coal=19382\n"
    )
    r_w23e = vgl.verify_gpu_live(
        stats_text=snap_w23e["stats"], prime_text=snap_w23e["prime"],
        log_text=snap_w23e["log"], ps_text=snap_w23e["ps"],
    )
    assert r_w23e["verdict"] == "PASS", r_w23e["failures"]
    assert "kernel_gpu_wake_rate_elevated=23.97%" in r_w23e["warnings"], r_w23e["warnings"]

    # 18b. Wave 23 optimized CoolMarket HDR stats (<10% pre_wakes, in_pre=4120) + G29/G30 banner -> 0-warn PASS
    snap_w23 = vgl._make_snapshot_bundle(wave_tag="G26-v58+G27-v58+G28-v58+G29-v58+G30-v58")
    snap_w23["stats"] = (
        "hw.nx789j_gpu_stats: ready=1 cur_mhz=1100 idx=13/14 max_mhz=1100 bus=11 bus_kbps=16885742 "
        "busy_us=185420310 submits_r0=20112 submits_r1=10221 preempts=9908 scratch_nc=1 ring_flushes=0 "
        "slumber=0 idle_bw=0 floor_hot_dc=810 splash_zc=1 slumb_e=18 slumb_w=18 "
        "ring_nc=1 rec_nc=1 nc_sub=30333 pre_wakes=2410 dk_sup=0 spk_flt=4 "
        "sl_def=12 r1_def=418 rclm=0/192 pre_flt=0 slumber_bus_kbps=0 sl_bw_blk=0 in_pre=4120 sm_step=88 wk_coal=24242\n"
    )
    r_w23 = vgl.verify_gpu_live(
        stats_text=snap_w23["stats"], prime_text=snap_w23["prime"],
        log_text=snap_w23["log"], ps_text=snap_w23["ps"],
    )
    assert r_w23["verdict"] == "PASS", r_w23["failures"]
    assert r_w23["warnings"] == [], f"Unexpected warnings on clean Wave 23: {r_w23['warnings']}"
    assert "G30-v58" in r_w23["parsed"]["banner"]["wave_tags"]
    assert r_w23["kernel_inline_preempts"] == 4120
    assert r_w23["parsed"]["sysctls"]["preempt_wake_rate_pct"] < 10.0
    print("  [PASS] 18. Wave 23 pre_wakes >20% proactive WARN (23.97%) vs clean <10% + G30-v58 banner PASS")


def test_wave24_g31_banner_sanitization_and_cikernel_gate() -> None:
    """Wave 24: strip Rust non-NUL `g28-v58invalid` bleed, prefer clean NUL-terminated `g31-v58`,
    validate `G31-v58` live banner, and fail closed on `CIKernelMetalLib.h` fatal compile errors."""
    # 19a. Sanitize legacy `g28-v58invalid` bleed from live COM7 `[installed-bundle]` stream
    b_bleed = vgl.parse_metal_banner(
        "[installed-bundle] G11-v24+G28-v58+G29-v58+G30-v58\n"
        "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g28-v58invalid\n"
        f"[installed-bundle] {vgl.DEFAULT_EXPECTED_RUNTIME_ID}\n"
    )
    assert b_bleed["present"] is True
    assert b_bleed["adrenometal_rev"] == "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g28-v58", b_bleed
    assert b_bleed["runtime_id_inline"] == vgl.DEFAULT_EXPECTED_RUNTIME_ID

    # 19b. Prefer highest `-gNN` component rev (`g31-v58` over `g28-v58`) when both appear in bundle
    b_g31 = vgl.parse_metal_banner(
        "[installed-bundle] G11-v24+G28-v58+G29-v58+G30-v58+G31-v58\n"
        "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g28-v58\n"
        "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g31-v58\n"
        f"[installed-bundle] {vgl.DEFAULT_EXPECTED_RUNTIME_ID}\n"
    )
    assert b_g31["adrenometal_rev"] == "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g31-v58", b_g31
    assert "G31-v58" in b_g31["wave_tags"]
    assert "adrenometal-[a-z0-9-]+-v[0-9]+(r[0-9]+)?" in vgl.READONLY_LOG_CMD

    # 19c. Live `SBRendererService` `'CIKernelMetalLib.h' file not found` MUST be caught as FAIL
    snap_ci_fail = vgl._make_snapshot_bundle(wave_tag="G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58")
    snap_ci_fail["log"] += (
        "\ngpu2-metal[SBRendererService 220]: problem: native-metal: newLibraryWithSource: "
        "program_source:420:10: fatal error: 'CIKernelMetalLib.h' file not found\n"
    )
    r_ci = vgl.verify_gpu_live(
        stats_text=snap_ci_fail["stats"], prime_text=snap_ci_fail["prime"],
        log_text=snap_ci_fail["log"], ps_text=snap_ci_fail["ps"],
    )
    assert r_ci["verdict"] == "FAIL", f"Expected FAIL on CIKernelMetalLib.h fatal error: {r_ci}"
    assert r_ci["parsed"]["faults"]["plugin_fatal_count"] >= 1

    # 19d. Clean G31-v58 snapshot with 0 CoreImage compile errors -> 0-warn PASS
    snap_ok = vgl._make_snapshot_bundle(wave_tag="G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58")
    r_ok = vgl.verify_gpu_live(
        stats_text=snap_ok["stats"], prime_text=snap_ok["prime"],
        log_text=snap_ok["log"], ps_text=snap_ok["ps"],
    )
    assert r_ok["verdict"] == "PASS" and r_ok["warnings"] == [], r_ok
    assert "G31-v58" in r_ok["parsed"]["banner"]["wave_tags"]
    print("  [PASS] 19. Wave 24 G31-v58 banner + `g28-v58invalid` sanitization + CIKernelMetalLib.h FAIL gate PASS")


def test_wave25_g32_banner_and_nbfunction_reflection_gate() -> None:
    """Wave 25: validate `G32-v58` / `g32-v58` banner preference and fail closed on
    `missing NBFunction returnType` / `missing NBFunction arguments` (SBRendererService SIGSEGV guard)."""
    b_g32 = vgl.parse_metal_banner(
        "[installed-bundle] G11-v24+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58\n"
        "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g28-v58\n"
        "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g32-v58\n"
        f"[installed-bundle] {vgl.DEFAULT_EXPECTED_RUNTIME_ID}\n"
    )
    assert b_g32["adrenometal_rev"] == "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g32-v58", b_g32
    assert "G32-v58" in b_g32["wave_tags"]

    # 20b. Exact live v58-wave25 SBRendererService[267] missing NBFunction reflection lines MUST FAIL
    snap_nb_fail = vgl._make_snapshot_bundle(wave_tag="G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58")
    snap_nb_fail["log"] += (
        "\ngpu2-metal[SBRendererService 267]: problem: missing NBFunction returnType (answered nil)\n"
        "gpu2-metal[SBRendererService 267]: problem: missing NBFunction arguments (answered nil)\n"
    )
    r_nb = vgl.verify_gpu_live(
        stats_text=snap_nb_fail["stats"], prime_text=snap_nb_fail["prime"],
        log_text=snap_nb_fail["log"], ps_text=snap_nb_fail["ps"],
    )
    assert r_nb["verdict"] == "FAIL", f"Expected FAIL on missing NBFunction returnType/arguments: {r_nb}"
    assert r_nb["parsed"]["faults"]["plugin_fatal_count"] >= 2, r_nb["parsed"]["faults"]

    # 20c. Clean G32-v58 snapshot -> 0-warn PASS
    snap_ok = vgl._make_snapshot_bundle(wave_tag="G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58")
    r_ok = vgl.verify_gpu_live(
        stats_text=snap_ok["stats"], prime_text=snap_ok["prime"],
        log_text=snap_ok["log"], ps_text=snap_ok["ps"],
    )
    assert r_ok["verdict"] == "PASS" and r_ok["warnings"] == [], r_ok
    assert "G32-v58" in r_ok["parsed"]["banner"]["wave_tags"]
    print("  [PASS] 20. Wave 25 G32-v58 banner + missing NBFunction returnType/arguments FAIL gate PASS")


def test_wave26_g33_banner_and_sbrendererservice_coreimage_gate() -> None:
    """Wave 26: validate `G33-v58` / `g33-v58` banner preference and fail closed on
    `SBRendererService` CoreImage `0x19e01d12c` SIG 11 crash & `unresolved reflection fn=`."""
    b_g33 = vgl.parse_metal_banner(
        "[installed-bundle] G11-v24+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58\n"
        "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g28-v58\n"
        "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g33-v58\n"
        f"[installed-bundle] {vgl.DEFAULT_EXPECTED_RUNTIME_ID}\n"
    )
    assert b_g33["adrenometal_rev"] == "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g33-v58", b_g33
    assert "G33-v58" in b_g33["wave_tags"]

    # 21b. Exact live v58-wave26b SBRendererService[228] CoreImage SIG 11 crash MUST FAIL
    snap_sb_crash = vgl._make_snapshot_bundle(wave_tag="G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58")
    snap_sb_crash["log"] += (
        "\n[redwood26-crash] SBRendererService[228] SIG 11 addr=0x0 slide=0x5d74000\n"
        "hakios: crash SBRendererServic[228] signal 11 pc 1a3d9112c lr 41a3d910f4 sp 17e921ea0 far 0 esr 92000045 slide 5d74000\n"
    )
    r_crash = vgl.verify_gpu_live(
        stats_text=snap_sb_crash["stats"], prime_text=snap_sb_crash["prime"],
        log_text=snap_sb_crash["log"], ps_text=snap_sb_crash["ps"],
    )
    assert r_crash["verdict"] == "FAIL", f"Expected FAIL on SBRendererService SIG 11 crash: {r_crash}"
    assert r_crash["parsed"]["faults"]["panic_count"] >= 2, r_crash["parsed"]["faults"]

    # 21c. M33 unresolved reflection diagnostic MUST FAIL closed
    snap_unres = vgl._make_snapshot_bundle(wave_tag="G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58")
    snap_unres["log"] += (
        "\ngpu2-metal[SBRendererService 228]: problem: native-metal: unresolved reflection "
        "fn=ipt_from_srgb ftype=5 hasSrc=1 srcLen=59120 appleLib=0\n"
    )
    r_unres = vgl.verify_gpu_live(
        stats_text=snap_unres["stats"], prime_text=snap_unres["prime"],
        log_text=snap_unres["log"], ps_text=snap_unres["ps"],
    )
    assert r_unres["verdict"] == "FAIL", f"Expected FAIL on unresolved reflection diagnostic: {r_unres}"
    assert r_unres["parsed"]["faults"]["plugin_fatal_count"] >= 1, r_unres["parsed"]["faults"]

    # 21d. Clean G33-v58 snapshot -> 0-warn PASS
    snap_ok = vgl._make_snapshot_bundle(wave_tag="G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58")
    r_ok = vgl.verify_gpu_live(
        stats_text=snap_ok["stats"], prime_text=snap_ok["prime"],
        log_text=snap_ok["log"], ps_text=snap_ok["ps"],
    )
    assert r_ok["verdict"] == "PASS" and r_ok["warnings"] == [], r_ok
    assert "G33-v58" in r_ok["parsed"]["banner"]["wave_tags"]
    print("  [PASS] 21. Wave 26 G33-v58 banner + SBRendererService CoreImage SIG 11 / unresolved reflection FAIL gates PASS")


def test_wave27_g34_banner_and_nonfatal_draw_skip_gate() -> None:
    """Wave 27: validate `G34-v58` / `g34-v58` banner preference, frozen `NMB_RUNTIME_ID`,
    and benign treatment of M34-4 `skipped non-fatal drawPrimitives: Refused(BufferOffsetAlignment ...)`."""
    b_g34 = vgl.parse_metal_banner(
        "[installed-bundle] G11-v24+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58+G34-v58\n"
        "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g28-v58\n"
        "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g34-v58\n"
        f"[installed-bundle] {vgl.DEFAULT_EXPECTED_RUNTIME_ID}\n"
    )
    assert b_g34["adrenometal_rev"] == "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g34-v58", b_g34
    assert "G34-v58" in b_g34["wave_tags"]
    assert b_g34["runtime_id_inline"] == vgl.DEFAULT_EXPECTED_RUNTIME_ID

    # 22b. Benign M34-4 non-fatal draw skip MUST PASS with 0 warnings / 0 plugin problems
    snap_skip = vgl._make_snapshot_bundle(
        wave_tag="G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58+G34-v58"
    )
    snap_skip["log"] += (
        "\ngpu2-metal[SystemCheck 412]: problem: native-metal: skipped non-fatal drawPrimitives: "
        "draw: Refused(BufferOffsetAlignment { index: 0, offset: 4, alignment: 16 })\n"
    )
    r_skip = vgl.verify_gpu_live(
        stats_text=snap_skip["stats"], prime_text=snap_skip["prime"],
        log_text=snap_skip["log"], ps_text=snap_skip["ps"],
    )
    assert r_skip["verdict"] == "PASS" and r_skip["warnings"] == [], r_skip
    assert r_skip["parsed"]["faults"]["plugin_problem_count"] == 0, r_skip["parsed"]["faults"]
    assert r_skip["parsed"]["faults"]["plugin_fatal_count"] == 0, r_skip["parsed"]["faults"]
    assert "G34-v58" in r_skip["parsed"]["banner"]["wave_tags"]
    print("  [PASS] 22. Wave 27 G34-v58 banner + frozen NMB_RUNTIME_ID + benign M34-4 non-fatal draw skip PASS")


def test_wave35_g35_banner_and_frozen_runtime_id() -> None:
    """Wave 35: validate `G35-v58` / `g35-v58` banner preference, frozen `NMB_RUNTIME_ID`,
    and clean 0-warn PASS snapshot for `RedwoodMetal_gpu35`."""
    b_g35 = vgl.parse_metal_banner(
        "[installed-bundle] G11-v24+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58+G34-v58+G35-v58\n"
        "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g28-v58\n"
        "[installed-bundle] adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g35-v58\n"
        f"[installed-bundle] {vgl.DEFAULT_EXPECTED_RUNTIME_ID}\n"
    )
    assert b_g35["adrenometal_rev"] == "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g35-v58", b_g35
    assert "G35-v58" in b_g35["wave_tags"]
    assert b_g35["runtime_id_inline"] == vgl.DEFAULT_EXPECTED_RUNTIME_ID

    snap_ok = vgl._make_snapshot_bundle(
        wave_tag="G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58+G34-v58+G35-v58"
    )
    r_ok = vgl.verify_gpu_live(
        stats_text=snap_ok["stats"], prime_text=snap_ok["prime"],
        log_text=snap_ok["log"], ps_text=snap_ok["ps"],
    )
    assert r_ok["verdict"] == "PASS" and r_ok["warnings"] == [], r_ok
    assert r_ok["nmb_runtime_id"] == vgl.DEFAULT_EXPECTED_RUNTIME_ID
    assert "G35-v58" in r_ok["parsed"]["banner"]["wave_tags"]
    print("  [PASS] 23. Wave 35 G35-v58 banner + frozen NMB_RUNTIME_ID + 0-warn snapshot PASS")


def main() -> int:
    print("=== verify_gpu_live.py Host Verification Suite (Wave 8-35) ===")
    test_compile_and_lf()
    test_help_and_fleet_cli_contract()
    test_offline_all_and_series_all()
    test_individual_negative_fixtures()
    test_stdin_bundle_series_and_compat()
    test_mock_com7_and_readonly_guards()
    test_html_xss_escaping()
    test_fleet_dashboard_cross_repo_integration()
    test_serial_log_audit_and_offline_suite()
    test_compare_diff_and_com7_live_fallback()
    test_signed_bundle_export_verify_and_fleet_tree()
    test_multiwave_trend_engine()
    test_wave17_v58_w16b_live_kernel_baseline_and_sha_lock()
    test_wave19_hysteresis_coalesce_and_v58_w17_com6_gates()
    test_wave20_slumber_zero_ddr_bw_and_compact_com6_gates()
    test_wave21_inline_preempt_smooth_ramp_and_redwoodgpu_compact_com6()
    test_wave22_live_com7_zero_warn_and_v58_w21_replay()
    test_wave23_prewakes_elevated_warn_and_g30_banner()
    test_wave24_g31_banner_sanitization_and_cikernel_gate()
    test_wave25_g32_banner_and_nbfunction_reflection_gate()
    test_wave26_g33_banner_and_sbrendererservice_coreimage_gate()
    test_wave27_g34_banner_and_nonfatal_draw_skip_gate()
    test_wave35_g35_banner_and_frozen_runtime_id()
    print("ALL_VERIFY_GPU_LIVE_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
