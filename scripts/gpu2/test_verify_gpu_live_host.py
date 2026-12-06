#!/usr/bin/env python3
"""Host verification & cross-repo fleet_dashboard integration suite for verify_gpu_live.py (Wave 8).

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
        "--com7",
        "--com7-series",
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
        assert d1["fixtures_passed"] == d1["fixtures_total"] == 10
        assert d1["readonly_guard_checks"] >= 16
        assert all(v == "CAUGHT" for v in d1["negative_guards"].values())
        assert len(d1["negative_guards"]) == 8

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


def main() -> int:
    print("=== verify_gpu_live.py Host Verification Suite (Wave 8) ===")
    test_compile_and_lf()
    test_help_and_fleet_cli_contract()
    test_offline_all_and_series_all()
    test_individual_negative_fixtures()
    test_stdin_bundle_series_and_compat()
    test_mock_com7_and_readonly_guards()
    test_html_xss_escaping()
    test_fleet_dashboard_cross_repo_integration()
    print("ALL_VERIFY_GPU_LIVE_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
