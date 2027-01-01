#!/usr/bin/env python3
"""Unified host regression test runner for nx789j-hakios-sysopt (120+ suites).

Discovers and runs all `test_*.py` suites across:
  - scripts/kernel/
  - scripts/pack/
  - scripts/gpu2/
  - scripts/userland/
  - scripts/cam_eval/
  - dualboot/tests/

Features:
  - Tiered execution:
      * --fast / --tier fast : pure-Python + core sysopt/cmdline/pack/display gates (~10-20 s)
      * --tier core          : all build_kernel_perf1.sh core suites + Wave 6 additions
      * --full / --tier full : every discovered suite across the repository (default)
  - Subsystem filtering (--subsystem sysopt|cam|gpu|bb|bio|bt|usb|store|dualboot|other)
  - Pattern filtering (--filter / --exclude), parallel jobs (--jobs N, isolated per-suite temp dirs)
  - Optional Linux flock anti-OOM integration (--flock /tmp/xiaoxin_heavy_build.lock)
  - Machine-readable JSON summary output (--json path.json) & dry discovery (--list)
  - Clean host toolchain env (unsets HOST_CC/CC, uses clean system PATH, auto-wires read-only
    xiaoxin fixture env vars when present without touching any protected directory).
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import dataclasses
import fnmatch
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

SEARCH_DIRS = (
    "scripts/kernel",
    "scripts/pack",
    "scripts/gpu2",
    "scripts/userland",
    "scripts/cam_eval",
    "dualboot/tests",
)

# Suites that expect REPO as argv[1] (matches scripts/kernel/build_kernel_perf1.sh)
SUITES_EXPECTING_REPO_ARG = frozenset({
    "test_cam_t126_host.py",
    "test_cam3ad_t151_host.py",
    "test_cam_native_n1b_n2_host.py",
    "test_af_t153_host.py",
    "test_cam_spectra_exec_host.py",
    "test_sysopt_v56_cloudkit_storm_host.py",
    "test_sysopt_v58_cmdline_diet_host.py",
    "test_sysopt_w8_verify_host.py",
    "test_sysopt_wave22_host.py",
    "test_sysopt_w35_iosurf_fb_darkwd_host.py",
})

# Fast tier: zero slow cross-compiles and 100% portable (no /mnt/h or /mnt/l mounts required);
# covers static hygiene, cmdline diet, CloudKit/dasd storm, Wi-Fi/DDR/bright DVFS,
# background /var GC, VSync/display wake, bright power, UFS/CPU Wave 22, Vision MRC, and core sysopt contracts.
FAST_TIER_SUITES = frozenset({
    "test_sysopt_w8_verify_host.py",
    "test_sysopt_v58_cmdline_diet_host.py",
    "test_sysopt_v56_cloudkit_storm_host.py",
    "test_sysopt_v56_bright_dvfs_host.py",
    "test_sysopt_v57_bg_var_gc_host.py",
    "test_sysopt_battery_pd_adapter_host.py",
    "test_sysopt_wave2_host.py",
    "test_sysopt_wave9_host.py",
    "test_sysopt_wave22_host.py",
    "test_v24_touch_ufs_pwr_host.py",
    "test_v54_bright_power_host.py",
    "test_fb_wake_v57_host.py",
    "test_sysopt_w35_iosurf_fb_darkwd_host.py",
    "test_sysopt_host.py",
    "test_vision_mrc_host.py",
})

# Core tier: authoritative build_kernel_perf1.sh regression gate + Wave 5/6 additions.
CORE_TIER_SUITES = FAST_TIER_SUITES | frozenset({
    "test_sysopt_wave3_host.py",
    "test_sysopt_wave4_host.py",
    "test_sysopt_wave5_host.py",
    "test_sysopt_wave6_host.py",
    "test_sysopt_wave7_host.py",
    "test_sysopt_wave8_host.py",
    "test_sysopt_v24_h1_host.py",
    "test_sysopt_v25_dark_host.py",
    "test_sysopt_v26_wake_host.py",
    "test_sysopt_v54_bright_therm_host.py",
    "test_sysopt_v56_bright_dvfs_host.py",
    "test_sysopt_v57_bg_var_gc_host.py",
    "test_audio_adsp_idle_host.py",
    "test_v22_usb_torch_idle_host.py",
    "test_v23_usb_battmgr_qmp_host.py",
    "test_p1_t124_host.py",
    "test_gpu_g9_host.py",
    "test_gpu_g11_host.py",
    "test_gpu_hang_selfheal_host.py",
    "test_gpu_opt_g1_host.py",
    "test_gpu_boost_t130_host.py",
    "test_gpu_anti_hitch_g8_host.py",
    "test_fb_m2_t132v5_host.py",
    "test_fan_t129_host.py",
    "test_cc_fan_host.py",
    "test_turnip_redwood_g1_host.py",
    "test_metal_plugin_g1_host.py",
    "test_gpu_g4_host.py",
    "test_gpu_g20_v58_host.py",
    "test_gpu_g20r2_v58_host.py",
    "test_gpu_g20r3_v58_host.py",
    "test_cam_gdsc_host.py",
    "test_spectra_t141_host.py",
    "test_cam_t126_host.py",
    "test_cam3ad_t151_host.py",
    "test_cam_native_n1b_n2_host.py",
    "test_af_t153_host.py",
    "test_cam_ofehwl_host.py",
    "test_cam_ipehwl_host.py",
    "test_cam_spectra_exec_host.py",
    "test_cam_m2_dynamic_cdm_host.py",
    "test_cam_m3_m4_fusion_host.py",
    "test_cam_m3_udc_dehaze_rpc_host.py",
    "test_cam_v58_r31a_pxfer_host.py",
    "test_cam_v58_video_hdr_eis_host.py",
    "test_cam_v58_portrait_host.py",
    "test_cam_v58_isz2x_host.py",
    "test_iris_t135_host.py",
    "test_iris_venc_host.py",
    "test_iris_vdec_host.py",
    "test_cam_video_slomo_host.py",
    "test_cam_multicam_modes_host.py",
    "test_bt_host.py",
    "test_audio_adv_host.py",
    "test_audiomxd_stub_host.py",
    "test_usb_drd_xhci_host.py",
    "test_nfc_nci_host.py",
    "test_gps_host.py",
    "test_fingerprint_host.py",
    "test_fp_persona_host.py",
    "test_keystore_passcode_host.py",
    "test_acm_passcode_host.py",
    "test_bio_face_host.py",
    "test_bb_efs_host.py",
    "test_mpss_m1_host.py",
    "test_mpss_m2_host.py",
    "test_bb_m3_host.py",
    "test_ipa_v55_host.py",
    "test_ipsec_3des_host.py",
    "test_voice_audio_m7_host.py",
    "test_store26_host.py",
    "test_ne26_host.py",
    "test_dualboot_v9_host.py",
    "test_dualboot_v10_host.py",
    "test_eval_iq_host.py",
    "test_wifi_v16_ath12k_host.py",
    "test_wifi_apple80211_host.py",
    "test_power_ufs_t127_host.py",
    "test_xpc_sink_host.py",
    "test_usb_mtp_host.py",
    "test_usb_ncm_host.py",
    "test_cam_exp_shadow_host.py",
    "test_cam_v56_m3_client_host.py",
    "test_fairplay_fpdec_host.py",
    "test_fpdec_hardening_host.py",
    "test_fp_f2_host.py",
    "test_sensors_compass_arkit_host.py",
    "test_sensors_host.py",
})

# Auto-enroll naming prefixes into core tier so future Wave suites are immediately covered
# by `--tier core` without manual list drift.
AUTO_CORE_PREFIXES = (
    "test_sysopt_wave",
    "test_sysopt_v5",
    "test_sysopt_v6",
    "test_wifi_wcn7860",
    "test_effaceable_",
    "test_cam_udc_",
)


@dataclasses.dataclass(frozen=True)
class SuiteSpec:
    rel_path: str
    name: str
    subsystem: str
    tier: str
    needs_repo_arg: bool


def classify_subsystem(rel_path: str) -> str:
    low = rel_path.lower()
    name = Path(rel_path).name.lower()
    if low.startswith("dualboot/"):
        return "dualboot"
    if low.startswith("scripts/gpu2/") or "_gpu_" in name or "metallib" in name:
        return "gpu"
    if low.startswith("scripts/cam_eval/") or any(k in name for k in ("_cam", "spectra", "af_t153", "iris_", "vision_mrc", "udc_", "avc26")):
        return "cam"
    if any(k in name for k in ("_bb_", "mpss", "ipa_v55", "ipsec_", "commcenter", "voice_audio")):
        return "bb"
    if any(k in name for k in ("keystore", "acm_", "bio_", "fingerprint", "fp_f2", "fp_enroll", "gps_", "location_", "sensors_", "effaceable", "sep_")):
        return "bio"
    if any(k in name for k in ("_bt_", "btaudio", "audio_", "audiomxd", "hearing_mode")):
        return "bt"
    if any(k in name for k in ("usb", "nfc_", "battmgr", "battery_telemetry", "battery_bypass", "haptic", "bl_haptic")):
        return "usb"
    if any(k in name for k in ("store26", "store_switch", "ne26", "fp_persona", "fairplay_", "fpdec_", "jb_t114", "poster_", "settings_", "cjk_")):
        return "store"
    if any(k in name for k in ("sysopt", "fb_", "wifi_", "wcn7860", "fan_", "ufs_", "hfs_", "xpc_sink", "hotd_", "shutdown", "bright_power", "power_ufs", "rpmh_", "touch_", "hid_", "pack_trial", "periph_", "system_full", "t109_", "p0_t123", "p1_t124", "b1_anim", "swift_clock", "display_parity", "therm_bg_parity", "game_pace", "shoulder_trigger", "timebase_compat", "thp_gsi", "thpd", "hakios_scm")):
        return "sysopt"
    return "other"


def classify_tier(name: str) -> str:
    if name in FAST_TIER_SUITES:
        return "fast"
    if name in CORE_TIER_SUITES or name.startswith(AUTO_CORE_PREFIXES):
        return "core"
    return "full"


def discover_suites(repo: Path) -> list[SuiteSpec]:
    suites: list[SuiteSpec] = []
    seen: set[str] = set()
    for rel_dir in SEARCH_DIRS:
        d = repo / rel_dir
        if not d.is_dir():
            continue
        for p in sorted(d.glob("test_*.py")):
            if not p.is_file():
                continue
            rel = str(p.relative_to(repo)).replace("\\", "/")
            if rel in seen:
                continue
            seen.add(rel)
            suites.append(
                SuiteSpec(
                    rel_path=rel,
                    name=p.name,
                    subsystem=classify_subsystem(rel),
                    tier=classify_tier(p.name),
                    needs_repo_arg=(p.name in SUITES_EXPECTING_REPO_ARG),
                )
            )
    return suites


def filter_suites(
    suites: list[SuiteSpec],
    tier: str = "full",
    subsystem: str = "all",
    include_patterns: list[str] | None = None,
    exclude_patterns: list[str] | None = None,
) -> list[SuiteSpec]:
    tier_rank = {"fast": 0, "core": 1, "full": 2}
    max_rank = tier_rank[tier]
    out: list[SuiteSpec] = []
    for s in suites:
        if tier_rank[s.tier] > max_rank:
            continue
        if subsystem != "all" and s.subsystem != subsystem:
            continue
        if include_patterns:
            if not any(
                fnmatch.fnmatch(s.name, pat) or fnmatch.fnmatch(s.rel_path, pat) or pat in s.rel_path
                for pat in include_patterns
            ):
                continue
        if exclude_patterns:
            if any(
                fnmatch.fnmatch(s.name, pat) or fnmatch.fnmatch(s.rel_path, pat) or pat in s.rel_path
                for pat in exclude_patterns
            ):
                continue
        out.append(s)
    return out


def build_suite_env(repo: Path, work_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.pop("HOST_CC", None)
    env.pop("CC", None)
    if os.name == "posix":
        # Keep /usr/bin first so host clang/gcc is never shadowed by cross-compilers,
        # while exposing fallback llvm-objdump/llvm-nm shims for shadow-compile suites.
        tool_bin = work_dir / "toolbin"
        tool_bin.mkdir(parents=True, exist_ok=True)
        for tool, candidates in (
            ("llvm-objdump", ("/usr/bin/llvm-objdump", "/opt/unixnu-linux/llvm/bin/llvm-objdump", "/usr/bin/llvm-objdump-18", "/usr/bin/llvm-objdump-17")),
            ("llvm-nm", ("/usr/bin/llvm-nm", "/opt/unixnu-linux/llvm/bin/llvm-nm", "/usr/bin/llvm-nm-18", "/usr/bin/llvm-nm-17")),
        ):
            dst = tool_bin / tool
            if not dst.exists():
                for cand in candidates:
                    if os.path.isfile(cand):
                        try:
                            os.symlink(cand, dst)
                        except OSError:
                            pass
                        break
        path_parts = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", str(tool_bin)]
        if os.path.isdir("/opt/unixnu-linux/llvm/bin"):
            path_parts.append("/opt/unixnu-linux/llvm/bin")
        env["PATH"] = ":".join(path_parts)
    env["OUT_DIR"] = str(work_dir / "out")
    env["CAM_N1B_N2_WORK"] = str(work_dir / "cam_n1b_n2")
    (work_dir / "out").mkdir(parents=True, exist_ok=True)
    (work_dir / "cam_n1b_n2").mkdir(parents=True, exist_ok=True)

    ro_base = Path(env.get("HAKIOS_XNU_BASE") or "/root/hakios-nx789j")
    if ro_base.is_dir():
        env.setdefault("HAKIOS_XNU_BASE", str(ro_base))
        spg3 = ro_base / "tmp_test/stage2_trial154_root/fw/spectra_golden_p3.bin"
        if spg3.is_file():
            env.setdefault("SPECTRA_SPG3_BIN", str(spg3))
        iris_mbn = ro_base / "tmp_test/stage2_trial154_root/fw/vpu35_4v.mbn"
        if iris_mbn.is_file():
            env.setdefault("IRIS_STOCK_MBN", str(iris_mbn))
        tuned = ro_base / "stock_re_full/com.zte.tuned.zte_ov50e40_aston.bin"
        if tuned.is_file():
            env.setdefault("CAM3AD_TUNED_BIN", str(tuned))
    return env


def detect_missing_mounts(suite_path: Path) -> list[str]:
    try:
        txt = suite_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    missing = []
    for drv in sorted(set(re.findall(r"/mnt/([a-z])/", txt))):
        mp = Path(f"/mnt/{drv}")
        if not mp.is_dir():
            missing.append(str(mp))
    return missing


def run_one_suite(
    repo: Path,
    suite: SuiteSpec,
    timeout_s: int,
    work_root: Path,
    skip_unmounted: bool = False,
) -> dict[str, Any]:
    suite_path = repo / suite.rel_path
    if skip_unmounted:
        missing = detect_missing_mounts(suite_path)
        if missing:
            return {
                "suite": suite.rel_path,
                "name": suite.name,
                "subsystem": suite.subsystem,
                "tier": suite.tier,
                "status": "skipped",
                "rc": 0,
                "elapsed_ms": 0,
                "tail": f"missing_mount: {', '.join(missing)}",
            }

    suite_work = work_root / suite.name.replace(".py", "")
    suite_work.mkdir(parents=True, exist_ok=True)
    env = build_suite_env(repo, suite_work)
    cmd = [sys.executable, str(suite_path)]
    if suite.needs_repo_arg:
        cmd.append(str(repo))

    t0 = time.monotonic()
    status = "pass"
    rc = 0
    tail = ""
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        rc = proc.returncode
        combined = (proc.stdout + "\n" + proc.stderr).strip().splitlines()
        if rc != 0:
            status = "fail"
            tail = " | ".join(combined[-4:]) if combined else f"exit code {rc}"
        else:
            tail = combined[-1] if combined else "OK"
    except subprocess.TimeoutExpired as exc:
        status = "timeout"
        rc = 124
        tail = f"timeout after {timeout_s}s ({exc.cmd[1] if exc.cmd else suite.name})"
    except Exception as exc:
        status = "error"
        rc = 125
        tail = f"runner exception: {exc}"
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    shutil.rmtree(suite_work, ignore_errors=True)
    return {
        "suite": suite.rel_path,
        "name": suite.name,
        "subsystem": suite.subsystem,
        "tier": suite.tier,
        "status": status,
        "rc": rc,
        "elapsed_ms": elapsed_ms,
        "tail": tail[:260],
    }


def git_short_rev(repo: Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return "unknown"


def _run_with_optional_flock(flock_path: str | None, fn):
    if not flock_path or os.name != "posix":
        return fn()
    import fcntl

    lock_f = open(flock_path, "a+")
    try:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        return fn()
    finally:
        try:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)
        finally:
            lock_f.close()


def main(argv: list[str] | None = None) -> int:
    default_repo = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description="Unified host regression runner for nx789j-hakios-sysopt")
    ap.add_argument("--repo", type=Path, default=default_repo, help="Repository root path")
    ap.add_argument("--tier", choices=("fast", "core", "full"), default="full", help="Suite tier (default: full)")
    ap.add_argument("--fast", action="store_true", help="Shorthand for --tier fast")
    ap.add_argument("--full", action="store_true", help="Shorthand for --tier full")
    ap.add_argument(
        "--subsystem",
        choices=("all", "sysopt", "cam", "gpu", "bb", "bio", "bt", "usb", "store", "dualboot", "other"),
        default="all",
        help="Filter by subsystem",
    )
    ap.add_argument("--filter", dest="filters", action="append", default=[], help="Include glob/substring (repeatable)")
    ap.add_argument("--exclude", dest="excludes", action="append", default=[], help="Exclude glob/substring (repeatable)")
    ap.add_argument("--jobs", type=int, default=1, help="Parallel worker threads (default: 1; cap <=2 on xiaoxin)")
    ap.add_argument("--timeout", type=int, default=180, help="Per-suite timeout in seconds (default: 180)")
    ap.add_argument("--flock", default=None, help="Optional Linux lockfile path (e.g. /tmp/xiaoxin_heavy_build.lock)")
    ap.add_argument("--json", dest="json_out", type=Path, default=None, help="Write JSON summary report to path")
    ap.add_argument("--list", action="store_true", help="List selected suites and exit without executing")
    ap.add_argument("--skip-unmounted", action="store_true", help="Skip suites hardcoding unmounted /mnt/<drv>/ paths")
    ap.add_argument("--fail-fast", action="store_true", help="Stop scheduling remaining suites after first failure")
    args = ap.parse_args(argv)

    tier = "fast" if args.fast else ("full" if args.full else args.tier)
    repo = args.repo.resolve()
    discovered = discover_suites(repo)
    selected = filter_suites(
        discovered,
        tier=tier,
        subsystem=args.subsystem,
        include_patterns=args.filters,
        exclude_patterns=args.excludes,
    )

    if args.list:
        by_sub: dict[str, int] = {}
        by_tier: dict[str, int] = {}
        for s in selected:
            by_sub[s.subsystem] = by_sub.get(s.subsystem, 0) + 1
            by_tier[s.tier] = by_tier.get(s.tier, 0) + 1
            print(f"[{s.tier:4s}] [{s.subsystem:8s}] {s.rel_path}")
        summary = {
            "repo": str(repo),
            "git_rev": git_short_rev(repo),
            "discovered_total": len(discovered),
            "selected_total": len(selected),
            "tier": tier,
            "subsystem": args.subsystem,
            "by_subsystem": dict(sorted(by_sub.items())),
            "by_tier": dict(sorted(by_tier.items())),
            "suites": [dataclasses.asdict(s) for s in selected],
        }
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(f"DISCOVERED={len(discovered)} SELECTED={len(selected)} TIER={tier} SUBSYSTEM={args.subsystem}")
        return 0

    if not selected:
        print("ERROR: zero suites matched filters", file=sys.stderr)
        return 2

    jobs = max(1, min(args.jobs, 4))

    def _exec() -> int:
        t_start = time.monotonic()
        results: list[dict[str, Any]] = []
        aborted = False
        with tempfile.TemporaryDirectory(prefix="hakios-host-runner-") as td:
            work_root = Path(td)
            print(
                f"=== Unified Host Regression Runner: repo={repo} rev={git_short_rev(repo)} "
                f"tier={tier} subsystem={args.subsystem} selected={len(selected)}/{len(discovered)} jobs={jobs} ==="
            )
            if jobs == 1:
                for idx, s in enumerate(selected, 1):
                    r = run_one_suite(repo, s, args.timeout, work_root, args.skip_unmounted)
                    results.append(r)
                    tag = r["status"].upper()
                    print(f"  [{idx:3d}/{len(selected):3d}] {tag:7s} {r['elapsed_ms']:6d}ms  {s.rel_path}")
                    if r["status"] not in ("pass", "skipped"):
                        print(f"            detail: {r['tail']}")
                        if args.fail_fast:
                            aborted = True
                            break
            else:
                with ThreadPoolExecutor(max_workers=jobs) as pool:
                    futs = {
                        pool.submit(run_one_suite, repo, s, args.timeout, work_root, args.skip_unmounted): s
                        for s in selected
                    }
                    done_n = 0
                    for fut in as_completed(futs):
                        done_n += 1
                        r = fut.result()
                        results.append(r)
                        tag = r["status"].upper()
                        print(f"  [{done_n:3d}/{len(selected):3d}] {tag:7s} {r['elapsed_ms']:6d}ms  {r['suite']}")
                        if r["status"] not in ("pass", "skipped"):
                            print(f"            detail: {r['tail']}")
                            if args.fail_fast:
                                aborted = True
                                for rem in futs:
                                    rem.cancel()
                                break

        results.sort(key=lambda x: x["suite"])
        total_ms = int((time.monotonic() - t_start) * 1000)
        passed = sum(1 for r in results if r["status"] == "pass")
        skipped = sum(1 for r in results if r["status"] == "skipped")
        failed = sum(1 for r in results if r["status"] not in ("pass", "skipped"))
        report = {
            "repo": str(repo),
            "git_rev": git_short_rev(repo),
            "tier": tier,
            "subsystem": args.subsystem,
            "discovered_total": len(discovered),
            "selected_total": len(selected),
            "executed_total": len(results),
            "passed": passed,
            "skipped": skipped,
            "failed": failed,
            "aborted_fail_fast": aborted,
            "total_elapsed_ms": total_ms,
            "failed_suites": [r["suite"] for r in results if r["status"] not in ("pass", "skipped")],
            "skipped_suites": [r["suite"] for r in results if r["status"] == "skipped"],
            "results": results,
        }
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(
            f"=== RUNNER SUMMARY: passed={passed}/{len(results)} skipped={skipped} failed={failed} "
            f"discovered={len(discovered)} elapsed={total_ms/1000.0:.2f}s ==="
        )
        return 0 if failed == 0 else 1

    return _run_with_optional_flock(args.flock, _exec)


if __name__ == "__main__":
    raise SystemExit(main())
