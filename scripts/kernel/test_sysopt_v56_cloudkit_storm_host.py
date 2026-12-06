#!/usr/bin/env python3
"""Host verification suite for NX789J v56 CloudKit 4097 / DASD Charging Storm Remediation (#843).

Verifies `scripts/pack/sysopt_rootfs_patch.py`:
  1. Pure LF (CR=0), zero forbidden tokens, Python AST parse, backward-compatibility invariants
     (`len(NONCORE_APS_PRUNE_FILES) == 16`, `patch_homed_plist`, `patch_strip_noncore_aps_plist`).
  2. Unit tests for all v56 LaunchDaemon policies:
     - `patch_disable_cloudkit_storm_plist`: double-barrier disable (`Disabled=True`, `RunAtLoad=False`,
       `MachServices` & all event/timer triggers stripped), idempotency, and hard refusal on EVERY
       protected core daemon (App Store, Settings, Camera, Push/Sign-In, Location, Sharing, Spotlight,
       Telephony, Audio, Redwood).
     - `patch_strip_noncore_aps_plist`: strips both `*.aps` AND `*-idswake` / `*.alloy.*` wakeups
       while preserving local XPC services (e.g. `familycircled.settings`), `ThrottleInterval=60`.
     - `patch_searchd_plist`: preserves all 7 foreground Spotlight MachServices, strips ONLY
       `com.apple.searchd.background`, enforces `RunAtLoad=False`, `ThrottleInterval=60`, `ExitTimeOut=5`.
     - `patch_dasd_plist`: `throttle` (default: preserves `com.apple.duetactivityscheduler` +
       `com.apple.dasd.end-prewarm` AND `PublishesEvents: com.apple.bg.system.task`, demotes
       `ProcessType=Adaptive`, keeps iOS-valid `LowPriorityIO=True`, strips fatal macOS-only
       `LowPriorityBackgroundIO` and dead no-op `Nice`), `stock` (rollback), and `disable` (opt-in).
  3. End-to-end directory apply + audit + idempotency + rollback tests on synthetic AND (when on
     xiaoxin) an isolated read-only copy of the real 468-plist `stage2_trial154_root/LaunchDaemons`,
     asserting 0 MachService collisions, 0 respawn risks, all 13 storm daemons disabled, and ALL 7
     sacred core subsystems intact.
"""
from __future__ import annotations

import ast
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
SRP_PATH = REPO / "scripts/pack/sysopt_rootfs_patch.py"
SELF_PATH = Path(__file__).resolve()

sys.path.insert(0, str(SRP_PATH.parent))
import sysopt_rootfs_patch as srp  # noqa: E402


# Core subsystems that must NEVER be disabled or stripped of their core MachServices
SACRED_CORE_PLISTS = (
    # App Store
    "com.apple.appstored.plist",
    "com.apple.amsaccountsd.plist",
    "com.apple.amsengagementd.plist",
    "com.apple.itunesstored.plist",
    "com.apple.storekitd.plist",
    "com.apple.jetpackassetd.plist",
    # Auth / Push / Settings
    "com.apple.accountsd.plist",
    "com.apple.appleaccountd.plist",
    "com.apple.apsd.plist",
    "com.apple.securityd.plist",
    "com.apple.imagent.plist",
    "com.apple.wifid.plist",
    "com.apple.bluetoothd.plist",
    "com.apple.nehelper-embedded.plist",
    # Camera / Media
    "com.apple.cameracaptured.plist",
    "com.apple.assetsd.plist",
    "com.apple.audiomxd.plist",
    # Location / Maps core
    "com.apple.locationd.plist",
    "com.apple.geod.plist",
    "com.apple.navd.plist",
    # Sharing / Files
    "com.apple.FileProvider.plist",
    "com.apple.quicklook.ThumbnailsAgent.plist",
    # Spotlight core
    "com.apple.searchd.plist",
    "com.apple.parsecd.plist",
    # System / UI / Scheduler / Sink
    "com.apple.SpringBoard.plist",
    "com.apple.backboardd.plist",
    "com.apple.runningboardd.plist",
    "com.apple.dasd.plist",
    "com.apple.nsurlsessiond.plist",
    "com.redwood.xpc-sink.plist",
)


def test_static_and_compat() -> None:
    forbidden = b"anni" + b"bale"
    for p in (SRP_PATH, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token found in {p}"
    ast.parse(SRP_PATH.read_text(encoding="utf-8"), filename=str(SRP_PATH))

    # Preserve exact v50 test_store26_host.py compatibility
    assert len(srp.NONCORE_APS_PRUNE_FILES) == 16
    assert len(srp.CLOUDKIT_STORM_DISABLE_FILES) == 13
    assert len(srp.CLOUDKIT_STORM_DISABLE_LABELS) == 13
    assert not (srp.CLOUDKIT_STORM_DISABLE_LABELS & srp.PROTECTED_CORE_DAEMON_LABELS), (
        "CLOUDKIT_STORM_DISABLE_LABELS overlaps PROTECTED_CORE_DAEMON_LABELS!"
    )
    print("  [1/4] Static LF=clean, AST, branding & v50/v56 disjointness PASS")


def test_unit_policies() -> None:
    # 1. Double-barrier disable + idempotency
    homed_raw = plistlib.dumps({
        "Label": "com.apple.homed",
        "ProgramArguments": ["/System/Library/PrivateFrameworks/HomeKitDaemon.framework/Support/homed"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "PublishesEvents": {"com.apple.HMModernMessaging.launch": {"RequireTrusted": True}},
        "LaunchEvents": {"com.apple.bg.system.task": {"t": {}}},
        "BackgroundTasks": {"t": {}},
        "AppIntents": {"MetadataAbsolutePaths": ["/a"]},
        "MachServices": {
            "com.apple.homed.xpc": True,
            "com.apple.aps.homekit": True,
            "com.apple.private.alloy.home-idswake": True,
        },
        "UserName": "mobile",
    }, fmt=plistlib.FMT_XML)
    dis_b, dis_rep = srp.patch_disable_cloudkit_storm_plist(homed_raw)
    dis_d = plistlib.loads(dis_b)
    assert dis_d["Disabled"] is True
    assert dis_d["RunAtLoad"] is False
    for k in ("MachServices", "KeepAlive", "LaunchEvents", "PublishesEvents", "BackgroundTasks", "AppIntents"):
        assert k not in dis_d, f"key {k} leaked after disable"
    assert dis_rep["mach_services_removed"] == 3
    dis_b2, dis_rep2 = srp.patch_disable_cloudkit_storm_plist(dis_b)
    assert dis_b2 == dis_b and dis_rep2["mach_services_removed"] == 0

    # 2. Hard safety refusal on EVERY protected core daemon + Redwood daemons
    for protected in sorted(srp.PROTECTED_CORE_DAEMON_LABELS) + ["com.redwood.cam3ad", "com.redwood.xpc-sink"]:
        raw = plistlib.dumps({"Label": protected, "MachServices": {f"{protected}.xpc": True}})
        try:
            srp.patch_disable_cloudkit_storm_plist(raw)
            raise RuntimeError(f"FAIL: protected daemon {protected} was allowed to be disabled!")
        except AssertionError:
            pass

    # 3. Upgraded non-core APS + -idswake prune preserves local XPC (e.g. familycircled)
    fc_raw = plistlib.dumps({
        "Label": "com.apple.familycircled",
        "MachServices": {
            "com.apple.aps.family": True,
            "com.apple.private.alloy.familycircle-idswake": True,
            "com.apple.familycircle.agent": True,
            "com.apple.familycircled.settings": True,
        },
    })
    fc_b, fc_rep = srp.patch_strip_noncore_aps_plist(fc_raw)
    fc_d = plistlib.loads(fc_b)
    assert fc_rep["removed_aps"] == ["com.apple.aps.family"]
    assert fc_rep["removed_idswake"] == ["com.apple.private.alloy.familycircle-idswake"]
    assert sorted(fc_d["MachServices"].keys()) == [
        "com.apple.familycircle.agent",
        "com.apple.familycircled.settings",
    ]
    assert fc_d["ThrottleInterval"] == 60 and fc_d["EnablePressuredExit"] is True

    # 4. searchd surgical sanitization (keeps Spotlight foreground, strips .background only)
    searchd_raw = plistlib.dumps({
        "Label": "com.apple.searchd",
        "ProgramArguments": ["/System/Library/PrivateFrameworks/Search.framework/searchd"],
        "EnablePressuredExit": True,
        "EnableTransactions": True,
        "LaunchEvents": {"com.apple.bg.system.task": {"x": {}}},
        "MachServices": {
            "com.apple.MobileAsset.SpotlightResources": True,
            "com.apple.searchd": True,
            "com.apple.searchd.background": True,
            "com.apple.searchd.cachedelete": True,
            "com.apple.searchd.personaobserver": True,
            "com.apple.spotlight.IndexAgent": True,
            "com.apple.spotlight.IndexDelegateAgent": True,
            "com.apple.spotlight.SearchAgent": True,
        },
        "UserName": "mobile",
    })
    sd_b, sd_rep = srp.patch_searchd_plist(searchd_raw)
    sd_d = plistlib.loads(sd_b)
    assert sd_d.get("Disabled") is not True
    assert sd_d["RunAtLoad"] is False and sd_d["ThrottleInterval"] == 60 and sd_d["ExitTimeOut"] == 5
    assert "LaunchEvents" not in sd_d
    assert "com.apple.searchd.background" not in sd_d["MachServices"]
    assert sd_rep["mach_services_kept"] == 7 and sd_rep["dropped_services"] == ["com.apple.searchd.background"]
    for req in srp.SEARCHD_REQUIRED_MACH_SERVICES:
        assert req in sd_d["MachServices"]
    assert srp.patch_searchd_plist(sd_b)[0] == sd_b

    # 5. dasd hardening: throttle (default), self-heal legacy v56, stock (rollback), disable (opt-in A/B)
    dasd_raw = plistlib.dumps({
        "Label": "com.apple.dasd",
        "Program": "/usr/libexec/dasd",
        "EnablePressuredExit": True,
        "EnableTransactions": True,
        "ProcessType": "Interactive",
        "PublishesEvents": "com.apple.bg.system.task",
        "MachServices": {
            "com.apple.dasd.end-prewarm": True,
            "com.apple.duetactivityscheduler": True,
        },
        "UserName": "mobile",
    })
    d_thr_b, d_thr_rep = srp.patch_dasd_plist(dasd_raw, mode="throttle")
    d_thr = plistlib.loads(d_thr_b)
    assert d_thr.get("Disabled") is not True
    assert d_thr["ProcessType"] == "Adaptive"
    assert d_thr["LowPriorityIO"] is True
    assert "LowPriorityBackgroundIO" not in d_thr
    assert "Nice" not in d_thr
    assert d_thr["PublishesEvents"] == "com.apple.bg.system.task"
    assert d_thr["RunAtLoad"] is False and d_thr["ThrottleInterval"] == 60
    assert sorted(d_thr["MachServices"].keys()) == [
        "com.apple.dasd.end-prewarm",
        "com.apple.duetactivityscheduler",
    ]
    assert d_thr_rep["mach_services_kept"] == 2
    assert d_thr_rep["low_priority_background_io"] is False
    assert d_thr_rep["publishes_events"] == "com.apple.bg.system.task"
    assert srp.patch_dasd_plist(d_thr_b, mode="throttle")[0] == d_thr_b

    # 5b. Self-heal regression: legacy v56-broken dasd plist (LowPriorityBackgroundIO=True,
    #     Nice=10, ProcessType=Background, missing PublishesEvents) MUST heal byte-identically!
    dasd_legacy_v56 = plistlib.dumps({
        "Label": "com.apple.dasd",
        "Program": "/usr/libexec/dasd",
        "EnablePressuredExit": True,
        "EnableTransactions": True,
        "ProcessType": "Background",
        "Nice": 10,
        "LowPriorityIO": True,
        "LowPriorityBackgroundIO": True,
        "RunAtLoad": False,
        "ThrottleInterval": 60,
        "ExitTimeOut": 5,
        "MachServices": {
            "com.apple.dasd.end-prewarm": True,
            "com.apple.duetactivityscheduler": True,
        },
        "UserName": "mobile",
    })
    d_healed_b, d_healed_rep = srp.patch_dasd_plist(dasd_legacy_v56, mode="throttle")
    assert d_healed_b == d_thr_b, "Self-healed legacy v56 dasd plist did not match canonical throttle output"
    assert "LowPriorityBackgroundIO" in d_healed_rep["removed_keys"]
    assert "Nice" in d_healed_rep["removed_keys"]

    d_stk_b, d_stk_rep = srp.patch_dasd_plist(dasd_raw, mode="stock")
    assert d_stk_b == dasd_raw and d_stk_rep["mode"] == "stock"

    d_dis_b, d_dis_rep = srp.patch_dasd_plist(dasd_raw, mode="disable")
    d_dis = plistlib.loads(d_dis_b)
    assert d_dis["Disabled"] is True and "MachServices" not in d_dis and "PublishesEvents" not in d_dis
    assert d_dis_rep["mach_services_kept"] == 0

    print("  [2/4] Unit policies (double-barrier disable, protected guard, APS+IDS, searchd, dasd) PASS")


def test_synthetic_rollback_and_audit() -> None:
    with tempfile.TemporaryDirectory(prefix="v56-ck-synth-") as td_s:
        ld = Path(td_s)
        (ld / "com.apple.homed.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.homed",
            "MachServices": {"com.apple.homed.xpc": True, "com.apple.aps.homekit": True},
        }))
        (ld / "com.apple.dasd.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.dasd",
            "ProcessType": "Interactive",
            "PublishesEvents": "com.apple.bg.system.task",
            "MachServices": {"com.apple.duetactivityscheduler": True, "com.apple.dasd.end-prewarm": True},
        }))
        (ld / "com.apple.searchd.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.searchd",
            "MachServices": {
                "com.apple.searchd": True,
                "com.apple.searchd.background": True,
                "com.apple.spotlight.SearchAgent": True,
                "com.apple.spotlight.IndexAgent": True,
                "com.apple.spotlight.IndexDelegateAgent": True,
            },
        }))

        # Pre-patch audit MUST catch Interactive dasd & searchd.background!
        pre_aud = srp.audit_launch_daemons_dir(ld)
        pre_labels = {r.get("label") for r in pre_aud["respawn_risks"]}
        assert "com.apple.dasd" in pre_labels and "com.apple.searchd" in pre_labels

        # Audit MUST catch BOTH fatal LowPriorityBackgroundIO (globally) AND missing dasd PublishesEvents!
        with tempfile.TemporaryDirectory(prefix="v58-dasd-hazard-") as td_haz:
            hz = Path(td_haz)
            (hz / "com.apple.dasd.plist").write_bytes(plistlib.dumps({
                "Label": "com.apple.dasd",
                "ProcessType": "Background",
                "LowPriorityBackgroundIO": True,
                "MachServices": {"com.apple.duetactivityscheduler": True, "com.apple.dasd.end-prewarm": True},
            }))
            (hz / "com.apple.someagent.plist").write_bytes(plistlib.dumps({
                "Label": "com.apple.someagent",
                "LowPriorityBackgroundIO": True,
            }))
            haz_aud = srp.audit_launch_daemons_dir(hz)
            haz_pairs = {(r.get("label"), r.get("reason")) for r in haz_aud["respawn_risks"]}
            assert ("com.apple.dasd", "ios_fatal_low_priority_background_io") in haz_pairs
            assert ("com.apple.dasd", "dasd_missing_publishes_events_risk") in haz_pairs
            assert ("com.apple.someagent", "ios_fatal_low_priority_background_io") in haz_pairs

        # Test rollback mode: off/stock/off leaves files untouched
        orig_homed = (ld / "com.apple.homed.plist").read_bytes()
        orig_dasd = (ld / "com.apple.dasd.plist").read_bytes()
        orig_searchd = (ld / "com.apple.searchd.plist").read_bytes()
        rep_off = srp.apply_to_launch_daemons_dir(
            ld, cloudkit_storm_mode="off", dasd_mode="stock", searchd_mode="off", dry_run=False
        )
        assert (ld / "com.apple.homed.plist").read_bytes() == orig_homed
        assert (ld / "com.apple.dasd.plist").read_bytes() == orig_dasd
        assert (ld / "com.apple.searchd.plist").read_bytes() == orig_searchd
        assert rep_off["cloudkit_storm_disabled"] == {}

        # Test default v56 mode -> 0 collisions, 0 respawn risks, idempotent
        rep_on = srp.apply_to_launch_daemons_dir(ld, dry_run=False)
        assert rep_on["audit"]["mach_collisions"] == {}
        assert rep_on["audit"]["respawn_risks"] == []
        assert "com.apple.homed" in rep_on["audit"]["cloudkit_storm_disabled"]

        snap_homed = (ld / "com.apple.homed.plist").read_bytes()
        snap_dasd = (ld / "com.apple.dasd.plist").read_bytes()
        snap_searchd = (ld / "com.apple.searchd.plist").read_bytes()
        rep_on2 = srp.apply_to_launch_daemons_dir(ld, dry_run=False)
        assert (ld / "com.apple.homed.plist").read_bytes() == snap_homed
        assert (ld / "com.apple.dasd.plist").read_bytes() == snap_dasd
        assert (ld / "com.apple.searchd.plist").read_bytes() == snap_searchd
        assert rep_on2["audit"]["respawn_risks"] == []

    print("  [3/4] Synthetic audit, 1-flag rollback & idempotency PASS")


def test_real_stage2_468_plists() -> None:
    real_ld = Path("/root/hakios-nx789j/tmp_test/stage2_trial154_root/LaunchDaemons")
    if not real_ld.is_dir():
        print("  [4/4] Real stage2_trial154_root/LaunchDaemons not present on this host (skipped)")
        return

    with tempfile.TemporaryDirectory(prefix="v56-ck-real468-") as td_s:
        ld = Path(td_s) / "LaunchDaemons"
        shutil.copytree(real_ld, ld)

        rep1 = srp.apply_to_launch_daemons_dir(ld, bt_mode="on-demand", dry_run=False)
        assert rep1["audit"]["mach_collisions"] == {}, f"collisions: {rep1['audit']['mach_collisions']}"
        assert rep1["audit"]["respawn_risks"] == [], f"risks: {rep1['audit']['respawn_risks']}"
        assert len(rep1["cloudkit_storm_disabled"]) == 13, (
            f"Expected all 13 storm daemons disabled, got {len(rep1['cloudkit_storm_disabled'])}"
        )
        assert len(rep1["audit"]["cloudkit_storm_disabled"]) == 13

        # Verify CLI --verify-only returns 0
        rc = srp.main(["--launch-daemons-dir", str(ld), "--verify-only"])
        assert rc == 0, f"--verify-only returned {rc}"

        # Verify ALL 13 storm daemons have double-barrier Disabled=True & no MachServices
        for fn in srp.CLOUDKIT_STORM_DISABLE_FILES:
            d = plistlib.loads((ld / fn).read_bytes())
            assert d.get("Disabled") is True, f"{fn} not Disabled"
            assert d.get("RunAtLoad") is False, f"{fn} RunAtLoad != False"
            assert "MachServices" not in d, f"{fn} still has MachServices"

        # Verify ALL remaining non-core APS-pruned daemons have 0 .aps and 0 -idswake
        for fn in rep1["noncore_aps_pruned"]:
            d = plistlib.loads((ld / fn).read_bytes())
            assert d.get("Disabled") is not True
            ms = d.get("MachServices") or {}
            assert len(ms) >= 1
            for svc in ms:
                assert not srp._is_aps_mach_service(svc), f"{fn} leaked APS {svc}"
                assert not srp._is_idswake_mach_service(svc), f"{fn} leaked idswake {svc}"

        # Verify dasd & searchd exact state
        dasd = plistlib.loads((ld / "com.apple.dasd.plist").read_bytes())
        assert dasd.get("Disabled") is not True and dasd["ProcessType"] == "Adaptive"
        assert dasd["LowPriorityIO"] is True
        assert "LowPriorityBackgroundIO" not in dasd and "Nice" not in dasd
        assert dasd["PublishesEvents"] == "com.apple.bg.system.task"
        assert sorted(dasd["MachServices"].keys()) == [
            "com.apple.dasd.end-prewarm",
            "com.apple.duetactivityscheduler",
        ]
        # Verify ZERO of all 468 plists carry iOS-fatal LowPriorityBackgroundIO
        for p_all in sorted(ld.glob("*.plist")):
            if p_all.name == "com.apple.jetsamproperties.V53.plist":
                continue
            d_all = plistlib.loads(p_all.read_bytes())
            if isinstance(d_all, dict) and d_all.get("Disabled") is not True:
                assert not d_all.get("LowPriorityBackgroundIO"), f"{p_all.name} carries fatal LowPriorityBackgroundIO"
        searchd = plistlib.loads((ld / "com.apple.searchd.plist").read_bytes())
        assert searchd.get("Disabled") is not True
        assert "com.apple.searchd.background" not in searchd["MachServices"]
        assert len(searchd["MachServices"]) == 7

        # Verify EVERY SINGLE ONE of the 7 Sacred Core subsystems remains ACTIVE & intact!
        for fn in SACRED_CORE_PLISTS:
            p = ld / fn
            assert p.is_file(), f"Missing core plist {fn}"
            d = plistlib.loads(p.read_bytes())
            assert d.get("Disabled") is not True, f"Core daemon {fn} was DISABLED!"
            assert isinstance(d.get("MachServices"), dict) and len(d["MachServices"]) >= 1, (
                f"Core daemon {fn} lost MachServices!"
            )

        # Verify 100% byte-identical idempotency on second full run across all 468 plists
        snap = {p.name: p.read_bytes() for p in sorted(ld.glob("*.plist"))}
        rep2 = srp.apply_to_launch_daemons_dir(ld, bt_mode="on-demand", dry_run=False)
        snap2 = {p.name: p.read_bytes() for p in sorted(ld.glob("*.plist"))}
        diffs = [k for k in snap if snap[k] != snap2.get(k)]
        assert not diffs, f"Non-idempotent files on 2nd run: {diffs}"
        assert rep2["audit"]["respawn_risks"] == [] and rep2["audit"]["mach_collisions"] == {}

        # Verify pack_t155_full_platform.py CLI invocation compatibility
        proc = subprocess.run(
            [sys.executable, str(SRP_PATH), "--launch-daemons-dir", str(ld), "--bt-mode", "on-demand"],
            capture_output=True, text=True, check=True,
        )
        assert '"cloudkit_storm_mode": "disable"' in proc.stdout

        print(
            f"  [4/4] Real 468-plist stage2_trial154_root E2E PASS "
            f"(disabled={len(rep1['cloudkit_storm_disabled'])}/13, aps+ids_pruned={len(rep1['noncore_aps_pruned'])}, "
            f"sacred_core={len(SACRED_CORE_PLISTS)}/{len(SACRED_CORE_PLISTS)} intact, 0 collisions, 0 risks, 100% idempotent)"
        )


def main() -> int:
    print(f"=== NX789J v56 CloudKit 4097 / DASD Storm Host Verification Suite (repo={REPO}) ===")
    test_static_and_compat()
    test_unit_policies()
    test_synthetic_rollback_and_audit()
    test_real_stage2_468_plists()
    print("=== ALL v56 CLOUDKIT STORM REMEDIATION CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
