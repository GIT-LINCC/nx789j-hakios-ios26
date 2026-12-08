#!/usr/bin/env python3
"""Host verification suite for Wave 23 Idle-Daemon & Settings Red-Badge Hardening.

Verifies `scripts/pack/sysopt_rootfs_patch.py` across all 8 audited daemons from the
2026-12-08 community cross-reference (`imagent`, `searchpartyd`, `fileindexerd`,
`icloudmailagent`, `axassetsd`, `parsecd`, `appleidsetupd`, `followupd`):
  1. Pure LF (CR=0), zero forbidden tokens, Python AST parse, and 100% v50/v56 backward
     compatibility (`len(NONCORE_APS_PRUNE_FILES) == 16`, `len(CLOUDKIT_STORM_DISABLE_FILES) == 13`,
     protected core labels include `followupd`, `imagent`, `parsecd`, `akd`, `appleaccountd`).
  2. Unit tests for `patch_appleidsetupd_plist`:
     - `disable` (default): double-barrier disable (`Disabled=True`, `RunAtLoad=False`,
       all 7 MachServices incl. `.aps`, `-idswake`, `usernotifications.delegate` & launch
       triggers stripped) + 100% idempotency;
     - `prune-only`: strips `.aps`/`-idswake`/`.alloy.`/`usernotifications.delegate` while
       preserving local XPC on-demand + `ThrottleInterval=60` / `ExitTimeOut=5` + idempotency;
     - `stock`: exact byte-identical rollback;
     - Fail-closed validation on wrong label, unsupported mode, or empty local services;
     - Hard refusal by `patch_disable_cloudkit_storm_plist` on `com.apple.followupd`,
       `com.apple.imagent`, `com.apple.parsecd`, `com.apple.akd`, `com.apple.appleaccountd`.
  3. Synthetic `audit_launch_daemons_dir()` & `apply_to_launch_daemons_dir()` coverage:
     - Detects `followupd_disabled_redbadge_orphan_risk` if `com.apple.followupd` is disabled;
     - Detects `appleidsetupd_wakeup_or_redbadge_risk` on unpatched stock `com.apple.appleidsetupd`;
     - Self-heals cleanly (`0` collisions, `0` respawn risks) and supports 1-flag rollback
       (`appleidsetupd_mode="stock"` / `"prune-only"`).
  4. Real staged rootfs E2E audit on xiaoxin (`stage2_trial154_root/LaunchDaemons` and
     `pack_t155_full/stage_root/LaunchDaemons` when present): verifies all 8 daemons' exact
     post-patch invariants, `0` MachService collisions, `0` respawn risks, CLI `--verify-only == 0`,
     and 100% byte-identical 2nd-pass idempotency across all staged plists.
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


STOCK_APPLEIDSETUPD_DICT = {
    "Label": "com.apple.appleidsetupd",
    "ProgramArguments": ["/usr/libexec/appleidsetupd"],
    "EnablePressuredExit": True,
    "EnableTransactions": True,
    "ProcessType": "Adaptive",
    "UserName": "mobile",
    "StandardOutPath": "/dev/null",
    "StandardErrorPath": "/dev/null",
    "MachServices": {
        "com.apple.appleidsetup.xpc": True,
        "com.apple.appleidsetupd.agemigration.xpc": True,
        "com.apple.appleidsetupd.repair.xpc": True,
        "com.apple.appleidsetupd.setup.xpc": True,
        "com.apple.aps.appleidsetup": True,
        "com.apple.private.alloy.remoteappleidsetup-idswake": True,
        "com.apple.usernotifications.delegate.com.apple.appleidsetup.notifications": True,
    },
}

STOCK_FOLLOWUPD_DICT = {
    "Label": "com.apple.followupd",
    "ProgramArguments": ["/System/Library/PrivateFrameworks/CoreFollowUp.framework/Support/followupd"],
    "EnablePressuredExit": True,
    "EnableTransactions": True,
    "POSIXSpawnType": "Adaptive",
    "UserName": "mobile",
    "MachServices": {
        "com.apple.corefollowup.agent": True,
        "com.apple.usernotifications.delegate.com.apple.Preferences.FollowUp": True,
        "com.apple.usernotifications.delegate.com.apple.iCloud.FollowUp": True,
    },
}


def gate1_static_and_compat() -> None:
    forbidden = b"anni" + b"bale"
    for p in (SRP_PATH, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token found in {p}"
    ast.parse(SRP_PATH.read_text(encoding="utf-8"), filename=str(SRP_PATH))
    ast.parse(SELF_PATH.read_text(encoding="utf-8"), filename=str(SELF_PATH))

    # Preserve exact v50/v56 counts and invariants
    assert len(srp.NONCORE_APS_PRUNE_FILES) == 16
    assert len(srp.CLOUDKIT_STORM_DISABLE_FILES) == 13
    assert len(srp.CLOUDKIT_STORM_DISABLE_LABELS) == 13
    assert "com.apple.icloudmailagent.plist" in srp.NONCORE_APS_PRUNE_FILES

    # Core protected labels MUST include followupd, imagent, parsecd, and Apple Account/Store stack
    for must_keep in (
        "com.apple.followupd",
        "com.apple.imagent",
        "com.apple.parsecd",
        "com.apple.akd",
        "com.apple.appleaccountd",
        "com.apple.accountsd",
        "com.apple.amsaccountsd",
        "com.apple.appstored",
        "com.apple.storekitd",
    ):
        assert must_keep in srp.PROTECTED_CORE_DAEMON_LABELS, f"{must_keep} missing from PROTECTED_CORE_DAEMON_LABELS"
        assert must_keep not in srp.CLOUDKIT_STORM_DISABLE_LABELS, f"{must_keep} leaked into CLOUDKIT_STORM_DISABLE_LABELS"

    assert "com.apple.appleidsetupd" not in srp.PROTECTED_CORE_DAEMON_LABELS
    print("  [1/4] Static LF=clean, AST, v50/v56 compatibility & protected core labels PASS")


def gate2_appleidsetupd_unit_and_fail_closed() -> None:
    raw = plistlib.dumps(STOCK_APPLEIDSETUPD_DICT, fmt=plistlib.FMT_XML, sort_keys=True)

    # 1. Default disable mode: double-barrier + idempotency
    dis_b, dis_rep = srp.patch_appleidsetupd_plist(raw, mode="disable")
    dis_d = plistlib.loads(dis_b)
    assert dis_rep["mode"] == "disable"
    assert dis_rep["disabled"] is True
    assert dis_rep["mach_services_removed"] == 7
    assert dis_d["Disabled"] is True
    assert dis_d["RunAtLoad"] is False
    for k in ("MachServices", "KeepAlive", "LaunchEvents", "PublishesEvents", "BackgroundTasks"):
        assert k not in dis_d, f"key {k} leaked in disabled appleidsetupd"
    dis_b2, dis_rep2 = srp.patch_appleidsetupd_plist(dis_b, mode="disable")
    assert dis_b2 == dis_b and dis_rep2["mach_services_removed"] == 0

    # 2. prune-only mode: keeps 4 local XPC services, strips 3 push/Alloy/notification wakeups
    pr_b, pr_rep = srp.patch_appleidsetupd_plist(raw, mode="prune-only")
    pr_d = plistlib.loads(pr_b)
    assert pr_rep["mode"] == "prune-only"
    assert pr_rep["disabled"] is False
    assert pr_rep["mach_services_orig"] == 7 and pr_rep["mach_services_kept"] == 4
    assert sorted(pr_rep["dropped_services"]) == [
        "com.apple.aps.appleidsetup",
        "com.apple.private.alloy.remoteappleidsetup-idswake",
        "com.apple.usernotifications.delegate.com.apple.appleidsetup.notifications",
    ]
    assert sorted(pr_d["MachServices"].keys()) == [
        "com.apple.appleidsetup.xpc",
        "com.apple.appleidsetupd.agemigration.xpc",
        "com.apple.appleidsetupd.repair.xpc",
        "com.apple.appleidsetupd.setup.xpc",
    ]
    assert pr_d["RunAtLoad"] is False and pr_d["EnablePressuredExit"] is True
    assert pr_d["ThrottleInterval"] == 60 and pr_d["ExitTimeOut"] == 5
    assert srp.patch_appleidsetupd_plist(pr_b, mode="prune-only")[0] == pr_b

    # 3. stock mode: exact untouched rollback
    stk_b, stk_rep = srp.patch_appleidsetupd_plist(raw, mode="stock")
    assert stk_b == raw and stk_rep["mode"] == "stock" and stk_rep["mach_services_kept"] == 7

    # 4. Fail-closed errors on bad label / bad mode / empty local services
    for bad_call in (
        lambda: srp.patch_appleidsetupd_plist(raw, mode="bogus"),
        lambda: srp.patch_appleidsetupd_plist(plistlib.dumps(STOCK_FOLLOWUPD_DICT), mode="disable"),
        lambda: srp.patch_appleidsetupd_plist(
            plistlib.dumps({
                "Label": "com.apple.appleidsetupd",
                "MachServices": {"com.apple.aps.appleidsetup": True},
            }),
            mode="prune-only",
        ),
    ):
        caught = False
        try:
            bad_call()
        except ValueError:
            caught = True
        assert caught, "Expected ValueError on invalid patch_appleidsetupd_plist input"

    # 5. Hard refusal to disable com.apple.followupd / imagent / parsecd / akd / appleaccountd
    for protected in ("com.apple.followupd", "com.apple.imagent", "com.apple.parsecd", "com.apple.akd", "com.apple.appleaccountd"):
        caught = False
        try:
            srp.patch_disable_cloudkit_storm_plist(
                plistlib.dumps({"Label": protected, "MachServices": {f"{protected}.xpc": True}})
            )
        except AssertionError:
            caught = True
        assert caught, f"Protected daemon {protected} was NOT refused by patch_disable_cloudkit_storm_plist!"

    print("  [2/4] patch_appleidsetupd_plist (disable/prune-only/stock/fail-closed) & followupd guard PASS")


def gate3_synthetic_audit_and_redbadge_invariants() -> None:
    with tempfile.TemporaryDirectory(prefix="w23-redbadge-synth-") as td_s:
        ld = Path(td_s)
        aid_p = ld / "com.apple.appleidsetupd.plist"
        fu_p = ld / "com.apple.followupd.plist"

        stock_aid = plistlib.dumps(STOCK_APPLEIDSETUPD_DICT, fmt=plistlib.FMT_XML, sort_keys=True)
        stock_fu = plistlib.dumps(STOCK_FOLLOWUPD_DICT, fmt=plistlib.FMT_XML, sort_keys=True)
        aid_p.write_bytes(stock_aid)
        fu_p.write_bytes(stock_fu)

        # 1. Pre-patch audit MUST catch stock unpruned appleidsetupd
        pre = srp.audit_launch_daemons_dir(ld)
        pre_pairs = {(r.get("label"), r.get("reason")) for r in pre["respawn_risks"]}
        assert ("com.apple.appleidsetupd", "appleidsetupd_wakeup_or_redbadge_risk") in pre_pairs

        # 2. Disabled followupd MUST be caught as red-badge orphan risk!
        fu_p.write_bytes(plistlib.dumps({**STOCK_FOLLOWUPD_DICT, "Disabled": True}, fmt=plistlib.FMT_XML))
        bad_fu = srp.audit_launch_daemons_dir(ld)
        bad_pairs = {(r.get("label"), r.get("reason")) for r in bad_fu["respawn_risks"]}
        assert ("com.apple.followupd", "followupd_disabled_redbadge_orphan_risk") in bad_pairs
        # Restore active followupd
        fu_p.write_bytes(stock_fu)

        # 3. Stock rollback mode leaves appleidsetupd bytes untouched
        rep_stk = srp.apply_to_launch_daemons_dir(
            ld, cloudkit_storm_mode="off", dasd_mode="stock", searchd_mode="off", appleidsetupd_mode="stock", dry_run=False
        )
        assert aid_p.read_bytes() == stock_aid
        assert rep_stk["appleidsetupd"]["mode"] == "stock"

        # 4. Prune-only mode passes audit with 0 risks
        rep_pr = srp.apply_to_launch_daemons_dir(
            ld, cloudkit_storm_mode="off", dasd_mode="stock", searchd_mode="off", appleidsetupd_mode="prune-only", dry_run=False
        )
        assert rep_pr["audit"]["mach_collisions"] == {} and rep_pr["audit"]["respawn_risks"] == []
        assert rep_pr["appleidsetupd"]["mode"] == "prune-only"

        # 5. Default disable mode disables appleidsetupd, keeps followupd intact, 0 risks, 100% idempotent
        aid_p.write_bytes(stock_aid)
        rep_dis = srp.apply_to_launch_daemons_dir(ld, dry_run=False)
        assert rep_dis["audit"]["mach_collisions"] == {} and rep_dis["audit"]["respawn_risks"] == []
        assert plistlib.loads(aid_p.read_bytes()).get("Disabled") is True
        assert plistlib.loads(fu_p.read_bytes()).get("Disabled") is not True
        snap_aid = aid_p.read_bytes()
        snap_fu = fu_p.read_bytes()
        rep_dis2 = srp.apply_to_launch_daemons_dir(ld, dry_run=False)
        assert aid_p.read_bytes() == snap_aid and fu_p.read_bytes() == snap_fu
        assert rep_dis2["audit"]["respawn_risks"] == []

        # 6. CLI --appleidsetupd-mode & --verify-only check
        assert srp.main(["--launch-daemons-dir", str(ld), "--verify-only"]) == 0
        rc = srp.main(["--launch-daemons-dir", str(ld), "--appleidsetupd-mode", "disable"])
        assert rc == 0

    print("  [3/4] Synthetic audit (followupd orphan catch + appleidsetupd catch/self-heal/rollback) PASS")


def _verify_staged_dir(name: str, src_ld: Path, expect_xpc_searchparty: bool) -> None:
    with tempfile.TemporaryDirectory(prefix=f"w23-real-{name}-") as td_s:
        ld = Path(td_s) / "LaunchDaemons"
        shutil.copytree(src_ld, ld)

        rep1 = srp.apply_to_launch_daemons_dir(ld, bt_mode="on-demand", dry_run=False)
        assert rep1["audit"]["mach_collisions"] == {}, f"{name} collisions: {rep1['audit']['mach_collisions']}"
        assert rep1["audit"]["respawn_risks"] == [], f"{name} respawn_risks: {rep1['audit']['respawn_risks']}"
        assert srp.main(["--launch-daemons-dir", str(ld), "--verify-only"]) == 0

        # Audit all 8 target daemons on the real staged rootfs!
        # 1. searchpartyd absent (+ 5 xpc-sink endpoints when pack_t155_full)
        assert not (ld / "com.apple.icloud.searchpartyd.plist").exists()
        if expect_xpc_searchparty and (ld / "com.redwood.xpc-sink.plist").is_file():
            sink = plistlib.loads((ld / "com.redwood.xpc-sink.plist").read_bytes())
            sink_imm = set(sink.get("ImmediateRejectServices") or [])
            for sp_svc in (
                "com.apple.icloud.searchpartyd.ownersession",
                "com.apple.icloud.searchpartyd.beaconmanager",
                "com.apple.icloud.searchpartyd.securelocations",
                "com.apple.icloud.searchpartyd.finderstatemanager",
                "com.apple.icloud.searchpartyd.beaconmanager.simplebeacon",
            ):
                assert sp_svc in sink_imm, f"{name}: missing searchpartyd sink {sp_svc}"

        # 2. fileindexerd keeps stock FeatureFlag conditional Disabled untouched
        fi = plistlib.loads((ld / "com.apple.fileindexerd.plist").read_bytes())
        assert isinstance(fi.get("Disabled"), dict) and fi["Disabled"].get("#IfFeatureFlagDisabled") == "FileIndexer/IndexerDaemon"

        # 3. icloudmailagent APS-pruned (com.apple.aps.icloud.mcc absent, secret.xpc preserved)
        ima = plistlib.loads((ld / "com.apple.icloudmailagent.plist").read_bytes())
        assert ima.get("Disabled") is not True
        assert "com.apple.aps.icloud.mcc" not in (ima.get("MachServices") or {})
        assert "com.apple.icloudmailagent.secret.xpc" in (ima.get("MachServices") or {})

        # 4. imagent active & intact (real cellular SMS/MMS backbone)
        im = plistlib.loads((ld / "com.apple.imagent.plist").read_bytes())
        assert im.get("Disabled") is not True and len(im.get("MachServices") or {}) >= 10

        # 5. parsecd active & intact (Spotlight core)
        pc = plistlib.loads((ld / "com.apple.parsecd.plist").read_bytes())
        assert pc.get("Disabled") is not True and "com.apple.parsecd" in (pc.get("MachServices") or {})

        # 6. axassetsd active & intact (VoiceOver/TTS/Accessibility core)
        ax = plistlib.loads((ld / "com.apple.accessibility.axassetsd.plist").read_bytes())
        assert ax.get("Disabled") is not True and "com.apple.accessibility.axassetsd.service" in (ax.get("MachServices") or {})

        # 7. appleidsetupd double-barrier disabled (Settings red-badge & APNs/Alloy wake prevention)
        aid = plistlib.loads((ld / "com.apple.appleidsetupd.plist").read_bytes())
        assert aid.get("Disabled") is True and aid.get("RunAtLoad") is False and "MachServices" not in aid

        # 8. followupd active & intact (boot-time Settings red-badge reconciliation)
        fu = plistlib.loads((ld / "com.apple.followupd.plist").read_bytes())
        assert fu.get("Disabled") is not True and "com.apple.corefollowup.agent" in (fu.get("MachServices") or {})

        # Byte-identical 2nd-pass idempotency across ALL plists
        snap1 = {p.name: p.read_bytes() for p in sorted(ld.glob("*.plist"))}
        rep2 = srp.apply_to_launch_daemons_dir(ld, bt_mode="on-demand", dry_run=False)
        snap2 = {p.name: p.read_bytes() for p in sorted(ld.glob("*.plist"))}
        diffs = [k for k in snap1 if snap1[k] != snap2.get(k)]
        assert not diffs, f"{name} non-idempotent plists on 2nd run: {diffs}"
        assert rep2["audit"]["mach_collisions"] == {} and rep2["audit"]["respawn_risks"] == []
        print(f"    -> {name}: {len(snap1)} plists verified (8/8 daemons OK, 0 collisions, 0 risks, 100% idempotent)")


def gate4_real_staged_roots_e2e() -> None:
    checked = 0
    for name, path, expect_sp in (
        ("stage2_468", Path("/root/hakios-nx789j/tmp_test/stage2_trial154_root/LaunchDaemons"), False),
        ("pack_t155_477", Path("/root/hakios-nx789j-sysopt/pack_t155_full/stage_root/LaunchDaemons"), True),
    ):
        if path.is_dir():
            _verify_staged_dir(name, path, expect_xpc_searchparty=expect_sp)
            checked += 1
    if checked == 0:
        print("  [4/4] Real xiaoxin staged LaunchDaemons not present on this host (skipped)")
    else:
        print(f"  [4/4] Real staged rootfs E2E ({checked}/2 snapshots) PASS")


def main() -> int:
    print(f"=== NX789J Wave 23 Idle-Daemon & Settings Red-Badge Hardening Host Suite (repo={REPO}) ===")
    gate1_static_and_compat()
    gate2_appleidsetupd_unit_and_fail_closed()
    gate3_synthetic_audit_and_redbadge_invariants()
    gate4_real_staged_roots_e2e()
    print("=== ALL WAVE 23 IDLE-DAEMON & RED-BADGE HARDENING CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
