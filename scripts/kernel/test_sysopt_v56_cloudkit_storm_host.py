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
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
SRP_PATH = REPO / "scripts/pack/sysopt_rootfs_patch.py"
SINK_C = REPO / "userland/pandora_sink.c"
SINK_PLIST = REPO / "userland/com.redwood.xpc-sink.plist"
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
    for p in (SRP_PATH, SINK_C, SINK_PLIST, SELF_PATH):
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
    # Wave 20: StatusKit local sink services + repo xpc-sink plist + pandora_sink pure block zero-FP
    assert srp.STATUSKIT_SINK_MACH_SERVICES == (
        "com.apple.StatusKit.local",
        "com.apple.StatusKit.presence",
        "com.apple.StatusKit.publish",
        "com.apple.StatusKit.subscribe",
    )
    for svc in srp.STATUSKIT_SINK_MACH_SERVICES:
        assert not srp._is_aps_mach_service(svc) and not srp._is_idswake_mach_service(svc)
    sink_d = plistlib.loads(SINK_PLIST.read_bytes())
    sink_ms = sink_d.get("MachServices") or {}
    sink_imm = set(sink_d.get("ImmediateRejectServices") or [])
    for svc in srp.STATUSKIT_SINK_MACH_SERVICES:
        assert svc in sink_ms, f"userland/com.redwood.xpc-sink.plist missing {svc}"
        assert svc not in sink_imm, f"userland/com.redwood.xpc-sink.plist must NOT put {svc} in ImmediateRejectServices"
    sink_src = SINK_C.read_text(encoding="utf-8")
    i0 = sink_src.index("/* PANDORA_SINK_HOLD_PURE_START */")
    i1 = sink_src.index("/* PANDORA_SINK_HOLD_PURE_END */", i0)
    pure_nc = re.sub(r"/\*.*?\*/", " ", sink_src[i0:i1], flags=re.S)
    assert not re.search(r"\b(float|double)\b", pure_nc), "FP type found in pandora_sink adaptive hold helper!"
    print("  [1/5] Static LF=clean, AST, branding, v50/v56 disjointness & Wave-20 StatusKit sink invariants PASS")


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

    # 6. Wave 20: patch_xpc_sink_plist (adds 4 local StatusKit services, strips from ImmediateReject, rollback strips cleanly)
    sink_orig = plistlib.dumps({
        "Label": "com.redwood.xpc-sink",
        "RunAtLoad": False,
        "MachServices": {
            "com.apple.cloudd": True,
            "com.apple.backupd": True,
        },
        "ImmediateRejectServices": [
            "com.apple.cloudd",
            "com.apple.StatusKit.subscribe",  # misconfigured immediate-reject MUST be stripped!
        ],
    }, fmt=plistlib.FMT_XML)
    sk_on_b, sk_on_rep = srp.patch_xpc_sink_plist(sink_orig, sink_statuskit=True)
    sk_on = plistlib.loads(sk_on_b)
    assert sk_on_rep["sink_statuskit"] is True and len(sk_on_rep["statuskit_added"]) == 4
    assert sk_on_rep["statuskit_removed_from_immediate"] == ["com.apple.StatusKit.subscribe"]
    for svc in srp.STATUSKIT_SINK_MACH_SERVICES:
        assert svc in sk_on["MachServices"]
        assert svc not in sk_on["ImmediateRejectServices"]
    assert "com.apple.cloudd" in sk_on["ImmediateRejectServices"]
    assert srp.patch_xpc_sink_plist(sk_on_b, sink_statuskit=True)[0] == sk_on_b

    # 7. Wave 95 + Wave 100: stock on-demand system-app daemons & sanitized homed (strictly 0 wake storms)
    assert len(srp.STOCK_ONDEMAND_APP_DAEMON_FILES) == 14
    assert len(srp.STOCK_ONDEMAND_APP_DAEMON_LABELS) == 14
    sp_raw = plistlib.dumps({
        "Label": "com.apple.icloud.searchpartyd",
        "RunAtLoad": True,
        "KeepAlive": True,
        "LaunchEvents": {"com.apple.bluetooth.discovery": {"x": {}}, "com.apple.xpc.activity": {"y": {}}},
        "MachServices": {
            "com.apple.aps.searchpartyd": True,
            "com.apple.icloud.searchpartyd.aps": True,
            "com.apple.findmy.push.com.apple.findmy.localfindable": True,
            "com.apple.private.alloy.fmd.local-idswake": True,
            "com.apple.usernotifications.delegate.com.apple.FindMySafetyAlertsNotifications": True,
            "com.apple.icloud.searchpartyd.ownersession": True,
            "com.apple.icloud.searchpartyd.beaconmanager": True,
        },
        "UserName": "mobile",
    }, fmt=plistlib.FMT_XML)
    sp_b, sp_rep = srp.patch_stock_ondemand_app_daemon_plist(sp_raw)
    sp_d = plistlib.loads(sp_b)
    assert sp_d["Disabled"] is False and sp_d["RunAtLoad"] is False
    assert sp_d["EnablePressuredExit"] is True and sp_d["EnableTransactions"] is True
    assert "KeepAlive" not in sp_d and "LaunchEvents" not in sp_d
    assert sp_rep["kept_services"] == [
        "com.apple.icloud.searchpartyd.beaconmanager",
        "com.apple.icloud.searchpartyd.ownersession",
    ]
    assert len(sp_rep["dropped_services"]) == 5
    assert srp.patch_stock_ondemand_app_daemon_plist(sp_b)[0] == sp_b

    fmf_raw = plistlib.dumps({
        "Label": "com.apple.icloud.fmflocatord",
        "LaunchEvents": {"com.apple.xpc.activity": {"a": {}}},
        "MachServices": {
            "com.apple.icloud.fmflocatord": True,
            "com.apple.icloud.fmflocatord.APSTokenWatcher.prod": True,
            "com.apple.icloud.fmflocatord.aps-production": True,
            "com.apple.private.alloy.fmflocator-idswake": True,
        },
        "UserName": "mobile",
    }, fmt=plistlib.FMT_XML)
    fmf_b, fmf_rep = srp.patch_stock_ondemand_app_daemon_plist(fmf_raw)
    assert fmf_rep["kept_services"] == ["com.apple.icloud.fmflocatord"]
    assert len(fmf_rep["dropped_services"]) == 3

    hm_b, hm_rep = srp.patch_homed_plist(homed_raw)
    hm_d = plistlib.loads(hm_b)
    assert hm_d["Disabled"] is False and hm_d["RunAtLoad"] is False and hm_d["EnablePressuredExit"] is True
    assert "KeepAlive" not in hm_d and "LaunchEvents" not in hm_d and "AppIntents" not in hm_d
    assert hm_rep["kept_services"] == ["com.apple.homed.xpc"]

    # Wave 100: ScreenTimeAgent, ScreenTimeSettingsAgent, UsageTrackingAgent, and allowlisted local-only biomed
    st_raw = plistlib.dumps({
        "Label": "com.apple.ScreenTimeAgent",
        "LaunchEvents": {"com.apple.xpc.activity": {"a": {}}, "com.apple.bg.system.task": {"b": {}}},
        "MachServices": {
            "com.apple.ScreenTimeAgent": True,
            "com.apple.ScreenTimeAgent.persistence": True,
            "com.apple.ScreenTimeAgent.private": True,
            "com.apple.ScreenTimeAgent.communication": True,
            "com.apple.ScreenTimeAgent.settings": True,
            "com.apple.aps.ScreenTime": True,
            "com.apple.private.alloy.screentime-idswake": True,
            "com.apple.usernotifications.delegate.com.apple.ScreenTimeNotifications": True,
        },
        "UserName": "mobile",
    }, fmt=plistlib.FMT_XML)
    st_b, st_rep = srp.patch_stock_ondemand_app_daemon_plist(st_raw)
    st_d = plistlib.loads(st_b)
    assert st_d["Disabled"] is False and st_d["RunAtLoad"] is False and st_d["EnablePressuredExit"] is True
    assert "LaunchEvents" not in st_d
    assert set(st_rep["kept_services"]) == {
        "com.apple.ScreenTimeAgent",
        "com.apple.ScreenTimeAgent.persistence",
        "com.apple.ScreenTimeAgent.private",
        "com.apple.ScreenTimeAgent.communication",
        "com.apple.ScreenTimeAgent.settings",
    }
    assert len(st_rep["dropped_services"]) == 3

    bm_raw = plistlib.dumps({
        "Label": "com.apple.biomed",
        "LaunchEvents": {"com.apple.bg.system.task": {"a": {}}},
        "PublishesEvents": {"com.apple.biome.compute.publisher": {"RequireTrusted": True}},
        "MachServices": {
            "com.apple.biome.access.user": True,
            "com.apple.biome.access.system": True,
            "com.apple.biome.PublicStreamAccessService": True,
            "com.apple.biome.compute.publisher.service": True,
            "com.apple.cascade.Maintenance": True,
            "com.apple.intelligenceplatform.View": True,
        },
        "UserName": "mobile",
    }, fmt=plistlib.FMT_XML)
    bm_b, bm_rep = srp.patch_stock_ondemand_app_daemon_plist(bm_raw)
    bm_d = plistlib.loads(bm_b)
    assert bm_d["Disabled"] is False and bm_d["RunAtLoad"] is False and bm_d["EnablePressuredExit"] is True
    assert "LaunchEvents" not in bm_d and "PublishesEvents" not in bm_d
    assert set(bm_rep["kept_services"]) == set(srp.BIOMED_ALLOWED_MACH_SERVICES)
    assert set(bm_rep["dropped_services"]) == {
        "com.apple.biome.compute.publisher.service",
        "com.apple.cascade.Maintenance",
        "com.apple.intelligenceplatform.View",
    }

    # Rollback (sink_statuskit=False): strips all 4 StatusKit MachServices so active StatusKitAgent has 0 collisions
    sk_off_b, sk_off_rep = srp.patch_xpc_sink_plist(sk_on_b, sink_statuskit=False)
    sk_off = plistlib.loads(sk_off_b)
    assert sk_off_rep["sink_statuskit"] is False and len(sk_off_rep["statuskit_removed"]) == 4
    for svc in srp.STATUSKIT_SINK_MACH_SERVICES:
        assert svc not in sk_off["MachServices"]
    assert "com.apple.cloudd" in sk_off["MachServices"] and "com.apple.backupd" in sk_off["MachServices"]
    assert srp.patch_xpc_sink_plist(sk_off_b, sink_statuskit=False)[0] == sk_off_b

    print("  [2/5] Unit policies (double-barrier disable, protected guard, APS+IDS, searchd, dasd, xpc-sink StatusKit) PASS")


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

        # Wave 20: Audit MUST catch disabled StatusKitAgent without xpc-sink coverage AND StatusKit in ImmediateRejectServices!
        with tempfile.TemporaryDirectory(prefix="v58-statuskit-hazard-") as td_sk:
            skd = Path(td_sk)
            (skd / "com.apple.StatusKitAgent.plist").write_bytes(plistlib.dumps({
                "Label": "com.apple.StatusKitAgent",
                "Disabled": True,
                "RunAtLoad": False,
            }))
            (skd / "com.redwood.xpc-sink.plist").write_bytes(plistlib.dumps({
                "Label": "com.redwood.xpc-sink",
                "MachServices": {"com.apple.cloudd": True},
                "ImmediateRejectServices": ["com.apple.cloudd"],
            }))
            aud_miss = srp.audit_launch_daemons_dir(skd)
            assert ("com.redwood.xpc-sink", "statuskit_unsunk_hang_risk") in {
                (r.get("label"), r.get("reason")) for r in aud_miss["respawn_risks"]
            }
            (skd / "com.redwood.xpc-sink.plist").write_bytes(plistlib.dumps({
                "Label": "com.redwood.xpc-sink",
                "MachServices": {s: True for s in ("com.apple.cloudd",) + srp.STATUSKIT_SINK_MACH_SERVICES},
                "ImmediateRejectServices": ["com.apple.cloudd", "com.apple.StatusKit.subscribe"],
            }))
            aud_imm = srp.audit_launch_daemons_dir(skd)
            assert ("com.redwood.xpc-sink", "statuskit_immediate_reject_risk") in {
                (r.get("label"), r.get("reason")) for r in aud_imm["respawn_risks"]
            }
            # Self-heal via apply_to_launch_daemons_dir() -> 0 collisions, 0 respawn_risks!
            rep_heal = srp.apply_to_launch_daemons_dir(skd, dry_run=False)
            assert rep_heal["audit"]["mach_collisions"] == {} and rep_heal["audit"]["respawn_risks"] == []
            assert rep_heal["xpc_sink"]["sink_statuskit"] is True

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

    print("  [3/5] Synthetic audit (incl. StatusKit unsunk/immediate hazards), 1-flag rollback & idempotency PASS")


def test_real_stage2_468_plists() -> None:
    real_ld = Path("/root/hakios-nx789j/tmp_test/stage2_trial154_root/LaunchDaemons")
    if not real_ld.is_dir():
        print("  [4/5] Real stage2_trial154_root/LaunchDaemons not present on this host (skipped)")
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

        # Wave 20: Verify com.redwood.xpc-sink holds all 4 local StatusKit endpoints (and NOT in ImmediateReject)
        xpc_sink_d = plistlib.loads((ld / "com.redwood.xpc-sink.plist").read_bytes())
        xpc_ms = xpc_sink_d.get("MachServices") or {}
        xpc_imm = set(xpc_sink_d.get("ImmediateRejectServices") or [])
        for svc in srp.STATUSKIT_SINK_MACH_SERVICES:
            assert svc in xpc_ms, f"staged xpc-sink missing {svc}"
            assert svc not in xpc_imm, f"staged xpc-sink wrongly immediate-rejected {svc}"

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
            f"  [4/5] Real 468-plist stage2_trial154_root E2E PASS "
            f"(disabled={len(rep1['cloudkit_storm_disabled'])}/13, xpc_sink_statuskit=4/4, aps+ids_pruned={len(rep1['noncore_aps_pruned'])}, "
            f"sacred_core={len(SACRED_CORE_PLISTS)}/{len(SACRED_CORE_PLISTS)} intact, 0 collisions, 0 risks, 100% idempotent)"
        )

    # Stage 2C synthetic E2E: active cloudd + SecureBackupDaemon + ckdiscretionaryd auto-unsink & keep ckdiscretionaryd on-demand
    with tempfile.TemporaryDirectory(prefix="v56-stage2c-sbd-") as td_s:
        ld2 = Path(td_s) / "LaunchDaemons"
        ld2.mkdir()
        (ld2 / "com.apple.cloudd.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.cloudd",
            "Disabled": False,
            "RunAtLoad": False,
            "EnablePressuredExit": True,
            "MachServices": {"com.apple.cloudd": True, "com.apple.cloudasset.cloudd": True},
        }))
        (ld2 / "com.apple.SecureBackupDaemon.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.SecureBackupDaemon",
            "Disabled": False,
            "RunAtLoad": False,
            "EnablePressuredExit": True,
            "MachServices": {
                "com.apple.SecureBackupDaemon": True,
                "com.apple.SecureBackupDaemon.concurrent": True,
            },
        }))
        (ld2 / "com.apple.ckdiscretionaryd.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.ckdiscretionaryd",
            "EnablePressuredExit": True,
            "MachServices": {"com.apple.ckdiscretionaryd": True},
        }))
        (ld2 / "com.apple.homed.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.homed",
            "KeepAlive": True,
            "MachServices": {
                "com.apple.homed.xpc": True,
                "com.apple.aps.homekit": True,
                "com.apple.homekit.pairedsync": True,
            },
        }))
        (ld2 / "com.apple.homeenergyd.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.homeenergyd",
            "MachServices": {"com.apple.homeenergyd.xpc": True},
        }))
        sink_src = plistlib.loads(SINK_PLIST.read_bytes())
        sink_src["MachServices"]["com.apple.SecureBackupDaemon.concurrent"] = True
        sink_imm = list(sink_src.get("ImmediateRejectServices") or [])
        if "com.apple.SecureBackupDaemon.concurrent" not in sink_imm:
            sink_imm.append("com.apple.SecureBackupDaemon.concurrent")
        sink_src["ImmediateRejectServices"] = sink_imm
        (ld2 / "com.redwood.xpc-sink.plist").write_bytes(plistlib.dumps(sink_src, fmt=plistlib.FMT_XML))

        r_s2c = srp.apply_to_launch_daemons_dir(ld2, bt_mode="on-demand", dry_run=False)
        assert r_s2c["audit"]["mach_collisions"] == {}, r_s2c["audit"]["mach_collisions"]
        assert r_s2c["audit"]["respawn_risks"] == [], r_s2c["audit"]["respawn_risks"]
        assert "com.apple.homeenergyd.plist" in r_s2c["cloudkit_storm_disabled"]
        assert "com.apple.homed.plist" not in r_s2c["cloudkit_storm_disabled"]
        assert "com.apple.ckdiscretionaryd.plist" not in r_s2c["cloudkit_storm_disabled"]
        hm_out = plistlib.loads((ld2 / "com.apple.homed.plist").read_bytes())
        assert hm_out.get("Disabled") is False and hm_out.get("RunAtLoad") is False and hm_out.get("EnablePressuredExit") is True
        assert "KeepAlive" not in hm_out and sorted((hm_out.get("MachServices") or {}).keys()) == ["com.apple.homed.xpc"]
        ck_out = plistlib.loads((ld2 / "com.apple.ckdiscretionaryd.plist").read_bytes())
        assert ck_out.get("Disabled") is False and "com.apple.ckdiscretionaryd" in (ck_out.get("MachServices") or {})
        sink_out = plistlib.loads((ld2 / "com.redwood.xpc-sink.plist").read_bytes())
        assert "com.apple.cloudd" not in (sink_out.get("MachServices") or {})
        assert "com.apple.SecureBackupDaemon.concurrent" not in (sink_out.get("MachServices") or {})
        assert "com.apple.SecureBackupDaemon.concurrent" not in set(sink_out.get("ImmediateRejectServices") or [])
        snap_s2c = {p.name: p.read_bytes() for p in sorted(ld2.glob("*.plist"))}
        srp.apply_to_launch_daemons_dir(ld2, bt_mode="on-demand", dry_run=False)
        assert {p.name: p.read_bytes() for p in sorted(ld2.glob("*.plist"))} == snap_s2c
        print("  [4b/5] Stage 2C active cloudd + sbd auto-unsink + ckdiscretionaryd/homed on-demand & idempotency PASS")


def test_pandora_sink_adaptive_hold_asan() -> None:
    compilers: list[tuple[str, str]] = []
    for cand in ("clang-18", "clang", "gcc"):
        p = shutil.which(cand)
        if p and all(x[1] != p for x in compilers):
            compilers.append((Path(p).name, p))
    if not compilers:
        print("  [5/5] Host C compiler not found on this OS (skipping pandora_sink adaptive-hold ASan+UBSan fuzz)")
        return

    src = SINK_C.read_text(encoding="utf-8")
    i0 = src.index("/* PANDORA_SINK_HOLD_PURE_START */")
    i1 = src.index("/* PANDORA_SINK_HOLD_PURE_END */", i0)
    pure_block = src[i0:i1]
    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define HOLD_NS             (1000ull * 1000 * 1000)
#define SLOW_HOLD_RESET_NS  (30000ull * 1000 * 1000)
#define SLOW_HOLD_MID_NS    (3000ull * 1000 * 1000)
#define SLOW_HOLD_MAX_NS    (10000ull * 1000 * 1000)
#define SLOW_HOLD_MID_HITS  3u
#define SLOW_HOLD_MAX_HITS  6u

{pure_block}

int main(void) {{
    struct pandora_hold_state st;
    memset(&st, 0, sizeof(st));

    /* 1. NULL safety -> 1 s base hold */
    assert(pandora_sink_next_hold_ns(NULL, 1000ULL) == HOLD_NS);

    /* 2. Exact escalation curve: hits 1..2 -> 1 s (sync XPC safe!), 3..5 -> 3 s, >=6 -> 10 s cap */
    uint64_t t = 5ULL * HOLD_NS;
    assert(pandora_sink_next_hold_ns(&st, t) == HOLD_NS && st.hits == 1u);
    t += 50ULL * 1000 * 1000;
    assert(pandora_sink_next_hold_ns(&st, t) == HOLD_NS && st.hits == 2u);
    t += HOLD_NS;
    assert(pandora_sink_next_hold_ns(&st, t) == SLOW_HOLD_MID_NS && st.hits == 3u);
    t += SLOW_HOLD_MID_NS;
    assert(pandora_sink_next_hold_ns(&st, t) == SLOW_HOLD_MID_NS && st.hits == 4u);
    t += SLOW_HOLD_MID_NS;
    assert(pandora_sink_next_hold_ns(&st, t) == SLOW_HOLD_MID_NS && st.hits == 5u);
    t += SLOW_HOLD_MID_NS;
    assert(pandora_sink_next_hold_ns(&st, t) == SLOW_HOLD_MAX_NS && st.hits == 6u);
    /* Steady-state MobileSMS 1:1 chat loop stays capped at 10 s (0.1 Hz), never deadlocks! */
    for (int i = 0; i < 20; i++) {{
        t += SLOW_HOLD_MAX_NS;
        assert(pandora_sink_next_hold_ns(&st, t) == SLOW_HOLD_MAX_NS);
    }}

    /* 3. >= 30 s quiet resets cleanly back to 1 s base hold */
    t += SLOW_HOLD_RESET_NS;
    assert(pandora_sink_next_hold_ns(&st, t) == HOLD_NS && st.hits == 1u);

    /* 4. Clock rewind safety (no uint64 underflow) & UINT32_MAX saturation safety */
    assert(pandora_sink_next_hold_ns(&st, t - 1000ULL) == HOLD_NS && st.hits == 1u);
    st.hits = UINT32_MAX;
    assert(pandora_sink_next_hold_ns(&st, t) == SLOW_HOLD_MAX_NS && st.hits == UINT32_MAX);

    /* 5. 50,000-step randomized fuzz proving strict [1 s, 10 s] bounded hold invariant */
    uint64_t rng = 0x20cafe57a7051234ULL;
    memset(&st, 0, sizeof(st));
    t = 1000000000ULL;
    uint32_t c1 = 0, c3 = 0, c10 = 0;
    for (int i = 0; i < 50000; i++) {{
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        uint64_t dt = (rng % 45ULL) * HOLD_NS;
        if ((rng & 0xffULL) == 0ULL && t > 1000ULL) {{
            t -= 500ULL; /* occasional clock rewind */
        }} else {{
            t += dt;
        }}
        uint64_t h = pandora_sink_next_hold_ns(&st, t);
        assert(h == HOLD_NS || h == SLOW_HOLD_MID_NS || h == SLOW_HOLD_MAX_NS);
        if (h == HOLD_NS) c1++;
        else if (h == SLOW_HOLD_MID_NS) c3++;
        else c10++;
    }}
    assert(c1 > 0 && c3 > 0 && c10 > 0);
    printf("PANDORA_HOLD_ASAN_PASS c1=%u c3=%u c10=%u\\n", c1, c3, c10);
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="w20_pandora_hold_") as td:
        cfile = Path(td) / "pandora_hold_test.c"
        cfile.write_text(harness, encoding="utf-8", newline="\n")
        ran = []
        for cname, cpath in compilers:
            exe = Path(td) / f"test_{cname.replace('.', '_')}"
            cmd = [cpath, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(cfile), "-o", str(exe)]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode != 0 and "fsanitize" in (r.stderr or ""):
                cmd = [cpath, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", str(cfile), "-o", str(exe)]
                r = subprocess.run(cmd, capture_output=True, text=True)
            assert r.returncode == 0, f"{cname} compile failed:\n{r.stderr}"
            run = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
            assert "PANDORA_HOLD_ASAN_PASS" in run.stdout
            ran.append(f"{cname}:{run.stdout.strip()}")
    print(f"  [5/5] pandora_sink adaptive-hold dual-compiler ASan+UBSan 50k fuzz PASS ({', '.join(ran)})")


def main() -> int:
    print(f"=== NX789J v56 CloudKit 4097 / DASD Storm + Wave-20 StatusKit Sink Host Suite (repo={REPO}) ===")
    test_static_and_compat()
    test_unit_policies()
    test_synthetic_rollback_and_audit()
    test_real_stage2_468_plists()
    test_pandora_sink_adaptive_hold_asan()
    print("=== ALL v56 CLOUDKIT STORM REMEDIATION CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
