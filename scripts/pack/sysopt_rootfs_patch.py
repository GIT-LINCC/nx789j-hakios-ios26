#!/usr/bin/env python3
"""NX789J iOS 26.6.2 Wave-2 rootfs / LaunchDaemons system optimizer.

Two surgical, schema-validated, idempotent optimizations backed by real NX789J boot logs
(bb-m1 & trial-134v4):

1. Stop com.apple.bluetoothd 10s respawn storm when Bluetooth is off:
   - Root cause (bb-m1 com6_live.log L2401/L3179/L7251/L8871):
     23/23 of all 'Pushing respawn out' events come from com.apple.bluetoothd:
       RunAtLoad=True -> exit(0) in ~40ms -> PublishesEvents ('launching: event publisher')
       + LaunchEvents ('activation_state') + default 10s ThrottleInterval -> infinite loop.
   - Fix (mode="on-demand", default):
     * Set RunAtLoad=False (demand-spawn via MachServices when Settings/BT/hw.nx789j_bt_ctl=1 activates BT)
     * Remove KeepAlive, PublishesEvents, LaunchEvents (eliminates event-publisher respawn loop)
     * Set ThrottleInterval=60 (caps worst-case external MachService probe retry from 10s -> 60s)
     * Strictly preserve ALL 15 MachServices (incl. com.apple.bluetooth.xpc,
       com.apple.server.bluetooth, com.apple.BTAudioHALPlugin.xpc), EnvironmentVariables
       (BT_HCI_TRANSPORT=H4BC:POSIX, BT_CHIP=ACI BT), ExitTimeOut=5, UserName=mobile,
       and Disabled != True so dynamic Bluetooth enable/disable works identically.
   - Optional mode="keep-run-at-load": keeps RunAtLoad=True for legacy packers that assert it,
     while still pruning KeepAlive/PublishesEvents/LaunchEvents and setting ThrottleInterval=60.

2. Tune com.apple.jetsamproperties.V53.plist for 8 GiB NX789J (7,935 MiB visible):
   - Heavy 3D games / foreground apps (App.Override.Global):
     * ActiveSoftMemoryLimit=4608 (4.5 GiB soft ceiling), ActiveHardMemoryLimit=-1 (no
       artificial per-process fatal hard cap on active 3D games; kernel reclaims IDLE band first),
       InactiveSoftMemoryLimit=1024, preserving FreezerEligible=True / ThreadLimit=512.
   - Compositor & core daemons (fixing observed boot warnings & fatal JETSAM_REASON_MEMORY_PERPROCESSLIMIT kills):
     * com.apple.SpringBoard: ActiveSoft/InactiveSoft 550 -> 768 MiB (InactiveHard=-1, Pri 160)
     * com.apple.lsd: ActiveSoft 16 -> 64, InactiveHard 12 -> 32 (fixes ActiveSoft 18 MB warning every boot)
     * com.apple.linkd: ActiveSoft 14 -> 48, InactiveHard 10 -> 32 (fixes fatal 10 MB kill every boot)
     * com.apple.assetsd: InactiveHard 22 -> 64 (fixes fatal kill in trial-134v4; keeps ActiveSoft=400)
     * com.apple.containermanagerd: ActiveSoft 12 -> 32, InactiveHard -> 24
     * com.apple.wifid: ActiveSoft 19 -> 32, InactiveHard 13 -> 24
   - Native camera & Redwood daemons (preventing fallback to Daemon.Override.Global = 6 MiB / Pri 40 / 32 threads!):
     * com.redwood.cam3ad & com.apple.cam3ad: ActiveSoft=256, InactiveHard=192, Pri 140,
       ThreadLimit=128, EnablePressuredExit=False, EnergyEfficiencyMode="UserInterface"
     * com.redwood.{hotd,varstore,thermald,rtcsync}: ActiveSoft=128, InactiveHard=128, Pri 140,
       EnablePressuredExit=False
   - XPC services:
     * com.apple.MapKit.SnapshotService: ActiveSoft=64, InactiveHard=48, Pri 60 (fixes bb-m1 L10370 kill)
   - Strict non-regression redlines: NEVER lowers or removes backboardd, CommCenter, audiomxd,
     runningboardd, or cameracaptured. Emits native Apple binary plist (bplist00).
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import plistlib
from pathlib import Path
import sys
from typing import Any


REQUIRED_BTD_MACH_SERVICES = (
    "com.apple.bluetooth.xpc",
    "com.apple.server.bluetooth",
    "com.apple.BTAudioHALPlugin.xpc",
)

REQUIRED_BTD_ENV = {
    # Wave 17: H4BC:POSIX speaks standard H4 over Skywalk/POSIX and supplies non-NULL
    # transport slot[+0x60] (0x1001969e0) in iOS 26 23G90 bluetoothd, fixing the Apple
    # H4[+0x60]==NULL braaz x0 PAC exception (namespace=28, code=0x105) on stopStack().
    "BT_HCI_TRANSPORT": "H4BC:POSIX",
    "BT_CHIP": "ACI BT",
}

BTD_THROTTLE_INTERVAL_SECS = 60

# On-demand local ShareSheet / Sharing MachServices preserved for com.apple.sharingd.plist
# (strictly strips all 23 cloud / APS / Alloy IDS wake / Handoff / Continuity / Watch / TV /
# HomePod / Vision / DDUI / paired-device services to guarantee 0 dark-screen wakeup regression).
SHARINGD_ALLOWED_MACH_SERVICES = (
    "com.apple.SharingServices",
    "com.apple.sharing.HUD",
    "com.apple.sharing.accessibility",
    "com.apple.sharing.airdrop.service",
    "com.apple.sharing.collaborationuserdefaults",
    "com.apple.sharing.sharesheet",
    "com.apple.sharing.sharesheetrecipients",
    "com.apple.sharing.sharesheetuserdefaults",
    "com.apple.sharing.transfer-observer",
    "com.apple.sharingd",
    "com.apple.sharingd.nsxpc",
)

SHARINGD_REQUIRED_MACH_SERVICES = (
    "com.apple.SharingServices",
    "com.apple.sharing.sharesheet",
    "com.apple.sharing.sharesheetrecipients",
    "com.apple.sharing.sharesheetuserdefaults",
    "com.apple.sharingd",
    "com.apple.sharingd.nsxpc",
)

SHARINGD_FORBIDDEN_MACH_TOKENS = (
    ".aps",
    ".alloy.",
    "-idswake",
    ".handoff.",
    "usernotifications.delegate",
    "DDUI",
    "DeviceDiscoveryUI",
    "b332setup",
    "paireddevice",
    "pairedcontactmanager",
    "pinpairing",
    "remote-text-editing",
    "classroom-transfer",
    "adnotice",
    "secureimport",
)

SHARINGD_THROTTLE_INTERVAL_SECS = 60
SHARINGD_EXIT_TIMEOUT_SECS = 3

# Wave 21: Strict on-demand local Control Center / AppIntents MachServices for com.apple.siriactionsd.plist
# (strips all 7 LaunchEvents background wake streams incl. notifyd/distnoted/biome/coreduet/rapport
# and all cloud/APS/Alloy-idswake/Watch-pairedsync/notification-delegate MachServices -> 0 background wakeups).
SIRIACTIONSD_REQUIRED_MACH_SERVICES = (
    "com.apple.siri.VoiceShortcuts.xpc",
    "com.apple.siriactionsd.xpc",
)
SIRIACTIONSD_ALLOWED_MACH_SERVICES = (
    "com.apple.shortcuts.dialogpresentation",
    "com.apple.siri.VoiceShortcuts.xpc",
    "com.apple.siriactionsd.xpc",
)
SIRIACTIONSD_FORBIDDEN_MACH_TOKENS = (
    ".aps",
    "com.apple.aps.",
    "-idswake",
    ".alloy.",
    "pairedsync",
    "usernotifications.delegate",
)
SIRIACTIONSD_THROTTLE_INTERVAL_SECS = 60
SIRIACTIONSD_EXIT_TIMEOUT_SECS = 3

# v29 Track 2B-B: On-demand stock 23G90 CoreSpotlightService (pure lexical indexing only; 0 RunAtLoad/LaunchEvents)
CORESPOTLIGHT_ALLOWED_MACH_SERVICES = (
    "com.apple.corespotlightservice",
)
CORESPOTLIGHT_THROTTLE_INTERVAL_SECS = 60
CORESPOTLIGHT_EXIT_TIMEOUT_SECS = 5

# Strictly forbidden heavy background/AI/telemetry daemons (must NEVER be restored active)
V29_FORBIDDEN_DAEMON_LABELS = (
    "com.apple.PerfPowerServices",
    "com.apple.assistantd",
    "com.apple.duetexpertd",
    "com.apple.coreduetd",
    "com.apple.spotlightknowledged",
)

# v50: Non-core cloud/HomeKit/AppleCard/FindMy/Fitness+/AppleCare daemons whose *.aps MachServices
# are boot-poked by apsd (~365 MiB RAM + ~40s boot CPU on unactivated NX789J where APNs publicToken=0).
# Stripping ONLY their .aps push-wake MachServices preserves 100% of local app XPC services on-demand!
NONCORE_APS_PRUNE_FILES = (
    "com.apple.homed.plist",
    "com.apple.fitcore.plist",
    "com.apple.financed.plist",
    "com.apple.transparencyd.plist",
    "com.apple.findmy.findmylocated.plist",
    "com.apple.StatusKitAgent.plist",
    "com.apple.Maps.mapssyncd.plist",
    "com.apple.activitysharingd.plist",
    "com.apple.voicebankingd.plist",
    "com.apple.sociallayerd.plist",
    "com.apple.familycircled.plist",
    "com.apple.avatarsd.plist",
    "com.apple.securemessagingagent.plist",
    "com.apple.ind.plist",
    "com.apple.icloudmailagent.plist",
    "com.apple.ndoagent.plist",
)

# Core/Auth/Store/Telephony/Search daemons whose APS MachServices must NEVER be stripped
PROTECTED_APS_DAEMON_LABELS = frozenset({
    "com.apple.SpringBoard",
    "com.apple.CommCenter",
    "com.apple.chronod",
    "com.apple.imagent",
    "com.apple.identityservicesd",
    "com.apple.akd",
    "com.apple.accountsd",
    "com.apple.appleaccountd",
    "com.apple.appstored",
    "com.apple.amsaccountsd",
    "com.apple.amsengagementd",
    "com.apple.itunesstored",
    "com.apple.storekitd",
    "com.apple.jetpackassetd",
    "com.apple.apsd",
    "com.apple.securityd",
    "com.apple.parsecd",
    "com.apple.mobileassetd",
    "com.apple.mobiletimerd",
    "com.apple.TextInput.kbd",
    "com.apple.deviceaccessd",
})

# v56: Proven post-sign-in charging CloudKit 4097 / DASD CPU storm non-core daemons (#843).
# With com.apple.cloudd sunk by com.redwood.xpc-sink (ImmediateRejectServices), these daemons
# are woken via local XPC / -idswake / accounts-support after Apple ID sign-in and spin in an
# infinite CKErrorDomain Code=6 (4097) -> dasd reschedule loop (20+ min CPU in 10 min, loadavg 25..41).
# None of these 13 daemons is required by App Store, Settings, Camera, Push/Sign-In, Location,
# Sharing, or Spotlight. Double-barrier disable (Disabled=True + MachServices stripped) is also
# immune to stale /private/var/db/com.apple.xpc.launchd/disabled*.plist overrides on HFSX var_store.
CLOUDKIT_STORM_DISABLE_FILES = (
    # 8 real-device v55-all post-sign-in stormers (#843):
    "com.apple.homed.plist",
    "com.apple.financed.plist",
    "com.apple.Maps.mapssyncd.plist",
    "com.apple.voicebankingd.plist",
    "com.apple.StatusKitAgent.plist",
    "com.apple.transparencyd.plist",
    "com.apple.Maps.pushdaemon.plist",
    "com.apple.maps.destinationd.plist",
    # 2 orphan CloudKit/CoreData-CloudKit DASD retry amplifiers (100% unused when cloudd is sunk):
    "com.apple.ckdiscretionaryd.plist",
    "com.apple.coredatad.plist",
    # 3 direct HomeKit / KeyTransparency companion daemons (prevent secondary wakeups):
    "com.apple.homeenergyd.plist",
    "com.apple.homeeventsd.plist",
    "com.apple.transparencyStaticKey.plist",
)

CLOUDKIT_STORM_DISABLE_LABELS = frozenset({
    "com.apple.homed",
    "com.apple.financed",
    "com.apple.Maps.mapssyncd",
    "com.apple.voicebankingd",
    "com.apple.StatusKitAgent",
    "com.apple.transparencyd",
    "com.apple.Maps.mapspushd",
    "com.apple.maps.destinationd",
    "com.apple.ckdiscretionaryd",
    "com.apple.coredatad",
    "com.apple.homeenergyd",
    "com.apple.homeeventsd",
    "com.apple.transparencyStaticKey",
})

# Stage 1B iCloud anti-lockout isolation (kept strictly separate from v56's 13-daemon list):
# Local CoreADI / MidService (com.apple.adid) has no genuine Apple Silicon hardware FairPlay
# identity on NX789J and returns -43004/-45061, which can trigger Apple account risk lockouts
# (ec=-20209) during Settings iCloud sign-in while all Anisette requests already route through
# redwood_anisetted.
ICLOUD_RISK_ISOLATE_FILES = (
    "com.apple.adid.plist",
)

ICLOUD_RISK_ISOLATE_LABELS = frozenset({
    "com.apple.adid",
})

# Wave 20: Local client MachServices of com.apple.StatusKitAgent that MUST be sunk by
# com.redwood.xpc-sink (held in pandora_sink, NEVER ImmediateRejectServices!) whenever
# com.apple.StatusKitAgent is disabled. Without a live MachService endpoint, MobileSMS
# (IMHandleOffGridStateManager / IMHandleAvailabilityManager -> CKCoreChatController)
# spins at ~12,700 NSXPCConnection/s on the main thread (123.4% CPU freeze, 2.15 GB RSS
# leak, launchd 38.4% CPU). APS/IDS push-wake endpoints (.aps / -idswake) are NEVER sunk.
STATUSKIT_SINK_MACH_SERVICES = (
    "com.apple.StatusKit.local",
    "com.apple.StatusKit.presence",
    "com.apple.StatusKit.publish",
    "com.apple.StatusKit.subscribe",
)

PANDORA_SINK_MAX_SERVICES = 128

# Hard non-regression guard: daemons backing App Store, Settings, Camera, Push/Sign-In,
# Location, Sharing, Spotlight, Telephony, Audio, or system core must NEVER be disabled by v56.
PROTECTED_CORE_DAEMON_LABELS = PROTECTED_APS_DAEMON_LABELS | frozenset({
    "com.apple.backboardd",
    "com.apple.runningboardd",
    "com.apple.cameracaptured",
    "com.apple.assetsd",
    "com.apple.mediaserverd",
    "com.apple.audiomxd",
    "com.apple.locationd",
    "com.apple.geod",
    "com.apple.navd",
    "com.apple.sharingd",
    "com.apple.FileProvider",
    "com.apple.quicklook.ThumbnailsAgent",
    "com.apple.searchd",
    "com.apple.corespotlightservice",
    "com.apple.wifid",
    "com.apple.bluetoothd",
    "com.apple.nsurlsessiond",
    "com.apple.lsd",
    "com.apple.containermanagerd",
    "com.apple.nehelper",
    "com.apple.dasd",
    "com.apple.mobileactivationd",
    "com.apple.donotdisturbd",
    # Wave 23: com.apple.followupd MUST remain enabled so boot-time CoreFollowUp badge
    # reconciliation zeroes SpringBoard's Settings icon badge; disabling followupd orphans
    # badge "1" permanently (Lakr233/vphone-cli post_setup_signin_and_appstore.md).
    "com.apple.followupd",
})

SEARCHD_REQUIRED_MACH_SERVICES = (
    "com.apple.searchd",
    "com.apple.spotlight.SearchAgent",
    "com.apple.spotlight.IndexAgent",
    "com.apple.spotlight.IndexDelegateAgent",
)

SEARCHD_STRIP_MACH_SERVICES = frozenset({
    "com.apple.searchd.background",
})

DASD_REQUIRED_MACH_SERVICES = (
    "com.apple.duetactivityscheduler",
    "com.apple.dasd.end-prewarm",
)

DASD_REQUIRED_EVENT_STREAM = "com.apple.bg.system.task"

STORM_DAEMON_THROTTLE_SECS = 60
STORM_DAEMON_EXIT_TIMEOUT_SECS = 5

# Wave 23: Unactivated push/Alloy/notification wakeup MachServices on com.apple.appleidsetupd.
# Manual Settings Apple ID sign-in & App Store login rely on akd/appleaccountd/accountsd/
# amsaccountsd (NOT appleidsetupd, which drives proximity setup and CoreFollowUp nags).
APPLEIDSETUPD_FORBIDDEN_MACH_TOKENS = (
    ".aps",
    "com.apple.aps.",
    "-idswake",
    ".alloy.",
    "usernotifications.delegate",
)


def _is_forbidden_appleidsetupd_service(service_name: str) -> bool:
    low = service_name.lower()
    if low.endswith(".aps") or low.endswith("-idswake"):
        return True
    return any(tok in low for tok in APPLEIDSETUPD_FORBIDDEN_MACH_TOKENS)


def _publishes_event_stream(val: Any, stream: str) -> bool:
    """Return True iff a launchd PublishesEvents value declares the given event stream."""
    if isinstance(val, str):
        return val == stream
    if isinstance(val, (list, tuple)):
        return stream in val
    if isinstance(val, dict):
        return stream in val
    return False

# Targeted 8 GiB NX789J Jetsam tuning overrides (merged non-destructively into stock V53 plist)
# Wave-68 + P2-7d (3): with Wave-67 kIOMemoryLedgerTagGraphics accounting billing ~1.5-2.0 GiB of
# private GPU BOs into phys_footprint, Wave-68 zero-copy mmap metallibs (-3.9 GiB), Wave-69 SPIR-V
# prune (-1.3 GiB), Wave-72 backboardd isolation (-250 MiB), and Wave-74 AppMedium pcache isolation
# (-100+ MiB), keep App ActiveSoft=5120 / ActiveHard=5632 MiB (~71% of 7,935 MiB) and relax
# InactiveSoft 256 -> 384 MiB (still far below stock 1024 MiB hog threshold) for smoother daily
# multi-app switching while keeping Wave-67/68 kernel GPU headroom & pre-kill reclaim guards active.
JETSAM_APP_GLOBAL_UPDATES: dict[str, Any] = {
    "ActiveSoftMemoryLimit": 5120,
    "ActiveHardMemoryLimit": 5632,
    "InactiveSoftMemoryLimit": 384,
    "FreezerEligible": True,
    "MallocLargeCache": True,
    "ThreadLimit": 512,
}

JETSAM_DAEMON_UPDATES: dict[str, dict[str, Any]] = {
    "com.apple.SpringBoard": {
        "ActiveSoftMemoryLimit": 768,
        "InactiveSoftMemoryLimit": 768,
    },
    "com.apple.lsd": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.linkd": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.assetsd": {
        "InactiveHardMemoryLimit": 64,
    },
    "com.apple.containermanagerd": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.wifid": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    # Wave-4: eliminate observed ActiveSoft 6/10 MiB Jetsam warnings on 8 GiB NX789J (v14 com6_live L2784/L3114)
    "com.apple.nehelper": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.liveactivitiesd": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    # v20 P0-3a: fix fatal com.apple.deviceaccessd InactiveHard=6 MiB Jetsam SIGKILL (v18-ab1 L7164-7167)
    "com.apple.deviceaccessd": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    # v18 P1 airbag: raise audiomxd InactiveHardMemoryLimit 75 -> 160 MiB on 8 GiB NX789J
    # while strictly preserving ActiveSoftMemoryLimit=200 / JetsamPriority=140 / NoExcResourceDuringAudio=True
    "com.apple.audiomxd": {
        "InactiveHardMemoryLimit": 160,
    },
    # Native camera cam3ad (M0 bionic_elf multi-thread PT_TLS + Stock 21-lib closure, aligned with com.redwood.cam3ad.plist 384/512 MiB)
    "com.redwood.cam3ad": {
        "ActiveSoftMemoryLimit": 384,
        "InactiveHardMemoryLimit": 512,
        "JetsamPriority": 140,
        "ThreadLimit": 128,
        "EnablePressuredExit": False,
        "EnergyEfficiencyMode": "UserInterface",
    },
    "com.apple.cam3ad": {
        "ActiveSoftMemoryLimit": 384,
        "InactiveHardMemoryLimit": 512,
        "JetsamPriority": 140,
        "ThreadLimit": 128,
        "EnablePressuredExit": False,
        "EnergyEfficiencyMode": "UserInterface",
    },
    # Native stock Goodix GT9916 THP daemon (20 MHz SE4 GSI DMA + Bionic libgdix_{tsc,tsa,afe}; ~131 MiB BSS RSS)
    "com.redwood.thpd": {
        "ActiveSoftMemoryLimit": 256,
        "InactiveHardMemoryLimit": 256,
        "JetsamPriority": 150,
        "ThreadLimit": 64,
        "EnablePressuredExit": False,
        "EnergyEfficiencyMode": "UserInterface",
    },
    # Protect Redwood system daemons in V53 table as well (never fall back to 6 MiB Global)
    "com.redwood.hotd": {
        "ActiveSoftMemoryLimit": 128,
        "InactiveHardMemoryLimit": 128,
        "JetsamPriority": 140,
        "EnablePressuredExit": False,
    },
    "com.redwood.varstore": {
        "ActiveSoftMemoryLimit": 128,
        "InactiveHardMemoryLimit": 128,
        "JetsamPriority": 140,
        "EnablePressuredExit": False,
    },
    "com.redwood.thermald": {
        "ActiveSoftMemoryLimit": 128,
        "InactiveHardMemoryLimit": 128,
        "JetsamPriority": 140,
        "EnablePressuredExit": False,
    },
    "com.redwood.rtcsync": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 64,
        "JetsamPriority": 140,
        "EnablePressuredExit": False,
    },
    # v32: local loopback SAP/Mescal signer LaunchDaemon (Unicorn JIT + CoreFP ~106 MiB RSS, 0.0% idle CPU)
    "com.redwood.sapd": {
        "ActiveSoftMemoryLimit": 256,
        "InactiveHardMemoryLimit": 256,
        "JetsamPriority": 100,
        "ThreadLimit": 64,
        "EnablePressuredExit": False,
    },
    # v47/v76: opt-in on-device clean-room MIT apple-auth loopback Anisette daemon (127.0.0.1:6969, ~4 MiB RSS)
    # Keep EnablePressuredExit=False so launchd never SIGKILL-respawn loops it and drops :6969 -> akd -8025.
    "com.redwood.anisetted": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
        "JetsamPriority": 100,
        "EnablePressuredExit": False,
    },
    # v59: opt-in on-device pure-arm64 Unicorn W^X Absinthe/NAC daemon (127.0.0.1:19836)
    # Peak ~90 MiB during one-time Apple CDN AppleAccount extraction, drops to <5 MiB RSS after 180s idle teardown.
    "com.redwood.nacd": {
        "ActiveSoftMemoryLimit": 192,
        "InactiveHardMemoryLimit": 128,
        "JetsamPriority": 100,
        "ThreadLimit": 32,
        "EnablePressuredExit": False,
    },
    # v54: opt-in PathState-gated loopback Clash/Mihomo manager (127.0.0.1:9091, 0 procs if not installed)
    "com.redwood.clashmgr": {
        "ActiveSoftMemoryLimit": 128,
        "InactiveHardMemoryLimit": 96,
        "JetsamPriority": 100,
        "EnablePressuredExit": False,
    },
    # MapKit.SnapshotService runs as type:daemon on iOS 26.6.2 (Wave-61: raise 64/48 -> 96/64 to eliminate residual kills)
    "com.apple.MapKit.SnapshotService": {
        "ActiveSoftMemoryLimit": 96,
        "InactiveHardMemoryLimit": 64,
        "JetsamPriority": 60,
    },
    # v24 Files.app / ShareSheet / QuickLook Jetsam relief (fix fileproviderd SIGKILL -9 at 12 MiB)
    "com.apple.FileProvider": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    "com.apple.quicklook.ThumbnailsAgent": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.sharingd": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 64,
    },
    # v29 Track 2B-B: on-demand CoreSpotlightService lexical index budget (EnablePressuredExit=True)
    "com.apple.corespotlightservice": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    # v44: protect Apple ID / AuthKit / Store daemons from mid-login / idle Jetsam SIGKILL on 8 GiB NX789J
    # (stock InactiveHard 8-15 MiB sits far below live 19-32 MiB arm64e RSS during 2FA/sign-in pauses)
    "com.apple.akd": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    "com.apple.accountsd": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.appleaccountd": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.appstored": {
        "ActiveSoftMemoryLimit": 96,
        "InactiveHardMemoryLimit": 64,
    },
    "com.apple.amsaccountsd": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    "com.apple.amsengagementd": {
        "ActiveSoftMemoryLimit": 128,
        "InactiveHardMemoryLimit": 96,
    },
    "com.apple.storekitd": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.jetpackassetd": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    # v46: prevent mediaplaybackd InactiveHard 25 MiB bug-298 kill after video playback (ActiveSoft=2300 preserved)
    # and protect iCloud / iCloud Drive sign-in daemons (cloudd 24/24, bird 12/12) on 8 GiB NX789J
    "com.apple.mediaplaybackd": {
        "InactiveHardMemoryLimit": 160,
    },
    "com.apple.cloudd": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    "com.apple.bird": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    # Stage 2B/3: protect iCloud Photos (cloudphotod, stock 24/24) & APNs (apsd, stock 24/24)
    "com.apple.cloudphotod": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    "com.apple.apsd": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    # P2-8: protect native iMessage daemons from Jetsam SIGKILL on 8 GiB NX789J
    # (live RSS: identityservicesd ~54.5 MiB vs stock 60/60, imagent ~52.1 MiB vs stock 45/45,
    # imtransferagent killed -9 at stock 30/30)
    "com.apple.identityservicesd": {
        "ActiveSoftMemoryLimit": 96,
        "InactiveHardMemoryLimit": 72,
    },
    "com.apple.imagent": {
        "ActiveSoftMemoryLimit": 80,
        "InactiveHardMemoryLimit": 64,
    },
    "com.apple.imcore.imtransferagent": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    # Stage 2C: protect PCS MasterKey (sbd, stock 10/10), ProtectedCloudKeySyncing (stock 12), & ckdiscretionaryd
    "com.apple.SecureBackupDaemon": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.protectedcloudstorage.protectedcloudkeysyncing": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.ckdiscretionaryd": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    # w58d: protect iCloud Key-Value Store (syncdefaultsd/com.apple.kvsd) & Game Center (gamed)
    # on-demand daemons required by Resident Evil 4 & App Store games for system save data
    "com.apple.syncdefaultsd": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.gamed": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    # Wave-61: eliminate observed high-frequency 6 MiB Daemon Global per-process Jetsam crash-loops
    # (gamepolicyd: 102x/day at ~16.5 MiB RSS; iconservicesagent: 3x/day; promotedcontentd: 2x/day)
    "com.apple.gamepolicyd": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.iconservices.iconservicesagent": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.promotedcontentd": {
        "ActiveSoftMemoryLimit": 24,
        "InactiveHardMemoryLimit": 16,
    },
    # Wave-93: protect CallHistorySyncHelper (stock 16/12 MiB) during CoreData/SQLite DB init & FaceTime/Phone Recents writes
    "com.apple.CallHistorySyncHelper": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    # Wave-95 (P3-8h/i/j): Jetsam budgets for restored strictly on-demand system app daemons
    "com.apple.nanotimekitcompaniond": {
        "ActiveSoftMemoryLimit": 96,
        "InactiveHardMemoryLimit": 64,
    },
    "com.apple.nanoprefsyncd.2": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.tipsd": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    "com.apple.bookassetd": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    "com.apple.bookdatastored": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    "com.apple.gamesaved": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.remindd": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    "com.apple.homed": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    "com.apple.icloud.findmydeviced": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.icloud.fmflocatord": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.icloud.searchpartyd": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    # Wave-100 (P3-8l): Jetsam budgets for restored strictly on-demand Screen Time & local Biome stream daemons
    # (stock 16/16 ScreenTimeAgent, 13/8 UsageTrackingAgent, 12/12 biomed are tight during arm64e CoreData init)
    "com.apple.ScreenTimeAgent": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.ScreenTimeSettingsAgent": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.UsageTrackingAgent": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.biomed": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.findmy.findmylocated": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
}

JETSAM_EXTENSION_UPDATES: dict[str, dict[str, Any]] = {
    # v24 LocalStorageFileProvider.appex extension point (stock 20/20 MiB hard cap; preserves JetsamPriority=90)
    "com.apple.fileprovider-nonui": {
        "ActiveHardMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
    },
    # v44 + Wave-61: eliminate residual FitnessWidget fatal ActiveHard 128 MB Jetsam kills (7x/day)
    "com.apple.widgetkit-extension": {
        "ActiveHardMemoryLimit": 160,
        "InactiveHardMemoryLimit": 128,
    },
    # Wave-61 + Wave-94: eliminate third-party Chinese neural IME (e.g. WeType wxkb_plugin + TFLite)
    # fatal ActiveHard 256 MiB kills (live peak ~264 MB during typing) & 32-thread watermark alerts on 8 GiB NX789J
    "com.apple.keyboard-service": {
        "ActiveHardMemoryLimit": 512,
        "InactiveHardMemoryLimit": 384,
        "ThreadLimit": 64,
    },
}

JETSAM_XPCSERVICE_UPDATES: dict[str, dict[str, Any]] = {
    "com.apple.MapKit.SnapshotService": {
        "ActiveSoftMemoryLimit": 96,
        "InactiveHardMemoryLimit": 64,
        "JetsamPriority": 60,
    },
    # Wave-97: raise XPCService.Override 150/150 -> 256/192 MiB to stop EXC_RESOURCE corpse dumps in Watch Face Gallery
    "com.apple.NTKFaceSnapshotService": {
        "ActiveSoftMemoryLimit": 256,
        "InactiveHardMemoryLimit": 192,
    },
    # v24 Files.app / FileProvider XPCServices (escape 6/6 MiB XPCService Global hard cap)
    "com.apple.DocumentManagerCore.Downloads": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.DocumentManagerCore.Rename": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.FileProviderDaemon.FPCKService": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
}

JETSAM_SYSTEM_XPCSERVICE_UPDATES: dict[str, dict[str, Any]] = {
    # v45: eliminate last recurring bug 298 Jetsam kill (com.apple.MapKit.SnapshotService InactiveHard 14 -> 128 MiB)
    # and raise tiny 8-10 MiB caps on Store/UIKit/AXMedia system XPC services on 8 GiB NX789J
    "com.apple.MapKit.SnapshotService": {
        "InactiveHardMemoryLimit": 128,
    },
    "com.apple.AMPIDService": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.UIKit.SecureControlService": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.AXMediaUtilitiesService": {
        "InactiveHardMemoryLimit": 64,
    },
}

# Critical system daemons whose stock limits/priorities must NEVER be reduced or deleted
PROTECTED_STOCK_DAEMONS = (
    "com.apple.backboardd",
    "com.apple.CommCenter",
    "com.apple.runningboardd",
    "com.apple.cameracaptured",
)


def _limit_ge(new_val: int, old_val: int) -> bool:
    """In Jetsam plist semantics, -1 means unlimited (> any finite positive MiB limit)."""
    if new_val == -1:
        return True
    if old_val == -1:
        return False
    return new_val >= old_val


def patch_bluetoothd_plist(raw_bytes: bytes, mode: str = "on-demand") -> tuple[bytes, dict[str, Any]]:
    """Patch com.apple.bluetoothd.plist to eliminate 10s idle respawn storms while preserving full BT enablement."""
    if mode not in ("on-demand", "keep-run-at-load"):
        raise ValueError(f"unsupported bluetoothd mode: {mode!r}")

    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.apple.bluetoothd":
        raise ValueError("input plist is not com.apple.bluetoothd")

    patched = copy.deepcopy(orig)

    # Ensure Bluetooth stays enabled & wired for H4BC:POSIX / ACI BT
    patched.pop("Disabled", None)
    env = dict(patched.get("EnvironmentVariables") or {})
    env.setdefault("OS_ACTIVITY_ENABLE_DYNAMIC", "1")
    for k, v in REQUIRED_BTD_ENV.items():
        env[k] = v
    patched["EnvironmentVariables"] = env

    # Validate MachServices remain completely intact (never drop any service!)
    ms = patched.get("MachServices")
    if not isinstance(ms, dict) or not ms:
        raise ValueError("com.apple.bluetoothd.plist missing MachServices")
    missing_ms = [s for s in REQUIRED_BTD_MACH_SERVICES if s not in ms]
    if missing_ms:
        raise ValueError(f"com.apple.bluetoothd.plist missing required MachServices: {missing_ms}")

    removed_keys: list[str] = []
    for k in ("KeepAlive", "PublishesEvents", "LaunchEvents"):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    patched["RunAtLoad"] = (mode == "keep-run-at-load")
    patched["ThrottleInterval"] = BTD_THROTTLE_INTERVAL_SECS
    patched["ExitTimeOut"] = int(patched.get("ExitTimeOut", 5))

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    # Round-trip sanity verify
    check = plistlib.loads(out)
    assert check["MachServices"] == orig["MachServices"], "MachServices drifted during patch"
    assert check.get("Disabled") is not True
    assert check["ThrottleInterval"] == BTD_THROTTLE_INTERVAL_SECS
    assert "KeepAlive" not in check
    assert "PublishesEvents" not in check
    assert "LaunchEvents" not in check
    for k, v in REQUIRED_BTD_ENV.items():
        assert check["EnvironmentVariables"].get(k) == v

    report = {
        "label": check["Label"],
        "mode": mode,
        "run_at_load": check["RunAtLoad"],
        "throttle_interval": check["ThrottleInterval"],
        "removed_keys": removed_keys,
        "mach_services_count": len(check["MachServices"]),
        "exit_timeout": check["ExitTimeOut"],
    }
    return out, report


def _is_forbidden_sharingd_service(svc: str) -> bool:
    return any(tok in svc for tok in SHARINGD_FORBIDDEN_MACH_TOKENS)


def patch_sharingd_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Sanitize stock 23G90 com.apple.sharingd.plist to strict on-demand local ShareSheet/Sharing only.

    Eliminates RunAtLoad, KeepAlive, PublishesEvents, LaunchEvents, and all 23 cloud/APS/Alloy/
    Handoff/Continuity/Watch/TV/HomePod/Vision/DDUI MachServices so dark-screen wakeup count
    remains 0 while SharingUIService and ShareSheet XPC lookups succeed on demand.
    """
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.apple.sharingd":
        raise ValueError("input plist is not com.apple.sharingd")

    orig_ms = orig.get("MachServices")
    if not isinstance(orig_ms, dict) or not orig_ms:
        raise ValueError("com.apple.sharingd.plist missing MachServices")

    patched = copy.deepcopy(orig)
    removed_keys: list[str] = []
    for k in ("Disabled", "KeepAlive", "PublishesEvents", "LaunchEvents"):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    allowed_set = set(SHARINGD_ALLOWED_MACH_SERVICES)
    kept_ms = {svc: val for svc, val in orig_ms.items() if svc in allowed_set}
    dropped_ms = sorted(svc for svc in orig_ms if svc not in allowed_set)

    missing_req = [s for s in SHARINGD_REQUIRED_MACH_SERVICES if s not in kept_ms]
    if missing_req:
        raise ValueError(f"com.apple.sharingd.plist missing required ShareSheet MachServices: {missing_req}")
    forbidden_kept = [s for s in kept_ms if _is_forbidden_sharingd_service(s)]
    if forbidden_kept:
        raise ValueError(f"com.apple.sharingd.plist retained forbidden cloud/wake MachServices: {forbidden_kept}")

    patched["MachServices"] = kept_ms
    patched["RunAtLoad"] = False
    patched["EnablePressuredExit"] = True
    patched["EnableTransactions"] = True
    patched["ProcessType"] = "Adaptive"
    patched["ExitTimeOut"] = SHARINGD_EXIT_TIMEOUT_SECS
    patched["ThrottleInterval"] = SHARINGD_THROTTLE_INTERVAL_SECS
    patched["StandardOutPath"] = "/dev/null"
    patched["StandardErrorPath"] = "/dev/null"
    patched["UserName"] = str(patched.get("UserName") or "mobile")

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == "com.apple.sharingd"
    assert check.get("Disabled") is not True
    assert check["RunAtLoad"] is False
    assert check["EnablePressuredExit"] is True
    assert check["EnableTransactions"] is True
    assert check["ThrottleInterval"] == SHARINGD_THROTTLE_INTERVAL_SECS
    assert check["ExitTimeOut"] == SHARINGD_EXIT_TIMEOUT_SECS
    for k in ("KeepAlive", "PublishesEvents", "LaunchEvents"):
        assert k not in check
    for req in SHARINGD_REQUIRED_MACH_SERVICES:
        assert req in check["MachServices"], f"missing required MachService {req}"
    assert all(not _is_forbidden_sharingd_service(s) for s in check["MachServices"])
    assert set(check["MachServices"].keys()).issubset(allowed_set)

    report = {
        "label": check["Label"],
        "run_at_load": check["RunAtLoad"],
        "enable_pressured_exit": check["EnablePressuredExit"],
        "throttle_interval": check["ThrottleInterval"],
        "exit_timeout": check["ExitTimeOut"],
        "removed_keys": removed_keys,
        "mach_services_orig": len(orig_ms),
        "mach_services_kept": len(check["MachServices"]),
        "mach_services_dropped": len(dropped_ms),
        "kept_services": sorted(check["MachServices"].keys()),
    }
    return out, report


def _is_forbidden_siriactionsd_service(svc: str) -> bool:
    low = svc.lower()
    return any(tok in low for tok in SIRIACTIONSD_FORBIDDEN_MACH_TOKENS)


def patch_siriactionsd_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Sanitize com.apple.siriactionsd.plist to strict on-demand local Control Center / AppIntents.

    Eliminates all 7 LaunchEvents streams (notifyd/distnoted/biome/coreduetcontext/cascade/rapport/
    appprotection), KeepAlive, PublishesEvents, BackgroundTasks, and all cloud/APS/Alloy-idswake/
    Watch-pairedsync/notification-delegate MachServices so siriactionsd causes ZERO idle/boot/unlock
    background wakeups while preserving Control Center ControlWidget AppIntents on demand.
    """
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.apple.siriactionsd":
        raise ValueError("input plist is not com.apple.siriactionsd")

    orig_ms = orig.get("MachServices")
    if not isinstance(orig_ms, dict) or not orig_ms:
        raise ValueError("com.apple.siriactionsd.plist missing MachServices")

    patched = copy.deepcopy(orig)
    removed_keys: list[str] = []
    for k in ("Disabled", "KeepAlive", "PublishesEvents", "LaunchEvents", "BackgroundTasks"):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    allowed_set = set(SIRIACTIONSD_ALLOWED_MACH_SERVICES)
    kept_ms = {svc: val for svc, val in orig_ms.items() if svc in allowed_set}
    dropped_ms = sorted(svc for svc in orig_ms if svc not in allowed_set)

    missing_req = [s for s in SIRIACTIONSD_REQUIRED_MACH_SERVICES if s not in kept_ms]
    if missing_req:
        raise ValueError(f"com.apple.siriactionsd.plist missing required MachServices: {missing_req}")
    forbidden_kept = [s for s in kept_ms if _is_forbidden_siriactionsd_service(s)]
    if forbidden_kept:
        raise ValueError(f"com.apple.siriactionsd.plist retained forbidden wake MachServices: {forbidden_kept}")

    patched["MachServices"] = kept_ms
    patched["RunAtLoad"] = False
    patched["EnablePressuredExit"] = True
    patched["EnableTransactions"] = True
    patched["ProcessType"] = "Adaptive"
    patched["ExitTimeOut"] = SIRIACTIONSD_EXIT_TIMEOUT_SECS
    patched["ThrottleInterval"] = SIRIACTIONSD_THROTTLE_INTERVAL_SECS
    patched["StandardOutPath"] = "/dev/null"
    patched["StandardErrorPath"] = "/dev/null"
    patched["UserName"] = str(patched.get("UserName") or "mobile")

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == "com.apple.siriactionsd"
    assert check.get("Disabled") is not True
    assert check["RunAtLoad"] is False
    assert check["EnablePressuredExit"] is True
    assert check["EnableTransactions"] is True
    assert check["ThrottleInterval"] == SIRIACTIONSD_THROTTLE_INTERVAL_SECS
    assert check["ExitTimeOut"] == SIRIACTIONSD_EXIT_TIMEOUT_SECS
    for k in ("KeepAlive", "PublishesEvents", "LaunchEvents", "BackgroundTasks"):
        assert k not in check
    for req in SIRIACTIONSD_REQUIRED_MACH_SERVICES:
        assert req in check["MachServices"], f"missing required MachService {req}"
    assert all(not _is_forbidden_siriactionsd_service(s) for s in check["MachServices"])
    assert set(check["MachServices"].keys()).issubset(allowed_set)

    report = {
        "label": check["Label"],
        "run_at_load": check["RunAtLoad"],
        "enable_pressured_exit": check["EnablePressuredExit"],
        "throttle_interval": check["ThrottleInterval"],
        "exit_timeout": check["ExitTimeOut"],
        "removed_keys": removed_keys,
        "mach_services_orig": len(orig_ms),
        "mach_services_kept": len(check["MachServices"]),
        "mach_services_dropped": len(dropped_ms),
        "kept_services": sorted(check["MachServices"].keys()),
        "dropped_services": dropped_ms,
    }
    return out, report


def patch_corespotlightservice_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Sanitize stock 23G90 com.apple.corespotlightservice.plist to strict on-demand lexical indexing.

    Enforces RunAtLoad=False, EnablePressuredExit=True, EnableTransactions=True, strips any
    KeepAlive/PublishesEvents/LaunchEvents/Disabled keys, restricts MachServices strictly to
    com.apple.corespotlightservice, and caps ThrottleInterval=60 / ExitTimeOut=5.
    """
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.apple.corespotlightservice":
        raise ValueError("input plist is not com.apple.corespotlightservice")

    orig_ms = orig.get("MachServices")
    if not isinstance(orig_ms, dict) or "com.apple.corespotlightservice" not in orig_ms:
        raise ValueError("com.apple.corespotlightservice.plist missing required MachService")

    patched = copy.deepcopy(orig)
    removed_keys: list[str] = []
    for k in ("Disabled", "KeepAlive", "PublishesEvents", "LaunchEvents"):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    allowed_set = set(CORESPOTLIGHT_ALLOWED_MACH_SERVICES)
    kept_ms = {svc: True for svc in CORESPOTLIGHT_ALLOWED_MACH_SERVICES if svc in orig_ms}
    dropped_ms = sorted(svc for svc in orig_ms if svc not in allowed_set)

    patched["MachServices"] = kept_ms
    patched["RunAtLoad"] = False
    patched["EnablePressuredExit"] = True
    patched["EnableTransactions"] = True
    patched["ThrottleInterval"] = CORESPOTLIGHT_THROTTLE_INTERVAL_SECS
    patched["ExitTimeOut"] = CORESPOTLIGHT_EXIT_TIMEOUT_SECS
    patched["StandardOutPath"] = "/dev/null"
    patched["StandardErrorPath"] = "/dev/null"
    patched["UserName"] = str(patched.get("UserName") or "mobile")

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == "com.apple.corespotlightservice"
    assert check.get("Disabled") is not True
    assert check["RunAtLoad"] is False
    assert check["EnablePressuredExit"] is True
    assert check["EnableTransactions"] is True
    assert check["ThrottleInterval"] == CORESPOTLIGHT_THROTTLE_INTERVAL_SECS
    assert check["ExitTimeOut"] == CORESPOTLIGHT_EXIT_TIMEOUT_SECS
    for k in ("KeepAlive", "PublishesEvents", "LaunchEvents"):
        assert k not in check
    assert set(check["MachServices"].keys()) == allowed_set

    report = {
        "label": check["Label"],
        "run_at_load": check["RunAtLoad"],
        "enable_pressured_exit": check["EnablePressuredExit"],
        "enable_transactions": check["EnableTransactions"],
        "throttle_interval": check["ThrottleInterval"],
        "exit_timeout": check["ExitTimeOut"],
        "removed_keys": removed_keys,
        "mach_services_orig": len(orig_ms),
        "mach_services_kept": len(check["MachServices"]),
        "mach_services_dropped": len(dropped_ms),
        "kept_services": sorted(check["MachServices"].keys()),
    }
    return out, report


def patch_akd_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Sanitize stock 23G90 com.apple.akd.plist to strict on-demand AuthKit XPC.

    Preserves all 13 stock com.apple.ak.* MachServices (including com.apple.ak.auth.xpc
    and com.apple.ak.anisette.xpc), enforces RunAtLoad=False, EnablePressuredExit=True,
    EnableTransactions=True, UserName=mobile, and strips LaunchEvents/KeepAlive/Disabled
    so akd produces ZERO screen-lock or dark-standby background wakeups.
    """
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.apple.akd":
        raise ValueError("input plist is not com.apple.akd")

    orig_ms = orig.get("MachServices")
    if not isinstance(orig_ms, dict) or not orig_ms:
        raise ValueError("com.apple.akd.plist missing MachServices")
    for req_svc in ("com.apple.ak.auth.xpc", "com.apple.ak.anisette.xpc"):
        if req_svc not in orig_ms:
            raise ValueError(f"com.apple.akd.plist missing required MachService {req_svc}")

    patched = dict(orig)
    removed_keys: list[str] = []
    for k in ("KeepAlive", "PublishesEvents", "LaunchEvents", "Disabled"):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    patched["RunAtLoad"] = False
    patched["EnablePressuredExit"] = True
    patched["EnableTransactions"] = True
    patched["ThrottleInterval"] = 10
    patched["ExitTimeOut"] = 5
    patched["StandardOutPath"] = "/dev/null"
    patched["StandardErrorPath"] = "/dev/null"
    patched["UserName"] = str(patched.get("UserName") or "mobile")

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == "com.apple.akd"
    assert check.get("Disabled") is not True
    assert check["RunAtLoad"] is False
    assert check["EnablePressuredExit"] is True
    assert check["EnableTransactions"] is True
    assert check["UserName"] == "mobile"
    for k in ("KeepAlive", "PublishesEvents", "LaunchEvents"):
        assert k not in check
    assert "com.apple.ak.auth.xpc" in check["MachServices"]
    assert "com.apple.ak.anisette.xpc" in check["MachServices"]

    report = {
        "label": check["Label"],
        "run_at_load": check["RunAtLoad"],
        "enable_pressured_exit": check["EnablePressuredExit"],
        "enable_transactions": check["EnableTransactions"],
        "throttle_interval": check["ThrottleInterval"],
        "exit_timeout": check["ExitTimeOut"],
        "removed_keys": removed_keys,
        "mach_services_orig": len(orig_ms),
        "mach_services_kept": len(check["MachServices"]),
        "kept_services": sorted(check["MachServices"].keys()),
    }
    return out, report


def _is_aps_mach_service(name: str) -> bool:
    low = name.lower()
    return ".aps" in low or low.startswith("com.apple.aps.")


def _is_idswake_mach_service(name: str) -> bool:
    low = name.lower()
    return low.endswith("-idswake") or ".alloy." in low


def patch_strip_noncore_aps_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Strip *.aps and *-idswake push-wakeup MachServices from non-core cloud daemons while keeping local XPC."""
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or not orig.get("Label"):
        raise ValueError("input plist missing Label")
    label = str(orig["Label"])
    if label in PROTECTED_APS_DAEMON_LABELS:
        raise AssertionError(f"refusing to strip APS services from protected daemon {label}")

    orig_ms = orig.get("MachServices")
    if not isinstance(orig_ms, dict) or not orig_ms:
        raise ValueError(f"{label} missing MachServices")

    patched = copy.deepcopy(orig)
    removed_keys: list[str] = []
    for k in ("KeepAlive", "LaunchEvents", "PublishesEvents", "BackgroundTasks"):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    kept_ms: dict[str, Any] = {}
    removed_aps: list[str] = []
    removed_idswake: list[str] = []
    for svc, val in orig_ms.items():
        if _is_aps_mach_service(svc):
            removed_aps.append(svc)
        elif _is_idswake_mach_service(svc):
            removed_idswake.append(svc)
        else:
            kept_ms[svc] = val
    if not kept_ms:
        raise ValueError(f"{label} would have zero local MachServices left after APS/IDS strip")

    patched["MachServices"] = kept_ms
    patched["RunAtLoad"] = False
    patched["EnablePressuredExit"] = True
    patched["EnableTransactions"] = True
    patched["ThrottleInterval"] = max(int(patched.get("ThrottleInterval", 0) or 0), STORM_DAEMON_THROTTLE_SECS)
    patched["ExitTimeOut"] = int(patched.get("ExitTimeOut") or STORM_DAEMON_EXIT_TIMEOUT_SECS)

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == label
    assert check["RunAtLoad"] is False
    assert check["EnablePressuredExit"] is True
    assert check["EnableTransactions"] is True
    assert all(not _is_aps_mach_service(s) and not _is_idswake_mach_service(s) for s in check["MachServices"])
    assert len(check["MachServices"]) >= 1
    return out, {
        "label": label,
        "removed_aps": sorted(removed_aps),
        "removed_idswake": sorted(removed_idswake),
        "removed_keys": removed_keys,
        "mach_services_orig": len(orig_ms),
        "mach_services_kept": len(check["MachServices"]),
    }


HOMED_EXTRA_STRIP_TOKENS = (
    "pairedsync",
    "usernotifications.delegate",
    "appintents.delegate",
    "nfcd.xpc.homed.uaevents",
    "corespotlight.daemon.homekit",
)


def patch_homed_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Sanitize com.apple.homed.plist: strict on-demand local HomeKit/Matter XPC only."""
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.apple.homed":
        raise ValueError("input plist is not com.apple.homed")
    was_pe = bool(orig.get("EnablePressuredExit", False))
    out, rep = patch_strip_noncore_aps_plist(raw_bytes)
    doc = plistlib.loads(out)
    removed_keys = list(rep.get("removed_keys") or [])
    for k in ("AppIntents", "StartInterval", "StartCalendarInterval"):
        if k in doc:
            doc.pop(k, None)
            removed_keys.append(k)
    ms = dict(doc.get("MachServices") or {})
    removed_extra: list[str] = []
    for svc in list(ms.keys()):
        sl = svc.lower()
        if any(tok in sl for tok in HOMED_EXTRA_STRIP_TOKENS):
            ms.pop(svc, None)
            removed_extra.append(svc)
    assert ms, "com.apple.homed has no local MachServices left after sanitization"
    doc["Disabled"] = False
    doc["RunAtLoad"] = False
    doc["EnablePressuredExit"] = True
    doc["EnableTransactions"] = True
    doc["ThrottleInterval"] = max(int(doc.get("ThrottleInterval", 0) or 0), STORM_DAEMON_THROTTLE_SECS)
    doc["ExitTimeOut"] = int(doc.get("ExitTimeOut") or STORM_DAEMON_EXIT_TIMEOUT_SECS)
    doc["StandardOutPath"] = "/dev/null"
    doc["StandardErrorPath"] = "/dev/null"
    doc["MachServices"] = ms
    out2 = plistlib.dumps(doc, fmt=plistlib.FMT_XML, sort_keys=True)
    rep["removed_keys"] = removed_keys
    rep["removed_extra"] = sorted(removed_extra)
    rep["mach_services_kept"] = len(ms)
    rep["kept_services"] = sorted(ms.keys())
    rep["enable_pressured_exit_was"] = was_pe
    rep["enable_pressured_exit"] = True
    return out2, rep


STOCK_ONDEMAND_APP_DAEMON_FILES = (
    "com.apple.nanotimekitcompaniond.plist",
    "com.apple.nanoprefsyncd.plist",
    "com.apple.tipsd.plist",
    "com.apple.bookassetd.plist",
    "com.apple.bookdatastored.plist",
    "com.apple.gamesaved.plist",
    "com.apple.remindd.plist",
    "com.apple.icloud.findmydeviced.plist",
    "com.apple.icloud.fmflocatord.plist",
    "com.apple.icloud.searchpartyd.plist",
    # Wave-100 (P3-8l): Screen Time settings/widget/activity & lightweight local Biome stream access
    "com.apple.ScreenTimeAgent.plist",
    "com.apple.ScreenTimeSettingsAgent.plist",
    "com.apple.UsageTrackingAgent.plist",
    "com.apple.biomed.plist",
)

STOCK_ONDEMAND_APP_DAEMON_LABELS = frozenset({
    "com.apple.nanotimekitcompaniond",
    "com.apple.nanoprefsyncd.2",
    "com.apple.tipsd",
    "com.apple.bookassetd",
    "com.apple.bookdatastored",
    "com.apple.gamesaved",
    "com.apple.remindd",
    "com.apple.icloud.findmydeviced",
    "com.apple.icloud.fmflocatord",
    "com.apple.icloud.searchpartyd",
    "com.apple.ScreenTimeAgent",
    "com.apple.ScreenTimeSettingsAgent",
    "com.apple.UsageTrackingAgent",
    "com.apple.biomed",
})

# Wave-100: Keep ONLY lightweight local Biome stream access MachServices on com.apple.biomed
# (strips heavy compute.publisher/source, cascade, and intelligenceplatform endpoints -> 0% idle CPU
# and zero collision with xpc-sink's com.apple.biome.compute.publisher.service).
BIOMED_ALLOWED_MACH_SERVICES = frozenset({
    "com.apple.biome.access.user",
    "com.apple.biome.access.system",
    "com.apple.biome.PublicStreamAccessService",
})


def patch_stock_ondemand_app_daemon_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Sanitize a restored stock 23G90 system-app LaunchDaemon for strict on-demand execution.

    Guarantees:
      - Disabled=False, RunAtLoad=False, EnablePressuredExit=True, EnableTransactions=True,
        ThrottleInterval>=60, ExitTimeOut=5.
      - Strips KeepAlive, LaunchEvents (incl. bluetooth.discovery/notifyd/xpc.activity),
        PublishesEvents, BackgroundTasks, AppIntents, StartInterval, StartCalendarInterval.
      - Strips .aps / .aps-* / APSTokenWatcher / -idswake / .alloy. / pairedsync / .push. /
        usernotifications / chrono.event-service MachServices while preserving local XPC endpoints.
    """
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or not orig.get("Label"):
        raise ValueError("input plist missing Label")
    label = str(orig["Label"])
    if label not in STOCK_ONDEMAND_APP_DAEMON_LABELS:
        raise ValueError(f"unsupported stock on-demand app daemon label: {label}")

    patched = copy.deepcopy(orig)
    removed_keys: list[str] = []
    for k in (
        "KeepAlive",
        "LaunchEvents",
        "PublishesEvents",
        "BackgroundTasks",
        "AppIntents",
        "StartInterval",
        "StartCalendarInterval",
    ):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    orig_ms = orig.get("MachServices")
    kept_ms: dict[str, Any] = {}
    dropped_ms: list[str] = []
    if isinstance(orig_ms, dict):
        for k, v in orig_ms.items():
            if label == "com.apple.biomed":
                if k in BIOMED_ALLOWED_MACH_SERVICES:
                    kept_ms[k] = v
                else:
                    dropped_ms.append(k)
                continue
            kl = k.lower()
            if (
                ".aps." in kl
                or ".aps-" in kl
                or kl.endswith(".aps")
                or kl.endswith(".apsdev")
                or "apstokenwatcher" in kl
                or kl.endswith("-idswake")
                or ".alloy." in kl
                or "pairedsync" in kl
                or ".push." in kl
                or kl.endswith(".push")
                or "pushnotification" in kl
                or "usernotifications" in kl
                or "chrono.event-service" in kl
            ):
                dropped_ms.append(k)
            else:
                kept_ms[k] = v
    assert kept_ms, f"{label} has no local MachServices left after sanitization"

    patched["Disabled"] = False
    patched["RunAtLoad"] = False
    patched["EnablePressuredExit"] = True
    patched["EnableTransactions"] = True
    patched["ThrottleInterval"] = max(int(patched.get("ThrottleInterval", 0) or 0), STORM_DAEMON_THROTTLE_SECS)
    patched["ExitTimeOut"] = int(patched.get("ExitTimeOut") or STORM_DAEMON_EXIT_TIMEOUT_SECS)
    patched["StandardOutPath"] = "/dev/null"
    patched["StandardErrorPath"] = "/dev/null"
    patched["MachServices"] = kept_ms

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == label
    assert check["Disabled"] is False
    assert check["RunAtLoad"] is False
    assert check["EnablePressuredExit"] is True
    assert check["EnableTransactions"] is True
    assert check["ThrottleInterval"] >= STORM_DAEMON_THROTTLE_SECS
    for k in ("KeepAlive", "LaunchEvents", "PublishesEvents", "BackgroundTasks", "AppIntents"):
        assert k not in check
    return out, {
        "label": label,
        "run_at_load": False,
        "removed_keys": removed_keys,
        "kept_services": sorted(kept_ms.keys()),
        "dropped_services": sorted(dropped_ms),
    }


def patch_disable_cloudkit_storm_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Double-barrier disable a non-core CloudKit storm LaunchDaemon plist (idempotent & reversible).

    Sets Disabled=True + RunAtLoad=False and strips MachServices and all event/timer launch triggers
    so the daemon cannot be cold-spawned by accountsd, identityservicesd, dasd, or stale HFSX
    /private/var/db/com.apple.xpc.launchd/disabled*.plist entries while cloudd is sunk.
    Strictly refuses any protected core daemon (App Store, Settings, Camera, Auth/Push, Location,
    Sharing, Spotlight, Telephony, Audio, Redwood).
    """
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or not orig.get("Label"):
        raise ValueError("input plist missing Label")
    label = str(orig["Label"])
    if label in PROTECTED_CORE_DAEMON_LABELS or label.startswith("com.redwood."):
        raise AssertionError(f"refusing to disable protected core daemon {label}")

    orig_ms = orig.get("MachServices")
    orig_ms_count = len(orig_ms) if isinstance(orig_ms, dict) else 0

    patched = copy.deepcopy(orig)
    removed_keys: list[str] = []
    for k in (
        "MachServices",
        "KeepAlive",
        "LaunchEvents",
        "PublishesEvents",
        "BackgroundTasks",
        "AppIntents",
        "StartInterval",
        "StartCalendarInterval",
    ):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    patched["Disabled"] = True
    patched["RunAtLoad"] = False
    patched["StandardOutPath"] = "/dev/null"
    patched["StandardErrorPath"] = "/dev/null"

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == label
    assert check["Disabled"] is True
    assert check["RunAtLoad"] is False
    for k in ("MachServices", "KeepAlive", "LaunchEvents", "PublishesEvents", "BackgroundTasks"):
        assert k not in check

    return out, {
        "label": label,
        "policy": "disabled",
        "disabled": True,
        "run_at_load": False,
        "removed_keys": removed_keys,
        "mach_services_removed": orig_ms_count,
    }


ICLOUD_TIER1_DAEMON_FILES = (
    "com.apple.cloudd.plist",
    "com.apple.bird.plist",
    "com.apple.cloudphotod.plist",
    "com.apple.SecureBackupDaemon.plist",
    "com.apple.ckdiscretionaryd.plist",
    "com.apple.syncdefaultsd.plist",
    "com.apple.gamed.plist",
)

ICLOUD_TIER1_DAEMON_LABELS = frozenset({
    "com.apple.cloudd",
    "com.apple.bird",
    "com.apple.cloudphotod",
    "com.apple.SecureBackupDaemon",
    "com.apple.ckdiscretionaryd",
    "com.apple.syncdefaultsd",
    "com.apple.gamed",
})


def patch_icloud_tier1_daemon_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Sanitize a stock 23G90 Tier-1 non-SEP iCloud LaunchDaemon
    (cloudd / bird / cloudphotod / SecureBackupDaemon / ckdiscretionaryd)
    for strict on-demand execution without background wake storms.

    - Forces Disabled=False, RunAtLoad=False, EnablePressuredExit=True, ThrottleInterval=60.
    - Strips KeepAlive, LaunchEvents, BackgroundTasks, PublishesEvents, AppIntents, and timers.
    - Strips .aps / push-wake MachServices while keeping core local XPC MachServices.
    """
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or not orig.get("Label"):
        raise ValueError("input plist missing Label")
    label = str(orig["Label"])
    if label not in ICLOUD_TIER1_DAEMON_LABELS:
        raise ValueError(f"unsupported Tier-1 iCloud daemon label: {label}")

    patched = copy.deepcopy(orig)
    removed_keys: list[str] = []
    for k in (
        "KeepAlive",
        "LaunchEvents",
        "PublishesEvents",
        "BackgroundTasks",
        "AppIntents",
        "StartInterval",
        "StartCalendarInterval",
    ):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    orig_ms = orig.get("MachServices")
    kept_ms: dict[str, Any] = {}
    dropped_ms: list[str] = []
    if isinstance(orig_ms, dict):
        for k, v in orig_ms.items():
            kl = k.lower()
            if (
                ".aps." in kl
                or kl.endswith(".aps")
                or kl.endswith(".apsdev")
                or kl.endswith("-idswake")
                or kl.endswith(".push")
                or "pushnotification" in kl
                or "usernotifications" in kl
                or "chrono.event-service" in kl
            ):
                dropped_ms.append(k)
            else:
                kept_ms[k] = v
    assert kept_ms, f"{label} has no core MachServices left after pruning"

    patched["Disabled"] = False
    patched["RunAtLoad"] = False
    patched["EnablePressuredExit"] = True
    patched["ThrottleInterval"] = 60
    patched["MachServices"] = kept_ms

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == label
    assert check["Disabled"] is False
    assert check["RunAtLoad"] is False
    assert check["EnablePressuredExit"] is True
    assert "LaunchEvents" not in check and "KeepAlive" not in check
    return out, {
        "label": label,
        "run_at_load": False,
        "removed_keys": removed_keys,
        "kept_services": sorted(kept_ms.keys()),
        "dropped_services": sorted(dropped_ms),
    }


def patch_xpc_sink_plist(
    raw_bytes: bytes,
    *,
    sink_statuskit: bool = True,
    unsink_active: set[str] | frozenset[str] | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Patch com.redwood.xpc-sink.plist so disabled StatusKitAgent local XPC endpoints are safely held.

    When sink_statuskit=True (default with v56 StatusKitAgent disabled):
      - Registers the 4 local app StatusKit MachServices (subscribe/publish/presence/local) in
        MachServices so MobileSMS/Focus/FaceTime get a live Mach port held by pandora_sink
        (stopping the 12,700/s main-thread invalidation loop while keeping synchronous XPC callers
        bounded at <=1 s..10 s and keeping StatusKitAgent 100% disabled -> 0 CloudKit 4097 storm).
      - Strictly keeps all StatusKit services OUT of ImmediateRejectServices (prevents fast
        reconnect bursts) and NEVER sinks .aps or -idswake endpoints.
    When sink_statuskit=False (e.g. rollback --cloudkit-storm-mode off/prune-only):
      - Removes StatusKit MachServices from com.redwood.xpc-sink.plist to guarantee 0 collisions.
    """
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.redwood.xpc-sink":
        raise ValueError("input plist is not com.redwood.xpc-sink")

    patched = copy.deepcopy(orig)
    ms = dict(patched.get("MachServices") or {})
    imm = list(patched.get("ImmediateRejectServices") or [])
    orig_ms_count = len(ms)

    added_sk: list[str] = []
    removed_sk: list[str] = []
    removed_sk_imm: list[str] = []

    if sink_statuskit:
        for svc in STATUSKIT_SINK_MACH_SERVICES:
            if svc not in ms:
                added_sk.append(svc)
            ms[svc] = True
    else:
        for svc in STATUSKIT_SINK_MACH_SERVICES:
            if svc in ms:
                ms.pop(svc, None)
                removed_sk.append(svc)

    # StatusKit services must NEVER appear in ImmediateRejectServices (nor any .aps / -idswake in MachServices)
    sk_set = set(STATUSKIT_SINK_MACH_SERVICES)
    unsink_set = set(unsink_active) if unsink_active else set()
    for svc in unsink_set:
        ms.pop(svc, None)
    new_imm: list[str] = []
    for svc in imm:
        if svc in sk_set:
            removed_sk_imm.append(svc)
        elif svc in unsink_set:
            continue
        else:
            new_imm.append(svc)

    for svc in ms:
        if _is_aps_mach_service(svc) or _is_idswake_mach_service(svc):
            raise AssertionError(f"forbidden push-wake service in com.redwood.xpc-sink: {svc}")
    if len(ms) > PANDORA_SINK_MAX_SERVICES:
        raise AssertionError(f"com.redwood.xpc-sink MachServices ({len(ms)}) exceeds pandora_sink MAX_SERVICES ({PANDORA_SINK_MAX_SERVICES})")

    patched["MachServices"] = ms
    if "ImmediateRejectServices" in patched or new_imm:
        patched["ImmediateRejectServices"] = new_imm

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == "com.redwood.xpc-sink"
    chk_ms = check.get("MachServices") or {}
    chk_imm = set(check.get("ImmediateRejectServices") or [])
    if sink_statuskit:
        for svc in STATUSKIT_SINK_MACH_SERVICES:
            assert svc in chk_ms, f"missing {svc} in com.redwood.xpc-sink MachServices"
            assert svc not in chk_imm, f"forbidden {svc} in com.redwood.xpc-sink ImmediateRejectServices"
    else:
        for svc in STATUSKIT_SINK_MACH_SERVICES:
            assert svc not in chk_ms, f"stale {svc} still in com.redwood.xpc-sink MachServices"
            assert svc not in chk_imm, f"stale {svc} still in com.redwood.xpc-sink ImmediateRejectServices"

    return out, {
        "label": "com.redwood.xpc-sink",
        "sink_statuskit": sink_statuskit,
        "mach_services_orig": orig_ms_count,
        "mach_services_total": len(chk_ms),
        "statuskit_added": sorted(added_sk),
        "statuskit_removed": sorted(removed_sk),
        "statuskit_removed_from_immediate": sorted(removed_sk_imm),
    }


def patch_searchd_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Sanitize com.apple.searchd.plist: preserve foreground Spotlight, strip charging background endpoint."""
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.apple.searchd":
        raise ValueError("input plist is not com.apple.searchd")

    orig_ms = orig.get("MachServices")
    if not isinstance(orig_ms, dict) or not orig_ms:
        raise ValueError("com.apple.searchd.plist missing MachServices")
    missing_req = [s for s in SEARCHD_REQUIRED_MACH_SERVICES if s not in orig_ms]
    if missing_req:
        raise ValueError(f"com.apple.searchd.plist missing required Spotlight MachServices: {missing_req}")

    patched = copy.deepcopy(orig)
    removed_keys: list[str] = []
    for k in ("Disabled", "KeepAlive", "LaunchEvents", "PublishesEvents", "BackgroundTasks"):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    kept_ms = {svc: val for svc, val in orig_ms.items() if svc not in SEARCHD_STRIP_MACH_SERVICES}
    dropped_ms = sorted(svc for svc in orig_ms if svc in SEARCHD_STRIP_MACH_SERVICES)

    patched["MachServices"] = kept_ms
    patched["RunAtLoad"] = False
    patched["EnablePressuredExit"] = True
    patched["EnableTransactions"] = True
    patched["ThrottleInterval"] = STORM_DAEMON_THROTTLE_SECS
    patched["ExitTimeOut"] = STORM_DAEMON_EXIT_TIMEOUT_SECS
    patched["StandardOutPath"] = "/dev/null"
    patched["StandardErrorPath"] = "/dev/null"
    patched["UserName"] = str(patched.get("UserName") or "mobile")

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == "com.apple.searchd"
    assert check.get("Disabled") is not True
    assert check["RunAtLoad"] is False
    assert check["EnablePressuredExit"] is True
    assert check["EnableTransactions"] is True
    assert check["ThrottleInterval"] == STORM_DAEMON_THROTTLE_SECS
    assert check["ExitTimeOut"] == STORM_DAEMON_EXIT_TIMEOUT_SECS
    for req in SEARCHD_REQUIRED_MACH_SERVICES:
        assert req in check["MachServices"], f"missing required Spotlight MachService {req}"
    for dropped in SEARCHD_STRIP_MACH_SERVICES:
        assert dropped not in check["MachServices"]

    return out, {
        "label": check["Label"],
        "policy": "on-demand",
        "run_at_load": False,
        "throttle_interval": check["ThrottleInterval"],
        "exit_timeout": check["ExitTimeOut"],
        "removed_keys": removed_keys,
        "dropped_services": dropped_ms,
        "mach_services_orig": len(orig_ms),
        "mach_services_kept": len(check["MachServices"]),
        "kept_services": sorted(check["MachServices"].keys()),
    }


def patch_dasd_plist(raw_bytes: bytes, mode: str = "throttle") -> tuple[bytes, dict[str, Any]]:
    """Harden com.apple.dasd.plist without breaking launchd/xpcproxy or BGSystemTaskScheduler.

    Modes:
      - "throttle" (default): preserves BOTH com.apple.duetactivityscheduler and
        com.apple.dasd.end-prewarm MachServices AND PublishesEvents ("com.apple.bg.system.task")
        required by /usr/libexec/dasd's xpc_event_publisher_create/activate path, demotes
        ProcessType Interactive -> Adaptive (runs background work at BG QoS while allowing XNU
        Mach importance-donation boosts for foreground SpringBoard/AppStore/locationd callers),
        sets iOS-valid LowPriorityIO=True (IOPOL_SCOPE_PROCESS), strips the macOS-only fatal
        LowPriorityBackgroundIO key (xpcproxy setiopolicy_np(0, IOPOL_SCOPE_DARWIN_BG=2, 3) ->
        ENOTSUP -> OS_REASON_LIBSYSTEM on iOS XNU kern_resource.c:2278) and dead no-op Nice key,
        and enforces RunAtLoad=False / ThrottleInterval=60 / ExitTimeOut=5.
      - "stock": leaves com.apple.dasd.plist unmodified (instant rollback).
      - "disable": explicit A/B opt-in double-barrier disable (not recommended as default).
    """
    if mode not in ("throttle", "stock", "disable"):
        raise ValueError(f"unsupported dasd mode: {mode!r}")

    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.apple.dasd":
        raise ValueError("input plist is not com.apple.dasd")

    orig_ms = orig.get("MachServices")
    if mode == "stock":
        return raw_bytes, {
            "label": "com.apple.dasd",
            "mode": "stock",
            "mach_services_kept": len(orig_ms) if isinstance(orig_ms, dict) else 0,
        }

    patched = copy.deepcopy(orig)
    removed_keys: list[str] = []
    if mode == "disable":
        for k in (
            "MachServices",
            "KeepAlive",
            "LaunchEvents",
            "PublishesEvents",
            "BackgroundTasks",
            "LowPriorityBackgroundIO",
            "Nice",
        ):
            if k in patched:
                patched.pop(k, None)
                removed_keys.append(k)
        patched["Disabled"] = True
        patched["RunAtLoad"] = False
        patched["StandardOutPath"] = "/dev/null"
        patched["StandardErrorPath"] = "/dev/null"
        out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
        check = plistlib.loads(out)
        assert check["Disabled"] is True and "MachServices" not in check
        return out, {
            "label": "com.apple.dasd",
            "mode": "disable",
            "disabled": True,
            "removed_keys": removed_keys,
            "mach_services_kept": 0,
        }

    if not isinstance(orig_ms, dict) or not orig_ms:
        raise ValueError("com.apple.dasd.plist missing MachServices")
    missing_req = [s for s in DASD_REQUIRED_MACH_SERVICES if s not in orig_ms]
    if missing_req:
        raise ValueError(f"com.apple.dasd.plist missing required MachServices: {missing_req}")

    # Strip fatal macOS-only LowPriorityBackgroundIO (ENOTSUP in iOS xpcproxy), dead no-op Nice,
    # and unsafe launch triggers while strictly preserving PublishesEvents for com.apple.bg.system.task.
    for k in ("Disabled", "KeepAlive", "LaunchEvents", "BackgroundTasks", "LowPriorityBackgroundIO", "Nice"):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    # Preserve stock PublishesEvents or self-heal if previously stripped by legacy v56 patch.
    orig_pub = patched.get("PublishesEvents")
    if not _publishes_event_stream(orig_pub, DASD_REQUIRED_EVENT_STREAM):
        if orig_pub is None:
            patched["PublishesEvents"] = DASD_REQUIRED_EVENT_STREAM
        elif isinstance(orig_pub, str):
            patched["PublishesEvents"] = [orig_pub, DASD_REQUIRED_EVENT_STREAM]
        elif isinstance(orig_pub, list):
            patched["PublishesEvents"] = list(orig_pub) + [DASD_REQUIRED_EVENT_STREAM]
        elif isinstance(orig_pub, dict):
            pub_dict = dict(orig_pub)
            pub_dict[DASD_REQUIRED_EVENT_STREAM] = True
            patched["PublishesEvents"] = pub_dict
        else:
            patched["PublishesEvents"] = DASD_REQUIRED_EVENT_STREAM

    patched["ProcessType"] = "Adaptive"
    patched["LowPriorityIO"] = True
    patched["RunAtLoad"] = False
    patched["EnablePressuredExit"] = True
    patched["EnableTransactions"] = True
    patched["ThrottleInterval"] = STORM_DAEMON_THROTTLE_SECS
    patched["ExitTimeOut"] = STORM_DAEMON_EXIT_TIMEOUT_SECS
    patched["StandardOutPath"] = "/dev/null"
    patched["StandardErrorPath"] = "/dev/null"
    patched["UserName"] = str(patched.get("UserName") or "mobile")

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == "com.apple.dasd"
    assert check.get("Disabled") is not True
    assert check["ProcessType"] == "Adaptive"
    assert check["LowPriorityIO"] is True
    assert "LowPriorityBackgroundIO" not in check
    assert "Nice" not in check
    assert _publishes_event_stream(check.get("PublishesEvents"), DASD_REQUIRED_EVENT_STREAM)
    assert check["RunAtLoad"] is False
    assert check["EnablePressuredExit"] is True
    assert check["EnableTransactions"] is True
    assert check["ThrottleInterval"] == STORM_DAEMON_THROTTLE_SECS
    assert check["ExitTimeOut"] == STORM_DAEMON_EXIT_TIMEOUT_SECS
    for k in ("KeepAlive", "LaunchEvents", "BackgroundTasks"):
        assert k not in check
    for req in DASD_REQUIRED_MACH_SERVICES:
        assert req in check["MachServices"], f"missing required dasd MachService {req}"

    return out, {
        "label": check["Label"],
        "mode": "throttle",
        "process_type": check["ProcessType"],
        "low_priority_io": check["LowPriorityIO"],
        "low_priority_background_io": False,
        "publishes_events": check["PublishesEvents"],
        "run_at_load": False,
        "throttle_interval": check["ThrottleInterval"],
        "exit_timeout": check["ExitTimeOut"],
        "removed_keys": removed_keys,
        "mach_services_kept": len(check["MachServices"]),
        "kept_services": sorted(check["MachServices"].keys()),
    }


def patch_appleidsetupd_plist(raw_bytes: bytes, mode: str = "disable") -> tuple[bytes, dict[str, Any]]:
    """Harden com.apple.appleidsetupd.plist (Settings red-badge / proximity-setup follow-up).

    Empirical upstream & NX789J findings:
      - com.apple.appleidsetupd drives only proximity setup & CoreFollowUp "Finish Setting Up"
        prompts (0 live spawns across 63 NX789J v58 boot/runtime logs, including signed-in
        App Store runs). Manual Settings Apple ID sign-in and App Store rely on com.apple.akd,
        com.apple.appleaccountd, com.apple.accountsd, and com.apple.amsaccountsd.
      - Disabling com.apple.appleidsetupd while keeping com.apple.followupd enabled prevents
        re-posting the Settings red badge "1" and strips 7 unused MachServices (incl.
        com.apple.aps.appleidsetup, com.apple.private.alloy.remoteappleidsetup-idswake, and
        com.apple.usernotifications.delegate.com.apple.appleidsetup.notifications).
      - Modes:
          * "disable" (default): double-barrier disable (Disabled=True, RunAtLoad=False,
            MachServices & launch triggers stripped).
          * "prune-only": keeps local setup/repair XPC services on-demand while stripping
            .aps / -idswake / .alloy. / usernotifications.delegate push/notification wakeups.
          * "stock": instant 1-flag rollback (returns plist untouched).
    """
    if mode not in ("disable", "prune-only", "stock"):
        raise ValueError(f"unsupported appleidsetupd mode: {mode!r}")

    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.apple.appleidsetupd":
        raise ValueError("input plist is not com.apple.appleidsetupd")

    orig_ms = orig.get("MachServices")
    orig_ms_count = len(orig_ms) if isinstance(orig_ms, dict) else 0
    if mode == "stock":
        return raw_bytes, {
            "label": "com.apple.appleidsetupd",
            "mode": "stock",
            "disabled": orig.get("Disabled") is True,
            "mach_services_kept": orig_ms_count,
        }

    if mode == "disable":
        out, rep = patch_disable_cloudkit_storm_plist(raw_bytes)
        rep["mode"] = "disable"
        return out, rep

    # mode == "prune-only": preserve local on-demand XPC, strip APS / Alloy-idswake / notification delegate
    if not isinstance(orig_ms, dict) or not orig_ms:
        raise ValueError("com.apple.appleidsetupd.plist missing MachServices for prune-only mode")

    patched = copy.deepcopy(orig)
    removed_keys: list[str] = []
    for k in ("Disabled", "KeepAlive", "LaunchEvents", "PublishesEvents", "BackgroundTasks", "AppIntents"):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    kept_ms = {svc: val for svc, val in orig_ms.items() if not _is_forbidden_appleidsetupd_service(svc)}
    dropped_ms = sorted(svc for svc in orig_ms if _is_forbidden_appleidsetupd_service(svc))
    if not kept_ms:
        raise ValueError("com.apple.appleidsetupd.plist has no local MachServices left after prune-only")

    patched["MachServices"] = kept_ms
    patched["RunAtLoad"] = False
    patched["EnablePressuredExit"] = True
    patched["EnableTransactions"] = True
    patched["ThrottleInterval"] = STORM_DAEMON_THROTTLE_SECS
    patched["ExitTimeOut"] = STORM_DAEMON_EXIT_TIMEOUT_SECS
    patched["StandardOutPath"] = "/dev/null"
    patched["StandardErrorPath"] = "/dev/null"
    patched["UserName"] = str(patched.get("UserName") or "mobile")

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == "com.apple.appleidsetupd"
    assert check.get("Disabled") is not True
    assert check["RunAtLoad"] is False
    assert check["EnablePressuredExit"] is True
    assert check["EnableTransactions"] is True
    assert check["ThrottleInterval"] == STORM_DAEMON_THROTTLE_SECS
    assert check["ExitTimeOut"] == STORM_DAEMON_EXIT_TIMEOUT_SECS
    for svc in check["MachServices"]:
        assert not _is_forbidden_appleidsetupd_service(svc), f"leaked forbidden appleidsetupd service {svc}"

    return out, {
        "label": check["Label"],
        "mode": "prune-only",
        "disabled": False,
        "run_at_load": False,
        "throttle_interval": check["ThrottleInterval"],
        "exit_timeout": check["ExitTimeOut"],
        "removed_keys": removed_keys,
        "dropped_services": dropped_ms,
        "mach_services_orig": orig_ms_count,
        "mach_services_kept": len(check["MachServices"]),
        "kept_services": sorted(check["MachServices"].keys()),
    }


def patch_jetsam_v53_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Apply 8 GiB NX789J Jetsam budget tuning to com.apple.jetsamproperties.V53.plist (bplist00)."""
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or "Version4" not in orig:
        raise ValueError("input plist is missing Version4 root dictionary")

    v4_orig = orig["Version4"]
    for sec in ("System", "App", "Daemon", "XPCService"):
        if sec not in v4_orig or "Override" not in v4_orig[sec]:
            raise ValueError(f"V53 plist missing Version4.{sec}.Override")

    patched = copy.deepcopy(orig)
    v4 = patched["Version4"]

    changes: dict[str, Any] = {
        "App.Override.Global": {},
        "Daemon.Override": {},
        "Extension.Override": {},
        "XPCService.Override": {},
    }

    # 1. App.Override.Global (heavy 3D games / foreground apps)
    app_global = dict(v4["App"]["Override"].get("Global") or {})
    for k, v in JETSAM_APP_GLOBAL_UPDATES.items():
        old_v = app_global.get(k)
        app_global[k] = v
        if old_v != v:
            changes["App.Override.Global"][k] = {"old": old_v, "new": v}
    v4["App"]["Override"]["Global"] = app_global

    # 2. Daemon.Override (SpringBoard, lsd, linkd, assetsd, FileProvider, ThumbnailsAgent, sharingd, cam3ad, ...)
    daemons = v4["Daemon"]["Override"]
    for name, updates in JETSAM_DAEMON_UPDATES.items():
        if name in PROTECTED_STOCK_DAEMONS:
            raise AssertionError(f"refusing to override protected daemon {name}")
        cur = dict(daemons.get(name) or {})
        entry_diff: dict[str, Any] = {}
        for k, v in updates.items():
            old_v = cur.get(k)
            if isinstance(old_v, int) and isinstance(v, int) and k.endswith("MemoryLimit"):
                if not _limit_ge(v, old_v):
                    # Preserve strictly higher existing budget (monotonic non-regressive merge)
                    continue
            cur[k] = v
            if old_v != v:
                entry_diff[k] = {"old": old_v, "new": v}
        daemons[name] = cur
        if entry_diff:
            changes["Daemon.Override"][name] = entry_diff

    # 3. Extension.Override (com.apple.fileprovider-nonui when Extension section is present)
    has_ext_section = isinstance(v4.get("Extension"), dict) and isinstance(v4["Extension"].get("Override"), dict)
    if has_ext_section:
        exts = v4["Extension"]["Override"]
        for name, updates in JETSAM_EXTENSION_UPDATES.items():
            cur = dict(exts.get(name) or {})
            entry_diff = {}
            for k, v in updates.items():
                old_v = cur.get(k)
                if isinstance(old_v, int) and isinstance(v, int) and k.endswith("MemoryLimit"):
                    if not _limit_ge(v, old_v):
                        continue
                cur[k] = v
                if old_v != v:
                    entry_diff[k] = {"old": old_v, "new": v}
            exts[name] = cur
            if entry_diff:
                changes["Extension.Override"][name] = entry_diff

    # 4. XPCService.Override (MapKit.SnapshotService + Files/FileProvider XPCServices)
    xpcs = v4["XPCService"]["Override"]
    for name, updates in JETSAM_XPCSERVICE_UPDATES.items():
        cur = dict(xpcs.get(name) or {})
        entry_diff = {}
        for k, v in updates.items():
            old_v = cur.get(k)
            if isinstance(old_v, int) and isinstance(v, int) and k.endswith("MemoryLimit"):
                if not _limit_ge(v, old_v):
                    continue
            cur[k] = v
            if old_v != v:
                entry_diff[k] = {"old": old_v, "new": v}
        xpcs[name] = cur
        if entry_diff:
            changes["XPCService.Override"][name] = entry_diff

    # 5. SystemXPCService.Override (v45: MapKit.SnapshotService 14->128 MiB + AMPIDService/SecureControl/AXMedia)
    has_sys_xpc_section = isinstance(v4.get("SystemXPCService"), dict) and isinstance(
        v4["SystemXPCService"].get("Override"), dict
    )
    if has_sys_xpc_section:
        changes["SystemXPCService.Override"] = {}
        sys_xpcs = v4["SystemXPCService"]["Override"]
        for name, updates in JETSAM_SYSTEM_XPCSERVICE_UPDATES.items():
            cur = dict(sys_xpcs.get(name) or {})
            entry_diff = {}
            for k, v in updates.items():
                old_v = cur.get(k)
                if isinstance(old_v, int) and isinstance(v, int) and k.endswith("MemoryLimit"):
                    if not _limit_ge(v, old_v):
                        continue
                cur[k] = v
                if old_v != v:
                    entry_diff[k] = {"old": old_v, "new": v}
            sys_xpcs[name] = cur
            if entry_diff:
                changes["SystemXPCService.Override"][name] = entry_diff

    # Emit Apple-native binary plist (bplist00)
    out = plistlib.dumps(patched, fmt=plistlib.FMT_BINARY)
    if not out.startswith(b"bplist00"):
        raise RuntimeError("expected binary plist output (bplist00)")

    # Exhaustive post-serialization non-regression & integrity verification
    verify = plistlib.loads(out)
    v4_ver = verify["Version4"]
    assert set(v4_ver.keys()) == set(v4_orig.keys()), "top-level Version4 sections drifted"
    assert v4_ver["System"] == v4_orig["System"], "System section must remain untouched"

    for pname in PROTECTED_STOCK_DAEMONS:
        if pname in v4_orig["Daemon"]["Override"]:
            assert v4_ver["Daemon"]["Override"].get(pname) == v4_orig["Daemon"]["Override"][pname], (
                f"protected daemon {pname} was altered!"
            )

    # Strict monotonic non-regression check for com.apple.audiomxd (ONLY InactiveHardMemoryLimit raised 75->160)
    if "com.apple.audiomxd" in v4_orig["Daemon"]["Override"]:
        amx_orig = v4_orig["Daemon"]["Override"]["com.apple.audiomxd"]
        amx_ver = v4_ver["Daemon"]["Override"]["com.apple.audiomxd"]
        for k, v in amx_orig.items():
            if k != "InactiveHardMemoryLimit":
                assert amx_ver.get(k) == v, f"com.apple.audiomxd.{k} must remain untouched"
        assert _limit_ge(amx_ver["InactiveHardMemoryLimit"], 160), (
            f"com.apple.audiomxd InactiveHardMemoryLimit below 160: {amx_ver['InactiveHardMemoryLimit']}"
        )
        if "InactiveHardMemoryLimit" in amx_orig:
            assert _limit_ge(amx_ver["InactiveHardMemoryLimit"], amx_orig["InactiveHardMemoryLimit"])

    # Ensure no unrelated daemon/extension/XPCService was deleted or corrupted
    orig_daemons = v4_orig["Daemon"]["Override"]
    ver_daemons = v4_ver["Daemon"]["Override"]
    for k, v in orig_daemons.items():
        if k not in JETSAM_DAEMON_UPDATES:
            assert ver_daemons.get(k) == v, f"unrelated daemon {k} drifted"
    if has_ext_section:
        orig_exts = v4_orig["Extension"]["Override"]
        ver_exts = v4_ver["Extension"]["Override"]
        for k, v in orig_exts.items():
            if k not in JETSAM_EXTENSION_UPDATES:
                assert ver_exts.get(k) == v, f"unrelated extension {k} drifted"
    orig_xpcs = v4_orig["XPCService"]["Override"]
    ver_xpcs = v4_ver["XPCService"]["Override"]
    for k, v in orig_xpcs.items():
        if k not in JETSAM_XPCSERVICE_UPDATES:
            assert ver_xpcs.get(k) == v, f"unrelated XPCService {k} drifted"
    if has_sys_xpc_section:
        orig_sxpcs = v4_orig["SystemXPCService"]["Override"]
        ver_sxpcs = v4_ver["SystemXPCService"]["Override"]
        for k, v in orig_sxpcs.items():
            if k not in JETSAM_SYSTEM_XPCSERVICE_UPDATES:
                assert ver_sxpcs.get(k) == v, f"unrelated SystemXPCService {k} drifted"

    # Explicit budget assertions for key targets (Wave-68 + P2-7d: 5120/5632/384 with GPU ledger + Wave-72/74 isolation)
    assert v4_ver["App"]["Override"]["Global"]["ActiveSoftMemoryLimit"] == 5120
    assert v4_ver["App"]["Override"]["Global"]["ActiveHardMemoryLimit"] == 5632
    assert v4_ver["App"]["Override"]["Global"]["InactiveSoftMemoryLimit"] == 384
    assert v4_ver["Daemon"]["Override"]["com.apple.SpringBoard"]["ActiveSoftMemoryLimit"] == 768
    assert v4_ver["Daemon"]["Override"]["com.apple.gamepolicyd"]["ActiveSoftMemoryLimit"] == 48
    assert v4_ver["Daemon"]["Override"]["com.apple.gamepolicyd"]["InactiveHardMemoryLimit"] == 32
    assert v4_ver["Daemon"]["Override"]["com.apple.lsd"]["ActiveSoftMemoryLimit"] == 64
    assert v4_ver["Daemon"]["Override"]["com.apple.linkd"]["InactiveHardMemoryLimit"] == 32
    assert v4_ver["Daemon"]["Override"]["com.apple.assetsd"]["InactiveHardMemoryLimit"] == 64
    assert v4_ver["Daemon"]["Override"]["com.apple.deviceaccessd"]["ActiveSoftMemoryLimit"] == 32
    assert v4_ver["Daemon"]["Override"]["com.apple.deviceaccessd"]["InactiveHardMemoryLimit"] == 24
    assert v4_ver["Daemon"]["Override"]["com.redwood.cam3ad"]["ActiveSoftMemoryLimit"] == 384
    assert v4_ver["Daemon"]["Override"]["com.redwood.cam3ad"]["InactiveHardMemoryLimit"] == 512
    assert v4_ver["Daemon"]["Override"]["com.redwood.cam3ad"]["JetsamPriority"] == 140
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.FileProvider"]["ActiveSoftMemoryLimit"], 64)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.FileProvider"]["InactiveHardMemoryLimit"], 48)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.quicklook.ThumbnailsAgent"]["ActiveSoftMemoryLimit"], 64)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.quicklook.ThumbnailsAgent"]["InactiveHardMemoryLimit"], 32)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.sharingd"]["ActiveSoftMemoryLimit"], 64)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.sharingd"]["InactiveHardMemoryLimit"], 64)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.corespotlightservice"]["ActiveSoftMemoryLimit"], 48)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.corespotlightservice"]["InactiveHardMemoryLimit"], 32)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.akd"]["ActiveSoftMemoryLimit"], 64)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.akd"]["InactiveHardMemoryLimit"], 48)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.appstored"]["ActiveSoftMemoryLimit"], 96)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.appstored"]["InactiveHardMemoryLimit"], 64)
    for dname, soft_min, hard_min in (
        ("com.apple.accountsd", 48, 32),
        ("com.apple.appleaccountd", 48, 32),
        ("com.apple.amsaccountsd", 64, 48),
        ("com.apple.amsengagementd", 64, 48),
        ("com.apple.storekitd", 48, 32),
        ("com.apple.jetpackassetd", 48, 32),
        ("com.apple.cloudd", 64, 48),
        ("com.apple.bird", 48, 32),
        ("com.apple.syncdefaultsd", 48, 32),
        ("com.apple.gamed", 64, 48),
        ("com.apple.identityservicesd", 96, 72),
        ("com.apple.imagent", 80, 64),
        ("com.apple.imcore.imtransferagent", 64, 48),
    ):
        assert _limit_ge(v4_ver["Daemon"]["Override"][dname]["ActiveSoftMemoryLimit"], soft_min)
        assert _limit_ge(v4_ver["Daemon"]["Override"][dname]["InactiveHardMemoryLimit"], hard_min)
    assert _limit_ge(v4_ver["Daemon"]["Override"]["com.apple.mediaplaybackd"]["InactiveHardMemoryLimit"], 160)
    if has_ext_section:
        assert _limit_ge(v4_ver["Extension"]["Override"]["com.apple.fileprovider-nonui"]["ActiveHardMemoryLimit"], 64)
        assert _limit_ge(v4_ver["Extension"]["Override"]["com.apple.fileprovider-nonui"]["InactiveHardMemoryLimit"], 48)
        assert _limit_ge(v4_ver["Extension"]["Override"]["com.apple.widgetkit-extension"]["ActiveHardMemoryLimit"], 128)
        assert _limit_ge(v4_ver["Extension"]["Override"]["com.apple.widgetkit-extension"]["InactiveHardMemoryLimit"], 96)
        assert _limit_ge(v4_ver["Extension"]["Override"]["com.apple.keyboard-service"]["ActiveHardMemoryLimit"], 512)
        assert _limit_ge(v4_ver["Extension"]["Override"]["com.apple.keyboard-service"]["InactiveHardMemoryLimit"], 384)
        assert v4_ver["Extension"]["Override"]["com.apple.keyboard-service"]["ThreadLimit"] >= 64
    for xname in (
        "com.apple.DocumentManagerCore.Downloads",
        "com.apple.DocumentManagerCore.Rename",
        "com.apple.FileProviderDaemon.FPCKService",
    ):
        assert _limit_ge(v4_ver["XPCService"]["Override"][xname]["ActiveSoftMemoryLimit"], 32)
        assert _limit_ge(v4_ver["XPCService"]["Override"][xname]["InactiveHardMemoryLimit"], 24)
    if has_sys_xpc_section:
        assert _limit_ge(v4_ver["SystemXPCService"]["Override"]["com.apple.MapKit.SnapshotService"]["InactiveHardMemoryLimit"], 128)
        assert _limit_ge(v4_ver["SystemXPCService"]["Override"]["com.apple.AMPIDService"]["ActiveSoftMemoryLimit"], 32)
        assert _limit_ge(v4_ver["SystemXPCService"]["Override"]["com.apple.AMPIDService"]["InactiveHardMemoryLimit"], 24)
        assert _limit_ge(v4_ver["SystemXPCService"]["Override"]["com.apple.UIKit.SecureControlService"]["ActiveSoftMemoryLimit"], 32)
        assert _limit_ge(v4_ver["SystemXPCService"]["Override"]["com.apple.AXMediaUtilitiesService"]["InactiveHardMemoryLimit"], 64)

    report = {
        "format": "bplist00",
        "orig_bytes": len(raw_bytes),
        "new_bytes": len(out),
        "daemon_entries_orig": len(orig_daemons),
        "daemon_entries_new": len(ver_daemons),
        "changes": changes,
    }
    return out, report


def audit_launch_daemons_dir(ld_dir: Path) -> dict[str, Any]:
    """Audit all LaunchDaemons plists in ld_dir for MachServices collisions and respawn hazards."""
    mach_owners: dict[str, list[str]] = {}
    keepalive_daemons: list[str] = []
    run_at_load_daemons: list[str] = []
    respawn_risks: list[dict[str, Any]] = []
    xpc_sink_doc: dict[str, Any] | None = None
    disabled_daemons: list[str] = []
    plist_count = 0

    for p in sorted(ld_dir.glob("*.plist")):
        if p.name == "com.apple.jetsamproperties.V53.plist":
            continue
        try:
            d = plistlib.loads(p.read_bytes())
        except Exception as exc:
            respawn_risks.append({"file": p.name, "error": f"parse_failed: {exc}"})
            continue
        if not isinstance(d, dict):
            continue
        plist_count += 1
        label = str(d.get("Label") or p.stem)
        if d.get("Disabled") is True:
            disabled_daemons.append(label)
            continue
        # Global iOS safety guard: LowPriorityBackgroundIO triggers xpcproxy
        # setiopolicy_np(0, IOPOL_SCOPE_DARWIN_BG=2, 3) -> ENOTSUP -> OS_REASON_LIBSYSTEM on iOS!
        if d.get("LowPriorityBackgroundIO"):
            respawn_risks.append({
                "label": label,
                "reason": "ios_fatal_low_priority_background_io",
                "LowPriorityBackgroundIO": d.get("LowPriorityBackgroundIO"),
            })
        if d.get("RunAtLoad") is True:
            run_at_load_daemons.append(label)
        if d.get("KeepAlive"):
            keepalive_daemons.append(label)
        if label == "com.apple.bluetoothd":
            if d.get("PublishesEvents") or d.get("KeepAlive") or int(d.get("ThrottleInterval", 10)) < 30:
                respawn_risks.append({
                    "label": label,
                    "reason": "idle_respawn_loop_risk",
                    "RunAtLoad": d.get("RunAtLoad"),
                    "KeepAlive": d.get("KeepAlive"),
                    "PublishesEvents": d.get("PublishesEvents"),
                    "ThrottleInterval": d.get("ThrottleInterval", 10),
                })
        elif label == "com.apple.sharingd":
            ms_dict = d.get("MachServices") if isinstance(d.get("MachServices"), dict) else {}
            bad_svcs = [s for s in ms_dict if _is_forbidden_sharingd_service(s)]
            if (
                d.get("RunAtLoad") is not False
                or d.get("KeepAlive")
                or d.get("PublishesEvents")
                or d.get("LaunchEvents")
                or d.get("EnablePressuredExit") is not True
                or int(d.get("ThrottleInterval", 10)) < 30
                or bad_svcs
            ):
                respawn_risks.append({
                    "label": label,
                    "reason": "sharingd_wakeup_or_resident_risk",
                    "RunAtLoad": d.get("RunAtLoad"),
                    "KeepAlive": d.get("KeepAlive"),
                    "PublishesEvents": d.get("PublishesEvents"),
                    "LaunchEvents": bool(d.get("LaunchEvents")),
                    "EnablePressuredExit": d.get("EnablePressuredExit"),
                    "ThrottleInterval": d.get("ThrottleInterval", 10),
                    "forbidden_mach_services": bad_svcs,
                })
        elif label == "com.apple.siriactionsd":
            ms_dict = d.get("MachServices") if isinstance(d.get("MachServices"), dict) else {}
            bad_svcs = [s for s in ms_dict if _is_forbidden_siriactionsd_service(s)]
            if (
                d.get("RunAtLoad") is not False
                or d.get("KeepAlive")
                or d.get("PublishesEvents")
                or d.get("LaunchEvents")
                or d.get("BackgroundTasks")
                or d.get("EnablePressuredExit") is not True
                or int(d.get("ThrottleInterval", 10)) < 30
                or bad_svcs
            ):
                respawn_risks.append({
                    "label": label,
                    "reason": "siriactionsd_wakeup_or_resident_risk",
                    "RunAtLoad": d.get("RunAtLoad"),
                    "KeepAlive": d.get("KeepAlive"),
                    "PublishesEvents": d.get("PublishesEvents"),
                    "LaunchEvents": bool(d.get("LaunchEvents")),
                    "EnablePressuredExit": d.get("EnablePressuredExit"),
                    "ThrottleInterval": d.get("ThrottleInterval", 10),
                    "forbidden_mach_services": bad_svcs,
                })
        elif label == "com.apple.corespotlightservice":
            ms_dict = d.get("MachServices") if isinstance(d.get("MachServices"), dict) else {}
            if (
                d.get("RunAtLoad") is not False
                or d.get("KeepAlive")
                or d.get("PublishesEvents")
                or d.get("LaunchEvents")
                or d.get("EnablePressuredExit") is not True
                or d.get("EnableTransactions") is not True
                or int(d.get("ThrottleInterval", 10)) < 30
                or set(ms_dict.keys()) != set(CORESPOTLIGHT_ALLOWED_MACH_SERVICES)
            ):
                respawn_risks.append({
                    "label": label,
                    "reason": "corespotlightservice_wakeup_or_resident_risk",
                    "RunAtLoad": d.get("RunAtLoad"),
                    "KeepAlive": d.get("KeepAlive"),
                    "PublishesEvents": d.get("PublishesEvents"),
                    "LaunchEvents": bool(d.get("LaunchEvents")),
                    "EnablePressuredExit": d.get("EnablePressuredExit"),
                    "EnableTransactions": d.get("EnableTransactions"),
                    "ThrottleInterval": d.get("ThrottleInterval", 10),
                    "mach_services": sorted(ms_dict.keys()),
                })
        elif label == "com.apple.CallHistorySyncHelper":
            ms_dict = d.get("MachServices") if isinstance(d.get("MachServices"), dict) else {}
            if (
                d.get("RunAtLoad") is not False
                or d.get("KeepAlive")
                or d.get("PublishesEvents")
                or d.get("LaunchEvents")
                or d.get("BackgroundTasks")
                or d.get("EnablePressuredExit") is not True
                or d.get("EnableTransactions") is not True
                or int(d.get("ThrottleInterval", 10)) < 30
                or set(ms_dict.keys()) != {"com.apple.CallHistorySyncHelper"}
            ):
                respawn_risks.append({
                    "label": label,
                    "reason": "callhistorysynchelper_wakeup_or_resident_risk",
                    "RunAtLoad": d.get("RunAtLoad"),
                    "KeepAlive": d.get("KeepAlive"),
                    "PublishesEvents": d.get("PublishesEvents"),
                    "LaunchEvents": bool(d.get("LaunchEvents")),
                    "EnablePressuredExit": d.get("EnablePressuredExit"),
                    "EnableTransactions": d.get("EnableTransactions"),
                    "ThrottleInterval": d.get("ThrottleInterval", 10),
                    "mach_services": sorted(ms_dict.keys()),
                })
        elif label == "com.apple.dasd":
            has_bg_pub = _publishes_event_stream(d.get("PublishesEvents"), DASD_REQUIRED_EVENT_STREAM)
            if d.get("ProcessType") == "Interactive" or d.get("KeepAlive") or not has_bg_pub:
                respawn_risks.append({
                    "label": label,
                    "reason": (
                        "dasd_missing_publishes_events_risk"
                        if not has_bg_pub
                        else "dasd_interactive_or_keepalive_storm_risk"
                    ),
                    "ProcessType": d.get("ProcessType"),
                    "PublishesEvents": d.get("PublishesEvents"),
                    "KeepAlive": d.get("KeepAlive"),
                })
        elif label == "com.apple.searchd":
            ms_dict = d.get("MachServices") if isinstance(d.get("MachServices"), dict) else {}
            bad_bg = [s for s in ms_dict if s in SEARCHD_STRIP_MACH_SERVICES]
            if bad_bg or d.get("RunAtLoad") is True or d.get("KeepAlive") or d.get("LaunchEvents"):
                respawn_risks.append({
                    "label": label,
                    "reason": "searchd_background_wakeup_risk",
                    "background_services": bad_bg,
                    "RunAtLoad": d.get("RunAtLoad"),
                    "KeepAlive": d.get("KeepAlive"),
                })
        elif label == "com.apple.appleidsetupd":
            ms_dict = d.get("MachServices") if isinstance(d.get("MachServices"), dict) else {}
            bad_svcs = sorted(s for s in ms_dict if _is_forbidden_appleidsetupd_service(s))
            if (
                bad_svcs
                or d.get("RunAtLoad") is True
                or d.get("KeepAlive")
                or d.get("LaunchEvents")
                or d.get("PublishesEvents")
                or d.get("BackgroundTasks")
            ):
                respawn_risks.append({
                    "label": label,
                    "reason": "appleidsetupd_wakeup_or_redbadge_risk",
                    "forbidden_mach_services": bad_svcs,
                    "RunAtLoad": d.get("RunAtLoad"),
                    "KeepAlive": d.get("KeepAlive"),
                })
        elif label in V29_FORBIDDEN_DAEMON_LABELS:
            respawn_risks.append({
                "label": label,
                "reason": "forbidden_heavy_background_daemon_active",
            })
        elif label == "com.redwood.xpc-sink":
            xpc_sink_doc = d
            ms_sink = d.get("MachServices") if isinstance(d.get("MachServices"), dict) else {}
            if len(ms_sink) > PANDORA_SINK_MAX_SERVICES:
                respawn_risks.append({
                    "label": label,
                    "reason": "xpc_sink_over_max_services",
                    "count": len(ms_sink),
                    "max": PANDORA_SINK_MAX_SERVICES,
                })
        ms = d.get("MachServices")
        if isinstance(ms, dict):
            for svc in ms.keys():
                mach_owners.setdefault(svc, []).append(label)

    # Wave 20: Regression guard against MobileSMS StatusKit main-thread invalidation spin.
    # Whenever com.apple.StatusKitAgent is disabled AND com.redwood.xpc-sink is present,
    # all 4 local StatusKit MachServices must be held by xpc-sink (and NOT immediate-rejected).
    if "com.apple.StatusKitAgent" in disabled_daemons and xpc_sink_doc is not None:
        ms_sink = xpc_sink_doc.get("MachServices") if isinstance(xpc_sink_doc.get("MachServices"), dict) else {}
        imm_sink = set(xpc_sink_doc.get("ImmediateRejectServices") or [])
        missing_sk = [s for s in STATUSKIT_SINK_MACH_SERVICES if s not in ms_sink]
        imm_sk = [s for s in STATUSKIT_SINK_MACH_SERVICES if s in imm_sink]
        if missing_sk:
            respawn_risks.append({
                "label": "com.redwood.xpc-sink",
                "reason": "statuskit_unsunk_hang_risk",
                "missing_services": missing_sk,
            })
        if imm_sk:
            respawn_risks.append({
                "label": "com.redwood.xpc-sink",
                "reason": "statuskit_immediate_reject_risk",
                "immediate_services": imm_sk,
            })

    # Wave 23: Settings red-badge reconciliation invariant (Lakr233/vphone-cli measured proof):
    # com.apple.followupd MUST remain enabled so boot-time badge reconciliation clears Settings
    # badge "1"; disabling followupd leaves SpringBoard's icon badge permanently orphaned.
    if "com.apple.followupd" in disabled_daemons:
        respawn_risks.append({
            "label": "com.apple.followupd",
            "reason": "followupd_disabled_redbadge_orphan_risk",
        })

    all_overlaps = {svc: owners for svc, owners in mach_owners.items() if len(owners) > 1}
    # Stock iOS plists legitimately share system-app MachServices across boot shells
    # (SpringBoard / ClarityBoard / checkerboard / devicerecoveryassistant).
    # Strictly forbid ANY collision involving guarded system daemons or com.redwood.* (incl. xpc-sink)!
    def _is_guarded_owner(label: str) -> bool:
        return (
            label in (
                "com.apple.bluetoothd",
                "com.apple.sharingd",
                "com.apple.siriactionsd",
                "com.apple.corespotlightservice",
                "com.apple.akd",
                "com.apple.searchd",
                "com.apple.dasd",
                "com.apple.followupd",
                "com.apple.CallHistorySyncHelper",
            )
            or label.startswith("com.redwood.")
        )

    collisions = {
        svc: owners
        for svc, owners in all_overlaps.items()
        if any(_is_guarded_owner(o) for o in owners)
    }
    stock_overlaps_count = len(all_overlaps) - len(collisions)
    return {
        "plist_count": plist_count,
        "disabled_count": len(disabled_daemons),
        "cloudkit_storm_disabled": sorted(lbl for lbl in disabled_daemons if lbl in CLOUDKIT_STORM_DISABLE_LABELS),
        "run_at_load_count": len(run_at_load_daemons),
        "keepalive_count": len(keepalive_daemons),
        "mach_services_total": len(mach_owners),
        "mach_collisions": collisions,
        "stock_session_overlaps": stock_overlaps_count,
        "respawn_risks": respawn_risks,
    }


def apply_to_launch_daemons_dir(
    ld_dir: Path,
    bt_mode: str = "on-demand",
    dry_run: bool = False,
    cloudkit_storm_mode: str = "disable",
    dasd_mode: str = "throttle",
    searchd_mode: str = "on-demand",
    appleidsetupd_mode: str = "disable",
) -> dict[str, Any]:
    """Apply LaunchDaemons (bluetoothd, sharingd, CloudKit storm v56, dasd, searchd, appleidsetupd) and Jetsam V53 tuning."""
    if cloudkit_storm_mode not in ("disable", "prune-only", "off"):
        raise ValueError(f"unsupported cloudkit_storm_mode: {cloudkit_storm_mode!r}")
    if searchd_mode not in ("on-demand", "off"):
        raise ValueError(f"unsupported searchd_mode: {searchd_mode!r}")
    if appleidsetupd_mode not in ("disable", "prune-only", "stock"):
        raise ValueError(f"unsupported appleidsetupd_mode: {appleidsetupd_mode!r}")

    btd_path = ld_dir / "com.apple.bluetoothd.plist"
    sharingd_path = ld_dir / "com.apple.sharingd.plist"
    siriactionsd_path = ld_dir / "com.apple.siriactionsd.plist"
    css_path = ld_dir / "com.apple.corespotlightservice.plist"
    homed_path = ld_dir / "com.apple.homed.plist"
    dasd_path = ld_dir / "com.apple.dasd.plist"
    searchd_path = ld_dir / "com.apple.searchd.plist"
    appleidsetupd_path = ld_dir / "com.apple.appleidsetupd.plist"
    xpc_sink_path = ld_dir / "com.redwood.xpc-sink.plist"
    jetsam_path = ld_dir / "com.apple.jetsamproperties.V53.plist"
    result: dict[str, Any] = {
        "ld_dir": str(ld_dir),
        "dry_run": dry_run,
        "cloudkit_storm_mode": cloudkit_storm_mode,
        "dasd_mode": dasd_mode,
        "searchd_mode": searchd_mode,
        "appleidsetupd_mode": appleidsetupd_mode,
    }

    if btd_path.is_file():
        new_btd, btd_rep = patch_bluetoothd_plist(btd_path.read_bytes(), mode=bt_mode)
        if not dry_run:
            btd_path.write_bytes(new_btd)
            os.chmod(btd_path, 0o644)
        result["bluetoothd"] = btd_rep
    else:
        result["bluetoothd"] = {"skipped": "file_not_found"}

    if sharingd_path.is_file():
        new_sd, sd_rep = patch_sharingd_plist(sharingd_path.read_bytes())
        if not dry_run:
            sharingd_path.write_bytes(new_sd)
            os.chmod(sharingd_path, 0o644)
        result["sharingd"] = sd_rep
    else:
        result["sharingd"] = {"skipped": "file_not_found"}

    if siriactionsd_path.is_file():
        new_sa, sa_rep = patch_siriactionsd_plist(siriactionsd_path.read_bytes())
        if not dry_run:
            siriactionsd_path.write_bytes(new_sa)
            os.chmod(siriactionsd_path, 0o644)
        result["siriactionsd"] = sa_rep
    else:
        result["siriactionsd"] = {"skipped": "file_not_found"}

    if css_path.is_file():
        new_css, css_rep = patch_corespotlightservice_plist(css_path.read_bytes())
        if not dry_run:
            css_path.write_bytes(new_css)
            os.chmod(css_path, 0o644)
        result["corespotlightservice"] = css_rep
    else:
        result["corespotlightservice"] = {"skipped": "file_not_found"}

    cloudd_plist_path = ld_dir / "com.apple.cloudd.plist"
    cloudd_active = False
    if cloudd_plist_path.is_file():
        try:
            cd_doc0 = plistlib.loads(cloudd_plist_path.read_bytes())
            cloudd_active = isinstance(cd_doc0, dict) and cd_doc0.get("Disabled") is not True
        except Exception:
            cloudd_active = False

    disable_set = set(CLOUDKIT_STORM_DISABLE_FILES) if cloudkit_storm_mode == "disable" else set()
    if cloudd_active:
        disable_set.discard("com.apple.ckdiscretionaryd.plist")
        disable_set.discard("com.apple.homed.plist")

    cloudkit_disabled: dict[str, Any] = {}
    if cloudkit_storm_mode == "disable":
        for fname in CLOUDKIT_STORM_DISABLE_FILES:
            if fname not in disable_set:
                continue
            p = ld_dir / fname
            if p.is_file():
                new_b, rep = patch_disable_cloudkit_storm_plist(p.read_bytes())
                if not dry_run:
                    p.write_bytes(new_b)
                    os.chmod(p, 0o644)
                cloudkit_disabled[fname] = rep
    result["cloudkit_storm_disabled"] = cloudkit_disabled

    # Stage 2C: when cloudd is active, keep ckdiscretionaryd sanitized on-demand for CloudKit/Photos uploads
    ckdisc_path = ld_dir / "com.apple.ckdiscretionaryd.plist"
    if cloudd_active and ckdisc_path.is_file():
        try:
            ck_raw = ckdisc_path.read_bytes()
            ck_doc = plistlib.loads(ck_raw)
            if isinstance(ck_doc, dict) and isinstance(ck_doc.get("MachServices"), dict) and ck_doc["MachServices"]:
                new_ck, ck_rep = patch_icloud_tier1_daemon_plist(ck_raw)
                if not dry_run:
                    ckdisc_path.write_bytes(new_ck)
                    os.chmod(ckdisc_path, 0o644)
                result["ckdiscretionaryd_active"] = ck_rep
        except Exception:
            pass

    icloud_risk_isolated: dict[str, Any] = {}
    for fname in ICLOUD_RISK_ISOLATE_FILES:
        p = ld_dir / fname
        if p.is_file():
            new_b, rep = patch_disable_cloudkit_storm_plist(p.read_bytes())
            if not dry_run:
                p.write_bytes(new_b)
                os.chmod(p, 0o644)
            icloud_risk_isolated[fname] = rep
    result["icloud_risk_isolated"] = icloud_risk_isolated

    if xpc_sink_path.is_file():
        sk_plist_path = ld_dir / "com.apple.StatusKitAgent.plist"
        sk_agent_disabled = "com.apple.StatusKitAgent.plist" in cloudkit_disabled
        if not sk_agent_disabled and sk_plist_path.is_file():
            try:
                sk_agent_disabled = plistlib.loads(sk_plist_path.read_bytes()).get("Disabled") is True
            except Exception:
                sk_agent_disabled = False
        unsink_active: set[str] = set()
        for active_fname in ICLOUD_TIER1_DAEMON_FILES + STOCK_ONDEMAND_APP_DAEMON_FILES + ("com.apple.homed.plist",):
            active_p = ld_dir / active_fname
            if not active_p.is_file():
                continue
            try:
                act_doc = plistlib.loads(active_p.read_bytes())
                if isinstance(act_doc, dict) and act_doc.get("Disabled") is not True:
                    act_ms = act_doc.get("MachServices")
                    if isinstance(act_ms, dict):
                        unsink_active.update(act_ms.keys())
            except Exception:
                pass
        new_sink, sink_rep = patch_xpc_sink_plist(
            xpc_sink_path.read_bytes(),
            sink_statuskit=sk_agent_disabled,
            unsink_active=unsink_active,
        )
        if not dry_run:
            xpc_sink_path.write_bytes(new_sink)
            os.chmod(xpc_sink_path, 0o644)
        result["xpc_sink"] = sink_rep
    else:
        result["xpc_sink"] = {"skipped": "file_not_found"}

    if "com.apple.homed.plist" in cloudkit_disabled:
        result["homed"] = cloudkit_disabled["com.apple.homed.plist"]
    elif (cloudkit_storm_mode == "prune-only" or cloudd_active) and homed_path.is_file():
        hm_raw = homed_path.read_bytes()
        hm_doc = plistlib.loads(hm_raw)
        if isinstance(hm_doc, dict) and isinstance(hm_doc.get("MachServices"), dict) and hm_doc["MachServices"]:
            new_hm, hm_rep = patch_homed_plist(hm_raw)
            if not dry_run:
                homed_path.write_bytes(new_hm)
                os.chmod(homed_path, 0o644)
            result["homed"] = hm_rep
        else:
            result["homed"] = {"skipped": "empty_mach_services"}
    elif cloudkit_storm_mode == "off" and homed_path.is_file():
        result["homed"] = {"skipped": "mode_off"}
    else:
        result["homed"] = {"skipped": "file_not_found"}

    aps_pruned: dict[str, Any] = {}
    if cloudkit_storm_mode != "off":
        for fname in NONCORE_APS_PRUNE_FILES:
            if fname == "com.apple.homed.plist" or fname in disable_set:
                continue
            p = ld_dir / fname
            if p.is_file():
                raw = p.read_bytes()
                if plistlib.loads(raw).get("Disabled") is True:
                    continue
                new_b, rep = patch_strip_noncore_aps_plist(raw)
                if not dry_run:
                    p.write_bytes(new_b)
                    os.chmod(p, 0o644)
                aps_pruned[fname] = rep
    result["noncore_aps_pruned"] = aps_pruned

    if dasd_path.is_file():
        new_dasd, dasd_rep = patch_dasd_plist(dasd_path.read_bytes(), mode=dasd_mode)
        if not dry_run and dasd_mode != "stock":
            dasd_path.write_bytes(new_dasd)
            os.chmod(dasd_path, 0o644)
        result["dasd"] = dasd_rep
    else:
        result["dasd"] = {"skipped": "file_not_found"}

    if searchd_path.is_file() and searchd_mode == "on-demand":
        new_sd2, sd2_rep = patch_searchd_plist(searchd_path.read_bytes())
        if not dry_run:
            searchd_path.write_bytes(new_sd2)
            os.chmod(searchd_path, 0o644)
        result["searchd"] = sd2_rep
    elif searchd_path.is_file():
        result["searchd"] = {"skipped": "mode_off"}
    else:
        result["searchd"] = {"skipped": "file_not_found"}

    if appleidsetupd_path.is_file():
        new_aid, aid_rep = patch_appleidsetupd_plist(
            appleidsetupd_path.read_bytes(),
            mode=appleidsetupd_mode,
        )
        if not dry_run and appleidsetupd_mode != "stock":
            appleidsetupd_path.write_bytes(new_aid)
            os.chmod(appleidsetupd_path, 0o644)
        result["appleidsetupd"] = aid_rep
    else:
        result["appleidsetupd"] = {"skipped": "file_not_found"}

    if jetsam_path.is_file():
        new_jet, jet_rep = patch_jetsam_v53_plist(jetsam_path.read_bytes())
        if not dry_run:
            jetsam_path.write_bytes(new_jet)
            os.chmod(jetsam_path, 0o644)
        result["jetsam_v53"] = jet_rep
    else:
        result["jetsam_v53"] = {"skipped": "file_not_found"}

    result["audit"] = audit_launch_daemons_dir(ld_dir)
    if result["audit"]["mach_collisions"]:
        raise RuntimeError(f"MachServices collision detected: {result['audit']['mach_collisions']}")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="NX789J iOS 26.6.2 Wave-2..v56 LaunchDaemons + Jetsam V53 optimizer")
    ap.add_argument("--launch-daemons-dir", type=Path, required=True, help="Path to staged LaunchDaemons directory")
    ap.add_argument(
        "--bt-mode",
        choices=("on-demand", "keep-run-at-load"),
        default="on-demand",
        help="bluetoothd launch policy (default: on-demand, zero idle boot spawn)",
    )
    ap.add_argument(
        "--cloudkit-storm-mode",
        choices=("disable", "prune-only", "off"),
        default="disable",
        help="v56 CloudKit 4097 storm non-core daemon policy (default: disable; prune-only/off for rollback)",
    )
    ap.add_argument(
        "--dasd-mode",
        choices=("throttle", "stock", "disable"),
        default="throttle",
        help="v56/v58 dasd policy (default: throttle Adaptive+LowPriorityIO, preserves PublishesEvents & MachServices, strips fatal LowPriorityBackgroundIO)",
    )
    ap.add_argument(
        "--searchd-mode",
        choices=("on-demand", "off"),
        default="on-demand",
        help="v56 searchd policy (default: on-demand, keeps 7 foreground Spotlight services, strips .background)",
    )
    ap.add_argument(
        "--appleidsetupd-mode",
        choices=("disable", "prune-only", "stock"),
        default="disable",
        help="Wave 23 appleidsetupd policy (default: disable while keeping followupd enabled for Settings badge zeroing; prune-only/stock for rollback)",
    )
    ap.add_argument("--dry-run", action="store_true", help="Validate and print planned diff without modifying files")
    ap.add_argument("--verify-only", action="store_true", help="Audit LaunchDaemons dir for collisions & respawn risks")
    args = ap.parse_args(argv)

    if not args.launch_daemons_dir.is_dir():
        print(f"ERROR: directory not found: {args.launch_daemons_dir}", file=sys.stderr)
        return 2

    if args.verify_only:
        rep = audit_launch_daemons_dir(args.launch_daemons_dir)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 1 if (rep["mach_collisions"] or rep["respawn_risks"]) else 0

    rep = apply_to_launch_daemons_dir(
        args.launch_daemons_dir,
        bt_mode=args.bt_mode,
        dry_run=args.dry_run,
        cloudkit_storm_mode=args.cloudkit_storm_mode,
        dasd_mode=args.dasd_mode,
        searchd_mode=args.searchd_mode,
        appleidsetupd_mode=args.appleidsetupd_mode,
    )
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
