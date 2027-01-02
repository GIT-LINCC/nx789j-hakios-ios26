#!/usr/bin/env python3
"""Offline full-platform packager for NX789J t155-full-platform (Ultimate Unified Image):

Combines strictly losslessly:
  1. t155 N3b Native Stock Qualcomm Camera (commit 36b7953 + 49257ac):
     - Kernel P0 #1 shared SM8750 CAMCC/GCC/titan_top_gdsc/PLL0 coordinator
     - 10-TU arm64 cam3ad (dynamic SWTMC201 -> LTM203 ltm_v=1, multi-cam per-sensor Chromatix)
     - 8-TU arm64e libredwood-torch26.dylib (N3b effective-ISO ANR/ASF, AF_SETTLE, 4x anchor, full EXIF)
     - N3a-2 spectra_golden_p3.bin (168419ef...), spectra_mfnr_p5.spg4.z (9c2a0f80...), AVCaptureSession.plist
  2. Camera Video/Slo-Mo (f02cfd5) + Multi-Cam/Modes (bc0023f):
     - OV50E40 Mode 2 (4K60+2PD), Mode 3 (10fps Night), Mode 7/8 (1080p240/720p240), Movie OIS, Video EIS,
       Iris L5.2 + iris_enc_test, 300s Torch + Dual Flash Strobe FSM, 4-camera (Main/UW/Macro/UDC dehaze),
       2x ISZ, 8-frame Night, Portrait bokeh, Live Photo
  3. Phase 1 Subsystems (BT/Audio d10d2af + USB-DRD/xHCI/NFC 542e340 + Bio/GNSS 382d4e2):
     - BT 2060B H4/ACL/SCO/ISO + bluetool + WCD9395 dual-mic stereo + Q15 NLMS AEC + 5-way route +
       M7 earpiece + 50ms A/V sync RedwoodAudio bundle
     - USB-C DRD/xHCI (default DEVICE protecting COM6/COM7) + isolated libNx789jUsbCdc.a +
       dual NFC SN300/ST21NFC + redwood_nfcd_bridge
     - Full QMI LOC + XTRA + redwood_gnssd (zero LUN 5 writes) + libredwood26_location.dylib +
       Goodix optical UFP Phase F1 (default OFF at boot)
  4. perf-trial1 rev3 System Optimizations (Wave-1 + Wave-2 + Wave-3) + gpu-tuner Phase G1-G4 (gpu3 PAC00).

Hard Isolation & Safety:
  - Runs 100% OFFLINE (ZERO COM6/COM7/ADB/device touches).
  - Writes ONLY under xiaoxin:/root/hakios-nx789j-sysopt/pack_t155_full and Windows
    L:\\hakios-artifacts\\nx789j\\perf\\t155-full-platform\\ (NEVER touches /root/hakios-nx789j,
    -bb, -gpu, perf-trial1, t154-perf-unified, or trial-154-input).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[2]
UNIXNU_SCRIPTS = Path(os.environ.get("UNIXNU_SCRIPTS", r"H:\UniXNU\scripts"))
DEFAULT_OUT_DIR = Path(r"L:\hakios-artifacts\nx789j\perf\t155-full-platform")
STOCK_VENDOR_BOOT = Path(r"M:\unixnu-artifacts\nx789j-21H461\phase5-trials\device-backup-20261116\vendor_boot_a.img")
GOLDEN_BOOT_IMG = Path(r"L:\hakios-artifacts\nx789j\stage2\trial-153-input\boot.img")
GOLDEN_BOOT_SHA = "8cef96720c98a24ca4793a82536fd818033ebb7799c5707269b3fbbfb3bf2038"

# Immutable verified SHA-256 locks preserved across t155-full-platform
EXPECTED_SPG3_SHA = "168419efc3765a88741093e19503d6c938e7cc627189e46ee51825ab1cc1eef4"
EXPECTED_SPG4Z_SHA = "9c2a0f80a5e5f84f4e8a54102be0148b544811ce293614b051582b2f15c90266"
EXPECTED_CAM3AD_PLIST_SHA = "a57e3e67cff7d5c142e9f53a85df25403a7f63a314d42fcff498e733529288d3"
EXPECTED_TURNIP_GPU4_SHA = "0546696486b3f9d1c7e7fd854b546f47c40ade55f4b3911ef8cc1d4f2defaee4"
EXPECTED_METAL_GPU4_SHA = "900a7b61ecdb5afc7c9dc9a1a767c81a746347ee57c36c504403c5e2a7542407"
EXPECTED_TURNIP_GPU8_SHA = "d88b5bfb79ab61fd51e87ecb996c27ef49ae5dd649457877a6735636952afbdf"
EXPECTED_METAL_GPU8_SHA = "d1712e5bcb5cb88f9a734ed29f2c982276a33c4813a044ebc7d8d29d42083a89"
EXPECTED_TURNIP_GPU9_SHA = "9c2a8aa9476a008d45a2b4aae0452c93bf363e1770fbe0e5fc97d13ba5f4035c"
EXPECTED_METAL_GPU9_SHA = "50cd7b062dc04c9cae18789b96c8a883c1ddf2865c84fb1bd96d427da176490c"
EXPECTED_METAL_GPU10_SHA = "c4263015dafb796db400aa7d45a4ceba90d027de7f363931f855b5de2d54df96"
EXPECTED_TURNIP_GPU14_SHA = "ca946f47d85db7c7828953544e879559a3b4e1e750b61f6d4754fb354b9b8a8a"
EXPECTED_METAL_GPU18_SHA = "716572e6c49c9522efe5eaecb2b94371399359f281253e87102a8f1ceb4c2853"
EXPECTED_TURNIP_GPU23_SHA = "3fd18bd711eff8f9f8fa2df029e4062996b72d034f1d9b16c490ddc3059777e6"
EXPECTED_TURNIP_GPU24_SHA = "79a8e9ba4eb1cf229b1fc1030ee9eadec3d81e5d98bc8992f265334427209a38"
EXPECTED_TURNIP_GPU25_SHA = "0bc454b783f848ae5697d5272323bd644b47f638cb486fbfafb2429dfaaa8b85"
EXPECTED_TURNIP_GPU26_SHA = "fd0780e142d3f7d8b8144063f32ff137a7dc043cd02c5723958c5d1eede31365"
EXPECTED_TURNIP_GPU27_SHA = "ada5844c07c73d024170fa7fa17daa08d4501d34b503c8a1a5dea17e9a34e97c"
EXPECTED_METAL_GPU35_SHA = "b36c926ba594c745df430d9ed663fa343aab19ef844582f394af4ca65e7af8c6"
EXPECTED_METAL_GPU36_SHA = "11ce7ee079d0d55cd102c81a592f568788f29fd6b4d079db26fa385f8c71d637"
EXPECTED_METAL_GPU37_SHA = "21391a7ac95b4d0257ad6324f90a6ec1fd1522e4ecaec27baacdcd6e9bdad7a9"
EXPECTED_METAL_GPU39_SHA = "88daee9547dce77787f367d55a4419f522bcf11a8df6a09d9ae064ddeb2cfd62"
EXPECTED_METAL_GPU40_SHA = "2b134ed2994ca2627e0fdf3e80c23483690a4ee7739b9446821c06f87e8c5f1f"
EXPECTED_METAL_GPU41_SHA = "3cf19bd25bbea8a7d97539613dd3830e06f417c69c6468150b10049cf6e13465"
EXPECTED_METAL_GPU42_SHA = "88ca423a7b476bf68530df4b362716d0f74e52d16f4ea768a1a35fb553df9b19"
EXPECTED_METAL_GPU43_SHA = "7cfb77ca91444075c3bfcbb1f47713d85c79b907820e867aeb60cd5ff4a1e52f"
EXPECTED_TURNIP_GPU42_SHA = "b9e8593676b68eb3ec4af1188c827d0e347552a510cc78264310af750ed33df0"
EXPECTED_METAL_GPU67_SHA = "c5d273b2c1c5a5917b0129fbba88c724167bfd588e444675e2502a88c60b6794"
EXPECTED_NATIVEMETAL_A830_SHA = "6fbde9ef9db4082de7f8c295b52a268a526c955861a8d889dbb8b5dbe5074a2d"
DEFAULT_GPU_TIER = "gpu67-tu42-nm830"
DEFAULT_TURNIP_REMOTE_PATH = "/root/hakios-nx789j-gpu/out/libvulkan_freedreno_gpu42.dylib"
DEFAULT_METAL_REMOTE_PATH = "/root/hakios-nx789j-gpu/out/RedwoodMetal_gpu67"
DEFAULT_NATIVEMETAL_REMOTE_PATH = "/root/hakios-nx789j-gpu/out/libNativeMetalA830.dylib"
EXPECTED_NFCD_BRIDGE_V17_SHA = "417534fe04060a3ab6d406c657dbde96ff70c7cb63eddb048a5a7a31e95e093c"
EXPECTED_NFCD_BRIDGE_V18_SHA = "5511e2363784843882ff855814b35d29fc66f7f982b39ed98c56354cc9172da7"
EXPECTED_AUDIOMXD_DYLIB_SHA = "2d87f458174a13c8dd68d861325ba9a48590e1f5a594ea1a268f925fe396732d"

VENDOR_BOOT_BYTES = 100_663_296
LOADER_CMDLINE_MARGIN = 96
BOOT_LINE_MAX_EFFECTIVE = 1023

# v58 Wave 6 + Wave 7 cmdline diet (-482 B total: 1010 -> 528 / 1023 B effective, 495 B headroom):
# Hardware-fixed NX789J defaults promoted into kernel C/C++ (hakios_dada_wifi.c, hakios_dada_cpu.c,
# MiniIOSurface.cpp, hakios_soc.c, MiniIOMobileFramebuffer.cpp, hakios_dada_dpu.c,
# hakios_nx789j_touch.c, redwood_buttons.c, hakios_dada_audio.c). Every token remains 100%
# overridable via --add-boot-arg <key>=<val> (including "=0").
CMDLINE_RETIRED_DEFAULT_TOKENS = (
    # Wave 6: hakios_dada_wifi.c (14 WCN7860 NX789J defaults, -255 B; dadawifi_aspm=2 kept per wave9 gate)
    "dadawifi_gen=2",
    "dadawifi_mrrs=2",
    "dadawifi_nocbc=1",
    "dadawifi_smps_auto=1",
    "dadawifi_nmmodem=1",
    "dadawifi_features=0x50",
    "dadawifi_antshare=1",
    "dadawifi_ltr=1",
    "dadawifi_coexidle=1",
    "dadawifi_credits=1",
    "dadawifi_nonss=1",
    "dadawifi_vcmode=5",
    "dadawifi_sar=28",
    "dadawifi_vdev_ac=1",
    # Wave 6: hakios_dada_cpu.c (3 NX789J DDR floor defaults, -53 B)
    "dadaddr=0x2000",
    "dadaddr_idle=0x600",
    "dadaddr_dark=0x200",
    # Wave 6: MiniIOSurface.cpp (1 RenderBox/Metal icon default, -17 B)
    "surf_keep_b3a8=1",
    # Wave 7 Phase 2: Display / FB / DPU (7 NX789J defaults, -95 B)
    "fbwidth=1216",
    "fbheight=2688",
    "fb_hz=120",
    "fb_threads=4",
    "nx789j_panel_hz=120",
    "nx789j_bl=900",
    "dadascan=1",
    # Wave 7 Phase 2: Touch / Buttons / CPU / Audio (5 NX789J defaults, -62 B)
    "nx789jtouch=1",
    "nx789jbuttons=1",
    "dadacpu=3",
    "dadaaudio=2",
    "dadamic=3",
)

# v58/v59 production live boot-args promoted to default so standard invocations
# always keep full 1100 MHz Adreno 830, zero-copy scanout, and Core0 idle
# (every token remains 100% overridable via --add-boot-arg / --drop-boot-arg).
# Keep CA_DISABLE_FILTER_MERGING=1 enabled for legacy Turnip/m2v builds (prevents
# Turnip 448 px GMEM bin-seam black bands in landscape Control Center / NC),
# while NativeMetal A830 builds drop CA_DISABLE_FILTER_MERGING=1 by default (verified
# zero black bands/chromatic glitches in portrait & landscape CC/NC/App Switcher,
# cutting App->Switcher GPU pass time nearly in half: 6.7-7.2 ms -> 3.6 ms).
# CA_DISABLE_INLINE_SDFS=1 stays enabled on both backends (unsetting triggers 10k submits/5s).
DEFAULT_LIVE_ADD_BOOT_ARGS = (
    "tu-autotune=0",
    "dadagpu_mhz=1100",
    "dadascan_zc=1",
    "sample=0",
    "core0_idle=2",
)
DEFAULT_LIVE_DROP_BOOT_ARGS = (
    "dadagpu_mhz=832",
)
DEFAULT_NATIVEMETAL_DROP_BOOT_ARGS = (
    "caenv=CA_DISABLE_FILTER_MERGING=1",
)


def resolve_effective_boot_args(
    add_boot_args: list[str] | None,
    drop_boot_args: list[str] | None,
    *,
    nativemetal: bool = False,
) -> tuple[list[str], list[str]]:
    """Merge v58/v59 default live boot-args with explicit CLI overrides."""
    user_add = list(add_boot_args or [])
    user_drop = list(drop_boot_args or [])
    user_drop_set = set(user_drop)
    user_add_set = set(user_add)
    user_add_keys = {t.split("=", 1)[0] for t in user_add if "=" in t}

    eff_add: list[str] = []
    for tok in DEFAULT_LIVE_ADD_BOOT_ARGS:
        key = tok.split("=", 1)[0] if "=" in tok else tok
        if tok in user_drop_set or key in user_add_keys:
            continue
        eff_add.append(tok)
    for tok in user_add:
        if tok not in eff_add:
            eff_add.append(tok)

    eff_drop: list[str] = []
    default_drops = list(DEFAULT_LIVE_DROP_BOOT_ARGS)
    if nativemetal:
        default_drops.extend(DEFAULT_NATIVEMETAL_DROP_BOOT_ARGS)
    for tok in default_drops:
        if tok in user_add_set:
            continue
        if tok not in eff_drop:
            eff_drop.append(tok)
    for tok in user_drop:
        if tok not in eff_drop:
            eff_drop.append(tok)

    return eff_add, eff_drop

# v58 (#883): Minimal on-demand com.apple.passd.plist MachServices required for App Store
# AMSPaymentSheetTask (strictly strips cloud-store, aps, alloy*, nf-events, and all non-payment services).
PASSD_ALLOWED_MACH_SERVICES = (
    "com.apple.passd.in-app-payment",
    "com.apple.passd.payment",
    "com.apple.passd.library",
    "com.apple.passd.assertions",
)
PASSD_FORBIDDEN_MACH_TOKENS = (
    "cloud-store",
    ".aps",
    "alloy",
    "nf-events",
    "usernotifications.delegate",
)
PASSD_THROTTLE_INTERVAL_SECS = 60
PASSD_EXIT_TIMEOUT_SECS = 5
HOTD_EXIT_TIMEOUT_SECS = 3


def patch_hotd_plist(raw_bytes: bytes) -> tuple[bytes, dict]:
    """Harden com.redwood.hotd.plist with ProcessType=Interactive + LegacyTimers=True + ExitTimeOut=3.

    Prevents XNU 100 ms background timer coalescing on hotd and all OP_RUN child processes
    spawned via posix_spawn, while preserving KeepAlive, RunAtLoad, UserName=root, and
    128 MiB / Pri 140 JetsamProperties.
    """
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.redwood.hotd":
        raise ValueError("input plist is not com.redwood.hotd")

    patched = copy.deepcopy(orig)
    patched["ProcessType"] = "Interactive"
    patched["LegacyTimers"] = True
    patched["ExitTimeOut"] = HOTD_EXIT_TIMEOUT_SECS
    patched["EnablePressuredExit"] = False
    patched["KeepAlive"] = True
    patched["RunAtLoad"] = True
    patched["UserName"] = "root"
    if not patched.get("ProgramArguments"):
        patched["ProgramArguments"] = ["/redwood/bin/hotd"]
    jp = dict(patched.get("JetsamProperties") or {})
    jp.setdefault("ActiveSoftMemoryLimit", 128)
    jp.setdefault("InactiveHardMemoryLimit", 128)
    jp.setdefault("JetsamMemoryLimit", 128)
    jp.setdefault("JetsamPriority", 140)
    patched["JetsamProperties"] = jp

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == "com.redwood.hotd"
    assert check["ProcessType"] == "Interactive"
    assert check["LegacyTimers"] is True
    assert check["ExitTimeOut"] == HOTD_EXIT_TIMEOUT_SECS
    assert check["EnablePressuredExit"] is False
    assert check["KeepAlive"] is True
    assert check["RunAtLoad"] is True
    assert check["UserName"] == "root"
    assert check["ProgramArguments"] == ["/redwood/bin/hotd"]
    assert check["JetsamProperties"]["JetsamPriority"] == 140

    report = {
        "label": check["Label"],
        "changed": out != raw_bytes,
        "process_type": check["ProcessType"],
        "legacy_timers": check["LegacyTimers"],
        "exit_timeout": check["ExitTimeOut"],
        "enable_pressured_exit": check["EnablePressuredExit"],
    }
    return out, report


# Wave-79: SM8750 19.2 MHz EventTimingProfiles/V53.Touch.plist alignment.
# Stock iPhone 16 Pro (V53, 24 MHz) uses Period=0.004167375s (100017 ticks @ 24 MHz ->
# llround=80014 @ 19.2 MHz) and SendPeriod=0.008334750s (200034 ticks @ 24 MHz ->
# llround=160027 @ 19.2 MHz), where udiv(160027, 80014)=1 instead of 2. Combined with
# UseNextEventInformation=true and absent Apple SPI 0xff1c/0x20 NextEventInformation
# packets (lastScanTime=0), UIKitCore __UIUpdateHIDDigitizerReadyForModelTime computes
# readyTime ~= 2 * uptime (+tens of minutes), stalling _UIUpdateCycle (CATransaction /
# FBUpdateSceneTransaction commit) after any system-gesture synthetic touch cancel
# (manifesting as landscape->portrait half-screen black until the next app touch).
NX789J_TIMEBASE_HZ = 19_200_000
EVENT_TIMING_TOUCH_PERIOD_S = 1.0 / 240.0
EVENT_TIMING_TOUCH_SEND_PERIOD_S = 1.0 / 120.0
EVENT_TIMING_TOUCH_CONFIDENCE_S = 1.0 / 480.0
EVENT_TIMING_TOUCH_LATENCY_S = 0.012451155134073558
EVENT_TIMING_TOUCH_DEADLINE_S = 0.00952640513407356


def build_nx789j_event_timing_profiles() -> tuple[bytes, bytes, dict]:
    """Build SM8750 19.2 MHz V53.Touch.plist and stock empty V53.Default.plist binary plists."""
    touch_doc = {
        "Profiles": {
            "Touch": {
                "Latency": EVENT_TIMING_TOUCH_LATENCY_S,
                "Period": EVENT_TIMING_TOUCH_PERIOD_S,
                "Ready": {
                    "ReceiveDeadline": EVENT_TIMING_TOUCH_DEADLINE_S,
                },
                "ReadyExpecting": {
                    "ReceiveDeadline": EVENT_TIMING_TOUCH_DEADLINE_S,
                    "UseNextEventInformation": False,
                },
                "SendPeriod": EVENT_TIMING_TOUCH_SEND_PERIOD_S,
                "TimestampConfidence": EVENT_TIMING_TOUCH_CONFIDENCE_S,
                "UseNextEventInformation": False,
            }
        }
    }
    touch_bytes = plistlib.dumps(touch_doc, fmt=plistlib.FMT_BINARY, sort_keys=True)
    default_bytes = plistlib.dumps({}, fmt=plistlib.FMT_BINARY, sort_keys=True)

    chk_touch = plistlib.loads(touch_bytes)
    t = chk_touch["Profiles"]["Touch"]
    assert t["UseNextEventInformation"] is False
    assert t["ReadyExpecting"]["UseNextEventInformation"] is False
    period_ticks = round(t["Period"] * NX789J_TIMEBASE_HZ)
    send_ticks = round(t["SendPeriod"] * NX789J_TIMEBASE_HZ)
    conf_ticks = round(t["TimestampConfidence"] * NX789J_TIMEBASE_HZ)
    assert period_ticks == 80_000, f"unexpected Period ticks @ 19.2 MHz: {period_ticks}"
    assert send_ticks == 160_000, f"unexpected SendPeriod ticks @ 19.2 MHz: {send_ticks}"
    assert conf_ticks == 40_000, f"unexpected TimestampConfidence ticks @ 19.2 MHz: {conf_ticks}"
    assert send_ticks % period_ticks == 0 and (send_ticks // period_ticks) == 2
    assert plistlib.loads(default_bytes) == {}

    report = {
        "period_ticks_19_2mhz": period_ticks,
        "send_period_ticks_19_2mhz": send_ticks,
        "confidence_ticks_19_2mhz": conf_ticks,
        "send_div_period": send_ticks // period_ticks,
        "use_next_event_information": t["UseNextEventInformation"],
        "ready_expecting_use_next_event_information": t["ReadyExpecting"]["UseNextEventInformation"],
        "touch_bytes": len(touch_bytes),
        "default_bytes": len(default_bytes),
        "touch_sha256": hashlib.sha256(touch_bytes).hexdigest().lower(),
        "default_sha256": hashlib.sha256(default_bytes).hexdigest().lower(),
    }
    return touch_bytes, default_bytes, report


def sanitize_passd_plist(raw_bytes: bytes) -> tuple[bytes, dict]:
    """Sanitize stock 23G90 com.apple.passd.plist to minimal on-demand App Store payment sheet only."""
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.apple.passd":
        raise ValueError("input plist is not com.apple.passd")

    orig_ms = orig.get("MachServices")
    if not isinstance(orig_ms, dict) or not orig_ms:
        raise ValueError("com.apple.passd.plist missing MachServices")
    missing_req = [s for s in PASSD_ALLOWED_MACH_SERVICES if s not in orig_ms]
    if missing_req:
        raise ValueError(f"com.apple.passd.plist missing required MachServices: {missing_req}")

    patched = copy.deepcopy(orig)
    removed_keys: list[str] = []
    for k in ("Disabled", "LaunchEvents", "PublishesEvents", "BackgroundTasks"):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    kept_ms = {svc: True for svc in PASSD_ALLOWED_MACH_SERVICES}
    dropped_ms = sorted(svc for svc in orig_ms if svc not in kept_ms)

    patched["MachServices"] = kept_ms
    patched["RunAtLoad"] = False
    patched["KeepAlive"] = False
    patched["EnablePressuredExit"] = True
    patched["EnableTransactions"] = True
    patched["ThrottleInterval"] = PASSD_THROTTLE_INTERVAL_SECS
    patched["ExitTimeOut"] = PASSD_EXIT_TIMEOUT_SECS
    patched["StandardOutPath"] = "/dev/null"
    patched["StandardErrorPath"] = "/dev/null"
    patched["UserName"] = str(patched.get("UserName") or "mobile")

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    assert check["Label"] == "com.apple.passd"
    assert check.get("Disabled") is not True
    assert check["RunAtLoad"] is False
    assert check["KeepAlive"] is False
    assert check["EnablePressuredExit"] is True
    assert check["EnableTransactions"] is True
    assert check["ThrottleInterval"] == PASSD_THROTTLE_INTERVAL_SECS
    assert check["ExitTimeOut"] == PASSD_EXIT_TIMEOUT_SECS
    for k in ("LaunchEvents", "PublishesEvents", "BackgroundTasks"):
        assert k not in check
    assert set(check["MachServices"].keys()) == set(PASSD_ALLOWED_MACH_SERVICES)
    for svc in check["MachServices"]:
        assert not any(tok in svc.lower() for tok in PASSD_FORBIDDEN_MACH_TOKENS)

    report = {
        "label": check["Label"],
        "run_at_load": check["RunAtLoad"],
        "keep_alive": check["KeepAlive"],
        "enable_pressured_exit": check["EnablePressuredExit"],
        "removed_keys": removed_keys,
        "mach_services_orig": len(orig_ms),
        "mach_services_kept": len(check["MachServices"]),
        "mach_services_dropped": len(dropped_ms),
        "kept_services": sorted(check["MachServices"].keys()),
    }
    return out, report


# Wave 30: Safe ownerless absent-daemon MachServices for com.redwood.xpc-sink
# (ImmediateRejectServices -> 0 ms non-blocking destroy + pandora_sink burst guard).
# Cuts v58-wave24 launchd failed lookups from 270 -> 111 (-58.9% solo; ~78 with Wave 22 fairplayd)
# while staying safely under pandora_sink MAX_SERVICES=64 (13 existing + 42 = 55 <= 64).
XPC_SINK_WAVE30_MAX_SERVICES = 64
XPC_SINK_STATUSKIT_HELD_ONLY = frozenset({
    "com.apple.StatusKit.local",
    "com.apple.StatusKit.presence",
    "com.apple.StatusKit.publish",
    "com.apple.StatusKit.subscribe",
})
# Wave 101: Async background services whose 0 ms ImmediateReject triggered 70/s reconnect storms
# (CarPlayApp: 23,530/10m SpringBoard [C:11] 50ms loop; analyticsd: 18k/10m backboardd/Preferences
# 5x retries; plxpclogger: 1.4k/10m backboardd scroll reconnects). Held with adaptive 1s->3s->10s.
XPC_SINK_WAVE101_HELD_ONLY = frozenset({
    "com.apple.CarPlayApp.non-launching-service",
    "com.apple.analyticsd",
    "com.apple.powerlog.plxpclogger.xpc",
})
XPC_SINK_HELD_ONLY_ALL = XPC_SINK_STATUSKIT_HELD_ONLY | XPC_SINK_WAVE101_HELD_ONLY
XPC_SINK_WAVE30_IMMEDIATE_SERVICES = (
    # Tier 1: Top live failed lookups (#240 / #248 #12 — 70 hits)
    "com.apple.nfcd.hwmanager",
    "com.apple.routined.registration",
    "com.apple.replicatorservices",
    "com.apple.carkit.dnd.service",
    "com.apple.nearbyd.xpc.nearbyinteraction",
    # Tier 2: High-frequency >=3x absent Apple daemons/HW (57 hits; homed/searchpartyd W95, spaceattributiond unsunk W101)
    "com.apple.wifip2pd",
    "com.apple.proactive.PersonalizationPortrait.SocialHighlight",
    "com.apple.biome.compute.publisher.service",
    "com.apple.assistant.settings",
    "com.apple.transparencyd",
    "com.apple.coreduetd.knowledge",
    "com.apple.nearbyd.xpc.nearbyinteraction.observer",
    "com.apple.NPKCompanionAgent.library",
    "com.apple.carkit.service",
    "com.apple.biomesyncd.sync",
    "com.apple.coreduetd.people",
    "com.apple.photoanalysisd",
    # Tier 3: 2x absent daemons (18 hits; CallHistorySyncHelper W93, searchpartyd W95, ScreenTimeAgent W100, CarPlayApp held-only W101)
    "com.apple.audioanalyticsd",
    "com.apple.sirittsd",
    "com.apple.mediaanalysisd.analysis",
    "com.apple.proactive.appDirectory",
    "com.apple.pairedsyncd.syncstate",
    "com.apple.proactive.ActionPrediction.predictions",
    # Tier 4: Direct 1x siblings of Tiers 1-3 absent daemons (spotlightknowledged unsunk W100: ImmediateReject caused searchd 22.5% CPU 500ms retry storm)
    "com.apple.routined.event",
    "com.apple.routined.safetyMonitor",
    "com.apple.carkit.reconnectiontime.service",
    "com.apple.carkit.app.service",
    "com.apple.biome.ContextSync",
    "com.apple.proactive.PersonalizationPortrait.QuickType",
    "com.apple.proactive.infoSuggestion.xpc",
    "com.apple.awdd",
)
# Wave 34: Verified ownerless/disabled-daemon MachServices from v58-wave31/32/33 live COM6 cold-boot
# forensics (0 collisions across active stage_root MachServices; remindd/findmydeviced/gamed/searchparty
# restored on-demand in Wave 95; ScreenTimeAgent restored on-demand in Wave 100).
XPC_SINK_WAVE34_MAX_SERVICES = 128
XPC_SINK_WAVE34_IMMEDIATE_SERVICES = (
    # Tier 1: Repeated disabled-daemon / absent-daemon boot storms (w33: 35 hits)
    "com.apple.Maps.MapsSync.store",
    "com.apple.maps.destinationd.sources",
    "com.apple.trial.status",
    "com.apple.geoanalyticsd",
    "com.apple.diagnosticservicesd",
    "com.apple.voicebanking.services",
    "com.apple.proactive.ProactiveSuggestionClientModel.xpc",
    "com.apple.Maps.mapspushd",
    # Tier 2: Verified 1x recurring absent daemons across w31/w32/w33 (w33: 11 hits)
    "com.apple.oscard",
    "com.apple.nanoappregistry.workspace",
    "com.apple.uiintelligencesupport.agent",
    "com.apple.atc.xpc",
    "com.apple.notifications.logging",
    "com.apple.accessibility.heard",
    "com.apple.osanalytics.osanalyticshelper",
    "com.apple.watchpresenced",
    # Tier 3: searchd broadcast receivers owned only by disabled/absent daemons (w33: 5 hits)
    "com.apple.corespotlight.receiver.suggestions",
    "com.apple.corespotlight.receiver.coreduet",
    "com.apple.corespotlight.receiver.textunderstandingd",
    "com.apple.corespotlight.receiver.images",
    "com.apple.corespotlight.receiver.corespotlight",
)
# Wave 102: com.apple.backupd hard-requires APFS snapshots + SEP keybags; moving it from
# [HOLD] to ImmediateRejectServices eliminates the 100s+ serial MBConnection timeout & infinite
# spinner in Settings -> Apple Account -> iCloud -> iCloud Backup (0 background poll risk).
XPC_SINK_WAVE102_IMMEDIATE_SERVICES = (
    "com.apple.backupd",
)
XPC_SINK_ALL_IMMEDIATE_SERVICES = (
    XPC_SINK_WAVE30_IMMEDIATE_SERVICES
    + XPC_SINK_WAVE34_IMMEDIATE_SERVICES
    + XPC_SINK_WAVE102_IMMEDIATE_SERVICES
)
# Hard fail-closed denylist: dynamic/active/push-wake/peer-owned services MUST NEVER enter xpc-sink.
XPC_SINK_FORBIDDEN_EXACT = frozenset({
    "com.apple.accessibility.AXSpringBoardServer",
    "com.apple.wifi.manager",
    "com.apple.AudioAccessoryServices",
    "com.apple.HearingModeService",
    "com.apple.coremedia.endpointmanager.xpc",
    "com.apple.gpsd",
    "com.apple.proactive.FaceSuggestions.xpc",
    "com.apple.CallHistorySyncHelper",
    "com.apple.SecureBackupDaemon.concurrent",
    "com.apple.gamed",
    "com.apple.remindd",
    "com.apple.homed.xpc",
    "com.apple.icloud.findmydeviced",
    "com.apple.icloud.searchpartyd.ownersession",
    "com.apple.icloud.searchpartyd.beaconmanager",
    "com.apple.icloud.searchpartyd.securelocations",
    "com.apple.icloud.searchpartyd.finderstatemanager",
    "com.apple.icloud.searchpartyd.beaconmanager.simplebeacon",
    "com.apple.searchparty.managedperipheral",
    # Wave-100: ScreenTime/UsageTracking restored on-demand; spotlightknowledged ImmediateReject causes searchd 22.5% CPU loop
    "com.apple.ScreenTimeAgent.private",
    "com.apple.ScreenTimeAgent.persistence",
    "com.apple.ScreenTimeAgent.communication",
    "com.apple.ScreenTimeSettingsAgent.private",
    "com.apple.UsageTrackingAgent.private",
    "com.apple.spotlightknowledged",
    # Wave-101: spaceattributiond in xpc-sink fooled libredwood26_settings.dylib into skipping POSIX storage sizer
    "com.apple.spaceattributiond",
})
XPC_SINK_FORBIDDEN_SUBSTRINGS = (
    "-idswake",
    ".aps",
    "com.apple.aps.",
    "commcenter",
    "fairplayd",
    "com.apple.passd.",
    "com.apple.sharingd",
    "com.apple.sharing.handoff",
    "com.apple.bluetooth",
    "btaudiohalplugin",
    "com.apple.btserver",
    "com.apple.coremedia.",
)


def _is_xpc_sink_forbidden(service_name: str) -> bool:
    if service_name in XPC_SINK_FORBIDDEN_EXACT:
        return True
    low = service_name.lower()
    if low.endswith(".aps") or low.endswith("-idswake"):
        return True
    return any(tok in low for tok in XPC_SINK_FORBIDDEN_SUBSTRINGS)


def patch_xpc_sink_noise_plist(
    raw_bytes: bytes,
    *,
    active_mach_services: set[str] | frozenset[str] = frozenset(),
    extra_immediate_services: tuple[str, ...] = XPC_SINK_WAVE30_IMMEDIATE_SERVICES,
    max_services: int = XPC_SINK_WAVE30_MAX_SERVICES,
) -> tuple[bytes, dict]:
    """Expand com.redwood.xpc-sink.plist safely with verified absent-daemon ImmediateRejectServices.

    Guarantees:
      - Zero collision against active_mach_services (skips any service claimed by an enabled daemon).
      - Hard fail-closed rejection of .aps / -idswake / dynamic / active / peer-owned services.
      - Preserves StatusKit services strictly OUTSIDE ImmediateRejectServices.
      - Stays within pandora_sink MAX_SERVICES (64) and is 100% idempotent.
    """
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.redwood.xpc-sink":
        raise ValueError("input plist is not com.redwood.xpc-sink")

    patched = copy.deepcopy(orig)
    ms = dict(patched.get("MachServices") or {})
    imm_list = list(patched.get("ImmediateRejectServices") or [])
    imm_set = set(imm_list)
    orig_ms_count = len(ms)
    orig_imm_count = len(imm_set)

    added_ms: list[str] = []
    added_imm: list[str] = []
    skipped_active: list[str] = []

    for svc in extra_immediate_services:
        if _is_xpc_sink_forbidden(svc):
            raise ValueError(f"forbidden service in xpc-sink expansion: {svc}")
        if svc in XPC_SINK_HELD_ONLY_ALL:
            raise ValueError(f"Held-only service must never be immediate-rejected: {svc}")
        if svc in active_mach_services:
            skipped_active.append(svc)
            continue
        if svc not in ms:
            if len(ms) >= max_services:
                raise AssertionError(
                    f"com.redwood.xpc-sink MachServices would exceed MAX_SERVICES ({max_services})"
                )
            ms[svc] = True
            added_ms.append(svc)
        if svc not in imm_set:
            imm_set.add(svc)
            added_imm.append(svc)

    # Wave-101: Strip any held-only stormer from ImmediateRejectServices while keeping MachServices active
    for svc in sorted(XPC_SINK_WAVE101_HELD_ONLY):
        imm_set.discard(svc)
        if svc not in active_mach_services and svc not in ms:
            if len(ms) >= max_services:
                raise AssertionError(
                    f"com.redwood.xpc-sink MachServices would exceed MAX_SERVICES ({max_services})"
                )
            ms[svc] = True
            added_ms.append(svc)

    for svc in ms:
        if _is_xpc_sink_forbidden(svc):
            raise AssertionError(f"forbidden service found in com.redwood.xpc-sink MachServices: {svc}")
    for svc in XPC_SINK_HELD_ONLY_ALL:
        if svc in imm_set:
            raise AssertionError(f"Held-only service forbidden in ImmediateRejectServices: {svc}")
    if len(ms) > max_services:
        raise AssertionError(f"com.redwood.xpc-sink MachServices ({len(ms)}) > MAX_SERVICES ({max_services})")

    patched["MachServices"] = ms
    patched["ImmediateRejectServices"] = sorted(imm_set)

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    check = plistlib.loads(out)
    chk_ms = check.get("MachServices") or {}
    chk_imm = set(check.get("ImmediateRejectServices") or [])
    assert check["Label"] == "com.redwood.xpc-sink"
    assert len(chk_ms) <= max_services
    assert chk_imm.issubset(set(chk_ms.keys()))
    assert not (chk_imm & XPC_SINK_HELD_ONLY_ALL)
    assert not (set(chk_ms.keys()) & set(active_mach_services))

    return out, {
        "label": "com.redwood.xpc-sink",
        "changed": out != raw_bytes,
        "mach_services_orig": orig_ms_count,
        "mach_services_total": len(chk_ms),
        "immediate_orig": orig_imm_count,
        "immediate_total": len(chk_imm),
        "added_mach_services": sorted(added_ms),
        "added_immediate_services": sorted(added_imm),
        "skipped_active_collisions": sorted(skipped_active),
    }


def patch_xpc_sink_wave34_plist(
    raw_bytes: bytes,
    *,
    active_mach_services: set[str] | frozenset[str] = frozenset(),
) -> tuple[bytes, dict]:
    """Apply full Wave 30 + Wave 34 xpc-sink expansion (13 -> 83 / 128 services, 0 active collisions)."""
    return patch_xpc_sink_noise_plist(
        raw_bytes,
        active_mach_services=active_mach_services,
        extra_immediate_services=XPC_SINK_ALL_IMMEDIATE_SERVICES,
        max_services=XPC_SINK_WAVE34_MAX_SERVICES,
    )


JB_BOOT_FASTPATH_MARKER = "# WAVE30_JB_BOOT_STAMP_FASTPATH"


def patch_jb_boot_script(raw_text: str) -> tuple[str, dict]:
    """Add pure-POSIX-dash persistent stamp fast-path to /redwood/bin/jb-boot.sh.

    Eliminates per-boot 2x full dpkg/status dash while-read rewrites, usr/libexec/firmware
    grep forks, recursive chown -R walks, and 6x dpkg .postinst shell forks on steady-state
    persistent /var/jb reboots (>21s boot contention -> <50 ms, 0 redundant forks), while
    automatically running full slow-path repair whenever the stamp is absent, dpkg/status or
    master.passwd changed (e.g. Sileo/apt install), any required dir is missing, or
    JB_BOOT_FORCE_FULL=1.
    """
    text = raw_text.replace("\r\n", "\n")
    if "\r" in text:
        raise ValueError("jb-boot.sh contains stray CR bytes")
    if JB_BOOT_FASTPATH_MARKER in text:
        return text, {"changed": False, "already_patched": True}

    start_anchor = "# 1. Heal dpkg/status before AND after virtual 'firmware' package refresh.\n"
    end_anchor = 'echo "[jb-boot] $JB_ROOT ready (dpkg/apt/TweakInject)"\n'
    i0 = text.find(start_anchor)
    i1 = text.find(end_anchor)
    if i0 < 0 or i1 < 0 or i1 <= i0:
        raise ValueError("unexpected jb-boot.sh layout: missing Steps 1..4 anchors")
    i1_end = i1 + len(end_anchor)
    orig_body = text[i0:i1_end]
    indented_body = "\n".join(("    " + ln if ln else "") for ln in orig_body.rstrip("\n").split("\n"))

    fastpath_block = (
        f"{JB_BOOT_FASTPATH_MARKER}\n"
        'JB_BOOT_STAMP="${JB_BOOT_STAMP:-$JB_ROOT/var/lib/jb-boot-v30.stamp}"\n'
        'jb_boot_fastpath_ready() {\n'
        '    [ "${JB_BOOT_FORCE_FULL:-0}" != "1" ] || return 1\n'
        '    [ -f "$JB_BOOT_STAMP" ] || return 1\n'
        '    [ -f "$JB_ROOT/Library/dpkg/status" ] || return 1\n'
        '    [ ! -L "$JB_ROOT/Library/dpkg/status" ] || return 1\n'
        '    [ ! "$JB_ROOT/Library/dpkg/status" -nt "$JB_BOOT_STAMP" ] || return 1\n'
        '    if [ -f "$JB_ROOT/etc/master.passwd" ]; then\n'
        '        [ -f "$JB_ROOT/etc/spwd.db" ] || return 1\n'
        '        [ ! "$JB_ROOT/etc/master.passwd" -nt "$JB_ROOT/etc/spwd.db" ] || return 1\n'
        '    fi\n'
        '    [ -d "$JB_ROOT/var/run" ] && [ -d "$JB_ROOT/var/log" ] && [ -d "$JB_ROOT/var/empty" ] && \\\n'
        '    [ -d "$JB_ROOT/var/root/.ssh" ] && [ -d "$JB_ROOT/var/mobile/Library/Caches" ] && \\\n'
        '    [ -d "$JB_ROOT/var/lib/apt/sileolists/partial" ] && [ -d "$JB_ROOT/var/cache/apt/archives/partial" ] && \\\n'
        '    [ -d "$JB_ROOT/tmp" ] && [ -d "$MOBILE_TMP" ]\n'
        '}\n'
        '\n'
        'if jb_boot_fastpath_ready; then\n'
        '    echo "ok" > "$JB_ROOT/var/run/.prep_done"\n'
        '    echo "[jb-boot] $JB_ROOT fast-path ready (stamp valid, 0 redundant forks)"\n'
        'else\n'
        f"{indented_body}\n"
        '    mkdir -p "$JB_ROOT/var/lib" 2>/dev/null || true\n'
        '    : > "$JB_BOOT_STAMP" 2>/dev/null || true\n'
        'fi\n'
    )
    out = text[:i0] + fastpath_block + text[i1_end:]
    assert "\r" not in out
    for ln in out.splitlines():
        s = ln.strip()
        if s and not s.startswith("#"):
            assert "awk" not in s, f"jb-boot.sh must not invoke awk: {ln!r}"
    return out, {"changed": out != raw_text, "already_patched": False}


def refresh_reuse_remote_meta(
    meta: dict,
    *,
    kernel_path: Path,
    loader_path: Path,
    ramdisk_path: Path,
    payload_path: Path,
    cmdline: str,
    ro_sentinel_pre: str,
    ro_sentinel_post: str,
) -> dict:
    """Refresh all 4 XNUP artifact SHAs/sizes & verify payload readback for --reuse-remote-rootfs."""
    updated = copy.deepcopy(meta)
    k_sha = sha256_file(kernel_path)
    l_sha = sha256_file(loader_path)
    r_sha = sha256_file(ramdisk_path)
    p_sha = sha256_file(payload_path)
    cmd_clean = cmdline.strip()

    entries = parse_xnup(payload_path.read_bytes())
    if entries.get("kernel", (None, ""))[1] != k_sha:
        raise RuntimeError(f"Reuse XNUP kernel SHA mismatch: payload={entries.get('kernel', (None, ''))[1]} file={k_sha}")
    if entries.get("loader.efi", (None, ""))[1] != l_sha:
        raise RuntimeError(f"Reuse XNUP loader.efi SHA mismatch: payload={entries.get('loader.efi', (None, ''))[1]} file={l_sha}")
    if entries.get("ramdisk", (None, ""))[1] != r_sha:
        raise RuntimeError(f"Reuse XNUP ramdisk SHA mismatch: payload={entries.get('ramdisk', (None, ''))[1]} file={r_sha}")
    if entries.get("cmdline", (None, None, b""))[2] != cmd_clean.encode("utf-8") + b"\x00":
        raise RuntimeError("Reuse XNUP cmdline byte mismatch")

    updated["kernel_sha"] = k_sha
    updated["kernel_bytes"] = kernel_path.stat().st_size
    updated["loader_sha"] = l_sha
    updated["loader_bytes"] = loader_path.stat().st_size
    updated["ramdisk_sha"] = r_sha
    updated["ramdisk_bytes"] = ramdisk_path.stat().st_size
    updated["payload_sha"] = p_sha
    updated["payload_bytes"] = payload_path.stat().st_size
    updated["cmdline"] = cmd_clean
    updated["ro_sentinel_pre"] = ro_sentinel_pre
    updated["ro_sentinel_post"] = ro_sentinel_post
    return updated


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def parse_xnup(blob: bytes) -> dict[str, tuple[int, str, bytes]]:
    magic, size = struct.unpack_from("<II", blob, 0)
    if magic != 0x50554E58:
        raise ValueError(f"Bad XNUP magic: {magic:#x}")
    pos = 8
    entries: dict[str, tuple[int, str, bytes]] = {}
    while pos + 24 <= 8 + size:
        raw_name, esz, _ = struct.unpack_from("<16sII", blob, pos)
        name = raw_name.split(b"\x00", 1)[0].decode("latin1")
        pos += 24
        if not name:
            break
        data = blob[pos : pos + esz]
        entries[name] = (esz, hashlib.sha256(data).hexdigest().lower(), data)
        pos += (esz + 15) & ~15
    return entries


def pull_remote_file(remote_path: str, local_path: Path) -> None:
    local_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["ssh", "xiaoxin", f"wsl -d Ubuntu-24.04 -u root -- cat {remote_path}"]
    with local_path.open("wb") as fh:
        proc = subprocess.run(cmd, stdout=fh, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed pulling {remote_path}: {proc.stderr.decode('utf-8', errors='replace')}")


def stage_v6_stable_bb_override() -> str:
    """Stage immutable a4cd9a4 (v6-cam) inject_bb26 sources under /root/hakios-nx789j-sysopt/v6_bb_override."""
    import io
    import tarfile

    remote_dir = "/root/hakios-nx789j-sysopt/v6_bb_override"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in (
            "userland/inject_bb26.c",
            "userland/inject_bb26_cxx.cpp",
            "scripts/userland/mk_commcenter_bb.py",
        ):
            data = subprocess.check_output(["git", "-C", str(REPO), "show", f"a4cd9a4:{rel}"])
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(data)
            ti.mode = 0o755 if rel.endswith(".py") else 0o644
            tf.addfile(ti, io.BytesIO(data))
    subprocess.run(
        ["ssh", "xiaoxin", f"wsl -d Ubuntu-24.04 -u root -- bash -s"],
        input=f"set -euo pipefail\nrm -rf {remote_dir}\nmkdir -p {remote_dir}\n".encode("utf-8"),
        check=True,
    )
    subprocess.run(
        ["ssh", "xiaoxin", f"wsl -d Ubuntu-24.04 -u root -- tar -xzf - -C {remote_dir}"],
        input=buf.getvalue(),
        check=True,
    )
    return remote_dir


def build_remote_payload(
    epoch_val: int,
    bb_dylib_mode: str = "current",
    turnip_remote_path: str = DEFAULT_TURNIP_REMOTE_PATH,
    turnip_expected_sha: str = EXPECTED_TURNIP_GPU42_SHA,
    metal_remote_path: str = DEFAULT_METAL_REMOTE_PATH,
    metal_expected_sha: str = EXPECTED_METAL_GPU67_SHA,
    gpu_tier: str = DEFAULT_GPU_TIER,
    nfcd_bridge_remote_path: str | None = None,
    nfcd_bridge_expected_sha: str | None = None,
    audiomxd_dylib_remote_path: str | None = None,
    audiomxd_dylib_expected_sha: str | None = None,
    nativemetal_dylib_remote_path: str | None = DEFAULT_NATIVEMETAL_REMOTE_PATH,
    nativemetal_dylib_expected_sha: str | None = EXPECTED_NATIVEMETAL_A830_SHA,
    add_boot_args: list[str] | None = None,
    drop_boot_args: list[str] | None = None,
    reuse_remote_rootfs: bool = False,
    rebuild_loader: bool = False,
) -> dict:
    bb_repo_root = "$SYNC"
    if bb_dylib_mode == "v6-stable":
        bb_repo_root = stage_v6_stable_bb_override()
    turnip_expected_sha = turnip_expected_sha.lower()
    metal_expected_sha = metal_expected_sha.lower()
    nfcd_remote_str = nfcd_bridge_remote_path or ""
    nfcd_sha_str = (nfcd_bridge_expected_sha or "").lower()
    audiomxd_remote_str = audiomxd_dylib_remote_path or ""
    audiomxd_sha_str = (audiomxd_dylib_expected_sha or "").lower()
    nativemetal_remote_str = nativemetal_dylib_remote_path or ""
    nativemetal_sha_str = (nativemetal_dylib_expected_sha or "").lower()
    eff_add_boot_args, eff_drop_boot_args = resolve_effective_boot_args(
        add_boot_args,
        drop_boot_args,
        nativemetal=bool(nativemetal_remote_str),
    )
    add_args_json = json.dumps(eff_add_boot_args)
    drop_args_json = json.dumps(eff_drop_boot_args)
    retired_args_json = json.dumps(list(CMDLINE_RETIRED_DEFAULT_TOKENS))
    xpc_sink_w30_json = json.dumps(list(XPC_SINK_ALL_IMMEDIATE_SERVICES))
    xpc_sink_forbid_exact_json = json.dumps(sorted(XPC_SINK_FORBIDDEN_EXACT))
    xpc_sink_forbid_sub_json = json.dumps(list(XPC_SINK_FORBIDDEN_SUBSTRINGS))
    xpc_sink_statuskit_json = json.dumps(sorted(XPC_SINK_HELD_ONLY_ALL))

    if reuse_remote_rootfs:
        loader_rebuild_block = ""
        if rebuild_loader:
            loader_rebuild_block = r'''
SYNC="$SYSOPT/sync"
LOADER_DIR="$PACK/loader"
echo "=== [REUSE 1.5/3] Rebuilding BB UEFI loader.efi from $SYNC/loader/loader.c ==="
mkdir -p "$LOADER_DIR"
for lreq in "$SYNC/loader/loader.c" "$SYNC/loader/efi.h" "$SYNC/loader/identity.h"; do
  test -s "$lreq" || { echo "MISSING LOADER INPUT: $lreq" >&2; exit 1; }
done
LLD_BIN="$(command -v lld-link-18 || echo "$RO_BASE/clang-bin/lld-link")"
test -x "$LLD_BIN"
/usr/bin/clang-18 --target=aarch64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
  -fshort-wchar -mgeneral-regs-only -O1 -Wall -Wextra -Werror -Wno-unused-parameter \
  -DPAYLOAD_BASE=0xA8000000ULL -DPAYLOAD_MAX_SIZE=0x10000000ULL \
  -I"$SYNC/loader" -c "$SYNC/loader/loader.c" -o "$LOADER_DIR/loader-nx789j-t155v4.obj"
"$LLD_BIN" /subsystem:efi_application /entry:efi_main /nodefaultlib \
  /base:0xA1000000 /out:"$LOADER_OUT" \
  "$LOADER_DIR/loader-nx789j-t155v4.obj"
LOADER_NM="$(/usr/bin/llvm-nm-18 "$LOADER_DIR/loader-nx789j-t155v4.obj")"
for lsym in nx_bio_write_blocks nx_bio_flush_blocks nx_ufshc_write4k poweroff ufs_crc32; do
  grep -q "[[:space:]]${lsym}$" <<< "$LOADER_NM" || {
    echo "MISSING_LOADER_SYMBOL: $lsym" >&2; exit 1
  }
done
CRC_IEEE="$(/usr/bin/llvm-objdump-18 -d "$LOADER_DIR/loader-nx789j-t155v4.obj" | grep -Ec '\bcrc32[bhwx]\b' || true)"
CRC_CAST="$(/usr/bin/llvm-objdump-18 -d "$LOADER_DIR/loader-nx789j-t155v4.obj" | grep -Ec '\bcrc32c[bhwx]\b' || true)"
L_FP_CNT="$(/usr/bin/llvm-objdump-18 -d "$LOADER_DIR/loader-nx789j-t155v4.obj" | grep -Ec $'\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b' || true)"
test "$CRC_IEEE" -gt 0
test "$CRC_CAST" -eq 0
test "$L_FP_CNT" -eq 0
grep -qa "bb_efs: loader DENY\[" "$LOADER_OUT"
echo "  [LOADER] Rebuilt BB loader.efi OK ($(stat -c%s "$LOADER_OUT") B, ieee_crc32=$CRC_IEEE, crc32c=0, FP_ARITH=0, LOADER_EFS_GATE_OK)"
'''
        repack_script = rf'''#!/usr/bin/env bash
set -euo pipefail

RO_BASE="/root/hakios-nx789j"
SYSOPT="/root/hakios-nx789j-sysopt"
K_OUT="$SYSOPT/build/out/mach.development.bcm2837"
PACK="$SYSOPT/pack_t155_full"
LOADER_OUT="$PACK/loader/loader-nx789j-t155v4.efi"
RO_SENTINEL="$RO_BASE/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"

PRE_SENTINEL="$(stat -c '%Y %s' "$RO_SENTINEL")"
echo "=== [REUSE 1/3] RO Sentinel (pre): $PRE_SENTINEL ==="
{loader_rebuild_block}
for req in "$K_OUT" "$LOADER_OUT" "$PACK/root-t155-fp.apfs" "$PACK/remote_meta.json" "$RO_BASE/tmp_test/trial-154-out/cmdline.txt"; do
  test -s "$req" || {{ echo "MISSING REUSE ARTIFACT: $req" >&2; exit 1; }}
done

echo "=== [REUSE 2/3] Rebuilding cmdline + nx789j-stage2-dsu-payload.bin (reusing remote rootfs, fresh kernel/loader/ramdisk SHAs) ==="
python3 - "$RO_BASE/tmp_test/trial-154-out/cmdline.txt" "$PACK/cmdline.txt" "{epoch_val}" '{add_args_json}' '{drop_args_json}' '{retired_args_json}' <<'PYEOF'
import json, sys
from pathlib import Path

base_tokens = Path(sys.argv[1]).read_text(encoding="utf-8").strip().split()
epoch = sys.argv[3]
add_args = json.loads(sys.argv[4])
drop_args = set(json.loads(sys.argv[5]))
retired_args = set(json.loads(sys.argv[6]))
drop_prefixes = (
    "mpss_probe=", "mpss_keep=", "mpss_probe_timeout=",
    "bb_efs=", "bb=", "bb_ipa=", "bb_fake_boot=", "bb_ap_media=",
    "epoch=", "nxlog-id=", "dadawifi_aspm=",
)
drop_exact = {{"dadawifi_staps=200", "caenv=CA_DISABLE_TILE_SHADERS=1", "vm_compression_limit=262144"}} | drop_args | retired_args
tokens = [t for t in base_tokens if not t.startswith(drop_prefixes) and t not in drop_exact]
has_custom_aspm = any(t.startswith("dadawifi_aspm=") for t in add_args)
if not has_custom_aspm and "dadawifi_aspm=2" not in drop_args:
    tokens.append("dadawifi_aspm=2")
tokens.extend([
    "mpss_probe=6",
    "bb_efs=1",
    "bb=1",
    "bb_ipa=1",
    "bb_fake_boot=1",
    f"epoch={{epoch}}",
    "nxlog-id=t155fp",
])
for tok in add_args:
    if tok not in tokens:
        tokens.append(tok)
cmd = " ".join(tokens)
req_list = [
    "mpss_probe=6", "bb_efs=1", "bb=1", "bb_ipa=1", "bb_fake_boot=1",
    "nxlog-id=t155fp",
    "ufs=2", "ufs_write=1", "var_store=1", "var_fs=hfs",
    "caenv=CA_DISABLE_INLINE_SDFS=1",
]
if "caenv=CA_DISABLE_FILTER_MERGING=1" not in drop_args:
    req_list.append("caenv=CA_DISABLE_FILTER_MERGING=1")
else:
    assert "caenv=CA_DISABLE_FILTER_MERGING=1" not in tokens
for req in req_list:
    assert req in tokens, f"Missing required boot-arg: {{req}}"
for tok in add_args:
    assert tok in tokens, f"Missing added boot-arg: {{tok}}"
assert "caenv=CA_DISABLE_TILE_SHADERS=1" not in tokens
assert "mpss_probe=1" not in tokens
assert "ml_io_unmap=1" not in cmd
assert len(cmd) + {LOADER_CMDLINE_MARGIN} <= {BOOT_LINE_MAX_EFFECTIVE}, f"cmdline too long: {{len(cmd)}} + {LOADER_CMDLINE_MARGIN} > {BOOT_LINE_MAX_EFFECTIVE}"
Path(sys.argv[2]).write_text(cmd + "\n", encoding="utf-8")
print(f"  cmdline ({{len(cmd)}} B, +{LOADER_CMDLINE_MARGIN}={{len(cmd)+{LOADER_CMDLINE_MARGIN}}}/{BOOT_LINE_MAX_EFFECTIVE} B): {{cmd}}")
PYEOF

CMDLINE="$(tr -d '\r\n' < "$PACK/cmdline.txt")"
python3 "$RO_BASE/repo/base/xnuloader/mkpayload.py" \
  -o "$PACK/nx789j-stage2-dsu-payload.bin" \
  "loader.efi=$LOADER_OUT" \
  "kernel=$K_OUT" \
  "ramdisk=$PACK/root-t155-fp.apfs" \
  --cmdline "$CMDLINE"

PAYLOAD_BYTES="$(stat -c%s "$PACK/nx789j-stage2-dsu-payload.bin")"
echo "  payload bytes: $PAYLOAD_BYTES (limit 95900000)"
test "$PAYLOAD_BYTES" -le 95900000

echo "=== [REUSE 3/3] Updating remote_meta.json + RO Sentinel (post) ==="
POST_SENTINEL="$(stat -c '%Y %s' "$RO_SENTINEL")"
echo "  RO Sentinel (post): $POST_SENTINEL"
test "$PRE_SENTINEL" = "$POST_SENTINEL"

python3 - "$PACK" "$K_OUT" "$LOADER_OUT" "$PRE_SENTINEL" "$POST_SENTINEL" <<'PYREUSE'
import hashlib, json, struct, sys
from pathlib import Path

pack = Path(sys.argv[1])
k_out = Path(sys.argv[2])
loader = Path(sys.argv[3])
ramdisk = pack / "root-t155-fp.apfs"
payload = pack / "nx789j-stage2-dsu-payload.bin"

def sha(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest().lower()

def parse_xnup(blob: bytes) -> dict:
    magic, size = struct.unpack_from("<II", blob, 0)
    if magic != 0x50554E58:
        raise ValueError(f"Bad XNUP magic: {{magic:#x}}")
    pos = 8
    entries = {{}}
    while pos + 24 <= 8 + size:
        raw_name, esz, _ = struct.unpack_from("<16sII", blob, pos)
        name = raw_name.split(b"\x00", 1)[0].decode("latin1")
        pos += 24
        if not name:
            break
        data = blob[pos : pos + esz]
        entries[name] = (esz, hashlib.sha256(data).hexdigest().lower(), data)
        pos += (esz + 15) & ~15
    return entries

k_sha = sha(k_out)
l_sha = sha(loader)
r_sha = sha(ramdisk)
p_sha = sha(payload)
cmdline = (pack / "cmdline.txt").read_text(encoding="utf-8").strip()

entries = parse_xnup(payload.read_bytes())
assert entries["kernel"][1] == k_sha, f"XNUP kernel SHA mismatch: {{entries['kernel'][1]}} != {{k_sha}}"
assert entries["loader.efi"][1] == l_sha, f"XNUP loader.efi SHA mismatch: {{entries['loader.efi'][1]}} != {{l_sha}}"
assert entries["ramdisk"][1] == r_sha, f"XNUP ramdisk SHA mismatch: {{entries['ramdisk'][1]}} != {{r_sha}}"
assert entries["cmdline"][2] == cmdline.encode("utf-8") + b"\x00", "XNUP cmdline byte mismatch"

meta = json.loads((pack / "remote_meta.json").read_text(encoding="utf-8"))
meta["kernel_sha"] = k_sha
meta["kernel_bytes"] = k_out.stat().st_size
meta["loader_sha"] = l_sha
meta["loader_bytes"] = loader.stat().st_size
meta["ramdisk_sha"] = r_sha
meta["ramdisk_bytes"] = ramdisk.stat().st_size
meta["payload_sha"] = p_sha
meta["payload_bytes"] = payload.stat().st_size
meta["cmdline"] = cmdline
meta["ro_sentinel_pre"] = sys.argv[4]
meta["ro_sentinel_post"] = sys.argv[5]
(pack / "remote_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
print(f"REMOTE_T155_REUSE_PACK_OK kernel_sha={{k_sha}} loader_sha={{l_sha}} ramdisk_sha={{r_sha}} payload_sha={{p_sha}}")
PYREUSE
'''
        res = subprocess.run(
            ["ssh", "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- bash -s"],
            input=repack_script.replace("\r\n", "\n").encode("utf-8"),
        )
        if res.returncode != 0:
            raise RuntimeError(f"Remote reuse repack failed with exit {res.returncode}")
        meta_res = subprocess.run(
            ["ssh", "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- cat /root/hakios-nx789j-sysopt/pack_t155_full/remote_meta.json"],
            check=True, capture_output=True, text=True,
        )
        return json.loads(meta_res.stdout)
    remote_script = rf'''#!/usr/bin/env bash
set -euo pipefail

RO_BASE="/root/hakios-nx789j"
RO_GPU_OUT="/root/hakios-nx789j-gpu/out"
RO_BB_RE="/root/hakios-nx789j-bb/re"
SYSOPT="/root/hakios-nx789j-sysopt"
SYNC="$SYSOPT/sync"
K_OUT="$SYSOPT/build/out/mach.development.bcm2837"
PACK="$SYSOPT/pack_t155_full"
BIN_OUT="$PACK/userland_out"
BB_OUT="$PACK/bb_userland_out"
LOADER_DIR="$PACK/loader"
LOADER_OUT="$LOADER_DIR/loader-nx789j-t155v4.efi"
STAGE="$PACK/stage_root"
TOOLS="$PACK/tools"
IOS_SDK="$RO_BASE/sdk/iPhoneOS.sdk"
RO_SENTINEL="$RO_BASE/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"

PRE_SENTINEL="$(stat -c '%Y %s' "$RO_SENTINEL")"
echo "=== [1/7] RO Sentinel (pre): $PRE_SENTINEL ==="

for req in \
  "$K_OUT" \
  "$IOS_SDK" \
  "$RO_BASE/tmp_test/stage2_trial154_root" \
  "$RO_BASE/tmp_test/stage2_trial71_root/LaunchDaemons/com.apple.abm-helper.plist" \
  "$RO_BASE/tmp_test/trial-154-out/cmdline.txt" \
  "{turnip_remote_path}" \
  "{metal_remote_path}" \
  "$RO_BB_RE/extracted/CommCenter" \
  "$RO_BB_RE/extracted/com.apple.CommCenter.plist" \
  "$SYNC/loader/loader.c" \
  "$SYNC/loader/efi.h" \
  "$SYNC/loader/identity.h" \
  "$SYNC/userland/init.c" \
  "$SYNC/userland/hotd.c" \
  "$SYNC/userland/com.redwood.cam3ad.plist" \
  "$SYNC/patches/xnu-12377/added/bsd/sys/nx789j_thp.h" \
  "$SYNC/userland/com.redwood.thpd.plist" \
  "$SYNC/userland/redwood_thpd/redwood_thpd.c" \
  "$SYNC/userland/redwood_thpd/thp_bionic_shims.c" \
  "$SYNC/userland/redwood_thpd/thp_bionic_shims.h" \
  "$SYNC/userland/redwood_thpd/redwood_thpd.entitlements" \
  "$SYNC/userland/cam3ad/cam3ad_main.c" \
  "$SYNC/userland/cam3ad/cam3ad_m2_cdm.c" \
  "$SYNC/userland/cam3ad/cam3ad_udc_dehaze.c" \
  "$SYNC/userland/cam3ad/cam3ad_stock_opencl_shim.c" \
  "$SYNC/userland/cam3ad/cam3ad_mfnr_network.c" \
  "$SYNC/userland/cam3ad/cam3ad_m3_m4_fusion.c" \
  "$SYNC/userland/cam3ad/cam3ad.entitlements" \
  "$SYNC/scripts/userland/gen_nx789j_isp_tuning.py" \
  "$SYNC/userland/camera_device.c" \
  "$SYNC/userland/camera_m3.c" \
  "$SYNC/userland/camera_m3.h" \
  "$SYNC/userland/camera_portrait.c" \
  "$SYNC/userland/camera_portrait.h" \
  "$SYNC/userland/iris_vt_encoder.c" \
  "$SYNC/userland/iris_vt_decoder.c" \
  "$SYNC/userland/iris_vt_plugin.c" \
  "$SYNC/userland/iris_dec_test.c" \
  "$SYNC/userland/audio_plugin.c" \
  "$SYNC/userland/bluetool_nx789j.c" \
  "$SYNC/userland/redwood_gnssd.c" \
  "$SYNC/userland/redwood_gnss_ekf.h" \
  "$SYNC/userland/inject_location26.c" \
  "$SYNC/userland/inject_fp26.c" \
  "$SYNC/userland/inject_chrono26.c" \
  "$SYNC/userland/inject_poster26.c" \
  "$SYNC/userland/inject_ne26.c" \
  "$SYNC/userland/inject_avc26.c" \
  "$SYNC/userland/inject_bb26.c" \
  "$SYNC/userland/inject_bb26_cxx.cpp" \
  "$SYNC/userland/redwood_nfcd_bridge.c" \
  "$SYNC/userland/redwood_mtpd.c" \
  "$SYNC/userland/com.redwood.mtpd.plist" \
  "$SYNC/patches/xnu-12377/added/bsd/dev/redwood_fb.h" \
  "$SYNC/userland/redwood_fbcap.c" \
  "$SYNC/userland/redwood_metal_primer.mm" \
  "$SYNC/userland/com.redwood.metal-primer.plist" \
  "$SYNC/userland/redwood_fp_f2.c" \
  "$SYNC/userland/redwood_fp_f2.h" \
  "$SYNC/userland/redwood_fp_enroll.h" \
  "$SYNC/userland/redwood_fp_enroll.cpp" \
  "$SYNC/userland/redwood_fp_enroll_assets.h" \
  "$SYNC/userland/redwood_nacd.mm" \
  "$SYNC/userland/rw_apns_crypto.h" \
  "$SYNC/userland/com.redwood.nacd.plist" \
  "$SYNC/userland/store_switch/rw_store_switch_logic.h" \
  "$SYNC/userland/store_switch/rw_store_switch_engine.h" \
  "$SYNC/userland/store_switch/rw_store_switch_engine.m" \
  "$SYNC/userland/store_switch/redwood_store_switch_cli.m" \
  "$SYNC/userland/store_switch/redwood_store_switch_app.m" \
  "$SYNC/userland/store_switch/entitlements_cli.plist" \
  "$SYNC/userland/store_switch/entitlements_app.plist" \
  "$SYNC/userland/store_switch/Info.plist" \
  "$SYNC/userland/store_switch/gen_store_switch_icons.py" \
  "$SYNC/scripts/userland/mk_commcenter_bb.py" \
  "$SYNC/scripts/userland/gen_vision_mrc_model.py" \
  "$SYNC/scripts/userland/build_inject26_t112.py" \
  "$SYNC/scripts/userland/build_sensors_bridge_t114.py" \
  "$SYNC/scripts/userland/build_settings_fix_t113.py" \
  "$SYNC/scripts/pack/sysopt_rootfs_patch.py"; do
  test -e "$req" || {{ echo "MISSING: $req" >&2; exit 1; }}
done

rm -rf "$PACK"
mkdir -p "$PACK" "$BIN_OUT" "$BB_OUT" "$LOADER_DIR" "$TOOLS"

export PATH="$RO_BASE/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:$PATH"
CODESIGN="$RO_BASE/host-bin/codesign"
NM_BIN="/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
OTOOL_BIN="/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
SYS_INC="$SYNC/patches/xnu-12377/added/bsd/sys"
DEV_INC="$SYNC/patches/xnu-12377/added/bsd/dev"
VK_INC="$RO_BASE/mesa-t135/include"
USR="$SYNC/userland"

echo "=== [2/7] Cross-compiling & ad-hoc signing ALL 10 full-platform userland binaries (-Wall -Wextra -Werror) ==="

# 2.1 Wave-1 arm64e static freestanding init (incl. ensure_persona_dirs)
LIBMINI="$RO_BASE/repo/userland/userland/libmini"
INIT_CC="xnu-clang -arch arm64e -Os -static -nostdlib -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra"
INIT_LD="-Wl,-e,_start -Wl,-pagezero_size,0x100000000"
$INIT_CC -I"$LIBMINI" -c "$LIBMINI/mini.c" -o "$PACK/mini.o"
$INIT_CC -c "$LIBMINI/start.S" -o "$PACK/start.o"
$INIT_CC -I"$LIBMINI" -Werror -Wno-unused-function -Wno-unused-parameter $INIT_LD \
  -o "$BIN_OUT/init_perf1" "$USR/init.c" "$PACK/mini.o" "$PACK/start.o"
"$CODESIGN" -f -s - -i init_perf1 "$BIN_OUT/init_perf1"
"$CODESIGN" -v "$BIN_OUT/init_perf1"
file "$BIN_OUT/init_perf1" | grep -q "arm64e (caps: PAC00)"
echo "  [1/9] init_perf1 OK ($(stat -c%s "$BIN_OUT/init_perf1") B)"

# 2.1b arm64e hotd (24->19.2 MHz DSC clock patcher incl. 4 v22 VoLTE/VPIO libs + USB-C hot-overlay daemon)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -O2 -Wall -Wextra -Werror \
  "$USR/hotd.c" -o "$BIN_OUT/hotd"
"$CODESIGN" -f -s - "$BIN_OUT/hotd"
"$CODESIGN" -v "$BIN_OUT/hotd"
file "$BIN_OUT/hotd" | grep -q "arm64e (caps: PAC00)"
for libname in \
  "libEmbeddedSystemAUs.dylib" \
  "libAudioDSP.dylib" \
  "VoiceProcessor.framework/VoiceProcessor" \
  "libAudioDSPCore.dylib"; do
  grep -qaF "$libname" "$BIN_OUT/hotd" || {{ echo "MISSING VPIO LIB in hotd: $libname" >&2; exit 1; }}
done
echo "  [1b/13] hotd (arm64e PAC00 + 4 v22 VoLTE/VPIO 19.2MHz libs) OK ($(stat -c%s "$BIN_OUT/hotd") B)"

# 2.2 15-TU arm64 cam3ad (t155 N3b ltm_v=1 + multi-cam Chromatix + M4 Dynamic OFE+IPE680 + Step1 UDC Dehaze + Step2 M3/M4 MFNR/DeghostHDR)
xnu-clang -arch arm64 -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 \
  -std=c11 -O2 -Wall -Wextra -Werror \
  -I"$SYS_INC" -I"$USR/cam3ad" -I"$USR" \
  "$USR/cam3ad/cam3ad_main.c" \
  "$USR/cam3ad/cam3ad_ccm.c" \
  "$USR/cam3ad/cam3ad_hwliq.c" \
  "$USR/cam3ad/cam3ad_ofehwl.c" \
  "$USR/cam3ad/cam3ad_ipehwl.c" \
  "$USR/cam3ad/cam3ad_m2_cdm.c" \
  "$USR/cam3ad/cam3ad_csl_shim.c" \
  "$USR/cam3ad/cam3ad_spectra_exec.c" \
  "$USR/cam3ad/cam3ad_swreg.c" \
  "$USR/cam3ad/cam3ad_udc_dehaze.c" \
  "$USR/cam3ad/cam3ad_stock_opencl_shim.c" \
  "$USR/cam3ad/cam3ad_mfnr_network.c" \
  "$USR/cam3ad/cam3ad_m3_m4_fusion.c" \
  "$USR/cam3ad/bionic_elf.c" \
  "$USR/cam3ad/bionic_shims.c" \
  -lm -lz -lpthread -o "$BIN_OUT/cam3ad"
"$CODESIGN" -f -s - --entitlements "$USR/cam3ad/cam3ad.entitlements" "$BIN_OUT/cam3ad"
"$CODESIGN" -v "$BIN_OUT/cam3ad"
file "$BIN_OUT/cam3ad" | grep -q "64-bit arm64 executable"
! grep -qia "annibale" "$BIN_OUT/cam3ad"
grep -qa "ltm203_ofe_v2" "$BIN_OUT/cam3ad"
grep -qa "m0-closure-selftest" "$BIN_OUT/cam3ad"
grep -qa "m2-cdm-selftest" "$BIN_OUT/cam3ad"
grep -qa "m4-hw-exec" "$BIN_OUT/cam3ad"
grep -qa "libdehaze_nvx.so" "$BIN_OUT/cam3ad"
grep -qa "libmfnr_network.so" "$BIN_OUT/cam3ad"
grep -qa "custom-x18-abi" "$BIN_OUT/cam3ad"
test "$(grep -ca "ltm203_ipe_v2" "$BIN_OUT/cam3ad" || true)" -eq 0
echo "  [2/9] cam3ad (15-TU arm64 M0+M3+M4+UDC+x18-abi ltm203_ofe_v2=OK ltm203_ipe_v2=0) OK ($(stat -c%s "$BIN_OUT/cam3ad") B)"

# 2.2c 4-TU arm64 redwood_thpd (stock Goodix GT9916 THP daemon over 20 MHz SE4 GSI /dev/nx789j-thp)
xnu-clang -arch arm64 -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 \
  -std=c11 -O2 -Wall -Wextra -Werror \
  -I"$SYS_INC" -I"$USR/cam3ad" -I"$USR/redwood_thpd" \
  "$USR/redwood_thpd/redwood_thpd.c" \
  "$USR/redwood_thpd/thp_bionic_shims.c" \
  "$USR/cam3ad/bionic_elf.c" \
  "$USR/cam3ad/bionic_shims.c" \
  -lm -lz -lpthread -o "$BIN_OUT/redwood_thpd"
"$CODESIGN" -f -s - --entitlements "$USR/redwood_thpd/redwood_thpd.entitlements" "$BIN_OUT/redwood_thpd"
"$CODESIGN" -v "$BIN_OUT/redwood_thpd"
file "$BIN_OUT/redwood_thpd" | grep -q "64-bit arm64 executable"
grep -qa "custom-x18-abi" "$BIN_OUT/redwood_thpd"
echo "  [2c/9] redwood_thpd (4-TU arm64 stock Goodix THP + x18-abi) OK ($(stat -c%s "$BIN_OUT/redwood_thpd") B)"

# 2.3 10-TU arm64e libredwood-torch26.dylib (N4+V3+M3+#352+#358+#372+#374+#803 Iris VDEC)
printf 'int FigCapturePreloadShaders(void) {{ return 0; }}\n' > "$PACK/cmcapture_stub.c"
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 -dynamiclib \
  -install_name /System/Library/PrivateFrameworks/CMCapture.framework/CMCapture \
  -o "$PACK/CMCapture.dylib" "$PACK/cmcapture_stub.c"

# 2.2b 3-TU arm64e libredwood-vt.dylib (system-wide native VideoToolbox H8.videodecoder + HEVCH9.videoencoder plugin)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 \
  -Os -fblocks -dynamiclib -Wall -Wextra -Werror \
  -DIRIS_VT_PLUGIN_BUILD \
  -install_name /redwood/lib/libredwood-vt.dylib \
  -I"$SYS_INC" -I"$USR" \
  -framework CoreFoundation -framework CoreMedia -framework CoreVideo -framework VideoToolbox \
  -lm \
  "$USR/iris_vt_plugin.c" \
  "$USR/iris_vt_decoder.c" \
  "$USR/iris_vt_encoder.c" \
  -o "$BIN_OUT/libredwood-vt.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood-vt.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood-vt.dylib"
file "$BIN_OUT/libredwood-vt.dylib" | grep -q "arm64e (caps: PAC00)"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood-vt.dylib" | grep -q "/redwood/lib/libredwood-vt.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood-vt.dylib" | grep -q "PrivateFrameworks"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood-vt.dylib" | grep -q "Metal"
! grep -qia "annibale" "$BIN_OUT/libredwood-vt.dylib"
VT_SYMS="$("$NM_BIN" -gU "$BIN_OUT/libredwood-vt.dylib")"
for vsym in _H8Register _HEVCH9EncoderRegister _nx789j_vt_register_decoders _nx789j_vt_register_encoders; do
  grep -q -- "$vsym" <<< "$VT_SYMS" || {{ echo "MISSING SYM in libredwood-vt: $vsym" >&2; exit 1; }}
done
echo "  [2b/12] libredwood-vt.dylib (3-TU arm64e PAC00 native VT plugin, 0 PrivateFrameworks/Metal) OK ($(stat -c%s "$BIN_OUT/libredwood-vt.dylib") B)"

# Wave 37 thermal fix: compile hot-loop 30fps preview ISP (camera_isp.c) at -O3 instead of -Os
# to unleash full ARM64 NEON vectorization & inlining (slashing cameracaptured 324% CPU / 75C heat).
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 \
  -O3 -fPIC -Wall -Wextra -Werror \
  -I"$SYS_INC" -I"$DEV_INC" -I"$USR" -I"$VK_INC" \
  -c "$USR/camera_isp.c" -o "$BIN_OUT/camera_isp.o"

xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 \
  -Os -fblocks -dynamiclib -Wall -Wextra -Werror \
  -install_name /redwood/lib/libredwood-torch26.dylib \
  -I"$SYS_INC" -I"$DEV_INC" -I"$USR" -I"$VK_INC" \
  -framework CoreFoundation -framework CoreMedia -framework CoreVideo \
  -framework IOSurface -framework Metal -framework VideoToolbox \
  -lobjc -lz -lm -lMobileGestalt \
  "$USR/inject_torch26.c" \
  "$USR/camera_device.c" \
  "$USR/camera_m3.c" \
  "$BIN_OUT/camera_isp.o" \
  "$USR/camera_portrait.c" \
  "$USR/camera_isp_gpu.c" \
  "$USR/camera_isp_spectra.c" \
  "$USR/camera_pdaf.c" \
  "$USR/cam3ad_client.c" \
  "$BIN_OUT/libredwood-vt.dylib" \
  "$PACK/CMCapture.dylib" \
  -o "$BIN_OUT/libredwood-torch26.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood-torch26.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood-torch26.dylib"
file "$BIN_OUT/libredwood-torch26.dylib" | grep -q "arm64e (caps: PAC00)"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood-torch26.dylib" | grep -q "/redwood/lib/libredwood-torch26.dylib"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood-torch26.dylib" | grep -q "/redwood/lib/libredwood-vt.dylib"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood-torch26.dylib" | grep -q "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture"
TORCH_SYMS="$("$NM_BIN" -gU "$BIN_OUT/libredwood-torch26.dylib")"
for sym in \
  _redwood_camera_device_create \
  _nx789j_register_iris_video_encoders \
  _nx789j_register_iris_video_decoders \
  _isp_eis_update \
  _isp_downscale_nv12_slice \
  _isp_apply_udc_dehaze_nv12 \
  _isp_apply_night_enhance_nv12 \
  _isp_apply_portrait_bokeh_nv12 \
  _camera_portrait_apply_nv12 \
  _spg4_effective_noise_iso \
  _spg4_mfnr_noise_iso \
  _spg4_verify_ds4_warp_residual \
  _cam3ad_client_step_3a_full \
  _cam3ad_client_udc_dehaze_nv12 \
  _isp_eis_policy_for_sensor \
  _cam3ad_lsc_init_ov50e40_ofe_hw \
  _cam_dng_validate_buffer \
  _cam_flash_solve_main_exposure \
  _cam_flash_blend_wb \
  _isp_render_p010 \
  _isp_downscale_p010_slice \
  _isp_timelapse_init \
  _isp_timelapse_step \
  _isp_action_eis_update \
  _isp_av_sync_step \
  _isp_spectra_render_still_hdr_nv12 \
  _isp_spectra_m4_enabled \
  _pdaf_compute_step_dac \
  _pdaf_needs_glitch_confirm; do
  grep -q -- "$sym" <<< "$TORCH_SYMS" || {{ echo "MISSING SYM in torch26: $sym" >&2; exit 1; }}
done
grep -qa "v58-w10-arkit-overcost-v1" "$BIN_OUT/libredwood-torch26.dylib"
grep -qa "kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix" "$BIN_OUT/libredwood-torch26.dylib"
grep -qa "pend=%u" "$BIN_OUT/libredwood-torch26.dylib"
grep -qa "ofe_hw" "$BIN_OUT/libredwood-torch26.dylib"
grep -qa "warm-start" "$BIN_OUT/libredwood-torch26.dylib"
! grep -qia "annibale" "$BIN_OUT/libredwood-torch26.dylib"
echo "  [3/12] libredwood-torch26.dylib (10-TU arm64e M3+V3+N4+v12+IrisVDEC 25/25 syms) OK ($(stat -c%s "$BIN_OUT/libredwood-torch26.dylib") B)"

# 2.4 3-TU arm64e iris_enc_test (pure VT client: verifies native HEVCH9.videoencoder auto-load + 4K/P010/Main10)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 \
  -Os -fblocks -Wall -Wextra -Werror \
  -I"$SYS_INC" -I"$USR" -I"$VK_INC" \
  -framework CoreFoundation -framework CoreMedia -framework CoreVideo -framework VideoToolbox \
  -lm \
  "$USR/iris_enc_test.c" \
  "$USR/camera_isp.c" \
  "$USR/camera_isp_gpu.c" \
  -o "$BIN_OUT/iris_enc_test"
"$CODESIGN" -f -s - "$BIN_OUT/iris_enc_test"
"$CODESIGN" -v "$BIN_OUT/iris_enc_test"
file "$BIN_OUT/iris_enc_test" | grep -q "arm64e (caps: PAC00)"
! grep -qia "annibale" "$BIN_OUT/iris_enc_test"
echo "  [4/9] iris_enc_test (3-TU arm64e native VT auto-load + 4K/P010/Main10) OK ($(stat -c%s "$BIN_OUT/iris_enc_test") B)"

# 2.4b 1-TU arm64e iris_dec_test (pure system-framework client: verifies native VT auto-load + 720p/1080p-P010/4K decode)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 \
  -Os -fblocks -Wall -Wextra -Werror \
  -I"$SYS_INC" -I"$USR" \
  -framework CoreFoundation -framework CoreMedia -framework CoreVideo -framework VideoToolbox \
  -lm \
  "$USR/iris_dec_test.c" \
  -o "$BIN_OUT/iris_dec_test"
"$CODESIGN" -f -s - "$BIN_OUT/iris_dec_test"
"$CODESIGN" -v "$BIN_OUT/iris_dec_test"
file "$BIN_OUT/iris_dec_test" | grep -q "arm64e (caps: PAC00)"
! grep -qia "annibale" "$BIN_OUT/iris_dec_test"
echo "  [4b/9] iris_dec_test (1-TU arm64e native VT auto-load + P010/4K) OK ($(stat -c%s "$BIN_OUT/iris_dec_test") B)"

# 2.5 arm64e RedwoodAudio bundle (stereo/AEC/5-way route/M7 earpiece + v22 40ms voice prefill & 10Hz USB-C poll)
grep -qE '#define[[:space:]]+LATENCY_MIC_STR_NORMAL[[:space:]]+480u' "$USR/audio_plugin.c"
grep -qE '#define[[:space:]]+LATENCY_SPK_STR_VOICE[[:space:]]+1920u' "$USR/audio_plugin.c"
grep -q "usbc_audio_present_cached" "$USR/audio_plugin.c"
grep -q "RECEIVER_VOLUME_ELEMENT" "$USR/audio_plugin.c"
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -O1 -bundle -Wall -Wextra -Werror -Wno-four-char-constants \
  -I"$SYS_INC" -framework CoreFoundation \
  "$USR/audio_plugin.c" -o "$BIN_OUT/RedwoodAudio"
"$CODESIGN" -f -s - "$BIN_OUT/RedwoodAudio"
"$CODESIGN" -v "$BIN_OUT/RedwoodAudio"
file "$BIN_OUT/RedwoodAudio" | grep -q "arm64e (caps: PAC00)"
"$NM_BIN" -gU "$BIN_OUT/RedwoodAudio" | grep -q "_RedwoodAudio_Create"
strings "$BIN_OUT/RedwoodAudio" | grep -q "Receiver"
echo "  [5/9] RedwoodAudio bundle (arm64e + Receiver Plan B + Plan C) OK ($(stat -c%s "$BIN_OUT/RedwoodAudio") B)"

# 2.6 arm64e bluetool (BT Phase B1+B2)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -fblocks -Wall -Wextra -Werror \
  "$USR/bluetool_nx789j.c" -o "$BIN_OUT/bluetool"
"$CODESIGN" -f -s - "$BIN_OUT/bluetool"
"$CODESIGN" -v "$BIN_OUT/bluetool"
file "$BIN_OUT/bluetool" | grep -q "arm64e (caps: PAC00)"
echo "  [6/9] bluetool (arm64e) OK ($(stat -c%s "$BIN_OUT/bluetool") B)"

# 2.7 arm64e redwood_gnssd (L1+L5 GNSS + 6D ENU IMU/Baro EKF + XTRA + CLSimulationManager bridge)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -Wall -Wextra -Werror \
  -I"$DEV_INC" -I"$USR" -framework CoreFoundation -framework Foundation -lobjc -lm \
  "$USR/redwood_gnssd.c" -o "$BIN_OUT/redwood_gnssd"
"$CODESIGN" -f -s - "$BIN_OUT/redwood_gnssd"
"$CODESIGN" -v "$BIN_OUT/redwood_gnssd"
file "$BIN_OUT/redwood_gnssd" | grep -q "arm64e (caps: PAC00)"
echo "  [7/12] redwood_gnssd (arm64e Wave-2 EKF) OK ($(stat -c%s "$BIN_OUT/redwood_gnssd") B)"

# 2.8 arm64e libredwood26_location.dylib (GNSS + compass bridge, zlib <= 12288 B guard)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -fno-math-errno -fvisibility=hidden -fmerge-all-constants \
  -fno-unwind-tables -fno-asynchronous-unwind-tables \
  -dynamiclib -Wl,-dead_strip -Wall -Wextra -Wformat=2 -Wno-format-nonliteral -Werror \
  -install_name /redwood/lib/libredwood26_location.dylib \
  -I"$USR" -framework CoreFoundation -framework Foundation -lobjc -lm \
  "$USR/inject_location26.c" -o "$BIN_OUT/libredwood26_location.dylib"
strip -x "$BIN_OUT/libredwood26_location.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood26_location.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood26_location.dylib"
file "$BIN_OUT/libredwood26_location.dylib" | grep -q "arm64e (caps: PAC00)"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_location.dylib" | grep -q "PrivateFrameworks"
LOC_ZLIB="$(python3 -c 'import sys, zlib; data = open(sys.argv[1], "rb").read(); z = len(zlib.compress(data, 9)); assert z <= 12288, f"location dylib zlib {{z}} > 12288"; print(z)' "$BIN_OUT/libredwood26_location.dylib")"
echo "  [8/12] libredwood26_location.dylib (arm64e) OK ($(stat -c%s "$BIN_OUT/libredwood26_location.dylib") B, zlib=${{LOC_ZLIB}} B <= 12288 B)"

# 2.9 arm64e redwood_nfcd_bridge (NCI 2.0 / CoreNFC Tag Reader bridge)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -Wall -Wextra -Werror \
  -I"$DEV_INC" \
  "$USR/redwood_nfcd_bridge.c" -o "$BIN_OUT/redwood_nfcd_bridge"
"$CODESIGN" -f -s - "$BIN_OUT/redwood_nfcd_bridge"
"$CODESIGN" -v "$BIN_OUT/redwood_nfcd_bridge"
file "$BIN_OUT/redwood_nfcd_bridge" | grep -q "arm64e (caps: PAC00)"
if [ -n "{nfcd_remote_str}" ]; then
  test -s "{nfcd_remote_str}"
  if [ -n "{nfcd_sha_str}" ]; then
    test "$(sha256sum "{nfcd_remote_str}" | awk '{{print $1}}')" = "{nfcd_sha_str}"
  fi
  file "{nfcd_remote_str}" | grep -q "arm64e (caps: PAC00)"
  "$CODESIGN" -v "{nfcd_remote_str}"
  install -m 0755 "{nfcd_remote_str}" "$BIN_OUT/redwood_nfcd_bridge"
  echo "  [9/10] redwood_nfcd_bridge (source -Werror OK + staged verified prebuilt {nfcd_sha_str[:16]}...) OK ($(stat -c%s "$BIN_OUT/redwood_nfcd_bridge") B)"
else
  echo "  [9/10] redwood_nfcd_bridge (arm64e) OK ($(stat -c%s "$BIN_OUT/redwood_nfcd_bridge") B)"
fi

# 2.10 arm64e libredwood26_fp.dylib (FileProvider/LocalStorage HFSX + RunningBoard persona + ShareSheet/QuickLook/Preview UI caenv/24M stack)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -dynamiclib -Wall -Wextra -Werror \
  -install_name /redwood/lib/libredwood26_fp.dylib \
  -lobjc \
  "$USR/inject_fp26.c" -o "$BIN_OUT/libredwood26_fp.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood26_fp.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood26_fp.dylib"
file "$BIN_OUT/libredwood26_fp.dylib" | grep -q "arm64e (caps: PAC00)"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood26_fp.dylib" | grep -q "/redwood/lib/libredwood26_fp.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_fp.dylib" | grep -q "PrivateFrameworks"
strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "LocalStorageFileProvider"
strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "SharingUIService"
strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "QuickLookUIExtension"
strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "com.apple.DocumentManager.Service"
strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "_userPreferenceIsSpatialCapture"
strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "rc_channelConfiguration"
strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "com.apple.MobileInstallationHelperService"
strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "copyVolumeInfo:forURL:error:"
strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "_copyItemAtURL:toURL:failIfSrcMissing:alwaysClone:ignoreErrors:error:"
strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "_stageURLByCopying:toItemName:inStagingDir:stagingMode:settingUID:gid:dataProtectionClass:hasSymlink:error:"
strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "performAPFSClone"
! strings "$BIN_OUT/libredwood26_fp.dylib" | grep -q "UMUserPersonaAttributes"
! strings "$BIN_OUT/libredwood26_fp.dylib" | grep -qi "annibale"
echo "  [10/13] libredwood26_fp.dylib (arm64e FP+RB+ShareSheet/QuickLook UI guard) OK ($(stat -c%s "$BIN_OUT/libredwood26_fp.dylib") B)"

# 2.10b arm64e libredwood26_chrono.dylib (chronod HEIC->PNG + v20 HomeWidgetLockScreen watchdog guard)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -fblocks -dynamiclib -Wall -Wextra -Werror \
  -install_name /redwood/lib/libredwood26_chrono.dylib \
  -framework CoreFoundation -framework ImageIO -framework VideoToolbox -lobjc \
  "$USR/inject_chrono26.c" -o "$BIN_OUT/libredwood26_chrono.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood26_chrono.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood26_chrono.dylib"
file "$BIN_OUT/libredwood26_chrono.dylib" | grep -q "arm64e (caps: PAC00)"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood26_chrono.dylib" | grep -q "/redwood/lib/libredwood26_chrono.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_chrono.dylib" | grep -q "PrivateFrameworks"
strings "$BIN_OUT/libredwood26_chrono.dylib" | grep -q "com.apple.Home.HomeWidget"
! strings "$BIN_OUT/libredwood26_chrono.dylib" | grep -qi "annibale"
echo "  [10b/13] libredwood26_chrono.dylib (arm64e PAC00 + HomeWidgetLockScreen guard) OK ($(stat -c%s "$BIN_OUT/libredwood26_chrono.dylib") B)"

# 2.10c arm64e libredwood26_t112.dylib (SpringBoard slider dark_poll=400ms + fast shutdown + B1-v2 6pt corners + v27 HearingMode guard)
PYTHONDONTWRITEBYTECODE=1 python3 "$SYNC/scripts/userland/build_inject26_t112.py" \
  --out-dylib "$BIN_OUT/libredwood26_t112.dylib"
file "$BIN_OUT/libredwood26_t112.dylib" | grep -q "arm64e (caps: PAC00)"
"$CODESIGN" -v "$BIN_OUT/libredwood26_t112.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_t112.dylib" | grep -q "PrivateFrameworks"
strings "$BIN_OUT/libredwood26_t112.dylib" | grep -q "dark_poll=400ms"
strings "$BIN_OUT/libredwood26_t112.dylib" | grep -q "PAHMSManager"
strings "$BIN_OUT/libredwood26_t112.dylib" | grep -q "setupHearingModeService"
strings "$BIN_OUT/libredwood26_t112.dylib" | grep -q "_ensureXPCStarted"
strings "$BIN_OUT/libredwood26_t112.dylib" | grep -q "com.apple.HearingModeService"
strings "$BIN_OUT/libredwood26_t112.dylib" | grep -q "SBIconImageView"
strings "$BIN_OUT/libredwood26_t112.dylib" | grep -q "RW_SPOTLIGHT_ICON_FIX"
! strings "$BIN_OUT/libredwood26_t112.dylib" | grep -qi "annibale"
echo "  [10c/14] libredwood26_t112.dylib (arm64e PAC00 + dark_poll=400ms + v27 HearingMode guard) OK ($(stat -c%s "$BIN_OUT/libredwood26_t112.dylib") B)"

# 2.10c2 arm64e libredwood26_sensors.dylib (backboardd 3-service Accel/Gyro/Compass HID + SpringBoard orientation + EDR 1.0x clamp)
PYTHONDONTWRITEBYTECODE=1 python3 "$SYNC/scripts/userland/build_sensors_bridge_t114.py" \
  --out-dylib "$BIN_OUT/libredwood26_sensors.dylib"
file "$BIN_OUT/libredwood26_sensors.dylib" | grep -q "arm64e (caps: PAC00)"
"$CODESIGN" -v "$BIN_OUT/libredwood26_sensors.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_sensors.dylib" | grep -q "PrivateFrameworks"
strings "$BIN_OUT/libredwood26_sensors.dylib" | grep -q "Redwood gyro"
strings "$BIN_OUT/libredwood26_sensors.dylib" | grep -q "Redwood compass"
! strings "$BIN_OUT/libredwood26_sensors.dylib" | grep -qi "annibale"
echo "  [10c2/15] libredwood26_sensors.dylib (arm64e PAC00 3-service Accel/Gyro/Compass HID) OK ($(stat -c%s "$BIN_OUT/libredwood26_sensors.dylib") B)"

# 2.10d arm64e libredwood26_settings.dylib (Preferences companion + v27 HearingMode guard + v28 Wi-Fi Edit/Details fixes)
PYTHONDONTWRITEBYTECODE=1 python3 "$SYNC/scripts/userland/build_settings_fix_t113.py" \
  --out-dylib "$BIN_OUT/libredwood26_settings.dylib"
file "$BIN_OUT/libredwood26_settings.dylib" | grep -q "arm64e (caps: PAC00)"
"$CODESIGN" -v "$BIN_OUT/libredwood26_settings.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_settings.dylib" | grep -q "PrivateFrameworks"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "PAHMSManager"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "setupHearingModeService"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "_ensureXPCStarted"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "com.apple.HearingModeService"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "OTClique"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "fetchUserControllableViewsSyncingEnabled:"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "com.apple.cloudd"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "com.apple.cloudasset.cloudd"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "LAContext"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "MKBGetDeviceLockState"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "Passwords"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "BatteryUsageQueryModule"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "PLBatteryUIBackendModel"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "SpotlightSettingsController"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "CSSearchQueryContext"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "CSUserQuery"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "CSSearchableItem"
strings "$BIN_OUT/libredwood26_settings.dylib" | grep -q "settings-navigation://com.apple.Settings."
! strings "$BIN_OUT/libredwood26_settings.dylib" | grep -qi "annibale"
echo "  [10d/15] libredwood26_settings.dylib (arm64e PAC00 + v27 HM + v28 WiFi + v29/v30 Battery/LocalSearch/Passwords) OK ($(stat -c%s "$BIN_OUT/libredwood26_settings.dylib") B)"

# 2.10e arm64e libredwood26_poster.dylib (ATX->PNG + v30 Track 3A-1 safe gallery whitelist + 3A-2 procedural default LockScreen)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=17.0 \
  -Os -fblocks -dynamiclib -Wall -Wextra -Wformat=2 -Werror \
  -install_name /redwood/lib/libredwood26_poster.dylib \
  -framework CoreFoundation -lobjc \
  "$USR/inject_poster26.c" -o "$BIN_OUT/libredwood26_poster.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood26_poster.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood26_poster.dylib"
file "$BIN_OUT/libredwood26_poster.dylib" | grep -q "arm64e (caps: PAC00)"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood26_poster.dylib" | grep -q "/redwood/lib/libredwood26_poster.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_poster.dylib" | grep -q "PrivateFrameworks"
! "$NM_BIN" -u "$BIN_OUT/libredwood26_poster.dylib" | grep -q "_bootstrap_look_up"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "PUIImageOnDiskFormat"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "PBFGalleryController"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "PBFBasicPosterGalleryLayoutProvider"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "handlePosterDescriptorsDidChange:withCompletion:"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "PhotosPosterProvider"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "EmojiPosterExtension"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "KaleidoscopePoster"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "PridePosterExtension"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "PBFInitialPosterHelper"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "PBFPosterExtensionDataStore"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "GradientPosterExtension"
strings "$BIN_OUT/libredwood26_poster.dylib" | grep -q "MercuryPoster"
! strings "$BIN_OUT/libredwood26_poster.dylib" | grep -qi "annibale"
echo "  [10e/15] libredwood26_poster.dylib (arm64e PAC00 + ATX->PNG + v30 3A-1 safe gallery whitelist + 3A-2 procedural default) OK ($(stat -c%s "$BIN_OUT/libredwood26_poster.dylib") B)"

# 2.10f arm64e libredwood26_store.dylib (v32: local sapd Mescal + ARC-safe FP stub + Metal VFX MTLFunctionConstantInternal + catalog + akd)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -fobjc-arc -fblocks -dynamiclib -Wall -Wextra -Werror \
  -install_name /redwood/lib/libredwood26_store.dylib \
  -framework Foundation -framework CoreFoundation -framework Security -lobjc \
  "$USR/inject_store26.m" -o "$BIN_OUT/libredwood26_store.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood26_store.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood26_store.dylib"
file "$BIN_OUT/libredwood26_store.dylib" | grep -q "arm64e (caps: PAC00)"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood26_store.dylib" | grep -q "/redwood/lib/libredwood26_store.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_store.dylib" | grep -q "PrivateFrameworks"
strings "$BIN_OUT/libredwood26_store.dylib" > "$BIN_OUT/libredwood26_store.strings"
grep -Fq "127.0.0.1:8099/sign" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "NSPPrivateAccessTokenFetcher" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "MTLFunctionConstantInternal" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "exchangeData:error:" "$BIN_OUT/libredwood26_store.strings"
! grep -Fq "Placeholder.mill" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "_addiTunesStoreAccountType" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "FKPaymentTransactionProcessor" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "PDMerchantTokenMetadataCache" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "PDPredictedTransactionNotificationCoordinator" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "FDWalletMessagingProvider" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "FDAccountNotificationHandler" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "NSPersistentStoreCoordinator" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "com.apple.financed." "$BIN_OUT/libredwood26_store.strings"
grep -Fq "PDFinanceSyncManager" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "PDPassSyncCloudStoreContainer" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "_queue_canInitializeContainer" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "IDSValidationQueue" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "SecKeyP256Private" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "compactPrivateKeyWithAccessControl:" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "getPrivateKeyRefWithError:" "$BIN_OUT/libredwood26_store.strings"
grep -Fq "handleResponseDictionary:" "$BIN_OUT/libredwood26_store.strings"
! grep -Fqi "annibale" "$BIN_OUT/libredwood26_store.strings"
rm -f "$BIN_OUT/libredwood26_store.strings"
echo "  [10f/18] libredwood26_store.dylib (arm64e PAC00 + Weather/VFX/AppStore sapd Mescal + catalog + akd) OK ($(stat -c%s "$BIN_OUT/libredwood26_store.dylib") B)"

# 2.10g arm64e redwood_bio_ctl + libredwood26_bio.dylib (v32: OV16A1Q 2D face + Goodix UFP local controller & opt-in mode=off LAContext bridge)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -Wall -Wextra -Werror \
  -I"$USR" -I"$DEV_INC" \
  "$USR/redwood_bio_ctl.c" -o "$BIN_OUT/redwood_bio_ctl"
"$CODESIGN" -f -s - "$BIN_OUT/redwood_bio_ctl"
"$CODESIGN" -v "$BIN_OUT/redwood_bio_ctl"
file "$BIN_OUT/redwood_bio_ctl" | grep -q "arm64e (caps: PAC00)"
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -fobjc-arc -fblocks -dynamiclib -Wall -Wextra -Werror \
  -install_name /redwood/lib/libredwood26_bio.dylib \
  -I"$USR" -I"$DEV_INC" -framework Foundation -lobjc \
  "$USR/inject_bio26.m" -o "$BIN_OUT/libredwood26_bio.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood26_bio.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood26_bio.dylib"
file "$BIN_OUT/libredwood26_bio.dylib" | grep -q "arm64e (caps: PAC00)"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood26_bio.dylib" | grep -q "/redwood/lib/libredwood26_bio.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_bio.dylib" | grep -q "PrivateFrameworks"
strings "$BIN_OUT/libredwood26_bio.dylib" | grep -q "LAContext"
! strings "$BIN_OUT/libredwood26_bio.dylib" | grep -qi "annibale"
echo "  [10g/18] redwood_bio_ctl ($(stat -c%s "$BIN_OUT/redwood_bio_ctl") B) + libredwood26_bio.dylib ($(stat -c%s "$BIN_OUT/libredwood26_bio.dylib") B) OK"

# 2.10g2 arm64e libredwood26_ne.dylib (v54: opt-in default-OFF nehelper VPN save compat when no passcode/SEP)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Oz -dynamiclib -Wall -Wextra -Wformat=2 -Werror \
  -install_name /redwood/lib/libredwood26_ne.dylib \
  -framework CoreFoundation -lobjc \
  "$USR/inject_ne26.c" -o "$BIN_OUT/libredwood26_ne.dylib"
strip -x "$BIN_OUT/libredwood26_ne.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood26_ne.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood26_ne.dylib"
file "$BIN_OUT/libredwood26_ne.dylib" | grep -q "arm64e (caps: PAC00)"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood26_ne.dylib" | grep -q "/redwood/lib/libredwood26_ne.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_ne.dylib" | grep -q "PrivateFrameworks"
strings "$BIN_OUT/libredwood26_ne.dylib" | grep -q "NEUserNotification"
strings "$BIN_OUT/libredwood26_ne.dylib" | grep -q "shouldPromptForLocalAuthentication"
strings "$BIN_OUT/libredwood26_ne.dylib" | grep -q "ne_vpn_compat"
! strings "$BIN_OUT/libredwood26_ne.dylib" | grep -qi "annibale"
NE_ZLIB="$(python3 -c 'import sys, zlib; data = open(sys.argv[1], "rb").read(); z = len(zlib.compress(data, 9)); assert z <= 12288, f"ne_dylib zlib={{z}} > 12288"; print(z)' "$BIN_OUT/libredwood26_ne.dylib")"
echo "  [10g2/19] libredwood26_ne.dylib (arm64e PAC00 opt-in nehelper compat) OK ($(stat -c%s "$BIN_OUT/libredwood26_ne.dylib") B, zlib=${{NE_ZLIB}} B <= 12288)"

# 2.10g2b arm64e libredwood26_avc.dylib (Wave 89: avconferenced EncoderUsage=0 + symmetric non-RVRA/non-CH1 FLS2 + H.264 lock)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Oz -dynamiclib -Wall -Wextra -Wformat=2 -Werror \
  -install_name /redwood/lib/libredwood26_avc.dylib \
  -framework CoreFoundation -lobjc \
  "$USR/inject_avc26.c" -o "$BIN_OUT/libredwood26_avc.dylib"
strip -x "$BIN_OUT/libredwood26_avc.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood26_avc.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood26_avc.dylib"
file "$BIN_OUT/libredwood26_avc.dylib" | grep -q "arm64e (caps: PAC00)"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood26_avc.dylib" | grep -q "/redwood/lib/libredwood26_avc.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_avc.dylib" | grep -q "PrivateFrameworks"
strings "$BIN_OUT/libredwood26_avc.dylib" | grep -q "VCModeSpecificHardwareSettings"
strings "$BIN_OUT/libredwood26_avc.dylib" | grep -q "featureListStringFixedPositionH264"
strings "$BIN_OUT/libredwood26_avc.dylib" | grep -q "VCVideoTransmitterConfig"
strings "$BIN_OUT/libredwood26_avc.dylib" | grep -q "FLS2;|CR;FA;POS;HTS;EOD;RR;QP;SW;"
! strings "$BIN_OUT/libredwood26_avc.dylib" | grep -qi "annibale"
AVC_ZLIB="$(python3 -c 'import sys, zlib; data = open(sys.argv[1], "rb").read(); z = len(zlib.compress(data, 9)); assert z <= 12288, f"avc_dylib zlib={{z}} > 12288"; print(z)' "$BIN_OUT/libredwood26_avc.dylib")"
echo "  [10g2b/20] libredwood26_avc.dylib (arm64e PAC00 FaceTime usage=0 + non-RVRA/non-CH1 FLS2) OK ($(stat -c%s "$BIN_OUT/libredwood26_avc.dylib") B, zlib=${{AVC_ZLIB}} B <= 12288)"

# 2.10g3 arm64e libredwood26_audiomxd.dylib (v18/wave61: default-on anonymous XPC stub eliminating 5,421/s endpointmanager.xpc storm & audiomxd SIGTRAP)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -fblocks -dynamiclib -Wall -Wextra -Werror \
  -install_name /redwood/lib/libredwood26_audiomxd.dylib \
  -framework CoreFoundation \
  "$USR/inject_audiomxd26.c" -o "$BIN_OUT/libredwood26_audiomxd.dylib"
"$CODESIGN" -f -s - "$BIN_OUT/libredwood26_audiomxd.dylib"
"$CODESIGN" -v "$BIN_OUT/libredwood26_audiomxd.dylib"
file "$BIN_OUT/libredwood26_audiomxd.dylib" | grep -q "arm64e (caps: PAC00)"
"$OTOOL_BIN" -L "$BIN_OUT/libredwood26_audiomxd.dylib" | grep -q "/redwood/lib/libredwood26_audiomxd.dylib"
! "$OTOOL_BIN" -L "$BIN_OUT/libredwood26_audiomxd.dylib" | grep -q "PrivateFrameworks"
"$OTOOL_BIN" -l "$BIN_OUT/libredwood26_audiomxd.dylib" | grep -q "__interpose"
! strings "$BIN_OUT/libredwood26_audiomxd.dylib" | grep -qi "annibale"
AMX_ZLIB="$(python3 -c 'import sys, zlib; data = open(sys.argv[1], "rb").read(); z = len(zlib.compress(data, 9)); assert z <= 16384, f"audiomxd_dylib zlib={{z}} > 16384"; print(z)' "$BIN_OUT/libredwood26_audiomxd.dylib")"
echo "  [10g3/20] libredwood26_audiomxd.dylib (arm64e PAC00 endpointmanager.xpc stub) OK ($(stat -c%s "$BIN_OUT/libredwood26_audiomxd.dylib") B, zlib=${{AMX_ZLIB}} B <= 16384)"

# 2.10h arm64e redwood_anisetted (v47: clean-room MIT apple-auth + MbedTLS loopback 127.0.0.1:6969 Anisette daemon)
ANI_DEPS="${{ANI_DEPS:-$SYSOPT/deps}}"
if [ ! -s "$ANI_DEPS/arm64e/libapple_auth_adi_arm64e.a" ] || [ ! -s "$ANI_DEPS/arm64e/libmbedcrypto_arm64e.a" ]; then
  echo "MISSING_ANI_DEPS: expected $ANI_DEPS/arm64e/{{libapple_auth_adi_arm64e.a,libmbedcrypto_arm64e.a}} (build from https://github.com/apple-auth/apple-auth v0.1.6 + https://github.com/Mbed-TLS/mbedtls v3.6.2; see docs/fairplay_appstore_guide.md)" >&2
  exit 1
fi
xnu-clang++ -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -std=c++20 -Os -fobjc-arc -Wall -Wextra -Werror \
  -I"$USR" -I"$ANI_DEPS/apple-auth/include" -I"$ANI_DEPS/arm64e/aa_inc" -I"$ANI_DEPS/mbedtls/include" \
  "$USR/redwood_anisetted.mm" \
  "$USR/redwood_fp_enroll.cpp" \
  "$ANI_DEPS/arm64e/libapple_auth_adi_arm64e.a" \
  "$ANI_DEPS/arm64e/libmbedcrypto_arm64e.a" \
  -framework Foundation -framework Security \
  -o "$BIN_OUT/redwood_anisetted"
"$CODESIGN" -f -s - "$BIN_OUT/redwood_anisetted"
"$CODESIGN" -v "$BIN_OUT/redwood_anisetted"
file "$BIN_OUT/redwood_anisetted" | grep -q "arm64e (caps: PAC00)"
! "$OTOOL_BIN" -L "$BIN_OUT/redwood_anisetted" | grep -q "PrivateFrameworks"
grep -qa "midFinishProvisioning" "$BIN_OUT/redwood_anisetted"
grep -qa "kbsync" "$BIN_OUT/redwood_anisetted"
grep -qa "/v1/fairplay/status" "$BIN_OUT/redwood_anisetted"
grep -qa "/v1/fairplay/scan" "$BIN_OUT/redwood_anisetted"
grep -qa "/v1/fairplay/auto_enroll" "$BIN_OUT/redwood_anisetted"
grep -qa "/v1/fairplay/enroll_status" "$BIN_OUT/redwood_anisetted"
! grep -qia "annibale" "$BIN_OUT/redwood_anisetted"
echo "  [10h/18] redwood_anisetted (arm64e PAC00 clean-room MIT apple-auth + zero-VM fp_enroll + kqueue fpdec) OK ($(stat -c%s "$BIN_OUT/redwood_anisetted") B)"

# 2.10h2 arm64 (non-PAC) redwood_nacd (v59: zero-VM on-device Unicorn W^X Absinthe/NAC daemon on 127.0.0.1:19836)
NAC_DEPS="${{NAC_DEPS:-$ANI_DEPS/arm64}}"
NAC_IOSSTORE_CPP="${{NAC_IOSSTORE_CPP:-$NAC_DEPS/iOSStore/app/src/main/cpp}}"
if [ ! -d "$NAC_IOSSTORE_CPP" ] && [ -d "$RO_BASE/deps/ab_stage/iOSStore/app/src/main/cpp" ]; then
  NAC_IOSSTORE_CPP="$RO_BASE/deps/ab_stage/iOSStore/app/src/main/cpp"
fi
if [ ! -s "$NAC_DEPS/lib/libipa_nac_ios.a" ] || [ ! -s "$NAC_DEPS/lib/libunicorn_arm64.a" ] || [ ! -d "$NAC_IOSSTORE_CPP" ]; then
  echo "MISSING_NAC_DEPS: expected $NAC_DEPS/lib/{{libipa_nac_ios.a,libunicorn_arm64.a}} and iOSStore headers (run scripts/userland/build_nacd_deps.sh)" >&2
  exit 1
fi
/opt/unixnu-linux/llvm/bin/clang++ \
  -target arm64-apple-ios26.0 -isysroot "$IOS_SDK" \
  --ld-path=/opt/unixnu-linux/CommandLineTools/usr/bin/ld \
  -std=c++20 -O2 -fobjc-arc -Wall -Wextra -Werror -Wno-deprecated-declarations \
  -I"$USR" -I"$NAC_IOSSTORE_CPP" -isystem "$NAC_DEPS/include" \
  "$USR/redwood_nacd.mm" \
  "$NAC_DEPS/lib/libipa_nac_ios.a" \
  "$NAC_DEPS/lib/libunicorn_arm64.a" \
  -framework Foundation -framework Security -lz -lcompression -lpthread \
  -o "$BIN_OUT/redwood_nacd"
"$CODESIGN" -f -s - "$BIN_OUT/redwood_nacd"
"$CODESIGN" -v "$BIN_OUT/redwood_nacd"
file "$BIN_OUT/redwood_nacd" | grep -q "arm64 executable"
! file "$BIN_OUT/redwood_nacd" | grep -q "arm64e"
! "$OTOOL_BIN" -L "$BIN_OUT/redwood_nacd" | grep -q "PrivateFrameworks"
grep -qa "qualify/session" "$BIN_OUT/redwood_nacd"
grep -qa "nac-sign" "$BIN_OUT/redwood_nacd"
grep -qa "ids-validation" "$BIN_OUT/redwood_nacd"
grep -qa "Gq3489ugfi" "$BIN_OUT/redwood_nacd"
grep -qa "kernelcache.release.mac14g" "$BIN_OUT/redwood_nacd"
grep -qa "initializeValidation" "$BIN_OUT/redwood_nacd"
grep -qa "deviceActivation?device=MacOS" "$BIN_OUT/redwood_nacd"
grep -qa "apns_identity.p12" "$BIN_OUT/redwood_nacd"
grep -qa -- "--mint-apns" "$BIN_OUT/redwood_nacd"
! grep -qia "annibale" "$BIN_OUT/redwood_nacd"
echo "  [10h2/20] redwood_nacd (arm64 non-PAC Unicorn W^X zero-VM NAC + APNs daemon, 0 PrivateFrameworks) OK ($(stat -c%s "$BIN_OUT/redwood_nacd") B)"

# 2.10h3 arm64e redwood_store_switch CLI + RedwoodStoreSwitch.app (App Store multi-region hot switcher)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -fobjc-arc -fblocks -Wall -Wextra -Werror \
  -I"$USR/store_switch" \
  "$USR/store_switch/rw_store_switch_engine.m" \
  "$USR/store_switch/redwood_store_switch_cli.m" \
  -framework Foundation -framework Security -lobjc \
  -o "$BIN_OUT/redwood_store_switch"
"$CODESIGN" -f -s - --entitlements "$USR/store_switch/entitlements_cli.plist" "$BIN_OUT/redwood_store_switch"
"$CODESIGN" -v "$BIN_OUT/redwood_store_switch"
file "$BIN_OUT/redwood_store_switch" | grep -q "arm64e (caps: PAC00)"
! "$OTOOL_BIN" -L "$BIN_OUT/redwood_store_switch" | grep -q "PrivateFrameworks"
mkdir -p "$BIN_OUT/RedwoodStoreSwitch.app"
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -fobjc-arc -fblocks -Wall -Wextra -Werror \
  -I"$USR/store_switch" \
  "$USR/store_switch/rw_store_switch_engine.m" \
  "$USR/store_switch/redwood_store_switch_app.m" \
  -framework Foundation -framework Security -framework UIKit -framework CoreGraphics -lobjc \
  -o "$BIN_OUT/RedwoodStoreSwitch.app/RedwoodStoreSwitch"
cp "$USR/store_switch/Info.plist" "$BIN_OUT/RedwoodStoreSwitch.app/Info.plist"
printf 'APPL????' > "$BIN_OUT/RedwoodStoreSwitch.app/PkgInfo"
PYTHONDONTWRITEBYTECODE=1 python3 "$USR/store_switch/gen_store_switch_icons.py" "$BIN_OUT/RedwoodStoreSwitch.app"
test -s "$BIN_OUT/RedwoodStoreSwitch.app/AppIcon60x60@2x.png"
test -s "$BIN_OUT/RedwoodStoreSwitch.app/AppIcon60x60@3x.png"
"$CODESIGN" -f -s - --identifier com.redwood.storeswitch --entitlements "$USR/store_switch/entitlements_app.plist" "$BIN_OUT/RedwoodStoreSwitch.app/RedwoodStoreSwitch"
"$CODESIGN" -v "$BIN_OUT/RedwoodStoreSwitch.app/RedwoodStoreSwitch"
file "$BIN_OUT/RedwoodStoreSwitch.app/RedwoodStoreSwitch" | grep -q "arm64e (caps: PAC00)"
! "$OTOOL_BIN" -L "$BIN_OUT/RedwoodStoreSwitch.app/RedwoodStoreSwitch" | grep -q "PrivateFrameworks"
echo "  [10h3/21] redwood_store_switch ($(stat -c%s "$BIN_OUT/redwood_store_switch") B) + RedwoodStoreSwitch.app ($(stat -c%s "$BIN_OUT/RedwoodStoreSwitch.app/RedwoodStoreSwitch") B) OK"

# 2.10i arm64e redwood_fpdec (v58-wave14: pure-C FairPlay cryptid=1 offline decryptor, CommonCrypto/libSystem only, 0 PrivateFrameworks)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -Wall -Wextra -Werror \
  -I"$USR" \
  "$USR/redwood_fpdec.c" \
  -o "$BIN_OUT/redwood_fpdec"
"$CODESIGN" -f -s - "$BIN_OUT/redwood_fpdec"
"$CODESIGN" -v "$BIN_OUT/redwood_fpdec"
file "$BIN_OUT/redwood_fpdec" | grep -q "arm64e (caps: PAC00)"
! "$OTOOL_BIN" -L "$BIN_OUT/redwood_fpdec" | grep -q "PrivateFrameworks"
grep -qa "fpsenr2" "$BIN_OUT/redwood_fpdec"
grep -qa "fpsenr1" "$BIN_OUT/redwood_fpdec"
grep -qa -- "--scan-installed" "$BIN_OUT/redwood_fpdec"
grep -qa "/dev/hakios_fp" "$BIN_OUT/redwood_fpdec"
grep -qa "/private/var/hakios/fairplay" "$BIN_OUT/redwood_fpdec"
! grep -qia "annibale" "$BIN_OUT/redwood_fpdec"
echo "  [10i/19] redwood_fpdec (arm64e PAC00 pure-C FairPlay offline decryptor, 0 PrivateFrameworks) OK ($(stat -c%s "$BIN_OUT/redwood_fpdec") B)"

# 2.10j arm64e pandora_sink (v58-wave15: adaptive XPC sink backoff 1s->3s->10s for StatusKit/MobileSMS freeze cure, 0 PrivateFrameworks)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -Wall -Wextra -Werror \
  "$USR/pandora_sink.c" -framework CoreFoundation \
  -o "$BIN_OUT/pandora_sink"
"$CODESIGN" -f -s - "$BIN_OUT/pandora_sink"
"$CODESIGN" -v "$BIN_OUT/pandora_sink"
file "$BIN_OUT/pandora_sink" | grep -q "arm64e (caps: PAC00)"
! "$OTOOL_BIN" -L "$BIN_OUT/pandora_sink" | grep -q "PrivateFrameworks"
echo "  [10j/20] pandora_sink (arm64e PAC00 adaptive XPC sink backoff, 0 PrivateFrameworks) OK ($(stat -c%s "$BIN_OUT/pandora_sink") B)"

# 2.10k arm64e redwood_mtpd (Wave 18: zero-power pure-C USB MTP 1.1 responder, 0 PrivateFrameworks)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -Os -Wall -Wextra -Werror \
  -I"$DEV_INC" \
  "$USR/redwood_mtpd.c" \
  -o "$BIN_OUT/redwood_mtpd"
"$CODESIGN" -f -s - "$BIN_OUT/redwood_mtpd"
"$CODESIGN" -v "$BIN_OUT/redwood_mtpd"
file "$BIN_OUT/redwood_mtpd" | grep -q "arm64e (caps: PAC00)"
! "$OTOOL_BIN" -L "$BIN_OUT/redwood_mtpd" | grep -q "PrivateFrameworks"
grep -qa "/dev/redwood-mtp" "$BIN_OUT/redwood_mtpd"
grep -qa "microsoft.com: 1.0;" "$BIN_OUT/redwood_mtpd"
! grep -qia "annibale" "$BIN_OUT/redwood_mtpd"
echo "  [10k/21] redwood_mtpd (arm64e PAC00 zero-power pure-C USB MTP 1.1 responder, 0 PrivateFrameworks) OK ($(stat -c%s "$BIN_OUT/redwood_mtpd") B)"

# 2.10m arm64e redwood_fbcap (high-FPS read-only /dev/redwood-fb video/screenshot CLI, 0 PrivateFrameworks)
xnu-clang -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -O2 -Wall -Wextra -Werror \
  -I"$DEV_INC" \
  "$USR/redwood_fbcap.c" \
  -lz \
  -o "$BIN_OUT/redwood_fbcap"
"$CODESIGN" -f -s - "$BIN_OUT/redwood_fbcap"
"$CODESIGN" -v "$BIN_OUT/redwood_fbcap"
file "$BIN_OUT/redwood_fbcap" | grep -q "arm64e (caps: PAC00)"
! "$OTOOL_BIN" -L "$BIN_OUT/redwood_fbcap" | grep -q "PrivateFrameworks"
grep -qa "/dev/redwood-fb" "$BIN_OUT/redwood_fbcap"
! grep -qia "annibale" "$BIN_OUT/redwood_fbcap"
echo "  [10m/23] redwood_fbcap (arm64e PAC00 /dev/redwood-fb capture CLI, 0 PrivateFrameworks) OK ($(stat -c%s "$BIN_OUT/redwood_fbcap") B)"

# 2.10l arm64e redwood-metal-primer (G50/v71: out-of-process isolated Metal shader cache primer & sweep gate, 0 PrivateFrameworks)
xnu-clang++ -arch arm64e -isysroot "$IOS_SDK" -miphoneos-version-min=26.0 \
  -std=c++17 -Os -fobjc-arc -Wall -Wextra -Werror \
  "$USR/redwood_metal_primer.mm" \
  -framework Foundation -framework Metal \
  -o "$BIN_OUT/redwood-metal-primer"
"$CODESIGN" -f -s - "$BIN_OUT/redwood-metal-primer"
"$CODESIGN" -v "$BIN_OUT/redwood-metal-primer"
file "$BIN_OUT/redwood-metal-primer" | grep -q "arm64e (caps: PAC00)"
! "$OTOOL_BIN" -L "$BIN_OUT/redwood-metal-primer" | grep -q "PrivateFrameworks"
grep -qa "redwood_metal_prime_worker_run" "$BIN_OUT/redwood-metal-primer"
grep -qa "NATIVE_METAL_PRIMER_WORKER" "$BIN_OUT/redwood-metal-primer"
! grep -qia "annibale" "$BIN_OUT/redwood-metal-primer"
echo "  [10l/22] redwood-metal-primer (arm64e PAC00 OOP Metal shader primer + sweep gate, 0 PrivateFrameworks) OK ($(stat -c%s "$BIN_OUT/redwood-metal-primer") B)"

# 2.11 + 2.12 arm64e patched CommCenter + dual-TU (C + C++) libredwood26_bb.dylib via mk_commcenter_bb.py
BB_REPO_ROOT="{bb_repo_root}"
PYTHONDONTWRITEBYTECODE=1 python3 "$BB_REPO_ROOT/scripts/userland/mk_commcenter_bb.py" \
  --input "$RO_BB_RE/extracted/CommCenter" \
  --out-dir "$BB_OUT" \
  --host-bin "$RO_BASE/host-bin" \
  --ios-sdk "$IOS_SDK" \
  --repo-root "$BB_REPO_ROOT" \
  --build-inject-dylib
file "$BB_OUT/libredwood26_bb.dylib" | grep -q "arm64e (caps: PAC00)"
"$CODESIGN" -v "$BB_OUT/libredwood26_bb.dylib"
"$CODESIGN" -v "$BB_OUT/CommCenter"
if [ "{bb_dylib_mode}" = "current" ]; then
  strings "$BB_OUT/libredwood26_bb.dylib" | grep -q "PSVoiceOnApUseSkywalk"
  strings "$BB_OUT/libredwood26_bb.dylib" | grep -q "AllowRTPStackHandover"
fi
! "$OTOOL_BIN" -L "$BB_OUT/libredwood26_bb.dylib" | grep -q "PrivateFrameworks"
! strings "$BB_OUT/libredwood26_bb.dylib" | grep -qi "annibale"
echo "  [11/12] libredwood26_bb.dylib (C+C++ arm64e PAC00 mode={bb_dylib_mode}) OK ($(stat -c%s "$BB_OUT/libredwood26_bb.dylib") B)"
echo "  [12/12] CommCenter (patched+signed inline arm64e) OK ($(stat -c%s "$BB_OUT/CommCenter") B)"

# 2.13 Build BB UEFI loader.efi with unconditional LUN 5 / Slot B hardware write-protect gate
LLD_BIN="$(command -v lld-link-18 || echo "$RO_BASE/clang-bin/lld-link")"
test -x "$LLD_BIN"
/usr/bin/clang-18 --target=aarch64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
  -fshort-wchar -mgeneral-regs-only -O1 -Wall -Wextra -Werror -Wno-unused-parameter \
  -DPAYLOAD_BASE=0xA8000000ULL -DPAYLOAD_MAX_SIZE=0x10000000ULL \
  -I"$SYNC/loader" -c "$SYNC/loader/loader.c" -o "$LOADER_DIR/loader-nx789j-t155v4.obj"
"$LLD_BIN" /subsystem:efi_application /entry:efi_main /nodefaultlib \
  /base:0xA1000000 /out:"$LOADER_OUT" \
  "$LOADER_DIR/loader-nx789j-t155v4.obj"
LOADER_NM="$(/usr/bin/llvm-nm-18 "$LOADER_DIR/loader-nx789j-t155v4.obj")"
for lsym in nx_bio_write_blocks nx_bio_flush_blocks nx_ufshc_write4k poweroff ufs_crc32; do
  grep -q "[[:space:]]${{lsym}}$" <<< "$LOADER_NM" || {{
    echo "MISSING_LOADER_SYMBOL: $lsym" >&2; exit 1
  }}
done
CRC_IEEE="$(/usr/bin/llvm-objdump-18 -d "$LOADER_DIR/loader-nx789j-t155v4.obj" | grep -Ec '\bcrc32[bhwx]\b' || true)"
CRC_CAST="$(/usr/bin/llvm-objdump-18 -d "$LOADER_DIR/loader-nx789j-t155v4.obj" | grep -Ec '\bcrc32c[bhwx]\b' || true)"
L_FP_CNT="$(/usr/bin/llvm-objdump-18 -d "$LOADER_DIR/loader-nx789j-t155v4.obj" | grep -Ec $'\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b' || true)"
test "$CRC_IEEE" -gt 0
test "$CRC_CAST" -eq 0
test "$L_FP_CNT" -eq 0
grep -qa "bb_efs: loader DENY\[" "$LOADER_OUT"
echo "  [LOADER] BB loader.efi OK ($(stat -c%s "$LOADER_OUT") B, ieee_crc32=$CRC_IEEE, crc32c=0, FP_ARITH=0, LOADER_EFS_GATE_OK)"

echo "=== [3/7] Staging stage2_trial154_root (RO copy) + V53 1.0x Front FOV plists + ALL 12 merged userland binaries + 6 BB LaunchDaemons + Persona/FP/BB + Wave-2/3 + GPU gpu4 ==="
cp -a "$RO_BASE/tmp_test/stage2_trial154_root" "$STAGE"

# 3a-0. Regenerate ALL 19 V53 CMCaptureResources plists via updated mkcameraresources.py (Front 1.0x native FOV)
PYTHONDONTWRITEBYTECODE=1 python3 "$SYNC/scripts/userland/mkcameraresources.py" \
  "$RO_BASE/tmp_test/stage2_trial154_root/lib/CMCaptureResources/V53" \
  "$STAGE/lib/CMCaptureResources/V53"
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE/lib/CMCaptureResources/V53" <<'PYV53'
import plistlib, sys
from pathlib import Path
v53_dir = Path(sys.argv[1])
plists = sorted(v53_dir.glob("*.plist"))
assert len(plists) == 19, f"Expected 19 V53 plists, got {{len(plists)}}"
doc = plistlib.loads((v53_dir / "FrontUltraWideCamera-DeviceInfoBase.plist").read_bytes())
sf = doc["SmartFramingZoomFactorsByFieldOfView"]
assert sf and all(abs(float(v) - 1.0) < 1e-6 for v in sf.values()), f"Bad SmartFramingZoomFactorsByFieldOfView: {{sf}}"
bz = doc["BaseZoomFactorOverridesByAspectRatio"]
assert abs(float(bz["1:1"]) - 1.0) < 1e-6, f"Bad BaseZoomFactorOverridesByAspectRatio: {{bz}}"
depth_zoom_vals = []
def check_depth(o, name):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "MaxContinuousZoomFactorForDepthDataDelivery" and isinstance(v, (int, float)):
                assert float(v) <= 1.0 + 1e-6, f"{{name}}: {{k}}={{v}} > 1.0"
                if "Front" in name:
                    assert abs(float(v) - 1.0) < 1e-6, f"{{name}}: {{k}}={{v}} != 1.0"
                depth_zoom_vals.append((name, float(v)))
            check_depth(v, name)
    elif isinstance(o, list):
        for item in o:
            check_depth(item, name)
for p in plists:
    check_depth(plistlib.loads(p.read_bytes()), p.name)
assert len(depth_zoom_vals) >= 1, "No MaxContinuousZoomFactorForDepthDataDelivery found in V53 plists"
print(f"  V53 19 plists Front 1.0x FOV audit OK (SmartFraming={{sf}}, BaseZoom={{bz}}, MaxContinuousZoomFactorForDepthDataDelivery={{depth_zoom_vals}})")
PYV53

# 3a-0b. Regenerate ALL 4-camera RWCISP02 tuning files (ov50e40, ov16a1q, ov50d40, ov02f10) into $STAGE/fw
if [ -d "/root/hakios-nx789j-cammulti/bins" ]; then
  PYTHONDONTWRITEBYTECODE=1 python3 "$SYNC/scripts/userland/gen_nx789j_isp_tuning.py" \
    --tuned-dir "/root/hakios-nx789j-cammulti/bins" \
    --out-dir "$STAGE/fw"
  for sname in ov50e40 ov16a1q ov50d40 ov02f10; do
    test -s "$STAGE/fw/camera-${{sname}}.isp"
    head -c 8 "$STAGE/fw/camera-${{sname}}.isp" | grep -q "RWCISP02"
  done
  echo "  4-cam RWCISP02 .isp files generated & verified OK (ov50e40, ov16a1q, ov50d40, ov02f10)"
fi

# 3a. Install all 12 merged & freshly signed userland binaries
install -m 0755 "$BIN_OUT/init_perf1" "$STAGE/sbin/init"
grep -qa "cleared MobileGestalt cache" "$STAGE/sbin/init"
grep -qa "PersonaVolumes" "$STAGE/sbin/init"
grep -qa "EventTimingProfiles" "$STAGE/sbin/init"

# 3a-0c. Wave-79: Stage SM8750 19.2 MHz /redwood/EventTimingProfiles overlay
mkdir -p "$STAGE/EventTimingProfiles"
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE/EventTimingProfiles" "$SYNC/scripts/pack" <<'PYETP'
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[2])
from pack_t155_full_platform import build_nx789j_event_timing_profiles
out_dir = Path(sys.argv[1])
touch_bytes, default_bytes, rep = build_nx789j_event_timing_profiles()
p_touch = out_dir / "V53.Touch.plist"
p_default = out_dir / "V53.Default.plist"
p_touch.write_bytes(touch_bytes)
p_default.write_bytes(default_bytes)
os.chmod(p_touch, 0o644)
os.chmod(p_default, 0o644)
print(
    f"  EventTimingProfiles staged OK (V53.Touch.plist={{rep['touch_bytes']}} B, "
    f"Period={{rep['period_ticks_19_2mhz']}}, SendPeriod={{rep['send_period_ticks_19_2mhz']}}, "
    f"div={{rep['send_div_period']}}, UseNextEventInformation={{rep['use_next_event_information']}})"
)
PYETP
install -m 0755 "$BIN_OUT/hotd" "$STAGE/bin/hotd"
"$CODESIGN" -v "$STAGE/bin/hotd"
grep -qaF "libEmbeddedSystemAUs.dylib" "$STAGE/bin/hotd"
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE/LaunchDaemons/com.redwood.hotd.plist" "$SYNC/scripts/pack" <<'PYHOTD'
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[2])
from pack_t155_full_platform import patch_hotd_plist
p = Path(sys.argv[1])
out, rep = patch_hotd_plist(p.read_bytes())
p.write_bytes(out)
os.chmod(p, 0o644)
print(f"  com.redwood.hotd.plist patched OK (ProcessType={{rep['process_type']}}, LegacyTimers={{rep['legacy_timers']}}, ExitTimeOut={{rep['exit_timeout']}})")
PYHOTD
install -m 0755 "$BIN_OUT/cam3ad" "$STAGE/bin/cam3ad"
install -m 0644 "$USR/com.redwood.cam3ad.plist" "$STAGE/LaunchDaemons/com.redwood.cam3ad.plist"
install -m 0755 "$BIN_OUT/redwood_thpd" "$STAGE/bin/redwood_thpd"
"$CODESIGN" -v "$STAGE/bin/redwood_thpd"
install -m 0644 "$USR/com.redwood.thpd.plist" "$STAGE/LaunchDaemons/com.redwood.thpd.plist"
install -m 0755 "$BIN_OUT/libredwood-torch26.dylib" "$STAGE/lib/libredwood-torch26.dylib"
install -m 0755 "$BIN_OUT/libredwood-vt.dylib" "$STAGE/lib/libredwood-vt.dylib"
mkdir -p "$STAGE/videodecoders" "$STAGE/videoencoders" "$STAGE/vision"
ln -sfn /redwood/lib/libredwood-vt.dylib "$STAGE/videodecoders/H8.videodecoder"
ln -sfn /redwood/lib/libredwood-vt.dylib "$STAGE/videoencoders/HEVCH9.videoencoder"
PYTHONDONTWRITEBYTECODE=1 python3 "$SYNC/scripts/userland/gen_vision_mrc_model.py" \
  --out-dir "$STAGE/vision"
test -s "$STAGE/vision/mrcdetector.espresso.net"
test -s "$STAGE/vision/mrcdetector.espresso.shape"
test -s "$STAGE/vision/mrcdetector.espresso.weights_nonane"
# Wave 89: Stage 5 genuine 23G90 AID8021 CPU MIL2BNNS AUNeuralNet weights for VPVX Voice_Processor AEC/NS
mkdir -p "$STAGE/tunings/AID8021/AU/weights"
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE/tunings/AID8021/AU/weights" "$RO_BB_RE" "$RO_BASE/repo/userland/apfs-work/apfs-tool" <<'PYAIDW'
import hashlib, os, subprocess, sys
from pathlib import Path

dst_dir = Path(sys.argv[1])
ro_bb_re = Path(sys.argv[2])
apfs_tool = Path(sys.argv[3])
dmg = ro_bb_re / "dmg/rootfs_out/094-95416-090.dmg"
cache_dirs = (
    ro_bb_re / "extracted/aid8021_weights",
    Path("/tmp/ft_diag2/aid_weights"),
)
expected = {{
    "gen-aufx-nnet-appl-bwx.weight.bin": "a4fbf371e0c49c531726706768ada3d9faf21718bfc59bd482c7db72266747af",
    "gen-aufx-nnet-appl-mcsc.weight.bin": "99e7dec68cd1ae18df20eca8cba2267b339e346e9c94f870fa047c49754f03a1",
    "sc-vires-nnet-large.weight.bin": "d3241c26c2cc855e44f02bbc1f357044816e66805ce7d7d3768761e3e9a7a54f",
    "sc-vires-nnet.weight.bin": "103122ae2d19e76a1de950b849772c76a277cbf5e46197a9c2085d109873f830",
    "vi-nnet.weight.bin": "95b19b2ef351a9912354f56ddf83398e3b07b674b9f30ab7577f7e719c88dc60",
}}
env = dict(os.environ, APFS_TOOL_VOLUME="0")
total_bytes = 0
for name, want_sha in sorted(expected.items()):
    raw = None
    for cdir in cache_dirs:
        cp = cdir / name
        if cp.is_file():
            cand = cp.read_bytes()
            if hashlib.sha256(cand).hexdigest().lower() == want_sha:
                raw = cand
                break
    if raw is None:
        assert dmg.is_file(), f"Missing cached {{name}} and rootfs DMG {{dmg}}"
        r = subprocess.run(
            [str(apfs_tool), "cat", str(dmg), f"/Library/Audio/Tunings/AID8021/AU/weights/{{name}}"],
            capture_output=True, env=env, check=True,
        )
        raw = r.stdout
    got_sha = hashlib.sha256(raw).hexdigest().lower()
    assert got_sha == want_sha, f"AID8021 weight SHA mismatch for {{name}}: {{got_sha}} != {{want_sha}}"
    out_p = dst_dir / name
    out_p.write_bytes(raw)
    os.chmod(out_p, 0o644)
    total_bytes += len(raw)
print(f"  AID8021 CPU MIL2BNNS weights staged OK (5/5 files, {{total_bytes}} B raw, all SHA-256 verified)")
PYAIDW
grep -qa "VideoDecoders" "$STAGE/sbin/init"
grep -qa "VideoEncoders" "$STAGE/sbin/init"
grep -qa "Vision.framework" "$STAGE/sbin/init"
grep -qa "AID8021/AU" "$STAGE/sbin/init"
install -m 0755 "$BIN_OUT/iris_enc_test" "$STAGE/bin/iris_enc_test"
install -m 0755 "$BIN_OUT/iris_dec_test" "$STAGE/bin/iris_dec_test"
install -m 0755 "$BIN_OUT/RedwoodAudio" "$STAGE/lib/RedwoodAudio.driver/RedwoodAudio"
install -m 0755 "$BIN_OUT/bluetool" "$STAGE/bin/bluetool"
install -m 0755 "$BIN_OUT/redwood_gnssd" "$STAGE/bin/redwood_gnssd"
if [ -f "$USR/com.redwood.gnssd.plist" ]; then
  install -m 0644 "$USR/com.redwood.gnssd.plist" "$STAGE/LaunchDaemons/com.redwood.gnssd.plist"
fi
install -m 0755 "$BIN_OUT/libredwood26_location.dylib" "$STAGE/lib/libredwood26_location.dylib"
install -m 0755 "$BIN_OUT/libredwood26_sensors.dylib" "$STAGE/lib/libredwood26_sensors.dylib"
install -m 0755 "$BIN_OUT/redwood_nfcd_bridge" "$STAGE/bin/redwood_nfcd_bridge"
install -m 0755 "$BIN_OUT/libredwood26_fp.dylib" "$STAGE/lib/libredwood26_fp.dylib"
install -m 0755 "$BIN_OUT/libredwood26_chrono.dylib" "$STAGE/lib/libredwood26_chrono.dylib"
install -m 0755 "$BIN_OUT/libredwood26_t112.dylib" "$STAGE/lib/libredwood26_t112.dylib"
install -m 0755 "$BIN_OUT/libredwood26_settings.dylib" "$STAGE/lib/libredwood26_settings.dylib"
install -m 0755 "$BIN_OUT/libredwood26_poster.dylib" "$STAGE/lib/libredwood26_poster.dylib"
install -m 0755 "$BIN_OUT/libredwood26_store.dylib" "$STAGE/lib/libredwood26_store.dylib"
install -m 0755 "$BIN_OUT/redwood_bio_ctl" "$STAGE/bin/redwood_bio_ctl"
install -m 0755 "$BIN_OUT/libredwood26_bio.dylib" "$STAGE/lib/libredwood26_bio.dylib"
install -m 0755 "$BIN_OUT/libredwood26_ne.dylib" "$STAGE/lib/libredwood26_ne.dylib"
install -m 0755 "$BIN_OUT/libredwood26_avc.dylib" "$STAGE/lib/libredwood26_avc.dylib"
install -m 0755 "$BIN_OUT/redwood_anisetted" "$STAGE/bin/redwood_anisetted"
install -m 0755 "$BIN_OUT/redwood_nacd" "$STAGE/bin/redwood_nacd"
"$CODESIGN" -v "$STAGE/bin/redwood_nacd"
install -m 0755 "$BIN_OUT/redwood_store_switch" "$STAGE/bin/redwood_store_switch"
"$CODESIGN" -v "$STAGE/bin/redwood_store_switch"
rm -rf "$STAGE/apps/RedwoodStoreSwitch.app"
mkdir -p "$STAGE/apps"
cp -a "$BIN_OUT/RedwoodStoreSwitch.app" "$STAGE/apps/RedwoodStoreSwitch.app"
"$CODESIGN" -v "$STAGE/apps/RedwoodStoreSwitch.app/RedwoodStoreSwitch"
install -m 0755 "$BIN_OUT/redwood_fpdec" "$STAGE/bin/redwood_fpdec"
"$CODESIGN" -v "$STAGE/bin/redwood_fpdec"
install -m 0755 "$BIN_OUT/pandora_sink" "$STAGE/bin/pandora_sink"
"$CODESIGN" -v "$STAGE/bin/pandora_sink"
install -m 0755 "$BIN_OUT/redwood_mtpd" "$STAGE/bin/redwood_mtpd"
"$CODESIGN" -v "$STAGE/bin/redwood_mtpd"
install -m 0644 "$USR/com.redwood.mtpd.plist" "$STAGE/LaunchDaemons/com.redwood.mtpd.plist"
install -m 0755 "$BIN_OUT/redwood_fbcap" "$STAGE/bin/redwood_fbcap"
"$CODESIGN" -v "$STAGE/bin/redwood_fbcap"
install -m 0755 "$BIN_OUT/redwood-metal-primer" "$STAGE/bin/redwood-metal-primer"
"$CODESIGN" -v "$STAGE/bin/redwood-metal-primer"
install -m 0644 "$USR/com.redwood.metal-primer.plist" "$STAGE/LaunchDaemons/com.redwood.metal-primer.plist"
install -m 0644 "$USR/com.redwood.anisetted.plist" "$STAGE/LaunchDaemons/com.redwood.anisetted.plist"
install -m 0644 "$USR/com.redwood.nacd.plist" "$STAGE/LaunchDaemons/com.redwood.nacd.plist"
install -m 0644 "$USR/com.redwood.clashmgr.plist" "$STAGE/LaunchDaemons/com.redwood.clashmgr.plist"
install -m 0644 "$USR/com.redwood.sapd.plist" "$STAGE/LaunchDaemons/com.redwood.sapd.plist"
install -m 0755 "$BB_OUT/libredwood26_bb.dylib" "$STAGE/lib/libredwood26_bb.dylib"
install -m 0755 "$BB_OUT/CommCenter" "$STAGE/bin/CommCenter"

# 3a-1b. Stage & audit 6 stock 23G90 Baseband LaunchDaemons (468 -> 474, 0 MachServices collisions, 0 BasebandVoice)
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE" "$RO_BB_RE" "$RO_BASE/tmp_test/stage2_trial71_root/LaunchDaemons/com.apple.abm-helper.plist" "$RO_BASE/repo/userland/apfs-work/apfs-tool" <<'PYBB'
import os, plistlib, shutil, subprocess, sys
from pathlib import Path

stage = Path(sys.argv[1])
ro_bb_re = Path(sys.argv[2])
abm_src = Path(sys.argv[3])
apfs_tool = Path(sys.argv[4])
ld_dir = stage / "LaunchDaemons"
la_dir = stage / "LaunchAngels"

# 1. CommCenter plist (inline /redwood/bin/CommCenter)
cc_obj = plistlib.loads((ro_bb_re / "extracted/com.apple.CommCenter.plist").read_bytes())
cc_obj["ProgramArguments"] = ["/redwood/bin/CommCenter"]
cc_obj.pop("Program", None)
assert cc_obj.get("Label") == "com.apple.CommCenter"
assert cc_obj.get("_LimitLoadToDeviceTree") == "baseband"
assert cc_obj.get("UserName") == "_wireless"
assert cc_obj.get("KeepAlive") is True
assert isinstance(cc_obj.get("MachServices"), dict) and len(cc_obj["MachServices"]) == 16
(ld_dir / "com.apple.CommCenter.plist").write_bytes(plistlib.dumps(cc_obj, fmt=plistlib.FMT_XML, sort_keys=True))
os.chmod(ld_dir / "com.apple.CommCenter.plist", 0o644)

# 2. abm-helper plist
abm_raw = abm_src.read_bytes()
abm_obj = plistlib.loads(abm_raw)
assert abm_obj.get("Label") == "com.apple.abm-helper"
assert abm_obj.get("UserName") == "_wireless"
assert "com.apple.abm.helper.wireless" in abm_obj.get("MachServices", {{}})
(ld_dir / "com.apple.abm-helper.plist").write_bytes(abm_raw)
os.chmod(ld_dir / "com.apple.abm-helper.plist", 0o644)

# 3-6. Four stock 23G90 M5/M6 LaunchDaemon plists
m5_m6 = [
    ("com.apple.telephonyutilities.callservicesd.plist", "com.apple.telephonyutilities.callservicesd", 34),
    ("com.apple.identityservicesd.plist", "com.apple.identityservicesd", 8),
    ("com.apple.CommCenterMobileHelper.plist", "com.apple.CommCenterMobileHelper", 4),
    ("com.apple.CommCenterRootHelper.plist", "com.apple.CommCenterRootHelper", 4),
]
dmg = ro_bb_re / "dmg/rootfs_out/094-95416-090.dmg"
added_names = {{"com.apple.CommCenter.plist", "com.apple.abm-helper.plist"}}
added_svcs = {{}}
for src_n, d in (("com.apple.CommCenter.plist", cc_obj["MachServices"]), ("com.apple.abm-helper.plist", abm_obj["MachServices"])):
    for s in d:
        assert s not in added_svcs, f"Mutual MachService collision: {{s}}"
        added_svcs[s] = src_n

for fname, exp_label, exp_ms in m5_m6:
    cached = ro_bb_re / "extracted" / fname
    if cached.is_file():
        raw = cached.read_bytes()
    else:
        assert dmg.is_file(), f"Missing {{cached}} and {{dmg}}"
        env = dict(os.environ, APFS_TOOL_VOLUME="0")
        r = subprocess.run([str(apfs_tool), "cat", str(dmg), f"/System/Library/LaunchDaemons/{{fname}}"], capture_output=True, env=env, check=True)
        raw = r.stdout
    obj = plistlib.loads(raw)
    assert obj.get("Label") == exp_label
    assert isinstance(obj.get("MachServices"), dict) and len(obj["MachServices"]) == exp_ms
    for s in obj["MachServices"]:
        assert s not in added_svcs, f"Mutual MachService collision: {{s}} in {{fname}}"
        added_svcs[s] = fname
    dst = ld_dir / fname
    dst.write_bytes(raw)
    os.chmod(dst, 0o644)
    added_names.add(fname)

# Verify ZERO MachService collisions across all LaunchDaemons + LaunchAngels
new_set = set(added_svcs.keys())
for d in (ld_dir, la_dir):
    if not d.is_dir():
        continue
    for p in sorted(d.glob("*.plist")):
        if p.name in added_names:
            continue
        od = plistlib.loads(p.read_bytes())
        if od.get("Disabled") is True:
            continue
        oms = od.get("MachServices")
        if isinstance(oms, dict):
            ov = new_set & set(oms.keys())
            assert not ov, f"MachService collision with {{d.name}}/{{p.name}}: {{sorted(ov)}}"

# Verify ZERO BasebandVoice artifacts anywhere in stage
for p in stage.rglob("*"):
    assert "basebandvoice" not in p.name.lower(), f"FORBIDDEN BasebandVoice in stage: {{p}}"
total_ld = len(list(ld_dir.glob("*.plist")))
print(f"  BB 6 LaunchDaemons staged OK (total LaunchDaemons={{total_ld}}, +{{len(new_set)}} MachServices, 0 collisions, 0 BasebandVoice)")
PYBB

# 3a-1b2. Restore & sanitize stock 23G90 com.apple.sharingd.plist (strict on-demand local ShareSheet/Sharing only, 0 dark wakeups, 0 collisions)
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE" "$RO_BB_RE" "$RO_BASE/repo/userland/apfs-work/apfs-tool" "$SYNC/scripts/pack" <<'PYSD'
import os, plistlib, subprocess, sys
from pathlib import Path

stage = Path(sys.argv[1])
ro_bb_re = Path(sys.argv[2])
apfs_tool = Path(sys.argv[3])
sys.path.insert(0, sys.argv[4])
import sysopt_rootfs_patch as srp  # noqa: E402

ld_dir = stage / "LaunchDaemons"
la_dir = stage / "LaunchAngels"
fname = "com.apple.sharingd.plist"
cached = ro_bb_re / "extracted" / fname
dmg = ro_bb_re / "dmg/rootfs_out/094-95416-090.dmg"
if cached.is_file():
    raw = cached.read_bytes()
else:
    assert dmg.is_file(), f"Missing {{cached}} and {{dmg}}"
    env = dict(os.environ, APFS_TOOL_VOLUME="0")
    r = subprocess.run([str(apfs_tool), "cat", str(dmg), f"/System/Library/LaunchDaemons/{{fname}}"], capture_output=True, env=env, check=True)
    raw = r.stdout

sanitized, rep = srp.patch_sharingd_plist(raw)
sd_svcs = set(rep["kept_services"])
for d in (ld_dir, la_dir):
    if not d.is_dir():
        continue
    for p in sorted(d.glob("*.plist")):
        if p.name in (fname, "com.apple.jetsamproperties.V53.plist"):
            continue
        od = plistlib.loads(p.read_bytes())
        if od.get("Disabled") is True:
            continue
        oms = od.get("MachServices")
        if isinstance(oms, dict):
            ov = sd_svcs & set(oms.keys())
            assert not ov, f"sharingd MachService collision with {{d.name}}/{{p.name}}: {{sorted(ov)}}"

dst = ld_dir / fname
dst.write_bytes(sanitized)
os.chmod(dst, 0o644)
total_ld = len(list(ld_dir.glob("*.plist")))
print(f"  sharingd sanitized on-demand staged OK (total LaunchDaemons={{total_ld}}, kept={{rep['mach_services_kept']}}/{{rep['mach_services_orig']}} MachServices, 0 collisions, RunAtLoad={{rep['run_at_load']}})")
PYSD

# 3a-1b3. Restore & sanitize stock 23G90 com.apple.corespotlightservice.plist (v29 Track 2B-B: strict on-demand lexical search, 0 RunAtLoad/LaunchEvents, 0 collisions)
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE" "$RO_BB_RE" "$RO_BASE/repo/userland/apfs-work/apfs-tool" "$SYNC/scripts/pack" <<'PYCS'
import os, plistlib, subprocess, sys
from pathlib import Path

stage = Path(sys.argv[1])
ro_bb_re = Path(sys.argv[2])
apfs_tool = Path(sys.argv[3])
sys.path.insert(0, sys.argv[4])
import sysopt_rootfs_patch as srp  # noqa: E402

ld_dir = stage / "LaunchDaemons"
la_dir = stage / "LaunchAngels"
fname = "com.apple.corespotlightservice.plist"
cached = ro_bb_re / "extracted" / fname
dmg = ro_bb_re / "dmg/rootfs_out/094-95416-090.dmg"
if cached.is_file():
    raw = cached.read_bytes()
else:
    assert dmg.is_file(), f"Missing {{cached}} and {{dmg}}"
    env = dict(os.environ, APFS_TOOL_VOLUME="0")
    r = subprocess.run([str(apfs_tool), "cat", str(dmg), f"/System/Library/LaunchDaemons/{{fname}}"], capture_output=True, env=env, check=True)
    raw = r.stdout

sanitized, rep = srp.patch_corespotlightservice_plist(raw)
cs_svcs = set(rep["kept_services"])
for d in (ld_dir, la_dir):
    if not d.is_dir():
        continue
    for p in sorted(d.glob("*.plist")):
        if p.name in (fname, "com.apple.jetsamproperties.V53.plist"):
            continue
        od = plistlib.loads(p.read_bytes())
        if od.get("Disabled") is True:
            continue
        assert od.get("Label") not in srp.V29_FORBIDDEN_DAEMON_LABELS, f"FORBIDDEN heavy daemon active: {{d.name}}/{{p.name}}"
        oms = od.get("MachServices")
        if isinstance(oms, dict):
            ov = cs_svcs & set(oms.keys())
            assert not ov, f"corespotlightservice MachService collision with {{d.name}}/{{p.name}}: {{sorted(ov)}}"

dst = ld_dir / fname
dst.write_bytes(sanitized)
os.chmod(dst, 0o644)
total_ld = len(list(ld_dir.glob("*.plist")))
print(f"  corespotlightservice sanitized on-demand staged OK (total LaunchDaemons={{total_ld}}, kept={{rep['mach_services_kept']}} MachService, 0 collisions, RunAtLoad={{rep['run_at_load']}})")
PYCS

# 3a-1b4. Restore & sanitize stock 23G90 com.apple.akd.plist (v42: strict on-demand AuthKit/Apple ID/Anisette XPC daemon, 0 RunAtLoad/LaunchEvents, 0 collisions)
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE" "$RO_BB_RE" "$RO_BASE/repo/userland/apfs-work/apfs-tool" "$SYNC/scripts/pack" <<'PYAK'
import os, plistlib, subprocess, sys
from pathlib import Path

stage = Path(sys.argv[1])
ro_bb_re = Path(sys.argv[2])
apfs_tool = Path(sys.argv[3])
sys.path.insert(0, sys.argv[4])
import sysopt_rootfs_patch as srp  # noqa: E402

ld_dir = stage / "LaunchDaemons"
la_dir = stage / "LaunchAngels"
fname = "com.apple.akd.plist"
cached = ro_bb_re / "extracted" / fname
dmg = ro_bb_re / "dmg/rootfs_out/094-95416-090.dmg"
if cached.is_file():
    raw = cached.read_bytes()
else:
    assert dmg.is_file(), f"Missing {{cached}} and {{dmg}}"
    env = dict(os.environ, APFS_TOOL_VOLUME="0")
    r = subprocess.run([str(apfs_tool), "cat", str(dmg), f"/System/Library/LaunchDaemons/{{fname}}"], capture_output=True, env=env, check=True)
    raw = r.stdout

sanitized, rep = srp.patch_akd_plist(raw)
ak_svcs = set(rep["kept_services"])
for d in (ld_dir, la_dir):
    if not d.is_dir():
        continue
    for p in sorted(d.glob("*.plist")):
        if p.name in (fname, "com.apple.jetsamproperties.V53.plist"):
            continue
        od = plistlib.loads(p.read_bytes())
        if od.get("Disabled") is True:
            continue
        oms = od.get("MachServices")
        if isinstance(oms, dict):
            ov = ak_svcs & set(oms.keys())
            assert not ov, f"akd MachService collision with {{d.name}}/{{p.name}}: {{sorted(ov)}}"

dst = ld_dir / fname
dst.write_bytes(sanitized)
os.chmod(dst, 0o644)
total_ld = len(list(ld_dir.glob("*.plist")))
print(f"  akd sanitized on-demand staged OK (total LaunchDaemons={{total_ld}}, kept={{rep['mach_services_kept']}} MachServices, 0 collisions, RunAtLoad={{rep['run_at_load']}})")
PYAK

# 3a-1b4b. Restore & sanitize stock 23G90 Tier-1 non-SEP iCloud LaunchDaemons
# (cloudd, bird, cloudphotod, SecureBackupDaemon/sbd, ckdiscretionaryd)
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE" "$RO_BB_RE" "$RO_BASE/repo/userland/apfs-work/apfs-tool" "$SYNC/scripts/pack" <<'PYICLOUD'
import os, plistlib, subprocess, sys
from pathlib import Path

stage = Path(sys.argv[1])
ro_bb_re = Path(sys.argv[2])
apfs_tool = Path(sys.argv[3])
sys.path.insert(0, sys.argv[4])
import sysopt_rootfs_patch as srp  # noqa: E402

ld_dir = stage / "LaunchDaemons"
la_dir = stage / "LaunchAngels"
dmg = ro_bb_re / "dmg/rootfs_out/094-95416-090.dmg"
env = dict(os.environ, APFS_TOOL_VOLUME="0")

for fname in (
    "com.apple.cloudd.plist",
    "com.apple.bird.plist",
    "com.apple.cloudphotod.plist",
    "com.apple.SecureBackupDaemon.plist",
    "com.apple.ckdiscretionaryd.plist",
    "com.apple.syncdefaultsd.plist",
    "com.apple.gamed.plist",
):
    cached = ro_bb_re / "extracted" / fname
    if cached.is_file():
        raw = cached.read_bytes()
    else:
        assert dmg.is_file(), f"Missing {{cached}} and {{dmg}}"
        r = subprocess.run([str(apfs_tool), "cat", str(dmg), f"/System/Library/LaunchDaemons/{{fname}}"],
                           capture_output=True, env=env, check=True)
        raw = r.stdout
    sanitized, rep = srp.patch_icloud_tier1_daemon_plist(raw)
    kept_svcs = set(rep["kept_services"])
    for d in (ld_dir, la_dir):
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.plist")):
            if p.name in (fname, "com.redwood.xpc-sink.plist", "com.apple.jetsamproperties.V53.plist"):
                continue
            od = plistlib.loads(p.read_bytes())
            if od.get("Disabled") is True:
                continue
            oms = od.get("MachServices")
            if isinstance(oms, dict):
                ov = kept_svcs & set(oms.keys())
                assert not ov, f"{{fname}} MachService collision with {{d.name}}/{{p.name}}: {{sorted(ov)}}"
    dst = ld_dir / fname
    dst.write_bytes(sanitized)
    os.chmod(dst, 0o644)
    print(f"  {{rep['label']}} sanitized on-demand staged OK (kept={{len(rep['kept_services'])}}, dropped={{len(rep['dropped_services'])}}, 0 collisions)")
PYICLOUD

# 3a-1b5. Restore & sanitize stock 23G90 com.apple.passd.plist (v58 #883: minimal on-demand App Store payment sheet only, 0 cloud-store/aps/alloy/nf-events, 0 collisions)
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE" "$RO_BB_RE" "$RO_BASE/repo/userland/apfs-work/apfs-tool" <<'PYPASSD'
import copy, os, plistlib, subprocess, sys
from pathlib import Path

stage = Path(sys.argv[1])
ro_bb_re = Path(sys.argv[2])
apfs_tool = Path(sys.argv[3])
ld_dir = stage / "LaunchDaemons"
la_dir = stage / "LaunchAngels"
fname = "com.apple.passd.plist"
cached = ro_bb_re / "extracted" / fname
dmg = ro_bb_re / "dmg/rootfs_out/094-95416-090.dmg"
if cached.is_file():
    raw = cached.read_bytes()
else:
    assert dmg.is_file(), f"Missing {{cached}} and {{dmg}}"
    env = dict(os.environ, APFS_TOOL_VOLUME="0")
    r = subprocess.run([str(apfs_tool), "cat", str(dmg), f"/System/Library/LaunchDaemons/{{fname}}"], capture_output=True, env=env, check=True)
    raw = r.stdout

allowed = (
    "com.apple.passd.in-app-payment",
    "com.apple.passd.payment",
    "com.apple.passd.library",
    "com.apple.passd.assertions",
)
forbidden_tokens = ("cloud-store", ".aps", "alloy", "nf-events", "usernotifications.delegate")
orig = plistlib.loads(raw)
assert isinstance(orig, dict) and orig.get("Label") == "com.apple.passd", "Unexpected passd plist"
orig_ms = orig.get("MachServices")
assert isinstance(orig_ms, dict) and all(s in orig_ms for s in allowed), "Missing required passd MachServices"

patched = copy.deepcopy(orig)
for k in ("Disabled", "LaunchEvents", "PublishesEvents", "BackgroundTasks"):
    patched.pop(k, None)
patched["MachServices"] = {{svc: True for svc in allowed}}
patched["RunAtLoad"] = False
patched["KeepAlive"] = False
patched["EnablePressuredExit"] = True
patched["EnableTransactions"] = True
patched["ThrottleInterval"] = 60
patched["ExitTimeOut"] = 5
patched["StandardOutPath"] = "/dev/null"
patched["StandardErrorPath"] = "/dev/null"
patched["UserName"] = str(patched.get("UserName") or "mobile")

sanitized = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
chk = plistlib.loads(sanitized)
assert chk["Label"] == "com.apple.passd"
assert chk["RunAtLoad"] is False and chk["KeepAlive"] is False and chk["EnablePressuredExit"] is True
assert set(chk["MachServices"].keys()) == set(allowed)
assert all(not any(tok in s.lower() for tok in forbidden_tokens) for s in chk["MachServices"])

passd_svcs = set(allowed)
for d in (ld_dir, la_dir):
    if not d.is_dir():
        continue
    for p in sorted(d.glob("*.plist")):
        if p.name in (fname, "com.apple.jetsamproperties.V53.plist"):
            continue
        od = plistlib.loads(p.read_bytes())
        if od.get("Disabled") is True:
            continue
        oms = od.get("MachServices")
        if isinstance(oms, dict):
            ov = passd_svcs & set(oms.keys())
            assert not ov, f"passd MachService collision with {{d.name}}/{{p.name}}: {{sorted(ov)}}"

dst = ld_dir / fname
dst.write_bytes(sanitized)
os.chmod(dst, 0o644)
total_ld = len(list(ld_dir.glob("*.plist")))
print(f"  passd sanitized minimal on-demand staged OK (total LaunchDaemons={{total_ld}}, kept={{len(allowed)}}/{{len(orig_ms)}} MachServices, 0 collisions, RunAtLoad=False, KeepAlive=False, EnablePressuredExit=True)")
PYPASSD

# 3a-1b6. Wave-93: Restore & sanitize stock 23G90 com.apple.CallHistorySyncHelper.plist
#         (strict on-demand local CallHistoryDB owner for FaceTime/Phone Recents; drops .aps/pairedsync/LaunchEvents, 0 collisions)
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE" "$RO_BB_RE" "$RO_BASE/repo/userland/apfs-work/apfs-tool" <<'PYCALLHIST'
import copy, os, plistlib, subprocess, sys
from pathlib import Path

stage = Path(sys.argv[1])
ro_bb_re = Path(sys.argv[2])
apfs_tool = Path(sys.argv[3])
ld_dir = stage / "LaunchDaemons"
la_dir = stage / "LaunchAngels"
fname = "com.apple.CallHistorySyncHelper.plist"
cached = ro_bb_re / "extracted" / fname
dmg = ro_bb_re / "dmg/rootfs_out/094-95416-090.dmg"
if cached.is_file():
    raw = cached.read_bytes()
else:
    assert dmg.is_file(), f"Missing {{cached}} and {{dmg}}"
    env = dict(os.environ, APFS_TOOL_VOLUME="0")
    r = subprocess.run([str(apfs_tool), "cat", str(dmg), f"/System/Library/LaunchDaemons/{{fname}}"], capture_output=True, env=env, check=True)
    raw = r.stdout

allowed = ("com.apple.CallHistorySyncHelper",)
forbidden_tokens = (".aps", "pairedsync")
orig = plistlib.loads(raw)
assert isinstance(orig, dict) and orig.get("Label") == "com.apple.CallHistorySyncHelper", "Unexpected CallHistorySyncHelper plist"
orig_ms = orig.get("MachServices")
assert isinstance(orig_ms, dict) and all(s in orig_ms for s in allowed), "Missing required CallHistorySyncHelper MachService"

patched = copy.deepcopy(orig)
for k in ("Disabled", "LaunchEvents", "PublishesEvents", "BackgroundTasks"):
    patched.pop(k, None)
patched["MachServices"] = {{svc: True for svc in allowed}}
patched["RunAtLoad"] = False
patched["KeepAlive"] = False
patched["EnablePressuredExit"] = True
patched["EnableTransactions"] = True
patched["ThrottleInterval"] = 60
patched["ExitTimeOut"] = 5
patched["StandardOutPath"] = "/dev/null"
patched["StandardErrorPath"] = "/dev/null"
patched["UserName"] = str(patched.get("UserName") or "mobile")

sanitized = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
chk = plistlib.loads(sanitized)
assert chk["Label"] == "com.apple.CallHistorySyncHelper"
assert chk["RunAtLoad"] is False and chk["KeepAlive"] is False and chk["EnablePressuredExit"] is True and chk["EnableTransactions"] is True
assert set(chk["MachServices"].keys()) == set(allowed)
assert all(not any(tok in s.lower() for tok in forbidden_tokens) for s in chk["MachServices"])

ch_svcs = set(allowed)
for d in (ld_dir, la_dir):
    if not d.is_dir():
        continue
    for p in sorted(d.glob("*.plist")):
        if p.name in (fname, "com.redwood.xpc-sink.plist", "com.apple.jetsamproperties.V53.plist"):
            continue
        od = plistlib.loads(p.read_bytes())
        if od.get("Disabled") is True:
            continue
        oms = od.get("MachServices")
        if isinstance(oms, dict):
            ov = ch_svcs & set(oms.keys())
            assert not ov, f"CallHistorySyncHelper MachService collision with {{d.name}}/{{p.name}}: {{sorted(ov)}}"

dst = ld_dir / fname
dst.write_bytes(sanitized)
os.chmod(dst, 0o644)
total_ld = len(list(ld_dir.glob("*.plist")))
print(f"  CallHistorySyncHelper sanitized on-demand staged OK (total LaunchDaemons={{total_ld}}, kept={{len(allowed)}}/{{len(orig_ms)}} MachService, 0 collisions, RunAtLoad=False, KeepAlive=False, EnablePressuredExit=True)")
PYCALLHIST

# 3a-1b7. Wave-95 (P3-8h/i/j): Restore & sanitize 11 stock 23G90 system-app LaunchDaemons strictly on-demand
#         (Watch gallery: nanotimekitcompaniond/nanoprefsyncd; Tips/Books/Games: tipsd/bookassetd/bookdatastored/gamesaved;
#          Reminders/Home/FindMy non-SEP: remindd/homed/findmydeviced/fmflocatord/searchpartyd; 0 push/BT/wake LaunchEvents, 0 collisions)
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE" "$RO_BB_RE" "$RO_BASE/repo/userland/apfs-work/apfs-tool" "$SYNC/scripts/pack" <<'PYAPPDAEMONS'
import os, plistlib, subprocess, sys
from pathlib import Path

stage = Path(sys.argv[1])
ro_bb_re = Path(sys.argv[2])
apfs_tool = Path(sys.argv[3])
sys.path.insert(0, sys.argv[4])
import sysopt_rootfs_patch as srp  # noqa: E402

ld_dir = stage / "LaunchDaemons"
la_dir = stage / "LaunchAngels"
dmg = ro_bb_re / "dmg/rootfs_out/094-95416-090.dmg"
env = dict(os.environ, APFS_TOOL_VOLUME="0")

def read_stock_plist(fname: str) -> bytes:
    cached = ro_bb_re / "extracted" / fname
    if cached.is_file():
        return cached.read_bytes()
    assert dmg.is_file(), f"Missing {{cached}} and {{dmg}}"
    r = subprocess.run(
        [str(apfs_tool), "cat", str(dmg), f"/System/Library/LaunchDaemons/{{fname}}"],
        capture_output=True, env=env, check=True,
    )
    return r.stdout

def check_no_collisions(fname: str, kept_svcs: set[str]) -> None:
    for d in (ld_dir, la_dir):
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.plist")):
            if p.name in (fname, "com.redwood.xpc-sink.plist", "com.apple.jetsamproperties.V53.plist"):
                continue
            od = plistlib.loads(p.read_bytes())
            if od.get("Disabled") is True:
                continue
            oms = od.get("MachServices")
            if isinstance(oms, dict):
                ov = kept_svcs & set(oms.keys())
                assert not ov, f"{{fname}} MachService collision with {{d.name}}/{{p.name}}: {{sorted(ov)}}"

for fname in srp.STOCK_ONDEMAND_APP_DAEMON_FILES:
    raw = read_stock_plist(fname)
    sanitized, rep = srp.patch_stock_ondemand_app_daemon_plist(raw)
    check_no_collisions(fname, set(rep["kept_services"]))
    dst = ld_dir / fname
    dst.write_bytes(sanitized)
    os.chmod(dst, 0o644)
    print(f"  {{rep['label']}} sanitized on-demand staged OK (kept={{len(rep['kept_services'])}}, dropped={{len(rep['dropped_services'])}}, 0 collisions)")

# Also refresh stock 23G90 com.apple.homed.plist (sanitized strictly on-demand, local HomeKit/Matter XPC only)
hm_raw = read_stock_plist("com.apple.homed.plist")
hm_san, hm_rep = srp.patch_homed_plist(hm_raw)
check_no_collisions("com.apple.homed.plist", set(hm_rep["kept_services"]))
hm_dst = ld_dir / "com.apple.homed.plist"
hm_dst.write_bytes(hm_san)
os.chmod(hm_dst, 0o644)
print(f"  com.apple.homed sanitized on-demand staged OK (kept={{hm_rep['mach_services_kept']}}, 0 collisions)")
PYAPPDAEMONS

# 3a-1c. Default-on P0 audiomxd anonymous XPC stub dylib (eliminates 5,421/s endpointmanager.xpc storm & audiomxd SIGTRAP)
if [ -n "{audiomxd_remote_str}" ]; then
  test -s "{audiomxd_remote_str}"
  if [ -n "{audiomxd_sha_str}" ]; then
    test "$(sha256sum "{audiomxd_remote_str}" | awk '{{print $1}}')" = "{audiomxd_sha_str}"
  fi
  file "{audiomxd_remote_str}" | grep -q "arm64e (caps: PAC00)"
  "$CODESIGN" -v "{audiomxd_remote_str}"
  ! "$OTOOL_BIN" -L "{audiomxd_remote_str}" | grep -q "PrivateFrameworks"
  install -m 0755 "{audiomxd_remote_str}" "$STAGE/lib/libredwood26_audiomxd.dylib"
  echo "  [AUDIOMXD-P0] staged override libredwood26_audiomxd.dylib ($(stat -c%s "$STAGE/lib/libredwood26_audiomxd.dylib") B, sha256={audiomxd_sha_str[:16]}...)"
else
  install -m 0755 "$BIN_OUT/libredwood26_audiomxd.dylib" "$STAGE/lib/libredwood26_audiomxd.dylib"
  echo "  [AUDIOMXD-P0] staged source-built libredwood26_audiomxd.dylib ($(stat -c%s "$STAGE/lib/libredwood26_audiomxd.dylib") B, sha256=$(sha256sum "$STAGE/lib/libredwood26_audiomxd.dylib" | awk '{{print $1}}' | cut -c1-16)...)"
fi

# 3a-2. Idempotently wire FileProvider + RunningBoard + Baseband + audiomxd dylibs in etc/inject.conf and usermanagerd --init in etc/rc
python3 - "$STAGE/etc/inject.conf" "$STAGE/etc/rc" <<'PYFP'
import sys
from pathlib import Path

ic_p = Path(sys.argv[1])
ic_txt = ic_p.read_text(encoding="utf-8").strip()
old_fp_entry_v3 = (
    "/redwood/lib/libredwood26_fp.dylib fileproviderd LocalStorageFileProvider "
    "runningboardd SharingUIService SharingViewService QuickLookUIExtension Preview"
)
old_fp_entry_v4 = old_fp_entry_v3 + " VoiceMemos"
old_fp_entry_v5 = old_fp_entry_v4 + " com.apple.MobileInstallationHelperService installd installcoordinationd"
old_fp_entry_v6 = old_fp_entry_v5 + " com.apple.DocumentManager.Service"
old_fp_entry_v2 = "/redwood/lib/libredwood26_fp.dylib fileproviderd runningboardd"
old_fp_entry_v1 = "/redwood/lib/libredwood26_fp.dylib fileproviderd"
fp_entry = old_fp_entry_v6 + " assetsd"
bb_entry = "/redwood/lib/libredwood26_bb.dylib CommCenter abm-helper"
amx_entry = "/redwood/lib/libredwood26_audiomxd.dylib audiomxd"
old_settings_entry = "/redwood/lib/libredwood26_settings.dylib Preferences"
settings_entry_v29 = "/redwood/lib/libredwood26_settings.dylib Preferences Passwords"
old_t112_entry = "/redwood/lib/libredwood26_t112.dylib SpringBoard"
t112_entry_sp = "/redwood/lib/libredwood26_t112.dylib SpringBoard Spotlight"
if t112_entry_sp not in ic_txt:
    if old_t112_entry in ic_txt:
        ic_txt = ic_txt.replace(old_t112_entry, t112_entry_sp, 1)
    else:
        ic_txt = ic_txt + " ; " + t112_entry_sp
if settings_entry_v29 not in ic_txt:
    if old_settings_entry in ic_txt:
        ic_txt = ic_txt.replace(old_settings_entry, settings_entry_v29, 1)
    else:
        ic_txt = ic_txt + " ; " + settings_entry_v29
if fp_entry not in ic_txt:
    if old_fp_entry_v6 in ic_txt:
        ic_txt = ic_txt.replace(old_fp_entry_v6, fp_entry, 1)
    elif old_fp_entry_v5 in ic_txt:
        ic_txt = ic_txt.replace(old_fp_entry_v5, fp_entry, 1)
    elif old_fp_entry_v4 in ic_txt:
        ic_txt = ic_txt.replace(old_fp_entry_v4, fp_entry, 1)
    elif old_fp_entry_v3 in ic_txt:
        ic_txt = ic_txt.replace(old_fp_entry_v3, fp_entry, 1)
    elif old_fp_entry_v2 in ic_txt:
        ic_txt = ic_txt.replace(old_fp_entry_v2, fp_entry, 1)
    elif old_fp_entry_v1 in ic_txt:
        ic_txt = ic_txt.replace(old_fp_entry_v1, fp_entry, 1)
    else:
        ic_txt = ic_txt + " ; " + fp_entry
if bb_entry not in ic_txt:
    ic_txt = ic_txt + " ; " + bb_entry
if amx_entry not in ic_txt:
    ic_txt = ic_txt + " ; " + amx_entry
assert amx_entry in ic_txt
assert ic_txt.count("/redwood/lib/libredwood26_audiomxd.dylib") == 1
old_store_entry_v1 = (
    "/redwood/lib/libredwood26_store.dylib Weather WeatherWidget weatherd "
    "AppStore appstored amsaccountsd amsengagementd storekitd itunesstored jetpackassetd accountsd appleaccountd akd mobileactivationd Maps"
)
old_store_entry_v2 = old_store_entry_v1 + " Preferences"
store_entry = old_store_entry_v2 + " passd"
store_entry_w21 = store_entry + " itunescloudd"
store_entry_w22 = store_entry_w21 + " amsondevicestoraged adprivacyd promotedcontentd absd"
store_entry_w31 = store_entry_w22 + " installd installcoordinationd"
store_entry_w32 = store_entry_w31 + " cdpd"
store_entry_w33 = store_entry_w32 + " cloudd bird cloudphotod dataaccessd calaccessd"
store_entry_w34 = store_entry_w33 + " com.apple.sbd ProtectedCloudKeySyncing"
store_entry_w35 = store_entry_w34 + " apsd"
store_entry_w36 = store_entry_w35 + " ind familycircled"
store_entry_w37 = store_entry_w36 + " syncdefaultsd gamed"
store_entry_w38 = store_entry_w37 + " icloudmailagent"
store_entry_w39 = store_entry_w38 + " mstreamd"
store_entry_w40 = store_entry_w39 + " identityservicesd"
store_entry_w41 = store_entry_w40 + " Games Podcasts Books bookassetd remindd homed findmylocated findmydeviced fmflocatord FindMy searchpartyd"
bio_entry = (
    "/redwood/lib/libredwood26_bio.dylib AppStore Passwords Preferences "
    "appstored amsaccountsd amsengagementd storekitd itunesstored"
)
ne_entry = "/redwood/lib/libredwood26_ne.dylib nehelper"
avc_entry = "/redwood/lib/libredwood26_avc.dylib avconferenced"
if store_entry_w41 not in ic_txt:
    if store_entry_w40 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w40, store_entry_w41, 1)
    elif store_entry_w39 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w39, store_entry_w41, 1)
    elif store_entry_w38 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w38, store_entry_w41, 1)
    elif store_entry_w37 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w37, store_entry_w41, 1)
    elif store_entry_w36 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w36, store_entry_w41, 1)
    elif store_entry_w35 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w35, store_entry_w41, 1)
    elif store_entry_w34 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w34, store_entry_w41, 1)
    elif store_entry_w33 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w33, store_entry_w41, 1)
    elif store_entry_w32 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w32, store_entry_w41, 1)
    elif store_entry_w31 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w31, store_entry_w41, 1)
    elif store_entry_w22 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w22, store_entry_w41, 1)
    elif store_entry_w21 in ic_txt:
        ic_txt = ic_txt.replace(store_entry_w21, store_entry_w41, 1)
    elif store_entry in ic_txt:
        ic_txt = ic_txt.replace(store_entry, store_entry_w41, 1)
    elif old_store_entry_v2 in ic_txt:
        ic_txt = ic_txt.replace(old_store_entry_v2, store_entry_w41, 1)
    elif old_store_entry_v1 in ic_txt:
        ic_txt = ic_txt.replace(old_store_entry_v1, store_entry_w41, 1)
    else:
        ic_txt = ic_txt + " ; " + store_entry_w41
if bio_entry not in ic_txt:
    ic_txt = ic_txt + " ; " + bio_entry
if ne_entry not in ic_txt:
    ic_txt = ic_txt + " ; " + ne_entry
if avc_entry not in ic_txt:
    ic_txt = ic_txt + " ; " + avc_entry
assert settings_entry_v29 in ic_txt
assert t112_entry_sp in ic_txt
assert ic_txt.count("/redwood/lib/libredwood26_t112.dylib") == 1
assert ic_txt.count("/redwood/lib/libredwood26_settings.dylib") == 1
assert fp_entry in ic_txt
assert bb_entry in ic_txt
assert store_entry in ic_txt
assert store_entry_w21 in ic_txt
assert store_entry_w22 in ic_txt
assert store_entry_w31 in ic_txt
assert store_entry_w32 in ic_txt
assert store_entry_w33 in ic_txt
assert store_entry_w34 in ic_txt
assert store_entry_w35 in ic_txt
assert store_entry_w36 in ic_txt
assert store_entry_w37 in ic_txt
assert store_entry_w38 in ic_txt
assert store_entry_w39 in ic_txt
assert store_entry_w40 in ic_txt
assert store_entry_w41 in ic_txt
assert bio_entry in ic_txt
assert ne_entry in ic_txt
assert avc_entry in ic_txt
assert ic_txt.count("/redwood/lib/libredwood26_fp.dylib") == 1
assert ic_txt.count("/redwood/lib/libredwood26_bb.dylib") == 1
assert ic_txt.count("/redwood/lib/libredwood26_store.dylib") == 1
assert ic_txt.count("/redwood/lib/libredwood26_bio.dylib") == 1
assert ic_txt.count("/redwood/lib/libredwood26_ne.dylib") == 1
assert ic_txt.count("/redwood/lib/libredwood26_avc.dylib") == 1
assert len(ic_txt) < 4000, f"inject.conf too long: {{len(ic_txt)}} >= 4000 B"
ic_p.write_text(ic_txt + "\n", encoding="utf-8")
print(f"  etc/inject.conf updated OK ({{len(ic_txt)}} B stripped / {{len(ic_txt)+1}} B with LF < 4000 B)")

rc_p = Path(sys.argv[2])
rc_txt = rc_p.read_text(encoding="utf-8")
um_line_legacy = "/usr/libexec/usermanagerd --init"
um_line = "/usr/libexec/usermanagerd --init >> /tmp/umd_init.log"
hot_line = "/redwood/bin/hotd --patch-clocks-only"
exec_line = "exec /sbin/launchd.ios"
# Remove legacy pre-launchd sapd line if present (sapd-ios now runs under launchd via com.redwood.sapd.plist)
rc_txt = rc_txt.replace("/private/var/hakios_sapd/sapd-ios >> /private/var/sapd.log &\n", "")
if um_line not in rc_txt:
    if um_line_legacy + "\n" in rc_txt:
        rc_txt = rc_txt.replace(um_line_legacy + "\n", um_line + "\n", 1)
    else:
        assert hot_line in rc_txt and exec_line in rc_txt, f"Unexpected etc/rc layout: {{rc_txt!r}}"
        rc_txt = rc_txt.replace(hot_line + "\n", hot_line + "\n" + um_line + "\n", 1)
i_hot = rc_txt.find(hot_line)
i_um = rc_txt.find(um_line)
i_exec = rc_txt.find(exec_line)
assert 0 <= i_hot < i_um < i_exec, f"Bad etc/rc ordering: hot={{i_hot}} um={{i_um}} exec={{i_exec}}"
rc_p.write_text(rc_txt, encoding="utf-8")
print(f"  etc/rc updated OK (hot@{{i_hot}} < usermanagerd@{{i_um}} < exec@{{i_exec}}; sapd via LaunchDaemon)")
PYFP

# 3b. Wave-2/3 LaunchDaemons (bluetoothd on-demand + 8GB Jetsam V53 incl. cam3ad 256MB & MapKit Daemon)
python3 "$SYNC/scripts/pack/sysopt_rootfs_patch.py" \
  --launch-daemons-dir "$STAGE/LaunchDaemons" \
  --bt-mode on-demand > "$PACK/sysopt_rootfs_patch_report.json"

# 3b-1. Wave-30 + Wave-34 safe xpc-sink failed-lookup reduction (70 ownerless absent-daemon ImmediateReject services, <=128 cap)
#       + /redwood/bin/jb-boot.sh persistent stamp fast-path (0 redundant /var/jb boot forks on steady-state reboot)
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE" '{xpc_sink_w30_json}' '{xpc_sink_forbid_exact_json}' '{xpc_sink_forbid_sub_json}' '{xpc_sink_statuskit_json}' <<'PYXPC'
import copy, json, os, plistlib, sys
from pathlib import Path

stage = Path(sys.argv[1])
w30_svcs = json.loads(sys.argv[2])
forbid_exact = set(json.loads(sys.argv[3]))
forbid_sub = tuple(json.loads(sys.argv[4]))
sk_held_only = set(json.loads(sys.argv[5]))
max_svcs = 128

def is_forbid(svc: str) -> bool:
    if svc in forbid_exact:
        return True
    low = svc.lower()
    if low.endswith(".aps") or low.endswith("-idswake"):
        return True
    return any(tok in low for tok in forbid_sub)

active_ms = set()
for sub in ("LaunchDaemons", "LaunchAngels"):
    d = stage / sub
    if not d.is_dir():
        continue
    for pf in sorted(d.glob("*.plist")):
        if pf.name in ("com.redwood.xpc-sink.plist", "com.apple.jetsamproperties.V53.plist"):
            continue
        try:
            doc = plistlib.loads(pf.read_bytes())
        except Exception:
            continue
        if not isinstance(doc, dict) or doc.get("Disabled") is True:
            continue
        ms = doc.get("MachServices")
        if isinstance(ms, dict):
            active_ms.update(ms.keys())

sink_p = stage / "LaunchDaemons/com.redwood.xpc-sink.plist"
if sink_p.is_file():
    orig = plistlib.loads(sink_p.read_bytes())
    assert orig.get("Label") == "com.redwood.xpc-sink"
    patched = copy.deepcopy(orig)
    ms = dict(patched.get("MachServices") or {{}})
    imm = set(patched.get("ImmediateRejectServices") or [])
    # Stage 2B / Wave 101: remove any pre-existing sink entry now served by an active daemon or newly forbidden
    un_sunk = sorted((set(ms.keys()) & active_ms) | set(s for s in ms.keys() if is_forbid(s)))
    for svc in un_sunk:
        ms.pop(svc, None)
        imm.discard(svc)
    added = 0
    for svc in sorted(sk_held_only):
        imm.discard(svc)
        if svc not in active_ms and svc not in ms:
            assert len(ms) < max_svcs, f"xpc-sink exceeds {{max_svcs}}"
            ms[svc] = True
            added += 1
    skipped = []
    for svc in w30_svcs:
        assert not is_forbid(svc) and svc not in sk_held_only, f"Forbidden xpc-sink candidate: {{svc}}"
        if svc in active_ms:
            skipped.append(svc)
            continue
        if svc not in ms:
            assert len(ms) < max_svcs, f"xpc-sink exceeds {{max_svcs}}"
            ms[svc] = True
            added += 1
        imm.add(svc)
    assert len(ms) <= max_svcs and imm.issubset(set(ms.keys())) and not (imm & sk_held_only)
    assert not (set(ms.keys()) & active_ms)
    patched["MachServices"] = ms
    patched["ImmediateRejectServices"] = sorted(imm)
    sink_p.write_bytes(plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True))
    os.chmod(sink_p, 0o644)
    print(f"  xpc-sink Wave-30 patched OK (total={{len(ms)}}/{{max_svcs}}, imm={{len(imm)}}, added={{added}}, skipped_active={{len(skipped)}})")
PYXPC

if [ -f "$STAGE/bin/jb-boot.sh" ]; then
  PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE/bin/jb-boot.sh" <<'PYJB'
import os, sys
from pathlib import Path

p = Path(sys.argv[1])
text = p.read_text(encoding="utf-8").replace("\r\n", "\n")
marker = "# WAVE30_JB_BOOT_STAMP_FASTPATH"
if marker not in text:
    s_anc = "# 1. Heal dpkg/status before AND after virtual 'firmware' package refresh.\n"
    e_anc = 'echo "[jb-boot] $JB_ROOT ready (dpkg/apt/TweakInject)"\n'
    i0 = text.find(s_anc)
    i1 = text.find(e_anc)
    assert 0 <= i0 < i1, "Unexpected jb-boot.sh anchors"
    i1_end = i1 + len(e_anc)
    indented = "\n".join(("    " + ln if ln else "") for ln in text[i0:i1_end].rstrip("\n").split("\n"))
    fast = (
        marker + "\n"
        'JB_BOOT_STAMP="${{JB_BOOT_STAMP:-$JB_ROOT/var/lib/jb-boot-v30.stamp}}"\n'
        'jb_boot_fastpath_ready() {{\n'
        '    [ "${{JB_BOOT_FORCE_FULL:-0}}" != "1" ] || return 1\n'
        '    [ -f "$JB_BOOT_STAMP" ] || return 1\n'
        '    [ -f "$JB_ROOT/Library/dpkg/status" ] || return 1\n'
        '    [ ! -L "$JB_ROOT/Library/dpkg/status" ] || return 1\n'
        '    [ ! "$JB_ROOT/Library/dpkg/status" -nt "$JB_BOOT_STAMP" ] || return 1\n'
        '    if [ -f "$JB_ROOT/etc/master.passwd" ]; then\n'
        '        [ -f "$JB_ROOT/etc/spwd.db" ] || return 1\n'
        '        [ ! "$JB_ROOT/etc/master.passwd" -nt "$JB_ROOT/etc/spwd.db" ] || return 1\n'
        '    fi\n'
        '    [ -d "$JB_ROOT/var/run" ] && [ -d "$JB_ROOT/var/log" ] && [ -d "$JB_ROOT/var/empty" ] && \\\n'
        '    [ -d "$JB_ROOT/var/root/.ssh" ] && [ -d "$JB_ROOT/var/mobile/Library/Caches" ] && \\\n'
        '    [ -d "$JB_ROOT/var/lib/apt/sileolists/partial" ] && [ -d "$JB_ROOT/var/cache/apt/archives/partial" ] && \\\n'
        '    [ -d "$JB_ROOT/tmp" ] && [ -d "$MOBILE_TMP" ]\n'
        '}}\n'
        '\n'
        'if jb_boot_fastpath_ready; then\n'
        '    echo "ok" > "$JB_ROOT/var/run/.prep_done"\n'
        '    echo "[jb-boot] $JB_ROOT fast-path ready (stamp valid, 0 redundant forks)"\n'
        'else\n'
        + indented + "\n"
        '    mkdir -p "$JB_ROOT/var/lib" 2>/dev/null || true\n'
        '    : > "$JB_BOOT_STAMP" 2>/dev/null || true\n'
        'fi\n'
    )
    out = text[:i0] + fast + text[i1_end:]
    assert "\r" not in out
    p.write_bytes(out.encode("utf-8"))
    os.chmod(p, 0o755)
    print(f"  jb-boot.sh Wave-30 stamp fast-path installed OK ({{len(out)}} B)")
PYJB
  sh -n "$STAGE/bin/jb-boot.sh"
fi

python3 "$SYNC/scripts/pack/sysopt_rootfs_patch.py" \
  --launch-daemons-dir "$STAGE/LaunchDaemons" \
  --verify-only > /dev/null

# 3b-2. Wave-6 non-iOS variant LaunchDaemons pruning & security boundaries audit (when present)
if [ -f "$SYNC/scripts/pack/sanitize_security_daemons.py" ]; then
  PYTHONDONTWRITEBYTECODE=1 python3 - "$SYNC" "$STAGE/LaunchDaemons" <<'PYSEC'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from scripts.pack.sanitize_security_daemons import (
    sanitize_launch_daemons_dir,
    assert_security_daemons_audit_ok,
)
sec_ld_report = sanitize_launch_daemons_dir(Path(sys.argv[2]), apply=True)
assert_security_daemons_audit_ok(sec_ld_report)
print("  sanitize_security_daemons OK:", sec_ld_report.get("pruned"), sec_ld_report.get("boundaries_ok"))
PYSEC
fi

# 3c. GPU Phase G5..G9 ({gpu_tier} PAC00) read-only copy from /root/hakios-nx789j-gpu/out
TURNIP_SRC="{turnip_remote_path}"
METAL_SRC="{metal_remote_path}"
test "$(sha256sum "$TURNIP_SRC" | awk '{{print $1}}')" = "{turnip_expected_sha}"
test "$(sha256sum "$METAL_SRC" | awk '{{print $1}}')" = "{metal_expected_sha}"
file "$TURNIP_SRC" | grep -q "arm64e (caps: PAC00)"
file "$METAL_SRC" | grep -q "arm64e (caps: PAC00)"
"$CODESIGN" -v "$TURNIP_SRC"
"$CODESIGN" -v "$METAL_SRC"
install -m 0755 "$TURNIP_SRC" "$STAGE/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib"
install -m 0755 "$METAL_SRC" "$STAGE/lib/RedwoodMetal.bundle/RedwoodMetal"
if [ -n "{nativemetal_remote_str}" ]; then
  NM_DYLIB_SRC="{nativemetal_remote_str}"
  test "$(sha256sum "$NM_DYLIB_SRC" | awk '{{print $1}}')" = "{nativemetal_sha_str}"
  file "$NM_DYLIB_SRC" | grep -q "arm64e (caps: PAC00)"
  "$CODESIGN" -v "$NM_DYLIB_SRC"
  install -m 0755 "$NM_DYLIB_SRC" "$STAGE/lib/RedwoodMetal.bundle/libNativeMetalA830.dylib"
  "$CODESIGN" -v "$STAGE/lib/RedwoodMetal.bundle/libNativeMetalA830.dylib"
  echo "  libNativeMetalA830.dylib installed into RedwoodMetal.bundle OK"
fi
test -L "$STAGE/share/gpu2/libvulkan_freedreno.dylib"
VKTEST_W25="/root/hakios-nx789j-gpu/out/vktest_w25"
VKTEST_W25_SHA="fc563075e096f2522cd028868896083c282282c52871b0a24db7764a80358bda"
if [ -f "$VKTEST_W25" ] && [ "$(sha256sum "$VKTEST_W25" | awk '{{print $1}}')" = "$VKTEST_W25_SHA" ]; then
  file "$VKTEST_W25" | grep -q "arm64e (caps: PAC00)"
  "$CODESIGN" -v "$VKTEST_W25"
  install -m 0755 "$VKTEST_W25" "$STAGE/bin/vktest"
  "$CODESIGN" -v "$STAGE/bin/vktest"
  echo "  vktest_w25 (0 sleep(5), Part5 CCU subpass dep, 2-line COM6) installed OK"
fi

# 3d. Strict POST-OVERLAY audit of ALL immutable assets + Jetsam + bluetoothd
test "$(sha256sum "$STAGE/fw/spectra_golden_p3.bin" | awk '{{print $1}}')" = "{EXPECTED_SPG3_SHA}"
test "$(sha256sum "$STAGE/fw/spectra_mfnr_p5.spg4.z" | awk '{{print $1}}')" = "{EXPECTED_SPG4Z_SHA}"
test "$(sha256sum "$STAGE/LaunchDaemons/com.redwood.cam3ad.plist" | awk '{{print $1}}')" = "{EXPECTED_CAM3AD_PLIST_SHA}"
test "$(sha256sum "$STAGE/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib" | awk '{{print $1}}')" = "{turnip_expected_sha}"
test "$(sha256sum "$STAGE/lib/RedwoodMetal.bundle/RedwoodMetal" | awk '{{print $1}}')" = "{metal_expected_sha}"
"$CODESIGN" -v "$STAGE/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib"
"$CODESIGN" -v "$STAGE/lib/RedwoodMetal.bundle/RedwoodMetal"
"$CODESIGN" -v "$STAGE/lib/libredwood-vt.dylib"
test -L "$STAGE/videodecoders/H8.videodecoder"
test -L "$STAGE/videoencoders/HEVCH9.videoencoder"
"$CODESIGN" -v "$STAGE/lib/libredwood26_bb.dylib"
"$CODESIGN" -v "$STAGE/lib/libredwood26_chrono.dylib"
"$CODESIGN" -v "$STAGE/lib/libredwood26_t112.dylib"
"$CODESIGN" -v "$STAGE/lib/libredwood26_settings.dylib"
"$CODESIGN" -v "$STAGE/lib/libredwood26_poster.dylib"
"$CODESIGN" -v "$STAGE/lib/libredwood26_store.dylib"
"$CODESIGN" -v "$STAGE/lib/libredwood26_bio.dylib"
"$CODESIGN" -v "$STAGE/lib/libredwood26_ne.dylib"
"$CODESIGN" -v "$STAGE/lib/libredwood26_avc.dylib"
"$CODESIGN" -v "$STAGE/bin/redwood_bio_ctl"
"$CODESIGN" -v "$STAGE/bin/redwood_anisetted"
"$CODESIGN" -v "$STAGE/bin/redwood_nacd"
"$CODESIGN" -v "$STAGE/bin/redwood_store_switch"
"$CODESIGN" -v "$STAGE/apps/RedwoodStoreSwitch.app/RedwoodStoreSwitch"
test -s "$STAGE/LaunchDaemons/com.redwood.nacd.plist"
"$CODESIGN" -v "$STAGE/bin/redwood_mtpd"
test -s "$STAGE/LaunchDaemons/com.redwood.mtpd.plist"
"$CODESIGN" -v "$STAGE/bin/redwood_thpd"
test -s "$STAGE/LaunchDaemons/com.redwood.thpd.plist"
"$CODESIGN" -v "$STAGE/bin/redwood-metal-primer"
test -s "$STAGE/LaunchDaemons/com.redwood.metal-primer.plist"
"$CODESIGN" -v "$STAGE/lib/RedwoodAudio.driver/RedwoodAudio"
"$CODESIGN" -v "$STAGE/bin/hotd"
grep -qaF "libEmbeddedSystemAUs.dylib" "$STAGE/bin/hotd"
grep -qaF "VoiceProcessor.framework/VoiceProcessor" "$STAGE/bin/hotd"
"$CODESIGN" -v "$STAGE/lib/libredwood26_audiomxd.dylib"
if [ -n "{audiomxd_sha_str}" ]; then
  test "$(sha256sum "$STAGE/lib/libredwood26_audiomxd.dylib" | awk '{{print $1}}')" = "{audiomxd_sha_str}"
fi
test -s "$STAGE/lib/CMCaptureResources/V53/AVCaptureSession.plist"
test -s "$STAGE/EventTimingProfiles/V53.Touch.plist"
test -s "$STAGE/EventTimingProfiles/V53.Default.plist"
PYTHONDONTWRITEBYTECODE=1 python3 - "$STAGE/EventTimingProfiles" <<'PYETPCHK'
import plistlib, sys
from pathlib import Path
d = Path(sys.argv[1])
assert plistlib.loads((d / "V53.Default.plist").read_bytes()) == {{}}
t = plistlib.loads((d / "V53.Touch.plist").read_bytes())["Profiles"]["Touch"]
assert t["UseNextEventInformation"] is False
assert t["ReadyExpecting"]["UseNextEventInformation"] is False
pt = round(t["Period"] * 19_200_000)
st = round(t["SendPeriod"] * 19_200_000)
assert pt == 80_000 and st == 160_000 and st // pt == 2
PYETPCHK
test -s "$STAGE/bin/spectra_test"
test -s "$STAGE/bin/pdaf_probe"
test -s "$STAGE/bin/rwtouch"
"$CODESIGN" -v "$STAGE/bin/rwtouch"
python3 - "$STAGE/LaunchDaemons/com.apple.jetsamproperties.V53.plist" "$STAGE/LaunchDaemons/com.apple.bluetoothd.plist" "$STAGE/LaunchDaemons/com.redwood.cam3ad.plist" "$STAGE/LaunchDaemons/com.apple.sharingd.plist" "$STAGE/LaunchDaemons/com.apple.corespotlightservice.plist" "$STAGE/LaunchDaemons/com.redwood.sapd.plist" "$STAGE/LaunchDaemons/com.redwood.anisetted.plist" "$STAGE/LaunchDaemons/com.redwood.clashmgr.plist" "$STAGE/LaunchDaemons/com.apple.passd.plist" "$STAGE/LaunchDaemons/com.redwood.hotd.plist" "$STAGE/LaunchDaemons/com.redwood.nacd.plist" "$STAGE/LaunchDaemons/com.apple.CallHistorySyncHelper.plist" <<'PYCHK'
import plistlib, sys
from pathlib import Path
v53 = plistlib.loads(Path(sys.argv[1]).read_bytes())["Version4"]
assert v53["Daemon"]["Override"]["com.redwood.sapd"]["ActiveSoftMemoryLimit"] == 256
assert v53["Daemon"]["Override"]["com.redwood.sapd"]["InactiveHardMemoryLimit"] == 256
assert v53["Daemon"]["Override"]["com.redwood.sapd"]["ThreadLimit"] == 64
assert v53["Daemon"]["Override"]["com.redwood.anisetted"]["ActiveSoftMemoryLimit"] == 48
assert v53["Daemon"]["Override"]["com.redwood.anisetted"]["InactiveHardMemoryLimit"] == 32
assert v53["Daemon"]["Override"]["com.redwood.nacd"]["ActiveSoftMemoryLimit"] == 192
assert v53["Daemon"]["Override"]["com.redwood.nacd"]["InactiveHardMemoryLimit"] == 128
assert v53["Daemon"]["Override"]["com.redwood.nacd"]["ThreadLimit"] == 32
assert v53["Daemon"]["Override"]["com.redwood.clashmgr"]["ActiveSoftMemoryLimit"] == 128
assert v53["Daemon"]["Override"]["com.redwood.clashmgr"]["InactiveHardMemoryLimit"] == 96
sapd_pl = plistlib.loads(Path(sys.argv[6]).read_bytes())
assert sapd_pl["Label"] == "com.redwood.sapd"
assert sapd_pl["EnvironmentVariables"]["HOME"] == "/private/var/hakios_sapd/sapd-home"
assert sapd_pl["RunAtLoad"] is True
assert sapd_pl["KeepAlive"]["PathState"]["/private/var/hakios_sapd/sapd-ios"] is True
ani_pl = plistlib.loads(Path(sys.argv[7]).read_bytes())
assert ani_pl["Label"] == "com.redwood.anisetted"
assert ani_pl["RunAtLoad"] is True and ani_pl["EnablePressuredExit"] is False
assert ani_pl["ProcessType"] == "Interactive"
assert ani_pl["KeepAlive"]["PathState"]["/private/var/hakios_sapd/anisette_url.txt"] is True
nac_pl = plistlib.loads(Path(sys.argv[11]).read_bytes())
assert nac_pl["Label"] == "com.redwood.nacd"
assert nac_pl["RunAtLoad"] is False and nac_pl["EnablePressuredExit"] is False
assert nac_pl["ProcessType"] == "Interactive"
assert nac_pl["KeepAlive"]["PathState"]["/private/var/hakios_sapd/anisette_url.txt"] is True
cm_pl = plistlib.loads(Path(sys.argv[8]).read_bytes())
assert cm_pl["Label"] == "com.redwood.clashmgr"
assert cm_pl["RunAtLoad"] is False and cm_pl["EnablePressuredExit"] is False
assert cm_pl["KeepAlive"]["PathState"]["/private/var/hakios_clash/redwood_clashmgr"] is True
assert v53["Daemon"]["Override"]["com.redwood.cam3ad"]["ActiveSoftMemoryLimit"] == 384
assert v53["Daemon"]["Override"]["com.redwood.cam3ad"]["InactiveHardMemoryLimit"] == 512
assert v53["Daemon"]["Override"]["com.redwood.cam3ad"]["JetsamPriority"] == 140
assert v53["Daemon"]["Override"]["com.redwood.thpd"]["ActiveSoftMemoryLimit"] == 256
assert v53["Daemon"]["Override"]["com.redwood.thpd"]["InactiveHardMemoryLimit"] == 256
assert v53["Daemon"]["Override"]["com.redwood.thpd"]["JetsamPriority"] == 150
assert v53["Daemon"]["Override"]["com.apple.audiomxd"]["InactiveHardMemoryLimit"] == 160
assert v53["Daemon"]["Override"]["com.apple.audiomxd"]["ActiveSoftMemoryLimit"] == 200
assert v53["Daemon"]["Override"]["com.apple.audiomxd"]["JetsamPriority"] == 140
assert v53["Daemon"]["Override"]["com.apple.nehelper"]["ActiveSoftMemoryLimit"] == 32
assert v53["Daemon"]["Override"]["com.apple.liveactivitiesd"]["ActiveSoftMemoryLimit"] == 32
assert v53["Daemon"]["Override"]["com.apple.deviceaccessd"]["ActiveSoftMemoryLimit"] == 32
assert v53["Daemon"]["Override"]["com.apple.deviceaccessd"]["InactiveHardMemoryLimit"] == 24
assert v53["Daemon"]["Override"]["com.apple.MapKit.SnapshotService"]["ActiveSoftMemoryLimit"] == 96
assert v53["Daemon"]["Override"]["com.apple.FileProvider"]["ActiveSoftMemoryLimit"] == 64
assert v53["Daemon"]["Override"]["com.apple.FileProvider"]["InactiveHardMemoryLimit"] == 48
assert v53["Daemon"]["Override"]["com.apple.quicklook.ThumbnailsAgent"]["ActiveSoftMemoryLimit"] == 64
assert v53["Daemon"]["Override"]["com.apple.quicklook.ThumbnailsAgent"]["InactiveHardMemoryLimit"] == 32
assert v53["Daemon"]["Override"]["com.apple.sharingd"]["ActiveSoftMemoryLimit"] == 64
assert v53["Daemon"]["Override"]["com.apple.sharingd"]["InactiveHardMemoryLimit"] == 64
assert v53["Daemon"]["Override"]["com.apple.corespotlightservice"]["ActiveSoftMemoryLimit"] == 48
assert v53["Daemon"]["Override"]["com.apple.corespotlightservice"]["InactiveHardMemoryLimit"] == 32
assert v53["Daemon"]["Override"]["com.apple.CallHistorySyncHelper"]["ActiveSoftMemoryLimit"] == 48
assert v53["Daemon"]["Override"]["com.apple.CallHistorySyncHelper"]["InactiveHardMemoryLimit"] == 32
assert v53["Daemon"]["Override"]["com.apple.identityservicesd"]["ActiveSoftMemoryLimit"] == 96
assert v53["Daemon"]["Override"]["com.apple.identityservicesd"]["InactiveHardMemoryLimit"] == 72
assert v53["Daemon"]["Override"]["com.apple.imagent"]["ActiveSoftMemoryLimit"] == 80
assert v53["Daemon"]["Override"]["com.apple.imagent"]["InactiveHardMemoryLimit"] == 64
assert v53["Daemon"]["Override"]["com.apple.imcore.imtransferagent"]["ActiveSoftMemoryLimit"] == 64
assert v53["Daemon"]["Override"]["com.apple.imcore.imtransferagent"]["InactiveHardMemoryLimit"] == 48
assert v53["Extension"]["Override"]["com.apple.fileprovider-nonui"]["ActiveHardMemoryLimit"] == 64
assert v53["Extension"]["Override"]["com.apple.fileprovider-nonui"]["InactiveHardMemoryLimit"] == 48
assert v53["Extension"]["Override"]["com.apple.keyboard-service"]["ActiveHardMemoryLimit"] == 512
assert v53["Extension"]["Override"]["com.apple.keyboard-service"]["InactiveHardMemoryLimit"] == 384
assert v53["Extension"]["Override"]["com.apple.keyboard-service"]["ThreadLimit"] == 64
assert v53["XPCService"]["Override"]["com.apple.MapKit.SnapshotService"]["ActiveSoftMemoryLimit"] == 96
for xname in (
    "com.apple.DocumentManagerCore.Downloads",
    "com.apple.DocumentManagerCore.Rename",
    "com.apple.FileProviderDaemon.FPCKService",
):
    assert v53["XPCService"]["Override"][xname]["ActiveSoftMemoryLimit"] == 32
    assert v53["XPCService"]["Override"][xname]["InactiveHardMemoryLimit"] == 24
assert v53["App"]["Override"]["Global"]["ActiveSoftMemoryLimit"] == 5120
assert v53["App"]["Override"]["Global"]["ActiveHardMemoryLimit"] == 5632
btd = plistlib.loads(Path(sys.argv[2]).read_bytes())
assert btd["RunAtLoad"] is False and btd["ThrottleInterval"] == 60
cam_pl = plistlib.loads(Path(sys.argv[3]).read_bytes())
assert cam_pl["JetsamProperties"]["ActiveSoftMemoryLimit"] == 384
assert cam_pl["JetsamProperties"]["JetsamMemoryLimit"] == 512
assert cam_pl["JetsamProperties"]["InactiveHardMemoryLimit"] == 512
sd_pl = plistlib.loads(Path(sys.argv[4]).read_bytes())
assert sd_pl["RunAtLoad"] is False and sd_pl["EnablePressuredExit"] is True and sd_pl["ThrottleInterval"] == 60
assert "KeepAlive" not in sd_pl and "PublishesEvents" not in sd_pl and "LaunchEvents" not in sd_pl
assert "com.apple.sharing.sharesheet" in sd_pl["MachServices"] and "com.apple.SharingServices" in sd_pl["MachServices"]
assert len(sd_pl["MachServices"]) == 11
cs_pl = plistlib.loads(Path(sys.argv[5]).read_bytes())
assert cs_pl["RunAtLoad"] is False and cs_pl["EnablePressuredExit"] is True and cs_pl["EnableTransactions"] is True and cs_pl["ThrottleInterval"] == 60
assert "KeepAlive" not in cs_pl and "PublishesEvents" not in cs_pl and "LaunchEvents" not in cs_pl
assert set(cs_pl["MachServices"].keys()) == {{"com.apple.corespotlightservice"}}
passd_pl = plistlib.loads(Path(sys.argv[9]).read_bytes())
assert passd_pl["Label"] == "com.apple.passd"
assert passd_pl["RunAtLoad"] is False and passd_pl["KeepAlive"] is False and passd_pl["EnablePressuredExit"] is True
assert "LaunchEvents" not in passd_pl and "PublishesEvents" not in passd_pl and "Disabled" not in passd_pl
assert set(passd_pl["MachServices"].keys()) == {{"com.apple.passd.in-app-payment", "com.apple.passd.payment", "com.apple.passd.library", "com.apple.passd.assertions"}}
hotd_pl = plistlib.loads(Path(sys.argv[10]).read_bytes())
assert hotd_pl["Label"] == "com.redwood.hotd"
assert hotd_pl["ProcessType"] == "Interactive"
assert hotd_pl["LegacyTimers"] is True
assert hotd_pl["ExitTimeOut"] == 3
assert hotd_pl["KeepAlive"] is True and hotd_pl["RunAtLoad"] is True and hotd_pl["EnablePressuredExit"] is False
ch_pl = plistlib.loads(Path(sys.argv[12]).read_bytes())
assert ch_pl["Label"] == "com.apple.CallHistorySyncHelper"
assert ch_pl["RunAtLoad"] is False and ch_pl["KeepAlive"] is False and ch_pl["EnablePressuredExit"] is True and ch_pl["EnableTransactions"] is True
assert "LaunchEvents" not in ch_pl and "PublishesEvents" not in ch_pl and "Disabled" not in ch_pl
assert set(ch_pl["MachServices"].keys()) == {{"com.apple.CallHistorySyncHelper"}}
print("  POST-OVERLAY ALL t155-full-platform v29 + BB + Cam M0 (384/512M) + Files/ShareSheet/sharingd/corespotlightservice/passd/CallHistorySyncHelper/hotd-Interactive + Wave-2/3/4 Jetsam/bluetoothd/rwtouch ASSERTIONS PASS!")
PYCHK

echo "=== [4/7] Packing root-t155-fp.apfs + apfsck -cw + isolated apfs-tool census (Wave-2 0-udiv apfs_lib.c) ==="
APFS_TOOLS_RO="$RO_BASE/repo/userland/tools/apfs"
APFSCK_RO="$RO_BASE/repo/userland/xnu-deps/build/apfsprogs/apfsck/apfsck"
APFS_SRC_OURS="$SYSOPT/build/xnu-12377/bsd/miscfs/apfs"

python3 "$APFS_TOOLS_RO/mkapfs.py" -z --plain fw -o "$PACK/root-t155-fp.apfs" "redwood=$STAGE"
"$APFSCK_RO" -cw "$PACK/root-t155-fp.apfs"
echo "  apfsck -cw: CLEAN"

(
  export PATH="/usr/bin:/bin"
  /usr/bin/cc -O2 -o "$TOOLS/fnvsum" "$APFS_TOOLS_RO/fnvsum.c"
  /usr/bin/cc -std=c11 -O2 -Wall -Wextra -Wno-sign-compare -Wno-unused-parameter \
    -I"$APFS_TOOLS_RO/host-shim" -c -o "$TOOLS/apfs_deflate.o" "$APFS_SRC_OURS/apfs_deflate.c"

  mkdir -p "$TOOLS/inc/sys" "$TOOLS/inc/libkern" "$TOOLS/inc/os"
  printf '#ifndef __unused\n#define __unused __attribute__((__unused__))\n#endif\n#ifndef OS_FALLTHROUGH\n#define OS_FALLTHROUGH __attribute__((fallthrough))\n#endif\n' > "$TOOLS/inc/os/base.h"
  cp "$SYSOPT/build/xnu-12377/bsd/sys/unicode.h" "$TOOLS/inc/sys/unicode.h"
  printf '#include <stdbool.h>\n#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n' > "$TOOLS/inc/libkern/libkern.h"
  /usr/bin/cc -std=c11 -D_DEFAULT_SOURCE -DKERNEL_PRIVATE -O2 -w \
    -I"$TOOLS/inc" -I"$SYSOPT/build/xnu-12377/bsd/vfs" \
    -c -o "$TOOLS/vfs_unicode.o" "$SYSOPT/build/xnu-12377/bsd/vfs/vfs_unicode.c"

  /usr/bin/cc -std=c11 -D_DEFAULT_SOURCE -O2 -Wall -Wextra -Wno-unused-parameter \
    -I"$APFS_SRC_OURS" -I"$APFS_TOOLS_RO" -DAPFS_HOST_UNICODE -DKERNEL_PRIVATE -I"$TOOLS/inc" \
    -o "$TOOLS/apfs-tool" \
    "$APFS_TOOLS_RO/apfs-tool.c" \
    "$APFS_SRC_OURS/apfs_lib.c" "$APFS_SRC_OURS/apfs_write.c" "$APFS_SRC_OURS/apfs_store.c" "$APFS_SRC_OURS/apfs_zbitmap.c" \
    "$TOOLS/apfs_deflate.o" "$TOOLS/vfs_unicode.o" -lz -lcrypto -pthread
)

python3 - "$APFS_TOOLS_RO" "$TOOLS/apfs-tool" "$TOOLS/fnvsum" "$PACK/root-t155-fp.apfs" "$STAGE" <<'PYEOF'
import os, stat, subprocess, sys
apfs_tools, tool_bin, fnv_bin, img_path, stage_dir = sys.argv[1:6]
sys.path.insert(0, apfs_tools)
import mkapfs

def fnv1a(data):
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
    return h

root = mkapfs.read_tree(stage_dir)
lines, files = {{}}, []
def walk(node, path):
    for name in sorted(node.children):
        c = node.children[name]
        p = path + '/' + name
        if stat.S_ISDIR(c.mode):
            lines[p] = [4, c.mode, c.uid, c.gid, 0, 0]
            walk(c, p)
        elif stat.S_ISLNK(c.mode):
            lines[p] = [10, c.mode, c.uid, c.gid, len(c.target), fnv1a(c.target)]
        else:
            lines[p] = [8, c.mode, c.uid, c.gid, os.path.getsize(c.source), None]
            files.append((p, c.source))
walk(root, '')
out = subprocess.run([fnv_bin], input='\n'.join(s for _, s in files) + '\n', capture_output=True, text=True, check=True).stdout.splitlines()
for (p, _), line in zip(files, out):
    lines[p][5] = int(line.split('\t')[0], 16)
want = {{p: '%s\t%u\t%06o\t%u\t%u\t%u\t%016x' % (p, *v) for p, v in lines.items()}}

env = dict(os.environ, APFS_TOOL_VOLUME='0')
r = subprocess.run([tool_bin, 'census', img_path], capture_output=True, text=True, env=env, check=True)
got = {{ln.split('\t')[0]: ln for ln in r.stdout.splitlines() if ln}}
missing = sorted(set(want) - set(got))
extra = sorted(set(got) - set(want))
differ = sorted(p for p in set(want) & set(got) if want[p] != got[p])
assert not missing and not extra and not differ, f"census mismatch: miss={{missing[:5]}} extra={{extra[:5]}} diff={{differ[:5]}}"
print(f"  apfs-tool census (Wave-2 0-udiv apfs_lib): {{len(got)}}/{{len(want)}} entries 100% MATCH")
PYEOF

echo "=== [5/7] Building nx789j-stage2-dsu-payload.bin (cmdline Plan B, nxlog-id=t155fp + 5G BB resident) ==="
python3 - "$RO_BASE/tmp_test/trial-154-out/cmdline.txt" "$PACK/cmdline.txt" "{epoch_val}" '{add_args_json}' '{drop_args_json}' '{retired_args_json}' <<'PYEOF'
import json, sys
from pathlib import Path

base_tokens = Path(sys.argv[1]).read_text(encoding="utf-8").strip().split()
epoch = sys.argv[3]
add_args = json.loads(sys.argv[4])
drop_args = set(json.loads(sys.argv[5]))
retired_args = set(json.loads(sys.argv[6]))
drop_prefixes = (
    "mpss_probe=", "mpss_keep=", "mpss_probe_timeout=",
    "bb_efs=", "bb=", "bb_ipa=", "bb_fake_boot=", "bb_ap_media=",
    "epoch=", "nxlog-id=", "dadawifi_aspm=",
)
drop_exact = {{"dadawifi_staps=200", "caenv=CA_DISABLE_TILE_SHADERS=1", "vm_compression_limit=262144"}} | drop_args | retired_args
tokens = [t for t in base_tokens if not t.startswith(drop_prefixes) and t not in drop_exact]
has_custom_aspm = any(t.startswith("dadawifi_aspm=") for t in add_args)
if not has_custom_aspm and "dadawifi_aspm=2" not in drop_args:
    tokens.append("dadawifi_aspm=2")
tokens.extend([
    "mpss_probe=6",
    "bb_efs=1",
    "bb=1",
    "bb_ipa=1",
    "bb_fake_boot=1",
    f"epoch={{epoch}}",
    "nxlog-id=t155fp",
])
for tok in add_args:
    if tok not in tokens:
        tokens.append(tok)
cmd = " ".join(tokens)
req_list = [
    "mpss_probe=6", "bb_efs=1", "bb=1", "bb_ipa=1", "bb_fake_boot=1",
    "nxlog-id=t155fp",
    "ufs=2", "ufs_write=1", "var_store=1", "var_fs=hfs",
    "caenv=CA_DISABLE_INLINE_SDFS=1",
]
if "caenv=CA_DISABLE_FILTER_MERGING=1" not in drop_args:
    req_list.append("caenv=CA_DISABLE_FILTER_MERGING=1")
else:
    assert "caenv=CA_DISABLE_FILTER_MERGING=1" not in tokens
for req in req_list:
    assert req in tokens, f"Missing required boot-arg: {{req}}"
for tok in add_args:
    assert tok in tokens, f"Missing added boot-arg: {{tok}}"
assert "caenv=CA_DISABLE_TILE_SHADERS=1" not in tokens
assert "mpss_probe=1" not in tokens
assert "ml_io_unmap=1" not in cmd
assert len(cmd) + {LOADER_CMDLINE_MARGIN} <= {BOOT_LINE_MAX_EFFECTIVE}, f"cmdline too long: {{len(cmd)}} + {LOADER_CMDLINE_MARGIN} > {BOOT_LINE_MAX_EFFECTIVE}"
Path(sys.argv[2]).write_text(cmd + "\n", encoding="utf-8")
print(f"  cmdline ({{len(cmd)}} B, +75={{len(cmd)+75}}, +84={{len(cmd)+84}}, +{LOADER_CMDLINE_MARGIN}={{len(cmd)+{LOADER_CMDLINE_MARGIN}}}/{BOOT_LINE_MAX_EFFECTIVE} B): {{cmd}}")
PYEOF

CMDLINE="$(tr -d '\r\n' < "$PACK/cmdline.txt")"
python3 "$RO_BASE/repo/base/xnuloader/mkpayload.py" \
  -o "$PACK/nx789j-stage2-dsu-payload.bin" \
  "loader.efi=$LOADER_OUT" \
  "kernel=$K_OUT" \
  "ramdisk=$PACK/root-t155-fp.apfs" \
  --cmdline "$CMDLINE"

PAYLOAD_BYTES="$(stat -c%s "$PACK/nx789j-stage2-dsu-payload.bin")"
echo "  payload bytes: $PAYLOAD_BYTES (limit 95900000)"
test "$PAYLOAD_BYTES" -le 95900000

echo "=== [6/7] Recording remote SHA-256 manifest + RO Sentinel (post) ==="
POST_SENTINEL="$(stat -c '%Y %s' "$RO_SENTINEL")"
echo "  RO Sentinel (post): $POST_SENTINEL"
test "$PRE_SENTINEL" = "$POST_SENTINEL"

python3 - "$PACK" "$STAGE" "$K_OUT" "$LOADER_OUT" "$PRE_SENTINEL" "$POST_SENTINEL" <<'PYEOF'
import hashlib, json, plistlib, sys
from pathlib import Path

pack = Path(sys.argv[1])
stage = Path(sys.argv[2])
k_out = Path(sys.argv[3])
loader = Path(sys.argv[4])

def sha(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest().lower()

meta = {{
    "kernel_sha": sha(k_out),
    "kernel_bytes": k_out.stat().st_size,
    "loader_sha": sha(loader),
    "loader_bytes": loader.stat().st_size,
    "init_sha": sha(stage / "sbin/init"),
    "init_bytes": (stage / "sbin/init").stat().st_size,
    "hotd_sha": sha(stage / "bin/hotd"),
    "hotd_bytes": (stage / "bin/hotd").stat().st_size,
    "cam3ad_sha": sha(stage / "bin/cam3ad"),
    "cam3ad_bytes": (stage / "bin/cam3ad").stat().st_size,
    "cam3ad_plist_sha": sha(stage / "LaunchDaemons/com.redwood.cam3ad.plist"),
    "redwood_thpd_sha": sha(stage / "bin/redwood_thpd"),
    "redwood_thpd_bytes": (stage / "bin/redwood_thpd").stat().st_size,
    "torch26_sha": sha(stage / "lib/libredwood-torch26.dylib"),
    "torch26_bytes": (stage / "lib/libredwood-torch26.dylib").stat().st_size,
    "vt_dylib_sha": sha(stage / "lib/libredwood-vt.dylib"),
    "vt_dylib_bytes": (stage / "lib/libredwood-vt.dylib").stat().st_size,
    "iris_enc_test_sha": sha(stage / "bin/iris_enc_test"),
    "iris_enc_test_bytes": (stage / "bin/iris_enc_test").stat().st_size,
    "iris_dec_test_sha": sha(stage / "bin/iris_dec_test"),
    "iris_dec_test_bytes": (stage / "bin/iris_dec_test").stat().st_size,
    "redwood_audio_sha": sha(stage / "lib/RedwoodAudio.driver/RedwoodAudio"),
    "redwood_audio_bytes": (stage / "lib/RedwoodAudio.driver/RedwoodAudio").stat().st_size,
    "bluetool_sha": sha(stage / "bin/bluetool"),
    "bluetool_bytes": (stage / "bin/bluetool").stat().st_size,
    "redwood_gnssd_sha": sha(stage / "bin/redwood_gnssd"),
    "redwood_gnssd_bytes": (stage / "bin/redwood_gnssd").stat().st_size,
    "location_dylib_sha": sha(stage / "lib/libredwood26_location.dylib"),
    "location_dylib_bytes": (stage / "lib/libredwood26_location.dylib").stat().st_size,
    "sensors_dylib_sha": sha(stage / "lib/libredwood26_sensors.dylib"),
    "sensors_dylib_bytes": (stage / "lib/libredwood26_sensors.dylib").stat().st_size,
    "nfcd_bridge_sha": sha(stage / "bin/redwood_nfcd_bridge"),
    "nfcd_bridge_bytes": (stage / "bin/redwood_nfcd_bridge").stat().st_size,
    "fp_dylib_sha": sha(stage / "lib/libredwood26_fp.dylib"),
    "fp_dylib_bytes": (stage / "lib/libredwood26_fp.dylib").stat().st_size,
    "chrono_dylib_sha": sha(stage / "lib/libredwood26_chrono.dylib"),
    "chrono_dylib_bytes": (stage / "lib/libredwood26_chrono.dylib").stat().st_size,
    "t112_dylib_sha": sha(stage / "lib/libredwood26_t112.dylib"),
    "t112_dylib_bytes": (stage / "lib/libredwood26_t112.dylib").stat().st_size,
    "settings_dylib_sha": sha(stage / "lib/libredwood26_settings.dylib"),
    "settings_dylib_bytes": (stage / "lib/libredwood26_settings.dylib").stat().st_size,
    "poster_dylib_sha": sha(stage / "lib/libredwood26_poster.dylib"),
    "poster_dylib_bytes": (stage / "lib/libredwood26_poster.dylib").stat().st_size,
    "corespotlightservice_staged": (stage / "LaunchDaemons/com.apple.corespotlightservice.plist").is_file(),
    "passd_staged": (stage / "LaunchDaemons/com.apple.passd.plist").is_file(),
    "callhistorysynchelper_staged": (stage / "LaunchDaemons/com.apple.CallHistorySyncHelper.plist").is_file(),
    "bb_dylib_sha": sha(stage / "lib/libredwood26_bb.dylib"),
    "bb_dylib_bytes": (stage / "lib/libredwood26_bb.dylib").stat().st_size,
    "store_dylib_sha": sha(stage / "lib/libredwood26_store.dylib"),
    "store_dylib_bytes": (stage / "lib/libredwood26_store.dylib").stat().st_size,
    "anisetted_sha": sha(stage / "bin/redwood_anisetted"),
    "anisetted_bytes": (stage / "bin/redwood_anisetted").stat().st_size,
    "nacd_sha": sha(stage / "bin/redwood_nacd"),
    "nacd_bytes": (stage / "bin/redwood_nacd").stat().st_size,
    "store_switch_cli_sha": sha(stage / "bin/redwood_store_switch"),
    "store_switch_cli_bytes": (stage / "bin/redwood_store_switch").stat().st_size,
    "store_switch_app_sha": sha(stage / "apps/RedwoodStoreSwitch.app/RedwoodStoreSwitch"),
    "store_switch_app_bytes": (stage / "apps/RedwoodStoreSwitch.app/RedwoodStoreSwitch").stat().st_size,
    "fpdec_sha": sha(stage / "bin/redwood_fpdec"),
    "fpdec_bytes": (stage / "bin/redwood_fpdec").stat().st_size,
    "ne_dylib_sha": sha(stage / "lib/libredwood26_ne.dylib"),
    "ne_dylib_bytes": (stage / "lib/libredwood26_ne.dylib").stat().st_size,
    "avc_dylib_sha": sha(stage / "lib/libredwood26_avc.dylib"),
    "avc_dylib_bytes": (stage / "lib/libredwood26_avc.dylib").stat().st_size,
    "aid8021_weights_count": len(list((stage / "tunings/AID8021/AU/weights").glob("*.weight.bin"))),
    "aid8021_weights_bytes": sum(p.stat().st_size for p in (stage / "tunings/AID8021/AU/weights").glob("*.weight.bin")),
    "isp_ov02f10_sha": sha(stage / "fw/camera-ov02f10.isp") if (stage / "fw/camera-ov02f10.isp").is_file() else "",
    "isp_ov50e40_sha": sha(stage / "fw/camera-ov50e40.isp") if (stage / "fw/camera-ov50e40.isp").is_file() else "",
    "isp_ov50d40_sha": sha(stage / "fw/camera-ov50d40.isp") if (stage / "fw/camera-ov50d40.isp").is_file() else "",
    "isp_ov16a1q_sha": sha(stage / "fw/camera-ov16a1q.isp") if (stage / "fw/camera-ov16a1q.isp").is_file() else "",
    "audiomxd_dylib_sha": sha(stage / "lib/libredwood26_audiomxd.dylib") if (stage / "lib/libredwood26_audiomxd.dylib").is_file() else "",
    "audiomxd_dylib_bytes": (stage / "lib/libredwood26_audiomxd.dylib").stat().st_size if (stage / "lib/libredwood26_audiomxd.dylib").is_file() else 0,
    "commcenter_sha": sha(stage / "bin/CommCenter"),
    "commcenter_bytes": (stage / "bin/CommCenter").stat().st_size,
    "total_launchdaemons_count": len(list((stage / "LaunchDaemons").glob("*.plist"))),
    "xpc_sink_mach_services_count": len((plistlib.loads((stage / "LaunchDaemons/com.redwood.xpc-sink.plist").read_bytes()).get("MachServices") or {{}})) if (stage / "LaunchDaemons/com.redwood.xpc-sink.plist").is_file() else 0,
    "xpc_sink_immediate_count": len(plistlib.loads((stage / "LaunchDaemons/com.redwood.xpc-sink.plist").read_bytes()).get("ImmediateRejectServices") or []) if (stage / "LaunchDaemons/com.redwood.xpc-sink.plist").is_file() else 0,
    "loader_efs_gate_ok": True,
    "inject_conf_bytes": len((stage / "etc/inject.conf").read_text(encoding="utf-8").strip()),
    "rc_has_usermanagerd_init": "/usr/libexec/usermanagerd --init" in (stage / "etc/rc").read_text(encoding="utf-8"),
    "spg3_sha": sha(stage / "fw/spectra_golden_p3.bin"),
    "spg3_bytes": (stage / "fw/spectra_golden_p3.bin").stat().st_size,
    "spg4z_sha": sha(stage / "fw/spectra_mfnr_p5.spg4.z"),
    "spg4z_bytes": (stage / "fw/spectra_mfnr_p5.spg4.z").stat().st_size,
    "avcapture_plist_sha": sha(stage / "lib/CMCaptureResources/V53/AVCaptureSession.plist"),
    "event_timing_touch_plist_sha": sha(stage / "EventTimingProfiles/V53.Touch.plist"),
    "event_timing_touch_plist_bytes": (stage / "EventTimingProfiles/V53.Touch.plist").stat().st_size,
    "event_timing_default_plist_sha": sha(stage / "EventTimingProfiles/V53.Default.plist"),
    "gpu_tier": "{gpu_tier}",
    "turnip_gpu4_sha": sha(stage / "lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib"),
    "turnip_gpu4_bytes": (stage / "lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib").stat().st_size,
    "metal_gpu4_sha": sha(stage / "lib/RedwoodMetal.bundle/RedwoodMetal"),
    "metal_gpu4_bytes": (stage / "lib/RedwoodMetal.bundle/RedwoodMetal").stat().st_size,
    "nativemetal_dylib_sha": sha(stage / "lib/RedwoodMetal.bundle/libNativeMetalA830.dylib") if (stage / "lib/RedwoodMetal.bundle/libNativeMetalA830.dylib").is_file() else "",
    "nativemetal_dylib_bytes": (stage / "lib/RedwoodMetal.bundle/libNativeMetalA830.dylib").stat().st_size if (stage / "lib/RedwoodMetal.bundle/libNativeMetalA830.dylib").is_file() else 0,
    "ramdisk_sha": sha(pack / "root-t155-fp.apfs"),
    "ramdisk_bytes": (pack / "root-t155-fp.apfs").stat().st_size,
    "payload_sha": sha(pack / "nx789j-stage2-dsu-payload.bin"),
    "payload_bytes": (pack / "nx789j-stage2-dsu-payload.bin").stat().st_size,
    "cmdline": (pack / "cmdline.txt").read_text(encoding="utf-8").strip(),
    "ro_sentinel_pre": sys.argv[5],
    "ro_sentinel_post": sys.argv[6],
    "sysopt_rootfs_patch": json.loads((pack / "sysopt_rootfs_patch_report.json").read_text(encoding="utf-8")),
}}
(pack / "remote_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
print("REMOTE_T155_FULL_PLATFORM_PACK_OK payload_sha=" + meta["payload_sha"])
PYEOF
'''

    res = subprocess.run(
        ["ssh", "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- bash -s"],
        input=remote_script.replace("\r\n", "\n").encode("utf-8"),
    )
    if res.returncode != 0:
        raise RuntimeError(f"Remote t155-full-platform pack failed with exit {res.returncode}")

    meta_res = subprocess.run(
        ["ssh", "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- cat /root/hakios-nx789j-sysopt/pack_t155_full/remote_meta.json"],
        check=True, capture_output=True, text=True,
    )
    return json.loads(meta_res.stdout)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build & pack offline t155-full-platform vendor_boot.img")
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Windows output directory")
    ap.add_argument(
        "--bb-dylib-mode",
        choices=("current", "v6-stable"),
        default="current",
        help="Use current HEAD inject_bb26 (default) or immutable v6-cam a4cd9a4 libredwood26_bb.dylib (for v8-cam)",
    )
    ap.add_argument(
        "--turnip-remote-path",
        default=DEFAULT_TURNIP_REMOTE_PATH,
        help="Read-only remote path on xiaoxin to libvulkan_freedreno dylib (default: gpu42 fallback)",
    )
    ap.add_argument(
        "--turnip-sha",
        default=EXPECTED_TURNIP_GPU42_SHA,
        help="Expected SHA-256 of libvulkan_freedreno dylib",
    )
    ap.add_argument(
        "--metal-remote-path",
        default=DEFAULT_METAL_REMOTE_PATH,
        help="Read-only remote path on xiaoxin to RedwoodMetal binary (default: gpu67)",
    )
    ap.add_argument(
        "--metal-sha",
        default=EXPECTED_METAL_GPU67_SHA,
        help="Expected SHA-256 of RedwoodMetal binary",
    )
    ap.add_argument(
        "--gpu-tier",
        default=DEFAULT_GPU_TIER,
        help=f"GPU tier label recorded in manifest (default: {DEFAULT_GPU_TIER})",
    )
    ap.add_argument(
        "--nfcd-bridge-remote-path",
        default=None,
        help="Optional verified prebuilt arm64e redwood_nfcd_bridge path on xiaoxin",
    )
    ap.add_argument(
        "--nfcd-bridge-sha",
        default=None,
        help="Expected SHA-256 of prebuilt redwood_nfcd_bridge",
    )
    ap.add_argument(
        "--audiomxd-dylib-remote-path",
        default=None,
        help="Optional verified prebuilt arm64e libredwood26_audiomxd.dylib path on xiaoxin",
    )
    ap.add_argument(
        "--audiomxd-dylib-sha",
        default=None,
        help="Expected SHA-256 of prebuilt libredwood26_audiomxd.dylib",
    )
    ap.add_argument(
        "--nativemetal-dylib-remote-path",
        default=DEFAULT_NATIVEMETAL_REMOTE_PATH,
        help="Verified prebuilt arm64e libNativeMetalA830.dylib path on xiaoxin (default: NativeMetal A830; pass '' or --no-nativemetal for legacy Turnip-only)",
    )
    ap.add_argument(
        "--nativemetal-dylib-sha",
        default=EXPECTED_NATIVEMETAL_A830_SHA,
        help="Expected SHA-256 of prebuilt libNativeMetalA830.dylib",
    )
    ap.add_argument(
        "--no-nativemetal",
        action="store_true",
        help="Disable default NativeMetal A830 bundling and pack a legacy Turnip-only image",
    )
    ap.add_argument(
        "--add-boot-arg",
        action="append",
        default=[],
        help="Append a boot-arg token for single-variable A/B (repeatable, e.g. m2v-dyn-fb=1)",
    )
    ap.add_argument(
        "--drop-boot-arg",
        action="append",
        default=[],
        help="Remove a boot-arg token for single-variable A/B (repeatable, e.g. caenv=CA_DISABLE_FILTER_MERGING=1)",
    )
    ap.add_argument(
        "--reuse-remote-rootfs",
        action="store_true",
        help="Reuse already-verified remote kernel, loader.efi, and root-t155-fp.apfs (only rebuild cmdline + payload + vendor_boot)",
    )
    ap.add_argument(
        "--rebuild-loader",
        action="store_true",
        help="With --reuse-remote-rootfs, recompile loader-nx789j-t155v4.efi from $SYNC/loader/loader.c before repacking",
    )
    ap.add_argument(
        "--epoch",
        type=int,
        default=None,
        help="Optional explicit epoch boot-arg integer (defaults to current time)",
    )
    args = ap.parse_args(argv)

    for req in (STOCK_VENDOR_BOOT, GOLDEN_BOOT_IMG):
        if not req.is_file():
            raise FileNotFoundError(f"Missing Windows host prerequisite: {req}")

    nm_remote = None if args.no_nativemetal or not (args.nativemetal_dylib_remote_path or "").strip() else args.nativemetal_dylib_remote_path
    nm_sha = None if nm_remote is None else args.nativemetal_dylib_sha
    epoch_val = args.epoch if args.epoch is not None else int(time.time())
    rmeta = build_remote_payload(
        epoch_val,
        bb_dylib_mode=args.bb_dylib_mode,
        turnip_remote_path=args.turnip_remote_path,
        turnip_expected_sha=args.turnip_sha,
        metal_remote_path=args.metal_remote_path,
        metal_expected_sha=args.metal_sha,
        gpu_tier=args.gpu_tier,
        nfcd_bridge_remote_path=args.nfcd_bridge_remote_path,
        nfcd_bridge_expected_sha=args.nfcd_bridge_sha,
        audiomxd_dylib_remote_path=args.audiomxd_dylib_remote_path,
        audiomxd_dylib_expected_sha=args.audiomxd_dylib_sha,
        nativemetal_dylib_remote_path=nm_remote,
        nativemetal_dylib_expected_sha=nm_sha,
        add_boot_args=args.add_boot_arg,
        drop_boot_args=args.drop_boot_arg,
        reuse_remote_rootfs=args.reuse_remote_rootfs,
        rebuild_loader=args.rebuild_loader,
    )

    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"=== [7/7 Windows] Streaming artifacts into {out_dir} & verifying dual-end SHA-256 ===")
    pull_map = [
        ("/root/hakios-nx789j-sysopt/pack_t155_full/nx789j-stage2-dsu-payload.bin", out_dir / "nx789j-stage2-dsu-payload.bin", rmeta["payload_sha"]),
        ("/root/hakios-nx789j-sysopt/pack_t155_full/root-t155-fp.apfs", out_dir / "root-t155-fp.apfs", rmeta["ramdisk_sha"]),
        ("/root/hakios-nx789j-sysopt/build/out/mach.development.bcm2837", out_dir / "mach.development.bcm2837", rmeta["kernel_sha"]),
        ("/root/hakios-nx789j-sysopt/pack_t155_full/loader/loader-nx789j-t155v4.efi", out_dir / "loader-nx789j.efi", rmeta["loader_sha"]),
    ]
    for rpath, lpath, exp_sha in pull_map:
        pull_remote_file(rpath, lpath)
        got_sha = sha256_file(lpath)
        if got_sha != exp_sha:
            raise RuntimeError(f"Dual-end SHA-256 mismatch for {lpath.name}: local={got_sha} remote={exp_sha}")
        print(f"  [SHA256 MATCH] {lpath.name}: {lpath.stat().st_size} B  sha256={got_sha}")

    boot_dst = out_dir / "boot.img"
    shutil.copy2(GOLDEN_BOOT_IMG, boot_dst)
    boot_sha = sha256_file(boot_dst)
    if boot_sha != GOLDEN_BOOT_SHA:
        raise RuntimeError(f"Golden boot.img SHA mismatch: {boot_sha} != {GOLDEN_BOOT_SHA}")
    print(f"  [GOLDEN BOOT] boot.img: {boot_dst.stat().st_size} B  sha256={boot_sha}")

    if not (UNIXNU_SCRIPTS / "unixnu").is_dir():
        raise FileNotFoundError(
            f"Missing UniXNU scripts dir: {UNIXNU_SCRIPTS} "
            "(clone https://github.com/UniXNU/UniXNU and set UNIXNU_SCRIPTS=/path/to/UniXNU/scripts)"
        )
    sys.path.insert(0, str(UNIXNU_SCRIPTS))
    from unixnu import vendor_boot  # noqa: E402

    payload_local = out_dir / "nx789j-stage2-dsu-payload.bin"
    vboot_local = out_dir / "vendor_boot.img"
    vendor_boot.build(
        STOCK_VENDOR_BOOT,
        payload_local,
        output=vboot_local,
        verify_against=True,
    )
    if vboot_local.stat().st_size != VENDOR_BOOT_BYTES:
        raise RuntimeError(f"Unexpected vendor_boot.img size: {vboot_local.stat().st_size}")

    vparts = vendor_boot.parse(vboot_local.read_bytes())
    assert vparts["ramdisk"] == payload_local.read_bytes(), "vendor_boot ramdisk != payload.bin"
    entries = parse_xnup(vparts["ramdisk"])
    cmdline = rmeta["cmdline"]
    assert entries["loader.efi"][1] == rmeta["loader_sha"], "XNUP loader.efi SHA mismatch"
    assert entries["kernel"][1] == rmeta["kernel_sha"], "XNUP kernel SHA mismatch"
    assert entries["ramdisk"][1] == rmeta["ramdisk_sha"], "XNUP ramdisk SHA mismatch"
    assert entries["cmdline"][2] == cmdline.encode("utf-8") + b"\x00", "XNUP cmdline byte mismatch"

    vsha = sha256_file(vboot_local)
    (out_dir / "vendor_boot.img.sha256").write_text(f"{vsha}  vendor_boot.img\n", encoding="utf-8")
    (out_dir / "cmdline.txt").write_text(cmdline + "\n", encoding="utf-8")
    (out_dir / "payload.json").write_text(json.dumps({"kernel_args": cmdline}, indent=2) + "\n", encoding="utf-8")

    git_rev = subprocess.check_output(["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True).strip()
    git_branch = subprocess.check_output(["git", "-C", str(REPO), "rev-parse", "--abbrev-ref", "HEAD"], text=True).strip()
    manifest = {
        "trial": out_dir.name,
        "purpose": (
            "Ultimate Full-Platform NX789J iOS 26.6.2 image (v24-all): "
            "v24 6-lane convergence (H1 Core 0 PSCI C4 retention + SGI2/CNTV wake + DEN0022D 0x8400000F OSI + "
            "dual-cluster Last-Man CL5 via core0_idle=0|1|2; H6 GT9916 ldob14 dark sleep + parallel pre-wake; "
            "H7 UFS RCG 403<->100 MHz + CX/MX 256->64 + Auto-Hibern8; battmgr op=0x101 filter + DWC3 XFERNOTREADY fix; "
            "GSI INTID 464 3-state IRQ + IEOB-only + modt=0 + 10s self-heal; on-demand sharingd + 6 Jetsam raises + "
            "inject_fp26 4-role (FP/RB/ShareSheet-QuickLook-Preview/VoiceMemos spatial bypass); "
            "RedwoodMetal_gpu11 + Turnip gpu10) on top of v23-all "
            "(fb_power=2, dadawifi_aspm=2, dark Prime spill block, USB/GSI IRQs, NAS 0x00A1/0x00E6 passthrough, "
            "3-surface SwapWait + dadascan_zc=1 + zpool 2.0 + dadagpu_mhz=1100 + sample=0)."
        ),
        "ab_added_boot_args": list(args.add_boot_arg),
        "ab_dropped_boot_args": list(args.drop_boot_arg),
        "git_branch": git_branch,
        "git_commit": git_rev,
        "vboot_sha": vsha,
        "vboot_bytes": vboot_local.stat().st_size,
        "boot_img_sha": boot_sha,
        "kernel_sha": rmeta["kernel_sha"],
        "kernel_bytes": rmeta["kernel_bytes"],
        "loader_sha": rmeta["loader_sha"],
        "loader_bytes": rmeta["loader_bytes"],
        "init_sha": rmeta["init_sha"],
        "init_bytes": rmeta["init_bytes"],
        "hotd_sha": rmeta.get("hotd_sha", ""),
        "hotd_bytes": rmeta.get("hotd_bytes", 0),
        "cam3ad_sha": rmeta["cam3ad_sha"],
        "cam3ad_bytes": rmeta["cam3ad_bytes"],
        "cam3ad_plist_sha": rmeta["cam3ad_plist_sha"],
        "redwood_thpd_sha": rmeta.get("redwood_thpd_sha", ""),
        "redwood_thpd_bytes": rmeta.get("redwood_thpd_bytes", 0),
        "torch26_sha": rmeta["torch26_sha"],
        "torch26_bytes": rmeta["torch26_bytes"],
        "vt_dylib_sha": rmeta.get("vt_dylib_sha", ""),
        "vt_dylib_bytes": rmeta.get("vt_dylib_bytes", 0),
        "iris_enc_test_sha": rmeta["iris_enc_test_sha"],
        "iris_enc_test_bytes": rmeta["iris_enc_test_bytes"],
        "iris_dec_test_sha": rmeta.get("iris_dec_test_sha", ""),
        "iris_dec_test_bytes": rmeta.get("iris_dec_test_bytes", 0),
        "redwood_audio_sha": rmeta["redwood_audio_sha"],
        "redwood_audio_bytes": rmeta["redwood_audio_bytes"],
        "bluetool_sha": rmeta["bluetool_sha"],
        "bluetool_bytes": rmeta["bluetool_bytes"],
        "redwood_gnssd_sha": rmeta["redwood_gnssd_sha"],
        "redwood_gnssd_bytes": rmeta["redwood_gnssd_bytes"],
        "location_dylib_sha": rmeta["location_dylib_sha"],
        "location_dylib_bytes": rmeta["location_dylib_bytes"],
        "sensors_dylib_sha": rmeta.get("sensors_dylib_sha", ""),
        "sensors_dylib_bytes": rmeta.get("sensors_dylib_bytes", 0),
        "nfcd_bridge_sha": rmeta["nfcd_bridge_sha"],
        "nfcd_bridge_bytes": rmeta["nfcd_bridge_bytes"],
        "fp_dylib_sha": rmeta["fp_dylib_sha"],
        "fp_dylib_bytes": rmeta["fp_dylib_bytes"],
        "chrono_dylib_sha": rmeta.get("chrono_dylib_sha", ""),
        "chrono_dylib_bytes": rmeta.get("chrono_dylib_bytes", 0),
        "t112_dylib_sha": rmeta.get("t112_dylib_sha", ""),
        "t112_dylib_bytes": rmeta.get("t112_dylib_bytes", 0),
        "settings_dylib_sha": rmeta.get("settings_dylib_sha", ""),
        "settings_dylib_bytes": rmeta.get("settings_dylib_bytes", 0),
        "bb_dylib_sha": rmeta["bb_dylib_sha"],
        "bb_dylib_bytes": rmeta["bb_dylib_bytes"],
        "store_dylib_sha": rmeta.get("store_dylib_sha", ""),
        "store_dylib_bytes": rmeta.get("store_dylib_bytes", 0),
        "anisetted_sha": rmeta.get("anisetted_sha", ""),
        "anisetted_bytes": rmeta.get("anisetted_bytes", 0),
        "nacd_sha": rmeta.get("nacd_sha", ""),
        "nacd_bytes": rmeta.get("nacd_bytes", 0),
        "fpdec_sha": rmeta.get("fpdec_sha", ""),
        "fpdec_bytes": rmeta.get("fpdec_bytes", 0),
        "ne_dylib_sha": rmeta.get("ne_dylib_sha", ""),
        "ne_dylib_bytes": rmeta.get("ne_dylib_bytes", 0),
        "avc_dylib_sha": rmeta.get("avc_dylib_sha", ""),
        "avc_dylib_bytes": rmeta.get("avc_dylib_bytes", 0),
        "aid8021_weights_count": rmeta.get("aid8021_weights_count", 0),
        "aid8021_weights_bytes": rmeta.get("aid8021_weights_bytes", 0),
        "isp_ov02f10_sha": rmeta.get("isp_ov02f10_sha", ""),
        "isp_ov50e40_sha": rmeta.get("isp_ov50e40_sha", ""),
        "isp_ov50d40_sha": rmeta.get("isp_ov50d40_sha", ""),
        "isp_ov16a1q_sha": rmeta.get("isp_ov16a1q_sha", ""),
        "audiomxd_dylib_sha": rmeta.get("audiomxd_dylib_sha", ""),
        "audiomxd_dylib_bytes": rmeta.get("audiomxd_dylib_bytes", 0),
        "commcenter_sha": rmeta["commcenter_sha"],
        "commcenter_bytes": rmeta["commcenter_bytes"],
        "total_launchdaemons_count": rmeta["total_launchdaemons_count"],
        "xpc_sink_mach_services_count": rmeta.get("xpc_sink_mach_services_count", 0),
        "xpc_sink_immediate_count": rmeta.get("xpc_sink_immediate_count", 0),
        "loader_efs_gate_ok": rmeta["loader_efs_gate_ok"],
        "inject_conf_bytes": rmeta["inject_conf_bytes"],
        "rc_has_usermanagerd_init": rmeta["rc_has_usermanagerd_init"],
        "spg3_sha": rmeta["spg3_sha"],
        "spg3_bytes": rmeta["spg3_bytes"],
        "spg4z_sha": rmeta["spg4z_sha"],
        "spg4z_bytes": rmeta["spg4z_bytes"],
        "avcapture_plist_sha": rmeta["avcapture_plist_sha"],
        "event_timing_touch_plist_sha": rmeta.get("event_timing_touch_plist_sha", ""),
        "event_timing_touch_plist_bytes": rmeta.get("event_timing_touch_plist_bytes", 0),
        "event_timing_default_plist_sha": rmeta.get("event_timing_default_plist_sha", ""),
        "gpu_tier": rmeta["gpu_tier"],
        "turnip_gpu4_sha": rmeta["turnip_gpu4_sha"],
        "turnip_gpu4_bytes": rmeta["turnip_gpu4_bytes"],
        "metal_gpu4_sha": rmeta["metal_gpu4_sha"],
        "metal_gpu4_bytes": rmeta["metal_gpu4_bytes"],
        "nativemetal_dylib_sha": rmeta.get("nativemetal_dylib_sha", ""),
        "nativemetal_dylib_bytes": rmeta.get("nativemetal_dylib_bytes", 0),
        "ramdisk_sha": rmeta["ramdisk_sha"],
        "ramdisk_bytes": rmeta["ramdisk_bytes"],
        "payload_sha": rmeta["payload_sha"],
        "payload_bytes": rmeta["payload_bytes"],
        "payload_headroom_bytes": 95_900_000 - rmeta["payload_bytes"],
        "cmdline": cmdline,
        "cmdline_len": len(cmdline),
        "cmdline_effective_len": len(cmdline) + LOADER_CMDLINE_MARGIN,
        "ro_sentinel_pre": rmeta["ro_sentinel_pre"],
        "ro_sentinel_post": rmeta["ro_sentinel_post"],
        "xnup_readback_verified": True,
        "front_fov_1x_plist_verified": True,
        "bb_dylib_mode": args.bb_dylib_mode,
        "sysopt_rootfs_patch": rmeta["sysopt_rootfs_patch"],
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("=== [Windows] T155-FULL-PLATFORM PACK & 4-ENTRY XNUP VERIFICATION PASS ===")
    print(f"  vendor_boot.img   : {vboot_local.stat().st_size} B  sha256={vsha}")
    print(f"  kernel            : {rmeta['kernel_bytes']} B  sha256={rmeta['kernel_sha']}")
    print(f"  loader.efi        : {rmeta['loader_bytes']} B  sha256={rmeta['loader_sha']}")
    print(f"  root-t155-fp.apfs : {rmeta['ramdisk_bytes']} B  sha256={rmeta['ramdisk_sha']}")
    print(f"  payload.bin       : {rmeta['payload_bytes']} B (headroom={95_900_000 - rmeta['payload_bytes']} B)")
    print(f"  cmdline           : {len(cmdline)} B (+{LOADER_CMDLINE_MARGIN}={len(cmdline)+LOADER_CMDLINE_MARGIN}/{BOOT_LINE_MAX_EFFECTIVE} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
